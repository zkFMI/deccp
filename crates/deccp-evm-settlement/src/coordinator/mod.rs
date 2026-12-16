//! Lightweight multi-corporate settlement coordinator for `StablecoinNettingRouter`.
//!
//! Coordinates the operational workflow around non-custodial multilateral netting:
//! 1. Ingests bilateral corporate obligations (structurally, via CSV, or from DeCCP).
//! 2. Computes deterministic multilateral net settlement legs (with exact per-participant
//!    net position conservation).
//! 3. Collects per-leg EIP-3009 / EIP-712 / ERC-1271 payer authorizations.
//! 4. Handles participant timeouts or preflight failures by excluding non-responsive
//!    participants and re-netting the surviving subset cleanly.
//! 5. Runs stateless `eth_call` preflight simulation before broadcasting calldata.
//! 6. Exports deterministic CSV and ISO 20022 (`pain.001` / `camt.053`) treasury artifacts.

use std::collections::{BTreeMap, BTreeSet};

use deccp_core::Identifier;
use thiserror::Error;

use crate::{
    abi::{
        encode_execute_net_cycle_eip3009_bytes_calldata, encode_execute_net_cycle_eip3009_calldata,
        encode_execute_net_cycle_transfer_from_calldata, keccak256_concat, valid_eip3009_window,
        Eip3009AuthCalldata, Eip3009BytesAuthCalldata, RouterLegSigCalldata,
    },
    rpc::EvmRpcEndpoint,
    EvmAddress, EvmSettlementError, StablecoinNetLeg, StablecoinRailMode, StablecoinSettlementPlan,
};

const SECP256K1_HALF_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

fn valid_ecdsa_shape(v: u8, r: &[u8; 32], s: &[u8; 32]) -> bool {
    (v == 27 || v == 28) && *r != [0u8; 32] && *s != [0u8; 32] && *s <= SECP256K1_HALF_N
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum CoordinatorError {
    #[error("invalid obligation input: {0}")]
    InvalidObligation(String),
    #[error("missing signature for leg index {0}")]
    MissingSignature(usize),
    #[error("signature already collected for leg index {0}")]
    DuplicateSignature(usize),
    #[error("leg index {0} out of range")]
    InvalidLegIndex(usize),
    #[error("authorization mode does not match plan mode")]
    ModeMismatch,
    #[error("authorization context digest or payer does not match planned leg")]
    LegBindingMismatch,
    #[error("invalid EIP-3009 authorization time window")]
    InvalidTimeWindow,
    #[error("cycle deadline has passed")]
    DeadlinePassed,
    #[error("preflight eth_call reverted or failed: {0}")]
    PreflightFailed(String),
    #[error("settlement encoding or RPC error: {0}")]
    Settlement(#[from] EvmSettlementError),
    #[error("CSV parse error at line {line}: {message}")]
    CsvParse { line: usize, message: String },
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}

/// One bilateral corporate payment obligation before multilateral netting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CorporateObligationInput {
    pub obligation_id: String,
    pub payer_id: Identifier,
    pub payee_id: Identifier,
    pub amount_base_units: u128,
}

/// Submitted payer authorization for one net leg.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LegAuthorizationSubmission {
    Eip3009(Eip3009AuthCalldata),
    Eip3009Bytes(Eip3009BytesAuthCalldata),
    RouterLegSig(RouterLegSigCalldata),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoordinatorState {
    CollectingSignatures,
    ReadyForPreflight,
    PreflightPassed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreflightResult {
    pub router_address: EvmAddress,
    pub calldata: Vec<u8>,
    pub return_data: Vec<u8>,
}

/// Deterministic multilateral netting over bilateral corporate obligations:
/// computes exact net balance per participant, verifies zero-sum conservation,
/// and greedily pairs net debtors with net creditors in canonical participant
/// order.
pub fn compute_multilateral_net_legs(
    cycle_id: [u8; 32],
    obligations: &[CorporateObligationInput],
    excluded: &BTreeSet<Identifier>,
    endpoints: &BTreeMap<Identifier, EvmAddress>,
) -> Result<Vec<StablecoinNetLeg>, CoordinatorError> {
    let mut seen_ids = BTreeSet::new();
    let mut net_balance: BTreeMap<Identifier, i128> = BTreeMap::new();
    for ob in obligations {
        if ob.obligation_id.trim().is_empty()
            || !seen_ids.insert(ob.obligation_id.as_str())
            || ob.payer_id == ob.payee_id
            || ob.amount_base_units == 0
        {
            return Err(CoordinatorError::InvalidObligation(
                ob.obligation_id.clone(),
            ));
        }
        if excluded.contains(&ob.payer_id) || excluded.contains(&ob.payee_id) {
            continue;
        }
        let amt = i128::try_from(ob.amount_base_units)
            .map_err(|_| CoordinatorError::ArithmeticOverflow)?;
        let payer_entry = net_balance.entry(ob.payer_id).or_insert(0);
        *payer_entry = payer_entry
            .checked_sub(amt)
            .ok_or(CoordinatorError::ArithmeticOverflow)?;
        let payee_entry = net_balance.entry(ob.payee_id).or_insert(0);
        *payee_entry = payee_entry
            .checked_add(amt)
            .ok_or(CoordinatorError::ArithmeticOverflow)?;
    }

    let mut debtors: Vec<(Identifier, u128)> = Vec::new();
    let mut creditors: Vec<(Identifier, u128)> = Vec::new();
    let mut sum_check: i128 = 0;
    for (id, bal) in net_balance {
        sum_check = sum_check
            .checked_add(bal)
            .ok_or(CoordinatorError::ArithmeticOverflow)?;
        if bal < 0 {
            debtors.push((id, bal.unsigned_abs()));
        } else if bal > 0 {
            creditors.push((id, bal as u128));
        }
    }
    if sum_check != 0 {
        return Err(CoordinatorError::InvalidObligation(
            "multilateral net sum is non-zero".into(),
        ));
    }

    let mut legs = Vec::new();
    let mut d = 0usize;
    let mut c = 0usize;
    while d < debtors.len() && c < creditors.len() {
        let (payer_id, owe) = debtors[d];
        let (payee_id, due) = creditors[c];
        let transfer = owe.min(due);
        let payer_address = *endpoints.get(&payer_id).ok_or_else(|| {
            CoordinatorError::InvalidObligation(format!(
                "missing EVM endpoint for payer {}",
                hex::encode(payer_id)
            ))
        })?;
        let payee_address = *endpoints.get(&payee_id).ok_or_else(|| {
            CoordinatorError::InvalidObligation(format!(
                "missing EVM endpoint for payee {}",
                hex::encode(payee_id)
            ))
        })?;
        let idx_bytes = (legs.len() as u64).to_be_bytes();
        let ctx = keccak256_concat(&[
            b"DECCP:COORDINATOR:NET-LEG:v1",
            &cycle_id,
            &payer_id,
            &payee_id,
            &transfer.to_be_bytes(),
            &idx_bytes,
        ]);
        legs.push(StablecoinNetLeg {
            payer_id,
            payee_id,
            payer_address,
            payee_address,
            amount_base_units: transfer,
            instruction_context_digest: ctx,
        });
        debtors[d].1 -= transfer;
        creditors[c].1 -= transfer;
        if debtors[d].1 == 0 {
            d += 1;
        }
        if creditors[c].1 == 0 {
            c += 1;
        }
    }
    Ok(legs)
}

/// Stateful per-cycle signature collector and preflight simulator bound to one
/// [`StablecoinSettlementPlan`].
pub struct SettlementCoordinator {
    plan: StablecoinSettlementPlan,
    submissions: BTreeMap<usize, LegAuthorizationSubmission>,
    preflight_passed: bool,
}

impl SettlementCoordinator {
    pub fn new(plan: StablecoinSettlementPlan) -> Self {
        Self {
            plan,
            submissions: BTreeMap::new(),
            preflight_passed: false,
        }
    }

    pub fn plan(&self) -> &StablecoinSettlementPlan {
        &self.plan
    }

    pub fn state(&self) -> CoordinatorState {
        if self.preflight_passed {
            CoordinatorState::PreflightPassed
        } else if self.submissions.len() == self.plan.legs.len() {
            CoordinatorState::ReadyForPreflight
        } else {
            CoordinatorState::CollectingSignatures
        }
    }

    /// Registers one participant's authorization for `leg_index`, verifying
    /// exact binding to `expected_context` and `expected_payer`, ECDSA shape
    /// (`v ∈ {27,28}`, non-zero `r`/`s`, low-`s`), and EIP-3009 open-interval
    /// window rules.
    pub fn submit_leg_authorization(
        &mut self,
        leg_index: usize,
        expected_payer: EvmAddress,
        expected_context: [u8; 32],
        submission: LegAuthorizationSubmission,
        now: u64,
    ) -> Result<(), CoordinatorError> {
        if self.submissions.contains_key(&leg_index) {
            return Err(CoordinatorError::DuplicateSignature(leg_index));
        }
        self.store_leg_authorization(leg_index, expected_payer, expected_context, submission, now)
    }

    /// Replaces a previously submitted authorization (e.g. after preflight
    /// detects an invalid or expired signature) and resets preflight status.
    pub fn replace_leg_authorization(
        &mut self,
        leg_index: usize,
        expected_payer: EvmAddress,
        expected_context: [u8; 32],
        submission: LegAuthorizationSubmission,
        now: u64,
    ) -> Result<(), CoordinatorError> {
        self.store_leg_authorization(leg_index, expected_payer, expected_context, submission, now)
    }

    fn store_leg_authorization(
        &mut self,
        leg_index: usize,
        expected_payer: EvmAddress,
        expected_context: [u8; 32],
        submission: LegAuthorizationSubmission,
        now: u64,
    ) -> Result<(), CoordinatorError> {
        if now > self.plan.expires_at {
            return Err(CoordinatorError::DeadlinePassed);
        }
        let leg = self
            .plan
            .legs
            .get(leg_index)
            .ok_or(CoordinatorError::InvalidLegIndex(leg_index))?;
        if leg.payer_address != expected_payer || leg.instruction_context_digest != expected_context
        {
            return Err(CoordinatorError::LegBindingMismatch);
        }
        match (self.plan.asset_spec.mode, &submission) {
            (StablecoinRailMode::AtomicEip3009, LegAuthorizationSubmission::Eip3009(auth)) => {
                if !valid_eip3009_window(auth.valid_after, auth.valid_before, self.plan.expires_at)
                {
                    return Err(CoordinatorError::InvalidTimeWindow);
                }
                if !valid_ecdsa_shape(auth.v, &auth.r, &auth.s) {
                    return Err(CoordinatorError::LegBindingMismatch);
                }
            }
            (
                StablecoinRailMode::AtomicEip3009Bytes,
                LegAuthorizationSubmission::Eip3009Bytes(auth),
            ) => {
                if auth.signature.is_empty() {
                    return Err(CoordinatorError::LegBindingMismatch);
                }
                if !valid_eip3009_window(auth.valid_after, auth.valid_before, self.plan.expires_at)
                {
                    return Err(CoordinatorError::InvalidTimeWindow);
                }
            }
            (
                StablecoinRailMode::AtomicEip712TransferFrom,
                LegAuthorizationSubmission::RouterLegSig(sig),
            ) => {
                if !valid_ecdsa_shape(sig.v, &sig.r, &sig.s) {
                    return Err(CoordinatorError::LegBindingMismatch);
                }
            }
            _ => return Err(CoordinatorError::ModeMismatch),
        }
        self.preflight_passed = false;
        self.submissions.insert(leg_index, submission);
        Ok(())
    }

    /// Returns the distinct participant IDs that still owe a signature.
    /// Useful when the signing window expires to build an exclusion set and
    /// re-net the surviving participants via [`compute_multilateral_net_legs`].
    pub fn missing_payers(&self) -> BTreeSet<Identifier> {
        self.plan
            .legs
            .iter()
            .enumerate()
            .filter(|(idx, _)| !self.submissions.contains_key(idx))
            .map(|(_, leg)| leg.payer_id)
            .collect()
    }

    /// Encodes the router calldata once all leg authorizations have been collected.
    pub fn encode_calldata(&self) -> Result<Vec<u8>, CoordinatorError> {
        for idx in 0..self.plan.legs.len() {
            if !self.submissions.contains_key(&idx) {
                return Err(CoordinatorError::MissingSignature(idx));
            }
        }
        match self.plan.asset_spec.mode {
            StablecoinRailMode::AtomicEip3009 => {
                let mut auths = Vec::with_capacity(self.plan.legs.len());
                for idx in 0..self.plan.legs.len() {
                    match &self.submissions[&idx] {
                        LegAuthorizationSubmission::Eip3009(a) => auths.push(*a),
                        _ => return Err(CoordinatorError::ModeMismatch),
                    }
                }
                Ok(encode_execute_net_cycle_eip3009_calldata(
                    self.plan.cycle_id,
                    self.plan.proposal_digest,
                    self.plan.obligation_root,
                    self.plan.asset_spec.token_address,
                    self.plan.expires_at,
                    &self.plan.legs,
                    &auths,
                )?)
            }
            StablecoinRailMode::AtomicEip3009Bytes => {
                let mut auths = Vec::with_capacity(self.plan.legs.len());
                for idx in 0..self.plan.legs.len() {
                    match &self.submissions[&idx] {
                        LegAuthorizationSubmission::Eip3009Bytes(a) => auths.push(a.clone()),
                        _ => return Err(CoordinatorError::ModeMismatch),
                    }
                }
                Ok(encode_execute_net_cycle_eip3009_bytes_calldata(
                    self.plan.cycle_id,
                    self.plan.proposal_digest,
                    self.plan.obligation_root,
                    self.plan.asset_spec.token_address,
                    self.plan.expires_at,
                    &self.plan.legs,
                    &auths,
                )?)
            }
            StablecoinRailMode::AtomicEip712TransferFrom => {
                let mut sigs = Vec::with_capacity(self.plan.legs.len());
                for idx in 0..self.plan.legs.len() {
                    match &self.submissions[&idx] {
                        LegAuthorizationSubmission::RouterLegSig(s) => sigs.push(*s),
                        _ => return Err(CoordinatorError::ModeMismatch),
                    }
                }
                Ok(encode_execute_net_cycle_transfer_from_calldata(
                    self.plan.cycle_id,
                    self.plan.proposal_digest,
                    self.plan.obligation_root,
                    self.plan.asset_spec.token_address,
                    self.plan.expires_at,
                    &self.plan.legs,
                    &sigs,
                )?)
            }
        }
    }

    /// Runs a stateless `eth_call` simulation against `rpc` to detect
    /// insufficient balance, missing allowance, blacklisted accounts, or
    /// expired windows before paying gas on-chain.
    pub fn preflight_simulate(
        &mut self,
        rpc: &dyn EvmRpcEndpoint,
        now: u64,
    ) -> Result<PreflightResult, CoordinatorError> {
        // Always clear previous pass status before re-evaluating.
        self.preflight_passed = false;
        if now > self.plan.expires_at {
            return Err(CoordinatorError::DeadlinePassed);
        }
        let chain_id = rpc.chain_id()?;
        if chain_id != self.plan.asset_spec.chain_id {
            return Err(CoordinatorError::Settlement(
                EvmSettlementError::ChainIdMismatch,
            ));
        }
        let calldata = self.encode_calldata()?;
        let return_data = rpc
            .eth_call(self.plan.asset_spec.router_address, &calldata)
            .map_err(|e| CoordinatorError::PreflightFailed(e.to_string()))?;
        self.preflight_passed = true;
        Ok(PreflightResult {
            router_address: self.plan.asset_spec.router_address,
            calldata,
            return_data,
        })
    }
}

/// Parses full RFC 4180 CSV input into records (supporting quoted newlines,
/// escaped quotes `""`, preserving whitespace inside quotes, and rejecting
mod csv_iso20022;
#[cfg(test)]
mod tests;

pub use csv_iso20022::{
    export_iso20022_camt053_xml, export_iso20022_pain001_xml, export_net_legs_csv,
    parse_obligations_csv,
};
#[cfg(test)]
use csv_iso20022::{iso_evm_account_id, iso_tx_id};
