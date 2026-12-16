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
/// trailing characters after a closing quote).
fn parse_csv_records(csv: &str) -> Result<Vec<(usize, Vec<String>)>, CoordinatorError> {
    let mut records = Vec::new();
    let mut current_row = Vec::new();
    let mut current_field = String::new();
    let mut chars = csv.chars().peekable();
    let mut in_quotes = false;
    let mut field_was_quoted = false;
    let mut after_closing_quote = false;
    let mut field_started = false;
    let mut line_no = 1usize;
    let mut row_start_line = 1usize;

    let finalize_field = |row: &mut Vec<String>,
                          field: &mut String,
                          was_quoted: &mut bool,
                          after_quote: &mut bool,
                          started: &mut bool| {
        if *was_quoted {
            row.push(std::mem::take(field));
        } else {
            row.push(field.trim().to_string());
            field.clear();
        }
        *was_quoted = false;
        *after_quote = false;
        *started = false;
    };

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                    after_closing_quote = true;
                }
            } else {
                if ch == '\n' {
                    line_no += 1;
                }
                current_field.push(ch);
            }
        } else if after_closing_quote {
            match ch {
                ',' => {
                    finalize_field(
                        &mut current_row,
                        &mut current_field,
                        &mut field_was_quoted,
                        &mut after_closing_quote,
                        &mut field_started,
                    );
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    finalize_field(
                        &mut current_row,
                        &mut current_field,
                        &mut field_was_quoted,
                        &mut after_closing_quote,
                        &mut field_started,
                    );
                    if !current_row.is_empty() {
                        records.push((row_start_line, std::mem::take(&mut current_row)));
                    }
                    line_no += 1;
                    row_start_line = line_no;
                }
                '\n' => {
                    finalize_field(
                        &mut current_row,
                        &mut current_field,
                        &mut field_was_quoted,
                        &mut after_closing_quote,
                        &mut field_started,
                    );
                    if !current_row.is_empty() {
                        records.push((row_start_line, std::mem::take(&mut current_row)));
                    }
                    line_no += 1;
                    row_start_line = line_no;
                }
                _ => {
                    return Err(CoordinatorError::CsvParse {
                        line: line_no,
                        message: "unexpected character after closing quote".into(),
                    });
                }
            }
        } else {
            match ch {
                ',' => {
                    finalize_field(
                        &mut current_row,
                        &mut current_field,
                        &mut field_was_quoted,
                        &mut after_closing_quote,
                        &mut field_started,
                    );
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    if !current_row.is_empty() || !current_field.trim().is_empty() {
                        finalize_field(
                            &mut current_row,
                            &mut current_field,
                            &mut field_was_quoted,
                            &mut after_closing_quote,
                            &mut field_started,
                        );
                        records.push((row_start_line, std::mem::take(&mut current_row)));
                    } else {
                        current_field.clear();
                        field_started = false;
                    }
                    line_no += 1;
                    row_start_line = line_no;
                }
                '\n' => {
                    if !current_row.is_empty() || !current_field.trim().is_empty() {
                        finalize_field(
                            &mut current_row,
                            &mut current_field,
                            &mut field_was_quoted,
                            &mut after_closing_quote,
                            &mut field_started,
                        );
                        records.push((row_start_line, std::mem::take(&mut current_row)));
                    } else {
                        current_field.clear();
                        field_started = false;
                    }
                    line_no += 1;
                    row_start_line = line_no;
                }
                '"' if !field_started => {
                    in_quotes = true;
                    field_was_quoted = true;
                    field_started = true;
                    current_field.clear();
                }
                '"' => {
                    return Err(CoordinatorError::CsvParse {
                        line: line_no,
                        message: "unexpected quote inside unquoted field".into(),
                    });
                }
                _ => {
                    if !ch.is_whitespace() {
                        field_started = true;
                    }
                    current_field.push(ch);
                }
            }
        }
    }

    if in_quotes {
        return Err(CoordinatorError::CsvParse {
            line: line_no,
            message: "unterminated quoted field".into(),
        });
    }
    if !current_row.is_empty() || field_was_quoted || !current_field.trim().is_empty() {
        finalize_field(
            &mut current_row,
            &mut current_field,
            &mut field_was_quoted,
            &mut after_closing_quote,
            &mut field_started,
        );
        records.push((row_start_line, current_row));
    }
    Ok(records)
}

/// Parses a corporate obligations CSV with exact header
/// `obligation_id,payer_id_hex,payee_id_hex,amount_base_units`.
pub fn parse_obligations_csv(csv: &str) -> Result<Vec<CorporateObligationInput>, CoordinatorError> {
    let mut out = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for (rec_idx, (line_no, cols)) in parse_csv_records(csv)?.into_iter().enumerate() {
        if rec_idx == 0
            && cols.len() == 4
            && cols[0] == "obligation_id"
            && cols[1] == "payer_id_hex"
            && cols[2] == "payee_id_hex"
            && cols[3] == "amount_base_units"
        {
            continue;
        }
        if cols.len() != 4 {
            return Err(CoordinatorError::CsvParse {
                line: line_no,
                message: "expected 4 columns".into(),
            });
        }
        if cols[0].is_empty() || !seen_ids.insert(cols[0].clone()) {
            return Err(CoordinatorError::CsvParse {
                line: line_no,
                message: "empty or duplicate obligation_id".into(),
            });
        }
        let payer_id: Identifier = hex::decode(&cols[1])
            .map_err(|e| CoordinatorError::CsvParse {
                line: line_no,
                message: format!("invalid payer hex: {e}"),
            })?
            .try_into()
            .map_err(|_| CoordinatorError::CsvParse {
                line: line_no,
                message: "payer_id must be 32 bytes".into(),
            })?;
        let payee_id: Identifier = hex::decode(&cols[2])
            .map_err(|e| CoordinatorError::CsvParse {
                line: line_no,
                message: format!("invalid payee hex: {e}"),
            })?
            .try_into()
            .map_err(|_| CoordinatorError::CsvParse {
                line: line_no,
                message: "payee_id must be 32 bytes".into(),
            })?;
        let amount_base_units: u128 = cols[3].parse().map_err(|e| CoordinatorError::CsvParse {
            line: line_no,
            message: format!("invalid integer base units: {e}"),
        })?;
        if amount_base_units == 0 || payer_id == payee_id {
            return Err(CoordinatorError::CsvParse {
                line: line_no,
                message: "zero amount or self-transfer".into(),
            });
        }
        out.push(CorporateObligationInput {
            obligation_id: cols[0].clone(),
            payer_id,
            payee_id,
            amount_base_units,
        });
    }
    Ok(out)
}

/// Formats integer base units as exact fixed-point decimal using pure string
/// digit insertion (overflow-free for all `decimals: u8` from 0..=255).
fn format_decimal_units(amount: u128, decimals: u8) -> String {
    let digits = amount.to_string();
    let d = usize::from(decimals);
    if d == 0 {
        return digits;
    }
    if digits.len() <= d {
        let zeros = "0".repeat(d - digits.len());
        format!("0.{zeros}{digits}")
    } else {
        let split = digits.len() - d;
        format!("{}.{}", &digits[..split], &digits[split..])
    }
}

/// Formats an EndToEndId within ISO 20022 `Max35Text` (32 hex chars = 128-bit prefix).
fn iso_end_to_end_id(digest: &[u8; 32]) -> String {
    hex::encode(&digest[..16])
}

/// Extracts `YYYY-MM-DD` execution date from an ISO-8601 timestamp.
fn iso_date_part(datetime_iso: &str) -> &str {
    datetime_iso.get(..10).unwrap_or("1970-01-01")
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Exports settled or planned net legs to deterministic CSV for ERP/TMS import.
pub fn export_net_legs_csv(
    cycle_id: [u8; 32],
    currency: &str,
    decimals: u8,
    legs: &[StablecoinNetLeg],
) -> String {
    let mut out = String::from(
        "cycle_id,leg_index,currency,payer_id,payer_evm,payee_id,payee_evm,amount_base_units,amount_decimal,context_digest\n",
    );
    let cycle_hex = hex::encode(cycle_id);
    for (idx, leg) in legs.iter().enumerate() {
        out.push_str(&format!(
            "{},{},{},{},0x{},{},0x{},{},{},{}\n",
            cycle_hex,
            idx,
            currency,
            hex::encode(leg.payer_id),
            hex::encode(leg.payer_address),
            hex::encode(leg.payee_id),
            hex::encode(leg.payee_address),
            leg.amount_base_units,
            format_decimal_units(leg.amount_base_units, decimals),
            hex::encode(leg.instruction_context_digest),
        ));
    }
    out
}

/// Lossless RFC 4648 Base32 (no padding) encoding of a 20-byte EVM address
/// into exactly 32 uppercase alphanumeric characters (`<= Max34Text` in ISO 20022).
fn iso_evm_account_id(addr: &[u8; 20]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(32);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in addr {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    out
}

/// Maps a currency or stablecoin ticker into a strict 3-letter ISO 4217 code
/// (`[A-Z]{3}`) while preserving the exact token symbol in remittance metadata.
fn iso4217_currency_code(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "USDC" | "USDT" | "PYUSD" | "USDP" | "USDS" | "DAI" => "USD".into(),
        "EURC" | "EURS" | "EUROC" | "EURE" => "EUR".into(),
        "JPYC" | "GYEN" => "JPY".into(),
        "GBPC" => "GBP".into(),
        "CHFC" => "CHF".into(),
        "SGDC" | "XSGD" => "SGD".into(),
        _ if upper.len() == 3 && upper.bytes().all(|b| b.is_ascii_uppercase()) => upper,
        _ => "XXX".into(),
    }
}

/// Truncates a string to at most `max_chars` ASCII-safe characters for ISO 20022
/// `Max35Text` fields.
fn iso_max_text(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// Derives a `Max35Text`-compliant transaction identifier (`TX-` + 32 hex chars = 35 chars).
fn iso_tx_id(tx_hash: &[u8; 32]) -> String {
    format!("TX-{}", hex::encode(&tx_hash[..16]))
}

/// Exports planned net legs as an ISO 20022 `pain.001.001.09` Customer Credit
/// Transfer Initiation XML document for corporate TMS ingestion.
pub fn export_iso20022_pain001_xml(
    message_id: &str,
    creation_datetime_iso: &str,
    currency: &str,
    decimals: u8,
    legs: &[StablecoinNetLeg],
) -> Result<String, CoordinatorError> {
    let ctrl_sum = legs.iter().try_fold(0_u128, |acc, leg| {
        acc.checked_add(leg.amount_base_units)
            .ok_or(CoordinatorError::ArithmeticOverflow)
    })?;
    let msg_id_clean = iso_max_text(message_id, 35);
    let msg_id = xml_escape(&msg_id_clean);
    let cre_dt = xml_escape(creation_datetime_iso);
    let ccy = iso4217_currency_code(currency);
    let token_sym = xml_escape(currency);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.001.001.09\">\n\
           <CstmrCdtTrfInitn>\n\
             <GrpHdr>\n\
               <MsgId>{msg_id}</MsgId>\n\
               <CreDtTm>{cre_dt}</CreDtTm>\n\
               <NbOfTxs>{}</NbOfTxs>\n\
               <CtrlSum>{}</CtrlSum>\n\
               <InitgPty><Nm>DeCCP</Nm></InitgPty>\n\
             </GrpHdr>\n",
        legs.len(),
        format_decimal_units(ctrl_sum, decimals)
    );
    let exec_dt = xml_escape(iso_date_part(creation_datetime_iso));
    for (idx, leg) in legs.iter().enumerate() {
        let amt = format_decimal_units(leg.amount_base_units, decimals);
        let e2e = iso_end_to_end_id(&leg.instruction_context_digest);
        let suffix = format!("-L{idx}");
        let pmt_inf_id = xml_escape(&format!(
            "{}{suffix}",
            iso_max_text(&msg_id_clean, 35usize.saturating_sub(suffix.len()))
        ));
        let debtor = hex::encode(leg.payer_id);
        let creditor = hex::encode(leg.payee_id);
        let debtor_b32 = iso_evm_account_id(&leg.payer_address);
        let creditor_b32 = iso_evm_account_id(&leg.payee_address);
        let debtor_evm = hex::encode(leg.payer_address);
        let creditor_evm = hex::encode(leg.payee_address);
        xml.push_str(&format!(
            "    <PmtInf>\n\
               <PmtInfId>{pmt_inf_id}</PmtInfId>\n\
               <PmtMtd>TRF</PmtMtd>\n\
               <ReqdExctnDt><Dt>{exec_dt}</Dt></ReqdExctnDt>\n\
               <Dbtr><Nm>{debtor}</Nm></Dbtr>\n\
               <DbtrAcct><Id><Othr><Id>{debtor_b32}</Id><SchmeNm><Prtry>EVM-B32</Prtry></SchmeNm></Othr></Id></DbtrAcct>\n\
               <DbtrAgt><FinInstnId><Othr><Id>NOTPROVIDED</Id></Othr></FinInstnId></DbtrAgt>\n\
               <CdtTrfTxInf>\n\
                 <PmtId><EndToEndId>{e2e}</EndToEndId></PmtId>\n\
                 <Amt><InstdAmt Ccy=\"{ccy}\">{amt}</InstdAmt></Amt>\n\
                 <CdtrAgt><FinInstnId><Othr><Id>NOTPROVIDED</Id></Othr></FinInstnId></CdtrAgt>\n\
                 <Cdtr><Nm>{creditor}</Nm></Cdtr>\n\
                 <CdtrAcct><Id><Othr><Id>{creditor_b32}</Id><SchmeNm><Prtry>EVM-B32</Prtry></SchmeNm></Othr></Id></CdtrAcct>\n\
                 <RmtInf><Ustrd>token={token_sym};from=0x{debtor_evm};to=0x{creditor_evm}</Ustrd></RmtInf>\n\
               </CdtTrfTxInf>\n\
             </PmtInf>\n"
        ));
    }
    xml.push_str("  </CstmrCdtTrfInitn>\n</Document>\n");
    Ok(xml)
}

/// Exports a settled multilateral net cycle as an ISO 20022 `camt.053.001.08`
/// Bank-to-Customer Statement reconciliation artifact bound to the EVM `tx_hash`.
/// Emits `DBIT` and `CRDT` entries per settled leg with account, `BkTxCd`, and
/// counterparty (`DbtrAcct` / `CdtrAcct`) metadata in schema element order.
pub fn export_iso20022_camt053_xml(
    statement_id: &str,
    creation_datetime_iso: &str,
    tx_hash: [u8; 32],
    currency: &str,
    decimals: u8,
    legs: &[StablecoinNetLeg],
) -> String {
    let stmt_id = xml_escape(&iso_max_text(statement_id, 35));
    let cre_dt = xml_escape(creation_datetime_iso);
    let dt_part = xml_escape(iso_date_part(creation_datetime_iso));
    let ccy = iso4217_currency_code(currency);
    let token_sym = xml_escape(currency);
    let tx_hex = hex::encode(tx_hash);
    let tx_id_max35 = iso_tx_id(&tx_hash);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:camt.053.001.08\">\n\
           <BkToCstmrStmt>\n\
             <GrpHdr><MsgId>{stmt_id}</MsgId><CreDtTm>{cre_dt}</CreDtTm></GrpHdr>\n\
             <Stmt>\n\
               <Id>{stmt_id}</Id>\n\
               <CreDtTm>{cre_dt}</CreDtTm>\n\
               <Acct><Id><Othr><Id>CYCLE-NETTING</Id></Othr></Id><Ccy>{ccy}</Ccy></Acct>\n\
               <Bal>\n\
                 <Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp>\n\
                 <Amt Ccy=\"{ccy}\">0</Amt>\n\
                 <CdtDbtInd>CRDT</CdtDbtInd>\n\
                 <Dt><Dt>{dt_part}</Dt></Dt>\n\
               </Bal>\n"
    );
    for leg in legs {
        let amt = format_decimal_units(leg.amount_base_units, decimals);
        let e2e = iso_end_to_end_id(&leg.instruction_context_digest);
        let payer_b32 = iso_evm_account_id(&leg.payer_address);
        let payee_b32 = iso_evm_account_id(&leg.payee_address);
        let payer_evm = hex::encode(leg.payer_address);
        let payee_evm = hex::encode(leg.payee_address);
        for (ind, fmly, party_tag, acct_b32, acct_hex) in [
            ("DBIT", "ICDT", "DbtrAcct", &payer_b32, &payer_evm),
            ("CRDT", "RCDT", "CdtrAcct", &payee_b32, &payee_evm),
        ] {
            xml.push_str(&format!(
                "      <Ntry>\n\
                   <Amt Ccy=\"{ccy}\">{amt}</Amt>\n\
                   <CdtDbtInd>{ind}</CdtDbtInd>\n\
                   <Sts><Cd>BOOK</Cd></Sts>\n\
                   <BkTxCd><Domn><Cd>PMNT</Cd><Fmly><Cd>{fmly}</Cd><SubFmlyCd>ESCT</SubFmlyCd></Fmly></Domn></BkTxCd>\n\
                   <NtryDtls><TxDtls><Refs><EndToEndId>{e2e}</EndToEndId><TxId>{tx_id_max35}</TxId></Refs><RltdPties><{party_tag}><Id><Othr><Id>{acct_b32}</Id><SchmeNm><Prtry>EVM-B32</Prtry></SchmeNm></Othr></Id></{party_tag}></RltdPties><AddtlTxInf>token={token_sym};evm=0x{acct_hex}</AddtlTxInf></TxDtls></NtryDtls>\n\
                 </Ntry>\n"
            ));
        }
    }
    xml.push_str(&format!(
        "      <AddtlStmtInf>token={token_sym};evm_tx=0x{tx_hex}</AddtlStmtInf>\n\
             </Stmt>\n\
           </BkToCstmrStmt>\n\
         </Document>\n"
    ));
    xml
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        rpc::{EvmBlockHeader, EvmTxReceipt},
        ParticipantSettlementEndpoint, StablecoinAssetSpec,
    };
    use deccp_core::{
        AuthorityMember, AuthoritySet, ClearingLeg, NettingMode, NettingProposal, QuorumApproval,
    };
    use zkfmi_crypto::{
        hybrid::signature::HybridSigner,
        key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
        suite::{Suite, SuiteId},
        traits::Signer as _,
    };

    fn id(b: u8) -> Identifier {
        [b; 32]
    }

    fn addr(b: u8) -> EvmAddress {
        let mut a = [0u8; 20];
        a[19] = b;
        a
    }

    struct PreflightRpc {
        succeed: bool,
    }

    impl EvmRpcEndpoint for PreflightRpc {
        fn endpoint_name(&self) -> &str {
            "preflight-rpc"
        }
        fn chain_id(&self) -> Result<u64, EvmSettlementError> {
            Ok(1)
        }
        fn block_by_tag(&self, _: &str) -> Result<EvmBlockHeader, EvmSettlementError> {
            Err(EvmSettlementError::RpcError("unused".into()))
        }
        fn block_by_number(&self, _: u64) -> Result<EvmBlockHeader, EvmSettlementError> {
            Err(EvmSettlementError::RpcError("unused".into()))
        }
        fn transaction_receipt(
            &self,
            _: [u8; 32],
        ) -> Result<Option<EvmTxReceipt>, EvmSettlementError> {
            Ok(None)
        }
        fn eth_call(&self, _: EvmAddress, calldata: &[u8]) -> Result<Vec<u8>, EvmSettlementError> {
            assert!(calldata.len() > 4);
            if self.succeed {
                Ok(Vec::new())
            } else {
                Err(EvmSettlementError::RpcError(
                    "execution reverted: blacklisted".into(),
                ))
            }
        }
    }

    #[test]
    fn csv_renetting_exclusion_preflight_and_iso20022_export() {
        let a = id(1);
        let b = id(2);
        let c = id(3);
        let csv = format!(
            "obligation_id,payer_id_hex,payee_id_hex,amount_base_units\n\
             ob-1,{},{},100000000\n\
             ob-2,{},{},70000000\n\
             ob-3,{},{},50000000\n",
            hex::encode(a),
            hex::encode(b),
            hex::encode(b),
            hex::encode(c),
            hex::encode(c),
            hex::encode(a),
        );
        let obligations = parse_obligations_csv(&csv).unwrap();
        assert_eq!(obligations.len(), 3);

        let endpoints = BTreeMap::from([(a, addr(0x11)), (b, addr(0x22)), (c, addr(0x33))]);
        // Full 3-way netting: A net -50, B net +30, C net +20 -> 2 net legs instead of 3!
        let legs = compute_multilateral_net_legs(id(9), &obligations, &BTreeSet::new(), &endpoints)
            .unwrap();
        assert_eq!(legs.len(), 2);
        let total_net: u128 = legs.iter().map(|l| l.amount_base_units).sum();
        assert_eq!(total_net, 50_000_000);

        // Exclude C (e.g. timed out) -> only ob-1 (A -> B, 100 USDC) survives!
        let surviving =
            compute_multilateral_net_legs(id(10), &obligations, &BTreeSet::from([c]), &endpoints)
                .unwrap();
        assert_eq!(surviving.len(), 1);
        assert_eq!(surviving[0].payer_id, a);
        assert_eq!(surviving[0].payee_id, b);
        assert_eq!(surviving[0].amount_base_units, 100_000_000);

        // Verify CSV + ISO 20022 pain.001 + camt.053 outputs contain exact fixed-point decimals
        let out_csv = export_net_legs_csv(id(9), "USDC", 6, &legs);
        assert!(out_csv.contains("30.000000") && out_csv.contains("20.000000"));
        let pain = export_iso20022_pain001_xml("MSG-001", "2026-12-16T08:00:00Z", "USDC", 6, &legs)
            .unwrap();
        assert!(pain.contains("<CtrlSum>50.000000</CtrlSum>"));
        assert!(pain.contains("<NbOfTxs>2</NbOfTxs>"));
        assert!(pain.contains("<InitgPty><Nm>DeCCP</Nm></InitgPty>"));
        assert!(pain.contains("Ccy=\"USD\""));
        assert!(pain.contains("EVM-B32"));
        let camt = export_iso20022_camt053_xml(
            "STMT-001",
            "2026-12-16T08:05:00Z",
            id(0xAA),
            "USDC",
            6,
            &legs,
        );
        assert!(camt.contains(&format!("evm_tx=0x{}", hex::encode(id(0xAA)))));
        assert!(camt.contains("<BkTxCd>"));
        assert!(camt.contains("<DbtrAcct>"));
        assert!(camt.contains("<CdtrAcct>"));
        assert!(camt.contains(&format!("<TxId>{}</TxId>", iso_tx_id(&id(0xAA)))));
        assert_eq!(iso_tx_id(&id(0xAA)).len(), 35);
        assert_eq!(iso_evm_account_id(&addr(0x11)).len(), 32);

        // RFC-4180 CSV parser: handles quoted newlines, preserves inner spaces, rejects trailing junk after closing quote
        let quoted_csv = format!(
            "obligation_id,payer_id_hex,payee_id_hex,amount_base_units\n\"ob\n 1 \",{},{},100\n",
            hex::encode(a),
            hex::encode(b),
        );
        let parsed = parse_obligations_csv(&quoted_csv).unwrap();
        assert_eq!(parsed[0].obligation_id, "ob\n 1 ");
        let bad_csv = format!(
            "obligation_id,payer_id_hex,payee_id_hex,amount_base_units\n\"ob1\"junk,{},{},100\n",
            hex::encode(a),
            hex::encode(b),
        );
        assert!(parse_obligations_csv(&bad_csv).is_err());
    }

    #[test]
    fn coordinator_collects_signatures_detects_missing_and_runs_preflight() {
        let now = 1_700_000_000u64;
        let spec = StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x99));
        let rail_id = spec.rail_id().unwrap();
        let asset_id = spec.asset_id().unwrap();
        let gov = HybridSigner::generate().unwrap();
        let p1 = HybridSigner::generate().unwrap();
        let p2 = HybridSigner::generate().unwrap();
        let mk_key = |who: &str, kid: &str, purpose: KeyPurpose, s: &HybridSigner| KeyRecord {
            participant_id: ParticipantId::new(who).unwrap(),
            key_id: KeyId::new(kid).unwrap(),
            suite: Suite::new(SuiteId::Ed25519MlDsa65),
            key_version: 1,
            purpose,
            public_key: s.public_key(),
            not_before: 1,
            not_after: now + 10_000,
            revoked_at: None,
            rotation_proof: None,
            dekyx_binding: None,
        };
        let authorities = AuthoritySet {
            epoch: 1,
            threshold: 1,
            members: vec![AuthorityMember {
                member_id: id(1),
                key: mk_key("gov", "gk1", KeyPurpose::Governance, &gov),
            }],
        };
        let mut endpoints = BTreeMap::new();
        endpoints.insert(
            id(11),
            ParticipantSettlementEndpoint::sign_new(
                id(11),
                rail_id,
                addr(0x11),
                None,
                1,
                now + 10_000,
                mk_key("p1", "k1", KeyPurpose::Attestation, &p1),
                &p1,
            )
            .unwrap(),
        );
        endpoints.insert(
            id(12),
            ParticipantSettlementEndpoint::sign_new(
                id(12),
                rail_id,
                addr(0x12),
                None,
                1,
                now + 10_000,
                mk_key("p2", "k2", KeyPurpose::Attestation, &p2),
                &p2,
            )
            .unwrap(),
        );
        let proposal = NettingProposal {
            cycle_id: id(40),
            mode: NettingMode::NetNet,
            obligation_root: id(41),
            legs: vec![ClearingLeg {
                payer_id: id(11),
                payee_id: id(12),
                asset_id,
                amount: 25_000_000,
                instruction_context_digest: id(42),
            }],
            risk_debits: BTreeMap::new(),
            proposal_digest: id(43),
        };
        let approval =
            QuorumApproval::sign(&authorities, proposal.proposal_digest, &[(id(1), &gov)]).unwrap();
        let plan = StablecoinSettlementPlan::from_netting_proposal(
            id(70),
            spec,
            &proposal,
            id(44),
            &authorities,
            approval,
            &endpoints,
            now + 600,
            now,
        )
        .unwrap();

        let mut coord = SettlementCoordinator::new(plan.clone());
        assert_eq!(coord.state(), CoordinatorState::CollectingSignatures);
        assert_eq!(coord.missing_payers(), BTreeSet::from([id(11)]));

        coord
            .submit_leg_authorization(
                0,
                addr(0x11),
                plan.legs[0].instruction_context_digest,
                LegAuthorizationSubmission::Eip3009(Eip3009AuthCalldata {
                    valid_after: 0,
                    valid_before: now + 600,
                    v: 27,
                    r: id(0xAA),
                    s: [0x11u8; 32], // low-s valid secp256k1 scalar
                }),
                now + 5,
            )
            .unwrap();
        assert_eq!(coord.state(), CoordinatorState::ReadyForPreflight);
        assert!(coord.missing_payers().is_empty());

        // Failing preflight keeps state ReadyForPreflight
        assert!(matches!(
            coord.preflight_simulate(&PreflightRpc { succeed: false }, now + 6),
            Err(CoordinatorError::PreflightFailed(_))
        ));
        assert_eq!(coord.state(), CoordinatorState::ReadyForPreflight);

        // Passing preflight produces ready calldata and transitions to PreflightPassed
        let pre = coord
            .preflight_simulate(&PreflightRpc { succeed: true }, now + 6)
            .unwrap();
        assert_eq!(coord.state(), CoordinatorState::PreflightPassed);
        assert_eq!(pre.router_address, addr(0x99));
        assert!(pre.calldata.len() > 4);
    }
}
