//! Fail-closed EVM finality verifier and [`deccp_core::DeFmiPort`] integration
//! supporting both on-chain EVM net cycles and 0-leg complete-offset cycles.

use std::collections::{btree_map::Entry, BTreeMap};

use deccp_core::{
    AuthoritySet, CcpCapitalization, CollateralLot, ConfidentialGuaranteeClaimRequest,
    ConfidentialGuaranteeFacility, ConfidentialGuaranteeHold, ConfidentialGuaranteeReleaseRequest,
    ConfidentialGuaranteeReservation, DeFmiPort, DefmiSettlementReceipt, Digest32,
    GuaranteeFacility, GuaranteeReservation, ParticipantAdmission, ZERO,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    abi::{
        compute_multi_token_legs_hash, decode_cycle_settled_log, decode_erc20_transfer_log,
        decode_multi_token_cycle_settled_log, topic_cycle_settled, topic_erc20_transfer,
        topic_multi_token_cycle_settled, MultiTokenNetLegAbi,
    },
    rpc::MultiRpcQuorumClient,
    EvmAddress, EvmSettlementError, StablecoinRailMode, StablecoinSettlementPlan,
    ZeroTransferOffsetSettlement, ZERO_ADDRESS,
};

const RECEIPT_DOMAIN: &[u8] = b"DEFMI:EVM-SETTLEMENT-RECEIPT:v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvmFinalityPolicy {
    pub min_confirmations: u64,
    pub require_finalized_tag: bool,
    pub max_receipt_age_seconds: u64,
}

impl EvmFinalityPolicy {
    pub const fn production_finalized(min_confirmations: u64) -> Self {
        Self {
            min_confirmations,
            require_finalized_tag: true,
            max_receipt_age_seconds: 86_400,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedEvmSettlement {
    pub receipt: DefmiSettlementReceipt,
    pub chain_id: u64,
    pub block_number: u64,
    pub block_hash: [u8; 32],
    /// Timestamp of the block that included the settlement transaction (`<= plan.expires_at`).
    pub included_at: u64,
    /// Block number & timestamp witnessing finality (`finalized` block if required, else `latest`).
    pub finalized_block_number: u64,
    pub finalized_block_timestamp: u64,
    pub tx_hash: [u8; 32],
    pub cycle_settled_log_index: u64,
    pub mode: StablecoinRailMode,
    /// Exact router execution mode code emitted on-chain (`1..=3` single-token, `4..=6` multi-token PvP).
    pub router_mode_code: u8,
}

/// Multi-currency PvP settlement plan verified against `MultiTokenCycleSettled`
/// (Modes 4, 5, 6) and per-token ERC-20 `Transfer` logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultiTokenSettlementPlan {
    pub chain_id: u64,
    pub router_address: EvmAddress,
    pub cycle_id: Digest32,
    pub proposal_digest: Digest32,
    pub obligation_root: Digest32,
    pub expires_at: u64,
    /// Expected router mode code: 4 (EIP-3009), 5 (EIP-712 TransferFrom), or 6 (EIP-3009 Bytes).
    pub expected_mode_code: u8,
    pub legs: Vec<MultiTokenNetLegAbi>,
}

impl MultiTokenSettlementPlan {
    pub fn legs_hash(&self) -> [u8; 32] {
        compute_multi_token_legs_hash(&self.legs)
    }

    pub fn validate(&self) -> Result<(), EvmSettlementError> {
        if self.chain_id == 0
            || self.router_address == ZERO_ADDRESS
            || [self.cycle_id, self.proposal_digest, self.obligation_root].contains(&ZERO)
            || self.expires_at == 0
            || !(4..=6).contains(&self.expected_mode_code)
            || self.legs.is_empty()
        {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        let mut seen_ctx = std::collections::BTreeSet::new();
        for leg in &self.legs {
            if leg.token_address == ZERO_ADDRESS
                || leg.payer_address == ZERO_ADDRESS
                || leg.payee_address == ZERO_ADDRESS
                || leg.payer_address == leg.payee_address
                || leg.amount_base_units == 0
                || leg.instruction_context_digest == ZERO
                || !seen_ctx.insert(leg.instruction_context_digest)
            {
                return Err(EvmSettlementError::InvalidSettlementPlan);
            }
        }
        Ok(())
    }
}

pub fn derive_evm_receipt_digest(
    chain_id: u64,
    block_hash: [u8; 32],
    tx_hash: [u8; 32],
    log_index: u64,
    proposal_digest: Digest32,
) -> Digest32 {
    let mut h = Sha256::new();
    h.update(RECEIPT_DOMAIN);
    h.update(chain_id.to_be_bytes());
    h.update(block_hash);
    h.update(tx_hash);
    h.update(log_index.to_be_bytes());
    h.update(proposal_digest);
    h.finalize().into()
}

pub struct EvmFinalityVerifier {
    rpc: MultiRpcQuorumClient,
    policy: EvmFinalityPolicy,
}

impl EvmFinalityVerifier {
    pub fn new(rpc: MultiRpcQuorumClient, policy: EvmFinalityPolicy) -> Self {
        Self { rpc, policy }
    }

    /// Independently verifies that `tx_hash` atomically settled `plan` on the
    /// pinned EVM chain, router, and stablecoin contract, and has reached
    /// required finality across the M-of-N RPC quorum.
    pub fn verify_plan_settlement(
        &self,
        authorities: &AuthoritySet,
        plan: &StablecoinSettlementPlan,
        tx_hash: [u8; 32],
        now: u64,
    ) -> Result<VerifiedEvmSettlement, EvmSettlementError> {
        plan.validate(authorities, now)?;

        // Query chain ID, tx receipt, latest block, and (if required) finalized block concurrently.
        let (chain_id_res, receipt_res, latest_res, finalized_res) = std::thread::scope(|s| {
            let h_chain = s.spawn(|| self.rpc.chain_id());
            let h_rec = s.spawn(|| self.rpc.transaction_receipt(tx_hash));
            let h_latest = s.spawn(|| self.rpc.block_by_tag("latest"));
            let h_fin = s.spawn(|| {
                if self.policy.require_finalized_tag {
                    self.rpc.block_by_tag("finalized").map(Some)
                } else {
                    Ok(None)
                }
            });
            (
                h_chain.join().expect("chain_id thread"),
                h_rec.join().expect("receipt thread"),
                h_latest.join().expect("latest thread"),
                h_fin.join().expect("finalized thread"),
            )
        });

        let chain_id = chain_id_res?;
        if chain_id != plan.asset_spec.chain_id {
            return Err(EvmSettlementError::ChainIdMismatch);
        }

        let receipt = receipt_res?.ok_or(EvmSettlementError::TransactionNotFound)?;
        if receipt.tx_hash != tx_hash || receipt.status != 1 {
            return Err(EvmSettlementError::TransactionFailed);
        }

        let latest = latest_res?;
        if latest.number < receipt.block_number
            || latest.number - receipt.block_number < self.policy.min_confirmations
        {
            return Err(EvmSettlementError::NotFinalized);
        }
        let finalized_witness = match finalized_res? {
            Some(fin) => {
                if receipt.block_number > fin.number {
                    return Err(EvmSettlementError::NotFinalized);
                }
                fin
            }
            None => latest.clone(),
        };

        let tx_block = self.rpc.block_by_number(receipt.block_number)?;
        if tx_block.hash != receipt.block_hash || tx_block.number != receipt.block_number {
            return Err(EvmSettlementError::BlockHashMismatch);
        }
        if tx_block.timestamp == 0 || tx_block.timestamp > plan.expires_at {
            return Err(EvmSettlementError::CycleExpired);
        }
        if tx_block.timestamp > now || finalized_witness.timestamp > now {
            return Err(EvmSettlementError::TimestampInFuture);
        }
        if self.policy.max_receipt_age_seconds > 0
            && now.saturating_sub(tx_block.timestamp) > self.policy.max_receipt_age_seconds
        {
            return Err(EvmSettlementError::ReceiptTooOld);
        }

        let cycle_topic = topic_cycle_settled();
        let transfer_topic = topic_erc20_transfer();
        let expected_legs_hash = plan.legs_hash();
        let expected_mode_code = plan.asset_spec.mode.router_mode_code();

        let mut matched_cycle: Option<(u64, StablecoinRailMode)> = None;
        let mut observed_transfers: BTreeMap<([u8; 20], [u8; 20], u128), usize> = BTreeMap::new();

        for log in &receipt.logs {
            if log.removed {
                return Err(EvmSettlementError::ReorgedLog);
            }
            if log.address == plan.asset_spec.router_address
                && log.topics.first() == Some(&cycle_topic)
            {
                let decoded = decode_cycle_settled_log(&log.topics, &log.data)?;
                if decoded.cycle_id == plan.cycle_id
                    && decoded.proposal_digest == plan.proposal_digest
                    && decoded.obligation_root == plan.obligation_root
                    && decoded.token_address == plan.asset_spec.token_address
                    && decoded.legs_hash == expected_legs_hash
                    && decoded.leg_count == plan.legs.len() as u64
                    && decoded.mode == expected_mode_code
                {
                    if matched_cycle.is_some() {
                        return Err(EvmSettlementError::DuplicateCycleEvent);
                    }
                    let mode = StablecoinRailMode::from_router_mode_code(decoded.mode)
                        .ok_or(EvmSettlementError::InvalidReceiptLog)?;
                    matched_cycle = Some((log.log_index, mode));
                }
            } else if log.address == plan.asset_spec.token_address
                && log.topics.first() == Some(&transfer_topic)
            {
                let transfer = decode_erc20_transfer_log(&log.topics, &log.data)?;
                *observed_transfers
                    .entry((transfer.from, transfer.to, transfer.amount))
                    .or_insert(0) += 1;
            }
        }

        let (cycle_settled_log_index, mode) =
            matched_cycle.ok_or(EvmSettlementError::MissingCycleSettledEvent)?;

        for leg in &plan.legs {
            let key = (leg.payer_address, leg.payee_address, leg.amount_base_units);
            let count = observed_transfers
                .get_mut(&key)
                .ok_or(EvmSettlementError::MissingTokenTransfer)?;
            if *count == 0 {
                return Err(EvmSettlementError::MissingTokenTransfer);
            }
            *count -= 1;
        }

        let receipt_digest = derive_evm_receipt_digest(
            chain_id,
            receipt.block_hash,
            tx_hash,
            cycle_settled_log_index,
            plan.proposal_digest,
        );
        Ok(VerifiedEvmSettlement {
            receipt: DefmiSettlementReceipt {
                receipt_digest,
                context_digest: plan.proposal_digest,
                finalized_at: finalized_witness.timestamp,
            },
            chain_id,
            block_number: receipt.block_number,
            block_hash: receipt.block_hash,
            included_at: tx_block.timestamp,
            finalized_block_number: finalized_witness.number,
            finalized_block_timestamp: finalized_witness.timestamp,
            tx_hash,
            cycle_settled_log_index,
            mode,
            router_mode_code: mode.router_mode_code(),
        })
    }

    /// Verifies a multi-currency PvP settlement executed via
    /// `executeMultiTokenNetCycle*` (Modes 4, 5, 6), checking multi-RPC quorum
    /// finality, `MultiTokenCycleSettled` (`legsHash`, `legCount`, `mode`), and
    /// exact per-token ERC-20 `Transfer` logs across every currency in `plan`.
    pub fn verify_multi_token_plan_settlement(
        &self,
        plan: &MultiTokenSettlementPlan,
        tx_hash: [u8; 32],
        now: u64,
    ) -> Result<VerifiedEvmSettlement, EvmSettlementError> {
        plan.validate()?;
        if tx_hash == ZERO {
            return Err(EvmSettlementError::TransactionNotFound);
        }

        let chain_id = self.rpc.chain_id()?;
        if chain_id != plan.chain_id {
            return Err(EvmSettlementError::ChainIdMismatch);
        }

        let receipt = self
            .rpc
            .transaction_receipt(tx_hash)?
            .ok_or(EvmSettlementError::TransactionNotFound)?;
        if receipt.tx_hash != tx_hash || receipt.status != 1 {
            return Err(EvmSettlementError::TransactionFailed);
        }

        let latest = self.rpc.block_by_tag("latest")?;
        if latest.number < receipt.block_number
            || latest.number - receipt.block_number < self.policy.min_confirmations
        {
            return Err(EvmSettlementError::NotFinalized);
        }

        let finalized_witness = if self.policy.require_finalized_tag {
            let fin = self.rpc.block_by_tag("finalized")?;
            if receipt.block_number > fin.number {
                return Err(EvmSettlementError::NotFinalized);
            }
            fin
        } else {
            latest.clone()
        };

        let tx_block = self.rpc.block_by_number(receipt.block_number)?;
        if tx_block.hash != receipt.block_hash || tx_block.number != receipt.block_number {
            return Err(EvmSettlementError::BlockHashMismatch);
        }
        if tx_block.timestamp == 0 || tx_block.timestamp > plan.expires_at {
            return Err(EvmSettlementError::CycleExpired);
        }
        if tx_block.timestamp > now || finalized_witness.timestamp > now {
            return Err(EvmSettlementError::TimestampInFuture);
        }
        if self.policy.max_receipt_age_seconds > 0
            && now.saturating_sub(tx_block.timestamp) > self.policy.max_receipt_age_seconds
        {
            return Err(EvmSettlementError::ReceiptTooOld);
        }

        let multi_topic = topic_multi_token_cycle_settled();
        let transfer_topic = topic_erc20_transfer();
        let expected_legs_hash = plan.legs_hash();
        let planned_tokens: std::collections::BTreeSet<EvmAddress> =
            plan.legs.iter().map(|l| l.token_address).collect();

        let mut matched_cycle: Option<(u64, u8)> = None;
        let mut observed_transfers: BTreeMap<(EvmAddress, EvmAddress, EvmAddress, u128), usize> =
            BTreeMap::new();

        for log in &receipt.logs {
            if log.removed {
                return Err(EvmSettlementError::ReorgedLog);
            }
            if log.address == plan.router_address && log.topics.first() == Some(&multi_topic) {
                let decoded = decode_multi_token_cycle_settled_log(&log.topics, &log.data)?;
                if decoded.cycle_id == plan.cycle_id
                    && decoded.proposal_digest == plan.proposal_digest
                    && decoded.obligation_root == plan.obligation_root
                    && decoded.legs_hash == expected_legs_hash
                    && decoded.leg_count == plan.legs.len() as u64
                    && decoded.mode == plan.expected_mode_code
                {
                    if matched_cycle.is_some() {
                        return Err(EvmSettlementError::DuplicateCycleEvent);
                    }
                    matched_cycle = Some((log.log_index, decoded.mode));
                }
            } else if planned_tokens.contains(&log.address)
                && log.topics.first() == Some(&transfer_topic)
            {
                let transfer = decode_erc20_transfer_log(&log.topics, &log.data)?;
                *observed_transfers
                    .entry((log.address, transfer.from, transfer.to, transfer.amount))
                    .or_insert(0) += 1;
            }
        }

        let (cycle_settled_log_index, mode_code) =
            matched_cycle.ok_or(EvmSettlementError::MissingCycleSettledEvent)?;
        let mode = match mode_code {
            4 => StablecoinRailMode::AtomicEip3009,
            5 => StablecoinRailMode::AtomicEip712TransferFrom,
            6 => StablecoinRailMode::AtomicEip3009Bytes,
            _ => return Err(EvmSettlementError::InvalidReceiptLog),
        };

        for leg in &plan.legs {
            let key = (
                leg.token_address,
                leg.payer_address,
                leg.payee_address,
                leg.amount_base_units,
            );
            let count = observed_transfers
                .get_mut(&key)
                .ok_or(EvmSettlementError::MissingTokenTransfer)?;
            if *count == 0 {
                return Err(EvmSettlementError::MissingTokenTransfer);
            }
            *count -= 1;
        }

        let receipt_digest = derive_evm_receipt_digest(
            chain_id,
            receipt.block_hash,
            tx_hash,
            cycle_settled_log_index,
            plan.proposal_digest,
        );
        Ok(VerifiedEvmSettlement {
            receipt: DefmiSettlementReceipt {
                receipt_digest,
                context_digest: plan.proposal_digest,
                finalized_at: finalized_witness.timestamp,
            },
            chain_id,
            block_number: receipt.block_number,
            block_hash: receipt.block_hash,
            included_at: tx_block.timestamp,
            finalized_block_number: finalized_witness.number,
            finalized_block_timestamp: finalized_witness.timestamp,
            tx_hash,
            cycle_settled_log_index,
            mode,
            router_mode_code: mode_code,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum RegisteredCycleSettlement {
    OnChain {
        plan: StablecoinSettlementPlan,
        tx_hash: [u8; 32],
    },
    MultiTokenOnChain {
        plan: MultiTokenSettlementPlan,
        tx_hash: [u8; 32],
    },
    CompleteOffset(ZeroTransferOffsetSettlement),
}

/// Bridges [`EvmFinalityVerifier`] and complete-offset (0-leg) settlements into
/// `deccp_core::DeFmiPort`.
///
/// Registration API contract:
/// - Registering an identical entry for the same `proposal_digest` is idempotent (`Ok(())`).
/// - Registering a conflicting entry returns `Err(DuplicateCycleEvent)` and leaves
///   existing state completely unchanged.
pub struct EvmCycleSettlementPort<'a, B: DeFmiPort> {
    base: &'a B,
    verifier: &'a EvmFinalityVerifier,
    authorities: &'a AuthoritySet,
    pending_settlements: BTreeMap<Digest32, RegisteredCycleSettlement>,
}

impl<'a, B: DeFmiPort> EvmCycleSettlementPort<'a, B> {
    pub fn new(
        base: &'a B,
        verifier: &'a EvmFinalityVerifier,
        authorities: &'a AuthoritySet,
    ) -> Self {
        Self {
            base,
            verifier,
            authorities,
            pending_settlements: BTreeMap::new(),
        }
    }

    pub fn register_settlement(
        &mut self,
        plan: StablecoinSettlementPlan,
        tx_hash: [u8; 32],
    ) -> Result<(), EvmSettlementError> {
        let key = plan.proposal_digest;
        let candidate = RegisteredCycleSettlement::OnChain { plan, tx_hash };
        self.register_entry(key, candidate)
    }

    pub fn register_multi_token_settlement(
        &mut self,
        plan: MultiTokenSettlementPlan,
        tx_hash: [u8; 32],
    ) -> Result<(), EvmSettlementError> {
        let key = plan.proposal_digest;
        let candidate = RegisteredCycleSettlement::MultiTokenOnChain { plan, tx_hash };
        self.register_entry(key, candidate)
    }

    pub fn register_complete_offset(
        &mut self,
        offset: ZeroTransferOffsetSettlement,
    ) -> Result<(), EvmSettlementError> {
        let key = offset.proposal_digest;
        let candidate = RegisteredCycleSettlement::CompleteOffset(offset);
        self.register_entry(key, candidate)
    }

    fn register_entry(
        &mut self,
        key: Digest32,
        candidate: RegisteredCycleSettlement,
    ) -> Result<(), EvmSettlementError> {
        match self.pending_settlements.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(candidate);
                Ok(())
            }
            Entry::Occupied(existing) => {
                if existing.get() == &candidate {
                    Ok(())
                } else {
                    Err(EvmSettlementError::DuplicateCycleEvent)
                }
            }
        }
    }

    pub fn registered_count(&self) -> usize {
        self.pending_settlements.len()
    }
}

impl<B: DeFmiPort> DeFmiPort for EvmCycleSettlementPort<'_, B> {
    fn verify_ccp_capital(
        &self,
        capitalization: &CcpCapitalization,
        now: u64,
    ) -> Result<(), String> {
        self.base.verify_ccp_capital(capitalization, now)
    }

    fn verify_default_fund(
        &self,
        admission: &ParticipantAdmission,
        now: u64,
    ) -> Result<(), String> {
        self.base.verify_default_fund(admission, now)
    }

    fn verify_collateral_lock(&self, lot: &CollateralLot, now: u64) -> Result<(), String> {
        self.base.verify_collateral_lock(lot, now)
    }

    fn verify_guarantee_facility(
        &self,
        facility: &GuaranteeFacility,
        now: u64,
    ) -> Result<(), String> {
        self.base.verify_guarantee_facility(facility, now)
    }

    fn verify_guarantee_hold(
        &self,
        reservation: &GuaranteeReservation,
        now: u64,
    ) -> Result<(), String> {
        self.base.verify_guarantee_hold(reservation, now)
    }

    fn verify_confidential_guarantee_facility(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        now: u64,
    ) -> Result<(), String> {
        self.base
            .verify_confidential_guarantee_facility(facility, now)
    }

    fn verify_confidential_guarantee_hold(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        reservation: &ConfidentialGuaranteeReservation,
        now: u64,
    ) -> Result<(), String> {
        self.base
            .verify_confidential_guarantee_hold(facility, reservation, now)
    }

    fn verify_confidential_guarantee_release(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        hold: &ConfidentialGuaranteeHold,
        request: &ConfidentialGuaranteeReleaseRequest,
        now: u64,
    ) -> Result<(), String> {
        self.base
            .verify_confidential_guarantee_release(facility, hold, request, now)
    }

    fn verify_confidential_guarantee_claim(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        hold: &ConfidentialGuaranteeHold,
        request: &ConfidentialGuaranteeClaimRequest,
        now: u64,
    ) -> Result<(), String> {
        self.base
            .verify_confidential_guarantee_claim(facility, hold, request, now)
    }

    fn verify_guarantee_release(
        &self,
        expected_context: &Digest32,
        receipt: &DefmiSettlementReceipt,
        now: u64,
    ) -> Result<(), String> {
        self.base
            .verify_guarantee_release(expected_context, receipt, now)
    }

    fn verify_settlement(
        &self,
        expected_context: &Digest32,
        receipt: &DefmiSettlementReceipt,
        now: u64,
    ) -> Result<(), String> {
        let entry = self
            .pending_settlements
            .get(expected_context)
            .ok_or_else(|| "no EVM stablecoin settlement registered for proposal".to_string())?;
        match entry {
            RegisteredCycleSettlement::OnChain { plan, tx_hash } => {
                let verified = self
                    .verifier
                    .verify_plan_settlement(self.authorities, plan, *tx_hash, now)
                    .map_err(|e| e.to_string())?;
                if verified.receipt != *receipt {
                    return Err(
                        "supplied settlement receipt differs from finalized EVM receipt".into(),
                    );
                }
                Ok(())
            }
            RegisteredCycleSettlement::MultiTokenOnChain { plan, tx_hash } => {
                let verified = self
                    .verifier
                    .verify_multi_token_plan_settlement(plan, *tx_hash, now)
                    .map_err(|e| e.to_string())?;
                if verified.receipt != *receipt {
                    return Err(
                        "supplied settlement receipt differs from finalized multi-token EVM receipt"
                            .into(),
                    );
                }
                Ok(())
            }
            RegisteredCycleSettlement::CompleteOffset(offset) => {
                offset
                    .validate(self.authorities, now)
                    .map_err(|e| e.to_string())?;
                let expected = offset.receipt().map_err(|e| e.to_string())?;
                if expected != *receipt {
                    return Err(
                        "supplied settlement receipt differs from zero-transfer offset receipt"
                            .into(),
                    );
                }
                Ok(())
            }
        }
    }
}
