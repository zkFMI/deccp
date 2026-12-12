//! Fail-closed EVM finality verifier and [`deccp_core::DeFmiPort`] integration.
//!
//! Independently queries the configured M-of-N RPC quorum for chain ID, block
//! finality, transaction receipt, `CycleSettled` event, and every underlying
//! ERC-20 `Transfer` log before emitting a [`DefmiSettlementReceipt`].

use std::collections::BTreeMap;

use deccp_core::{
    AuthoritySet, CcpCapitalization, CollateralLot, ConfidentialGuaranteeClaimRequest,
    ConfidentialGuaranteeFacility, ConfidentialGuaranteeHold, ConfidentialGuaranteeReleaseRequest,
    ConfidentialGuaranteeReservation, DeFmiPort, DefmiSettlementReceipt, Digest32,
    GuaranteeFacility, GuaranteeReservation, ParticipantAdmission,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    abi::{
        decode_cycle_settled_log, decode_erc20_transfer_log, topic_cycle_settled,
        topic_erc20_transfer,
    },
    rpc::MultiRpcQuorumClient,
    EvmSettlementError, StablecoinRailMode, StablecoinSettlementPlan,
};

const RECEIPT_DOMAIN: &[u8] = b"DEFMI:EVM-SETTLEMENT-RECEIPT:v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvmFinalityPolicy {
    /// Minimum confirmation depth (`latest_block - tx_block >= min_confirmations`).
    pub min_confirmations: u64,
    /// Require `tx_block <= eth_getBlockByNumber("finalized").number`.
    pub require_finalized_tag: bool,
    /// Reject settlements older than this window relative to `now` (0 = disabled).
    pub max_receipt_age_seconds: u64,
}

impl EvmFinalityPolicy {
    /// Production Ethereum / L2 / Avalanche policy requiring finalized block tag.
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
    pub tx_hash: [u8; 32],
    pub cycle_settled_log_index: u64,
    pub mode: StablecoinRailMode,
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
    /// required finality.
    pub fn verify_plan_settlement(
        &self,
        authorities: &AuthoritySet,
        plan: &StablecoinSettlementPlan,
        tx_hash: [u8; 32],
        now: u64,
    ) -> Result<VerifiedEvmSettlement, EvmSettlementError> {
        plan.validate(authorities, now)?;

        // 1. Verify pinned chain ID across RPC quorum.
        let chain_id = self.rpc.chain_id()?;
        if chain_id != plan.asset_spec.chain_id {
            return Err(EvmSettlementError::ChainIdMismatch);
        }

        // 2. Fetch transaction receipt across RPC quorum.
        let receipt = self
            .rpc
            .transaction_receipt(tx_hash)?
            .ok_or(EvmSettlementError::TransactionNotFound)?;
        if receipt.tx_hash != tx_hash || receipt.status != 1 {
            return Err(EvmSettlementError::TransactionFailed);
        }

        // 3. Verify block header integrity and finality depth/tag.
        let tx_block = self.rpc.block_by_number(receipt.block_number)?;
        if tx_block.hash != receipt.block_hash || tx_block.number != receipt.block_number {
            return Err(EvmSettlementError::BlockHashMismatch);
        }
        if tx_block.timestamp == 0 || tx_block.timestamp > plan.expires_at {
            return Err(EvmSettlementError::CycleExpired);
        }
        if tx_block.timestamp > now {
            return Err(EvmSettlementError::TimestampInFuture);
        }
        if self.policy.max_receipt_age_seconds > 0
            && now.saturating_sub(tx_block.timestamp) > self.policy.max_receipt_age_seconds
        {
            return Err(EvmSettlementError::ReceiptTooOld);
        }

        let latest = self.rpc.block_by_tag("latest")?;
        if latest.number < receipt.block_number
            || latest.number - receipt.block_number < self.policy.min_confirmations
        {
            return Err(EvmSettlementError::NotFinalized);
        }
        if self.policy.require_finalized_tag {
            let finalized = self.rpc.block_by_tag("finalized")?;
            if receipt.block_number > finalized.number {
                return Err(EvmSettlementError::NotFinalized);
            }
        }

        // 4. Locate and strictly verify the single canonical CycleSettled log
        //    emitted by the pinned zero-TVL router contract.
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

        // 5. Cross-verify that the pinned stablecoin contract itself emitted
        //    an exact ERC-20 `Transfer(payer, payee, amount)` for every planned leg.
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
                finalized_at: tx_block.timestamp,
            },
            chain_id,
            block_number: receipt.block_number,
            block_hash: receipt.block_hash,
            tx_hash,
            cycle_settled_log_index,
            mode,
        })
    }
}

/// Bridges [`EvmFinalityVerifier`] directly into `deccp_core::DeFmiPort` for
/// cycle settlement verification, delegating non-EVM DeFMI custody/guarantee
/// checks to the underlying `base` port.
pub struct EvmCycleSettlementPort<'a, B: DeFmiPort> {
    base: &'a B,
    verifier: &'a EvmFinalityVerifier,
    authorities: &'a AuthoritySet,
    /// Indexed by `proposal_digest` -> `(plan, tx_hash)` supplied by the caller
    /// to bind each closing cycle to its on-chain EVM settlement transaction.
    pending_settlements: BTreeMap<Digest32, (StablecoinSettlementPlan, [u8; 32])>,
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
        if self
            .pending_settlements
            .insert(plan.proposal_digest, (plan, tx_hash))
            .is_some()
        {
            return Err(EvmSettlementError::DuplicateCycleEvent);
        }
        Ok(())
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
        let (plan, tx_hash) = self
            .pending_settlements
            .get(expected_context)
            .ok_or_else(|| "no EVM stablecoin settlement registered for proposal".to_string())?;
        let verified = self
            .verifier
            .verify_plan_settlement(self.authorities, plan, *tx_hash, now)
            .map_err(|e| e.to_string())?;
        if verified.receipt != *receipt {
            return Err("supplied settlement receipt differs from finalized EVM receipt".into());
        }
        Ok(())
    }
}
