//! Deterministic construction and local client verification of settlement plans
//! and complete-offset (0-leg) settlements from a DeCCP [`NettingProposal`].

use std::collections::BTreeMap;

use deccp_core::{
    AuthoritySet, DefmiSettlementReceipt, Digest32, Identifier, NettingProposal, QuorumApproval,
    ZERO,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    abi::{compute_legs_hash, eip3009_transfer_digest, router_leg_auth_digest},
    EvmAddress, EvmSettlementError, ParticipantSettlementEndpoint, StablecoinAssetSpec,
    ZERO_ADDRESS,
};

const PLAN_DOMAIN: &[u8] = b"DEFMI:STABLECOIN-NET-SETTLEMENT:v1";
const ZERO_OFFSET_RECEIPT_DOMAIN: &[u8] = b"DEFMI:ZERO-TRANSFER-OFFSET-RECEIPT:v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StablecoinNetLeg {
    pub payer_id: Identifier,
    pub payee_id: Identifier,
    pub payer_address: EvmAddress,
    pub payee_address: EvmAddress,
    pub amount_base_units: u128,
    pub instruction_context_digest: Digest32,
}

impl StablecoinNetLeg {
    pub fn validate(&self) -> Result<(), EvmSettlementError> {
        if [
            self.payer_id,
            self.payee_id,
            self.instruction_context_digest,
        ]
        .contains(&ZERO)
            || self.payer_id == self.payee_id
            || self.payer_address == ZERO_ADDRESS
            || self.payee_address == ZERO_ADDRESS
            || self.payer_address == self.payee_address
            || self.amount_base_units == 0
        {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        Ok(())
    }
}

/// Formal settlement record when multilateral netting achieves 100% offset
/// (`proposal.legs.is_empty()`), requiring zero on-chain stablecoin transfers.
///
/// No synthetic EVM transaction or fake receipt is created; finality is
/// established directly from the PQ quorum approval over the 0-leg
/// [`NettingProposal`] and its verified PQC conservation proof digest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ZeroTransferOffsetSettlement {
    pub clearing_book_id: Identifier,
    pub cycle_id: Identifier,
    pub rail_id: Identifier,
    pub asset_spec: StablecoinAssetSpec,
    pub proposal_digest: Digest32,
    pub obligation_root: Digest32,
    pub pqc_conservation_digest: Digest32,
    pub finalized_at: u64,
    pub quorum_approval: QuorumApproval,
}

impl ZeroTransferOffsetSettlement {
    #[allow(clippy::too_many_arguments)]
    pub fn from_netting_proposal(
        clearing_book_id: Identifier,
        asset_spec: StablecoinAssetSpec,
        proposal: &NettingProposal,
        pqc_conservation_digest: Digest32,
        authorities: &AuthoritySet,
        quorum_approval: QuorumApproval,
        now: u64,
    ) -> Result<Self, EvmSettlementError> {
        if !proposal.legs.is_empty() {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        if [
            clearing_book_id,
            proposal.cycle_id,
            proposal.proposal_digest,
            proposal.obligation_root,
            pqc_conservation_digest,
        ]
        .contains(&ZERO)
            || now == 0
        {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        let rail_id = asset_spec.rail_id()?;
        authorities
            .verify(&proposal.proposal_digest, &quorum_approval, now)
            .map_err(|_| EvmSettlementError::InvalidQuorumApproval)?;
        let offset = Self {
            clearing_book_id,
            cycle_id: proposal.cycle_id,
            rail_id,
            asset_spec,
            proposal_digest: proposal.proposal_digest,
            obligation_root: proposal.obligation_root,
            pqc_conservation_digest,
            finalized_at: now,
            quorum_approval,
        };
        offset.validate(authorities, now)?;
        Ok(offset)
    }

    pub fn validate(
        &self,
        authorities: &AuthoritySet,
        now: u64,
    ) -> Result<(), EvmSettlementError> {
        if [
            self.clearing_book_id,
            self.cycle_id,
            self.rail_id,
            self.proposal_digest,
            self.obligation_root,
            self.pqc_conservation_digest,
        ]
        .contains(&ZERO)
            || self.finalized_at == 0
            || self.finalized_at > now
        {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        if self.asset_spec.rail_id()? != self.rail_id {
            return Err(EvmSettlementError::AssetMismatch);
        }
        authorities
            .verify(&self.proposal_digest, &self.quorum_approval, now)
            .map_err(|_| EvmSettlementError::InvalidQuorumApproval)
    }

    pub fn receipt(&self) -> Result<DefmiSettlementReceipt, EvmSettlementError> {
        let asset_id = self.asset_spec.asset_id()?;
        let mut h = Sha256::new();
        h.update(ZERO_OFFSET_RECEIPT_DOMAIN);
        h.update(self.clearing_book_id);
        h.update(self.cycle_id);
        h.update(asset_id);
        h.update(self.proposal_digest);
        h.update(self.obligation_root);
        h.update(self.pqc_conservation_digest);
        Ok(DefmiSettlementReceipt {
            receipt_digest: h.finalize().into(),
            context_digest: self.proposal_digest,
            finalized_at: self.finalized_at,
        })
    }
}

/// Canonical settlement outcome for a closed DeCCP cycle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum StablecoinCycleOutcome {
    OnChainTransfer(StablecoinSettlementPlan),
    CompleteOffset(ZeroTransferOffsetSettlement),
}

impl StablecoinCycleOutcome {
    #[allow(clippy::too_many_arguments)]
    pub fn from_netting_proposal(
        clearing_book_id: Identifier,
        asset_spec: StablecoinAssetSpec,
        proposal: &NettingProposal,
        pqc_conservation_digest: Digest32,
        authorities: &AuthoritySet,
        quorum_approval: QuorumApproval,
        endpoints: &BTreeMap<Identifier, ParticipantSettlementEndpoint>,
        expires_at: u64,
        now: u64,
    ) -> Result<Self, EvmSettlementError> {
        if proposal.legs.is_empty() {
            Ok(Self::CompleteOffset(
                ZeroTransferOffsetSettlement::from_netting_proposal(
                    clearing_book_id,
                    asset_spec,
                    proposal,
                    pqc_conservation_digest,
                    authorities,
                    quorum_approval,
                    now,
                )?,
            ))
        } else {
            Ok(Self::OnChainTransfer(
                StablecoinSettlementPlan::from_netting_proposal(
                    clearing_book_id,
                    asset_spec,
                    proposal,
                    pqc_conservation_digest,
                    authorities,
                    quorum_approval,
                    endpoints,
                    expires_at,
                    now,
                )?,
            ))
        }
    }
}

/// Unsigned, quorum-authenticated on-chain settlement plan exported by DeCCP.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StablecoinSettlementPlan {
    pub clearing_book_id: Identifier,
    pub cycle_id: Identifier,
    pub rail_id: Identifier,
    pub asset_spec: StablecoinAssetSpec,
    pub proposal_digest: Digest32,
    pub obligation_root: Digest32,
    pub pqc_conservation_digest: Digest32,
    pub legs: Vec<StablecoinNetLeg>,
    pub expires_at: u64,
    pub quorum_approval: QuorumApproval,
}

impl StablecoinSettlementPlan {
    #[allow(clippy::too_many_arguments)]
    pub fn from_netting_proposal(
        clearing_book_id: Identifier,
        asset_spec: StablecoinAssetSpec,
        proposal: &NettingProposal,
        pqc_conservation_digest: Digest32,
        authorities: &AuthoritySet,
        quorum_approval: QuorumApproval,
        endpoints: &BTreeMap<Identifier, ParticipantSettlementEndpoint>,
        expires_at: u64,
        now: u64,
    ) -> Result<Self, EvmSettlementError> {
        if clearing_book_id == ZERO
            || proposal.cycle_id == ZERO
            || proposal.proposal_digest == ZERO
            || proposal.obligation_root == ZERO
            || pqc_conservation_digest == ZERO
            || proposal.legs.is_empty()
            || expires_at <= now
        {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        let expected_asset_id = asset_spec.asset_id()?;
        let rail_id = asset_spec.rail_id()?;
        authorities
            .verify(&proposal.proposal_digest, &quorum_approval, now)
            .map_err(|_| EvmSettlementError::InvalidQuorumApproval)?;

        let mut legs = Vec::with_capacity(proposal.legs.len());
        for clearing_leg in &proposal.legs {
            if clearing_leg.asset_id != expected_asset_id {
                return Err(EvmSettlementError::AssetMismatch);
            }
            let payer_ep = endpoints
                .get(&clearing_leg.payer_id)
                .ok_or(EvmSettlementError::MissingEndpoint)?;
            let payee_ep = endpoints
                .get(&clearing_leg.payee_id)
                .ok_or(EvmSettlementError::MissingEndpoint)?;
            if payer_ep.participant_id != clearing_leg.payer_id
                || payee_ep.participant_id != clearing_leg.payee_id
            {
                return Err(EvmSettlementError::InvalidEndpoint);
            }
            payer_ep.verify(&rail_id, now)?;
            payee_ep.verify(&rail_id, now)?;

            let net_leg = StablecoinNetLeg {
                payer_id: clearing_leg.payer_id,
                payee_id: clearing_leg.payee_id,
                payer_address: payer_ep.evm_address,
                payee_address: payee_ep.evm_address,
                amount_base_units: clearing_leg.amount,
                instruction_context_digest: clearing_leg.instruction_context_digest,
            };
            net_leg.validate()?;
            legs.push(net_leg);
        }

        let plan = Self {
            clearing_book_id,
            cycle_id: proposal.cycle_id,
            rail_id,
            asset_spec,
            proposal_digest: proposal.proposal_digest,
            obligation_root: proposal.obligation_root,
            pqc_conservation_digest,
            legs,
            expires_at,
            quorum_approval,
        };
        plan.validate(authorities, now)?;
        Ok(plan)
    }

    pub fn validate(
        &self,
        authorities: &AuthoritySet,
        now: u64,
    ) -> Result<(), EvmSettlementError> {
        if [
            self.clearing_book_id,
            self.cycle_id,
            self.rail_id,
            self.proposal_digest,
            self.obligation_root,
            self.pqc_conservation_digest,
        ]
        .contains(&ZERO)
            || self.legs.is_empty()
            || self.expires_at == 0
        {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        if self.asset_spec.rail_id()? != self.rail_id {
            return Err(EvmSettlementError::AssetMismatch);
        }
        for leg in &self.legs {
            leg.validate()?;
        }
        authorities
            .verify(&self.proposal_digest, &self.quorum_approval, now)
            .map_err(|_| EvmSettlementError::InvalidQuorumApproval)
    }

    pub fn legs_hash(&self) -> [u8; 32] {
        compute_legs_hash(&self.legs)
    }

    pub fn plan_digest(&self) -> Result<Digest32, EvmSettlementError> {
        let encoded =
            serde_json::to_vec(self).map_err(|_| EvmSettlementError::InvalidSettlementPlan)?;
        let mut h = Sha256::new();
        h.update(PLAN_DOMAIN);
        h.update((encoded.len() as u64).to_be_bytes());
        h.update(encoded);
        Ok(h.finalize().into())
    }

    /// EIP-3009 `TransferWithAuthorization` signing digest for `legs[index]`.
    ///
    /// Enforces Circle `EIP3009.sol`'s strict open interval `(validAfter, validBefore)`
    /// by requiring `valid_before >= valid_after + 2` (at least one executable
    /// integer second) and `valid_before <= self.expires_at`.
    pub fn eip3009_leg_digest(
        &self,
        leg_index: usize,
        valid_after: u64,
        valid_before: u64,
    ) -> Result<[u8; 32], EvmSettlementError> {
        let leg = self
            .legs
            .get(leg_index)
            .ok_or(EvmSettlementError::InvalidSettlementPlan)?;
        if valid_before > self.expires_at {
            return Err(EvmSettlementError::CycleExpired);
        }
        if valid_before < valid_after.saturating_add(2) {
            return Err(EvmSettlementError::InvalidTimeWindow);
        }
        Ok(eip3009_transfer_digest(
            &self.asset_spec.eip712_token_name,
            &self.asset_spec.eip712_token_version,
            self.asset_spec.chain_id,
            self.asset_spec.token_address,
            leg,
            valid_after,
            valid_before,
        ))
    }

    /// EIP-712 `RouterLegAuth` signing digest for `legs[index]` (Mode 2).
    pub fn router_leg_auth_digest(&self, leg_index: usize) -> Result<[u8; 32], EvmSettlementError> {
        let leg = self
            .legs
            .get(leg_index)
            .ok_or(EvmSettlementError::InvalidSettlementPlan)?;
        Ok(router_leg_auth_digest(
            self.asset_spec.chain_id,
            self.asset_spec.router_address,
            self.cycle_id,
            self.proposal_digest,
            self.obligation_root,
            self.asset_spec.token_address,
            leg,
            self.expires_at,
        ))
    }
}
