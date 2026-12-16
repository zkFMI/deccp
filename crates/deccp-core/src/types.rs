use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    digest_fields, margin_approval_digest, open_cycle_approval_digest, AuthoritySet, DeCcpError,
    Digest32, Identifier, ZERO,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantStatus {
    Active,
    Suspended,
    Defaulted,
    Exited,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EligibilityAttestation {
    pub provider_id: Identifier,
    pub subject_line_id: Digest32,
    pub policy_digest: Digest32,
    pub evidence_digest: Digest32,
    pub valid_until: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAdmission {
    pub provider_id: Identifier,
    pub subject_line_id: Digest32,
    pub policy_digest: Digest32,
    pub evidence_digest: Digest32,
    pub valid_until: u64,
}

pub trait EligibilityPort {
    fn verify(
        &self,
        evidence: &EligibilityAttestation,
        now: u64,
    ) -> Result<VerifiedAdmission, String>;
}

/// Boundary to zkPI or another authenticated settlement-instruction source.
/// The implementation must verify that the digest names a valid instruction
/// whose parties, asset, amount, and lifecycle permit clearing admission.
pub trait InstructionPort {
    fn verify_obligation(&self, obligation: &ClearingObligation, now: u64) -> Result<(), String>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DefmiSettlementReceipt {
    pub receipt_digest: Digest32,
    pub context_digest: Digest32,
    pub finalized_at: u64,
}

/// Explicit boundary to authoritative DeFMI state. Implementations must query
/// or verify the target deployment; a non-zero identifier is not evidence that
/// collateral or guarantee value was actually locked or settled.
pub trait DeFmiPort {
    fn verify_ccp_capital(
        &self,
        capitalization: &CcpCapitalization,
        now: u64,
    ) -> Result<(), String>;

    fn verify_default_fund(&self, admission: &ParticipantAdmission, now: u64)
        -> Result<(), String>;

    fn verify_collateral_lock(&self, lot: &CollateralLot, now: u64) -> Result<(), String>;

    fn verify_guarantee_facility(
        &self,
        facility: &GuaranteeFacility,
        now: u64,
    ) -> Result<(), String>;

    fn verify_guarantee_hold(
        &self,
        reservation: &GuaranteeReservation,
        now: u64,
    ) -> Result<(), String>;

    fn verify_confidential_guarantee_facility(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        now: u64,
    ) -> Result<(), String>;

    fn verify_confidential_guarantee_hold(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        reservation: &ConfidentialGuaranteeReservation,
        now: u64,
    ) -> Result<(), String>;

    fn verify_confidential_guarantee_release(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        hold: &ConfidentialGuaranteeHold,
        request: &ConfidentialGuaranteeReleaseRequest,
        now: u64,
    ) -> Result<(), String>;

    fn verify_confidential_guarantee_claim(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        hold: &ConfidentialGuaranteeHold,
        request: &ConfidentialGuaranteeClaimRequest,
        now: u64,
    ) -> Result<(), String>;

    fn verify_guarantee_release(
        &self,
        expected_context: &Digest32,
        receipt: &DefmiSettlementReceipt,
        now: u64,
    ) -> Result<(), String>;

    fn verify_settlement(
        &self,
        expected_context: &Digest32,
        receipt: &DefmiSettlementReceipt,
        now: u64,
    ) -> Result<(), String>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParticipantAdmission {
    pub operation_id: Identifier,
    pub participant_id: Identifier,
    pub settlement_participant_id: Identifier,
    pub eligibility: EligibilityAttestation,
    pub default_fund_contribution: u128,
    pub default_fund_defmi_lock_id: Identifier,
    pub default_fund_proof_digest: Digest32,
    pub admitted_at: u64,
}

impl ParticipantAdmission {
    pub fn statement_digest(&self) -> Result<Digest32, DeCcpError> {
        if [
            self.operation_id,
            self.participant_id,
            self.settlement_participant_id,
            self.eligibility.provider_id,
            self.eligibility.subject_line_id,
            self.eligibility.policy_digest,
            self.eligibility.evidence_digest,
            self.default_fund_defmi_lock_id,
            self.default_fund_proof_digest,
        ]
        .contains(&ZERO)
            || self.default_fund_contribution == 0
            || self.admitted_at == 0
            || self.eligibility.valid_until < self.admitted_at
        {
            return Err(DeCcpError::InvalidParticipant);
        }
        Ok(digest_fields(
            b"DECCP:PARTICIPANT-ADMISSION:v1",
            &[
                &self.operation_id,
                &self.participant_id,
                &self.settlement_participant_id,
                &self.eligibility.provider_id,
                &self.eligibility.subject_line_id,
                &self.eligibility.policy_digest,
                &self.eligibility.evidence_digest,
                &self.eligibility.valid_until.to_be_bytes(),
                &self.default_fund_contribution.to_be_bytes(),
                &self.default_fund_defmi_lock_id,
                &self.default_fund_proof_digest,
                &self.admitted_at.to_be_bytes(),
            ],
        ))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Participant {
    pub participant_id: Identifier,
    pub settlement_participant_id: Identifier,
    pub eligibility: EligibilityAttestation,
    pub default_fund_remaining: u128,
    pub default_fund_defmi_lock_id: Identifier,
    pub default_fund_proof_digest: Digest32,
    pub status: ParticipantStatus,
    pub admitted_at: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CollateralStatus {
    Available,
    Released,
    Seized,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollateralLot {
    pub operation_id: Identifier,
    pub lot_id: Identifier,
    pub owner_id: Identifier,
    pub asset_id: Identifier,
    pub defmi_lock_id: Identifier,
    pub market_value: u128,
    pub haircut_basis_points: u16,
    pub valuation_policy_digest: Digest32,
    pub valuation_proof_digest: Digest32,
    pub valid_until: u64,
    pub status: CollateralStatus,
}

impl CollateralLot {
    pub fn eligible_value(&self) -> Result<u128, DeCcpError> {
        if self.haircut_basis_points >= 10_000 {
            return Err(DeCcpError::InvalidCollateral);
        }
        self.market_value
            .checked_mul((10_000 - self.haircut_basis_points) as u128)
            .and_then(|value| value.checked_div(10_000))
            .ok_or(DeCcpError::ArithmeticOverflow)
    }

    pub(crate) fn validate(&self) -> Result<(), DeCcpError> {
        if [
            self.operation_id,
            self.lot_id,
            self.owner_id,
            self.asset_id,
            self.defmi_lock_id,
            self.valuation_policy_digest,
            self.valuation_proof_digest,
        ]
        .contains(&ZERO)
            || self.market_value == 0
            || self.valid_until == 0
            || self.status != CollateralStatus::Available
        {
            return Err(DeCcpError::InvalidCollateral);
        }
        self.eligible_value()?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarginAccount {
    pub initial_margin: u128,
    pub variation_margin: u128,
    pub encumbered_collateral: u128,
    pub sequence: u64,
}

impl MarginAccount {
    pub fn required(&self) -> Result<u128, DeCcpError> {
        self.initial_margin
            .checked_add(self.variation_margin)
            .ok_or(DeCcpError::ArithmeticOverflow)
    }

    /// Unified margin consumption helper shared by collateral seizure and default
    /// waterfall settlement so `initial_margin + variation_margin == encumbered_collateral`
    /// always holds.
    pub(crate) fn consume_encumbrance(&mut self, amount: u128) -> Result<(), DeCcpError> {
        self.encumbered_collateral = self
            .encumbered_collateral
            .checked_sub(amount)
            .ok_or(DeCcpError::InvalidState)?;
        if self.initial_margin > self.encumbered_collateral {
            self.initial_margin = self.encumbered_collateral;
        }
        self.variation_margin = self
            .encumbered_collateral
            .saturating_sub(self.initial_margin);
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarginUpdate {
    pub operation_id: Identifier,
    pub participant_id: Identifier,
    pub initial_margin: u128,
    pub variation_margin: u128,
    pub expected_sequence: u64,
}

impl MarginUpdate {
    pub fn statement_digest(&self) -> Digest32 {
        margin_approval_digest(
            &self.operation_id,
            &self.participant_id,
            self.initial_margin,
            self.variation_margin,
            self.expected_sequence,
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NettingMode {
    GrossGross,
    GrossNet,
    NetNet,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CycleStatus {
    Open,
    Closed,
    Settled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenCycleRequest {
    pub operation_id: Identifier,
    pub cycle_id: Identifier,
    pub mode: NettingMode,
    pub settlement_asset_id: Identifier,
    pub policy_digest: Digest32,
    pub opened_at: u64,
    pub valid_until: u64,
}

impl OpenCycleRequest {
    pub fn statement_digest(&self) -> Digest32 {
        open_cycle_approval_digest(
            &self.operation_id,
            &self.cycle_id,
            self.mode,
            &self.settlement_asset_id,
            &self.policy_digest,
            self.opened_at,
            self.valid_until,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearingObligation {
    pub operation_id: Identifier,
    pub obligation_id: Identifier,
    pub cycle_id: Identifier,
    pub payer_id: Identifier,
    pub payee_id: Identifier,
    pub asset_id: Identifier,
    pub amount: u128,
    pub risk_value: u128,
    pub zkpi_digest: Digest32,
}

impl ClearingObligation {
    pub(crate) fn validate(&self) -> Result<(), DeCcpError> {
        if [
            self.operation_id,
            self.obligation_id,
            self.cycle_id,
            self.payer_id,
            self.payee_id,
            self.asset_id,
            self.zkpi_digest,
        ]
        .contains(&ZERO)
            || self.payer_id == self.payee_id
            || self.amount == 0
            || self.risk_value == 0
        {
            return Err(DeCcpError::InvalidObligation);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearingLeg {
    pub payer_id: Identifier,
    pub payee_id: Identifier,
    pub asset_id: Identifier,
    pub amount: u128,
    /// Exact public context a zkPI builder must bind.
    pub instruction_context_digest: Digest32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NettingProposal {
    pub cycle_id: Identifier,
    pub mode: NettingMode,
    pub obligation_root: Digest32,
    pub legs: Vec<ClearingLeg>,
    pub risk_debits: BTreeMap<String, u128>,
    pub proposal_digest: Digest32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NettingCycle {
    pub cycle_id: Identifier,
    pub mode: NettingMode,
    pub settlement_asset_id: Identifier,
    pub policy_digest: Digest32,
    pub status: CycleStatus,
    pub opened_at: u64,
    pub obligations: Vec<Identifier>,
    pub closed_proposal: Option<NettingProposal>,
    pub defmi_settlement_receipt: Option<Digest32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuaranteeFacilityStatus {
    Active,
    Suspended,
    Exhausted,
    Closed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuaranteeHoldStatus {
    Reserved,
    Bound,
    Consumed,
    Released,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeFacility {
    pub facility_id: Identifier,
    pub guarantor_id: Identifier,
    pub beneficiary_subject_line_id: Digest32,
    pub settlement_asset_id: Identifier,
    pub capacity: u128,
    pub reserved: u128,
    pub consumed: u128,
    pub defmi_facility_id: Identifier,
    pub policy_digest: Digest32,
    pub valid_until: u64,
    pub sequence: u64,
    pub status: GuaranteeFacilityStatus,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeReservation {
    pub operation_id: Identifier,
    pub hold_id: Identifier,
    pub facility_id: Identifier,
    pub purpose_digest: Digest32,
    pub amount: u128,
    pub defmi_hold_id: Identifier,
    pub relation_proof_digest: Digest32,
    pub expected_facility_sequence: u64,
    pub valid_until: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeHold {
    pub hold_id: Identifier,
    pub facility_id: Identifier,
    pub purpose_digest: Digest32,
    pub amount: u128,
    pub defmi_hold_id: Identifier,
    pub relation_proof_digest: Digest32,
    pub valid_until: u64,
    pub status: GuaranteeHoldStatus,
    pub bound_exposure_id: Option<Identifier>,
    pub defmi_settlement_receipt: Option<Digest32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeClaimRequest {
    pub operation_id: Identifier,
    pub hold_id: Identifier,
    pub exposure_id: Identifier,
    pub default_event_digest: Digest32,
    pub receipt: DefmiSettlementReceipt,
}

/// A guarantee facility whose monetary capacity and aggregate usage remain
/// committed in DeFMI. DeCCP serializes changes with both a public sequence and
/// a commitment-state compare-and-swap; it never needs the hidden amount.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfidentialGuaranteeFacility {
    pub facility_id: Identifier,
    pub guarantor_id: Identifier,
    pub beneficiary_subject_line_id: Digest32,
    pub settlement_asset_id: Identifier,
    pub capacity_commitment: Digest32,
    pub latest_facility_state_digest: Digest32,
    pub defmi_facility_id: Identifier,
    pub policy_digest: Digest32,
    pub valid_until: u64,
    pub sequence: u64,
    pub status: GuaranteeFacilityStatus,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfidentialGuaranteeReservation {
    pub operation_id: Identifier,
    pub hold_id: Identifier,
    pub facility_id: Identifier,
    pub purpose_digest: Digest32,
    pub coverage_commitment: Digest32,
    pub defmi_hold_id: Identifier,
    /// Proof that the hidden hold amount is positive, is the amount committed
    /// by `coverage_commitment`, and leaves the facility within capacity.
    pub relation_proof_digest: Digest32,
    pub expected_facility_state_digest: Digest32,
    pub after_facility_state_digest: Digest32,
    pub expected_facility_sequence: u64,
    pub valid_until: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfidentialGuaranteeHold {
    pub hold_id: Identifier,
    pub facility_id: Identifier,
    pub purpose_digest: Digest32,
    pub coverage_commitment: Digest32,
    pub defmi_hold_id: Identifier,
    pub relation_proof_digest: Digest32,
    pub reserved_state_digest: Digest32,
    pub valid_until: u64,
    pub status: GuaranteeHoldStatus,
    pub bound_exposure_id: Option<Identifier>,
    pub defmi_settlement_receipt: Option<Digest32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfidentialGuaranteeReleaseRequest {
    pub operation_id: Identifier,
    pub hold_id: Identifier,
    pub expected_facility_state_digest: Digest32,
    pub after_facility_state_digest: Digest32,
    pub expected_facility_sequence: u64,
    pub transition_proof_digest: Digest32,
    pub receipt: DefmiSettlementReceipt,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfidentialGuaranteeClaimRequest {
    pub operation_id: Identifier,
    pub hold_id: Identifier,
    pub exposure_id: Identifier,
    pub default_event_digest: Digest32,
    pub expected_facility_state_digest: Digest32,
    pub after_facility_state_digest: Digest32,
    pub expected_facility_sequence: u64,
    pub transition_proof_digest: Digest32,
    pub receipt: DefmiSettlementReceipt,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DefaultEvidence {
    pub event_id: Identifier,
    pub source_id: Identifier,
    pub participant_id: Identifier,
    pub event_digest: Digest32,
    pub observed_at: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultSourceKind {
    DefaulterMargin,
    DefaulterFund,
    MutualizedFund,
    CcpCapital,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WaterfallDraw {
    pub source_kind: DefaultSourceKind,
    pub participant_id: Option<Identifier>,
    pub amount: u128,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DefaultResolution {
    pub case_id: Identifier,
    pub participant_id: Identifier,
    pub shortfall: u128,
    pub draws: Vec<WaterfallDraw>,
    pub settlement_context_digest: Digest32,
    pub resolution_digest: Digest32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DefaultCase {
    pub case_id: Identifier,
    pub evidence: DefaultEvidence,
    pub declared_at: u64,
    pub resolution: Option<DefaultResolution>,
    pub defmi_settlement_receipt: Option<Digest32>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CcpCapitalization {
    pub amount: u128,
    pub defmi_lock_id: Identifier,
    pub proof_digest: Digest32,
    pub valid_until: u64,
}

/// Persisted form of [`ClearingBook`]. It is plain data; only
/// [`ClearingBook::restore`] turns it back into a book, and that requires a
/// quorum approval of the snapshot digest by a trusted authority set plus a
/// full invariant check.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearingSnapshot {
    pub authorities: AuthoritySet,
    pub participants: BTreeMap<String, Participant>,
    pub collateral: BTreeMap<String, CollateralLot>,
    pub margins: BTreeMap<String, MarginAccount>,
    pub cycles: BTreeMap<String, NettingCycle>,
    pub obligations: BTreeMap<String, ClearingObligation>,
    pub guarantee_facilities: BTreeMap<String, GuaranteeFacility>,
    pub guarantee_holds: BTreeMap<String, GuaranteeHold>,
    pub confidential_guarantee_facilities: BTreeMap<String, ConfidentialGuaranteeFacility>,
    pub confidential_guarantee_holds: BTreeMap<String, ConfidentialGuaranteeHold>,
    pub defaults: BTreeMap<String, DefaultCase>,
    pub ccp_capital_remaining: u128,
    pub ccp_capital_defmi_lock_id: Identifier,
    pub ccp_capital_proof_digest: Digest32,
    pub ccp_capital_valid_until: u64,
    pub used_operations: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_crypto_policy: Option<zkfmi_crypto::mode::DeploymentCryptoPolicy>,
}

impl ClearingSnapshot {
    /// Digest over the canonical JSON encoding (all maps are ordered).
    pub fn digest(&self) -> Result<Digest32, DeCcpError> {
        let encoded = serde_json::to_vec(self).map_err(|_| DeCcpError::InvalidState)?;
        let mut hash = Sha256::new();
        hash.update(b"DECCP:SNAPSHOT:v1");
        hash.update((encoded.len() as u64).to_be_bytes());
        hash.update(encoded);
        Ok(hash.finalize().into())
    }
}
