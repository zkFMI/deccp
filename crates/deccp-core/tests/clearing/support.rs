use deccp_core::{
    confidential_guarantee_claim_context, confidential_guarantee_release_context, AuthorityMember,
    AuthoritySet, CcpCapitalization, ClearingBook, ClearingObligation, CollateralLot,
    CollateralStatus, ConfidentialGuaranteeClaimRequest, ConfidentialGuaranteeFacility,
    ConfidentialGuaranteeHold, ConfidentialGuaranteeReleaseRequest,
    ConfidentialGuaranteeReservation, DeFmiPort, DefmiSettlementReceipt, EligibilityAttestation,
    EligibilityPort, GuaranteeFacility, GuaranteeReservation, InstructionPort,
    ParticipantAdmission, QuorumApproval, VerifiedAdmission,
};
use zkfmi_crypto::hybrid::signature::HybridSigner;

pub(super) fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

pub(super) struct Fixture {
    pub(super) authorities: AuthoritySet,
    pub(super) keys: Vec<([u8; 32], HybridSigner)>,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let keys: Vec<_> = (1..=3)
            .map(|index| (id(index), HybridSigner::generate().unwrap()))
            .collect();
        let authorities = AuthoritySet {
            epoch: 1,
            threshold: 2,
            members: keys
                .iter()
                .map(|(member_id, key)| authority_member(*member_id, key))
                .collect(),
        };
        Self { authorities, keys }
    }

    pub(super) fn approval(&self, statement: [u8; 32]) -> QuorumApproval {
        QuorumApproval::sign(
            &self.authorities,
            statement,
            &[
                (self.keys[0].0, &self.keys[0].1),
                (self.keys[1].0, &self.keys[1].1),
            ],
        )
        .expect("hybrid quorum")
    }
}

pub(super) struct Eligibility;

pub(super) struct Instructions;
pub(super) struct RejectInstructions;

impl InstructionPort for Instructions {
    fn verify_obligation(&self, obligation: &ClearingObligation, _now: u64) -> Result<(), String> {
        (obligation.zkpi_digest != [0; 32])
            .then_some(())
            .ok_or_else(|| "zkPI was not verified".into())
    }
}

impl InstructionPort for RejectInstructions {
    fn verify_obligation(&self, _obligation: &ClearingObligation, _now: u64) -> Result<(), String> {
        Err("zkPI proof rejected".into())
    }
}

impl EligibilityPort for Eligibility {
    fn verify(
        &self,
        evidence: &EligibilityAttestation,
        now: u64,
    ) -> Result<VerifiedAdmission, String> {
        if evidence.valid_until < now {
            return Err("expired".into());
        }
        Ok(VerifiedAdmission {
            provider_id: evidence.provider_id,
            subject_line_id: evidence.subject_line_id,
            policy_digest: evidence.policy_digest,
            evidence_digest: evidence.evidence_digest,
            valid_until: evidence.valid_until,
        })
    }
}

pub(super) struct Defmi;

impl DeFmiPort for Defmi {
    fn verify_ccp_capital(
        &self,
        capitalization: &CcpCapitalization,
        now: u64,
    ) -> Result<(), String> {
        (capitalization.valid_until >= now)
            .then_some(())
            .ok_or_else(|| "expired CCP capital".into())
    }

    fn verify_default_fund(
        &self,
        admission: &ParticipantAdmission,
        _now: u64,
    ) -> Result<(), String> {
        (admission.default_fund_contribution > 0)
            .then_some(())
            .ok_or_else(|| "empty default fund".into())
    }

    fn verify_collateral_lock(&self, lot: &CollateralLot, now: u64) -> Result<(), String> {
        (lot.valid_until >= now)
            .then_some(())
            .ok_or_else(|| "expired collateral lock".into())
    }

    fn verify_guarantee_facility(
        &self,
        facility: &GuaranteeFacility,
        now: u64,
    ) -> Result<(), String> {
        (facility.valid_until >= now)
            .then_some(())
            .ok_or_else(|| "expired facility".into())
    }

    fn verify_guarantee_hold(
        &self,
        reservation: &GuaranteeReservation,
        now: u64,
    ) -> Result<(), String> {
        (reservation.valid_until >= now)
            .then_some(())
            .ok_or_else(|| "expired hold".into())
    }

    fn verify_confidential_guarantee_facility(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        now: u64,
    ) -> Result<(), String> {
        (facility.valid_until >= now && facility.latest_facility_state_digest != [0; 32])
            .then_some(())
            .ok_or_else(|| "invalid confidential facility".into())
    }

    fn verify_confidential_guarantee_hold(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        reservation: &ConfidentialGuaranteeReservation,
        now: u64,
    ) -> Result<(), String> {
        (reservation.valid_until >= now
            && reservation.expected_facility_state_digest == facility.latest_facility_state_digest
            && reservation.after_facility_state_digest
                != reservation.expected_facility_state_digest)
            .then_some(())
            .ok_or_else(|| "invalid confidential hold transition".into())
    }

    fn verify_confidential_guarantee_release(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        hold: &ConfidentialGuaranteeHold,
        request: &ConfidentialGuaranteeReleaseRequest,
        now: u64,
    ) -> Result<(), String> {
        (hold.facility_id == facility.facility_id
            && request.expected_facility_state_digest == facility.latest_facility_state_digest
            && request.receipt.context_digest == confidential_guarantee_release_context(request)
            && request.receipt.finalized_at <= now)
            .then_some(())
            .ok_or_else(|| "invalid confidential release transition".into())
    }

    fn verify_confidential_guarantee_claim(
        &self,
        facility: &ConfidentialGuaranteeFacility,
        hold: &ConfidentialGuaranteeHold,
        request: &ConfidentialGuaranteeClaimRequest,
        now: u64,
    ) -> Result<(), String> {
        (hold.facility_id == facility.facility_id
            && request.expected_facility_state_digest == facility.latest_facility_state_digest
            && request.receipt.context_digest == confidential_guarantee_claim_context(request)
            && request.receipt.finalized_at <= now)
            .then_some(())
            .ok_or_else(|| "invalid confidential claim transition".into())
    }

    fn verify_guarantee_release(
        &self,
        expected_context: &[u8; 32],
        receipt: &DefmiSettlementReceipt,
        now: u64,
    ) -> Result<(), String> {
        (&receipt.context_digest == expected_context && receipt.finalized_at <= now)
            .then_some(())
            .ok_or_else(|| "wrong release".into())
    }

    fn verify_settlement(
        &self,
        expected_context: &[u8; 32],
        receipt: &DefmiSettlementReceipt,
        now: u64,
    ) -> Result<(), String> {
        (&receipt.context_digest == expected_context && receipt.finalized_at <= now)
            .then_some(())
            .ok_or_else(|| "wrong or non-final receipt".into())
    }
}

pub(super) fn admission(
    operation: u8,
    participant: u8,
    subject: u8,
    fund: u128,
) -> ParticipantAdmission {
    ParticipantAdmission {
        operation_id: id(operation),
        participant_id: id(participant),
        settlement_participant_id: id(participant + 40),
        eligibility: EligibilityAttestation {
            provider_id: id(90),
            subject_line_id: id(subject),
            policy_digest: id(91),
            evidence_digest: id(operation + 1),
            valid_until: 1_000,
        },
        default_fund_contribution: fund,
        default_fund_defmi_lock_id: id(operation + 20),
        default_fund_proof_digest: id(operation + 30),
        admitted_at: 100,
    }
}

pub(super) fn admit(book: &mut ClearingBook, fixture: &Fixture, request: ParticipantAdmission) {
    let approval = fixture.approval(request.statement_digest().unwrap());
    book.admit_participant(request, &Eligibility, &approval, &Defmi, 100)
        .unwrap();
}

pub(super) fn new_book(fixture: &Fixture, capital: u128) -> ClearingBook {
    ClearingBook::new(
        fixture.authorities.clone(),
        CcpCapitalization {
            amount: capital,
            defmi_lock_id: id(80),
            proof_digest: id(81),
            valid_until: 1_000,
        },
        &Defmi,
        100,
    )
    .unwrap()
}

pub(super) fn collateral(operation: u8, lot: u8, owner: u8, value: u128) -> CollateralLot {
    CollateralLot {
        operation_id: id(operation),
        lot_id: id(lot),
        owner_id: id(owner),
        asset_id: id(70),
        defmi_lock_id: id(lot + 20),
        market_value: value,
        haircut_basis_points: 0,
        valuation_policy_digest: id(71),
        valuation_proof_digest: id(lot + 30),
        valid_until: 900,
        status: CollateralStatus::Available,
    }
}

pub(super) fn authority_member(
    member_id: [u8; 32],
    signer: &zkfmi_crypto::hybrid::signature::HybridSigner,
) -> AuthorityMember {
    use zkfmi_crypto::{
        key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
        traits::Signer as _,
    };
    AuthorityMember {
        member_id,
        key: KeyRecord {
            participant_id: ParticipantId::new(format!("fixture-ccp-{}", member_id[0])).unwrap(),
            key_id: KeyId::new(format!("fixture-ccp-{}-generation-1", member_id[0])).unwrap(),
            suite: signer.suite(),
            key_version: 1,
            purpose: KeyPurpose::Governance,
            public_key: signer.public_key(),
            not_before: 1,
            not_after: 10_000,
            revoked_at: None,
            rotation_proof: None,
            dekyx_binding: None,
        },
    }
}
