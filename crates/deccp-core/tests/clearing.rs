use deccp_core::{
    confidential_guarantee_claim_context, confidential_guarantee_facility_approval_digest,
    confidential_guarantee_release_context, default_declaration_approval_digest,
    guarantee_claim_context, guarantee_facility_approval_digest, guarantee_release_context,
    margin_approval_digest, open_cycle_approval_digest, AuthorityMember, AuthoritySet,
    CcpCapitalization, ClearingBook, ClearingObligation, CollateralLot, CollateralStatus,
    ConfidentialGuaranteeClaimRequest, ConfidentialGuaranteeFacility, ConfidentialGuaranteeHold,
    ConfidentialGuaranteeReleaseRequest, ConfidentialGuaranteeReservation, DeCcpError, DeFmiPort,
    DefaultEvidence, DefaultSourceKind, DefmiSettlementReceipt, EligibilityAttestation,
    EligibilityPort, GuaranteeClaimRequest, GuaranteeFacility, GuaranteeFacilityStatus,
    GuaranteeHoldStatus, GuaranteeReservation, InstructionPort, MarginUpdate, NettingMode,
    OpenCycleRequest, ParticipantAdmission, QuorumApproval, VerifiedAdmission,
};
use zkfmi_crypto::hybrid::signature::HybridSigner;

fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

struct Fixture {
    authorities: AuthoritySet,
    keys: Vec<([u8; 32], HybridSigner)>,
}

impl Fixture {
    fn new() -> Self {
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

    fn approval(&self, statement: [u8; 32]) -> QuorumApproval {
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

struct Eligibility;

struct Instructions;
struct RejectInstructions;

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

struct Defmi;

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

fn admission(operation: u8, participant: u8, subject: u8, fund: u128) -> ParticipantAdmission {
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

fn admit(book: &mut ClearingBook, fixture: &Fixture, request: ParticipantAdmission) {
    let approval = fixture.approval(request.statement_digest().unwrap());
    book.admit_participant(request, &Eligibility, &approval, &Defmi, 100)
        .unwrap();
}

#[test]
fn admission_uses_consensus_time_and_rejects_future_expired_or_replayed_requests() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    let request = admission(10, 20, 30, 40);
    let approval = fixture.approval(request.statement_digest().unwrap());

    book.admit_participant(request.clone(), &Eligibility, &approval, &Defmi, 101)
        .unwrap();
    assert_eq!(
        book.participant(&request.participant_id)
            .unwrap()
            .admitted_at,
        101
    );
    let after = book.snapshot();
    assert_eq!(
        book.admit_participant(request, &Eligibility, &approval, &Defmi, 102),
        Err(DeCcpError::ReplayOrStaleOperation)
    );
    assert_eq!(book.snapshot(), after);

    let mut book = new_book(&fixture, 100);
    let mut future = admission(11, 21, 31, 40);
    future.admitted_at = 101;
    let approval = fixture.approval(future.statement_digest().unwrap());
    let before = book.snapshot();
    assert_eq!(
        book.admit_participant(future, &Eligibility, &approval, &Defmi, 100),
        Err(DeCcpError::ReplayOrStaleOperation)
    );
    assert_eq!(book.snapshot(), before);

    let mut expired = admission(12, 22, 32, 40);
    expired.eligibility.valid_until = 100;
    let approval = fixture.approval(expired.statement_digest().unwrap());
    assert_eq!(
        book.admit_participant(expired, &Eligibility, &approval, &Defmi, 101),
        Err(DeCcpError::ReplayOrStaleOperation)
    );
    assert_eq!(book.snapshot(), before);
}

#[test]
fn cycle_opens_at_consensus_time_and_rejects_future_lapsed_or_replayed_requests() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    let request = OpenCycleRequest {
        operation_id: id(18),
        cycle_id: id(50),
        mode: NettingMode::NetNet,
        settlement_asset_id: id(70),
        policy_digest: id(72),
        opened_at: 100,
        valid_until: 110,
    };
    let approval = fixture.approval(request.statement_digest());

    book.open_cycle(request.clone(), &approval, 101).unwrap();
    assert_eq!(book.cycle(&request.cycle_id).unwrap().opened_at, 101);
    let after = book.snapshot();
    assert_eq!(
        book.open_cycle(request.clone(), &approval, 102),
        Err(DeCcpError::InvalidCycle)
    );
    assert_eq!(book.snapshot(), after);

    let mut book = new_book(&fixture, 100);
    let future = OpenCycleRequest {
        opened_at: 101,
        ..request
    };
    let approval = fixture.approval(future.statement_digest());
    let before = book.snapshot();
    assert_eq!(
        book.open_cycle(future, &approval, 100),
        Err(DeCcpError::InvalidCycle)
    );
    assert_eq!(book.snapshot(), before);

    // The approval lapses, and the lapse it names cannot be moved.
    let approval = fixture.approval(request.statement_digest());
    assert_eq!(
        book.open_cycle(request.clone(), &approval, 111),
        Err(DeCcpError::InvalidCycle)
    );
    let extended = OpenCycleRequest {
        valid_until: 120,
        ..request.clone()
    };
    assert_eq!(
        book.open_cycle(extended, &approval, 111),
        Err(DeCcpError::InvalidQuorumApproval)
    );
    assert_eq!(book.snapshot(), before);
    book.open_cycle(request.clone(), &approval, 110).unwrap();
    assert_eq!(book.cycle(&request.cycle_id).unwrap().opened_at, 110);
}

fn new_book(fixture: &Fixture, capital: u128) -> ClearingBook {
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

fn collateral(operation: u8, lot: u8, owner: u8, value: u128) -> CollateralLot {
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

#[test]
fn netting_is_conserving_quorum_approved_and_margin_bounded() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    admit(&mut book, &fixture, admission(12, 21, 31, 50));
    book.post_collateral(collateral(14, 40, 20, 200), &Defmi, 100)
        .unwrap();
    book.post_collateral(collateral(15, 41, 21, 200), &Defmi, 100)
        .unwrap();
    for (operation, participant) in [(16, 20), (17, 21)] {
        let statement = margin_approval_digest(&id(operation), &id(participant), 150, 0, 0);
        book.set_margin(
            MarginUpdate {
                operation_id: id(operation),
                participant_id: id(participant),
                initial_margin: 150,
                variation_margin: 0,
                expected_sequence: 0,
            },
            &fixture.approval(statement),
            100,
        )
        .unwrap();
    }
    let open_statement = open_cycle_approval_digest(
        &id(18),
        &id(50),
        NettingMode::NetNet,
        &id(70),
        &id(72),
        100,
        200,
    );
    book.open_cycle(
        OpenCycleRequest {
            operation_id: id(18),
            cycle_id: id(50),
            mode: NettingMode::NetNet,
            settlement_asset_id: id(70),
            policy_digest: id(72),
            opened_at: 100,
            valid_until: 200,
        },
        &fixture.approval(open_statement),
        100,
    )
    .unwrap();
    let first_obligation = ClearingObligation {
        operation_id: id(19),
        obligation_id: id(51),
        cycle_id: id(50),
        payer_id: id(20),
        payee_id: id(21),
        asset_id: id(70),
        amount: 100,
        risk_value: 100,
        zkpi_digest: id(73),
    };
    assert_eq!(
        book.submit_obligation(first_obligation.clone(), &RejectInstructions, 100),
        Err(DeCcpError::InstructionRejected(
            "zkPI proof rejected".into()
        ))
    );
    book.submit_obligation(first_obligation, &Instructions, 100)
        .unwrap();
    book.submit_obligation(
        ClearingObligation {
            operation_id: id(22),
            obligation_id: id(52),
            cycle_id: id(50),
            payer_id: id(21),
            payee_id: id(20),
            asset_id: id(70),
            amount: 30,
            risk_value: 30,
            zkpi_digest: id(74),
        },
        &Instructions,
        100,
    )
    .unwrap();
    let proposal = book.prepare_close(&id(50)).unwrap();
    assert_eq!(proposal.legs.len(), 1);
    assert_eq!(proposal.legs[0].payer_id, id(20));
    assert_eq!(proposal.legs[0].payee_id, id(21));
    assert_eq!(proposal.legs[0].amount, 70);
    assert_eq!(
        proposal.risk_debits.values().copied().collect::<Vec<_>>(),
        vec![70]
    );
    let approval = fixture.approval(proposal.proposal_digest);
    book.commit_close(proposal.clone(), &approval, 120).unwrap();
    book.record_cycle_settlement(
        &id(50),
        proposal.proposal_digest,
        DefmiSettlementReceipt {
            receipt_digest: id(75),
            context_digest: proposal.proposal_digest,
            finalized_at: 110,
        },
        &Defmi,
        110,
    )
    .unwrap();
}

#[test]
fn margin_backs_a_closed_cycle_until_it_settles() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    admit(&mut book, &fixture, admission(12, 21, 31, 50));
    book.post_collateral(collateral(14, 40, 20, 100), &Defmi, 100)
        .unwrap();
    let statement = margin_approval_digest(&id(16), &id(20), 100, 0, 0);
    book.set_margin(
        MarginUpdate {
            operation_id: id(16),
            participant_id: id(20),
            initial_margin: 100,
            variation_margin: 0,
            expected_sequence: 0,
        },
        &fixture.approval(statement),
        100,
    )
    .unwrap();
    // Two cycles, each with the same payer owing 100 of risk.
    for (operation, cycle, obligation) in [(18, 50, 60), (19, 51, 61)] {
        let open = OpenCycleRequest {
            operation_id: id(operation),
            cycle_id: id(cycle),
            mode: NettingMode::NetNet,
            settlement_asset_id: id(70),
            policy_digest: id(72),
            opened_at: 100,
            valid_until: 200,
        };
        let approval = fixture.approval(open.statement_digest());
        book.open_cycle(open, &approval, 100).unwrap();
        book.submit_obligation(
            ClearingObligation {
                operation_id: id(obligation + 20),
                obligation_id: id(obligation),
                cycle_id: id(cycle),
                payer_id: id(20),
                payee_id: id(21),
                asset_id: id(70),
                amount: 100,
                risk_value: 100,
                zkpi_digest: id(73),
            },
            &Instructions,
            100,
        )
        .unwrap();
    }
    // Both proposals are within margin while neither cycle is closed.
    let first = book.prepare_close(&id(50)).unwrap();
    let second = book.prepare_close(&id(51)).unwrap();
    book.commit_close(first.clone(), &fixture.approval(first.proposal_digest), 110)
        .unwrap();

    // The first cycle's 100 stays against the margin until DeFMI settles it:
    // the second cannot close on the same collateral, approved or not.
    let closed = book.snapshot();
    assert_eq!(
        book.prepare_close(&id(51)),
        Err(DeCcpError::InsufficientMargin)
    );
    assert_eq!(
        book.commit_close(
            second.clone(),
            &fixture.approval(second.proposal_digest),
            110
        ),
        Err(DeCcpError::InsufficientMargin)
    );
    assert_eq!(book.snapshot(), closed);

    // Nor can a margin update release what the closed cycle still needs.
    let lowered = MarginUpdate {
        operation_id: id(17),
        participant_id: id(20),
        initial_margin: 99,
        variation_margin: 0,
        expected_sequence: 1,
    };
    assert_eq!(
        book.set_margin(
            lowered.clone(),
            &fixture.approval(lowered.statement_digest()),
            110
        ),
        Err(DeCcpError::InsufficientMargin)
    );
    assert_eq!(book.snapshot(), closed);

    // A restored book whose cycle lists that obligation twice would net it
    // twice; the structural check refuses it.
    let mut doubled = closed.clone();
    doubled
        .cycles
        .values_mut()
        .for_each(|cycle| cycle.obligations.push(cycle.obligations[0]));
    assert_eq!(
        ClearingBook::restore_authenticated(doubled).map(|_| ()),
        Err(DeCcpError::InvalidState)
    );
    // Nor one whose closed cycle carries a proposal its obligations do not
    // net to: settlement would be recorded against whatever digest it held.
    let mut rewritten = closed.clone();
    for cycle in rewritten.cycles.values_mut() {
        if let Some(proposal) = cycle.closed_proposal.as_mut() {
            proposal.legs[0].amount += 1;
        }
    }
    assert_eq!(
        ClearingBook::restore_authenticated(rewritten).map(|_| ()),
        Err(DeCcpError::InvalidState)
    );
    assert_eq!(
        ClearingBook::restore_authenticated(closed.clone()),
        Ok(book.clone())
    );

    book.record_cycle_settlement(
        &id(50),
        first.proposal_digest,
        DefmiSettlementReceipt {
            receipt_digest: id(75),
            context_digest: first.proposal_digest,
            finalized_at: 115,
        },
        &Defmi,
        115,
    )
    .unwrap();
    assert_eq!(book.prepare_close(&id(51)).unwrap(), second);
    book.commit_close(
        second.clone(),
        &fixture.approval(second.proposal_digest),
        120,
    )
    .unwrap();
}

#[test]
fn gross_gross_mode_preserves_each_leg_and_requires_gross_margin() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    admit(&mut book, &fixture, admission(12, 21, 31, 50));
    book.post_collateral(collateral(14, 40, 20, 200), &Defmi, 100)
        .unwrap();
    book.post_collateral(collateral(15, 41, 21, 200), &Defmi, 100)
        .unwrap();
    for (operation, participant) in [(16, 20), (17, 21)] {
        let statement = margin_approval_digest(&id(operation), &id(participant), 150, 0, 0);
        book.set_margin(
            MarginUpdate {
                operation_id: id(operation),
                participant_id: id(participant),
                initial_margin: 150,
                variation_margin: 0,
                expected_sequence: 0,
            },
            &fixture.approval(statement),
            100,
        )
        .unwrap();
    }
    let open_statement = open_cycle_approval_digest(
        &id(18),
        &id(50),
        NettingMode::GrossGross,
        &id(70),
        &id(72),
        100,
        200,
    );
    book.open_cycle(
        OpenCycleRequest {
            operation_id: id(18),
            cycle_id: id(50),
            mode: NettingMode::GrossGross,
            settlement_asset_id: id(70),
            policy_digest: id(72),
            opened_at: 100,
            valid_until: 200,
        },
        &fixture.approval(open_statement),
        100,
    )
    .unwrap();
    for obligation in [
        ClearingObligation {
            operation_id: id(19),
            obligation_id: id(51),
            cycle_id: id(50),
            payer_id: id(20),
            payee_id: id(21),
            asset_id: id(70),
            amount: 100,
            risk_value: 100,
            zkpi_digest: id(73),
        },
        ClearingObligation {
            operation_id: id(22),
            obligation_id: id(52),
            cycle_id: id(50),
            payer_id: id(21),
            payee_id: id(20),
            asset_id: id(70),
            amount: 30,
            risk_value: 30,
            zkpi_digest: id(74),
        },
    ] {
        book.submit_obligation(obligation, &Instructions, 100)
            .unwrap();
    }
    let proposal = book.prepare_close(&id(50)).unwrap();
    assert_eq!(proposal.legs.len(), 2);
    let mut debits = proposal.risk_debits.values().copied().collect::<Vec<_>>();
    debits.sort_unstable();
    assert_eq!(debits, vec![30, 100]);
}

#[test]
fn concurrent_guarantee_reservations_use_one_sequence_and_never_exceed_capacity() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    let facility = GuaranteeFacility {
        facility_id: id(40),
        guarantor_id: id(20),
        beneficiary_subject_line_id: id(31),
        settlement_asset_id: id(70),
        capacity: 100,
        reserved: 0,
        consumed: 0,
        defmi_facility_id: id(41),
        policy_digest: id(42),
        valid_until: 900,
        sequence: 0,
        status: GuaranteeFacilityStatus::Active,
    };
    let statement = guarantee_facility_approval_digest(&id(11), &facility);
    book.register_guarantee_facility(id(11), facility, &fixture.approval(statement), &Defmi, 100)
        .unwrap();
    let first = book
        .reserve_guarantee(
            GuaranteeReservation {
                operation_id: id(12),
                hold_id: id(43),
                facility_id: id(40),
                purpose_digest: id(44),
                amount: 60,
                defmi_hold_id: id(45),
                relation_proof_digest: id(46),
                expected_facility_sequence: 0,
                valid_until: 800,
            },
            &Defmi,
            100,
        )
        .unwrap();
    assert_eq!(first.status, GuaranteeHoldStatus::Reserved);
    assert_eq!(
        book.reserve_guarantee(
            GuaranteeReservation {
                operation_id: id(13),
                hold_id: id(47),
                facility_id: id(40),
                purpose_digest: id(48),
                amount: 50,
                defmi_hold_id: id(49),
                relation_proof_digest: id(50),
                expected_facility_sequence: 1,
                valid_until: 800,
            },
            &Defmi,
            100,
        ),
        Err(DeCcpError::GuaranteeCapacityExceeded)
    );
    let second = book
        .reserve_guarantee(
            GuaranteeReservation {
                operation_id: id(14),
                hold_id: id(51),
                facility_id: id(40),
                purpose_digest: id(52),
                amount: 40,
                defmi_hold_id: id(53),
                relation_proof_digest: id(54),
                expected_facility_sequence: 1,
                valid_until: 800,
            },
            &Defmi,
            100,
        )
        .unwrap();
    assert_eq!(second.amount, 40);
    assert_eq!(book.guarantee_facility(&id(40)).unwrap().reserved, 100);
    book.release_guarantee(
        id(15),
        id(43),
        DefmiSettlementReceipt {
            receipt_digest: id(55),
            context_digest: guarantee_release_context(&id(43)),
            finalized_at: 120,
        },
        &Defmi,
        120,
    )
    .unwrap();
    assert_eq!(book.guarantee_facility(&id(40)).unwrap().reserved, 40);
}

#[test]
fn confidential_guarantees_use_commitment_cas_without_opening_amounts() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    let facility = ConfidentialGuaranteeFacility {
        facility_id: id(40),
        guarantor_id: id(20),
        beneficiary_subject_line_id: id(31),
        settlement_asset_id: id(70),
        capacity_commitment: id(41),
        latest_facility_state_digest: id(42),
        defmi_facility_id: id(43),
        policy_digest: id(44),
        valid_until: 900,
        sequence: 0,
        status: GuaranteeFacilityStatus::Active,
    };
    let statement = confidential_guarantee_facility_approval_digest(&id(11), &facility);
    book.register_confidential_guarantee_facility(
        id(11),
        facility,
        &fixture.approval(statement),
        &Defmi,
        100,
    )
    .unwrap();
    let reservation = ConfidentialGuaranteeReservation {
        operation_id: id(12),
        hold_id: id(45),
        facility_id: id(40),
        purpose_digest: id(46),
        coverage_commitment: id(47),
        defmi_hold_id: id(48),
        relation_proof_digest: id(49),
        expected_facility_state_digest: id(42),
        after_facility_state_digest: id(50),
        expected_facility_sequence: 0,
        valid_until: 800,
    };
    book.reserve_confidential_guarantee(reservation.clone(), &Defmi, 100)
        .unwrap();
    assert_eq!(
        book.reserve_confidential_guarantee(
            ConfidentialGuaranteeReservation {
                operation_id: id(13),
                hold_id: id(51),
                defmi_hold_id: id(52),
                ..reservation
            },
            &Defmi,
            100,
        ),
        Err(DeCcpError::StaleSequence)
    );
    book.bind_confidential_guarantee(id(14), id(45), id(53), 110)
        .unwrap();
    let mut claim = ConfidentialGuaranteeClaimRequest {
        operation_id: id(15),
        hold_id: id(45),
        exposure_id: id(53),
        default_event_digest: id(54),
        expected_facility_state_digest: id(50),
        after_facility_state_digest: id(55),
        expected_facility_sequence: 1,
        transition_proof_digest: id(56),
        receipt: DefmiSettlementReceipt {
            receipt_digest: id(57),
            context_digest: [0; 32],
            finalized_at: 120,
        },
    };
    claim.receipt.context_digest = confidential_guarantee_claim_context(&claim);
    book.consume_confidential_guarantee(claim, &Defmi, 120)
        .unwrap();
    assert_eq!(
        book.confidential_guarantee_hold(&id(45)).unwrap().status,
        GuaranteeHoldStatus::Consumed
    );
    assert_eq!(
        book.confidential_guarantee_facility(&id(40))
            .unwrap()
            .latest_facility_state_digest,
        id(55)
    );

    book.reserve_confidential_guarantee(
        ConfidentialGuaranteeReservation {
            operation_id: id(16),
            hold_id: id(58),
            facility_id: id(40),
            purpose_digest: id(59),
            coverage_commitment: id(60),
            defmi_hold_id: id(61),
            relation_proof_digest: id(62),
            expected_facility_state_digest: id(55),
            after_facility_state_digest: id(63),
            expected_facility_sequence: 2,
            valid_until: 800,
        },
        &Defmi,
        120,
    )
    .unwrap();
    let mut release = ConfidentialGuaranteeReleaseRequest {
        operation_id: id(17),
        hold_id: id(58),
        expected_facility_state_digest: id(63),
        after_facility_state_digest: id(64),
        expected_facility_sequence: 3,
        transition_proof_digest: id(65),
        receipt: DefmiSettlementReceipt {
            receipt_digest: id(66),
            context_digest: [0; 32],
            finalized_at: 130,
        },
    };
    release.receipt.context_digest = confidential_guarantee_release_context(&release);
    book.release_confidential_guarantee(release, &Defmi, 130)
        .unwrap();
    assert_eq!(
        book.confidential_guarantee_hold(&id(58)).unwrap().status,
        GuaranteeHoldStatus::Released
    );
    assert_eq!(
        book.confidential_guarantee_facility(&id(40))
            .unwrap()
            .sequence,
        4
    );
}

#[test]
fn default_declaration_executes_after_its_approval_until_it_lapses() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    admit(&mut book, &fixture, admission(10, 20, 30, 40));
    let evidence = DefaultEvidence {
        event_id: id(60),
        source_id: id(61),
        participant_id: id(20),
        event_digest: id(62),
        observed_at: 110,
    };
    let approval = fixture.approval(default_declaration_approval_digest(
        &id(16),
        &id(63),
        &evidence,
        130,
    ));
    let before = book.snapshot();

    // Before the observation, after the lapse, and under a later lapse than
    // the one that was approved.
    for (valid_until, now, refusal) in [
        (130, 109, DeCcpError::InvalidDefault),
        (130, 131, DeCcpError::InvalidDefault),
        (140, 131, DeCcpError::InvalidQuorumApproval),
    ] {
        assert_eq!(
            book.declare_default(
                id(16),
                id(63),
                evidence.clone(),
                valid_until,
                &approval,
                now
            ),
            Err(refusal)
        );
        assert_eq!(book.snapshot(), before);
    }

    // The approvers cannot know which second a block will carry: any second
    // in the interval executes it, and that second is the one recorded.
    book.declare_default(id(16), id(63), evidence.clone(), 130, &approval, 127)
        .unwrap();
    assert_eq!(book.default_case(&id(63)).unwrap().declared_at, 127);
    let after = book.snapshot();
    assert_eq!(
        book.declare_default(id(16), id(63), evidence, 130, &approval, 128),
        Err(DeCcpError::InvalidDefault)
    );
    assert_eq!(book.snapshot(), after);
}

#[test]
fn default_waterfall_draws_margin_then_member_funds_then_ccp_capital() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    admit(&mut book, &fixture, admission(10, 20, 30, 40));
    admit(&mut book, &fixture, admission(12, 21, 31, 50));
    book.post_collateral(collateral(14, 40, 20, 100), &Defmi, 100)
        .unwrap();
    let margin_statement = margin_approval_digest(&id(15), &id(20), 100, 0, 0);
    book.set_margin(
        MarginUpdate {
            operation_id: id(15),
            participant_id: id(20),
            initial_margin: 100,
            variation_margin: 0,
            expected_sequence: 0,
        },
        &fixture.approval(margin_statement),
        100,
    )
    .unwrap();
    let evidence = DefaultEvidence {
        event_id: id(60),
        source_id: id(61),
        participant_id: id(20),
        event_digest: id(62),
        observed_at: 110,
    };
    let statement = default_declaration_approval_digest(&id(16), &id(63), &evidence, 130);
    book.declare_default(
        id(16),
        id(63),
        evidence,
        130,
        &fixture.approval(statement),
        120,
    )
    .unwrap();
    let resolution = book.prepare_default_resolution(&id(63), 250).unwrap();
    assert_eq!(
        resolution
            .draws
            .iter()
            .map(|draw| (draw.source_kind, draw.amount))
            .collect::<Vec<_>>(),
        vec![
            (DefaultSourceKind::DefaulterMargin, 100),
            (DefaultSourceKind::DefaulterFund, 40),
            (DefaultSourceKind::MutualizedFund, 50),
            (DefaultSourceKind::CcpCapital, 60),
        ]
    );
    let approval = fixture.approval(resolution.resolution_digest);
    let settlement_context = resolution.settlement_context_digest;
    assert_eq!(
        book.commit_default_resolution(
            resolution.clone(),
            &approval,
            DefmiSettlementReceipt {
                receipt_digest: id(64),
                context_digest: id(65),
                finalized_at: 130,
            },
            &Defmi,
            130,
        ),
        Err(DeCcpError::InvalidDefaultResolution)
    );
    assert_eq!(book.ccp_capital_remaining(), 100);
    book.commit_default_resolution(
        resolution,
        &approval,
        DefmiSettlementReceipt {
            receipt_digest: id(64),
            context_digest: settlement_context,
            finalized_at: 130,
        },
        &Defmi,
        130,
    )
    .unwrap();
    assert_eq!(book.ccp_capital_remaining(), 40);
    assert_eq!(
        book.default_case(&id(63)).unwrap().defmi_settlement_receipt,
        Some(id(64))
    );
}

#[test]
fn defaulted_guarantor_cannot_reserve_and_expired_hold_cannot_be_claimed() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    admit(&mut book, &fixture, admission(12, 21, 31, 50));
    let facility = GuaranteeFacility {
        facility_id: id(60),
        guarantor_id: id(20),
        beneficiary_subject_line_id: id(61),
        settlement_asset_id: id(70),
        capacity: 100,
        reserved: 0,
        consumed: 0,
        defmi_facility_id: id(62),
        policy_digest: id(63),
        valid_until: 900,
        sequence: 0,
        status: GuaranteeFacilityStatus::Active,
    };
    let approval = fixture.approval(guarantee_facility_approval_digest(&id(13), &facility));
    book.register_guarantee_facility(id(13), facility, &approval, &Defmi, 100)
        .unwrap();
    let reservation = |operation: u8, hold: u8, valid_until: u64| GuaranteeReservation {
        operation_id: id(operation),
        hold_id: id(hold),
        facility_id: id(60),
        purpose_digest: id(64),
        amount: 10,
        defmi_hold_id: id(hold + 1),
        relation_proof_digest: id(65),
        expected_facility_sequence: 0,
        valid_until,
    };
    // A hold that expires before the claim is not claimable.
    let hold = book
        .reserve_guarantee(reservation(14, 66, 150), &Defmi, 100)
        .unwrap();
    book.bind_guarantee(id(15), hold.hold_id, id(67), 110)
        .unwrap();
    let mut claim = GuaranteeClaimRequest {
        operation_id: id(16),
        hold_id: id(66),
        exposure_id: id(67),
        default_event_digest: id(68),
        receipt: DefmiSettlementReceipt {
            receipt_digest: id(69),
            context_digest: [0; 32],
            finalized_at: 160,
        },
    };
    claim.receipt.context_digest = guarantee_claim_context(&id(66), &id(67), &id(68));
    assert_eq!(
        book.consume_guarantee(claim, &Defmi, 160),
        Err(DeCcpError::GuaranteeHoldUnavailable)
    );
    // Once the guarantor is in default it can no longer reserve capacity.
    let evidence = DefaultEvidence {
        event_id: id(80),
        source_id: id(81),
        participant_id: id(20),
        event_digest: id(82),
        observed_at: 160,
    };
    let approval = fixture.approval(default_declaration_approval_digest(
        &id(17),
        &id(83),
        &evidence,
        170,
    ));
    book.declare_default(id(17), id(83), evidence, 170, &approval, 160)
        .unwrap();
    let mut late = reservation(18, 84, 500);
    late.expected_facility_sequence = 1;
    assert_eq!(
        book.reserve_guarantee(late, &Defmi, 160),
        Err(DeCcpError::ParticipantNotActive)
    );
    book.validate().unwrap();
}

#[test]
fn snapshot_restores_only_with_quorum_approval_and_intact_invariants() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    book.post_collateral(collateral(14, 40, 20, 200), &Defmi, 100)
        .unwrap();
    let statement = margin_approval_digest(&id(16), &id(20), 150, 0, 0);
    book.set_margin(
        MarginUpdate {
            operation_id: id(16),
            participant_id: id(20),
            initial_margin: 150,
            variation_margin: 0,
            expected_sequence: 0,
        },
        &fixture.approval(statement),
        100,
    )
    .unwrap();
    let facility = GuaranteeFacility {
        facility_id: id(60),
        guarantor_id: id(20),
        beneficiary_subject_line_id: id(61),
        settlement_asset_id: id(70),
        capacity: 100,
        reserved: 0,
        consumed: 0,
        defmi_facility_id: id(62),
        policy_digest: id(63),
        valid_until: 900,
        sequence: 0,
        status: GuaranteeFacilityStatus::Active,
    };
    let approval = fixture.approval(guarantee_facility_approval_digest(&id(13), &facility));
    book.register_guarantee_facility(id(13), facility, &approval, &Defmi, 100)
        .unwrap();
    book.reserve_guarantee(
        GuaranteeReservation {
            operation_id: id(19),
            hold_id: id(66),
            facility_id: id(60),
            purpose_digest: id(64),
            amount: 10,
            defmi_hold_id: id(67),
            relation_proof_digest: id(65),
            expected_facility_sequence: 0,
            valid_until: 800,
        },
        &Defmi,
        100,
    )
    .unwrap();
    book.validate().unwrap();

    let snapshot = book.snapshot();
    let digest = snapshot.digest().unwrap();
    let restored = ClearingBook::restore(
        &fixture.authorities,
        snapshot.clone(),
        &fixture.approval(digest),
    )
    .unwrap();
    assert_eq!(restored.snapshot(), snapshot);
    assert_eq!(restored, book);

    // One signature is not a quorum, and a foreign authority set is refused.
    let single = QuorumApproval::sign(
        &fixture.authorities,
        digest,
        &[(fixture.keys[0].0, &fixture.keys[0].1)],
    )
    .expect("hybrid quorum");
    assert_eq!(
        ClearingBook::restore(&fixture.authorities, snapshot.clone(), &single).map(|_| ()),
        Err(DeCcpError::InsufficientQuorum)
    );
    let other = Fixture::new();
    assert_eq!(
        ClearingBook::restore(
            &other.authorities,
            snapshot.clone(),
            &other.approval(digest)
        )
        .map(|_| ()),
        Err(DeCcpError::InvalidAuthoritySet)
    );
    // An approved snapshot whose facility accounting disagrees with its holds
    // is refused even though the quorum signed it.
    let mut inflated = snapshot.clone();
    inflated
        .guarantee_facilities
        .values_mut()
        .for_each(|facility| facility.reserved = 0);
    let inflated_digest = inflated.digest().unwrap();
    assert_eq!(
        ClearingBook::restore(
            &fixture.authorities,
            inflated,
            &fixture.approval(inflated_digest)
        )
        .map(|_| ()),
        Err(DeCcpError::InvalidState)
    );
    // The digest covers every field: a changed snapshot fails the old approval.
    let mut altered = snapshot.clone();
    altered.ccp_capital_remaining += 1;
    assert_eq!(
        ClearingBook::restore(&fixture.authorities, altered, &fixture.approval(digest)).map(|_| ()),
        Err(DeCcpError::InvalidQuorumApproval)
    );

    // A host that authenticates its own storage (a consensus-committed VM
    // state) restores without a second quorum signature, but the invariants
    // still run: the same inflated snapshot is refused on that route too.
    let hosted = ClearingBook::restore_authenticated(snapshot.clone()).unwrap();
    assert_eq!(hosted, book);
    let mut inflated = snapshot;
    inflated
        .guarantee_facilities
        .values_mut()
        .for_each(|facility| facility.reserved = 0);
    assert_eq!(
        ClearingBook::restore_authenticated(inflated).map(|_| ()),
        Err(DeCcpError::InvalidState)
    );
}

fn authority_member(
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

#[test]
fn hybrid_authority_rejects_bad_components_epochs_and_expired_keys_without_state_change() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    let request = admission(10, 20, 30, 40);
    let statement = request.statement_digest().unwrap();
    let good = fixture.approval(statement);
    let before = book.snapshot();
    for mutation in 0..10 {
        let mut bad = good.clone();
        match mutation {
            0 => bad.signatures[0].signature.pq.clear(),
            1 => bad.signatures[0].signature.pq[0] ^= 1,
            2 => bad.signatures[0].signature.classical.clear(),
            3 => bad.signatures[0].signature.classical[0] ^= 1,
            4 => bad.authority_epoch += 1,
            5 => bad.authority_digest[0] ^= 1,
            6 => bad.signatures[0].key_version += 1,
            7 => bad.signatures[1] = bad.signatures[0].clone(),
            8 => {
                bad.signatures.pop();
            }
            _ => bad.suite = zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::Ed25519),
        }
        assert!(book
            .admit_participant(request.clone(), &Eligibility, &bad, &Defmi, 100)
            .is_err());
        assert_eq!(book.snapshot(), before, "mutation {mutation}");
    }
    for revoked in [false, true] {
        let mut expired = Fixture::new();
        for member in &mut expired.authorities.members {
            if revoked {
                member.key.revoked_at = Some(100);
            } else {
                member.key.not_after = 100;
            }
        }
        let mut expired_book = new_book(&expired, 100);
        let before = expired_book.snapshot();
        let approval = expired.approval(statement);
        assert!(expired_book
            .admit_participant(request.clone(), &Eligibility, &approval, &Defmi, 100)
            .is_err());
        assert_eq!(expired_book.snapshot(), before);
        // Archive integrity does not extend an expired key's execution authority.
        let snapshot = expired_book.snapshot();
        let checkpoint = expired.approval(snapshot.digest().unwrap());
        assert_eq!(
            ClearingBook::restore(&expired.authorities, snapshot, &checkpoint).unwrap(),
            expired_book
        );
    }
    let mut repeated = fixture.authorities.clone();
    let pq = repeated.members[0].key.public_key[32..].to_vec();
    repeated.members[1].key.public_key[32..].copy_from_slice(&pq);
    assert_eq!(repeated.validate(), Err(DeCcpError::InvalidAuthoritySet));
    let mut wrong_purpose = fixture.authorities.clone();
    wrong_purpose.members[0].key.purpose = zkfmi_crypto::key::KeyPurpose::Attestation;
    assert_eq!(
        wrong_purpose.validate(),
        Err(DeCcpError::InvalidAuthoritySet)
    );
    let mut legacy = serde_json::to_value(&good).unwrap();
    legacy.as_object_mut().unwrap().remove("suite");
    assert!(serde_json::from_value::<QuorumApproval>(legacy).is_err());
    book.admit_participant(request.clone(), &Eligibility, &good, &Defmi, 100)
        .unwrap();
    let after = book.snapshot();
    assert!(book
        .admit_participant(request, &Eligibility, &good, &Defmi, 100)
        .is_err());
    assert_eq!(book.snapshot(), after);
}
