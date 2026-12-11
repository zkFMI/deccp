use super::support::{admission, admit, id, new_book, Defmi, Fixture};
use deccp_core::{
    confidential_guarantee_claim_context, confidential_guarantee_facility_approval_digest,
    confidential_guarantee_release_context, default_declaration_approval_digest,
    guarantee_claim_context, guarantee_facility_approval_digest, guarantee_release_context,
    ConfidentialGuaranteeClaimRequest, ConfidentialGuaranteeFacility,
    ConfidentialGuaranteeReleaseRequest, ConfidentialGuaranteeReservation, DeCcpError,
    DefaultEvidence, DefmiSettlementReceipt, GuaranteeClaimRequest, GuaranteeFacility,
    GuaranteeFacilityStatus, GuaranteeHoldStatus, GuaranteeReservation,
};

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
