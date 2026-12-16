use super::support::{admission, admit, collateral, id, new_book, Defmi, Fixture};
use deccp_core::{
    guarantee_facility_approval_digest, margin_approval_digest, ClearingBook, DeCcpError,
    GuaranteeFacility, GuaranteeFacilityStatus, GuaranteeReservation, MarginUpdate, QuorumApproval,
};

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

#[test]
fn pqc_on_book_refuses_policy_downgrade_and_binds_proofs_to_book_state() {
    use super::support::Instructions;
    use deccp_core::{
        open_cycle_approval_digest,
        pqc::{
            CollateralCoverageOpenings, NettingConservationOpenings, PqcCollateralCoverageProof,
            PqcNettingConservationProof,
        },
        ClearingObligation, NettingMode, OpenCycleRequest,
    };
    use zkfmi_crypto::{
        mode::{DeploymentCryptoPolicy, PqcMode},
        pqc_proof::AmountOpening,
        suite::Version,
    };

    let policy_on = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "deccp-pqc-enforced".to_owned(),
        mode: PqcMode::On,
    };
    let policy_off = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "deccp-pqc-enforced".to_owned(),
        mode: PqcMode::Off,
    };
    let book_id = id(0x0a);

    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    book.set_deployment_crypto_policy(policy_on.clone())
        .unwrap();
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    admit(&mut book, &fixture, admission(12, 21, 31, 50));

    // Caller passing Some(Off) on a PqcMode::On book MUST fail (zero downgrade).
    let lot_a = collateral(14, 40, 20, 200);
    assert_eq!(
        book.post_collateral_for_policy(Some(&policy_off), lot_a.clone(), &Defmi, None, 100),
        Err(DeCcpError::InvalidCollateral)
    );

    // Proof generated for an inflated collateral amount (999 vs authenticated eligible_value)
    // MUST fail because ClearingBook derives the commitment from authenticated lot state.
    let eligible_a = u64::try_from(lot_a.eligible_value().unwrap()).unwrap();
    let fake_coll = AmountOpening::generate(999).unwrap();
    let fake_coll_salt = *fake_coll.opening().secret_bytes();
    let zero_margin = AmountOpening::generate(0).unwrap();
    let zero_margin_salt = *zero_margin.opening().secret_bytes();
    let fake_excess = AmountOpening::generate(999).unwrap();
    let fake_proof = PqcCollateralCoverageProof::prove(
        policy_on.clone(),
        book_id,
        lot_a.owner_id,
        lot_a.lot_id,
        lot_a.defmi_lock_id,
        fake_coll,
        id(0x61),
        zero_margin,
        id(0x62),
        fake_excess,
    )
    .unwrap();
    let fake_openings = CollateralCoverageOpenings {
        clearing_book_id: book_id,
        margin_lot_id: id(0x61),
        excess_lot_id: id(0x62),
        collateral_salt: fake_coll_salt,
        margin_salt: zero_margin_salt,
    };
    assert_eq!(
        book.post_collateral_for_policy(
            Some(&policy_on),
            lot_a.clone(),
            &Defmi,
            Some((&fake_proof, &fake_openings)),
            100,
        ),
        Err(DeCcpError::InvalidCollateral)
    );

    // Valid state-bound collateral proof for lot_a and lot_b succeeds.
    for lot in [lot_a, collateral(15, 41, 21, 200)] {
        let eligible = u64::try_from(lot.eligible_value().unwrap()).unwrap();
        let c_open = AmountOpening::generate(eligible).unwrap();
        let c_salt = *c_open.opening().secret_bytes();
        let m_open = AmountOpening::generate(0).unwrap();
        let m_salt = *m_open.opening().secret_bytes();
        let e_open = AmountOpening::generate(eligible).unwrap();
        let proof = PqcCollateralCoverageProof::prove(
            policy_on.clone(),
            book_id,
            lot.owner_id,
            lot.lot_id,
            lot.defmi_lock_id,
            c_open,
            id(0x61),
            m_open,
            id(0x62),
            e_open,
        )
        .unwrap();
        let openings = CollateralCoverageOpenings {
            clearing_book_id: book_id,
            margin_lot_id: id(0x61),
            excess_lot_id: id(0x62),
            collateral_salt: c_salt,
            margin_salt: m_salt,
        };
        book.post_collateral_for_policy(
            Some(&policy_on),
            lot,
            &Defmi,
            Some((&proof, &openings)),
            100,
        )
        .unwrap();
    }
    assert!(eligible_a > 0);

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
    // Two offsetting obligations: 100 (20->21) and 40 (21->20) => net leg 60, netted offset 80.
    book.submit_obligation(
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
        &Instructions,
        100,
    )
    .unwrap();
    book.submit_obligation(
        ClearingObligation {
            operation_id: id(22),
            obligation_id: id(52),
            cycle_id: id(50),
            payer_id: id(21),
            payee_id: id(20),
            asset_id: id(70),
            amount: 40,
            risk_value: 40,
            zkpi_digest: id(74),
        },
        &Instructions,
        100,
    )
    .unwrap();

    // Policy downgrade on prepare_close_for_policy MUST fail.
    assert_eq!(
        book.prepare_close_for_policy(Some(&policy_off), book_id, &id(50), None),
        Err(DeCcpError::InvalidCollateral)
    );

    // Proof with tampered amounts (99 + 41 = 60 + 80) MUST fail even though it balances!
    let bad_in = vec![
        AmountOpening::generate(99).unwrap(),
        AmountOpening::generate(41).unwrap(),
    ];
    let bad_out = vec![
        AmountOpening::generate(60).unwrap(),
        AmountOpening::generate(80).unwrap(),
    ];
    let bad_net_openings = NettingConservationOpenings {
        input_salts: bad_in.iter().map(|o| *o.opening().secret_bytes()).collect(),
        output_salts: bad_out
            .iter()
            .map(|o| *o.opening().secret_bytes())
            .collect(),
    };
    let bad_net_proof =
        PqcNettingConservationProof::prove(policy_on.clone(), book_id, id(50), bad_in, bad_out)
            .unwrap();
    assert_eq!(
        book.prepare_close_for_policy(
            Some(&policy_on),
            book_id,
            &id(50),
            Some((&bad_net_proof, &bad_net_openings)),
        ),
        Err(DeCcpError::InvalidCollateral)
    );

    // State-bound netting proof (100 + 40 = 60 + 80) succeeds and commits close.
    let good_in = vec![
        AmountOpening::generate(100).unwrap(),
        AmountOpening::generate(40).unwrap(),
    ];
    let good_out = vec![
        AmountOpening::generate(60).unwrap(),
        AmountOpening::generate(80).unwrap(),
    ];
    let good_net_openings = NettingConservationOpenings {
        input_salts: good_in
            .iter()
            .map(|o| *o.opening().secret_bytes())
            .collect(),
        output_salts: good_out
            .iter()
            .map(|o| *o.opening().secret_bytes())
            .collect(),
    };
    let good_net_proof =
        PqcNettingConservationProof::prove(policy_on.clone(), book_id, id(50), good_in, good_out)
            .unwrap();
    let proposal = book
        .prepare_close_for_policy(
            Some(&policy_on),
            book_id,
            &id(50),
            Some((&good_net_proof, &good_net_openings)),
        )
        .unwrap();
    let close_approval = fixture.approval(proposal.proposal_digest);
    book.commit_close_for_policy(
        Some(&policy_on),
        book_id,
        proposal,
        &close_approval,
        Some((&good_net_proof, &good_net_openings)),
        100,
    )
    .unwrap();
}
