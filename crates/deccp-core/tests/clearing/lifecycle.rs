use super::support::{admission, admit, collateral, id, new_book, Defmi, Fixture};
use deccp_core::{
    collateral_release_context, collateral_seizure_approval_digest, collateral_seizure_context,
    default_declaration_approval_digest, default_fund_return_approval_digest,
    default_fund_return_context, margin_approval_digest, participant_status_approval_digest,
    CollateralStatus, DeCcpError, DefaultEvidence, DefmiSettlementReceipt, MarginUpdate,
    ParticipantStatus,
};

#[test]
fn participant_suspend_reactivate_exit_and_collateral_release() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    admit(&mut book, &fixture, admission(10, 20, 30, 40));

    // Post collateral (value 1000)
    book.post_collateral(collateral(11, 50, 20, 1_000), &Defmi, 105)
        .unwrap();

    // Encumber 500 margin -> releasing the only lot must fail (InsufficientCollateral)
    let margin_stmt = margin_approval_digest(&id(12), &id(20), 500, 0, 0);
    book.set_margin(
        MarginUpdate {
            operation_id: id(12),
            participant_id: id(20),
            expected_sequence: 0,
            initial_margin: 500,
            variation_margin: 0,
        },
        &fixture.approval(margin_stmt),
        106,
    )
    .unwrap();

    let rel_receipt = DefmiSettlementReceipt {
        receipt_digest: id(90),
        context_digest: collateral_release_context(&id(50), &id(20)),
        finalized_at: 107,
    };
    assert_eq!(
        book.release_collateral(id(13), id(50), rel_receipt.clone(), &Defmi, 107),
        Err(DeCcpError::InsufficientCollateral)
    );

    // Suspend member: blocks new collateral posting, still allows margin reduction and collateral release.
    let susp_approval = fixture.approval(participant_status_approval_digest(
        &id(14),
        &id(20),
        ParticipantStatus::Suspended,
        &id(99),
        108,
        150,
    ));
    book.suspend_participant(id(14), id(20), id(99), 108, 150, &susp_approval, 108)
        .unwrap();
    assert_eq!(
        book.participant(&id(20)).unwrap().status,
        ParticipantStatus::Suspended
    );
    assert_eq!(
        book.post_collateral(collateral(15, 51, 20, 500), &Defmi, 109),
        Err(DeCcpError::ParticipantNotActive)
    );

    // Exit while margin & collateral exist -> refused (ParticipantHasOpenExposure).
    let exit_approval = fixture.approval(participant_status_approval_digest(
        &id(16),
        &id(20),
        ParticipantStatus::Exited,
        &id(98),
        110,
        200,
    ));
    assert_eq!(
        book.exit_participant(id(16), id(20), id(98), 110, 200, &exit_approval, 110),
        Err(DeCcpError::ParticipantHasOpenExposure)
    );

    // Reactivate, reduce margin to 0, release collateral, then exit cleanly.
    let react_approval = fixture.approval(participant_status_approval_digest(
        &id(17),
        &id(20),
        ParticipantStatus::Active,
        &id(97),
        111,
        200,
    ));
    book.reactivate_participant(id(17), id(20), id(97), 111, 200, &react_approval, 111)
        .unwrap();
    assert_eq!(
        book.participant(&id(20)).unwrap().status,
        ParticipantStatus::Active
    );

    let zero_stmt = margin_approval_digest(&id(18), &id(20), 0, 0, 1);
    book.set_margin(
        MarginUpdate {
            operation_id: id(18),
            participant_id: id(20),
            expected_sequence: 1,
            initial_margin: 0,
            variation_margin: 0,
        },
        &fixture.approval(zero_stmt),
        112,
    )
    .unwrap();

    book.release_collateral(id(13), id(50), rel_receipt, &Defmi, 113)
        .unwrap();
    assert_eq!(
        book.collateral_lot(&id(50)).unwrap().status,
        CollateralStatus::Released
    );

    // Exit while default_fund_remaining > 0 must still fail!
    assert_eq!(
        book.exit_participant(id(16), id(20), id(98), 110, 200, &exit_approval, 113),
        Err(DeCcpError::ParticipantHasOpenExposure)
    );

    // Return default fund (40) via quorum approval + DeFMI settlement receipt, then exit cleanly!
    let df_amount = book.participant(&id(20)).unwrap().default_fund_remaining;
    let df_approval = fixture.approval(default_fund_return_approval_digest(
        &id(19),
        &id(20),
        df_amount,
        113,
        200,
    ));
    let df_receipt = DefmiSettlementReceipt {
        receipt_digest: id(92),
        context_digest: default_fund_return_context(&id(20), df_amount),
        finalized_at: 113,
    };
    book.return_default_fund(
        id(19),
        id(20),
        113,
        200,
        &df_approval,
        df_receipt,
        &Defmi,
        113,
    )
    .unwrap();
    assert_eq!(book.participant(&id(20)).unwrap().default_fund_remaining, 0);
    // Returning default fund puts member into wind-down-only Suspended status and blocks reactivation.
    assert_eq!(
        book.participant(&id(20)).unwrap().status,
        ParticipantStatus::Suspended
    );
    let react_after_df = fixture.approval(participant_status_approval_digest(
        &id(29),
        &id(20),
        ParticipantStatus::Active,
        &id(96),
        113,
        200,
    ));
    assert_eq!(
        book.reactivate_participant(id(29), id(20), id(96), 113, 200, &react_after_df, 113),
        Err(DeCcpError::ParticipantNotActive)
    );

    book.exit_participant(id(16), id(20), id(98), 110, 200, &exit_approval, 114)
        .unwrap();
    assert_eq!(
        book.participant(&id(20)).unwrap().status,
        ParticipantStatus::Exited
    );
    book.validate().unwrap();
}

#[test]
fn collateral_seizure_requires_default_case_and_quorum() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    admit(&mut book, &fixture, admission(10, 20, 30, 40));
    book.post_collateral(collateral(11, 50, 20, 1_000), &Defmi, 105)
        .unwrap();

    // Declare default on a suspended participant (must succeed).
    let susp_approval = fixture.approval(participant_status_approval_digest(
        &id(14),
        &id(20),
        ParticipantStatus::Suspended,
        &id(99),
        106,
        150,
    ));
    book.suspend_participant(id(14), id(20), id(99), 106, 150, &susp_approval, 106)
        .unwrap();

    let evidence = DefaultEvidence {
        event_id: id(60),
        source_id: id(61),
        participant_id: id(20),
        event_digest: id(62),
        observed_at: 110,
    };
    let def_approval = fixture.approval(default_declaration_approval_digest(
        &id(16),
        &id(63),
        &evidence,
        200,
    ));
    book.declare_default(id(16), id(63), evidence, 200, &def_approval, 115)
        .unwrap();

    // Release on defaulted member must be refused.
    let rel_receipt = DefmiSettlementReceipt {
        receipt_digest: id(90),
        context_digest: collateral_release_context(&id(50), &id(20)),
        finalized_at: 116,
    };
    assert_eq!(
        book.release_collateral(id(17), id(50), rel_receipt, &Defmi, 116),
        Err(DeCcpError::ParticipantNotActive)
    );

    // Quorum-authorized seizure succeeds and marks lot Seized.
    let seize_approval = fixture.approval(collateral_seizure_approval_digest(
        &id(18),
        &id(50),
        &id(63),
        117,
        200,
    ));
    let seize_receipt = DefmiSettlementReceipt {
        receipt_digest: id(91),
        context_digest: collateral_seizure_context(&id(50), &id(63)),
        finalized_at: 117,
    };
    book.seize_collateral(
        id(18),
        id(50),
        id(63),
        117,
        200,
        &seize_approval,
        seize_receipt,
        &Defmi,
        118,
    )
    .unwrap();
    assert_eq!(
        book.collateral_lot(&id(50)).unwrap().status,
        CollateralStatus::Seized
    );
    book.validate().unwrap();
}
