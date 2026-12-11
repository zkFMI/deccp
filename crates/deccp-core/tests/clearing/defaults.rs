use super::support::{admission, admit, collateral, id, new_book, Defmi, Fixture};
use deccp_core::{
    default_declaration_approval_digest, margin_approval_digest, DeCcpError, DefaultEvidence,
    DefaultSourceKind, DefmiSettlementReceipt, MarginUpdate,
};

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
