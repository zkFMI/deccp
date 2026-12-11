use super::support::{
    admission, admit, collateral, id, new_book, Defmi, Fixture, Instructions, RejectInstructions,
};
use deccp_core::{
    margin_approval_digest, open_cycle_approval_digest, ClearingBook, ClearingObligation,
    DeCcpError, DefmiSettlementReceipt, MarginUpdate, NettingMode, OpenCycleRequest,
};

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
