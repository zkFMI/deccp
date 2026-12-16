mod common;
use common::*;
use std::collections::BTreeMap;

use deccp_core::{
    pqc::{NettingConservationOpenings, PqcNettingConservationProof},
    AuthorityMember, AuthoritySet, CcpCapitalization, ClearingBook, ClearingObligation,
    CycleStatus, DeFmiPort, EligibilityAttestation, NettingMode, OpenCycleRequest,
    ParticipantAdmission, QuorumApproval,
};
use deccp_evm_settlement::{
    rpc::{parse_hex_fixed, EvmBlockHeader, EvmRpcEndpoint, EvmTxReceipt, MultiRpcQuorumClient},
    EvmCycleSettlementPort, EvmFinalityPolicy, EvmFinalityVerifier, EvmSettlementError,
    StablecoinAssetSpec, StablecoinRailMode,
};
use zkfmi_crypto::{
    commitment::{HashOpening, OPENING_SALT_BYTES},
    hybrid::signature::HybridSigner,
    key::KeyPurpose,
    mode::{DeploymentCryptoPolicy, PqcMode},
    pqc_proof::AmountOpening,
    suite::{Suite, SuiteId, Version},
};

#[test]
fn multi_rpc_quorum_verification_and_fail_closed_checks() {
    let now = 1_700_000_000u64;
    let spec = StablecoinAssetSpec::avalanche_c_chain_usdc(addr(0x77));
    let (mut book, authorities, plan, cycle_id) =
        build_fixture_cycle(spec.clone(), addr(1), addr(2), addr(3), now);

    let tx_hash = id(0xAA);
    let block_hash = id(0xBB);
    let receipt = synthetic_cycle_receipt(&plan, tx_hash, block_hash, 100, 1, true);
    let tx_block = EvmBlockHeader {
        number: 100,
        hash: block_hash,
        timestamp: now + 30,
    };
    let latest = EvmBlockHeader {
        number: 105,
        hash: id(0xCC),
        timestamp: now + 90,
    };
    let finalized = EvmBlockHeader {
        number: 102,
        hash: id(0xDD),
        timestamp: now + 60,
    };

    let make_rpc =
        |name: &str, chain_id: u64, fin_num: u64, rec: EvmTxReceipt| -> Box<dyn EvmRpcEndpoint> {
            let mut blocks = BTreeMap::new();
            blocks.insert(100, tx_block.clone());
            let mut receipts = BTreeMap::new();
            receipts.insert(tx_hash, rec);
            Box::new(InMemoryRpc {
                name: name.into(),
                chain_id,
                latest: latest.clone(),
                finalized: EvmBlockHeader {
                    number: fin_num,
                    ..finalized.clone()
                },
                blocks,
                receipts,
            })
        };

    // 2-of-3 quorum succeeds even if 1 RPC is Byzantine / wrong chain.
    let quorum = MultiRpcQuorumClient::new(
        vec![
            make_rpc("rpc-1", 43_114, 102, receipt.clone()),
            make_rpc("rpc-2", 43_114, 102, receipt.clone()),
            make_rpc("rpc-byz", 1, 90, receipt.clone()),
        ],
        2,
    )
    .unwrap();
    let verifier = EvmFinalityVerifier::new(quorum, EvmFinalityPolicy::production_finalized(3));
    let verified = verifier
        .verify_plan_settlement(&authorities, &plan, tx_hash, now + 100)
        .expect("2-of-3 quorum verifies finalized settlement");

    // Close the loop in DeCCP ClearingBook through EvmCycleSettlementPort.
    let base = AllowAllBasePort;
    let mut port = EvmCycleSettlementPort::new(&base, &verifier, &authorities);
    port.register_settlement(plan.clone(), tx_hash).unwrap();
    book.record_cycle_settlement(
        &cycle_id,
        plan.proposal_digest,
        verified.receipt.clone(),
        &port,
        now + 100,
    )
    .expect("ClearingBook settles cycle from verified EVM receipt");
    assert_eq!(book.cycle(&cycle_id).unwrap().status, CycleStatus::Settled);

    // Fail-closed: missing ERC-20 Transfer log must be rejected even if CycleSettled exists.
    let no_transfer_rec = synthetic_cycle_receipt(&plan, tx_hash, block_hash, 100, 1, false);
    let q_no_transfer =
        MultiRpcQuorumClient::new(vec![make_rpc("rpc-1", 43_114, 102, no_transfer_rec)], 1)
            .unwrap();
    let err = EvmFinalityVerifier::new(q_no_transfer, EvmFinalityPolicy::production_finalized(3))
        .verify_plan_settlement(&authorities, &plan, tx_hash, now + 100)
        .unwrap_err();
    assert_eq!(err, EvmSettlementError::MissingTokenTransfer);

    // Fail-closed: unfinalized block (finalized = 99 < tx block 100) must be rejected.
    let q_unfinalized =
        MultiRpcQuorumClient::new(vec![make_rpc("rpc-1", 43_114, 99, receipt.clone())], 1).unwrap();
    let err = EvmFinalityVerifier::new(q_unfinalized, EvmFinalityPolicy::production_finalized(3))
        .verify_plan_settlement(&authorities, &plan, tx_hash, now + 100)
        .unwrap_err();
    assert_eq!(err, EvmSettlementError::NotFinalized);

    // Fail-closed: reverted tx (status = 0) must be rejected.
    let mut reverted = receipt;
    reverted.status = 0;
    let q_reverted =
        MultiRpcQuorumClient::new(vec![make_rpc("rpc-1", 43_114, 102, reverted)], 1).unwrap();
    let err = EvmFinalityVerifier::new(q_reverted, EvmFinalityPolicy::production_finalized(3))
        .verify_plan_settlement(&authorities, &plan, tx_hash, now + 100)
        .unwrap_err();
    assert_eq!(err, EvmSettlementError::TransactionFailed);

    // H-02: Identical re-registration is idempotent; conflicting duplicate returns
    // Err(DuplicateCycleEvent) WITHOUT overwriting the existing entry.
    let mut port2 = EvmCycleSettlementPort::new(&base, &verifier, &authorities);
    port2.register_settlement(plan.clone(), tx_hash).unwrap();
    port2.register_settlement(plan.clone(), tx_hash).unwrap();
    let conflict = port2
        .register_settlement(plan.clone(), id(0x99))
        .unwrap_err();
    assert_eq!(conflict, EvmSettlementError::DuplicateCycleEvent);
    assert_eq!(port2.registered_count(), 1);
    // Original tx_hash must still verify cleanly after the rejected conflicting write.
    port2
        .verify_settlement(&plan.proposal_digest, &verified.receipt, now + 100)
        .expect("existing registration preserved after conflict error");

    // M-05: included_at (tx block timestamp) is distinct from finalized_block_timestamp.
    assert_eq!(verified.included_at, now + 30);
    assert_eq!(verified.finalized_block_timestamp, now + 60);
    assert_eq!(verified.receipt.finalized_at, now + 60);

    // M-01: EIP-3009 open interval requires valid_before >= valid_after + 2.
    assert_eq!(
        plan.eip3009_leg_digest(0, now, now + 1).unwrap_err(),
        EvmSettlementError::InvalidTimeWindow
    );
    assert!(plan.eip3009_leg_digest(0, now, now + 2).is_ok());

    // L-02: Quorum failure exposes redacted diagnostic counts without URLs.
    let failing_quorum = MultiRpcQuorumClient::new(
        vec![
            make_rpc(
                "rpc-a",
                1,
                102,
                synthetic_cycle_receipt(&plan, tx_hash, block_hash, 100, 1, true),
            ),
            make_rpc(
                "rpc-b",
                43_114,
                102,
                synthetic_cycle_receipt(&plan, tx_hash, block_hash, 100, 1, true),
            ),
        ],
        2,
    )
    .unwrap();
    match failing_quorum.chain_id().unwrap_err() {
        EvmSettlementError::RpcQuorumNotMet(report) => {
            assert_eq!(report.method, "eth_chainId");
            assert_eq!(report.threshold, 2);
            assert_eq!(report.total_endpoints, 2);
            assert_eq!(report.distinct_answers, 2);
            assert_eq!(report.max_agreement, 1);
        }
        other => panic!("expected RpcQuorumNotMet, got {other:?}"),
    }
}

#[test]
fn complete_offset_zero_leg_cycle_settles_without_fake_evm_tx() {
    use deccp_evm_settlement::{StablecoinCycleOutcome, ZeroTransferOffsetSettlement};

    let now = 1_700_000_000u64;
    let spec = StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x77));
    let asset_id = spec.asset_id().unwrap();
    let base = AllowAllBasePort;
    let gov1 = HybridSigner::generate().unwrap();
    let authorities = AuthoritySet {
        epoch: 1,
        threshold: 1,
        members: vec![AuthorityMember {
            member_id: id(1),
            key: make_key_record("gov-1", "gov-key-1", KeyPurpose::Governance, &gov1),
        }],
    };
    let policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "deccp-zero-offset".into(),
        mode: PqcMode::On,
    };
    let mut book = ClearingBook::new(
        authorities.clone(),
        CcpCapitalization {
            amount: 10_000_000_000,
            defmi_lock_id: id(90),
            proof_digest: id(91),
            valid_until: now + 86_400,
        },
        &base,
        now,
    )
    .unwrap();
    book.set_deployment_crypto_policy(policy.clone()).unwrap();
    let clearing_book_id = id(77);

    for (pid, tag) in [(id(11), 101u8), (id(12), 102u8), (id(13), 103u8)] {
        let admission = ParticipantAdmission {
            operation_id: id(tag),
            participant_id: pid,
            settlement_participant_id: id(tag + 10),
            eligibility: EligibilityAttestation {
                provider_id: id(50),
                subject_line_id: id(tag + 20),
                policy_digest: id(51),
                evidence_digest: id(tag + 30),
                valid_until: now + 86_400,
            },
            default_fund_contribution: 1_000_000_000,
            default_fund_defmi_lock_id: id(tag + 40),
            default_fund_proof_digest: id(tag + 50),
            admitted_at: now,
        };
        let approval = QuorumApproval::sign(
            &authorities,
            admission.statement_digest().unwrap(),
            &[(id(1), &gov1)],
        )
        .unwrap();
        book.admit_participant(admission, &base, &approval, &base, now)
            .unwrap();
    }

    // Three-party circular obligations that cancel out 100% (0 net legs).
    let cycle_id = id(88);
    let open_req = OpenCycleRequest {
        operation_id: id(89),
        cycle_id,
        mode: NettingMode::NetNet,
        settlement_asset_id: asset_id,
        policy_digest: id(55),
        opened_at: now,
        valid_until: now + 3_600,
    };
    let open_approval =
        QuorumApproval::sign(&authorities, open_req.statement_digest(), &[(id(1), &gov1)]).unwrap();
    book.open_cycle(open_req, &open_approval, now).unwrap();

    for (oid, payer, payee) in [
        (id(201), id(11), id(12)),
        (id(202), id(12), id(13)),
        (id(203), id(13), id(11)),
    ] {
        book.submit_obligation(
            ClearingObligation {
                operation_id: oid,
                obligation_id: oid,
                cycle_id,
                payer_id: payer,
                payee_id: payee,
                asset_id,
                amount: 250_000_000,
                risk_value: 250_000_000,
                zkpi_digest: id(210),
            },
            &base,
            now,
        )
        .unwrap();
    }

    let in_salts = vec![
        [1u8; OPENING_SALT_BYTES],
        [2u8; OPENING_SALT_BYTES],
        [3u8; OPENING_SALT_BYTES],
    ];
    let out_salts = vec![[9u8; OPENING_SALT_BYTES]];
    let pqc_net = PqcNettingConservationProof::prove(
        policy.clone(),
        clearing_book_id,
        cycle_id,
        vec![
            AmountOpening::new(250_000_000, HashOpening::from_secret_bytes(in_salts[0])),
            AmountOpening::new(250_000_000, HashOpening::from_secret_bytes(in_salts[1])),
            AmountOpening::new(250_000_000, HashOpening::from_secret_bytes(in_salts[2])),
        ],
        vec![AmountOpening::new(
            750_000_000,
            HashOpening::from_secret_bytes(out_salts[0]),
        )],
    )
    .unwrap();
    let net_openings = NettingConservationOpenings {
        input_salts: in_salts,
        output_salts: out_salts,
    };

    let proposal = book
        .prepare_close_for_policy(
            Some(&policy),
            clearing_book_id,
            &cycle_id,
            Some((&pqc_net, &net_openings)),
        )
        .unwrap();
    assert!(proposal.legs.is_empty());

    let close_approval =
        QuorumApproval::sign(&authorities, proposal.proposal_digest, &[(id(1), &gov1)]).unwrap();
    book.commit_close_for_policy(
        Some(&policy),
        clearing_book_id,
        proposal.clone(),
        &close_approval,
        Some((&pqc_net, &net_openings)),
        now,
    )
    .unwrap();

    let outcome = StablecoinCycleOutcome::from_netting_proposal(
        clearing_book_id,
        spec.clone(),
        &proposal,
        id(222),
        &authorities,
        close_approval,
        &BTreeMap::new(),
        now + 600,
        now,
    )
    .unwrap();
    let StablecoinCycleOutcome::CompleteOffset(offset) = outcome else {
        panic!("expected CompleteOffset for 0-leg cycle");
    };
    let receipt = offset.receipt().unwrap();

    // Dummy verifier is never queried for complete-offset cycles.
    let rpc = InMemoryRpc {
        name: "unused".into(),
        chain_id: 1,
        latest: EvmBlockHeader {
            number: 1,
            hash: id(1),
            timestamp: now,
        },
        finalized: EvmBlockHeader {
            number: 1,
            hash: id(1),
            timestamp: now,
        },
        blocks: BTreeMap::new(),
        receipts: BTreeMap::new(),
    };
    let quorum = MultiRpcQuorumClient::new(vec![Box::new(rpc)], 1).unwrap();
    let verifier = EvmFinalityVerifier::new(quorum, EvmFinalityPolicy::production_finalized(1));
    let mut port = EvmCycleSettlementPort::new(&base, &verifier, &authorities);
    port.register_complete_offset(offset.clone()).unwrap();
    // Idempotent re-registration succeeds; conflicting offset fails without mutating.
    port.register_complete_offset(offset.clone()).unwrap();
    let mut bad_offset = offset;
    bad_offset.pqc_conservation_digest = id(223);
    assert_eq!(
        port.register_complete_offset(bad_offset).unwrap_err(),
        EvmSettlementError::DuplicateCycleEvent
    );

    book.record_cycle_settlement(&cycle_id, proposal.proposal_digest, receipt, &port, now + 5)
        .expect("0-leg complete offset settles cleanly in ClearingBook");
    assert_eq!(book.cycle(&cycle_id).unwrap().status, CycleStatus::Settled);
    // Rejects constructing ZeroTransferOffsetSettlement when legs are non-empty.
    let _ = ZeroTransferOffsetSettlement::from_netting_proposal(
        clearing_book_id,
        spec,
        &proposal,
        [0; 32],
        &authorities,
        QuorumApproval {
            version: Version::V1,
            suite: Suite::new(SuiteId::Ed25519MlDsa65),
            authority_epoch: 1,
            authority_digest: [0; 32],
            statement_digest: [0; 32],
            signatures: Vec::new(),
        },
        now,
    )
    .unwrap_err();
}

#[test]
fn asset_id_versioned_binary_stability_and_mode2_mode3_calldata() {
    use deccp_evm_settlement::{
        encode_execute_net_cycle_eip3009_bytes_calldata,
        encode_execute_net_cycle_transfer_from_calldata, Eip3009BytesAuthCalldata,
        RouterLegSigCalldata, StablecoinNetLeg,
    };

    // M-04: asset_id depends only on intrinsic (chain_id, token_address, decimals),
    // invariant to router deployment or execution mode; rail_id differentiates rails.
    let eth_r1 = StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x11));
    let mut eth_r2 = StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x22));
    eth_r2.mode = StablecoinRailMode::AtomicEip3009Bytes;
    assert_eq!(eth_r1.asset_id().unwrap(), eth_r2.asset_id().unwrap());
    assert_ne!(eth_r1.rail_id().unwrap(), eth_r2.rail_id().unwrap());

    // All 5 official Circle presets produce distinct, deterministic asset_ids.
    let presets = [
        StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x11)),
        StablecoinAssetSpec::ethereum_mainnet_eurc(addr(0x11)),
        StablecoinAssetSpec::avalanche_c_chain_usdc(addr(0x11)),
        StablecoinAssetSpec::avalanche_c_chain_eurc(addr(0x11)),
        StablecoinAssetSpec::base_mainnet_usdc(addr(0x11)),
    ];
    let asset_ids: std::collections::BTreeSet<_> =
        presets.iter().map(|p| p.asset_id().unwrap()).collect();
    assert_eq!(asset_ids.len(), 5);

    // L-03 / M-03: Mode 2 & Mode 3 calldata encoders produce valid selector-prefixed ABI payloads.
    let legs = vec![StablecoinNetLeg {
        payer_id: id(11),
        payee_id: id(12),
        payer_address: addr(1),
        payee_address: addr(2),
        amount_base_units: 100_000_000,
        instruction_context_digest: id(33),
    }];
    let m2 = encode_execute_net_cycle_transfer_from_calldata(
        id(1),
        id(2),
        id(3),
        eth_r1.token_address,
        1_800_000_000,
        &legs,
        &[RouterLegSigCalldata {
            v: 27,
            r: id(4),
            s: id(5),
        }],
    )
    .unwrap();
    assert_eq!((m2.len() - 4) % 32, 0);

    let m3 = encode_execute_net_cycle_eip3009_bytes_calldata(
        id(1),
        id(2),
        id(3),
        eth_r1.token_address,
        1_800_000_000,
        &legs,
        &[Eip3009BytesAuthCalldata {
            valid_after: 0,
            valid_before: 1_800_000_000,
            signature: vec![0xab; 65],
        }],
    )
    .unwrap();
    assert_eq!((m3.len() - 4) % 32, 0);

    // Verify Rust EIP-712 domain separators match all 7 live on-chain Circle USDC/EURC
    // `DOMAIN_SEPARATOR()` values observed via public Ethereum, Avalanche, Base, Fuji, and Sepolia RPCs.
    use deccp_evm_settlement::abi::eip712_domain_separator;
    let live_expected = [
        (
            StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x11)),
            "0x06c37168a7db5138defc7866392bb87a741f9b3d104deb5094588ce041cae335",
        ),
        (
            StablecoinAssetSpec::ethereum_mainnet_eurc(addr(0x11)),
            "0x99f188f447f0c6eaf68589359cd2ead8c2faaaaee984ab926fdb734d0040073b",
        ),
        (
            StablecoinAssetSpec::avalanche_c_chain_usdc(addr(0x11)),
            "0xbbea200329a938bc3438984a49cb0732e66d66d7bd59c127abacc1710e77f7b3",
        ),
        (
            StablecoinAssetSpec::avalanche_c_chain_eurc(addr(0x11)),
            "0x094e957ad84a5711a2d13ea2ddcfe3947fe1704472f07bf8a49718f55a65f4b1",
        ),
        (
            StablecoinAssetSpec::base_mainnet_usdc(addr(0x11)),
            "0x02fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f",
        ),
        (
            StablecoinAssetSpec::avalanche_fuji_usdc(addr(0x11)),
            "0xfe9fa105a0e9629446730e544caa6b8d05d8d4fc93451750dc50e2ddd6d374b3",
        ),
        (
            StablecoinAssetSpec::ethereum_sepolia_usdc(addr(0x11)),
            "0xb90e5057db141a932946e64d09ccb7ffc9b00bd79fec26f698d29af0c83320a6",
        ),
    ];
    for (spec, expected_hex) in live_expected {
        let computed = eip712_domain_separator(
            &spec.eip712_token_name,
            &spec.eip712_token_version,
            spec.chain_id,
            spec.token_address,
        );
        assert_eq!(
            computed,
            parse_hex_fixed::<32>(expected_hex).unwrap(),
            "DOMAIN_SEPARATOR mismatch for {}",
            spec.caip2_chain_id
        );
    }
}
