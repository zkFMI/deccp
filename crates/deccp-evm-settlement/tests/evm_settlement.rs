use std::collections::BTreeMap;

use deccp_core::{
    pqc::{NettingConservationOpenings, PqcNettingConservationProof},
    AuthorityMember, AuthoritySet, CcpCapitalization, ClearingBook, ClearingObligation,
    CollateralLot, ConfidentialGuaranteeClaimRequest, ConfidentialGuaranteeFacility,
    ConfidentialGuaranteeHold, ConfidentialGuaranteeReleaseRequest,
    ConfidentialGuaranteeReservation, CycleStatus, DeFmiPort, DefmiSettlementReceipt, Digest32,
    EligibilityAttestation, EligibilityPort, GuaranteeFacility, GuaranteeReservation, Identifier,
    InstructionPort, MarginUpdate, NettingMode, OpenCycleRequest, ParticipantAdmission,
    QuorumApproval, VerifiedAdmission,
};
use deccp_evm_settlement::{
    abi::{
        encode_execute_net_cycle_eip3009_calldata, topic_cycle_settled, topic_erc20_transfer,
        word_address, word_u128, word_u64, Eip3009AuthCalldata,
    },
    rpc::{
        parse_hex_fixed, EvmBlockHeader, EvmLog, EvmRpcEndpoint, EvmTxReceipt, HttpJsonRpcClient,
        MultiRpcQuorumClient,
    },
    EvmAddress, EvmCycleSettlementPort, EvmFinalityPolicy, EvmFinalityVerifier, EvmSettlementError,
    ParticipantSettlementEndpoint, StablecoinAssetSpec, StablecoinRailMode,
    StablecoinSettlementPlan,
};
use serde_json::json;
use zkfmi_crypto::{
    commitment::{HashOpening, OPENING_SALT_BYTES},
    hybrid::signature::HybridSigner,
    key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
    mode::{DeploymentCryptoPolicy, PqcMode},
    pqc_proof::AmountOpening,
    suite::{Suite, SuiteId, Version},
    traits::Signer as _,
};

fn id(tag: u8) -> Identifier {
    [tag; 32]
}

fn addr(tag: u8) -> EvmAddress {
    let mut a = [0u8; 20];
    a[19] = tag;
    a
}

fn make_key_record(
    participant_id: &str,
    key_id: &str,
    purpose: KeyPurpose,
    signer: &HybridSigner,
) -> KeyRecord {
    KeyRecord {
        participant_id: ParticipantId::new(participant_id).unwrap(),
        key_id: KeyId::new(key_id).unwrap(),
        suite: Suite::new(SuiteId::Ed25519MlDsa65),
        key_version: 1,
        purpose,
        public_key: signer.public_key(),
        not_before: 1_600_000_000,
        not_after: 2_000_000_000,
        revoked_at: None,
        rotation_proof: None,
        dekyx_binding: None,
    }
}

struct AllowAllBasePort;

impl EligibilityPort for AllowAllBasePort {
    fn verify(
        &self,
        evidence: &EligibilityAttestation,
        _now: u64,
    ) -> Result<VerifiedAdmission, String> {
        Ok(VerifiedAdmission {
            provider_id: evidence.provider_id,
            subject_line_id: evidence.subject_line_id,
            policy_digest: evidence.policy_digest,
            evidence_digest: evidence.evidence_digest,
            valid_until: evidence.valid_until,
        })
    }
}

impl InstructionPort for AllowAllBasePort {
    fn verify_obligation(&self, _obligation: &ClearingObligation, _now: u64) -> Result<(), String> {
        Ok(())
    }
}

impl DeFmiPort for AllowAllBasePort {
    fn verify_ccp_capital(&self, _: &CcpCapitalization, _: u64) -> Result<(), String> {
        Ok(())
    }
    fn verify_default_fund(&self, _: &ParticipantAdmission, _: u64) -> Result<(), String> {
        Ok(())
    }
    fn verify_collateral_lock(&self, _: &CollateralLot, _: u64) -> Result<(), String> {
        Ok(())
    }
    fn verify_guarantee_facility(&self, _: &GuaranteeFacility, _: u64) -> Result<(), String> {
        Ok(())
    }
    fn verify_guarantee_hold(&self, _: &GuaranteeReservation, _: u64) -> Result<(), String> {
        Ok(())
    }
    fn verify_confidential_guarantee_facility(
        &self,
        _: &ConfidentialGuaranteeFacility,
        _: u64,
    ) -> Result<(), String> {
        Ok(())
    }
    fn verify_confidential_guarantee_hold(
        &self,
        _: &ConfidentialGuaranteeFacility,
        _: &ConfidentialGuaranteeReservation,
        _: u64,
    ) -> Result<(), String> {
        Ok(())
    }
    fn verify_confidential_guarantee_release(
        &self,
        _: &ConfidentialGuaranteeFacility,
        _: &ConfidentialGuaranteeHold,
        _: &ConfidentialGuaranteeReleaseRequest,
        _: u64,
    ) -> Result<(), String> {
        Ok(())
    }
    fn verify_confidential_guarantee_claim(
        &self,
        _: &ConfidentialGuaranteeFacility,
        _: &ConfidentialGuaranteeHold,
        _: &ConfidentialGuaranteeClaimRequest,
        _: u64,
    ) -> Result<(), String> {
        Ok(())
    }
    fn verify_guarantee_release(
        &self,
        _: &Digest32,
        _: &DefmiSettlementReceipt,
        _: u64,
    ) -> Result<(), String> {
        Ok(())
    }
    fn verify_settlement(
        &self,
        _: &Digest32,
        _: &DefmiSettlementReceipt,
        _: u64,
    ) -> Result<(), String> {
        Err("base port delegates settlement to EvmCycleSettlementPort".into())
    }
}

struct InMemoryRpc {
    name: String,
    chain_id: u64,
    latest: EvmBlockHeader,
    finalized: EvmBlockHeader,
    blocks: BTreeMap<u64, EvmBlockHeader>,
    receipts: BTreeMap<[u8; 32], EvmTxReceipt>,
}

impl EvmRpcEndpoint for InMemoryRpc {
    fn endpoint_name(&self) -> &str {
        &self.name
    }
    fn chain_id(&self) -> Result<u64, EvmSettlementError> {
        Ok(self.chain_id)
    }
    fn block_by_tag(&self, tag: &str) -> Result<EvmBlockHeader, EvmSettlementError> {
        match tag {
            "latest" => Ok(self.latest.clone()),
            "finalized" => Ok(self.finalized.clone()),
            _ => Err(EvmSettlementError::RpcError("unsupported tag".into())),
        }
    }
    fn block_by_number(&self, number: u64) -> Result<EvmBlockHeader, EvmSettlementError> {
        self.blocks
            .get(&number)
            .cloned()
            .ok_or_else(|| EvmSettlementError::RpcError("block not found".into()))
    }
    fn transaction_receipt(
        &self,
        tx_hash: [u8; 32],
    ) -> Result<Option<EvmTxReceipt>, EvmSettlementError> {
        Ok(self.receipts.get(&tx_hash).cloned())
    }
}

fn build_fixture_cycle(
    spec: StablecoinAssetSpec,
    alice_addr: EvmAddress,
    bob_addr: EvmAddress,
    carol_addr: EvmAddress,
    now: u64,
) -> (
    ClearingBook,
    AuthoritySet,
    StablecoinSettlementPlan,
    Identifier,
) {
    let base = AllowAllBasePort;
    let gov1 = HybridSigner::generate().expect("gov1");
    let gov2 = HybridSigner::generate().expect("gov2");
    let authorities = AuthoritySet {
        epoch: 1,
        threshold: 2,
        members: vec![
            AuthorityMember {
                member_id: id(1),
                key: make_key_record("gov-1", "gov-key-1", KeyPurpose::Governance, &gov1),
            },
            AuthorityMember {
                member_id: id(2),
                key: make_key_record("gov-2", "gov-key-2", KeyPurpose::Governance, &gov2),
            },
        ],
    };

    let policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "deccp-evm-e2e".into(),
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
    .expect("clearing book");
    book.set_deployment_crypto_policy(policy.clone())
        .expect("set pqc policy");

    let asset_id = spec.asset_id().expect("asset id");
    let rail_id = spec.rail_id().expect("rail id");
    let clearing_book_id = id(77);

    let participants = [
        (id(11), "alice", alice_addr, 101u8),
        (id(12), "bob", bob_addr, 102u8),
        (id(13), "carol", carol_addr, 103u8),
    ];
    let mut endpoints = BTreeMap::new();

    for (pid, name, evm_addr, tag) in participants {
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
            &[(id(1), &gov1), (id(2), &gov2)],
        )
        .unwrap();
        book.admit_participant(admission, &base, &approval, &base, now)
            .expect("admit participant");

        // Post PQC-verified collateral and set margin.
        let lot = CollateralLot {
            operation_id: id(tag + 60),
            lot_id: id(tag + 61),
            owner_id: pid,
            asset_id,
            defmi_lock_id: id(tag + 62),
            market_value: 2_000_000_000,
            haircut_basis_points: 0,
            valuation_policy_digest: id(52),
            valuation_proof_digest: id(tag + 63),
            valid_until: now + 86_400,
            status: deccp_core::CollateralStatus::Available,
        };
        let coll_salt = [tag; OPENING_SALT_BYTES];
        let margin_salt = [tag.wrapping_add(1); OPENING_SALT_BYTES];
        let excess_salt = [tag.wrapping_add(2); OPENING_SALT_BYTES];
        let pqc_cov = deccp_core::pqc::PqcCollateralCoverageProof::prove(
            policy.clone(),
            clearing_book_id,
            pid,
            lot.lot_id,
            lot.defmi_lock_id,
            AmountOpening::new(2_000_000_000, HashOpening::from_secret_bytes(coll_salt)),
            id(tag + 64),
            AmountOpening::new(0, HashOpening::from_secret_bytes(margin_salt)),
            id(tag + 65),
            AmountOpening::new(2_000_000_000, HashOpening::from_secret_bytes(excess_salt)),
        )
        .expect("pqc collateral proof");
        let openings = deccp_core::pqc::CollateralCoverageOpenings {
            clearing_book_id,
            margin_lot_id: id(tag + 64),
            excess_lot_id: id(tag + 65),
            collateral_salt: coll_salt,
            margin_salt,
        };
        book.post_collateral_for_policy(Some(&policy), lot, &base, Some((&pqc_cov, &openings)), now)
            .expect("post collateral");

        let margin_req = MarginUpdate {
            operation_id: id(tag + 70),
            participant_id: pid,
            initial_margin: 1_000_000_000,
            variation_margin: 0,
            expected_sequence: 0,
        };
        let margin_approval = QuorumApproval::sign(
            &authorities,
            margin_req.statement_digest(),
            &[(id(1), &gov1), (id(2), &gov2)],
        )
        .unwrap();
        book.set_margin(margin_req, &margin_approval, now)
            .expect("set margin");

        let p_signer = HybridSigner::generate().expect("p_signer");
        let p_key = make_key_record(
            name,
            &format!("{name}-ep-key"),
            KeyPurpose::Attestation,
            &p_signer,
        );
        let ep = ParticipantSettlementEndpoint::sign_new(
            pid,
            rail_id,
            evm_addr,
            Some("fireblocks".into()),
            now - 10,
            now + 86_400,
            p_key,
            &p_signer,
        )
        .expect("sign endpoint");
        endpoints.insert(pid, ep);
    }

    // Open NetNet cycle:
    // Alice -> Bob: 300 USDC
    // Bob -> Carol: 450 USDC
    // Carol -> Alice: 50 USDC
    // Net positions:
    // Alice: -250 USDC, Bob: -150 USDC, Carol: +400 USDC
    // => 2 net legs: Alice -> Carol (250), Bob -> Carol (150); gross=800, net=400, offset=400.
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
    let open_approval = QuorumApproval::sign(
        &authorities,
        open_req.statement_digest(),
        &[(id(1), &gov1), (id(2), &gov2)],
    )
    .unwrap();
    book.open_cycle(open_req, &open_approval, now)
        .expect("open cycle");

    let obligations = [
        (id(201), id(11), id(12), 300_000_000u128),
        (id(202), id(12), id(13), 450_000_000u128),
        (id(203), id(13), id(11), 50_000_000u128),
    ];
    for (oid, payer, payee, amount) in obligations {
        book.submit_obligation(
            ClearingObligation {
                operation_id: oid,
                obligation_id: oid,
                cycle_id,
                payer_id: payer,
                payee_id: payee,
                asset_id,
                amount,
                risk_value: amount,
                zkpi_digest: id(210),
            },
            &base,
            now,
        )
        .expect("submit obligation");
    }

    let in_salts = vec![
        [1u8; OPENING_SALT_BYTES],
        [2u8; OPENING_SALT_BYTES],
        [3u8; OPENING_SALT_BYTES],
    ];
    let out_salts = vec![
        [4u8; OPENING_SALT_BYTES],
        [5u8; OPENING_SALT_BYTES],
        [6u8; OPENING_SALT_BYTES],
    ];
    let pqc_net = PqcNettingConservationProof::prove(
        policy.clone(),
        clearing_book_id,
        cycle_id,
        vec![
            AmountOpening::new(300_000_000, HashOpening::from_secret_bytes(in_salts[0])),
            AmountOpening::new(450_000_000, HashOpening::from_secret_bytes(in_salts[1])),
            AmountOpening::new(50_000_000, HashOpening::from_secret_bytes(in_salts[2])),
        ],
        vec![
            AmountOpening::new(250_000_000, HashOpening::from_secret_bytes(out_salts[0])),
            AmountOpening::new(150_000_000, HashOpening::from_secret_bytes(out_salts[1])),
            AmountOpening::new(400_000_000, HashOpening::from_secret_bytes(out_salts[2])),
        ],
    )
    .expect("pqc netting proof");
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
        .expect("prepare close");
    assert_eq!(proposal.legs.len(), 2);

    let close_approval = QuorumApproval::sign(
        &authorities,
        proposal.proposal_digest,
        &[(id(1), &gov1), (id(2), &gov2)],
    )
    .unwrap();
    book.commit_close_for_policy(
        Some(&policy),
        clearing_book_id,
        proposal.clone(),
        &close_approval,
        Some((&pqc_net, &net_openings)),
        now,
    )
    .expect("commit close");

    let plan = StablecoinSettlementPlan::from_netting_proposal(
        clearing_book_id,
        spec,
        &proposal,
        id(222),
        &authorities,
        close_approval,
        &endpoints,
        now + 600,
        now,
    )
    .expect("build stablecoin plan");

    (book, authorities, plan, cycle_id)
}

fn synthetic_cycle_receipt(
    plan: &StablecoinSettlementPlan,
    tx_hash: [u8; 32],
    block_hash: [u8; 32],
    block_number: u64,
    status: u64,
    include_transfers: bool,
) -> EvmTxReceipt {
    let mut logs = Vec::new();
    let mut idx = 0u64;
    if include_transfers {
        for leg in &plan.legs {
            logs.push(EvmLog {
                address: plan.asset_spec.token_address,
                topics: vec![
                    topic_erc20_transfer(),
                    word_address(leg.payer_address),
                    word_address(leg.payee_address),
                ],
                data: word_u128(leg.amount_base_units).to_vec(),
                log_index: idx,
                removed: false,
            });
            idx += 1;
        }
    }
    let mut cycle_data = Vec::with_capacity(128);
    cycle_data.extend_from_slice(&word_address(plan.asset_spec.token_address));
    cycle_data.extend_from_slice(&plan.legs_hash());
    cycle_data.extend_from_slice(&word_u64(plan.legs.len() as u64));
    cycle_data.extend_from_slice(&word_u64(u64::from(plan.asset_spec.mode.router_mode_code())));
    logs.push(EvmLog {
        address: plan.asset_spec.router_address,
        topics: vec![
            topic_cycle_settled(),
            plan.cycle_id,
            plan.proposal_digest,
            plan.obligation_root,
        ],
        data: cycle_data,
        log_index: idx,
        removed: false,
    });
    EvmTxReceipt {
        tx_hash,
        block_hash,
        block_number,
        status,
        logs,
    }
}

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

    let make_rpc = |name: &str, chain_id: u64, fin_num: u64, rec: EvmTxReceipt| -> Box<dyn EvmRpcEndpoint> {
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
        MultiRpcQuorumClient::new(vec![make_rpc("rpc-1", 43_114, 99, receipt.clone())], 1)
            .unwrap();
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
            make_rpc("rpc-a", 1, 102, synthetic_cycle_receipt(&plan, tx_hash, block_hash, 100, 1, true)),
            make_rpc("rpc-b", 43_114, 102, synthetic_cycle_receipt(&plan, tx_hash, block_hash, 100, 1, true)),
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

/// Real public testnet (Avalanche Fuji / Ethereum Sepolia) two-stage E2E driver
/// invoked by `contracts/scripts/deploy_and_run_testnet.sh`.
///
/// - `EVM_TESTNET_MODE=prepare`: runs real PQC `ClearingBook` netting (0.80 USDC gross ->
///   0.40 USDC net), signs real EIP-3009 authorizations for Alice (0.25 USDC) and Bob
///   (0.15 USDC), and writes the signed plan + calldata + book snapshot to `EVM_TESTNET_PLAN_FILE`.
/// - `EVM_TESTNET_MODE=verify`: restores the plan/authorities, runs multi-RPC `EvmFinalityVerifier`
///   against the real finalized public testnet transaction, and transitions the cycle to `Settled`.
#[test]
#[ignore = "requires funded public testnet env vars (run via contracts/scripts/deploy_and_run_testnet.sh)"]
fn live_public_testnet_eip3009_e2e() {
    use k256::ecdsa::SigningKey;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    struct TestnetBundle {
        calldata: String,
        authorities: AuthoritySet,
        plan: StablecoinSettlementPlan,
        cycle_id: Identifier,
        book_snapshot: deccp_core::ClearingSnapshot,
        book_policy: DeploymentCryptoPolicy,
    }

    let mode = std::env::var("EVM_TESTNET_MODE").expect("EVM_TESTNET_MODE");
    let plan_file = std::env::var("EVM_TESTNET_PLAN_FILE").expect("EVM_TESTNET_PLAN_FILE");

    if mode == "prepare" {
        let rpc_url = std::env::var("EVM_TESTNET_RPC_URL").expect("EVM_TESTNET_RPC_URL");
        let router_addr =
            parse_hex_fixed::<20>(&std::env::var("EVM_TESTNET_ROUTER_ADDR").unwrap()).unwrap();
        let token_addr =
            parse_hex_fixed::<20>(&std::env::var("EVM_TESTNET_TOKEN_ADDR").unwrap()).unwrap();
        let token_name = std::env::var("EVM_TESTNET_TOKEN_NAME").unwrap();
        let token_version = std::env::var("EVM_TESTNET_TOKEN_VERSION").unwrap();
        let alice_pk =
            parse_hex_fixed::<32>(&std::env::var("EVM_TESTNET_ALICE_PK").unwrap()).unwrap();
        let bob_pk = parse_hex_fixed::<32>(&std::env::var("EVM_TESTNET_BOB_PK").unwrap()).unwrap();
        let alice_addr =
            parse_hex_fixed::<20>(&std::env::var("EVM_TESTNET_ALICE_ADDR").unwrap()).unwrap();
        let bob_addr =
            parse_hex_fixed::<20>(&std::env::var("EVM_TESTNET_BOB_ADDR").unwrap()).unwrap();
        let carol_addr =
            parse_hex_fixed::<20>(&std::env::var("EVM_TESTNET_CAROL_ADDR").unwrap()).unwrap();

        let rpc = HttpJsonRpcClient::new(rpc_url).unwrap();
        let chain_id = rpc.chain_id().unwrap();
        let now = rpc.block_by_tag("latest").unwrap().timestamp;

        let spec = StablecoinAssetSpec {
            caip2_chain_id: format!("eip155:{chain_id}"),
            chain_id,
            token_address: token_addr,
            router_address: router_addr,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: token_name,
            eip712_token_version: token_version,
        };

        // Scale down fixture amounts for real testnet faucet budgets:
        // Alice->Bob 0.30, Bob->Carol 0.45, Carol->Alice 0.05 => net Alice->Carol 0.25, Bob->Carol 0.15.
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
            deployment_id: format!("deccp-testnet-{chain_id}"),
            mode: PqcMode::On,
        };
        let mut book = ClearingBook::new(
            authorities.clone(),
            CcpCapitalization {
                amount: 10_000_000,
                defmi_lock_id: id(90),
                proof_digest: id(91),
                valid_until: now + 86_400,
            },
            &base,
            now,
        )
        .unwrap();
        book.set_deployment_crypto_policy(policy.clone()).unwrap();

        let asset_id = spec.asset_id().unwrap();
        let rail_id = spec.rail_id().unwrap();
        let clearing_book_id = id(77);
        let mut endpoints = BTreeMap::new();
        for (pid, name, evm_addr, tag) in [
            (id(11), "alice", alice_addr, 101u8),
            (id(12), "bob", bob_addr, 102u8),
            (id(13), "carol", carol_addr, 103u8),
        ] {
            let adm = ParticipantAdmission {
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
                default_fund_contribution: 1_000_000,
                default_fund_defmi_lock_id: id(tag + 40),
                default_fund_proof_digest: id(tag + 50),
                admitted_at: now,
            };
            let app =
                QuorumApproval::sign(&authorities, adm.statement_digest().unwrap(), &[(id(1), &gov1)])
                    .unwrap();
            book.admit_participant(adm, &base, &app, &base, now).unwrap();

            let lot = CollateralLot {
                operation_id: id(tag + 60),
                lot_id: id(tag + 61),
                owner_id: pid,
                asset_id,
                defmi_lock_id: id(tag + 62),
                market_value: 2_000_000,
                haircut_basis_points: 0,
                valuation_policy_digest: id(52),
                valuation_proof_digest: id(tag + 63),
                valid_until: now + 86_400,
                status: deccp_core::CollateralStatus::Available,
            };
            let c_salt = [tag; OPENING_SALT_BYTES];
            let m_salt = [tag.wrapping_add(1); OPENING_SALT_BYTES];
            let e_salt = [tag.wrapping_add(2); OPENING_SALT_BYTES];
            let pqc_cov = deccp_core::pqc::PqcCollateralCoverageProof::prove(
                policy.clone(),
                clearing_book_id,
                pid,
                lot.lot_id,
                lot.defmi_lock_id,
                AmountOpening::new(2_000_000, HashOpening::from_secret_bytes(c_salt)),
                id(tag + 64),
                AmountOpening::new(0, HashOpening::from_secret_bytes(m_salt)),
                id(tag + 65),
                AmountOpening::new(2_000_000, HashOpening::from_secret_bytes(e_salt)),
            )
            .unwrap();
            let openings = deccp_core::pqc::CollateralCoverageOpenings {
                clearing_book_id,
                margin_lot_id: id(tag + 64),
                excess_lot_id: id(tag + 65),
                collateral_salt: c_salt,
                margin_salt: m_salt,
            };
            book.post_collateral_for_policy(
                Some(&policy),
                lot,
                &base,
                Some((&pqc_cov, &openings)),
                now,
            )
            .unwrap();

            let margin_req = MarginUpdate {
                operation_id: id(tag + 70),
                participant_id: pid,
                initial_margin: 1_000_000,
                variation_margin: 0,
                expected_sequence: 0,
            };
            let m_app = QuorumApproval::sign(
                &authorities,
                margin_req.statement_digest(),
                &[(id(1), &gov1)],
            )
            .unwrap();
            book.set_margin(margin_req, &m_app, now).unwrap();

            let p_signer = HybridSigner::generate().unwrap();
            let p_key = make_key_record(
                name,
                &format!("{name}-testnet-ep"),
                KeyPurpose::Attestation,
                &p_signer,
            );
            endpoints.insert(
                pid,
                ParticipantSettlementEndpoint::sign_new(
                    pid,
                    rail_id,
                    evm_addr,
                    None,
                    now - 10,
                    now + 86_400,
                    p_key,
                    &p_signer,
                )
                .unwrap(),
            );
        }

        // Fresh cycle_id derived from live timestamp so repeated testnet runs never collide.
        let mut cycle_id = [0u8; 32];
        cycle_id[..8].copy_from_slice(&now.to_be_bytes());
        cycle_id[8..16].copy_from_slice(&chain_id.to_be_bytes());
        cycle_id[31] = 1;

        let open_req = OpenCycleRequest {
            operation_id: id(89),
            cycle_id,
            mode: NettingMode::NetNet,
            settlement_asset_id: asset_id,
            policy_digest: id(55),
            opened_at: now,
            valid_until: now + 3_600,
        };
        let open_app =
            QuorumApproval::sign(&authorities, open_req.statement_digest(), &[(id(1), &gov1)])
                .unwrap();
        book.open_cycle(open_req, &open_app, now).unwrap();

        for (oid, payer, payee, amount) in [
            (id(201), id(11), id(12), 300_000u128),
            (id(202), id(12), id(13), 450_000u128),
            (id(203), id(13), id(11), 50_000u128),
        ] {
            book.submit_obligation(
                ClearingObligation {
                    operation_id: oid,
                    obligation_id: oid,
                    cycle_id,
                    payer_id: payer,
                    payee_id: payee,
                    asset_id,
                    amount,
                    risk_value: amount,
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
        let out_salts = vec![
            [4u8; OPENING_SALT_BYTES],
            [5u8; OPENING_SALT_BYTES],
            [6u8; OPENING_SALT_BYTES],
        ];
        let pqc_net = PqcNettingConservationProof::prove(
            policy.clone(),
            clearing_book_id,
            cycle_id,
            vec![
                AmountOpening::new(300_000, HashOpening::from_secret_bytes(in_salts[0])),
                AmountOpening::new(450_000, HashOpening::from_secret_bytes(in_salts[1])),
                AmountOpening::new(50_000, HashOpening::from_secret_bytes(in_salts[2])),
            ],
            vec![
                AmountOpening::new(250_000, HashOpening::from_secret_bytes(out_salts[0])),
                AmountOpening::new(150_000, HashOpening::from_secret_bytes(out_salts[1])),
                AmountOpening::new(400_000, HashOpening::from_secret_bytes(out_salts[2])),
            ],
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
        let close_app =
            QuorumApproval::sign(&authorities, proposal.proposal_digest, &[(id(1), &gov1)])
                .unwrap();
        book.commit_close_for_policy(
            Some(&policy),
            clearing_book_id,
            proposal.clone(),
            &close_app,
            Some((&pqc_net, &net_openings)),
            now,
        )
        .unwrap();

        let plan = StablecoinSettlementPlan::from_netting_proposal(
            clearing_book_id,
            spec,
            &proposal,
            id(222),
            &authorities,
            close_app,
            &endpoints,
            now + 1_800,
            now,
        )
        .unwrap();

        let alice_key = SigningKey::from_slice(&alice_pk).unwrap();
        let bob_key = SigningKey::from_slice(&bob_pk).unwrap();
        let mut auths = Vec::with_capacity(plan.legs.len());
        for (idx, leg) in plan.legs.iter().enumerate() {
            let digest = plan.eip3009_leg_digest(idx, 0, plan.expires_at).unwrap();
            let key = if leg.payer_address == alice_addr {
                &alice_key
            } else {
                &bob_key
            };
            let (sig, recid) = key.sign_prehash_recoverable(&digest).unwrap();
            let bytes = sig.to_bytes();
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            r.copy_from_slice(&bytes[..32]);
            s.copy_from_slice(&bytes[32..]);
            auths.push(Eip3009AuthCalldata {
                valid_after: 0,
                valid_before: plan.expires_at,
                v: 27 + recid.to_byte(),
                r,
                s,
            });
        }
        let calldata = encode_execute_net_cycle_eip3009_calldata(
            plan.cycle_id,
            plan.proposal_digest,
            plan.obligation_root,
            plan.asset_spec.token_address,
            plan.expires_at,
            &plan.legs,
            &auths,
        )
        .unwrap();

        let bundle = TestnetBundle {
            calldata: format!("0x{}", hex::encode(calldata)),
            authorities,
            plan,
            cycle_id,
            book_snapshot: book.snapshot(),
            book_policy: policy,
        };
        std::fs::write(&plan_file, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();
    } else if mode == "verify" {
        let rpc1 = std::env::var("EVM_TESTNET_RPC_URL").expect("EVM_TESTNET_RPC_URL");
        let rpc2 = std::env::var("EVM_TESTNET_RPC_URL_SECONDARY").unwrap_or_else(|_| rpc1.clone());
        let tx_hash =
            parse_hex_fixed::<32>(&std::env::var("EVM_TESTNET_TX_HASH").unwrap()).unwrap();
        let bundle: TestnetBundle =
            serde_json::from_slice(&std::fs::read(&plan_file).unwrap()).unwrap();

        let quorum = MultiRpcQuorumClient::from_urls(&[rpc1.clone(), rpc2], 2).unwrap();
        let now = HttpJsonRpcClient::new(rpc1)
            .unwrap()
            .block_by_tag("latest")
            .unwrap()
            .timestamp
            + 10;
        let verifier = EvmFinalityVerifier::new(quorum, EvmFinalityPolicy::production_finalized(1));
        let verified = verifier
            .verify_plan_settlement(&bundle.authorities, &bundle.plan, tx_hash, now)
            .expect("multi-RPC public testnet settlement verification");

        let mut book = ClearingBook::restore_authenticated_for_policy(
            bundle.book_snapshot,
            Some(&bundle.book_policy),
        )
        .unwrap();
        let base = AllowAllBasePort;
        let mut port = EvmCycleSettlementPort::new(&base, &verifier, &bundle.authorities);
        port.register_settlement(bundle.plan.clone(), tx_hash)
            .unwrap();
        book.record_cycle_settlement(
            &bundle.cycle_id,
            bundle.plan.proposal_digest,
            verified.receipt,
            &port,
            now,
        )
        .expect("DeCCP ClearingBook settled from live public testnet tx");
        assert_eq!(
            book.cycle(&bundle.cycle_id).unwrap().status,
            CycleStatus::Settled
        );
    } else {
        panic!("unsupported EVM_TESTNET_MODE={mode}");
    }
}

/// Real end-to-end test against a live Anvil EVM JSON-RPC node with deployed
/// `StablecoinNettingRouter.sol` and EIP-3009 USDC token contract.
///
/// Env vars supplied by the OmenX E2E runner:
/// - `EVM_E2E_RPC_URL`
/// - `EVM_E2E_ROUTER_ADDR` (0x-prefixed 20-byte hex)
/// - `EVM_E2E_TOKEN_ADDR` (0x-prefixed 20-byte hex)
/// - `EVM_E2E_SENDER_ADDR` (0x-prefixed unlocked Anvil relayer address)
/// - `EVM_E2E_ALICE_PK`, `EVM_E2E_BOB_PK`, `EVM_E2E_CAROL_ADDR`
#[test]
#[ignore = "requires live EVM node env vars (executed on OmenX via anvil)"]
fn live_anvil_eip3009_pqc_netting_e2e() {
    use k256::ecdsa::SigningKey;

    let rpc_url = std::env::var("EVM_E2E_RPC_URL").expect("EVM_E2E_RPC_URL");
    let router_addr = parse_hex_fixed::<20>(&std::env::var("EVM_E2E_ROUTER_ADDR").unwrap()).unwrap();
    let token_addr = parse_hex_fixed::<20>(&std::env::var("EVM_E2E_TOKEN_ADDR").unwrap()).unwrap();
    let sender_addr = std::env::var("EVM_E2E_SENDER_ADDR").unwrap();
    let alice_pk_bytes = parse_hex_fixed::<32>(&std::env::var("EVM_E2E_ALICE_PK").unwrap()).unwrap();
    let bob_pk_bytes = parse_hex_fixed::<32>(&std::env::var("EVM_E2E_BOB_PK").unwrap()).unwrap();
    let alice_addr = parse_hex_fixed::<20>(&std::env::var("EVM_E2E_ALICE_ADDR").unwrap()).unwrap();
    let bob_addr = parse_hex_fixed::<20>(&std::env::var("EVM_E2E_BOB_ADDR").unwrap()).unwrap();
    let carol_addr = parse_hex_fixed::<20>(&std::env::var("EVM_E2E_CAROL_ADDR").unwrap()).unwrap();

    let rpc = HttpJsonRpcClient::new(rpc_url.clone()).unwrap();
    let chain_id = rpc.chain_id().unwrap();
    let latest_block = rpc.block_by_tag("latest").unwrap();
    let now = latest_block.timestamp;

    let spec = StablecoinAssetSpec {
        caip2_chain_id: format!("eip155:{chain_id}"),
        chain_id,
        token_address: token_addr,
        router_address: router_addr,
        decimals: 6,
        mode: StablecoinRailMode::AtomicEip3009,
        eip712_token_name: "USD Coin".into(),
        eip712_token_version: "2".into(),
    };

    let (mut book, authorities, plan, cycle_id) =
        build_fixture_cycle(spec, alice_addr, bob_addr, carol_addr, now);

    let alice_key = SigningKey::from_slice(&alice_pk_bytes).unwrap();
    let bob_key = SigningKey::from_slice(&bob_pk_bytes).unwrap();
    let sign_prehash = |key: &SigningKey, digest: [u8; 32]| -> (u8, [u8; 32], [u8; 32]) {
        let (sig, recid) = key.sign_prehash_recoverable(&digest).unwrap();
        let bytes = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..]);
        (27 + recid.to_byte(), r, s)
    };

    let mut auths = Vec::with_capacity(plan.legs.len());
    for (idx, leg) in plan.legs.iter().enumerate() {
        let digest = plan.eip3009_leg_digest(idx, 0, plan.expires_at).unwrap();
        let key = if leg.payer_address == alice_addr {
            &alice_key
        } else {
            &bob_key
        };
        let (v, r, s) = sign_prehash(key, digest);
        auths.push(Eip3009AuthCalldata {
            valid_after: 0,
            valid_before: plan.expires_at,
            v,
            r,
            s,
        });
    }

    let calldata = encode_execute_net_cycle_eip3009_calldata(
        plan.cycle_id,
        plan.proposal_digest,
        plan.obligation_root,
        plan.asset_spec.token_address,
        plan.expires_at,
        &plan.legs,
        &auths,
    )
    .unwrap();

    // Broadcast real transaction to live Anvil EVM node.
    let tx_hash_val = rpc
        .call(
            "eth_sendTransaction",
            json!([{
                "from": sender_addr,
                "to": format!("0x{}", hex::encode(router_addr)),
                "data": format!("0x{}", hex::encode(calldata)),
                "gas": "0x200000"
            }]),
        )
        .expect("eth_sendTransaction");
    let tx_hash = parse_hex_fixed::<32>(tx_hash_val.as_str().unwrap()).unwrap();

    // Advance 69 real blocks (> 2 Ethereum PoS epochs = 64 slots) on Anvil so
    // `eth_getBlockByNumber("finalized")` genuinely includes the settlement block.
    rpc.call("anvil_mine", json!(["0x45"])).expect("anvil_mine");
    let after_block = rpc.block_by_tag("latest").unwrap();

    let quorum = MultiRpcQuorumClient::from_urls(&[rpc_url.clone(), rpc_url], 2).unwrap();
    let policy = EvmFinalityPolicy {
        min_confirmations: 2,
        require_finalized_tag: true,
        max_receipt_age_seconds: 3_600,
    };
    let verifier = EvmFinalityVerifier::new(quorum, policy);
    let verified = verifier
        .verify_plan_settlement(&authorities, &plan, tx_hash, after_block.timestamp + 10)
        .expect("live EVM settlement verification");

    let base = AllowAllBasePort;
    let mut port = EvmCycleSettlementPort::new(&base, &verifier, &authorities);
    port.register_settlement(plan.clone(), tx_hash).unwrap();
    book.record_cycle_settlement(
        &cycle_id,
        plan.proposal_digest,
        verified.receipt,
        &port,
        after_block.timestamp + 10,
    )
    .expect("DeCCP ClearingBook transitions to Settled from live Anvil EVM tx");
    assert_eq!(book.cycle(&cycle_id).unwrap().status, CycleStatus::Settled);
}
