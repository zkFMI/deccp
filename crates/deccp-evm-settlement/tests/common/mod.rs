#![allow(dead_code, unused_imports)]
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

pub fn id(tag: u8) -> Identifier {
    [tag; 32]
}

pub fn addr(tag: u8) -> EvmAddress {
    let mut a = [0u8; 20];
    a[19] = tag;
    a
}

pub fn make_key_record(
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

pub struct AllowAllBasePort;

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

pub struct InMemoryRpc {
    pub name: String,
    pub chain_id: u64,
    pub latest: EvmBlockHeader,
    pub finalized: EvmBlockHeader,
    pub blocks: BTreeMap<u64, EvmBlockHeader>,
    pub receipts: BTreeMap<[u8; 32], EvmTxReceipt>,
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

pub fn build_fixture_cycle(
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
        book.post_collateral_for_policy(
            Some(&policy),
            lot,
            &base,
            Some((&pqc_cov, &openings)),
            now,
        )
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

pub fn synthetic_cycle_receipt(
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
    cycle_data.extend_from_slice(&word_u64(u64::from(
        plan.asset_spec.mode.router_mode_code(),
    )));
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
