mod common;
use common::*;
use std::collections::BTreeMap;

use deccp_core::{
    pqc::{NettingConservationOpenings, PqcNettingConservationProof},
    AuthorityMember, AuthoritySet, CcpCapitalization, ClearingBook, ClearingObligation,
    CollateralLot, CycleStatus, EligibilityAttestation, Identifier, MarginUpdate, NettingMode,
    OpenCycleRequest, ParticipantAdmission, QuorumApproval,
};
use deccp_evm_settlement::{
    abi::{encode_execute_net_cycle_eip3009_calldata, Eip3009AuthCalldata},
    rpc::{parse_hex_fixed, EvmRpcEndpoint, HttpJsonRpcClient, MultiRpcQuorumClient},
    EvmCycleSettlementPort, EvmFinalityPolicy, EvmFinalityVerifier, ParticipantSettlementEndpoint,
    StablecoinAssetSpec, StablecoinRailMode, StablecoinSettlementPlan,
};
use serde_json::json;
use zkfmi_crypto::{
    commitment::{HashOpening, OPENING_SALT_BYTES},
    hybrid::signature::HybridSigner,
    key::KeyPurpose,
    mode::{DeploymentCryptoPolicy, PqcMode},
    pqc_proof::AmountOpening,
    suite::Version,
};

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
            let app = QuorumApproval::sign(
                &authorities,
                adm.statement_digest().unwrap(),
                &[(id(1), &gov1)],
            )
            .unwrap();
            book.admit_participant(adm, &base, &app, &base, now)
                .unwrap();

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
    let router_addr =
        parse_hex_fixed::<20>(&std::env::var("EVM_E2E_ROUTER_ADDR").unwrap()).unwrap();
    let token_addr = parse_hex_fixed::<20>(&std::env::var("EVM_E2E_TOKEN_ADDR").unwrap()).unwrap();
    let sender_addr = std::env::var("EVM_E2E_SENDER_ADDR").unwrap();
    let alice_pk_bytes =
        parse_hex_fixed::<32>(&std::env::var("EVM_E2E_ALICE_PK").unwrap()).unwrap();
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
