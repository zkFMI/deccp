use super::*;
use crate::{
    rpc::{EvmBlockHeader, EvmTxReceipt},
    ParticipantSettlementEndpoint, StablecoinAssetSpec,
};
use deccp_core::{
    AuthorityMember, AuthoritySet, ClearingLeg, NettingMode, NettingProposal, QuorumApproval,
};
use zkfmi_crypto::{
    hybrid::signature::HybridSigner,
    key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
    suite::{Suite, SuiteId},
    traits::Signer as _,
};

fn id(b: u8) -> Identifier {
    [b; 32]
}

fn addr(b: u8) -> EvmAddress {
    let mut a = [0u8; 20];
    a[19] = b;
    a
}

struct PreflightRpc {
    succeed: bool,
}

impl EvmRpcEndpoint for PreflightRpc {
    fn endpoint_name(&self) -> &str {
        "preflight-rpc"
    }
    fn chain_id(&self) -> Result<u64, EvmSettlementError> {
        Ok(1)
    }
    fn block_by_tag(&self, _: &str) -> Result<EvmBlockHeader, EvmSettlementError> {
        Err(EvmSettlementError::RpcError("unused".into()))
    }
    fn block_by_number(&self, _: u64) -> Result<EvmBlockHeader, EvmSettlementError> {
        Err(EvmSettlementError::RpcError("unused".into()))
    }
    fn transaction_receipt(&self, _: [u8; 32]) -> Result<Option<EvmTxReceipt>, EvmSettlementError> {
        Ok(None)
    }
    fn eth_call(&self, _: EvmAddress, calldata: &[u8]) -> Result<Vec<u8>, EvmSettlementError> {
        assert!(calldata.len() > 4);
        if self.succeed {
            Ok(Vec::new())
        } else {
            Err(EvmSettlementError::RpcError(
                "execution reverted: blacklisted".into(),
            ))
        }
    }
}

#[test]
fn csv_renetting_exclusion_preflight_and_iso20022_export() {
    let a = id(1);
    let b = id(2);
    let c = id(3);
    let csv = format!(
        "obligation_id,payer_id_hex,payee_id_hex,amount_base_units\n\
         ob-1,{},{},100000000\n\
         ob-2,{},{},70000000\n\
         ob-3,{},{},50000000\n",
        hex::encode(a),
        hex::encode(b),
        hex::encode(b),
        hex::encode(c),
        hex::encode(c),
        hex::encode(a),
    );
    let obligations = parse_obligations_csv(&csv).unwrap();
    assert_eq!(obligations.len(), 3);

    let endpoints = BTreeMap::from([(a, addr(0x11)), (b, addr(0x22)), (c, addr(0x33))]);
    // Full 3-way netting: A net -50, B net +30, C net +20 -> 2 net legs instead of 3!
    let legs =
        compute_multilateral_net_legs(id(9), &obligations, &BTreeSet::new(), &endpoints).unwrap();
    assert_eq!(legs.len(), 2);
    let total_net: u128 = legs.iter().map(|l| l.amount_base_units).sum();
    assert_eq!(total_net, 50_000_000);

    // Exclude C (e.g. timed out) -> only ob-1 (A -> B, 100 USDC) survives!
    let surviving =
        compute_multilateral_net_legs(id(10), &obligations, &BTreeSet::from([c]), &endpoints)
            .unwrap();
    assert_eq!(surviving.len(), 1);
    assert_eq!(surviving[0].payer_id, a);
    assert_eq!(surviving[0].payee_id, b);
    assert_eq!(surviving[0].amount_base_units, 100_000_000);

    // Verify CSV + ISO 20022 pain.001 + camt.053 outputs contain exact fixed-point decimals
    let out_csv = export_net_legs_csv(id(9), "USDC", 6, &legs);
    assert!(out_csv.contains("30.000000") && out_csv.contains("20.000000"));
    let pain =
        export_iso20022_pain001_xml("MSG-001", "2026-12-16T08:00:00Z", "USDC", 6, &legs).unwrap();
    assert!(pain.contains("<CtrlSum>50.000000</CtrlSum>"));
    assert!(pain.contains("<NbOfTxs>2</NbOfTxs>"));
    assert!(pain.contains("<InitgPty><Nm>DeCCP</Nm></InitgPty>"));
    assert!(pain.contains("Ccy=\"USD\""));
    assert!(pain.contains("EVM-B32"));
    let camt = export_iso20022_camt053_xml(
        "STMT-001",
        "2026-12-16T08:05:00Z",
        id(0xAA),
        "USDC",
        6,
        &legs,
    );
    assert!(camt.contains(&format!("evm_tx=0x{}", hex::encode(id(0xAA)))));
    assert!(camt.contains("<BkTxCd>"));
    assert!(camt.contains("<DbtrAcct>"));
    assert!(camt.contains("<CdtrAcct>"));
    assert!(camt.contains(&format!("<TxId>{}</TxId>", iso_tx_id(&id(0xAA)))));
    assert_eq!(iso_tx_id(&id(0xAA)).len(), 35);
    assert_eq!(iso_evm_account_id(&addr(0x11)).len(), 32);

    // RFC-4180 CSV parser: handles quoted newlines, preserves inner spaces, rejects trailing junk after closing quote
    let quoted_csv = format!(
        "obligation_id,payer_id_hex,payee_id_hex,amount_base_units\n\"ob\n 1 \",{},{},100\n",
        hex::encode(a),
        hex::encode(b),
    );
    let parsed = parse_obligations_csv(&quoted_csv).unwrap();
    assert_eq!(parsed[0].obligation_id, "ob\n 1 ");
    let bad_csv = format!(
        "obligation_id,payer_id_hex,payee_id_hex,amount_base_units\n\"ob1\"junk,{},{},100\n",
        hex::encode(a),
        hex::encode(b),
    );
    assert!(parse_obligations_csv(&bad_csv).is_err());
}

#[test]
fn coordinator_collects_signatures_detects_missing_and_runs_preflight() {
    let now = 1_700_000_000u64;
    let spec = StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x99));
    let rail_id = spec.rail_id().unwrap();
    let asset_id = spec.asset_id().unwrap();
    let gov = HybridSigner::generate().unwrap();
    let p1 = HybridSigner::generate().unwrap();
    let p2 = HybridSigner::generate().unwrap();
    let mk_key = |who: &str, kid: &str, purpose: KeyPurpose, s: &HybridSigner| KeyRecord {
        participant_id: ParticipantId::new(who).unwrap(),
        key_id: KeyId::new(kid).unwrap(),
        suite: Suite::new(SuiteId::Ed25519MlDsa65),
        key_version: 1,
        purpose,
        public_key: s.public_key(),
        not_before: 1,
        not_after: now + 10_000,
        revoked_at: None,
        rotation_proof: None,
        dekyx_binding: None,
    };
    let authorities = AuthoritySet {
        epoch: 1,
        threshold: 1,
        members: vec![AuthorityMember {
            member_id: id(1),
            key: mk_key("gov", "gk1", KeyPurpose::Governance, &gov),
        }],
    };
    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        id(11),
        ParticipantSettlementEndpoint::sign_new(
            id(11),
            rail_id,
            addr(0x11),
            None,
            1,
            now + 10_000,
            mk_key("p1", "k1", KeyPurpose::Attestation, &p1),
            &p1,
        )
        .unwrap(),
    );
    endpoints.insert(
        id(12),
        ParticipantSettlementEndpoint::sign_new(
            id(12),
            rail_id,
            addr(0x12),
            None,
            1,
            now + 10_000,
            mk_key("p2", "k2", KeyPurpose::Attestation, &p2),
            &p2,
        )
        .unwrap(),
    );
    let proposal = NettingProposal {
        cycle_id: id(40),
        mode: NettingMode::NetNet,
        obligation_root: id(41),
        legs: vec![ClearingLeg {
            payer_id: id(11),
            payee_id: id(12),
            asset_id,
            amount: 25_000_000,
            instruction_context_digest: id(42),
        }],
        risk_debits: BTreeMap::new(),
        proposal_digest: id(43),
    };
    let approval =
        QuorumApproval::sign(&authorities, proposal.proposal_digest, &[(id(1), &gov)]).unwrap();
    let plan = StablecoinSettlementPlan::from_netting_proposal(
        id(70),
        spec,
        &proposal,
        id(44),
        &authorities,
        approval,
        &endpoints,
        now + 600,
        now,
    )
    .unwrap();

    let mut coord = SettlementCoordinator::new(plan.clone());
    assert_eq!(coord.state(), CoordinatorState::CollectingSignatures);
    assert_eq!(coord.missing_payers(), BTreeSet::from([id(11)]));

    coord
        .submit_leg_authorization(
            0,
            addr(0x11),
            plan.legs[0].instruction_context_digest,
            LegAuthorizationSubmission::Eip3009(Eip3009AuthCalldata {
                valid_after: 0,
                valid_before: now + 600,
                v: 27,
                r: id(0xAA),
                s: [0x11u8; 32], // low-s valid secp256k1 scalar
            }),
            now + 5,
        )
        .unwrap();
    assert_eq!(coord.state(), CoordinatorState::ReadyForPreflight);
    assert!(coord.missing_payers().is_empty());

    // Failing preflight keeps state ReadyForPreflight
    assert!(matches!(
        coord.preflight_simulate(&PreflightRpc { succeed: false }, now + 6),
        Err(CoordinatorError::PreflightFailed(_))
    ));
    assert_eq!(coord.state(), CoordinatorState::ReadyForPreflight);

    // Passing preflight produces ready calldata and transitions to PreflightPassed
    let pre = coord
        .preflight_simulate(&PreflightRpc { succeed: true }, now + 6)
        .unwrap();
    assert_eq!(coord.state(), CoordinatorState::PreflightPassed);
    assert_eq!(pre.router_address, addr(0x99));
    assert!(pre.calldata.len() > 4);
}
