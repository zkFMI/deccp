//! Cross-language v2 golden vector, ABI offset/selector, durable WAL signer,
//! redacted Debug, reserved rotation leaf, and security-invariant tests.

use std::time::{SystemTime, UNIX_EPOCH};

use deccp_evm_settlement::abi::keccak256;
use deccp_evm_settlement::{
    compute_mode3_cycle_leg_digest, compute_relayer_commitment, compute_rotation_digest,
    compute_vault_scoped_commitment, encode_authorize_digest_calldata,
    encode_commit_authorization_calldata, encode_commit_cycle_batch_calldata,
    encode_execute_pq_call_calldata, encode_execute_pq_erc20_call_calldata,
    encode_execute_pq_multi_token_net_cycle_eip3009_bytes_calldata,
    encode_execute_pq_net_cycle_eip3009_bytes_calldata, encode_revoke_authorized_digest_calldata,
    encode_rotate_merkle_root_calldata, relayer_scope, verify_wots_merkle, DurableWotsSigner,
    EvmSettlementError, LeafLifecycleState, MultiTokenNetLegAbi, PqLegRevealCalldata,
    PqWotsSignature, StablecoinNetLeg, WotsMerkleKeyTree, MAX_PQ_NETTING_LEGS, WOTS_SIG_BYTES,
};

fn read_u64_word(buf: &[u8], byte_offset: usize) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(&buf[byte_offset + 24..byte_offset + 32]);
    u64::from_be_bytes(word)
}

#[test]
fn cross_language_foundry_v2_golden_vector_matches_all_elements() {
    let master_seed = keccak256(b"DECCP:PQ-VECTOR-SEED:v2");
    let key_salt = keccak256(b"DECCP:PQ-VECTOR-SALT:v2");
    let msg_digest = keccak256(b"DECCP:PQ-VECTOR-MSG:v2");
    let vault_addr: [u8; 20] = hex::decode("8F1B1fB0cBCf4C3dF0e2C9e000FFff08c8E7d437")
        .unwrap()
        .try_into()
        .unwrap();

    let mut tree =
        WotsMerkleKeyTree::generate(master_seed, key_salt, 3, 31337, vault_addr, 0).unwrap();

    // Verify Debug output redacts master_seed completely
    let debug_str = format!("{tree:?}");
    assert!(debug_str.contains("<REDACTED>"));
    assert!(!debug_str.contains(&hex::encode(master_seed)));

    assert_eq!(
        hex::encode(tree.merkle_root()),
        "bd1b2b384086a3bb4375ce1e8f659b1b0e100d70376f19d0bbeac2491445d721"
    );

    let sig = tree.sign_at_leaf(2, msg_digest).unwrap();
    assert_eq!(sig.wots_sig.len(), WOTS_SIG_BYTES);
    assert_eq!(
        hex::encode(keccak256(&sig.wots_sig)),
        "a3b107f7dc7e1b39b064b4cc7b0694932b3e426346ab4622655cec39b43e0578"
    );
    assert_eq!(sig.merkle_proof.len(), 3);
    assert_eq!(
        hex::encode(sig.merkle_proof[0]),
        "5b5820112b37c1951aa00ae07257280d74c1f81551db92b3bab0f5a8c326bec3"
    );
    assert_eq!(
        hex::encode(sig.merkle_proof[1]),
        "10ea1a3c9dba5b3899632967c8b49c3c602a71efd5766565df2dee5b4ce78bc0"
    );
    assert_eq!(
        hex::encode(sig.merkle_proof[2]),
        "693287b3699b405033440b472e4b7cb88abcd24672705d4547c3b3ead25609c2"
    );

    assert!(verify_wots_merkle(
        tree.merkle_root(),
        key_salt,
        3,
        31337,
        vault_addr,
        0,
        msg_digest,
        &sig
    ));
    // Wrong vault address or wrong epoch must fail verification
    assert!(!verify_wots_merkle(
        tree.merkle_root(),
        key_salt,
        3,
        31337,
        [0x99u8; 20],
        0,
        msg_digest,
        &sig
    ));
    assert!(!verify_wots_merkle(
        tree.merkle_root(),
        key_salt,
        3,
        31337,
        vault_addr,
        1,
        msg_digest,
        &sig
    ));
}

#[test]
fn durable_wal_signer_prevents_restart_and_concurrent_leaf_reuse() {
    let seed = keccak256(b"durable-seed");
    let salt = keccak256(b"durable-salt");
    let vault = [0x42u8; 20];
    let msg0 = keccak256(b"durable-msg-0");
    let msg1 = keccak256(b"durable-msg-1");
    let msg2 = keccak256(b"durable-msg-2");

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("deccp-wots-wal-test-{unique}"));
    let journal = dir.join("vault-epoch0.json");

    // 1. Open with height=2 (4 leaves: 0,1,2 regular; leaf 3 reserved for rotation)
    //    Reconcile leaf 0 as already burned on-chain.
    {
        let tree = WotsMerkleKeyTree::generate(seed, salt, 2, 43114, vault, 0).unwrap();
        let mut signer = DurableWotsSigner::open(tree, &journal, &[0]).unwrap();
        assert_eq!(signer.remaining_regular_leaves(), 2);
        assert_eq!(
            signer.leaf_state(0),
            Some(&LeafLifecycleState::SyncedOnchainUsed)
        );

        // Concurrent open on same journal must fail due to exclusive lock
        let tree_dup = WotsMerkleKeyTree::generate(seed, salt, 2, 43114, vault, 0).unwrap();
        assert!(DurableWotsSigner::open(tree_dup, &journal, &[]).is_err());

        // Sign leaf 1 durably -> reserved BEFORE signing
        let sig1 = signer.sign_next_durable(msg0).unwrap();
        assert_eq!(sig1.leaf_index, 1);
        assert!(matches!(
            signer.leaf_state(1),
            Some(LeafLifecycleState::Reserved { .. })
        ));
        signer.mark_submitted(1, [0xabu8; 32]).unwrap();
        signer.mark_confirmed(1, [0xabu8; 32]).unwrap();
    }

    // 2. Simulate crash/restart: reload fresh tree against same journal.
    //    Leaves 0 and 1 MUST stay permanently burned; next leaf MUST be 2;
    //    reserved leaf 3 MUST NOT be allocated to regular traffic!
    {
        let tree = WotsMerkleKeyTree::generate(seed, salt, 2, 43114, vault, 0).unwrap();
        let mut signer = DurableWotsSigner::open(tree, &journal, &[]).unwrap();
        assert_eq!(signer.remaining_regular_leaves(), 1);

        let sig2 = signer.sign_next_durable(msg1).unwrap();
        assert_eq!(sig2.leaf_index, 2);
        signer.mark_abandoned(2, "tx dropped").unwrap();

        // Regular leaves exhausted -> regular signing refused even though leaf 3 is unused!
        assert_eq!(signer.remaining_regular_leaves(), 0);
        assert_eq!(
            signer.sign_next_durable(msg2),
            Err(EvmSettlementError::InvalidEndpoint)
        );

        // Reserved leaf 3 cleanly signs root rotation to epoch 1!
        let rot_digest = compute_rotation_digest(43114, vault, 0, [0x77u8; 32], 3, [0x88u8; 32]);
        let rot_sig = signer.sign_rotation_durable(rot_digest).unwrap();
        assert_eq!(rot_sig.leaf_index, 3);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn abi_encoders_selectors_offsets_and_bounds_match_v2_contracts() {
    let seed = keccak256(b"seed-abi-v2");
    let salt = keccak256(b"salt-abi-v2");
    let vault = [0x11u8; 20];
    let exec = [0x22u8; 20];
    let router = [0x23u8; 20];
    let relayer = [0x33u8; 20];
    let msg = keccak256(b"msg-abi-v2");

    let mut tree_h2 = WotsMerkleKeyTree::generate(seed, salt, 2, 1, vault, 0).unwrap();
    let mut tree_h3 = WotsMerkleKeyTree::generate(seed, salt, 3, 1, vault, 0).unwrap();
    let sig_h2 = tree_h2.sign_next(msg).unwrap();
    let sig_h3 = tree_h3.sign_next(msg).unwrap();
    let rot_sig = tree_h3.sign_rotation(7, msg).unwrap();

    // Reserved leaf rejected for regular authorizeDigest, accepted for rotateMerkleRoot
    assert_eq!(
        encode_authorize_digest_calldata(msg, 1_800_000_000, &rot_sig, [0x44u8; 32]),
        Err(EvmSettlementError::InvalidEndpoint)
    );
    let rot_call =
        encode_rotate_merkle_root_calldata([0x55u8; 32], 4, [0x66u8; 32], &rot_sig, [0x44u8; 32])
            .unwrap();
    assert_eq!(
        &rot_call[..4],
        &keccak256(b"rotateMerkleRoot(bytes32,uint8,bytes32,uint32,bytes,bytes32[],bytes32)")[..4]
    );
    assert_eq!(read_u64_word(&rot_call, 4 + 128), 224);

    // authorizeDigest v2 (6 head words = 192 bytes)
    let auth_call =
        encode_authorize_digest_calldata(msg, 1_800_000_000, &sig_h3, [0x44u8; 32]).unwrap();
    assert_eq!(
        &auth_call[..4],
        &keccak256(b"authorizeDigest(bytes32,uint64,uint32,bytes,bytes32[],bytes32)")[..4]
    );
    assert_eq!(read_u64_word(&auth_call, 4 + 96), 192);
    assert_eq!(
        read_u64_word(&auth_call, 4 + 128),
        192 + 32 + WOTS_SIG_BYTES as u64
    );

    // revokeAuthorizedDigest + executePqErc20Call + executePqCall + commitAuthorization
    let rev_call = encode_revoke_authorized_digest_calldata(msg, &sig_h3, [0x44u8; 32]).unwrap();
    assert_eq!(
        &rev_call[..4],
        &keccak256(b"revokeAuthorizedDigest(bytes32,uint32,bytes,bytes32[],bytes32)")[..4]
    );
    let erc20_call =
        encode_execute_pq_erc20_call_calldata([0xaau8; 20], &[1, 2, 3, 4], &sig_h3, [0x44u8; 32])
            .unwrap();
    assert_eq!(
        &erc20_call[..4],
        &keccak256(b"executePqErc20Call(address,bytes,uint32,bytes,bytes32[],bytes32)")[..4]
    );
    let gen_call =
        encode_execute_pq_call_calldata([0xaau8; 20], 0, &[], &sig_h3, [0x44u8; 32]).unwrap();
    assert_eq!(read_u64_word(&gen_call, 4 + 64), 224);
    assert_eq!(encode_commit_authorization_calldata([0x11u8; 32]).len(), 36);

    // Full-cycle Mode 3 (with cycleBindingReveals) and MAX_PQ_NETTING_LEGS enforcement
    let leg = StablecoinNetLeg {
        payer_id: [1u8; 32],
        payee_id: [2u8; 32],
        payer_address: vault,
        payee_address: [0x88u8; 20],
        amount_base_units: 1_000_000,
        instruction_context_digest: [0x91u8; 32],
    };
    let cycle_digest = compute_mode3_cycle_leg_digest(
        1,
        exec,
        router,
        [0x55u8; 32],
        [0x66u8; 32],
        [0x77u8; 32],
        [0xaau8; 20],
        1_800_000_000,
        [0x88u8; 32],
        &leg,
    );
    let rev3009 = PqLegRevealCalldata {
        digest: msg,
        signature: sig_h2,
        salt: [1u8; 32],
    };
    let rev_cycle = PqLegRevealCalldata {
        digest: cycle_digest,
        signature: sig_h3,
        salt: [2u8; 32],
    };
    let comm = compute_vault_scoped_commitment(
        1,
        vault,
        exec,
        relayer_scope(relayer),
        msg,
        1_800_000_000,
        [1u8; 32],
    );
    let rel_comm = compute_relayer_commitment(
        1,
        exec,
        relayer,
        [0x55u8; 32],
        [0x66u8; 32],
        [0x77u8; 32],
        [0xaau8; 20],
        1_800_000_000,
        [0x88u8; 32],
        [0xbbu8; 32],
    );
    assert!(encode_commit_cycle_batch_calldata(rel_comm, &[vault], &[comm]).is_ok());

    let mode3 = encode_execute_pq_net_cycle_eip3009_bytes_calldata(
        [0x55u8; 32],
        [0x66u8; 32],
        [0x77u8; 32],
        [0xaau8; 20],
        1_800_000_000,
        [0xbbu8; 32],
        std::slice::from_ref(&leg),
        &[0],
        &[1_800_000_000],
        std::slice::from_ref(&rev3009),
        std::slice::from_ref(&rev_cycle),
    )
    .unwrap();
    assert_eq!(read_u64_word(&mode3, 4 + 192), 352);

    // Exceeding MAX_PQ_NETTING_LEGS must fail preflight
    let too_many_legs = vec![leg; MAX_PQ_NETTING_LEGS + 1];
    let too_many_afters = vec![0u64; MAX_PQ_NETTING_LEGS + 1];
    let too_many_befores = vec![1_800_000_000u64; MAX_PQ_NETTING_LEGS + 1];
    let too_many_revs = vec![rev3009.clone(); MAX_PQ_NETTING_LEGS + 1];
    assert_eq!(
        encode_execute_pq_net_cycle_eip3009_bytes_calldata(
            [0x55u8; 32],
            [0x66u8; 32],
            [0x77u8; 32],
            [0xaau8; 20],
            1_800_000_000,
            [0xbbu8; 32],
            &too_many_legs,
            &too_many_afters,
            &too_many_befores,
            &too_many_revs,
            &too_many_revs,
        ),
        Err(EvmSettlementError::InvalidSettlementPlan)
    );

    // Mode 6 valid encoding + invalid window rejection
    let mt_leg = MultiTokenNetLegAbi {
        token_address: [0xaau8; 20],
        payer_address: vault,
        payee_address: [0x88u8; 20],
        amount_base_units: 1_000_000,
        instruction_context_digest: [0x91u8; 32],
    };
    assert!(
        encode_execute_pq_multi_token_net_cycle_eip3009_bytes_calldata(
            [0x55u8; 32],
            [0x66u8; 32],
            [0x77u8; 32],
            1_800_000_000,
            [0xbbu8; 32],
            std::slice::from_ref(&mt_leg),
            &[0],
            &[1_800_000_000],
            std::slice::from_ref(&rev3009),
            std::slice::from_ref(&rev_cycle),
        )
        .is_ok()
    );

    let out_of_range = PqWotsSignature {
        leaf_index: 4,
        wots_sig: rev3009.signature.wots_sig.clone(),
        merkle_proof: rev3009.signature.merkle_proof.clone(),
    };
    assert_eq!(
        encode_authorize_digest_calldata(msg, 1_800_000_000, &out_of_range, [1u8; 32]),
        Err(EvmSettlementError::InvalidEndpoint)
    );
}
