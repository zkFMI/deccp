//! Cross-language golden vector, ABI offset/selector, and security-invariant tests
//! for `deccp_evm_settlement::pq_evm`.

use deccp_evm_settlement::abi::keccak256;
use deccp_evm_settlement::{
    compute_relayer_commitment, compute_vault_scoped_commitment, encode_authorize_digest_calldata,
    encode_commit_authorization_calldata, encode_commit_cycle_batch_calldata,
    encode_execute_pq_call_calldata,
    encode_execute_pq_multi_token_net_cycle_eip3009_bytes_calldata,
    encode_execute_pq_net_cycle_eip3009_bytes_calldata, relayer_scope, verify_wots_merkle,
    EvmSettlementError, MultiTokenNetLegAbi, PqLegRevealCalldata, PqWotsSignature,
    StablecoinNetLeg, WotsMerkleKeyTree, WOTS_SIG_BYTES,
};

fn read_u64_word(buf: &[u8], byte_offset: usize) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(&buf[byte_offset + 24..byte_offset + 32]);
    u64::from_be_bytes(word)
}

#[test]
fn cross_language_foundry_golden_vector_matches_all_elements() {
    let master_seed = keccak256(b"DECCP:PQ-VECTOR-SEED:v1");
    let key_salt = keccak256(b"DECCP:PQ-VECTOR-SALT:v1");
    let msg_digest = keccak256(b"DECCP:PQ-VECTOR-MSG:v1");

    let mut tree = WotsMerkleKeyTree::generate(master_seed, key_salt, 3, 31337).unwrap();
    assert_eq!(
        hex::encode(tree.merkle_root()),
        "637ee7bff42adeeab5f62abe620899c3166b1e0b366ed3e90ab2703b655832f8"
    );

    let sig = tree.sign_at_leaf(2, msg_digest).unwrap();
    assert_eq!(sig.wots_sig.len(), WOTS_SIG_BYTES);
    assert_eq!(
        hex::encode(keccak256(&sig.wots_sig)),
        "d6a11c2736699783afc76ba6543af2e16cd3dd583b7a24f793a7f903bc85c046"
    );
    assert_eq!(sig.merkle_proof.len(), 3);
    assert_eq!(
        hex::encode(sig.merkle_proof[0]),
        "2e8e9db6e53e2fc22cbee9e9f44e9d5eaebbf185b0f5e87af66c47636b56798b"
    );
    assert_eq!(
        hex::encode(sig.merkle_proof[1]),
        "d61fb16633186c1b1831914f0e92f30aca7f328fea343bbca78635b92b8ecb8a"
    );
    assert_eq!(
        hex::encode(sig.merkle_proof[2]),
        "e6b827864f65d070af521a85ef00090007b848ee000694216bbaced98f61757d"
    );

    assert!(verify_wots_merkle(
        tree.merkle_root(),
        key_salt,
        3,
        31337,
        msg_digest,
        &sig
    ));
}

#[test]
fn leaf_burn_tamper_and_leaf_range_validation_enforced() {
    let seed = keccak256(b"seed-tamper");
    let salt = keccak256(b"salt-tamper");
    let msg = keccak256(b"msg-tamper");

    let mut tree = WotsMerkleKeyTree::generate(seed, salt, 2, 43114).unwrap();
    assert_eq!(tree.max_leaves(), 4);
    assert_eq!(tree.remaining_leaves(), 4);

    let sig = tree.sign_next(msg).unwrap();
    assert_eq!(sig.leaf_index, 0);
    assert!(tree.is_leaf_used(0));
    assert_eq!(tree.remaining_leaves(), 3);
    assert!(tree.sign_at_leaf(0, msg).is_err());

    let mut bad_sig = sig.clone();
    bad_sig.wots_sig[17] ^= 0x01;
    assert!(!verify_wots_merkle(
        tree.merkle_root(),
        salt,
        2,
        43114,
        msg,
        &bad_sig
    ));

    let mut bad_proof = sig.clone();
    bad_proof.merkle_proof[0][0] ^= 0x80;
    assert!(!verify_wots_merkle(
        tree.merkle_root(),
        salt,
        2,
        43114,
        msg,
        &bad_proof
    ));

    assert!(!verify_wots_merkle(
        tree.merkle_root(),
        salt,
        2,
        1,
        msg,
        &sig
    ));

    // Out-of-range leaf_index relative to merkle_proof.len() (height=2 => max 4 leaves)
    let out_of_range = PqWotsSignature {
        leaf_index: 4,
        wots_sig: sig.wots_sig.clone(),
        merkle_proof: sig.merkle_proof.clone(),
    };
    assert_eq!(
        encode_authorize_digest_calldata(msg, &out_of_range, [0x11u8; 32]),
        Err(EvmSettlementError::InvalidEndpoint)
    );
}

#[test]
fn abi_selectors_dynamic_offsets_and_eip3009_window_validation() {
    let seed = keccak256(b"seed-abi");
    let salt = keccak256(b"salt-abi");
    let msg = keccak256(b"msg-abi");
    let mut tree_h1 = WotsMerkleKeyTree::generate(seed, salt, 1, 1).unwrap();
    let mut tree_h3 = WotsMerkleKeyTree::generate(seed, salt, 3, 1).unwrap();
    let sig_h1 = tree_h1.sign_next(msg).unwrap();
    let sig_h3 = tree_h3.sign_next(msg).unwrap();

    // 1. commitAuthorization
    let comm_call = encode_commit_authorization_calldata([0xabu8; 32]);
    assert_eq!(comm_call.len(), 36);
    assert_eq!(
        &comm_call[..4],
        &keccak256(b"commitAuthorization(bytes32)")[..4]
    );

    // 2. authorizeDigest: selector 0xf14c9ec7, offsets 160 and 2336
    let auth_call = encode_authorize_digest_calldata(msg, &sig_h3, [0x44u8; 32]).unwrap();
    assert_eq!(hex::encode(&auth_call[..4]), "f14c9ec7");
    assert_eq!(read_u64_word(&auth_call, 4 + 64), 160);
    assert_eq!(read_u64_word(&auth_call, 4 + 96), 2336);
    assert_eq!(read_u64_word(&auth_call, 4 + 160), WOTS_SIG_BYTES as u64);
    assert_eq!(read_u64_word(&auth_call, 4 + 2336), 3);

    // 3. executePqCall across 0, 31, 32, 33 byte data lengths
    for (data_len, exp_sig_off, exp_proof_off) in [
        (0usize, 256u64, 2432u64),
        (31, 288, 2464),
        (32, 288, 2464),
        (33, 320, 2496),
    ] {
        let data = vec![0x5au8; data_len];
        let call =
            encode_execute_pq_call_calldata([0xaau8; 20], 0, &data, &sig_h3, [0x44u8; 32]).unwrap();
        assert_eq!(hex::encode(&call[..4]), "0ebf5755");
        assert_eq!(read_u64_word(&call, 4 + 64), 224);
        assert_eq!(read_u64_word(&call, 4 + 128), exp_sig_off);
        assert_eq!(read_u64_word(&call, 4 + 160), exp_proof_off);
    }

    // 4. commitCycleBatch (2 vaults): selector 0xaa13fd6a, offsets 96 and 192
    let vault0 = [0x11u8; 20];
    let vault1 = [0x12u8; 20];
    let exec = [0x22u8; 20];
    let relayer = [0x33u8; 20];
    let c0 =
        compute_vault_scoped_commitment(1, vault0, exec, relayer_scope(relayer), msg, [1u8; 32]);
    let c1 =
        compute_vault_scoped_commitment(1, vault1, exec, relayer_scope(relayer), msg, [2u8; 32]);
    let rel_comm =
        compute_relayer_commitment(1, exec, relayer, [0x55u8; 32], [0x66u8; 32], [0x77u8; 32]);
    let batch = encode_commit_cycle_batch_calldata(rel_comm, &[vault0, vault1], &[c0, c1]).unwrap();
    assert_eq!(hex::encode(&batch[..4]), "aa13fd6a");
    assert_eq!(read_u64_word(&batch, 4 + 32), 96);
    assert_eq!(read_u64_word(&batch, 4 + 64), 192);

    // 5. Mode 3 (2 legs, proof len 1 & 3): selector 0x130483be, offsets 320, 608, 704, 800
    let rev0 = PqLegRevealCalldata {
        digest: msg,
        signature: sig_h1,
        salt: [1u8; 32],
    };
    let rev1 = PqLegRevealCalldata {
        digest: msg,
        signature: sig_h3,
        salt: [2u8; 32],
    };
    let legs = vec![
        StablecoinNetLeg {
            payer_id: [1u8; 32],
            payee_id: [2u8; 32],
            payer_address: vault0,
            payee_address: [0x88u8; 20],
            amount_base_units: 1_000_000,
            instruction_context_digest: [0x91u8; 32],
        },
        StablecoinNetLeg {
            payer_id: [3u8; 32],
            payee_id: [2u8; 32],
            payer_address: vault1,
            payee_address: [0x88u8; 20],
            amount_base_units: 2_000_000,
            instruction_context_digest: [0x92u8; 32],
        },
    ];
    let mode3 = encode_execute_pq_net_cycle_eip3009_bytes_calldata(
        [0x55u8; 32],
        [0x66u8; 32],
        [0x77u8; 32],
        [0xaau8; 20],
        1_800_000_000,
        [0xbbu8; 32],
        &legs,
        &[0, 10],
        &[1_800_000_000, 1_800_000_000],
        &[rev0.clone(), rev1.clone()],
    )
    .unwrap();
    assert_eq!(hex::encode(&mode3[..4]), "130483be");
    assert_eq!(read_u64_word(&mode3, 4 + 192), 320);
    assert_eq!(read_u64_word(&mode3, 4 + 224), 608);
    assert_eq!(read_u64_word(&mode3, 4 + 256), 704);
    assert_eq!(read_u64_word(&mode3, 4 + 288), 800);
    // Reveals array element offsets (relative to after length word at 4+800+32): 64 and 2464
    assert_eq!(read_u64_word(&mode3, 4 + 800 + 32), 64);
    assert_eq!(read_u64_word(&mode3, 4 + 800 + 64), 2464);

    // Invalid EIP-3009 window (valid_before > deadline or valid_before < valid_after + 2) must fail
    assert_eq!(
        encode_execute_pq_net_cycle_eip3009_bytes_calldata(
            [0x55u8; 32],
            [0x66u8; 32],
            [0x77u8; 32],
            [0xaau8; 20],
            100,
            [0xbbu8; 32],
            &legs[..1],
            &[99],
            &[100],
            std::slice::from_ref(&rev0),
        ),
        Err(EvmSettlementError::InvalidTimeWindow)
    );

    // 6. Mode 6 (2 legs, proof len 1 & 3): selector 0xce000ef1, offsets 320, 672, 768, 864, 5824
    let mt_legs = vec![
        MultiTokenNetLegAbi {
            token_address: [0xaau8; 20],
            payer_address: vault0,
            payee_address: vault1,
            amount_base_units: 1_000_000,
            instruction_context_digest: [0x91u8; 32],
        },
        MultiTokenNetLegAbi {
            token_address: [0xbbu8; 20],
            payer_address: vault1,
            payee_address: vault0,
            amount_base_units: 920_000,
            instruction_context_digest: [0x92u8; 32],
        },
    ];
    let mode6 = encode_execute_pq_multi_token_net_cycle_eip3009_bytes_calldata(
        [0x55u8; 32],
        [0x66u8; 32],
        [0x77u8; 32],
        1_800_000_000,
        [0xbbu8; 32],
        &mt_legs,
        &[0, 0],
        &[1_800_000_000, 1_800_000_000],
        &[rev0.clone(), rev1.clone()],
        &[rev1.clone(), rev0.clone()],
    )
    .unwrap();
    assert_eq!(hex::encode(&mode6[..4]), "ce000ef1");
    assert_eq!(read_u64_word(&mode6, 4 + 160), 320);
    assert_eq!(read_u64_word(&mode6, 4 + 192), 672);
    assert_eq!(read_u64_word(&mode6, 4 + 224), 768);
    assert_eq!(read_u64_word(&mode6, 4 + 256), 864);
    assert_eq!(read_u64_word(&mode6, 4 + 288), 5824);

    assert_eq!(
        encode_execute_pq_multi_token_net_cycle_eip3009_bytes_calldata(
            [0x55u8; 32],
            [0x66u8; 32],
            [0x77u8; 32],
            100,
            [0xbbu8; 32],
            &mt_legs[..1],
            &[0],
            &[101],
            std::slice::from_ref(&rev0),
            std::slice::from_ref(&rev1),
        ),
        Err(EvmSettlementError::InvalidTimeWindow)
    );
}
