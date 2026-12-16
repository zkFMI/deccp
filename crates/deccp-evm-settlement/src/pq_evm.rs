//! Post-Quantum EVM settlement authorization layer (DeCCP Domain-Separated
//! Winternitz-Keccak256 v1 tweaked hash-chain OTS, `w=16`, 67 chains — distinct
//! from RFC 8391 bitmask WOTS+ — inside a Merkle tree + anti-frontrun Commit-Reveal
//! + ABI calldata encoders).
//!
//! Byte-for-byte compatible with `contracts/src/PqHashVaultAccount.sol` and
//! `contracts/src/PqNettingExecutor.sol`.
//!
//! Note on integer ranges: `chain_id`, `nonce`, `valid_after`, and `valid_before`
//! use `u64`, and `value_wei` / `amount_base_units` use `u128` (zero-extended to
//! 256-bit EVM words), covering all standard EVM chain IDs, timestamps, and
//! stablecoin / wei settlement amounts.

use serde::{Deserialize, Serialize};

use crate::abi::{
    keccak256, keccak256_concat, valid_eip3009_window, word_address, word_u128, word_u64,
    MultiTokenNetLegAbi,
};
use crate::{EvmAddress, EvmSettlementError, StablecoinNetLeg};

pub const WOTS_MSG_CHAINS: usize = 64;
pub const WOTS_CSUM_CHAINS: usize = 3;
pub const WOTS_CHAINS: usize = 67;
pub const WOTS_W_MINUS_1: u8 = 15;
pub const WOTS_SIG_BYTES: usize = WOTS_CHAINS * 32; // 2,144 bytes
pub const MAX_TREE_HEIGHT: u8 = 20;

/// A single WOTS+ signature together with its Merkle authentication path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqWotsSignature {
    pub leaf_index: u32,
    pub wots_sig: Vec<u8>,
    pub merkle_proof: Vec<[u8; 32]>,
}

/// Reveal payload matching `PqNettingExecutor.PqLegReveal`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqLegRevealCalldata {
    pub digest: [u8; 32],
    pub signature: PqWotsSignature,
    pub salt: [u8; 32],
}

/// Stateful WOTS+ Keccak-256 (`w=16`, 67 chains) Merkle key tree for
/// `PqHashVaultAccount`.
///
/// Each leaf is strictly one-time: `sign_next` and `sign_at_leaf` mark the leaf
/// burned in memory and refuse reuse.
#[derive(Clone, Debug)]
pub struct WotsMerkleKeyTree {
    master_seed: [u8; 32],
    key_salt: [u8; 32],
    tree_height: u8,
    chain_id: u64,
    leaves: Vec<[u8; 32]>,
    root: [u8; 32],
    used_leaves: Vec<bool>,
}

impl WotsMerkleKeyTree {
    /// Generates a deterministic domain-separated WOTS+ Merkle key tree.
    pub fn generate(
        master_seed: [u8; 32],
        key_salt: [u8; 32],
        tree_height: u8,
        chain_id: u64,
    ) -> Result<Self, EvmSettlementError> {
        if master_seed == [0u8; 32]
            || key_salt == [0u8; 32]
            || tree_height == 0
            || tree_height > MAX_TREE_HEIGHT
            || chain_id == 0
        {
            return Err(EvmSettlementError::InvalidEndpoint);
        }

        let leaf_count = 1usize << tree_height;
        let mut leaves = Vec::with_capacity(leaf_count);
        for leaf_idx in 0..leaf_count {
            let leaf_u32 = leaf_idx as u32;
            let mut pk_buf = Vec::with_capacity(WOTS_SIG_BYTES);
            for chain_idx in 0..WOTS_CHAINS {
                let sk =
                    derive_chain_seed(master_seed, key_salt, chain_id, leaf_u32, chain_idx as u16);
                let pk = step_chain(
                    sk,
                    key_salt,
                    chain_id,
                    leaf_u32,
                    chain_idx as u16,
                    0,
                    WOTS_W_MINUS_1,
                );
                pk_buf.extend_from_slice(&pk);
            }
            let pk_digest = keccak256(&pk_buf);
            leaves.push(compute_leaf_hash(key_salt, chain_id, leaf_u32, pk_digest));
        }

        let root = compute_merkle_root(&leaves);
        Ok(Self {
            master_seed,
            key_salt,
            tree_height,
            chain_id,
            leaves,
            root,
            used_leaves: vec![false; leaf_count],
        })
    }

    pub fn merkle_root(&self) -> [u8; 32] {
        self.root
    }

    pub fn key_salt(&self) -> [u8; 32] {
        self.key_salt
    }

    pub fn tree_height(&self) -> u8 {
        self.tree_height
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn max_leaves(&self) -> u32 {
        self.leaves.len() as u32
    }

    pub fn is_leaf_used(&self, leaf_index: u32) -> bool {
        self.used_leaves
            .get(leaf_index as usize)
            .copied()
            .unwrap_or(true)
    }

    pub fn remaining_leaves(&self) -> usize {
        self.used_leaves.iter().filter(|used| !**used).count()
    }

    /// Marks `leaf_index` as already consumed (e.g., when syncing from on-chain
    /// `PqHashVaultAccount.isLeafUsed` state after restart).
    pub fn mark_leaf_used(&mut self, leaf_index: u32) -> Result<(), EvmSettlementError> {
        let slot = self
            .used_leaves
            .get_mut(leaf_index as usize)
            .ok_or(EvmSettlementError::InvalidEndpoint)?;
        *slot = true;
        Ok(())
    }

    /// Signs `digest` using the next available unused WOTS+ leaf and burns it.
    pub fn sign_next(&mut self, digest: [u8; 32]) -> Result<PqWotsSignature, EvmSettlementError> {
        let next = self
            .used_leaves
            .iter()
            .position(|used| !*used)
            .ok_or(EvmSettlementError::InvalidEndpoint)?;
        self.sign_at_leaf(next as u32, digest)
    }

    /// Signs `digest` with a specific unused `leaf_index` and permanently marks
    /// that leaf burned in this tree instance.
    pub fn sign_at_leaf(
        &mut self,
        leaf_index: u32,
        digest: [u8; 32],
    ) -> Result<PqWotsSignature, EvmSettlementError> {
        let idx = leaf_index as usize;
        if idx >= self.used_leaves.len() || self.used_leaves[idx] {
            return Err(EvmSettlementError::InvalidEndpoint);
        }

        let digits = message_and_checksum_digits(digest);
        let mut wots_sig = Vec::with_capacity(WOTS_SIG_BYTES);
        for (chain_idx, &digit) in digits.iter().enumerate() {
            let sk = derive_chain_seed(
                self.master_seed,
                self.key_salt,
                self.chain_id,
                leaf_index,
                chain_idx as u16,
            );
            let sig_word = step_chain(
                sk,
                self.key_salt,
                self.chain_id,
                leaf_index,
                chain_idx as u16,
                0,
                digit,
            );
            wots_sig.extend_from_slice(&sig_word);
        }

        let merkle_proof = self.merkle_proof(leaf_index);
        self.used_leaves[idx] = true;

        Ok(PqWotsSignature {
            leaf_index,
            wots_sig,
            merkle_proof,
        })
    }

    fn merkle_proof(&self, leaf_index: u32) -> Vec<[u8; 32]> {
        let mut proof = Vec::with_capacity(usize::from(self.tree_height));
        let mut level = self.leaves.clone();
        let mut idx = leaf_index as usize;
        for _ in 0..self.tree_height {
            let sibling = if (idx & 1) == 0 {
                level[idx + 1]
            } else {
                level[idx - 1]
            };
            proof.push(sibling);
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks_exact(2) {
                next.push(compute_node_hash(pair[0], pair[1]));
            }
            level = next;
            idx >>= 1;
        }
        proof
    }
}

/// Pure verifier matching `PqHashVaultAccount.verifyWotsMerkle` byte-for-byte.
pub fn verify_wots_merkle(
    merkle_root: [u8; 32],
    key_salt: [u8; 32],
    tree_height: u8,
    chain_id: u64,
    digest: [u8; 32],
    signature: &PqWotsSignature,
) -> bool {
    if tree_height == 0 || tree_height > MAX_TREE_HEIGHT {
        return false;
    }
    let max_leaves = 1u32 << tree_height;
    if signature.leaf_index >= max_leaves
        || signature.wots_sig.len() != WOTS_SIG_BYTES
        || signature.merkle_proof.len() != usize::from(tree_height)
    {
        return false;
    }

    let digits = message_and_checksum_digits(digest);
    let mut pk_buf = Vec::with_capacity(WOTS_SIG_BYTES);
    for (chain_idx, &digit) in digits.iter().enumerate() {
        let mut word = [0u8; 32];
        let start = chain_idx * 32;
        word.copy_from_slice(&signature.wots_sig[start..start + 32]);
        let pk = step_chain(
            word,
            key_salt,
            chain_id,
            signature.leaf_index,
            chain_idx as u16,
            digit,
            WOTS_W_MINUS_1 - digit,
        );
        pk_buf.extend_from_slice(&pk);
    }

    let pk_digest = keccak256(&pk_buf);
    let mut node = compute_leaf_hash(key_salt, chain_id, signature.leaf_index, pk_digest);
    let mut idx = signature.leaf_index;
    for &sibling in &signature.merkle_proof {
        if (idx & 1) == 0 {
            node = compute_node_hash(node, sibling);
        } else {
            node = compute_node_hash(sibling, node);
        }
        idx >>= 1;
    }
    node == merkle_root
}

/// Scope word used by `PqNettingExecutor`: `bytes32(uint256(uint160(relayer)))`.
pub fn relayer_scope(relayer: EvmAddress) -> [u8; 32] {
    word_address(relayer)
}

/// Matches `PqHashVaultAccount.computeScopedCommitment`.
pub fn compute_vault_scoped_commitment(
    chain_id: u64,
    vault_address: EvmAddress,
    caller: EvmAddress,
    scope: [u8; 32],
    digest: [u8; 32],
    salt: [u8; 32],
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    keccak256_concat(&[
        b"DECCP:PQ-COMMIT:v1",
        &chain_word,
        &vault_address,
        &caller,
        &scope,
        &digest,
        &salt,
    ])
}

/// Matches `PqHashVaultAccount.computeCommitment` (`scope = bytes32(0)`).
pub fn compute_vault_commitment(
    chain_id: u64,
    vault_address: EvmAddress,
    caller: EvmAddress,
    digest: [u8; 32],
    salt: [u8; 32],
) -> [u8; 32] {
    compute_vault_scoped_commitment(chain_id, vault_address, caller, [0u8; 32], digest, salt)
}

/// Matches `PqHashVaultAccount.computeActionDigest`.
pub fn compute_action_digest(
    chain_id: u64,
    vault_address: EvmAddress,
    target: EvmAddress,
    value_wei: u128,
    data: &[u8],
    nonce: u64,
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let value_word = word_u128(value_wei);
    let data_hash = keccak256(data);
    let nonce_word = word_u64(nonce);
    keccak256_concat(&[
        b"DECCP:PQ-EXEC:v1",
        &chain_word,
        &vault_address,
        &target,
        &value_word,
        &data_hash,
        &nonce_word,
    ])
}

/// Matches `PqNettingExecutor.computeRelayerCommitment`.
pub fn compute_relayer_commitment(
    chain_id: u64,
    executor_address: EvmAddress,
    relayer: EvmAddress,
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    relayer_salt: [u8; 32],
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    keccak256_concat(&[
        b"DECCP:PQ-EXEC-COMMIT:v1",
        &chain_word,
        &executor_address,
        &relayer,
        &cycle_id,
        &proposal_digest,
        &relayer_salt,
    ])
}

/// Encodes `PqHashVaultAccount.commitAuthorization(bytes32)`.
pub fn encode_commit_authorization_calldata(commitment: [u8; 32]) -> Vec<u8> {
    let selector = &keccak256(b"commitAuthorization(bytes32)")[..4];
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(selector);
    out.extend_from_slice(&commitment);
    out
}

/// Encodes `PqHashVaultAccount.authorizeDigest(bytes32,uint32,bytes,bytes32[],bytes32)`.
pub fn encode_authorize_digest_calldata(
    digest: [u8; 32],
    sig: &PqWotsSignature,
    salt: [u8; 32],
) -> Result<Vec<u8>, EvmSettlementError> {
    validate_signature_shape(sig)?;
    let selector = &keccak256(b"authorizeDigest(bytes32,uint32,bytes,bytes32[],bytes32)")[..4];
    let sig_tail = encode_bytes_tail(&sig.wots_sig);
    let proof_tail = encode_bytes32_array_tail(&sig.merkle_proof);

    let head_len = 5 * 32u64;
    let sig_offset = head_len;
    let proof_offset = sig_offset + sig_tail.len() as u64;

    let mut out = Vec::with_capacity(4 + head_len as usize + sig_tail.len() + proof_tail.len());
    out.extend_from_slice(selector);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&word_u64(u64::from(sig.leaf_index)));
    out.extend_from_slice(&word_u64(sig_offset));
    out.extend_from_slice(&word_u64(proof_offset));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&sig_tail);
    out.extend_from_slice(&proof_tail);
    Ok(out)
}

/// Encodes `PqHashVaultAccount.executePqCall(address,uint256,bytes,uint32,bytes,bytes32[],bytes32)`.
pub fn encode_execute_pq_call_calldata(
    target: EvmAddress,
    value_wei: u128,
    data: &[u8],
    sig: &PqWotsSignature,
    salt: [u8; 32],
) -> Result<Vec<u8>, EvmSettlementError> {
    validate_signature_shape(sig)?;
    let selector =
        &keccak256(b"executePqCall(address,uint256,bytes,uint32,bytes,bytes32[],bytes32)")[..4];
    let data_tail = encode_bytes_tail(data);
    let sig_tail = encode_bytes_tail(&sig.wots_sig);
    let proof_tail = encode_bytes32_array_tail(&sig.merkle_proof);

    let head_len = 7 * 32u64;
    let data_offset = head_len;
    let sig_offset = data_offset + data_tail.len() as u64;
    let proof_offset = sig_offset + sig_tail.len() as u64;

    let mut out = Vec::with_capacity(
        4 + head_len as usize + data_tail.len() + sig_tail.len() + proof_tail.len(),
    );
    out.extend_from_slice(selector);
    out.extend_from_slice(&word_address(target));
    out.extend_from_slice(&word_u128(value_wei));
    out.extend_from_slice(&word_u64(data_offset));
    out.extend_from_slice(&word_u64(u64::from(sig.leaf_index)));
    out.extend_from_slice(&word_u64(sig_offset));
    out.extend_from_slice(&word_u64(proof_offset));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&data_tail);
    out.extend_from_slice(&sig_tail);
    out.extend_from_slice(&proof_tail);
    Ok(out)
}

/// Encodes `PqNettingExecutor.commitCycleBatch(bytes32,address[],bytes32[])`.
pub fn encode_commit_cycle_batch_calldata(
    relayer_commitment: [u8; 32],
    vault_accounts: &[EvmAddress],
    vault_commitments: &[[u8; 32]],
) -> Result<Vec<u8>, EvmSettlementError> {
    if vault_accounts.is_empty() || vault_accounts.len() != vault_commitments.len() {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    let selector = &keccak256(b"commitCycleBatch(bytes32,address[],bytes32[])")[..4];
    let mut addr_tail = Vec::with_capacity(32 + vault_accounts.len() * 32);
    addr_tail.extend_from_slice(&word_u64(vault_accounts.len() as u64));
    for &addr in vault_accounts {
        addr_tail.extend_from_slice(&word_address(addr));
    }
    let comm_tail = encode_bytes32_array_tail(vault_commitments);

    let head_len = 3 * 32u64;
    let addr_offset = head_len;
    let comm_offset = addr_offset + addr_tail.len() as u64;

    let mut out = Vec::with_capacity(4 + head_len as usize + addr_tail.len() + comm_tail.len());
    out.extend_from_slice(selector);
    out.extend_from_slice(&relayer_commitment);
    out.extend_from_slice(&word_u64(addr_offset));
    out.extend_from_slice(&word_u64(comm_offset));
    out.extend_from_slice(&addr_tail);
    out.extend_from_slice(&comm_tail);
    Ok(out)
}

/// Encodes `PqNettingExecutor.executePqNetCycleEip3009Bytes(...)`.
#[allow(clippy::too_many_arguments)]
pub fn encode_execute_pq_net_cycle_eip3009_bytes_calldata(
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    token_address: EvmAddress,
    deadline: u64,
    relayer_salt: [u8; 32],
    legs: &[StablecoinNetLeg],
    valid_afters: &[u64],
    valid_befores: &[u64],
    reveals: &[PqLegRevealCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty()
        || legs.len() != valid_afters.len()
        || legs.len() != valid_befores.len()
        || legs.len() != reveals.len()
    {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    for (&after, &before) in valid_afters.iter().zip(valid_befores.iter()) {
        if !valid_eip3009_window(after, before, deadline) {
            return Err(EvmSettlementError::InvalidTimeWindow);
        }
    }

    let selector = &keccak256(
        b"executePqNetCycleEip3009Bytes(bytes32,bytes32,bytes32,address,uint64,bytes32,(address,address,uint256,bytes32)[],uint256[],uint256[],(bytes32,uint32,bytes,bytes32[],bytes32)[])",
    )[..4];

    let legs_tail = encode_net_legs_tail(legs);
    let afters_tail = encode_u64_array_tail(valid_afters);
    let befores_tail = encode_u64_array_tail(valid_befores);
    let reveals_tail = encode_reveals_array_tail(reveals)?;

    let head_len = 10 * 32u64;
    let legs_offset = head_len;
    let afters_offset = legs_offset + legs_tail.len() as u64;
    let befores_offset = afters_offset + afters_tail.len() as u64;
    let reveals_offset = befores_offset + befores_tail.len() as u64;

    let mut out = Vec::with_capacity(
        4 + head_len as usize
            + legs_tail.len()
            + afters_tail.len()
            + befores_tail.len()
            + reveals_tail.len(),
    );
    out.extend_from_slice(selector);
    out.extend_from_slice(&cycle_id);
    out.extend_from_slice(&proposal_digest);
    out.extend_from_slice(&obligation_root);
    out.extend_from_slice(&word_address(token_address));
    out.extend_from_slice(&word_u64(deadline));
    out.extend_from_slice(&relayer_salt);
    out.extend_from_slice(&word_u64(legs_offset));
    out.extend_from_slice(&word_u64(afters_offset));
    out.extend_from_slice(&word_u64(befores_offset));
    out.extend_from_slice(&word_u64(reveals_offset));
    out.extend_from_slice(&legs_tail);
    out.extend_from_slice(&afters_tail);
    out.extend_from_slice(&befores_tail);
    out.extend_from_slice(&reveals_tail);
    Ok(out)
}

/// Encodes `PqNettingExecutor.executePqMultiTokenNetCycleEip3009Bytes(...)`.
#[allow(clippy::too_many_arguments)]
pub fn encode_execute_pq_multi_token_net_cycle_eip3009_bytes_calldata(
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    deadline: u64,
    relayer_salt: [u8; 32],
    legs: &[MultiTokenNetLegAbi],
    valid_afters: &[u64],
    valid_befores: &[u64],
    eip3009_reveals: &[PqLegRevealCalldata],
    pvp_binding_reveals: &[PqLegRevealCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty()
        || legs.len() != valid_afters.len()
        || legs.len() != valid_befores.len()
        || legs.len() != eip3009_reveals.len()
        || legs.len() != pvp_binding_reveals.len()
    {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    for (&after, &before) in valid_afters.iter().zip(valid_befores.iter()) {
        if !valid_eip3009_window(after, before, deadline) {
            return Err(EvmSettlementError::InvalidTimeWindow);
        }
    }

    let selector = &keccak256(
        b"executePqMultiTokenNetCycleEip3009Bytes(bytes32,bytes32,bytes32,uint64,bytes32,(address,address,address,uint256,bytes32)[],uint256[],uint256[],(bytes32,uint32,bytes,bytes32[],bytes32)[],(bytes32,uint32,bytes,bytes32[],bytes32)[])",
    )[..4];

    let legs_tail = encode_multi_token_legs_tail(legs);
    let afters_tail = encode_u64_array_tail(valid_afters);
    let befores_tail = encode_u64_array_tail(valid_befores);
    let rev3009_tail = encode_reveals_array_tail(eip3009_reveals)?;
    let revpvp_tail = encode_reveals_array_tail(pvp_binding_reveals)?;

    let head_len = 10 * 32u64;
    let legs_offset = head_len;
    let afters_offset = legs_offset + legs_tail.len() as u64;
    let befores_offset = afters_offset + afters_tail.len() as u64;
    let rev3009_offset = befores_offset + befores_tail.len() as u64;
    let revpvp_offset = rev3009_offset + rev3009_tail.len() as u64;

    let mut out = Vec::with_capacity(
        4 + head_len as usize
            + legs_tail.len()
            + afters_tail.len()
            + befores_tail.len()
            + rev3009_tail.len()
            + revpvp_tail.len(),
    );
    out.extend_from_slice(selector);
    out.extend_from_slice(&cycle_id);
    out.extend_from_slice(&proposal_digest);
    out.extend_from_slice(&obligation_root);
    out.extend_from_slice(&word_u64(deadline));
    out.extend_from_slice(&relayer_salt);
    out.extend_from_slice(&word_u64(legs_offset));
    out.extend_from_slice(&word_u64(afters_offset));
    out.extend_from_slice(&word_u64(befores_offset));
    out.extend_from_slice(&word_u64(rev3009_offset));
    out.extend_from_slice(&word_u64(revpvp_offset));
    out.extend_from_slice(&legs_tail);
    out.extend_from_slice(&afters_tail);
    out.extend_from_slice(&befores_tail);
    out.extend_from_slice(&rev3009_tail);
    out.extend_from_slice(&revpvp_tail);
    Ok(out)
}

fn validate_signature_shape(sig: &PqWotsSignature) -> Result<(), EvmSettlementError> {
    if sig.wots_sig.len() != WOTS_SIG_BYTES
        || sig.merkle_proof.is_empty()
        || sig.merkle_proof.len() > usize::from(MAX_TREE_HEIGHT)
    {
        return Err(EvmSettlementError::InvalidEndpoint);
    }
    let max_leaves = 1u32 << (sig.merkle_proof.len() as u8);
    if sig.leaf_index >= max_leaves {
        return Err(EvmSettlementError::InvalidEndpoint);
    }
    Ok(())
}

fn message_and_checksum_digits(digest: [u8; 32]) -> [u8; WOTS_CHAINS] {
    let mut digits = [0u8; WOTS_CHAINS];
    let mut checksum: u16 = 0;
    for (byte_idx, &b) in digest.iter().enumerate() {
        let hi = b >> 4;
        let lo = b & 0x0f;
        digits[byte_idx * 2] = hi;
        digits[byte_idx * 2 + 1] = lo;
        checksum += u16::from(WOTS_W_MINUS_1 - hi) + u16::from(WOTS_W_MINUS_1 - lo);
    }
    digits[64] = ((checksum >> 8) & 0x0f) as u8;
    digits[65] = ((checksum >> 4) & 0x0f) as u8;
    digits[66] = (checksum & 0x0f) as u8;
    digits
}

fn derive_chain_seed(
    master_seed: [u8; 32],
    key_salt: [u8; 32],
    chain_id: u64,
    leaf_index: u32,
    chain_idx: u16,
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let leaf_be = leaf_index.to_be_bytes();
    let chain_be = chain_idx.to_be_bytes();
    keccak256_concat(&[
        b"DECCP:WOTS-SK:v1",
        &master_seed,
        &key_salt,
        &chain_word,
        &leaf_be,
        &chain_be,
    ])
}

fn step_chain(
    mut current: [u8; 32],
    key_salt: [u8; 32],
    chain_id: u64,
    leaf_index: u32,
    chain_idx: u16,
    start_pos: u8,
    steps: u8,
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let leaf_be = leaf_index.to_be_bytes();
    let chain_be = chain_idx.to_be_bytes();
    for offset in 0..steps {
        let pos = [start_pos + offset];
        current = keccak256_concat(&[
            b"DECCP:WOTS-CHAIN:v1",
            &key_salt,
            &chain_word,
            &leaf_be,
            &chain_be,
            &pos,
            &current,
        ]);
    }
    current
}

fn compute_leaf_hash(
    key_salt: [u8; 32],
    chain_id: u64,
    leaf_index: u32,
    pk_digest: [u8; 32],
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let leaf_be = leaf_index.to_be_bytes();
    keccak256_concat(&[
        b"DECCP:WOTS-LEAF:v1",
        &key_salt,
        &chain_word,
        &leaf_be,
        &pk_digest,
    ])
}

fn compute_node_hash(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    keccak256_concat(&[b"DECCP:WOTS-NODE:v1", &left, &right])
}

fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(compute_node_hash(pair[0], pair[1]));
        }
        level = next;
    }
    level[0]
}

fn encode_bytes_tail(bytes: &[u8]) -> Vec<u8> {
    let pad = (32 - (bytes.len() % 32)) % 32;
    let mut out = Vec::with_capacity(32 + bytes.len() + pad);
    out.extend_from_slice(&word_u64(bytes.len() as u64));
    out.extend_from_slice(bytes);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

fn encode_bytes32_array_tail(items: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + items.len() * 32);
    out.extend_from_slice(&word_u64(items.len() as u64));
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn encode_u64_array_tail(items: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + items.len() * 32);
    out.extend_from_slice(&word_u64(items.len() as u64));
    for &item in items {
        out.extend_from_slice(&word_u64(item));
    }
    out
}

fn encode_net_legs_tail(legs: &[StablecoinNetLeg]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + legs.len() * 128);
    out.extend_from_slice(&word_u64(legs.len() as u64));
    for leg in legs {
        out.extend_from_slice(&word_address(leg.payer_address));
        out.extend_from_slice(&word_address(leg.payee_address));
        out.extend_from_slice(&word_u128(leg.amount_base_units));
        out.extend_from_slice(&leg.instruction_context_digest);
    }
    out
}

fn encode_multi_token_legs_tail(legs: &[MultiTokenNetLegAbi]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + legs.len() * 160);
    out.extend_from_slice(&word_u64(legs.len() as u64));
    for leg in legs {
        out.extend_from_slice(&word_address(leg.token_address));
        out.extend_from_slice(&word_address(leg.payer_address));
        out.extend_from_slice(&word_address(leg.payee_address));
        out.extend_from_slice(&word_u128(leg.amount_base_units));
        out.extend_from_slice(&leg.instruction_context_digest);
    }
    out
}

fn encode_reveals_array_tail(
    reveals: &[PqLegRevealCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    let mut encoded_elems = Vec::with_capacity(reveals.len());
    for rev in reveals {
        validate_signature_shape(&rev.signature)?;
        let sig_tail = encode_bytes_tail(&rev.signature.wots_sig);
        let proof_tail = encode_bytes32_array_tail(&rev.signature.merkle_proof);
        let tuple_head = 5 * 32u64;
        let sig_offset = tuple_head;
        let proof_offset = sig_offset + sig_tail.len() as u64;

        let mut elem = Vec::with_capacity(tuple_head as usize + sig_tail.len() + proof_tail.len());
        elem.extend_from_slice(&rev.digest);
        elem.extend_from_slice(&word_u64(u64::from(rev.signature.leaf_index)));
        elem.extend_from_slice(&word_u64(sig_offset));
        elem.extend_from_slice(&word_u64(proof_offset));
        elem.extend_from_slice(&rev.salt);
        elem.extend_from_slice(&sig_tail);
        elem.extend_from_slice(&proof_tail);
        encoded_elems.push(elem);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&word_u64(reveals.len() as u64));
    let mut offset = (reveals.len() as u64) * 32;
    for elem in &encoded_elems {
        out.extend_from_slice(&word_u64(offset));
        offset += elem.len() as u64;
    }
    for elem in encoded_elems {
        out.extend_from_slice(&elem);
    }
    Ok(out)
}
