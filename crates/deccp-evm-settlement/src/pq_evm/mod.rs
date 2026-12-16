//! Post-Quantum EVM settlement authorization layer (DeCCP Domain-Separated
//! Winternitz-Keccak256 v2 tweaked hash-chain OTS, `w=16`, 67 chains — distinct
//! from RFC 8391 bitmask WOTS+ — inside a vault-and-epoch-bound Merkle tree +
//! Commit-Reveal + finite-expiry ERC-1271 + key rotation + ABI calldata encoders).
//!
//! Byte-for-byte compatible with `PqHashVaultFactory.sol`, `PqHashVaultAccount.sol`,
//! and `PqNettingExecutor.sol`.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::abi::{keccak256, keccak256_concat, word_address, word_u128, word_u64};
use crate::{EvmAddress, EvmSettlementError, StablecoinNetLeg, ZERO_ADDRESS};

pub const WOTS_MSG_CHAINS: usize = 64;
pub const WOTS_CSUM_CHAINS: usize = 3;
pub const WOTS_CHAINS: usize = 67;
pub const WOTS_W_MINUS_1: u8 = 15;
pub const WOTS_SIG_BYTES: usize = WOTS_CHAINS * 32; // 2,144 bytes
pub const MAX_TREE_HEIGHT: u8 = 20;
pub const MAX_PQ_NETTING_LEGS: usize = 16;

/// A single Winternitz-Keccak256 signature together with its Merkle authentication path.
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

/// Deterministic deployer-scoped CREATE2 vault address prediction matching
/// `PqHashVaultFactory.predictVaultAddress(deployer, deploySalt)`.
pub fn predict_vault_address(
    factory_address: EvmAddress,
    deployer_address: EvmAddress,
    deploy_salt: [u8; 32],
    vault_init_code_hash: [u8; 32],
) -> EvmAddress {
    let effective_salt =
        keccak256_concat(&[b"DECCP:PQ-VAULT-SALT:v1", &deployer_address, &deploy_salt]);
    let hash = keccak256_concat(&[
        &[0xff],
        &factory_address,
        &effective_salt,
        &vault_init_code_hash,
    ]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    addr
}

/// Stateful, non-clonable, zeroizing DeCCP Winternitz-Keccak256 v2 Merkle key tree.
///
/// Security invariants:
/// - Deliberately does NOT implement `Clone` (prevents accidental double-signing of an
///   OTS leaf across cloned instances).
/// - `master_seed` is wrapped in `Zeroizing<[u8; 32]>` and redacted from `Debug`.
/// - Bound to `(chain_id, vault_address, key_epoch)` in every chain step and leaf hash.
/// - Reserves the final leaf (`max_leaves - 1`) strictly for `sign_rotation(...)`.
/// - For production crash/restart durability, wrap with [`crate::pq_signer::DurableWotsSigner`].
pub struct WotsMerkleKeyTree {
    master_seed: Zeroizing<[u8; 32]>,
    key_salt: [u8; 32],
    tree_height: u8,
    chain_id: u64,
    vault_address: EvmAddress,
    key_epoch: u64,
    leaves: Vec<[u8; 32]>,
    root: [u8; 32],
    used_leaves: Vec<bool>,
}

impl fmt::Debug for WotsMerkleKeyTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WotsMerkleKeyTree")
            .field("master_seed", &"<REDACTED>")
            .field("key_salt", &hex::encode(self.key_salt))
            .field("tree_height", &self.tree_height)
            .field("chain_id", &self.chain_id)
            .field("vault_address", &hex::encode(self.vault_address))
            .field("key_epoch", &self.key_epoch)
            .field("merkle_root", &hex::encode(self.root))
            .field("remaining_regular_leaves", &self.remaining_regular_leaves())
            .finish()
    }
}

impl WotsMerkleKeyTree {
    /// Generates a deterministic domain-separated Winternitz-Keccak256 v2 Merkle key tree
    /// bound to `(chain_id, vault_address, key_epoch)`.
    pub fn generate(
        master_seed: [u8; 32],
        key_salt: [u8; 32],
        tree_height: u8,
        chain_id: u64,
        vault_address: EvmAddress,
        key_epoch: u64,
    ) -> Result<Self, EvmSettlementError> {
        if master_seed == [0u8; 32]
            || key_salt == [0u8; 32]
            || tree_height == 0
            || tree_height > MAX_TREE_HEIGHT
            || chain_id == 0
            || vault_address == ZERO_ADDRESS
        {
            return Err(EvmSettlementError::InvalidEndpoint);
        }

        let seed = Zeroizing::new(master_seed);
        let leaf_count = 1usize << tree_height;
        let mut leaves = Vec::with_capacity(leaf_count);
        for leaf_idx in 0..leaf_count {
            let leaf_u32 = leaf_idx as u32;
            let mut pk_buf = Vec::with_capacity(WOTS_SIG_BYTES);
            for chain_idx in 0..WOTS_CHAINS {
                let sk = derive_chain_seed(
                    &seed,
                    key_salt,
                    chain_id,
                    vault_address,
                    key_epoch,
                    leaf_u32,
                    chain_idx as u16,
                );
                let pk = step_chain(
                    sk,
                    key_salt,
                    chain_id,
                    vault_address,
                    key_epoch,
                    leaf_u32,
                    chain_idx as u16,
                    0,
                    WOTS_W_MINUS_1,
                );
                pk_buf.extend_from_slice(&pk);
            }
            let pk_digest = keccak256(&pk_buf);
            leaves.push(compute_leaf_hash(
                key_salt,
                chain_id,
                vault_address,
                key_epoch,
                leaf_u32,
                pk_digest,
            ));
        }

        let root = compute_merkle_root(&leaves);
        Ok(Self {
            master_seed: seed,
            key_salt,
            tree_height,
            chain_id,
            vault_address,
            key_epoch,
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

    pub fn vault_address(&self) -> EvmAddress {
        self.vault_address
    }

    pub fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    pub fn max_leaves(&self) -> u32 {
        self.leaves.len() as u32
    }

    pub fn reserved_rotation_leaf(&self) -> u32 {
        self.max_leaves() - 1
    }

    pub fn is_leaf_used(&self, leaf_index: u32) -> bool {
        self.used_leaves
            .get(leaf_index as usize)
            .copied()
            .unwrap_or(true)
    }

    /// Number of regular (non-rotation-reserved) leaves still unused.
    pub fn remaining_regular_leaves(&self) -> usize {
        let regular_cap = self.used_leaves.len().saturating_sub(1);
        self.used_leaves[..regular_cap]
            .iter()
            .filter(|used| !**used)
            .count()
    }

    /// Marks `leaf_index` as already consumed (e.g., synced from WAL or on-chain bitmap).
    pub fn mark_leaf_used(&mut self, leaf_index: u32) -> Result<(), EvmSettlementError> {
        let slot = self
            .used_leaves
            .get_mut(leaf_index as usize)
            .ok_or(EvmSettlementError::InvalidEndpoint)?;
        *slot = true;
        Ok(())
    }

    /// Returns the next unused regular (non-reserved) leaf index without burning it.
    pub fn peek_next_regular_leaf(&self) -> Option<u32> {
        let regular_cap = self.used_leaves.len().saturating_sub(1);
        self.used_leaves[..regular_cap]
            .iter()
            .position(|used| !*used)
            .map(|idx| idx as u32)
    }

    /// Signs a regular authorization or call digest with the next unused non-reserved leaf.
    pub fn sign_next(&mut self, digest: [u8; 32]) -> Result<PqWotsSignature, EvmSettlementError> {
        let leaf = self
            .peek_next_regular_leaf()
            .ok_or(EvmSettlementError::InvalidEndpoint)?;
        self.sign_at_leaf(leaf, digest)
    }

    /// Signs a regular digest with a specific unused non-reserved `leaf_index`.
    pub fn sign_at_leaf(
        &mut self,
        leaf_index: u32,
        digest: [u8; 32],
    ) -> Result<PqWotsSignature, EvmSettlementError> {
        if leaf_index >= self.reserved_rotation_leaf() {
            return Err(EvmSettlementError::InvalidEndpoint);
        }
        self.sign_internal(leaf_index, digest)
    }

    /// Signs a `rotateMerkleRoot` digest using any unused leaf (including the reserved
    /// final leaf `max_leaves - 1`).
    pub fn sign_rotation(
        &mut self,
        leaf_index: u32,
        rotation_digest: [u8; 32],
    ) -> Result<PqWotsSignature, EvmSettlementError> {
        self.sign_internal(leaf_index, rotation_digest)
    }

    pub(crate) fn sign_internal(
        &mut self,
        leaf_index: u32,
        digest: [u8; 32],
    ) -> Result<PqWotsSignature, EvmSettlementError> {
        let idx = leaf_index as usize;
        if idx >= self.used_leaves.len() || self.used_leaves[idx] {
            return Err(EvmSettlementError::InvalidEndpoint);
        }

        // Burn leaf in memory BEFORE computing signature material.
        self.used_leaves[idx] = true;

        let digits = message_and_checksum_digits(digest);
        let mut wots_sig = Vec::with_capacity(WOTS_SIG_BYTES);
        for (chain_idx, &digit) in digits.iter().enumerate() {
            let sk = derive_chain_seed(
                &self.master_seed,
                self.key_salt,
                self.chain_id,
                self.vault_address,
                self.key_epoch,
                leaf_index,
                chain_idx as u16,
            );
            let sig_word = step_chain(
                sk,
                self.key_salt,
                self.chain_id,
                self.vault_address,
                self.key_epoch,
                leaf_index,
                chain_idx as u16,
                0,
                digit,
            );
            wots_sig.extend_from_slice(&sig_word);
        }

        let merkle_proof = self.merkle_proof(leaf_index);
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

/// Pure verifier matching `PqHashVaultAccount.verifyWotsMerkle` v2 byte-for-byte.
#[allow(clippy::too_many_arguments)]
pub fn verify_wots_merkle(
    merkle_root: [u8; 32],
    key_salt: [u8; 32],
    tree_height: u8,
    chain_id: u64,
    vault_address: EvmAddress,
    key_epoch: u64,
    digest: [u8; 32],
    signature: &PqWotsSignature,
) -> bool {
    if tree_height == 0 || tree_height > MAX_TREE_HEIGHT || vault_address == ZERO_ADDRESS {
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
            vault_address,
            key_epoch,
            signature.leaf_index,
            chain_idx as u16,
            digit,
            WOTS_W_MINUS_1 - digit,
        );
        pk_buf.extend_from_slice(&pk);
    }

    let pk_digest = keccak256(&pk_buf);
    let mut node = compute_leaf_hash(
        key_salt,
        chain_id,
        vault_address,
        key_epoch,
        signature.leaf_index,
        pk_digest,
    );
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

/// Matches `PqHashVaultAccount.computeScopedCommitment` (v2, including `validUntil`).
#[allow(clippy::too_many_arguments)]
pub fn compute_vault_scoped_commitment(
    chain_id: u64,
    vault_address: EvmAddress,
    caller: EvmAddress,
    scope: [u8; 32],
    digest: [u8; 32],
    valid_until: u64,
    salt: [u8; 32],
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let expiry_be = valid_until.to_be_bytes();
    keccak256_concat(&[
        b"DECCP:PQ-COMMIT:v2",
        &chain_word,
        &vault_address,
        &caller,
        &scope,
        &digest,
        &expiry_be,
        &salt,
    ])
}

/// Matches `PqHashVaultAccount.computeCommitment` (`scope = bytes32(0)`).
pub fn compute_vault_commitment(
    chain_id: u64,
    vault_address: EvmAddress,
    caller: EvmAddress,
    digest: [u8; 32],
    valid_until: u64,
    salt: [u8; 32],
) -> [u8; 32] {
    compute_vault_scoped_commitment(
        chain_id,
        vault_address,
        caller,
        [0u8; 32],
        digest,
        valid_until,
        salt,
    )
}

/// Matches `PqHashVaultAccount.computeActionDigest` (v2).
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
        b"DECCP:PQ-EXEC:v2",
        &chain_word,
        &vault_address,
        &target,
        &value_word,
        &data_hash,
        &nonce_word,
    ])
}

/// Matches `PqHashVaultAccount.computeErc20ActionDigest`.
pub fn compute_erc20_action_digest(
    chain_id: u64,
    vault_address: EvmAddress,
    token: EvmAddress,
    data: &[u8],
    nonce: u64,
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let data_hash = keccak256(data);
    let nonce_word = word_u64(nonce);
    keccak256_concat(&[
        b"DECCP:PQ-ERC20:v1",
        &chain_word,
        &vault_address,
        &token,
        &data_hash,
        &nonce_word,
    ])
}

/// Matches `PqHashVaultAccount.computeRotationDigest`.
pub fn compute_rotation_digest(
    chain_id: u64,
    vault_address: EvmAddress,
    current_epoch: u64,
    new_merkle_root: [u8; 32],
    new_tree_height: u8,
    new_key_salt: [u8; 32],
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let epoch_be = current_epoch.to_be_bytes();
    keccak256_concat(&[
        b"DECCP:PQ-ROTATE:v1",
        &chain_word,
        &vault_address,
        &epoch_be,
        &new_merkle_root,
        &[new_tree_height],
        &new_key_salt,
    ])
}

/// Matches `PqHashVaultAccount.computeRevokeDigest`.
pub fn compute_revoke_digest(
    chain_id: u64,
    vault_address: EvmAddress,
    digest: [u8; 32],
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    keccak256_concat(&[b"DECCP:PQ-REVOKE:v1", &chain_word, &vault_address, &digest])
}

/// Matches `PqNettingExecutor.computeRelayerCommitment` (v2, full-cycle binding).
#[allow(clippy::too_many_arguments)]
pub fn compute_relayer_commitment(
    chain_id: u64,
    executor_address: EvmAddress,
    relayer: EvmAddress,
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    token: EvmAddress,
    deadline: u64,
    legs_hash: [u8; 32],
    relayer_salt: [u8; 32],
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let deadline_be = deadline.to_be_bytes();
    keccak256_concat(&[
        b"DECCP:PQ-EXEC-COMMIT:v2",
        &chain_word,
        &executor_address,
        &relayer,
        &cycle_id,
        &proposal_digest,
        &obligation_root,
        &token,
        &deadline_be,
        &legs_hash,
        &relayer_salt,
    ])
}

/// Matches `PqNettingExecutor.computeMode3CycleLegDigest`.
#[allow(clippy::too_many_arguments)]
pub fn compute_mode3_cycle_leg_digest(
    chain_id: u64,
    executor_address: EvmAddress,
    router_address: EvmAddress,
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    token: EvmAddress,
    deadline: u64,
    legs_hash: [u8; 32],
    leg: &StablecoinNetLeg,
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let deadline_be = deadline.to_be_bytes();
    let amt_word = word_u128(leg.amount_base_units);
    keccak256_concat(&[
        b"DECCP:PQ-MODE3-CYCLE:v1",
        &chain_word,
        &executor_address,
        &router_address,
        &cycle_id,
        &proposal_digest,
        &obligation_root,
        &token,
        &deadline_be,
        &legs_hash,
        &leg.payer_address,
        &leg.payee_address,
        &amt_word,
        &leg.instruction_context_digest,
    ])
}

pub mod abi;
pub use abi::*;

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
    master_seed: &[u8; 32],
    key_salt: [u8; 32],
    chain_id: u64,
    vault_address: EvmAddress,
    key_epoch: u64,
    leaf_index: u32,
    chain_idx: u16,
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let epoch_be = key_epoch.to_be_bytes();
    let leaf_be = leaf_index.to_be_bytes();
    let chain_be = chain_idx.to_be_bytes();
    keccak256_concat(&[
        b"DECCP:WOTS-SK:v2",
        master_seed,
        &key_salt,
        &chain_word,
        &vault_address,
        &epoch_be,
        &leaf_be,
        &chain_be,
    ])
}

#[allow(clippy::too_many_arguments)]
fn step_chain(
    mut current: [u8; 32],
    key_salt: [u8; 32],
    chain_id: u64,
    vault_address: EvmAddress,
    key_epoch: u64,
    leaf_index: u32,
    chain_idx: u16,
    start_pos: u8,
    steps: u8,
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let epoch_be = key_epoch.to_be_bytes();
    let leaf_be = leaf_index.to_be_bytes();
    let chain_be = chain_idx.to_be_bytes();
    for offset in 0..steps {
        let pos = [start_pos + offset];
        current = keccak256_concat(&[
            b"DECCP:WOTS-CHAIN:v2",
            &key_salt,
            &chain_word,
            &vault_address,
            &epoch_be,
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
    vault_address: EvmAddress,
    key_epoch: u64,
    leaf_index: u32,
    pk_digest: [u8; 32],
) -> [u8; 32] {
    let chain_word = word_u64(chain_id);
    let epoch_be = key_epoch.to_be_bytes();
    let leaf_be = leaf_index.to_be_bytes();
    keccak256_concat(&[
        b"DECCP:WOTS-LEAF:v2",
        &key_salt,
        &chain_word,
        &vault_address,
        &epoch_be,
        &leaf_be,
        &pk_digest,
    ])
}

fn compute_node_hash(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    keccak256_concat(&[b"DECCP:WOTS-NODE:v2", &left, &right])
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
