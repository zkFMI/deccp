//! Crash-safe, exclusively-locked durable leaf-state WAL for [`WotsMerkleKeyTree`].
//!
//! Enforces strict one-time-signature (OTS) safety across crashes, restarts, and
//! concurrent signer instances:
//! 1. Acquires an exclusive lock file (`create_new(true)`) so two signer instances
//!    cannot concurrently allocate leaves for the same vault/epoch journal.
//! 2. Atomically writes (`temp -> sync_all -> rename -> dir sync`) the leaf transition
//!    to `Reserved { digest }` **BEFORE** computing or returning any WOTS signature.
//! 3. Any leaf in `Reserved`, `Submitted`, `Confirmed`, or `Abandoned` state is
//!    permanently burned and can NEVER be re-signed with another digest.
//! 4. Supports `reconcile_onchain_used_leaves` on startup to absorb any leaves already
//!    burned on-chain in `PqHashVaultAccount.usedLeafWords`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::pq_evm::{PqWotsSignature, WotsMerkleKeyTree};
use crate::{EvmAddress, EvmSettlementError};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum LeafLifecycleState {
    Reserved {
        digest_hex: String,
    },
    Submitted {
        digest_hex: String,
        tx_hash_hex: String,
    },
    Confirmed {
        digest_hex: String,
        tx_hash_hex: String,
    },
    Abandoned {
        digest_hex: String,
        reason: String,
    },
    SyncedOnchainUsed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct LeafJournal {
    version: u16,
    chain_id: u64,
    vault_address_hex: String,
    key_epoch: u64,
    merkle_root_hex: String,
    leaves: BTreeMap<u32, LeafLifecycleState>,
}

/// Kernel-managed exclusive advisory file lock (`File::try_lock()`).
/// Automatically released by the OS kernel upon process termination or `SIGKILL`,
/// eliminating stale lock files after crashes while blocking concurrent signers.
struct ExclusiveFileLock {
    _file: File,
}

impl ExclusiveFileLock {
    fn acquire(journal_path: &Path) -> Result<Self, EvmSettlementError> {
        let mut lock_os = journal_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| EvmSettlementError::RpcTransport(format!("create lock dir: {e}")))?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                EvmSettlementError::RpcTransport(format!(
                    "open WOTS leaf journal lock ({}): {e}",
                    lock_path.display()
                ))
            })?;
        file.try_lock().map_err(|e| {
            EvmSettlementError::RpcTransport(format!(
                "WOTS leaf journal lock already held ({}): {e}",
                lock_path.display()
            ))
        })?;
        Ok(Self { _file: file })
    }
}

/// Production crash-safe signer wrapping [`WotsMerkleKeyTree`] with durable WAL state.
pub struct DurableWotsSigner {
    tree: WotsMerkleKeyTree,
    journal_path: PathBuf,
    journal: LeafJournal,
    _lock: ExclusiveFileLock,
}

impl DurableWotsSigner {
    /// Opens or creates a durable leaf journal bound strictly to `(chain_id, vault_address,
    /// key_epoch, merkle_root)`, reconciles any `onchain_used_leaves`, and marks all
    /// previously reserved/submitted/confirmed/abandoned leaves burned in memory.
    pub fn open(
        mut tree: WotsMerkleKeyTree,
        journal_path: impl Into<PathBuf>,
        onchain_used_leaves: &[u32],
    ) -> Result<Self, EvmSettlementError> {
        let journal_path = journal_path.into();
        let lock = ExclusiveFileLock::acquire(&journal_path)?;

        let expected_vault = hex::encode(tree.vault_address());
        let expected_root = hex::encode(tree.merkle_root());

        let mut journal = if journal_path.exists() {
            let bytes = fs::read(&journal_path)
                .map_err(|e| EvmSettlementError::RpcTransport(format!("read WOTS journal: {e}")))?;
            let loaded: LeafJournal = serde_json::from_slice(&bytes)
                .map_err(|e| EvmSettlementError::RpcDecode(format!("decode WOTS journal: {e}")))?;
            if loaded.version != 1
                || loaded.chain_id != tree.chain_id()
                || loaded.vault_address_hex != expected_vault
                || loaded.key_epoch != tree.key_epoch()
                || loaded.merkle_root_hex != expected_root
            {
                return Err(EvmSettlementError::InvalidEndpoint);
            }
            loaded
        } else {
            LeafJournal {
                version: 1,
                chain_id: tree.chain_id(),
                vault_address_hex: expected_vault,
                key_epoch: tree.key_epoch(),
                merkle_root_hex: expected_root,
                leaves: BTreeMap::new(),
            }
        };

        let mut dirty = !journal_path.exists();
        for &leaf in onchain_used_leaves {
            if let std::collections::btree_map::Entry::Vacant(entry) = journal.leaves.entry(leaf) {
                entry.insert(LeafLifecycleState::SyncedOnchainUsed);
                dirty = true;
            }
        }
        for &leaf in journal.leaves.keys() {
            tree.mark_leaf_used(leaf)?;
        }

        let signer = Self {
            tree,
            journal_path,
            journal,
            _lock: lock,
        };
        if dirty {
            signer.persist_atomic()?;
        }
        Ok(signer)
    }

    pub fn merkle_root(&self) -> [u8; 32] {
        self.tree.merkle_root()
    }

    pub fn vault_address(&self) -> EvmAddress {
        self.tree.vault_address()
    }

    pub fn key_epoch(&self) -> u64 {
        self.tree.key_epoch()
    }

    pub fn remaining_regular_leaves(&self) -> usize {
        self.tree.remaining_regular_leaves()
    }

    pub fn leaf_state(&self, leaf_index: u32) -> Option<&LeafLifecycleState> {
        self.journal.leaves.get(&leaf_index)
    }

    /// Durably reserves the next unused regular leaf on disk (with `sync_all` + atomic
    /// rename) **BEFORE** computing and returning the Winternitz-Keccak256 signature.
    pub fn sign_next_durable(
        &mut self,
        digest: [u8; 32],
    ) -> Result<PqWotsSignature, EvmSettlementError> {
        let leaf = self
            .tree
            .peek_next_regular_leaf()
            .ok_or(EvmSettlementError::InvalidEndpoint)?;
        if self.journal.leaves.contains_key(&leaf) {
            return Err(EvmSettlementError::InvalidEndpoint);
        }
        // Phase 1: Durable write-ahead reservation BEFORE touching secret chains.
        self.journal.leaves.insert(
            leaf,
            LeafLifecycleState::Reserved {
                digest_hex: hex::encode(digest),
            },
        );
        self.persist_atomic()?;
        // Phase 2: Compute signature and mark burned in memory.
        self.tree.sign_at_leaf(leaf, digest)
    }

    /// Durably reserves a leaf (defaulting to the reserved final leaf `max_leaves - 1`
    /// if unused) and signs a `rotateMerkleRoot` digest.
    pub fn sign_rotation_durable(
        &mut self,
        rotation_digest: [u8; 32],
    ) -> Result<PqWotsSignature, EvmSettlementError> {
        let leaf = self.tree.reserved_rotation_leaf();
        if self.journal.leaves.contains_key(&leaf) || self.tree.is_leaf_used(leaf) {
            return Err(EvmSettlementError::InvalidEndpoint);
        }
        self.journal.leaves.insert(
            leaf,
            LeafLifecycleState::Reserved {
                digest_hex: hex::encode(rotation_digest),
            },
        );
        self.persist_atomic()?;
        self.tree.sign_rotation(leaf, rotation_digest)
    }

    /// Transitions a `Reserved` leaf to `Submitted` with the broadcast transaction hash.
    pub fn mark_submitted(
        &mut self,
        leaf_index: u32,
        tx_hash: [u8; 32],
    ) -> Result<(), EvmSettlementError> {
        let digest_hex = match self.journal.leaves.get(&leaf_index) {
            Some(LeafLifecycleState::Reserved { digest_hex }) => digest_hex.clone(),
            _ => return Err(EvmSettlementError::InvalidEndpoint),
        };
        self.journal.leaves.insert(
            leaf_index,
            LeafLifecycleState::Submitted {
                digest_hex,
                tx_hash_hex: hex::encode(tx_hash),
            },
        );
        self.persist_atomic()
    }

    /// Transitions a `Submitted` (or `Reserved`) leaf to `Confirmed`.
    pub fn mark_confirmed(
        &mut self,
        leaf_index: u32,
        tx_hash: [u8; 32],
    ) -> Result<(), EvmSettlementError> {
        let digest_hex = match self.journal.leaves.get(&leaf_index) {
            Some(
                LeafLifecycleState::Reserved { digest_hex }
                | LeafLifecycleState::Submitted { digest_hex, .. },
            ) => digest_hex.clone(),
            _ => return Err(EvmSettlementError::InvalidEndpoint),
        };
        self.journal.leaves.insert(
            leaf_index,
            LeafLifecycleState::Confirmed {
                digest_hex,
                tx_hash_hex: hex::encode(tx_hash),
            },
        );
        self.persist_atomic()
    }

    /// Permanently marks a `Reserved`/`Submitted` leaf as `Abandoned` (still burned forever!).
    pub fn mark_abandoned(
        &mut self,
        leaf_index: u32,
        reason: impl Into<String>,
    ) -> Result<(), EvmSettlementError> {
        let digest_hex = match self.journal.leaves.get(&leaf_index) {
            Some(
                LeafLifecycleState::Reserved { digest_hex }
                | LeafLifecycleState::Submitted { digest_hex, .. },
            ) => digest_hex.clone(),
            _ => return Err(EvmSettlementError::InvalidEndpoint),
        };
        self.journal.leaves.insert(
            leaf_index,
            LeafLifecycleState::Abandoned {
                digest_hex,
                reason: reason.into(),
            },
        );
        self.persist_atomic()
    }

    fn persist_atomic(&self) -> Result<(), EvmSettlementError> {
        let payload = serde_json::to_vec_pretty(&self.journal)
            .map_err(|e| EvmSettlementError::RpcDecode(format!("encode WOTS journal: {e}")))?;
        let mut tmp_os = self.journal_path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);

        {
            let mut file = File::create(&tmp_path).map_err(|e| {
                EvmSettlementError::RpcTransport(format!("create WOTS journal tmp: {e}"))
            })?;
            file.write_all(&payload).map_err(|e| {
                EvmSettlementError::RpcTransport(format!("write WOTS journal tmp: {e}"))
            })?;
            file.sync_all().map_err(|e| {
                EvmSettlementError::RpcTransport(format!("fsync WOTS journal tmp: {e}"))
            })?;
        }
        fs::rename(&tmp_path, &self.journal_path)
            .map_err(|e| EvmSettlementError::RpcTransport(format!("rename WOTS journal: {e}")))?;
        if let Some(parent) = self.journal_path.parent() {
            let dir = File::open(parent).map_err(|e| {
                EvmSettlementError::RpcTransport(format!("open WOTS journal dir for fsync: {e}"))
            })?;
            dir.sync_all().map_err(|e| {
                EvmSettlementError::RpcTransport(format!("fsync WOTS journal dir: {e}"))
            })?;
        }
        Ok(())
    }
}
