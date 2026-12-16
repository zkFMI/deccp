//! ABI calldata encoders for `PqHashVaultAccount` and `PqNettingExecutor`.

use crate::abi::{
    keccak256, valid_eip3009_window, word_address, word_u128, word_u64, MultiTokenNetLegAbi,
};
use crate::pq_evm::{
    PqLegRevealCalldata, PqWotsSignature, MAX_PQ_NETTING_LEGS, MAX_TREE_HEIGHT, WOTS_SIG_BYTES,
};
use crate::{EvmAddress, EvmSettlementError, StablecoinNetLeg};

/// Encodes `PqHashVaultAccount.commitAuthorization(bytes32)`.
pub fn encode_commit_authorization_calldata(commitment: [u8; 32]) -> Vec<u8> {
    let selector = &keccak256(b"commitAuthorization(bytes32)")[..4];
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(selector);
    out.extend_from_slice(&commitment);
    out
}

/// Encodes `PqHashVaultAccount.authorizeDigest(bytes32,uint64,uint32,bytes,bytes32[],bytes32)`.
pub fn encode_authorize_digest_calldata(
    digest: [u8; 32],
    valid_until: u64,
    sig: &PqWotsSignature,
    salt: [u8; 32],
) -> Result<Vec<u8>, EvmSettlementError> {
    if valid_until == 0 {
        return Err(EvmSettlementError::InvalidTimeWindow);
    }
    validate_signature_shape(sig, false)?;
    let selector =
        &keccak256(b"authorizeDigest(bytes32,uint64,uint32,bytes,bytes32[],bytes32)")[..4];
    let sig_tail = encode_bytes_tail(&sig.wots_sig);
    let proof_tail = encode_bytes32_array_tail(&sig.merkle_proof);

    let head_len = 6 * 32u64;
    let sig_offset = head_len;
    let proof_offset = sig_offset + sig_tail.len() as u64;

    let mut out = Vec::with_capacity(4 + head_len as usize + sig_tail.len() + proof_tail.len());
    out.extend_from_slice(selector);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&word_u64(valid_until));
    out.extend_from_slice(&word_u64(u64::from(sig.leaf_index)));
    out.extend_from_slice(&word_u64(sig_offset));
    out.extend_from_slice(&word_u64(proof_offset));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&sig_tail);
    out.extend_from_slice(&proof_tail);
    Ok(out)
}

/// Encodes `PqHashVaultAccount.revokeAuthorizedDigest(bytes32,uint32,bytes,bytes32[],bytes32)`.
pub fn encode_revoke_authorized_digest_calldata(
    digest: [u8; 32],
    sig: &PqWotsSignature,
    salt: [u8; 32],
) -> Result<Vec<u8>, EvmSettlementError> {
    validate_signature_shape(sig, false)?;
    let selector =
        &keccak256(b"revokeAuthorizedDigest(bytes32,uint32,bytes,bytes32[],bytes32)")[..4];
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

/// Encodes `PqHashVaultAccount.rotateMerkleRoot(bytes32,uint8,bytes32,uint32,bytes,bytes32[],bytes32)`.
pub fn encode_rotate_merkle_root_calldata(
    new_merkle_root: [u8; 32],
    new_tree_height: u8,
    new_key_salt: [u8; 32],
    sig: &PqWotsSignature,
    salt: [u8; 32],
) -> Result<Vec<u8>, EvmSettlementError> {
    if new_merkle_root == [0u8; 32]
        || new_key_salt == [0u8; 32]
        || new_tree_height == 0
        || new_tree_height > MAX_TREE_HEIGHT
    {
        return Err(EvmSettlementError::InvalidEndpoint);
    }
    validate_signature_shape(sig, true)?;
    let selector =
        &keccak256(b"rotateMerkleRoot(bytes32,uint8,bytes32,uint32,bytes,bytes32[],bytes32)")[..4];
    let sig_tail = encode_bytes_tail(&sig.wots_sig);
    let proof_tail = encode_bytes32_array_tail(&sig.merkle_proof);

    let head_len = 7 * 32u64;
    let sig_offset = head_len;
    let proof_offset = sig_offset + sig_tail.len() as u64;

    let mut out = Vec::with_capacity(4 + head_len as usize + sig_tail.len() + proof_tail.len());
    out.extend_from_slice(selector);
    out.extend_from_slice(&new_merkle_root);
    out.extend_from_slice(&word_u64(u64::from(new_tree_height)));
    out.extend_from_slice(&new_key_salt);
    out.extend_from_slice(&word_u64(u64::from(sig.leaf_index)));
    out.extend_from_slice(&word_u64(sig_offset));
    out.extend_from_slice(&word_u64(proof_offset));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&sig_tail);
    out.extend_from_slice(&proof_tail);
    Ok(out)
}

/// Encodes `PqHashVaultAccount.executePqErc20Call(address,bytes,uint32,bytes,bytes32[],bytes32)`.
pub fn encode_execute_pq_erc20_call_calldata(
    token: EvmAddress,
    data: &[u8],
    sig: &PqWotsSignature,
    salt: [u8; 32],
) -> Result<Vec<u8>, EvmSettlementError> {
    validate_signature_shape(sig, false)?;
    let selector =
        &keccak256(b"executePqErc20Call(address,bytes,uint32,bytes,bytes32[],bytes32)")[..4];
    let data_tail = encode_bytes_tail(data);
    let sig_tail = encode_bytes_tail(&sig.wots_sig);
    let proof_tail = encode_bytes32_array_tail(&sig.merkle_proof);

    let head_len = 6 * 32u64;
    let data_offset = head_len;
    let sig_offset = data_offset + data_tail.len() as u64;
    let proof_offset = sig_offset + sig_tail.len() as u64;

    let mut out = Vec::with_capacity(
        4 + head_len as usize + data_tail.len() + sig_tail.len() + proof_tail.len(),
    );
    out.extend_from_slice(selector);
    out.extend_from_slice(&word_address(token));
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

/// Encodes `PqHashVaultAccount.executePqCall(address,uint256,bytes,uint32,bytes,bytes32[],bytes32)`.
pub fn encode_execute_pq_call_calldata(
    target: EvmAddress,
    value_wei: u128,
    data: &[u8],
    sig: &PqWotsSignature,
    salt: [u8; 32],
) -> Result<Vec<u8>, EvmSettlementError> {
    validate_signature_shape(sig, false)?;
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
    if vault_accounts.is_empty()
        || vault_accounts.len() != vault_commitments.len()
        || vault_accounts.len() > MAX_PQ_NETTING_LEGS * 2
    {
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

/// Encodes `PqNettingExecutor.executePqNetCycleEip3009Bytes(...)` (with full-cycle binding).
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
    eip3009_reveals: &[PqLegRevealCalldata],
    cycle_binding_reveals: &[PqLegRevealCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty()
        || legs.len() > MAX_PQ_NETTING_LEGS
        || legs.len() != valid_afters.len()
        || legs.len() != valid_befores.len()
        || legs.len() != eip3009_reveals.len()
        || legs.len() != cycle_binding_reveals.len()
    {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    for (&after, &before) in valid_afters.iter().zip(valid_befores.iter()) {
        if !valid_eip3009_window(after, before, deadline) {
            return Err(EvmSettlementError::InvalidTimeWindow);
        }
    }

    let selector = &keccak256(
        b"executePqNetCycleEip3009Bytes(bytes32,bytes32,bytes32,address,uint64,bytes32,(address,address,uint256,bytes32)[],uint256[],uint256[],(bytes32,uint32,bytes,bytes32[],bytes32)[],(bytes32,uint32,bytes,bytes32[],bytes32)[])",
    )[..4];

    let legs_tail = encode_net_legs_tail(legs);
    let afters_tail = encode_u64_array_tail(valid_afters);
    let befores_tail = encode_u64_array_tail(valid_befores);
    let rev3009_tail = encode_reveals_array_tail(eip3009_reveals)?;
    let revcycle_tail = encode_reveals_array_tail(cycle_binding_reveals)?;

    let head_len = 11 * 32u64;
    let legs_offset = head_len;
    let afters_offset = legs_offset + legs_tail.len() as u64;
    let befores_offset = afters_offset + afters_tail.len() as u64;
    let rev3009_offset = befores_offset + befores_tail.len() as u64;
    let revcycle_offset = rev3009_offset + rev3009_tail.len() as u64;

    let mut out = Vec::with_capacity(
        4 + head_len as usize
            + legs_tail.len()
            + afters_tail.len()
            + befores_tail.len()
            + rev3009_tail.len()
            + revcycle_tail.len(),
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
    out.extend_from_slice(&word_u64(rev3009_offset));
    out.extend_from_slice(&word_u64(revcycle_offset));
    out.extend_from_slice(&legs_tail);
    out.extend_from_slice(&afters_tail);
    out.extend_from_slice(&befores_tail);
    out.extend_from_slice(&rev3009_tail);
    out.extend_from_slice(&revcycle_tail);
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
        || legs.len() > MAX_PQ_NETTING_LEGS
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

fn validate_signature_shape(
    sig: &PqWotsSignature,
    allow_reserved_leaf: bool,
) -> Result<(), EvmSettlementError> {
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
    if !allow_reserved_leaf && sig.leaf_index == max_leaves - 1 {
        return Err(EvmSettlementError::InvalidEndpoint);
    }
    Ok(())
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
        validate_signature_shape(&rev.signature, false)?;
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
