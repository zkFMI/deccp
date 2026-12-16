//! Pure-Rust Ethereum ABI encoding, Keccak-256 event topics, EIP-712 digests,
//! and strict log decoding matching `StablecoinNettingRouter.sol` (Modes 1, 2, 3).

use tiny_keccak::{Hasher, Keccak};

use crate::{EvmAddress, EvmSettlementError, StablecoinNetLeg};

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

pub fn keccak256_concat(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize(&mut out);
    out
}

pub fn topic_erc20_transfer() -> [u8; 32] {
    keccak256(b"Transfer(address,address,uint256)")
}

pub fn topic_cycle_settled() -> [u8; 32] {
    keccak256(b"CycleSettled(bytes32,bytes32,bytes32,address,bytes32,uint256,uint8)")
}

pub fn topic_multi_token_cycle_settled() -> [u8; 32] {
    keccak256(b"MultiTokenCycleSettled(bytes32,bytes32,bytes32,bytes32,uint256,uint8)")
}

pub fn topic_leg_settled() -> [u8; 32] {
    keccak256(b"LegSettled(bytes32,bytes32,address,address,address,uint256)")
}

pub fn word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

pub fn word_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

pub fn word_address(addr: EvmAddress) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&addr);
    w
}

/// Exact match to Solidity `keccak256(abi.encode(NetLeg[]))`.
pub fn encode_legs_abi(legs: &[StablecoinNetLeg]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + legs.len() * 128);
    out.extend_from_slice(&word_u64(32));
    out.extend_from_slice(&word_u64(legs.len() as u64));
    for leg in legs {
        out.extend_from_slice(&word_address(leg.payer_address));
        out.extend_from_slice(&word_address(leg.payee_address));
        out.extend_from_slice(&word_u128(leg.amount_base_units));
        out.extend_from_slice(&leg.instruction_context_digest);
    }
    out
}

pub fn compute_legs_hash(legs: &[StablecoinNetLeg]) -> [u8; 32] {
    keccak256(&encode_legs_abi(legs))
}

pub fn eip712_domain_separator(
    name: &str,
    version: &str,
    chain_id: u64,
    verifying_contract: EvmAddress,
) -> [u8; 32] {
    let typehash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let name_hash = keccak256(name.as_bytes());
    let version_hash = keccak256(version.as_bytes());
    let chain_word = word_u64(chain_id);
    let contract_word = word_address(verifying_contract);
    keccak256_concat(&[
        &typehash,
        &name_hash,
        &version_hash,
        &chain_word,
        &contract_word,
    ])
}

/// EIP-3009 `TransferWithAuthorization` EIP-712 digest (`nonce == leg.instruction_context_digest`).
pub fn eip3009_transfer_digest(
    token_name: &str,
    token_version: &str,
    chain_id: u64,
    token_address: EvmAddress,
    leg: &StablecoinNetLeg,
    valid_after: u64,
    valid_before: u64,
) -> [u8; 32] {
    let domain = eip712_domain_separator(token_name, token_version, chain_id, token_address);
    let typehash = keccak256(
        b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
    );
    let from_w = word_address(leg.payer_address);
    let to_w = word_address(leg.payee_address);
    let val_w = word_u128(leg.amount_base_units);
    let after_w = word_u64(valid_after);
    let before_w = word_u64(valid_before);
    let struct_hash = keccak256_concat(&[
        &typehash,
        &from_w,
        &to_w,
        &val_w,
        &after_w,
        &before_w,
        &leg.instruction_context_digest,
    ]);
    keccak256_concat(&[b"\x19\x01", &domain, &struct_hash])
}

/// EIP-712 `RouterLegAuth` digest matching `StablecoinNettingRouter.routerLegAuthDigest`.
#[allow(clippy::too_many_arguments)]
pub fn router_leg_auth_digest(
    chain_id: u64,
    router_address: EvmAddress,
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    token_address: EvmAddress,
    leg: &StablecoinNetLeg,
    deadline: u64,
) -> [u8; 32] {
    let domain = eip712_domain_separator(
        "DeFMI StablecoinNettingRouter",
        "1",
        chain_id,
        router_address,
    );
    let typehash = keccak256(
        b"RouterLegAuth(bytes32 cycleId,bytes32 proposalDigest,bytes32 obligationRoot,address token,address payer,address payee,uint256 amount,bytes32 legContextDigest,uint64 deadline)",
    );
    let token_w = word_address(token_address);
    let payer_w = word_address(leg.payer_address);
    let payee_w = word_address(leg.payee_address);
    let amt_w = word_u128(leg.amount_base_units);
    let deadline_w = word_u64(deadline);
    let struct_hash = keccak256_concat(&[
        &typehash,
        &cycle_id,
        &proposal_digest,
        &obligation_root,
        &token_w,
        &payer_w,
        &payee_w,
        &amt_w,
        &leg.instruction_context_digest,
        &deadline_w,
    ]);
    keccak256_concat(&[b"\x19\x01", &domain, &struct_hash])
}

/// Mode 1 EIP-3009 `v/r/s` authorization tuple for calldata encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eip3009AuthCalldata {
    pub valid_after: u64,
    pub valid_before: u64,
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

/// Mode 2 EIP-712 `RouterLegSignature` tuple for `executeNetCycleTransferFrom`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouterLegSigCalldata {
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

/// Mode 3 EIP-3009 variable-length `bytes` authorization (ERC-1271 / Safe).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Eip3009BytesAuthCalldata {
    pub valid_after: u64,
    pub valid_before: u64,
    pub signature: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn push_cycle_head_and_legs(
    out: &mut Vec<u8>,
    selector: &[u8],
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    token_address: EvmAddress,
    deadline: u64,
    legs: &[StablecoinNetLeg],
) {
    let legs_offset = 7u64 * 32;
    let legs_tail_size = (1 + legs.len() * 4) as u64 * 32;
    let auths_offset = legs_offset + legs_tail_size;

    out.extend_from_slice(selector);
    out.extend_from_slice(&cycle_id);
    out.extend_from_slice(&proposal_digest);
    out.extend_from_slice(&obligation_root);
    out.extend_from_slice(&word_address(token_address));
    out.extend_from_slice(&word_u64(deadline));
    out.extend_from_slice(&word_u64(legs_offset));
    out.extend_from_slice(&word_u64(auths_offset));

    out.extend_from_slice(&word_u64(legs.len() as u64));
    for leg in legs {
        out.extend_from_slice(&word_address(leg.payer_address));
        out.extend_from_slice(&word_address(leg.payee_address));
        out.extend_from_slice(&word_u128(leg.amount_base_units));
        out.extend_from_slice(&leg.instruction_context_digest);
    }
}

/// Mode 1: Encodes calldata for `StablecoinNettingRouter.executeNetCycleEip3009(...)`.
#[allow(clippy::too_many_arguments)]
pub fn encode_execute_net_cycle_eip3009_calldata(
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    token_address: EvmAddress,
    deadline: u64,
    legs: &[StablecoinNetLeg],
    auths: &[Eip3009AuthCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty() || legs.len() != auths.len() {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    let selector = &keccak256(
        b"executeNetCycleEip3009(bytes32,bytes32,bytes32,address,uint64,(address,address,uint256,bytes32)[],(uint256,uint256,uint8,bytes32,bytes32)[])",
    )[..4];

    let mut out = Vec::new();
    push_cycle_head_and_legs(
        &mut out,
        selector,
        cycle_id,
        proposal_digest,
        obligation_root,
        token_address,
        deadline,
        legs,
    );
    out.extend_from_slice(&word_u64(auths.len() as u64));
    for auth in auths {
        out.extend_from_slice(&word_u64(auth.valid_after));
        out.extend_from_slice(&word_u64(auth.valid_before));
        out.extend_from_slice(&word_u64(u64::from(auth.v)));
        out.extend_from_slice(&auth.r);
        out.extend_from_slice(&auth.s);
    }
    Ok(out)
}

/// Mode 2: Encodes calldata for `StablecoinNettingRouter.executeNetCycleTransferFrom(...)`.
#[allow(clippy::too_many_arguments)]
pub fn encode_execute_net_cycle_transfer_from_calldata(
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    token_address: EvmAddress,
    deadline: u64,
    legs: &[StablecoinNetLeg],
    signatures: &[RouterLegSigCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty() || legs.len() != signatures.len() {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    let selector = &keccak256(
        b"executeNetCycleTransferFrom(bytes32,bytes32,bytes32,address,uint64,(address,address,uint256,bytes32)[],(uint8,bytes32,bytes32)[])",
    )[..4];

    let mut out = Vec::new();
    push_cycle_head_and_legs(
        &mut out,
        selector,
        cycle_id,
        proposal_digest,
        obligation_root,
        token_address,
        deadline,
        legs,
    );
    out.extend_from_slice(&word_u64(signatures.len() as u64));
    for sig in signatures {
        out.extend_from_slice(&word_u64(u64::from(sig.v)));
        out.extend_from_slice(&sig.r);
        out.extend_from_slice(&sig.s);
    }
    Ok(out)
}

/// Mode 3: Encodes calldata for `StablecoinNettingRouter.executeNetCycleEip3009Bytes(...)`.
#[allow(clippy::too_many_arguments)]
pub fn encode_execute_net_cycle_eip3009_bytes_calldata(
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    token_address: EvmAddress,
    deadline: u64,
    legs: &[StablecoinNetLeg],
    auths: &[Eip3009BytesAuthCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty() || legs.len() != auths.len() {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    let selector = &keccak256(
        b"executeNetCycleEip3009Bytes(bytes32,bytes32,bytes32,address,uint64,(address,address,uint256,bytes32)[],(uint256,uint256,bytes)[])",
    )[..4];

    let mut out = Vec::new();
    push_cycle_head_and_legs(
        &mut out,
        selector,
        cycle_id,
        proposal_digest,
        obligation_root,
        token_address,
        deadline,
        legs,
    );

    // Dynamic array of dynamic tuples: length word + N relative offsets + tuple bodies
    out.extend_from_slice(&word_u64(auths.len() as u64));
    let mut encoded_elems: Vec<Vec<u8>> = Vec::with_capacity(auths.len());
    for auth in auths {
        if auth.signature.is_empty() {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        let mut elem = Vec::new();
        elem.extend_from_slice(&word_u64(auth.valid_after));
        elem.extend_from_slice(&word_u64(auth.valid_before));
        elem.extend_from_slice(&word_u64(96)); // offset to bytes payload within tuple
        elem.extend_from_slice(&word_u64(auth.signature.len() as u64));
        elem.extend_from_slice(&auth.signature);
        let pad = (32 - (auth.signature.len() % 32)) % 32;
        elem.extend(std::iter::repeat_n(0u8, pad));
        encoded_elems.push(elem);
    }
    let mut offset = (auths.len() as u64) * 32;
    for elem in &encoded_elems {
        out.extend_from_slice(&word_u64(offset));
        offset += elem.len() as u64;
    }
    for elem in encoded_elems {
        out.extend_from_slice(&elem);
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedCycleSettled {
    pub cycle_id: [u8; 32],
    pub proposal_digest: [u8; 32],
    pub obligation_root: [u8; 32],
    pub token_address: EvmAddress,
    pub legs_hash: [u8; 32],
    pub leg_count: u64,
    pub mode: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedErc20Transfer {
    pub from: EvmAddress,
    pub to: EvmAddress,
    pub amount: u128,
}

pub fn decode_address_word(word: &[u8]) -> Result<EvmAddress, EvmSettlementError> {
    if word.len() != 32 || word[..12].iter().any(|&b| b != 0) {
        return Err(EvmSettlementError::InvalidReceiptLog);
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..]);
    Ok(addr)
}

pub fn decode_u128_word(word: &[u8]) -> Result<u128, EvmSettlementError> {
    if word.len() != 32 || word[..16].iter().any(|&b| b != 0) {
        return Err(EvmSettlementError::InvalidReceiptLog);
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&word[16..]);
    Ok(u128::from_be_bytes(bytes))
}

pub fn decode_u64_word(word: &[u8]) -> Result<u64, EvmSettlementError> {
    if word.len() != 32 || word[..24].iter().any(|&b| b != 0) {
        return Err(EvmSettlementError::InvalidReceiptLog);
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&word[24..]);
    Ok(u64::from_be_bytes(bytes))
}

pub fn decode_cycle_settled_log(
    topics: &[[u8; 32]],
    data: &[u8],
) -> Result<DecodedCycleSettled, EvmSettlementError> {
    if topics.len() != 4 || topics[0] != topic_cycle_settled() || data.len() != 128 {
        return Err(EvmSettlementError::InvalidReceiptLog);
    }
    let token_address = decode_address_word(&data[0..32])?;
    let mut legs_hash = [0u8; 32];
    legs_hash.copy_from_slice(&data[32..64]);
    let leg_count = decode_u64_word(&data[64..96])?;
    let mode_u64 = decode_u64_word(&data[96..128])?;
    let mode = u8::try_from(mode_u64).map_err(|_| EvmSettlementError::InvalidReceiptLog)?;
    Ok(DecodedCycleSettled {
        cycle_id: topics[1],
        proposal_digest: topics[2],
        obligation_root: topics[3],
        token_address,
        legs_hash,
        leg_count,
        mode,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultiTokenNetLegAbi {
    pub token_address: EvmAddress,
    pub payer_address: EvmAddress,
    pub payee_address: EvmAddress,
    pub amount_base_units: u128,
    pub instruction_context_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedMultiTokenCycleSettled {
    pub cycle_id: [u8; 32],
    pub proposal_digest: [u8; 32],
    pub obligation_root: [u8; 32],
    pub legs_hash: [u8; 32],
    pub leg_count: u64,
    pub mode: u8,
}

/// Exact match to Solidity `keccak256(abi.encode(MultiTokenNetLeg[]))`.
pub fn encode_multi_token_legs_abi(legs: &[MultiTokenNetLegAbi]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + legs.len() * 160);
    out.extend_from_slice(&word_u64(32));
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

pub fn compute_multi_token_legs_hash(legs: &[MultiTokenNetLegAbi]) -> [u8; 32] {
    keccak256(&encode_multi_token_legs_abi(legs))
}

/// EIP-712 `MultiTokenLegAuth` digest matching `StablecoinNettingRouter.multiTokenLegAuthDigest`,
/// cryptographically binding one payer's leg to the complete multi-currency `legs_hash`.
#[allow(clippy::too_many_arguments)]
pub fn multi_token_leg_auth_digest(
    chain_id: u64,
    router_address: EvmAddress,
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    legs_hash: [u8; 32],
    leg: &MultiTokenNetLegAbi,
    deadline: u64,
) -> [u8; 32] {
    let domain = eip712_domain_separator(
        "DeFMI StablecoinNettingRouter",
        "1",
        chain_id,
        router_address,
    );
    let typehash = keccak256(
        b"MultiTokenLegAuth(bytes32 cycleId,bytes32 proposalDigest,bytes32 obligationRoot,bytes32 legsHash,address token,address payer,address payee,uint256 amount,bytes32 legContextDigest,uint64 deadline)",
    );
    let token_w = word_address(leg.token_address);
    let payer_w = word_address(leg.payer_address);
    let payee_w = word_address(leg.payee_address);
    let amt_w = word_u128(leg.amount_base_units);
    let dl_w = word_u64(deadline);
    let struct_hash = keccak256_concat(&[
        &typehash,
        &cycle_id,
        &proposal_digest,
        &obligation_root,
        &legs_hash,
        &token_w,
        &payer_w,
        &payee_w,
        &amt_w,
        &leg.instruction_context_digest,
        &dl_w,
    ]);
    keccak256_concat(&[b"\x19\x01", &domain, &struct_hash])
}

/// Validates EIP-3009 open-interval window `(valid_after, valid_before)` without
/// `u64::MAX` saturation hazards (matching Solidity `validBefore - validAfter >= 2`).
pub fn valid_eip3009_window(valid_after: u64, valid_before: u64, deadline: u64) -> bool {
    valid_before <= deadline
        && valid_before
            .checked_sub(valid_after)
            .is_some_and(|span| span >= 2)
}

/// Encodes calldata for
/// `executeMultiTokenNetCycleEip3009(bytes32,bytes32,bytes32,uint64,(address,address,address,uint256,bytes32)[],(uint256,uint256,uint8,bytes32,bytes32)[],(uint8,bytes32,bytes32)[])`.
#[allow(clippy::too_many_arguments)]
pub fn encode_execute_multi_token_net_cycle_eip3009_calldata(
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    deadline: u64,
    legs: &[MultiTokenNetLegAbi],
    auths: &[Eip3009AuthCalldata],
    pvp_bindings: &[RouterLegSigCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty() || legs.len() != auths.len() || legs.len() != pvp_bindings.len() {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    let selector = &keccak256(
        b"executeMultiTokenNetCycleEip3009(bytes32,bytes32,bytes32,uint64,(address,address,address,uint256,bytes32)[],(uint256,uint256,uint8,bytes32,bytes32)[],(uint8,bytes32,bytes32)[])",
    )[..4];
    let head_bytes = 7 * 32;
    let legs_offset = head_bytes as u64;
    let legs_bytes = 32 + legs.len() * 160;
    let auths_offset = (head_bytes + legs_bytes) as u64;
    let auths_bytes = 32 + auths.len() * 160;
    let bindings_offset = (head_bytes + legs_bytes + auths_bytes) as u64;

    let mut out = Vec::with_capacity(
        4 + head_bytes + legs_bytes + auths_bytes + 32 + pvp_bindings.len() * 96,
    );
    out.extend_from_slice(selector);
    out.extend_from_slice(&cycle_id);
    out.extend_from_slice(&proposal_digest);
    out.extend_from_slice(&obligation_root);
    out.extend_from_slice(&word_u64(deadline));
    out.extend_from_slice(&word_u64(legs_offset));
    out.extend_from_slice(&word_u64(auths_offset));
    out.extend_from_slice(&word_u64(bindings_offset));

    out.extend_from_slice(&word_u64(legs.len() as u64));
    for leg in legs {
        out.extend_from_slice(&word_address(leg.token_address));
        out.extend_from_slice(&word_address(leg.payer_address));
        out.extend_from_slice(&word_address(leg.payee_address));
        out.extend_from_slice(&word_u128(leg.amount_base_units));
        out.extend_from_slice(&leg.instruction_context_digest);
    }

    out.extend_from_slice(&word_u64(auths.len() as u64));
    for auth in auths {
        if !valid_eip3009_window(auth.valid_after, auth.valid_before, deadline) {
            return Err(EvmSettlementError::InvalidTimeWindow);
        }
        out.extend_from_slice(&word_u64(auth.valid_after));
        out.extend_from_slice(&word_u64(auth.valid_before));
        out.extend_from_slice(&word_u64(u64::from(auth.v)));
        out.extend_from_slice(&auth.r);
        out.extend_from_slice(&auth.s);
    }

    out.extend_from_slice(&word_u64(pvp_bindings.len() as u64));
    for binding in pvp_bindings {
        out.extend_from_slice(&word_u64(u64::from(binding.v)));
        out.extend_from_slice(&binding.r);
        out.extend_from_slice(&binding.s);
    }
    Ok(out)
}

/// Encodes calldata for
/// `executeMultiTokenNetCycleTransferFrom(bytes32,bytes32,bytes32,uint64,(address,address,address,uint256,bytes32)[],(uint8,bytes32,bytes32)[])`.
pub fn encode_execute_multi_token_net_cycle_transfer_from_calldata(
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    deadline: u64,
    legs: &[MultiTokenNetLegAbi],
    sigs: &[RouterLegSigCalldata],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty() || legs.len() != sigs.len() {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    let selector = &keccak256(
        b"executeMultiTokenNetCycleTransferFrom(bytes32,bytes32,bytes32,uint64,(address,address,address,uint256,bytes32)[],(uint8,bytes32,bytes32)[])",
    )[..4];
    let head_bytes = 6 * 32;
    let legs_offset = head_bytes as u64;
    let legs_bytes = 32 + legs.len() * 160;
    let sigs_offset = (head_bytes + legs_bytes) as u64;

    let mut out = Vec::with_capacity(4 + head_bytes + legs_bytes + 32 + sigs.len() * 96);
    out.extend_from_slice(selector);
    out.extend_from_slice(&cycle_id);
    out.extend_from_slice(&proposal_digest);
    out.extend_from_slice(&obligation_root);
    out.extend_from_slice(&word_u64(deadline));
    out.extend_from_slice(&word_u64(legs_offset));
    out.extend_from_slice(&word_u64(sigs_offset));

    out.extend_from_slice(&word_u64(legs.len() as u64));
    for leg in legs {
        out.extend_from_slice(&word_address(leg.token_address));
        out.extend_from_slice(&word_address(leg.payer_address));
        out.extend_from_slice(&word_address(leg.payee_address));
        out.extend_from_slice(&word_u128(leg.amount_base_units));
        out.extend_from_slice(&leg.instruction_context_digest);
    }

    out.extend_from_slice(&word_u64(sigs.len() as u64));
    for sig in sigs {
        out.extend_from_slice(&word_u64(u64::from(sig.v)));
        out.extend_from_slice(&sig.r);
        out.extend_from_slice(&sig.s);
    }
    Ok(out)
}

/// Encodes calldata for
/// `executeMultiTokenNetCycleEip3009Bytes(bytes32,bytes32,bytes32,uint64,(address,address,address,uint256,bytes32)[],(uint256,uint256,bytes)[],bytes[])`.
#[allow(clippy::too_many_arguments)]
pub fn encode_execute_multi_token_net_cycle_eip3009_bytes_calldata(
    cycle_id: [u8; 32],
    proposal_digest: [u8; 32],
    obligation_root: [u8; 32],
    deadline: u64,
    legs: &[MultiTokenNetLegAbi],
    auths: &[Eip3009BytesAuthCalldata],
    pvp_bindings: &[Vec<u8>],
) -> Result<Vec<u8>, EvmSettlementError> {
    if legs.is_empty() || legs.len() != auths.len() || legs.len() != pvp_bindings.len() {
        return Err(EvmSettlementError::InvalidSettlementPlan);
    }
    let selector = &keccak256(
        b"executeMultiTokenNetCycleEip3009Bytes(bytes32,bytes32,bytes32,uint64,(address,address,address,uint256,bytes32)[],(uint256,uint256,bytes)[],bytes[])",
    )[..4];

    let mut auth_tuples: Vec<Vec<u8>> = Vec::with_capacity(auths.len());
    for auth in auths {
        if !valid_eip3009_window(auth.valid_after, auth.valid_before, deadline) {
            return Err(EvmSettlementError::InvalidTimeWindow);
        }
        if auth.signature.is_empty() {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        let padded_len = auth.signature.len().div_ceil(32) * 32;
        let mut tuple = Vec::with_capacity(96 + 32 + padded_len);
        tuple.extend_from_slice(&word_u64(auth.valid_after));
        tuple.extend_from_slice(&word_u64(auth.valid_before));
        tuple.extend_from_slice(&word_u64(96));
        tuple.extend_from_slice(&word_u64(auth.signature.len() as u64));
        tuple.extend_from_slice(&auth.signature);
        tuple.resize(tuple.len() + (padded_len - auth.signature.len()), 0);
        auth_tuples.push(tuple);
    }
    let mut auths_section = Vec::new();
    auths_section.extend_from_slice(&word_u64(auth_tuples.len() as u64));
    let mut rel_offset = (auth_tuples.len() * 32) as u64;
    for tuple in &auth_tuples {
        auths_section.extend_from_slice(&word_u64(rel_offset));
        rel_offset += tuple.len() as u64;
    }
    for tuple in auth_tuples {
        auths_section.extend_from_slice(&tuple);
    }

    let mut binding_items: Vec<Vec<u8>> = Vec::with_capacity(pvp_bindings.len());
    for binding in pvp_bindings {
        if binding.is_empty() {
            return Err(EvmSettlementError::InvalidSettlementPlan);
        }
        let padded_len = binding.len().div_ceil(32) * 32;
        let mut item = Vec::with_capacity(32 + padded_len);
        item.extend_from_slice(&word_u64(binding.len() as u64));
        item.extend_from_slice(binding);
        item.resize(item.len() + (padded_len - binding.len()), 0);
        binding_items.push(item);
    }
    let mut bindings_section = Vec::new();
    bindings_section.extend_from_slice(&word_u64(binding_items.len() as u64));
    let mut b_rel_offset = (binding_items.len() * 32) as u64;
    for item in &binding_items {
        bindings_section.extend_from_slice(&word_u64(b_rel_offset));
        b_rel_offset += item.len() as u64;
    }
    for item in binding_items {
        bindings_section.extend_from_slice(&item);
    }

    let head_bytes = 7 * 32;
    let legs_offset = head_bytes as u64;
    let legs_bytes = 32 + legs.len() * 160;
    let auths_offset = (head_bytes + legs_bytes) as u64;
    let bindings_offset = (head_bytes + legs_bytes + auths_section.len()) as u64;

    let mut out = Vec::with_capacity(
        4 + head_bytes + legs_bytes + auths_section.len() + bindings_section.len(),
    );
    out.extend_from_slice(selector);
    out.extend_from_slice(&cycle_id);
    out.extend_from_slice(&proposal_digest);
    out.extend_from_slice(&obligation_root);
    out.extend_from_slice(&word_u64(deadline));
    out.extend_from_slice(&word_u64(legs_offset));
    out.extend_from_slice(&word_u64(auths_offset));
    out.extend_from_slice(&word_u64(bindings_offset));

    out.extend_from_slice(&word_u64(legs.len() as u64));
    for leg in legs {
        out.extend_from_slice(&word_address(leg.token_address));
        out.extend_from_slice(&word_address(leg.payer_address));
        out.extend_from_slice(&word_address(leg.payee_address));
        out.extend_from_slice(&word_u128(leg.amount_base_units));
        out.extend_from_slice(&leg.instruction_context_digest);
    }
    out.extend_from_slice(&auths_section);
    out.extend_from_slice(&bindings_section);
    Ok(out)
}

pub fn decode_multi_token_cycle_settled_log(
    topics: &[[u8; 32]],
    data: &[u8],
) -> Result<DecodedMultiTokenCycleSettled, EvmSettlementError> {
    if topics.len() != 4 || topics[0] != topic_multi_token_cycle_settled() || data.len() != 96 {
        return Err(EvmSettlementError::InvalidReceiptLog);
    }
    let mut legs_hash = [0u8; 32];
    legs_hash.copy_from_slice(&data[0..32]);
    let leg_count = decode_u64_word(&data[32..64])?;
    let mode_u64 = decode_u64_word(&data[64..96])?;
    let mode = u8::try_from(mode_u64).map_err(|_| EvmSettlementError::InvalidReceiptLog)?;
    Ok(DecodedMultiTokenCycleSettled {
        cycle_id: topics[1],
        proposal_digest: topics[2],
        obligation_root: topics[3],
        legs_hash,
        leg_count,
        mode,
    })
}

pub fn decode_erc20_transfer_log(
    topics: &[[u8; 32]],
    data: &[u8],
) -> Result<DecodedErc20Transfer, EvmSettlementError> {
    if topics.len() != 3 || topics[0] != topic_erc20_transfer() || data.len() != 32 {
        return Err(EvmSettlementError::InvalidReceiptLog);
    }
    Ok(DecodedErc20Transfer {
        from: decode_address_word(&topics[1])?,
        to: decode_address_word(&topics[2])?,
        amount: decode_u128_word(data)?,
    })
}
