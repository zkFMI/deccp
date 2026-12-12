//! Canonical EVM stablecoin asset and participant settlement endpoint records.
//!
//! Asset identities are derived deterministically from `(caip2_chain_id,
//! chain_id, token_address, router_address, decimals, mode)` rather than
//! ambiguous ticker strings. Participant EVM addresses are authenticated by the
//! participant's hybrid PQ (`Ed25519+ML-DSA-65`) signature so an operator
//! cannot substitute a creditor destination.

use deccp_core::{Digest32, Identifier, ZERO};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zkfmi_crypto::{
    hybrid::signature::{HybridSignature, HybridSigner, HybridVerifier},
    key::{KeyPurpose, KeyRecord},
    suite::{Suite, SuiteId},
    traits::Signer as _,
};

use crate::EvmSettlementError;

const ASSET_DOMAIN: &[u8] = b"DEFMI:ASSET:STABLECOIN-EVM:v1";
const RAIL_DOMAIN: &[u8] = b"AETHEL:RAIL:STABLECOIN-EVM:v1";
const ENDPOINT_DOMAIN: &[u8] = b"DEFMI:STABLECOIN-ENDPOINT:v1";

pub type EvmAddress = [u8; 20];
pub const ZERO_ADDRESS: EvmAddress = [0u8; 20];

/// Execution mode on the zero-TVL `StablecoinNettingRouter`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StablecoinRailMode {
    /// Mode 1: EIP-3009 `transferWithAuthorization` (Circle USDC / EURC).
    /// Zero prior ERC-20 allowance; `nonce == ClearingLeg.instruction_context_digest`.
    AtomicEip3009,
    /// Mode 2: Per-leg EIP-712 `RouterLegAuth` signature + ERC-20 `transferFrom`.
    AtomicEip712TransferFrom,
}

impl StablecoinRailMode {
    pub const fn router_mode_code(self) -> u8 {
        match self {
            Self::AtomicEip3009 => 1,
            Self::AtomicEip712TransferFrom => 2,
        }
    }

    pub const fn from_router_mode_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::AtomicEip3009),
            2 => Some(Self::AtomicEip712TransferFrom),
            _ => None,
        }
    }
}

/// Canonical definition of one EVM stablecoin settlement rail.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StablecoinAssetSpec {
    pub caip2_chain_id: String,
    pub chain_id: u64,
    pub token_address: EvmAddress,
    pub router_address: EvmAddress,
    pub decimals: u8,
    pub mode: StablecoinRailMode,
    /// EIP-712 domain `name` for EIP-3009 tokens (e.g. `"USD Coin"`, `"Euro Coin"`).
    pub eip712_token_name: String,
    /// EIP-712 domain `version` for EIP-3009 tokens (e.g. `"2"`).
    pub eip712_token_version: String,
}

impl StablecoinAssetSpec {
    /// Circle native USDC on Ethereum Mainnet (`eip155:1`).
    pub fn ethereum_mainnet_usdc(router_address: EvmAddress) -> Self {
        Self {
            caip2_chain_id: "eip155:1".into(),
            chain_id: 1,
            token_address: [
                0xA0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1, 0x9D, 0x4a, 0x2e,
                0x9E, 0xb0, 0xcE, 0x36, 0x06, 0xeB, 0x48,
            ],
            router_address,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: "USD Coin".into(),
            eip712_token_version: "2".into(),
        }
    }

    /// Circle native EURC on Ethereum Mainnet (`eip155:1`).
    pub fn ethereum_mainnet_eurc(router_address: EvmAddress) -> Self {
        Self {
            caip2_chain_id: "eip155:1".into(),
            chain_id: 1,
            token_address: [
                0x1a, 0xBa, 0xEA, 0x1f, 0x7C, 0x83, 0x0b, 0xD8, 0x9A, 0xcc, 0x67, 0xeC, 0x4a,
                0xf5, 0x16, 0x28, 0x4b, 0x1b, 0xc3, 0x3c,
            ],
            router_address,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: "Euro Coin".into(),
            eip712_token_version: "2".into(),
        }
    }

    /// Circle native USDC on Avalanche C-Chain (`eip155:43114`).
    pub fn avalanche_c_chain_usdc(router_address: EvmAddress) -> Self {
        Self {
            caip2_chain_id: "eip155:43114".into(),
            chain_id: 43_114,
            token_address: [
                0xB9, 0x7E, 0xf9, 0xEf, 0x87, 0x34, 0xC7, 0x19, 0x04, 0xD8, 0x00, 0x2F, 0x8b,
                0x6B, 0xc6, 0x6D, 0xd9, 0xc4, 0x8a, 0x6E,
            ],
            router_address,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: "USD Coin".into(),
            eip712_token_version: "2".into(),
        }
    }

    /// Circle native EURC on Avalanche C-Chain (`eip155:43114`).
    pub fn avalanche_c_chain_eurc(router_address: EvmAddress) -> Self {
        Self {
            caip2_chain_id: "eip155:43114".into(),
            chain_id: 43_114,
            token_address: [
                0xC8, 0x91, 0xEB, 0x4c, 0xbD, 0xEF, 0xf6, 0xE0, 0x73, 0xe8, 0x59, 0xe9, 0x87,
                0x81, 0x5E, 0xd1, 0x50, 0x5c, 0x2A, 0xCD,
            ],
            router_address,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: "Euro Coin".into(),
            eip712_token_version: "2".into(),
        }
    }

    /// Circle native USDC on Base Mainnet (`eip155:8453`).
    pub fn base_mainnet_usdc(router_address: EvmAddress) -> Self {
        Self {
            caip2_chain_id: "eip155:8453".into(),
            chain_id: 8_453,
            token_address: [
                0x83, 0x35, 0x89, 0xfC, 0xD6, 0xeD, 0xb6, 0xE0, 0x8f, 0x4c, 0x7C, 0x32, 0xD4,
                0xf7, 0x1b, 0x54, 0xbd, 0xA0, 0x29, 0x13,
            ],
            router_address,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: "USD Coin".into(),
            eip712_token_version: "2".into(),
        }
    }

    pub fn validate(&self) -> Result<(), EvmSettlementError> {
        let expected_caip2 = format!("eip155:{}", self.chain_id);
        if self.chain_id == 0
            || self.caip2_chain_id != expected_caip2
            || self.token_address == ZERO_ADDRESS
            || self.router_address == ZERO_ADDRESS
            || self.token_address == self.router_address
            || self.decimals == 0
            || self.decimals > 18
        {
            return Err(EvmSettlementError::InvalidAssetSpec);
        }
        if self.mode == StablecoinRailMode::AtomicEip3009
            && (self.eip712_token_name.is_empty() || self.eip712_token_version.is_empty())
        {
            return Err(EvmSettlementError::InvalidAssetSpec);
        }
        Ok(())
    }

    /// Deterministic DeCCP/DeFMI 32-byte `asset_id`.
    pub fn asset_id(&self) -> Result<Identifier, EvmSettlementError> {
        self.validate()?;
        let encoded =
            serde_json::to_vec(self).map_err(|_| EvmSettlementError::InvalidAssetSpec)?;
        let mut h = Sha256::new();
        h.update(ASSET_DOMAIN);
        h.update((encoded.len() as u64).to_be_bytes());
        h.update(encoded);
        Ok(h.finalize().into())
    }

    /// Deterministic Aethel/DeFMI 32-byte `rail_id`.
    pub fn rail_id(&self) -> Result<Identifier, EvmSettlementError> {
        self.validate()?;
        let mut h = Sha256::new();
        h.update(RAIL_DOMAIN);
        h.update(self.chain_id.to_be_bytes());
        h.update(self.router_address);
        h.update(self.token_address);
        h.update([self.mode.router_mode_code()]);
        Ok(h.finalize().into())
    }
}

/// Participant-signed binding from a DeCCP `participant_id` to their own
/// segregated EVM custody/MPC address.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParticipantSettlementEndpoint {
    pub participant_id: Identifier,
    pub rail_id: Identifier,
    pub evm_address: EvmAddress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custodian_hint: Option<String>,
    pub valid_from: u64,
    pub valid_until: u64,
    pub key: KeyRecord,
    pub signature: HybridSignature,
}

impl ParticipantSettlementEndpoint {
    pub fn signing_message(&self) -> Result<Digest32, EvmSettlementError> {
        if self.participant_id == ZERO
            || self.rail_id == ZERO
            || self.evm_address == ZERO_ADDRESS
            || self.valid_from == 0
            || self.valid_until < self.valid_from
        {
            return Err(EvmSettlementError::InvalidEndpoint);
        }
        let mut h = Sha256::new();
        h.update(ENDPOINT_DOMAIN);
        h.update(self.participant_id);
        h.update(self.rail_id);
        h.update(self.evm_address);
        h.update(self.valid_from.to_be_bytes());
        h.update(self.valid_until.to_be_bytes());
        h.update(self.key.key_id.as_str().as_bytes());
        h.update(self.key.key_version.to_be_bytes());
        Ok(h.finalize().into())
    }

    pub fn sign_new(
        participant_id: Identifier,
        rail_id: Identifier,
        evm_address: EvmAddress,
        custodian_hint: Option<String>,
        valid_from: u64,
        valid_until: u64,
        key: KeyRecord,
        signer: &HybridSigner,
    ) -> Result<Self, EvmSettlementError> {
        if key.suite != Suite::new(SuiteId::Ed25519MlDsa65)
            || key.purpose != KeyPurpose::Attestation
            || key.public_key != signer.public_key()
            || key.validate().is_err()
        {
            return Err(EvmSettlementError::InvalidEndpoint);
        }
        let mut endpoint = Self {
            participant_id,
            rail_id,
            evm_address,
            custodian_hint,
            valid_from,
            valid_until,
            key,
            signature: HybridSignature {
                classical: Vec::new(),
                pq: Vec::new(),
            },
        };
        let msg = endpoint.signing_message()?;
        endpoint.signature = signer
            .sign_hybrid(KeyPurpose::Attestation, &msg)
            .map_err(|_| EvmSettlementError::InvalidEndpoint)?;
        Ok(endpoint)
    }

    pub fn verify(&self, expected_rail_id: &Identifier, now: u64) -> Result<(), EvmSettlementError> {
        if &self.rail_id != expected_rail_id
            || now < self.valid_from
            || now > self.valid_until
            || self.key.suite != Suite::new(SuiteId::Ed25519MlDsa65)
            || self.key.purpose != KeyPurpose::Attestation
            || self.key.valid_at(now).is_err()
        {
            return Err(EvmSettlementError::InvalidEndpoint);
        }
        let msg = self.signing_message()?;
        HybridVerifier
            .verify_hybrid(
                KeyPurpose::Attestation,
                &self.key.public_key,
                &msg,
                &self.signature,
            )
            .map_err(|_| EvmSettlementError::InvalidEndpoint)
    }
}
