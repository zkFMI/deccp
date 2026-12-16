//! Canonical EVM stablecoin asset and participant settlement endpoint records.
//!
//! Both `asset_id()` and `rail_id()` use explicit, versioned, fixed-order binary
//! hashing (never raw JSON serialization) so future non-identifying struct
//! evolution never alters established asset or rail identities.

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

const ASSET_DOMAIN_V2: &[u8] = b"DEFMI:ASSET:STABLECOIN-EVM:v2";
const RAIL_DOMAIN_V1: &[u8] = b"AETHEL:RAIL:STABLECOIN-EVM:v1";
const ENDPOINT_DOMAIN: &[u8] = b"DEFMI:STABLECOIN-ENDPOINT:v1";

pub type EvmAddress = [u8; 20];
pub const ZERO_ADDRESS: EvmAddress = [0u8; 20];

/// Execution mode on the balance-neutral (`StablecoinNettingRouter`) contract.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StablecoinRailMode {
    /// Mode 1: EIP-3009 `v/r/s` (`transferWithAuthorization`) for EOA / ECDSA MPC
    /// / hardware wallets on Circle USDC / EURC.
    AtomicEip3009,
    /// Mode 2: Per-leg EIP-712 `RouterLegAuth` (`v/r/s`, EOA / ECDSA MPC) +
    /// ERC-20 `transferFrom` for non-EIP-3009 stablecoins.
    AtomicEip712TransferFrom,
    /// Mode 3: Circle FiatTokenV2_2 EIP-3009 variable-length `bytes signature`
    /// supporting ERC-1271 / Safe multisig smart contract wallets.
    AtomicEip3009Bytes,
}

impl StablecoinRailMode {
    pub const fn router_mode_code(self) -> u8 {
        match self {
            Self::AtomicEip3009 => 1,
            Self::AtomicEip712TransferFrom => 2,
            Self::AtomicEip3009Bytes => 3,
        }
    }

    pub const fn from_router_mode_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::AtomicEip3009),
            2 => Some(Self::AtomicEip712TransferFrom),
            3 => Some(Self::AtomicEip3009Bytes),
            _ => None,
        }
    }

    pub const fn is_eip3009(self) -> bool {
        matches!(self, Self::AtomicEip3009 | Self::AtomicEip3009Bytes)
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
                0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e,
                0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48,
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
                0x1a, 0xba, 0xea, 0x1f, 0x7c, 0x83, 0x0b, 0xd8, 0x9a, 0xcc, 0x67, 0xec, 0x4a, 0xf5,
                0x16, 0x28, 0x4b, 0x1b, 0xc3, 0x3c,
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
                0xb9, 0x7e, 0xf9, 0xef, 0x87, 0x34, 0xc7, 0x19, 0x04, 0xd8, 0x00, 0x2f, 0x8b, 0x6b,
                0xc6, 0x6d, 0xd9, 0xc4, 0x8a, 0x6e,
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
                0xc8, 0x91, 0xeb, 0x4c, 0xbd, 0xef, 0xf6, 0xe0, 0x73, 0xe8, 0x59, 0xe9, 0x87, 0x81,
                0x5e, 0xd1, 0x50, 0x5c, 0x2a, 0xcd,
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
                0x83, 0x35, 0x89, 0xfc, 0xd6, 0xed, 0xb6, 0xe0, 0x8f, 0x4c, 0x7c, 0x32, 0xd4, 0xf7,
                0x1b, 0x54, 0xbd, 0xa0, 0x29, 0x13,
            ],
            router_address,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: "USD Coin".into(),
            eip712_token_version: "2".into(),
        }
    }

    /// Circle official testnet USDC on Avalanche Fuji (`eip155:43113`).
    pub fn avalanche_fuji_usdc(router_address: EvmAddress) -> Self {
        Self {
            caip2_chain_id: "eip155:43113".into(),
            chain_id: 43_113,
            token_address: [
                0x54, 0x25, 0x89, 0x02, 0x98, 0xae, 0xd6, 0x01, 0x59, 0x5a, 0x70, 0xab, 0x81, 0x5c,
                0x96, 0x71, 0x1a, 0x31, 0xbc, 0x65,
            ],
            router_address,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: "USD Coin".into(),
            eip712_token_version: "2".into(),
        }
    }

    /// Circle official testnet USDC on Ethereum Sepolia (`eip155:11155111`).
    /// Note: Circle's live Sepolia USDC contract uses EIP-712 `name() == "USDC"`.
    pub fn ethereum_sepolia_usdc(router_address: EvmAddress) -> Self {
        Self {
            caip2_chain_id: "eip155:11155111".into(),
            chain_id: 11_155_111,
            token_address: [
                0x1c, 0x7D, 0x4B, 0x19, 0x6C, 0xb0, 0xC7, 0xB0, 0x1d, 0x74, 0x3F, 0xbc, 0x61, 0x16,
                0xa9, 0x02, 0x37, 0x9C, 0x72, 0x38,
            ],
            router_address,
            decimals: 6,
            mode: StablecoinRailMode::AtomicEip3009,
            eip712_token_name: "USDC".into(),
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
        if self.mode.is_eip3009()
            && (self.eip712_token_name.is_empty() || self.eip712_token_version.is_empty())
        {
            return Err(EvmSettlementError::InvalidAssetSpec);
        }
        Ok(())
    }

    /// Deterministic versioned binary DeCCP/DeFMI 32-byte `asset_id`.
    ///
    /// Binds `(chain_id, token_address, decimals)` — the intrinsic on-chain
    /// stablecoin asset identity, independent of which router deployment or
    /// execution mode settles it.
    pub fn asset_id(&self) -> Result<Identifier, EvmSettlementError> {
        self.validate()?;
        let mut h = Sha256::new();
        h.update(ASSET_DOMAIN_V2);
        h.update(self.chain_id.to_be_bytes());
        h.update(self.token_address);
        h.update([self.decimals]);
        Ok(h.finalize().into())
    }

    /// Deterministic versioned binary Aethel/DeFMI 32-byte `rail_id`.
    ///
    /// Binds the specific settlement rail deployment: `(chain_id, router_address,
    /// token_address, mode_code)`.
    pub fn rail_id(&self) -> Result<Identifier, EvmSettlementError> {
        self.validate()?;
        let mut h = Sha256::new();
        h.update(RAIL_DOMAIN_V1);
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

    #[allow(clippy::too_many_arguments)]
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

    pub fn verify(
        &self,
        expected_rail_id: &Identifier,
        now: u64,
    ) -> Result<(), EvmSettlementError> {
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
