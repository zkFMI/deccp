//! Non-custodial, zero-TVL EVM stablecoin settlement integration for DeCCP / DeFMI.
//!
//! Architecture:
//! - [`StablecoinAssetSpec`] pins `(caip2_chain_id, chain_id, token_address,
//!   router_address, decimals, mode)` and derives canonical `asset_id` and `rail_id`.
//! - [`StablecoinSettlementPlan`] exports an unsigned, PQ-quorum-authenticated
//!   settlement plan directly from [`deccp_core::NettingProposal`].
//! - Each net debtor locally verifies the plan and signs only their own exact
//!   net leg via EIP-3009 (`transferWithAuthorization`) or EIP-712 `RouterLegAuth`.
//! - [`EvmFinalityVerifier`] independently verifies finalized EVM logs across an
//!   M-of-N RPC quorum and implements [`deccp_core::DeFmiPort`] via
//!   [`EvmCycleSettlementPort`].

pub mod abi;
pub mod plan;
pub mod rpc;
pub mod spec;
pub mod verifier;

pub use abi::{
    compute_legs_hash, decode_cycle_settled_log, decode_erc20_transfer_log,
    eip3009_transfer_digest, encode_execute_net_cycle_eip3009_calldata, router_leg_auth_digest,
    topic_cycle_settled, topic_erc20_transfer, topic_leg_settled, DecodedCycleSettled,
    DecodedErc20Transfer, Eip3009AuthCalldata,
};
pub use plan::{StablecoinNetLeg, StablecoinSettlementPlan};
pub use rpc::{
    EvmBlockHeader, EvmLog, EvmRpcEndpoint, EvmTxReceipt, HttpJsonRpcClient, MultiRpcQuorumClient,
};
pub use spec::{
    EvmAddress, ParticipantSettlementEndpoint, StablecoinAssetSpec, StablecoinRailMode,
    ZERO_ADDRESS,
};
pub use verifier::{
    derive_evm_receipt_digest, EvmCycleSettlementPort, EvmFinalityPolicy, EvmFinalityVerifier,
    VerifiedEvmSettlement,
};

use thiserror::Error;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum EvmSettlementError {
    #[error("invalid EVM stablecoin asset specification")]
    InvalidAssetSpec,
    #[error("invalid participant settlement endpoint or PQ signature")]
    InvalidEndpoint,
    #[error("missing registered participant settlement endpoint")]
    MissingEndpoint,
    #[error("invalid DeCCP PQ quorum approval")]
    InvalidQuorumApproval,
    #[error("clearing leg asset does not match stablecoin asset spec")]
    AssetMismatch,
    #[error("invalid stablecoin settlement plan")]
    InvalidSettlementPlan,
    #[error("invalid RPC endpoint or quorum configuration")]
    InvalidRpcConfig,
    #[error("RPC transport failure: {0}")]
    RpcTransport(String),
    #[error("RPC decode failure: {0}")]
    RpcDecode(String),
    #[error("RPC returned error: {0}")]
    RpcError(String),
    #[error("multi-RPC quorum did not reach consensus")]
    RpcQuorumNotMet,
    #[error("EVM chain ID does not match pinned asset spec")]
    ChainIdMismatch,
    #[error("EVM transaction receipt not found")]
    TransactionNotFound,
    #[error("EVM transaction reverted or failed")]
    TransactionFailed,
    #[error("EVM block header does not match receipt block hash")]
    BlockHashMismatch,
    #[error("EVM block has not reached required finality")]
    NotFinalized,
    #[error("EVM settlement expired past plan deadline")]
    CycleExpired,
    #[error("EVM block timestamp is in the future relative to verifier clock")]
    TimestampInFuture,
    #[error("EVM settlement receipt exceeds max receipt age")]
    ReceiptTooOld,
    #[error("EVM receipt contains reorged/removed log")]
    ReorgedLog,
    #[error("malformed EVM receipt log")]
    InvalidReceiptLog,
    #[error("expected CycleSettled event is missing from receipt")]
    MissingCycleSettledEvent,
    #[error("duplicate matching CycleSettled event in receipt")]
    DuplicateCycleEvent,
    #[error("expected ERC-20 Transfer log is missing for a planned net leg")]
    MissingTokenTransfer,
}
