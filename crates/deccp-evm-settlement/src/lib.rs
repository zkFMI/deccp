//! Non-custodial, balance-neutral EVM stablecoin settlement integration for DeCCP / DeFMI.

pub mod abi;
pub mod coordinator;
pub mod plan;
pub mod pq_evm;
pub mod pq_signer;
pub mod rpc;
pub mod spec;
pub mod verifier;

pub use abi::{
    compute_legs_hash, compute_multi_token_legs_hash, decode_cycle_settled_log,
    decode_erc20_transfer_log, decode_multi_token_cycle_settled_log, eip3009_transfer_digest,
    encode_execute_multi_token_net_cycle_eip3009_bytes_calldata,
    encode_execute_multi_token_net_cycle_eip3009_calldata,
    encode_execute_multi_token_net_cycle_transfer_from_calldata,
    encode_execute_net_cycle_eip3009_bytes_calldata, encode_execute_net_cycle_eip3009_calldata,
    encode_execute_net_cycle_transfer_from_calldata, multi_token_leg_auth_digest,
    router_leg_auth_digest, topic_cycle_settled, topic_erc20_transfer, topic_leg_settled,
    topic_multi_token_cycle_settled, valid_eip3009_window, DecodedCycleSettled,
    DecodedErc20Transfer, DecodedMultiTokenCycleSettled, Eip3009AuthCalldata,
    Eip3009BytesAuthCalldata, MultiTokenNetLegAbi, RouterLegSigCalldata,
};
pub use coordinator::{
    compute_multilateral_net_legs, export_iso20022_camt053_xml, export_iso20022_pain001_xml,
    export_net_legs_csv, parse_obligations_csv, CoordinatorError, CoordinatorState,
    CorporateObligationInput, LegAuthorizationSubmission, PreflightResult, SettlementCoordinator,
};
pub use plan::{
    StablecoinCycleOutcome, StablecoinNetLeg, StablecoinSettlementPlan,
    ZeroTransferOffsetSettlement,
};
pub use pq_evm::{
    compute_action_digest, compute_erc20_action_digest, compute_mode3_cycle_leg_digest,
    compute_relayer_commitment, compute_revoke_digest, compute_rotation_digest,
    compute_vault_commitment, compute_vault_scoped_commitment, encode_authorize_digest_calldata,
    encode_commit_authorization_calldata, encode_commit_cycle_batch_calldata,
    encode_execute_pq_call_calldata, encode_execute_pq_erc20_call_calldata,
    encode_execute_pq_multi_token_net_cycle_eip3009_bytes_calldata,
    encode_execute_pq_net_cycle_eip3009_bytes_calldata, encode_revoke_authorized_digest_calldata,
    encode_rotate_merkle_root_calldata, predict_vault_address, relayer_scope, verify_wots_merkle,
    PqLegRevealCalldata, PqWotsSignature, WotsMerkleKeyTree, MAX_PQ_NETTING_LEGS, MAX_TREE_HEIGHT,
    WOTS_CHAINS, WOTS_CSUM_CHAINS, WOTS_MSG_CHAINS, WOTS_SIG_BYTES, WOTS_W_MINUS_1,
};
pub use pq_signer::{DurableWotsSigner, LeafLifecycleState};
pub use rpc::{
    EvmBlockHeader, EvmLog, EvmRpcEndpoint, EvmTxReceipt, HttpJsonRpcClient, MultiRpcQuorumClient,
    RpcQuorumReport,
};
pub use spec::{
    EvmAddress, ParticipantSettlementEndpoint, StablecoinAssetSpec, StablecoinRailMode,
    ZERO_ADDRESS,
};
pub use verifier::{
    derive_evm_receipt_digest, EvmCycleSettlementPort, EvmFinalityPolicy, EvmFinalityVerifier,
    MultiTokenSettlementPlan, VerifiedEvmSettlement,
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
    #[error("invalid EIP-3009 open time window (requires valid_before >= valid_after + 2)")]
    InvalidTimeWindow,
    #[error("invalid RPC endpoint or quorum configuration")]
    InvalidRpcConfig,
    #[error("RPC transport failure: {0}")]
    RpcTransport(String),
    #[error("RPC decode failure: {0}")]
    RpcDecode(String),
    #[error("RPC returned error: {0}")]
    RpcError(String),
    #[error("multi-RPC quorum did not reach consensus: {0:?}")]
    RpcQuorumNotMet(RpcQuorumReport),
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
    #[error("duplicate or conflicting CycleSettled registration/event")]
    DuplicateCycleEvent,
    #[error("expected ERC-20 Transfer log is missing for a planned net leg")]
    MissingTokenTransfer,
}
