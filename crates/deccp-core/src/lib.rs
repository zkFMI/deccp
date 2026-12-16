//! Deterministic clearing and risk state for a Decentralized Central
//! Counterparty.
//!
//! DeCCP centralizes the *logical* novation, margin, netting, guarantee, and
//! default-waterfall rules while decentralizing their control through a
//! threshold authority set. DeCCP never updates authoritative cash or asset
//! title: it records DeFMI lock/settlement receipts and emits exact contexts for
//! zkPI construction.

mod authority;
mod book;
mod digests;
mod error;
pub mod pqc;
mod types;

use zkfmi_crypto::hybrid::signature::HybridSignature;

pub type Digest32 = [u8; 32];
pub type Identifier = [u8; 32];
pub const ZERO: [u8; 32] = [0; 32];

/// Both components are mandatory. Legacy 64-byte-only approvals are not accepted.
pub type SignatureBytes = HybridSignature;

pub use authority::{AuthorityMember, AuthoritySet, AuthoritySignature, QuorumApproval};
pub use book::ClearingBook;
pub(crate) use digests::{
    checked_position_add, checked_risk_add, clearing_leg_context,
    confidential_guarantee_facility_statement, default_resolution_digest,
    default_settlement_context, digest_fields, draw_layer, executes_within,
    guarantee_facility_statement, hold_shape_is_consistent, id_key, netting_proposal_digest,
    obligation_root, valid_hex_id,
};
pub use digests::{
    collateral_release_context, collateral_seizure_approval_digest, collateral_seizure_context,
    confidential_guarantee_claim_context, confidential_guarantee_facility_approval_digest,
    confidential_guarantee_release_context, default_declaration_approval_digest,
    default_fund_return_approval_digest, default_fund_return_context, guarantee_claim_context,
    guarantee_facility_approval_digest, guarantee_release_context, margin_approval_digest,
    open_cycle_approval_digest, participant_status_approval_digest,
};
pub use error::DeCcpError;
pub use types::{
    CcpCapitalization, ClearingLeg, ClearingObligation, ClearingSnapshot, CollateralLot,
    CollateralStatus, ConfidentialGuaranteeClaimRequest, ConfidentialGuaranteeFacility,
    ConfidentialGuaranteeHold, ConfidentialGuaranteeReleaseRequest,
    ConfidentialGuaranteeReservation, CycleStatus, DeFmiPort, DefaultCase, DefaultEvidence,
    DefaultResolution, DefaultSourceKind, DefmiSettlementReceipt, EligibilityAttestation,
    EligibilityPort, GuaranteeClaimRequest, GuaranteeFacility, GuaranteeFacilityStatus,
    GuaranteeHold, GuaranteeHoldStatus, GuaranteeReservation, InstructionPort, MarginAccount,
    MarginUpdate, NettingCycle, NettingMode, NettingProposal, OpenCycleRequest, Participant,
    ParticipantAdmission, ParticipantStatus, VerifiedAdmission, WaterfallDraw,
};
