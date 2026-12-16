use thiserror::Error;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DeCcpError {
    #[error("authority set is invalid")]
    InvalidAuthoritySet,
    #[error("quorum approval is invalid")]
    InvalidQuorumApproval,
    #[error("quorum threshold is not met")]
    InsufficientQuorum,
    #[error("CCP capital must be positive")]
    InvalidCapital,
    #[error("participant admission is invalid")]
    InvalidParticipant,
    #[error("participant is already registered")]
    DuplicateParticipant,
    #[error("participant is unknown")]
    UnknownParticipant,
    #[error("participant is not active or its eligibility expired")]
    ParticipantNotActive,
    #[error("participant still has open collateral, obligations, margin, or guarantee holds")]
    ParticipantHasOpenExposure,
    #[error("collateral lot is unknown")]
    UnknownCollateral,
    #[error("collateral lot is not available")]
    CollateralUnavailable,
    #[error("eligibility rejected: {0}")]
    EligibilityRejected(String),
    #[error("DeFMI evidence rejected: {0}")]
    DeFmiEvidenceRejected(String),
    #[error("settlement instruction rejected: {0}")]
    InstructionRejected(String),
    #[error("collateral is invalid")]
    InvalidCollateral,
    #[error("DeFMI lock or hold reference is already assigned to another resource")]
    DuplicateDeFmiReference,
    #[error("margin request is invalid")]
    InvalidMargin,
    #[error("eligible collateral is insufficient")]
    InsufficientCollateral,
    #[error("net exposure exceeds encumbered margin")]
    InsufficientMargin,
    #[error("state sequence is stale")]
    StaleSequence,
    #[error("cycle is invalid")]
    InvalidCycle,
    #[error("cycle is unknown")]
    UnknownCycle,
    #[error("cycle is not open")]
    CycleNotOpen,
    #[error("obligation is invalid")]
    InvalidObligation,
    #[error("obligation is duplicate")]
    DuplicateObligation,
    #[error("netting proposal is invalid")]
    InvalidNettingProposal,
    #[error("netting conservation failed")]
    ConservationFailure,
    #[error("DeFMI settlement receipt is invalid")]
    InvalidSettlementReceipt,
    #[error("guarantee facility is invalid")]
    InvalidGuaranteeFacility,
    #[error("guarantee facility is unknown")]
    UnknownGuaranteeFacility,
    #[error("guarantee reservation is invalid")]
    InvalidGuaranteeReservation,
    #[error("guarantee capacity is exceeded")]
    GuaranteeCapacityExceeded,
    #[error("guarantee hold is unknown")]
    UnknownGuaranteeHold,
    #[error("guarantee hold is unavailable")]
    GuaranteeHoldUnavailable,
    #[error("guarantee claim is invalid")]
    InvalidGuaranteeClaim,
    #[error("default declaration is invalid")]
    InvalidDefault,
    #[error("default case is unknown")]
    UnknownDefault,
    #[error("default case is already resolved")]
    DefaultAlreadyResolved,
    #[error("default resolution is invalid")]
    InvalidDefaultResolution,
    #[error("loss exceeds all waterfall resources")]
    WaterfallExhausted,
    #[error("operation was replayed or stale")]
    ReplayOrStaleOperation,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
    #[error("stored clearing state is inconsistent")]
    InvalidState,
}
