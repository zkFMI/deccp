use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::{
    ClearingLeg, ClearingObligation, ConfidentialGuaranteeClaimRequest,
    ConfidentialGuaranteeFacility, ConfidentialGuaranteeReleaseRequest, DeCcpError,
    DefaultEvidence, DefaultSourceKind, Digest32, GuaranteeFacility, GuaranteeHoldStatus,
    Identifier, NettingMode, ParticipantStatus, WaterfallDraw, ZERO,
};

pub fn participant_status_approval_digest(
    operation_id: &Identifier,
    participant_id: &Identifier,
    target: ParticipantStatus,
    reason_digest: &Digest32,
    signed_at: u64,
    valid_until: u64,
) -> Digest32 {
    let status_tag: &[u8] = match target {
        ParticipantStatus::Active => b"active",
        ParticipantStatus::Suspended => b"suspended",
        ParticipantStatus::Defaulted => b"defaulted",
        ParticipantStatus::Exited => b"exited",
    };
    digest_fields(
        b"DECCP:PARTICIPANT-STATUS:v1",
        &[
            operation_id,
            participant_id,
            status_tag,
            reason_digest,
            &signed_at.to_be_bytes(),
            &valid_until.to_be_bytes(),
        ],
    )
}

pub fn default_fund_return_context(participant_id: &Identifier, amount: u128) -> Digest32 {
    digest_fields(
        b"DECCP:DEFAULT-FUND-RETURN:v1",
        &[participant_id, &amount.to_be_bytes()],
    )
}

pub fn default_fund_return_approval_digest(
    operation_id: &Identifier,
    participant_id: &Identifier,
    amount: u128,
    signed_at: u64,
    valid_until: u64,
) -> Digest32 {
    digest_fields(
        b"DECCP:DEFAULT-FUND-RETURN-APPROVAL:v1",
        &[
            operation_id,
            participant_id,
            &amount.to_be_bytes(),
            &signed_at.to_be_bytes(),
            &valid_until.to_be_bytes(),
        ],
    )
}

pub fn collateral_release_context(lot_id: &Identifier, owner_id: &Identifier) -> Digest32 {
    digest_fields(b"DECCP:COLLATERAL-RELEASE:v1", &[lot_id, owner_id])
}

pub fn collateral_seizure_context(lot_id: &Identifier, case_id: &Identifier) -> Digest32 {
    digest_fields(b"DECCP:COLLATERAL-SEIZURE:v1", &[lot_id, case_id])
}

pub fn collateral_seizure_approval_digest(
    operation_id: &Identifier,
    lot_id: &Identifier,
    case_id: &Identifier,
    signed_at: u64,
    valid_until: u64,
) -> Digest32 {
    digest_fields(
        b"DECCP:COLLATERAL-SEIZURE-APPROVAL:v1",
        &[
            operation_id,
            lot_id,
            case_id,
            &signed_at.to_be_bytes(),
            &valid_until.to_be_bytes(),
        ],
    )
}

/// The one rule for a time someone signed: it is set and consensus time has
/// reached it. On a request the signed time is the earliest permitted
/// execution, and consensus records when the effect actually happened; on
/// evidence it is when the signer observed the event.
pub(crate) fn signed_time_has_arrived(signed_at: u64, consensus_now: u64) -> bool {
    signed_at > 0 && signed_at <= consensus_now
}

/// When an approved request may execute: from the time it was signed until it
/// lapses. An approval binds both ends and never consensus time itself, which
/// no signer knows in advance; without the upper end whoever holds an
/// approval could use it at a time of their choosing.
pub(crate) fn executes_within(signed_at: u64, valid_until: u64, consensus_now: u64) -> bool {
    signed_time_has_arrived(signed_at, consensus_now) && consensus_now <= valid_until
}

pub(crate) fn hold_shape_is_consistent(
    status: GuaranteeHoldStatus,
    bound: bool,
    receipted: bool,
) -> bool {
    match status {
        GuaranteeHoldStatus::Reserved => !bound && !receipted,
        GuaranteeHoldStatus::Bound => bound && !receipted,
        GuaranteeHoldStatus::Consumed => bound && receipted,
        GuaranteeHoldStatus::Released => receipted,
    }
}

pub(crate) fn valid_hex_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn checked_position_add(
    positions: &mut BTreeMap<(Identifier, Identifier), i128>,
    key: (Identifier, Identifier),
    delta: i128,
) -> Result<(), DeCcpError> {
    let next = positions
        .get(&key)
        .copied()
        .unwrap_or(0)
        .checked_add(delta)
        .ok_or(DeCcpError::ArithmeticOverflow)?;
    positions.insert(key, next);
    Ok(())
}

pub(crate) fn checked_risk_add(
    risks: &mut BTreeMap<Identifier, i128>,
    participant: Identifier,
    delta: i128,
) -> Result<(), DeCcpError> {
    let next = risks
        .get(&participant)
        .copied()
        .unwrap_or(0)
        .checked_add(delta)
        .ok_or(DeCcpError::ArithmeticOverflow)?;
    risks.insert(participant, next);
    Ok(())
}

pub(crate) fn obligation_root(obligations: &[&ClearingObligation]) -> Result<Digest32, DeCcpError> {
    let mut leaves = obligations
        .iter()
        .map(|obligation| {
            obligation.validate()?;
            Ok(digest_fields(
                b"DECCP:OBLIGATION:v1",
                &[
                    &obligation.operation_id,
                    &obligation.obligation_id,
                    &obligation.cycle_id,
                    &obligation.payer_id,
                    &obligation.payee_id,
                    &obligation.asset_id,
                    &obligation.amount.to_be_bytes(),
                    &obligation.risk_value.to_be_bytes(),
                    &obligation.zkpi_digest,
                ],
            ))
        })
        .collect::<Result<Vec<_>, DeCcpError>>()?;
    leaves.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(b"DECCP:OBLIGATION-ROOT:v1");
    hash.update((leaves.len() as u32).to_be_bytes());
    for leaf in leaves {
        hash.update(leaf);
    }
    Ok(hash.finalize().into())
}

pub(crate) fn clearing_leg_context(
    cycle_id: &Identifier,
    payer_id: &Identifier,
    payee_id: &Identifier,
    asset_id: &Identifier,
    amount: u128,
    obligation_root: &Digest32,
) -> Digest32 {
    digest_fields(
        b"DECCP:ZKPI-CONTEXT:v1",
        &[
            cycle_id,
            payer_id,
            payee_id,
            asset_id,
            &amount.to_be_bytes(),
            obligation_root,
        ],
    )
}

pub fn guarantee_claim_context(
    hold_id: &Identifier,
    exposure_id: &Identifier,
    default_event_digest: &Digest32,
) -> Digest32 {
    digest_fields(
        b"DECCP:GUARANTEE-CLAIM-CONTEXT:v1",
        &[hold_id, exposure_id, default_event_digest],
    )
}

pub fn guarantee_release_context(hold_id: &Identifier) -> Digest32 {
    digest_fields(b"DECCP:GUARANTEE-RELEASE-CONTEXT:v1", &[hold_id])
}

pub fn confidential_guarantee_release_context(
    request: &ConfidentialGuaranteeReleaseRequest,
) -> Digest32 {
    digest_fields(
        b"DECCP:CONFIDENTIAL-GUARANTEE-RELEASE-CONTEXT:v1",
        &[
            &request.operation_id,
            &request.hold_id,
            &request.expected_facility_state_digest,
            &request.after_facility_state_digest,
            &request.expected_facility_sequence.to_be_bytes(),
            &request.transition_proof_digest,
        ],
    )
}

pub fn confidential_guarantee_claim_context(
    request: &ConfidentialGuaranteeClaimRequest,
) -> Digest32 {
    digest_fields(
        b"DECCP:CONFIDENTIAL-GUARANTEE-CLAIM-CONTEXT:v1",
        &[
            &request.operation_id,
            &request.hold_id,
            &request.exposure_id,
            &request.default_event_digest,
            &request.expected_facility_state_digest,
            &request.after_facility_state_digest,
            &request.expected_facility_sequence.to_be_bytes(),
            &request.transition_proof_digest,
        ],
    )
}

pub(crate) fn netting_proposal_digest(
    cycle_id: &Identifier,
    mode: NettingMode,
    obligation_root: &Digest32,
    legs: &[ClearingLeg],
    risk_debits: &BTreeMap<String, u128>,
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"DECCP:NETTING-PROPOSAL:v1");
    hash.update(cycle_id);
    hash.update([mode_tag(mode)]);
    hash.update(obligation_root);
    hash.update((legs.len() as u32).to_be_bytes());
    for leg in legs {
        hash.update(leg.payer_id);
        hash.update(leg.payee_id);
        hash.update(leg.asset_id);
        hash.update(leg.amount.to_be_bytes());
        hash.update(leg.instruction_context_digest);
    }
    for (participant, debit) in risk_debits {
        hash.update((participant.len() as u32).to_be_bytes());
        hash.update(participant.as_bytes());
        hash.update(debit.to_be_bytes());
    }
    hash.finalize().into()
}

pub(crate) fn guarantee_facility_statement(
    operation_id: &Identifier,
    facility: &GuaranteeFacility,
) -> Digest32 {
    digest_fields(
        b"DECCP:GUARANTEE-FACILITY:v1",
        &[
            operation_id,
            &facility.facility_id,
            &facility.guarantor_id,
            &facility.beneficiary_subject_line_id,
            &facility.settlement_asset_id,
            &facility.capacity.to_be_bytes(),
            &facility.defmi_facility_id,
            &facility.policy_digest,
            &facility.valid_until.to_be_bytes(),
        ],
    )
}

pub fn guarantee_facility_approval_digest(
    operation_id: &Identifier,
    facility: &GuaranteeFacility,
) -> Digest32 {
    guarantee_facility_statement(operation_id, facility)
}

pub(crate) fn confidential_guarantee_facility_statement(
    operation_id: &Identifier,
    facility: &ConfidentialGuaranteeFacility,
) -> Digest32 {
    digest_fields(
        b"DECCP:CONFIDENTIAL-GUARANTEE-FACILITY:v1",
        &[
            operation_id,
            &facility.facility_id,
            &facility.guarantor_id,
            &facility.beneficiary_subject_line_id,
            &facility.settlement_asset_id,
            &facility.capacity_commitment,
            &facility.latest_facility_state_digest,
            &facility.defmi_facility_id,
            &facility.policy_digest,
            &facility.valid_until.to_be_bytes(),
            &facility.sequence.to_be_bytes(),
        ],
    )
}

pub fn confidential_guarantee_facility_approval_digest(
    operation_id: &Identifier,
    facility: &ConfidentialGuaranteeFacility,
) -> Digest32 {
    confidential_guarantee_facility_statement(operation_id, facility)
}

pub fn margin_approval_digest(
    operation_id: &Identifier,
    participant_id: &Identifier,
    initial_margin: u128,
    variation_margin: u128,
    expected_sequence: u64,
) -> Digest32 {
    digest_fields(
        b"DECCP:MARGIN:v1",
        &[
            operation_id,
            participant_id,
            &initial_margin.to_be_bytes(),
            &variation_margin.to_be_bytes(),
            &expected_sequence.to_be_bytes(),
        ],
    )
}

pub fn open_cycle_approval_digest(
    operation_id: &Identifier,
    cycle_id: &Identifier,
    mode: NettingMode,
    settlement_asset_id: &Identifier,
    policy_digest: &Digest32,
    opened_at: u64,
    valid_until: u64,
) -> Digest32 {
    digest_fields(
        b"DECCP:OPEN-CYCLE:v1",
        &[
            operation_id,
            cycle_id,
            &[mode_tag(mode)],
            settlement_asset_id,
            policy_digest,
            &opened_at.to_be_bytes(),
            &valid_until.to_be_bytes(),
        ],
    )
}

pub fn default_declaration_approval_digest(
    operation_id: &Identifier,
    case_id: &Identifier,
    evidence: &DefaultEvidence,
    valid_until: u64,
) -> Digest32 {
    digest_fields(
        b"DECCP:DECLARE-DEFAULT:v1",
        &[
            operation_id,
            case_id,
            &evidence.event_id,
            &evidence.source_id,
            &evidence.participant_id,
            &evidence.event_digest,
            &evidence.observed_at.to_be_bytes(),
            &valid_until.to_be_bytes(),
        ],
    )
}

pub(crate) fn draw_layer(
    draws: &mut Vec<WaterfallDraw>,
    source_kind: DefaultSourceKind,
    participant_id: Option<Identifier>,
    available: u128,
    remaining: &mut u128,
) {
    let amount = available.min(*remaining);
    if amount > 0 {
        draws.push(WaterfallDraw {
            source_kind,
            participant_id,
            amount,
        });
        *remaining -= amount;
    }
}

pub(crate) fn default_settlement_context(
    case_id: &Identifier,
    draws: &[WaterfallDraw],
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"DECCP:DEFAULT-SETTLEMENT-CONTEXT:v1");
    hash.update(case_id);
    for draw in draws {
        hash.update([default_source_tag(draw.source_kind)]);
        hash.update(draw.participant_id.unwrap_or(ZERO));
        hash.update(draw.amount.to_be_bytes());
    }
    hash.finalize().into()
}

pub(crate) fn default_resolution_digest(
    case_id: &Identifier,
    participant_id: &Identifier,
    shortfall: u128,
    draws: &[WaterfallDraw],
    settlement_context: &Digest32,
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"DECCP:DEFAULT-RESOLUTION:v1");
    hash.update(case_id);
    hash.update(participant_id);
    hash.update(shortfall.to_be_bytes());
    hash.update(settlement_context);
    for draw in draws {
        hash.update([default_source_tag(draw.source_kind)]);
        hash.update(draw.participant_id.unwrap_or(ZERO));
        hash.update(draw.amount.to_be_bytes());
    }
    hash.finalize().into()
}

pub(crate) fn mode_tag(mode: NettingMode) -> u8 {
    match mode {
        NettingMode::GrossGross => 1,
        NettingMode::GrossNet => 2,
        NettingMode::NetNet => 3,
    }
}

pub(crate) fn default_source_tag(kind: DefaultSourceKind) -> u8 {
    match kind {
        DefaultSourceKind::DefaulterMargin => 1,
        DefaultSourceKind::DefaulterFund => 2,
        DefaultSourceKind::MutualizedFund => 3,
        DefaultSourceKind::CcpCapital => 4,
    }
}

pub(crate) fn digest_fields(domain: &[u8], fields: &[&[u8]]) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(domain);
    for field in fields {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

pub(crate) fn id_key(id: &Identifier) -> String {
    let mut out = String::with_capacity(64);
    for byte in id {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
