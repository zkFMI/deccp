use crate::{
    default_declaration_approval_digest, default_resolution_digest, default_settlement_context,
    draw_layer, executes_within, id_key, DeCcpError, DeFmiPort, DefaultCase, DefaultEvidence,
    DefaultResolution, DefaultSourceKind, DefmiSettlementReceipt, Identifier, ParticipantStatus,
    QuorumApproval, ZERO,
};

use super::ClearingBook;

impl ClearingBook {
    pub fn declare_default(
        &mut self,
        operation_id: Identifier,
        case_id: Identifier,
        evidence: DefaultEvidence,
        valid_until: u64,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [
            operation_id,
            case_id,
            evidence.event_id,
            evidence.source_id,
            evidence.participant_id,
            evidence.event_digest,
        ]
        .contains(&ZERO)
            || !executes_within(evidence.observed_at, valid_until, now)
            || self.operation_used(&operation_id)
            || self.defaults.contains_key(&id_key(&case_id))
        {
            return Err(DeCcpError::InvalidDefault);
        }
        let participant = self
            .participants
            .get(&id_key(&evidence.participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        if !matches!(
            participant.status,
            ParticipantStatus::Active | ParticipantStatus::Suspended
        ) {
            return Err(DeCcpError::ParticipantNotActive);
        }
        let statement =
            default_declaration_approval_digest(&operation_id, &case_id, &evidence, valid_until);
        self.authorities.verify(&statement, approval, now)?;
        self.participants
            .get_mut(&id_key(&evidence.participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?
            .status = ParticipantStatus::Defaulted;
        self.defaults.insert(
            id_key(&case_id),
            DefaultCase {
                case_id,
                evidence,
                declared_at: now,
                resolution: None,
                defmi_settlement_receipt: None,
            },
        );
        self.consume_operation(&operation_id)
    }

    pub fn prepare_default_resolution(
        &self,
        case_id: &Identifier,
        shortfall: u128,
    ) -> Result<DefaultResolution, DeCcpError> {
        if shortfall == 0 {
            return Err(DeCcpError::InvalidDefault);
        }
        let case = self
            .defaults
            .get(&id_key(case_id))
            .ok_or(DeCcpError::UnknownDefault)?;
        if case.resolution.is_some() {
            return Err(DeCcpError::DefaultAlreadyResolved);
        }
        if self.ccp_capital_valid_until < case.declared_at {
            return Err(DeCcpError::InvalidCapital);
        }
        let participant = case.evidence.participant_id;
        let mut remaining = shortfall;
        let mut draws = Vec::new();
        let margin = self
            .margins
            .get(&id_key(&participant))
            .ok_or(DeCcpError::UnknownParticipant)?
            .encumbered_collateral;
        draw_layer(
            &mut draws,
            DefaultSourceKind::DefaulterMargin,
            Some(participant),
            margin,
            &mut remaining,
        );
        let own_fund = self
            .participants
            .get(&id_key(&participant))
            .ok_or(DeCcpError::UnknownParticipant)?
            .default_fund_remaining;
        draw_layer(
            &mut draws,
            DefaultSourceKind::DefaulterFund,
            Some(participant),
            own_fund,
            &mut remaining,
        );
        for member in self.participants.values() {
            if member.participant_id != participant && member.status == ParticipantStatus::Active {
                draw_layer(
                    &mut draws,
                    DefaultSourceKind::MutualizedFund,
                    Some(member.participant_id),
                    member.default_fund_remaining,
                    &mut remaining,
                );
            }
        }
        draw_layer(
            &mut draws,
            DefaultSourceKind::CcpCapital,
            None,
            self.ccp_capital_remaining,
            &mut remaining,
        );
        if remaining != 0 {
            return Err(DeCcpError::WaterfallExhausted);
        }
        let settlement_context_digest = default_settlement_context(case_id, &draws);
        let resolution_digest = default_resolution_digest(
            case_id,
            &participant,
            shortfall,
            &draws,
            &settlement_context_digest,
        );
        Ok(DefaultResolution {
            case_id: *case_id,
            participant_id: participant,
            shortfall,
            draws,
            settlement_context_digest,
            resolution_digest,
        })
    }

    pub fn commit_default_resolution<P: DeFmiPort>(
        &mut self,
        resolution: DefaultResolution,
        approval: &QuorumApproval,
        receipt: DefmiSettlementReceipt,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        self.authorities
            .verify(&resolution.resolution_digest, approval, now)?;
        if self.prepare_default_resolution(&resolution.case_id, resolution.shortfall)? != resolution
            || receipt.receipt_digest == ZERO
            || receipt.context_digest != resolution.settlement_context_digest
            || self.ccp_capital_valid_until < now
        {
            return Err(DeCcpError::InvalidDefaultResolution);
        }
        defmi
            .verify_settlement(&resolution.settlement_context_digest, &receipt, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        for draw in &resolution.draws {
            match draw.source_kind {
                DefaultSourceKind::DefaulterMargin => {
                    let participant = draw.participant_id.ok_or(DeCcpError::InvalidState)?;
                    let margin = self
                        .margins
                        .get_mut(&id_key(&participant))
                        .ok_or(DeCcpError::UnknownParticipant)?;
                    margin.encumbered_collateral = margin
                        .encumbered_collateral
                        .checked_sub(draw.amount)
                        .ok_or(DeCcpError::InvalidState)?;
                }
                DefaultSourceKind::DefaulterFund | DefaultSourceKind::MutualizedFund => {
                    let participant = draw.participant_id.ok_or(DeCcpError::InvalidState)?;
                    let member = self
                        .participants
                        .get_mut(&id_key(&participant))
                        .ok_or(DeCcpError::UnknownParticipant)?;
                    member.default_fund_remaining = member
                        .default_fund_remaining
                        .checked_sub(draw.amount)
                        .ok_or(DeCcpError::InvalidState)?;
                }
                DefaultSourceKind::CcpCapital => {
                    self.ccp_capital_remaining = self
                        .ccp_capital_remaining
                        .checked_sub(draw.amount)
                        .ok_or(DeCcpError::InvalidState)?;
                }
            }
        }
        let case_id = resolution.case_id;
        let case = self
            .defaults
            .get_mut(&id_key(&case_id))
            .ok_or(DeCcpError::UnknownDefault)?;
        case.resolution = Some(resolution);
        case.defmi_settlement_receipt = Some(receipt.receipt_digest);
        Ok(())
    }
}
