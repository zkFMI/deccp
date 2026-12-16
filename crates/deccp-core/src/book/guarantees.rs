use crate::{
    confidential_guarantee_claim_context, confidential_guarantee_facility_statement,
    confidential_guarantee_release_context, guarantee_claim_context, guarantee_facility_statement,
    guarantee_release_context, id_key, ConfidentialGuaranteeClaimRequest,
    ConfidentialGuaranteeFacility, ConfidentialGuaranteeHold, ConfidentialGuaranteeReleaseRequest,
    ConfidentialGuaranteeReservation, DeCcpError, DeFmiPort, DefmiSettlementReceipt,
    GuaranteeClaimRequest, GuaranteeFacility, GuaranteeFacilityStatus, GuaranteeHold,
    GuaranteeHoldStatus, GuaranteeReservation, Identifier, QuorumApproval, ZERO,
};

use super::ClearingBook;

impl ClearingBook {
    pub fn register_guarantee_facility<P: DeFmiPort>(
        &mut self,
        operation_id: Identifier,
        facility: GuaranteeFacility,
        approval: &QuorumApproval,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [
            operation_id,
            facility.facility_id,
            facility.guarantor_id,
            facility.beneficiary_subject_line_id,
            facility.settlement_asset_id,
            facility.defmi_facility_id,
            facility.policy_digest,
        ]
        .contains(&ZERO)
            || facility.capacity == 0
            || facility.reserved != 0
            || facility.consumed != 0
            || facility.sequence != 0
            || facility.valid_until < now
            || facility.status != GuaranteeFacilityStatus::Active
            || self.operation_used(&operation_id)
            || self
                .guarantee_facilities
                .contains_key(&id_key(&facility.facility_id))
            || self
                .confidential_guarantee_facilities
                .contains_key(&id_key(&facility.facility_id))
        {
            return Err(DeCcpError::InvalidGuaranteeFacility);
        }
        self.active_participant(&facility.guarantor_id, now)?;
        defmi
            .verify_guarantee_facility(&facility, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let statement = guarantee_facility_statement(&operation_id, &facility);
        self.authorities.verify(&statement, approval, now)?;
        self.guarantee_facilities
            .insert(id_key(&facility.facility_id), facility);
        self.consume_operation(&operation_id)
    }

    pub fn reserve_guarantee<P: DeFmiPort>(
        &mut self,
        request: GuaranteeReservation,
        defmi: &P,
        now: u64,
    ) -> Result<GuaranteeHold, DeCcpError> {
        if [
            request.operation_id,
            request.hold_id,
            request.facility_id,
            request.purpose_digest,
            request.defmi_hold_id,
            request.relation_proof_digest,
        ]
        .contains(&ZERO)
            || request.amount == 0
            || request.valid_until < now
            || self.operation_used(&request.operation_id)
            || self.guarantee_holds.contains_key(&id_key(&request.hold_id))
            || self
                .confidential_guarantee_holds
                .contains_key(&id_key(&request.hold_id))
            || self
                .guarantee_holds
                .values()
                .any(|hold| hold.defmi_hold_id == request.defmi_hold_id)
            || self
                .confidential_guarantee_holds
                .values()
                .any(|hold| hold.defmi_hold_id == request.defmi_hold_id)
        {
            return Err(DeCcpError::InvalidGuaranteeReservation);
        }
        let guarantor_id = self
            .guarantee_facilities
            .get(&id_key(&request.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?
            .guarantor_id;
        self.active_participant(&guarantor_id, now)?;
        defmi
            .verify_guarantee_hold(&request, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let facility = self
            .guarantee_facilities
            .get_mut(&id_key(&request.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        if facility.status != GuaranteeFacilityStatus::Active
            || facility.valid_until < request.valid_until
            || facility.sequence != request.expected_facility_sequence
        {
            return Err(DeCcpError::StaleSequence);
        }
        let allocated = facility
            .reserved
            .checked_add(facility.consumed)
            .and_then(|value| value.checked_add(request.amount))
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        if allocated > facility.capacity {
            return Err(DeCcpError::GuaranteeCapacityExceeded);
        }
        facility.reserved = facility
            .reserved
            .checked_add(request.amount)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        facility.sequence = facility
            .sequence
            .checked_add(1)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        let hold = GuaranteeHold {
            hold_id: request.hold_id,
            facility_id: request.facility_id,
            purpose_digest: request.purpose_digest,
            amount: request.amount,
            defmi_hold_id: request.defmi_hold_id,
            relation_proof_digest: request.relation_proof_digest,
            valid_until: request.valid_until,
            status: GuaranteeHoldStatus::Reserved,
            bound_exposure_id: None,
            defmi_settlement_receipt: None,
        };
        self.guarantee_holds
            .insert(id_key(&hold.hold_id), hold.clone());
        self.consume_operation(&request.operation_id)?;
        Ok(hold)
    }

    pub fn bind_guarantee(
        &mut self,
        operation_id: Identifier,
        hold_id: Identifier,
        exposure_id: Identifier,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [operation_id, hold_id, exposure_id].contains(&ZERO)
            || self.operation_used(&operation_id)
        {
            return Err(DeCcpError::InvalidGuaranteeReservation);
        }
        let hold = self
            .guarantee_holds
            .get_mut(&id_key(&hold_id))
            .ok_or(DeCcpError::UnknownGuaranteeHold)?;
        if hold.status != GuaranteeHoldStatus::Reserved || hold.valid_until < now {
            return Err(DeCcpError::GuaranteeHoldUnavailable);
        }
        hold.status = GuaranteeHoldStatus::Bound;
        hold.bound_exposure_id = Some(exposure_id);
        self.consume_operation(&operation_id)
    }

    pub fn release_guarantee<P: DeFmiPort>(
        &mut self,
        operation_id: Identifier,
        hold_id: Identifier,
        receipt: DefmiSettlementReceipt,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        let expected_context = guarantee_release_context(&hold_id);
        if operation_id == ZERO
            || receipt.receipt_digest == ZERO
            || receipt.context_digest != expected_context
            || self.operation_used(&operation_id)
        {
            return Err(DeCcpError::ReplayOrStaleOperation);
        }
        defmi
            .verify_guarantee_release(&expected_context, &receipt, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let hold = self
            .guarantee_holds
            .get_mut(&id_key(&hold_id))
            .ok_or(DeCcpError::UnknownGuaranteeHold)?;
        if !matches!(
            hold.status,
            GuaranteeHoldStatus::Reserved | GuaranteeHoldStatus::Bound
        ) {
            return Err(DeCcpError::GuaranteeHoldUnavailable);
        }
        let facility = self
            .guarantee_facilities
            .get_mut(&id_key(&hold.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        facility.reserved = facility
            .reserved
            .checked_sub(hold.amount)
            .ok_or(DeCcpError::InvalidState)?;
        facility.sequence = facility
            .sequence
            .checked_add(1)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        hold.status = GuaranteeHoldStatus::Released;
        hold.defmi_settlement_receipt = Some(receipt.receipt_digest);
        self.consume_operation(&operation_id)
    }

    pub fn consume_guarantee<P: DeFmiPort>(
        &mut self,
        request: GuaranteeClaimRequest,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [
            request.operation_id,
            request.hold_id,
            request.exposure_id,
            request.default_event_digest,
            request.receipt.receipt_digest,
        ]
        .contains(&ZERO)
            || self.operation_used(&request.operation_id)
        {
            return Err(DeCcpError::InvalidGuaranteeClaim);
        }
        let expected_context = guarantee_claim_context(
            &request.hold_id,
            &request.exposure_id,
            &request.default_event_digest,
        );
        if request.receipt.context_digest != expected_context {
            return Err(DeCcpError::InvalidGuaranteeClaim);
        }
        defmi
            .verify_settlement(&expected_context, &request.receipt, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let hold = self
            .guarantee_holds
            .get_mut(&id_key(&request.hold_id))
            .ok_or(DeCcpError::UnknownGuaranteeHold)?;
        if hold.status != GuaranteeHoldStatus::Bound
            || hold.bound_exposure_id != Some(request.exposure_id)
            || hold.valid_until < now
        {
            return Err(DeCcpError::GuaranteeHoldUnavailable);
        }
        let facility = self
            .guarantee_facilities
            .get_mut(&id_key(&hold.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        facility.reserved = facility
            .reserved
            .checked_sub(hold.amount)
            .ok_or(DeCcpError::InvalidState)?;
        facility.consumed = facility
            .consumed
            .checked_add(hold.amount)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        facility.sequence = facility
            .sequence
            .checked_add(1)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        if facility.consumed == facility.capacity {
            facility.status = GuaranteeFacilityStatus::Exhausted;
        }
        hold.status = GuaranteeHoldStatus::Consumed;
        hold.defmi_settlement_receipt = Some(request.receipt.receipt_digest);
        self.consume_operation(&request.operation_id)
    }

    pub fn register_confidential_guarantee_facility<P: DeFmiPort>(
        &mut self,
        operation_id: Identifier,
        facility: ConfidentialGuaranteeFacility,
        approval: &QuorumApproval,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [
            operation_id,
            facility.facility_id,
            facility.guarantor_id,
            facility.beneficiary_subject_line_id,
            facility.settlement_asset_id,
            facility.capacity_commitment,
            facility.latest_facility_state_digest,
            facility.defmi_facility_id,
            facility.policy_digest,
        ]
        .contains(&ZERO)
            || facility.sequence != 0
            || facility.valid_until < now
            || facility.status != GuaranteeFacilityStatus::Active
            || self.operation_used(&operation_id)
            || self
                .guarantee_facilities
                .contains_key(&id_key(&facility.facility_id))
            || self
                .confidential_guarantee_facilities
                .contains_key(&id_key(&facility.facility_id))
        {
            return Err(DeCcpError::InvalidGuaranteeFacility);
        }
        self.active_participant(&facility.guarantor_id, now)?;
        defmi
            .verify_confidential_guarantee_facility(&facility, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let statement = confidential_guarantee_facility_statement(&operation_id, &facility);
        self.authorities.verify(&statement, approval, now)?;
        self.confidential_guarantee_facilities
            .insert(id_key(&facility.facility_id), facility);
        self.consume_operation(&operation_id)
    }

    /// Reserves hidden guarantee capacity using a DeFMI-verified commitment
    /// transition. The sequence and state digest form a compare-and-swap, so
    /// concurrent reservations cannot both consume the same capacity state.
    pub fn reserve_confidential_guarantee<P: DeFmiPort>(
        &mut self,
        request: ConfidentialGuaranteeReservation,
        defmi: &P,
        now: u64,
    ) -> Result<ConfidentialGuaranteeHold, DeCcpError> {
        if [
            request.operation_id,
            request.hold_id,
            request.facility_id,
            request.purpose_digest,
            request.coverage_commitment,
            request.defmi_hold_id,
            request.relation_proof_digest,
            request.expected_facility_state_digest,
            request.after_facility_state_digest,
        ]
        .contains(&ZERO)
            || request.expected_facility_state_digest == request.after_facility_state_digest
            || request.valid_until < now
            || self.operation_used(&request.operation_id)
            || self.guarantee_holds.contains_key(&id_key(&request.hold_id))
            || self
                .confidential_guarantee_holds
                .contains_key(&id_key(&request.hold_id))
            || self
                .guarantee_holds
                .values()
                .any(|hold| hold.defmi_hold_id == request.defmi_hold_id)
            || self
                .confidential_guarantee_holds
                .values()
                .any(|hold| hold.defmi_hold_id == request.defmi_hold_id)
        {
            return Err(DeCcpError::InvalidGuaranteeReservation);
        }
        let facility = self
            .confidential_guarantee_facilities
            .get(&id_key(&request.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        if facility.status != GuaranteeFacilityStatus::Active
            || facility.valid_until < request.valid_until
            || facility.sequence != request.expected_facility_sequence
            || facility.latest_facility_state_digest != request.expected_facility_state_digest
        {
            return Err(DeCcpError::StaleSequence);
        }
        self.active_participant(&facility.guarantor_id, now)?;
        defmi
            .verify_confidential_guarantee_hold(facility, &request, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let facility = self
            .confidential_guarantee_facilities
            .get_mut(&id_key(&request.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        facility.latest_facility_state_digest = request.after_facility_state_digest;
        facility.sequence = facility
            .sequence
            .checked_add(1)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        let hold = ConfidentialGuaranteeHold {
            hold_id: request.hold_id,
            facility_id: request.facility_id,
            purpose_digest: request.purpose_digest,
            coverage_commitment: request.coverage_commitment,
            defmi_hold_id: request.defmi_hold_id,
            relation_proof_digest: request.relation_proof_digest,
            reserved_state_digest: request.after_facility_state_digest,
            valid_until: request.valid_until,
            status: GuaranteeHoldStatus::Reserved,
            bound_exposure_id: None,
            defmi_settlement_receipt: None,
        };
        self.confidential_guarantee_holds
            .insert(id_key(&hold.hold_id), hold.clone());
        self.consume_operation(&request.operation_id)?;
        Ok(hold)
    }

    pub fn bind_confidential_guarantee(
        &mut self,
        operation_id: Identifier,
        hold_id: Identifier,
        exposure_id: Identifier,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [operation_id, hold_id, exposure_id].contains(&ZERO)
            || self.operation_used(&operation_id)
        {
            return Err(DeCcpError::InvalidGuaranteeReservation);
        }
        let hold = self
            .confidential_guarantee_holds
            .get_mut(&id_key(&hold_id))
            .ok_or(DeCcpError::UnknownGuaranteeHold)?;
        if hold.status != GuaranteeHoldStatus::Reserved || hold.valid_until < now {
            return Err(DeCcpError::GuaranteeHoldUnavailable);
        }
        hold.status = GuaranteeHoldStatus::Bound;
        hold.bound_exposure_id = Some(exposure_id);
        self.consume_operation(&operation_id)
    }

    pub fn release_confidential_guarantee<P: DeFmiPort>(
        &mut self,
        request: ConfidentialGuaranteeReleaseRequest,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [
            request.operation_id,
            request.hold_id,
            request.expected_facility_state_digest,
            request.after_facility_state_digest,
            request.transition_proof_digest,
            request.receipt.receipt_digest,
        ]
        .contains(&ZERO)
            || request.expected_facility_state_digest == request.after_facility_state_digest
            || self.operation_used(&request.operation_id)
            || request.receipt.context_digest != confidential_guarantee_release_context(&request)
        {
            return Err(DeCcpError::ReplayOrStaleOperation);
        }
        let hold = self
            .confidential_guarantee_holds
            .get(&id_key(&request.hold_id))
            .ok_or(DeCcpError::UnknownGuaranteeHold)?;
        if !matches!(
            hold.status,
            GuaranteeHoldStatus::Reserved | GuaranteeHoldStatus::Bound
        ) {
            return Err(DeCcpError::GuaranteeHoldUnavailable);
        }
        let facility = self
            .confidential_guarantee_facilities
            .get(&id_key(&hold.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        if facility.sequence != request.expected_facility_sequence
            || facility.latest_facility_state_digest != request.expected_facility_state_digest
        {
            return Err(DeCcpError::StaleSequence);
        }
        defmi
            .verify_confidential_guarantee_release(facility, hold, &request, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let facility = self
            .confidential_guarantee_facilities
            .get_mut(&id_key(&hold.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        facility.latest_facility_state_digest = request.after_facility_state_digest;
        facility.sequence = facility
            .sequence
            .checked_add(1)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        let hold = self
            .confidential_guarantee_holds
            .get_mut(&id_key(&request.hold_id))
            .ok_or(DeCcpError::UnknownGuaranteeHold)?;
        hold.status = GuaranteeHoldStatus::Released;
        hold.defmi_settlement_receipt = Some(request.receipt.receipt_digest);
        self.consume_operation(&request.operation_id)
    }

    pub fn consume_confidential_guarantee<P: DeFmiPort>(
        &mut self,
        request: ConfidentialGuaranteeClaimRequest,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [
            request.operation_id,
            request.hold_id,
            request.exposure_id,
            request.default_event_digest,
            request.expected_facility_state_digest,
            request.after_facility_state_digest,
            request.transition_proof_digest,
            request.receipt.receipt_digest,
        ]
        .contains(&ZERO)
            || request.expected_facility_state_digest == request.after_facility_state_digest
            || self.operation_used(&request.operation_id)
            || request.receipt.context_digest != confidential_guarantee_claim_context(&request)
        {
            return Err(DeCcpError::InvalidGuaranteeClaim);
        }
        let hold = self
            .confidential_guarantee_holds
            .get(&id_key(&request.hold_id))
            .ok_or(DeCcpError::UnknownGuaranteeHold)?;
        if hold.status != GuaranteeHoldStatus::Bound
            || hold.bound_exposure_id != Some(request.exposure_id)
            || hold.valid_until < now
        {
            return Err(DeCcpError::GuaranteeHoldUnavailable);
        }
        let facility = self
            .confidential_guarantee_facilities
            .get(&id_key(&hold.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        if facility.sequence != request.expected_facility_sequence
            || facility.latest_facility_state_digest != request.expected_facility_state_digest
        {
            return Err(DeCcpError::StaleSequence);
        }
        defmi
            .verify_confidential_guarantee_claim(facility, hold, &request, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let facility = self
            .confidential_guarantee_facilities
            .get_mut(&id_key(&hold.facility_id))
            .ok_or(DeCcpError::UnknownGuaranteeFacility)?;
        facility.latest_facility_state_digest = request.after_facility_state_digest;
        facility.sequence = facility
            .sequence
            .checked_add(1)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        let hold = self
            .confidential_guarantee_holds
            .get_mut(&id_key(&request.hold_id))
            .ok_or(DeCcpError::UnknownGuaranteeHold)?;
        hold.status = GuaranteeHoldStatus::Consumed;
        hold.defmi_settlement_receipt = Some(request.receipt.receipt_digest);
        self.consume_operation(&request.operation_id)
    }
}
