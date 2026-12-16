use crate::{
    collateral_release_context, collateral_seizure_approval_digest, collateral_seizure_context,
    default_fund_return_approval_digest, default_fund_return_context, executes_within, id_key,
    participant_status_approval_digest, pqc, CollateralLot, CollateralStatus, CycleStatus,
    DeCcpError, DeFmiPort, DefmiSettlementReceipt, Digest32, EligibilityPort, GuaranteeHoldStatus,
    Identifier, MarginAccount, MarginUpdate, Participant, ParticipantAdmission, ParticipantStatus,
    QuorumApproval, VerifiedAdmission, ZERO,
};

use super::ClearingBook;

impl ClearingBook {
    pub fn admit_participant<V: EligibilityPort, P: DeFmiPort>(
        &mut self,
        request: ParticipantAdmission,
        verifier: &V,
        approval: &QuorumApproval,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        let statement = request.statement_digest()?;
        self.authorities.verify(&statement, approval, now)?;
        // Requiring `admitted_at` to equal consensus time to the second would
        // make a valid quorum approval expire during transport.
        if !executes_within(request.admitted_at, request.eligibility.valid_until, now)
            || self.operation_used(&request.operation_id)
        {
            return Err(DeCcpError::ReplayOrStaleOperation);
        }
        let verified = verifier
            .verify(&request.eligibility, now)
            .map_err(DeCcpError::EligibilityRejected)?;
        defmi
            .verify_default_fund(&request, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        if verified
            != (VerifiedAdmission {
                provider_id: request.eligibility.provider_id,
                subject_line_id: request.eligibility.subject_line_id,
                policy_digest: request.eligibility.policy_digest,
                evidence_digest: request.eligibility.evidence_digest,
                valid_until: request.eligibility.valid_until,
            })
            || self.participants.values().any(|participant| {
                participant.eligibility.subject_line_id == verified.subject_line_id
            })
        {
            return Err(DeCcpError::EligibilityRejected(
                "verified eligibility does not match or is already admitted".into(),
            ));
        }
        if request.default_fund_defmi_lock_id == self.ccp_capital_defmi_lock_id
            || self.participants.values().any(|participant| {
                participant.default_fund_defmi_lock_id == request.default_fund_defmi_lock_id
            })
            || self
                .collateral
                .values()
                .any(|lot| lot.defmi_lock_id == request.default_fund_defmi_lock_id)
        {
            return Err(DeCcpError::DuplicateDeFmiReference);
        }
        let key = id_key(&request.participant_id);
        if self.participants.contains_key(&key) {
            return Err(DeCcpError::DuplicateParticipant);
        }
        self.participants.insert(
            key.clone(),
            Participant {
                participant_id: request.participant_id,
                settlement_participant_id: request.settlement_participant_id,
                eligibility: request.eligibility,
                default_fund_remaining: request.default_fund_contribution,
                default_fund_defmi_lock_id: request.default_fund_defmi_lock_id,
                default_fund_proof_digest: request.default_fund_proof_digest,
                status: ParticipantStatus::Active,
                admitted_at: now,
            },
        );
        self.margins.insert(key, MarginAccount::default());
        self.consume_operation(&request.operation_id)
    }

    pub fn post_collateral<P: DeFmiPort>(
        &mut self,
        lot: CollateralLot,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if self
            .deployment_crypto_policy
            .as_ref()
            .is_some_and(|p| p.mode == zkfmi_crypto::mode::PqcMode::On)
        {
            return Err(DeCcpError::InvalidCollateral);
        }
        self.verify_and_admit_collateral_lot(lot, defmi, now)
    }

    pub(super) fn resolve_effective_policy<'a>(
        &'a self,
        caller_policy: Option<&'a zkfmi_crypto::mode::DeploymentCryptoPolicy>,
    ) -> Result<Option<&'a zkfmi_crypto::mode::DeploymentCryptoPolicy>, DeCcpError> {
        match (self.deployment_crypto_policy.as_ref(), caller_policy) {
            (Some(book), Some(caller)) => {
                if book != caller {
                    return Err(DeCcpError::InvalidCollateral);
                }
                Ok(Some(book))
            }
            (Some(book), None) => Ok(Some(book)),
            (None, Some(caller)) => Ok(Some(caller)),
            (None, None) => Ok(None),
        }
    }

    fn verify_and_admit_collateral_lot<P: DeFmiPort>(
        &mut self,
        lot: CollateralLot,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        lot.validate()?;
        self.active_participant(&lot.owner_id, now)?;
        defmi
            .verify_collateral_lock(&lot, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        if self.operation_used(&lot.operation_id) {
            return Err(DeCcpError::ReplayOrStaleOperation);
        }
        if lot.valid_until < now {
            return Err(DeCcpError::InvalidCollateral);
        }
        if lot.defmi_lock_id == self.ccp_capital_defmi_lock_id
            || self
                .participants
                .values()
                .any(|participant| participant.default_fund_defmi_lock_id == lot.defmi_lock_id)
            || self
                .collateral
                .values()
                .any(|existing| existing.defmi_lock_id == lot.defmi_lock_id)
            || self.collateral.contains_key(&id_key(&lot.lot_id))
        {
            return Err(DeCcpError::DuplicateDeFmiReference);
        }
        let operation = lot.operation_id;
        self.collateral.insert(id_key(&lot.lot_id), lot);
        self.consume_operation(&operation)
    }

    /// Policy-enforcing collateral posting entrypoint: refuses any caller policy
    /// that disagrees with the book's deployment policy, and under `PqcMode::On`
    /// derives expected collateral and margin commitments directly from the
    /// authenticated lot, DeFMI lock, existing eligible collateral, and member
    /// margin account before admitting the lot.
    pub fn post_collateral_for_policy<P: DeFmiPort>(
        &mut self,
        policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
        lot: CollateralLot,
        defmi: &P,
        pqc_coverage: Option<(
            &pqc::PqcCollateralCoverageProof,
            &pqc::CollateralCoverageOpenings,
        )>,
        now: u64,
    ) -> Result<(), DeCcpError> {
        let active_policy = self.resolve_effective_policy(policy)?.cloned();
        lot.validate()?;
        self.active_participant(&lot.owner_id, now)?;
        defmi
            .verify_collateral_lock(&lot, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        if self.operation_used(&lot.operation_id) {
            return Err(DeCcpError::ReplayOrStaleOperation);
        }
        if lot.valid_until < now {
            return Err(DeCcpError::InvalidCollateral);
        }
        if lot.defmi_lock_id == self.ccp_capital_defmi_lock_id
            || self
                .participants
                .values()
                .any(|participant| participant.default_fund_defmi_lock_id == lot.defmi_lock_id)
            || self
                .collateral
                .values()
                .any(|existing| existing.defmi_lock_id == lot.defmi_lock_id)
            || self.collateral.contains_key(&id_key(&lot.lot_id))
        {
            return Err(DeCcpError::DuplicateDeFmiReference);
        }
        if let Some(active) = active_policy
            .as_ref()
            .filter(|p| p.mode == zkfmi_crypto::mode::PqcMode::On)
        {
            let (proof, openings) = pqc_coverage.ok_or(DeCcpError::InvalidCollateral)?;
            let existing_eligible = self.eligible_collateral(&lot.owner_id, now)?;
            let total_eligible = existing_eligible
                .checked_add(lot.eligible_value()?)
                .ok_or(DeCcpError::ArithmeticOverflow)?;
            let total_eligible_u64 =
                u64::try_from(total_eligible).map_err(|_| DeCcpError::ArithmeticOverflow)?;
            let required_margin = self
                .margins
                .get(&id_key(&lot.owner_id))
                .map(MarginAccount::required)
                .transpose()?
                .unwrap_or(0);
            let required_margin_u64 =
                u64::try_from(required_margin).map_err(|_| DeCcpError::ArithmeticOverflow)?;
            let collateral_ctx = pqc::collateral_context(
                openings.clearing_book_id,
                lot.owner_id,
                lot.lot_id,
                lot.defmi_lock_id,
            );
            let margin_ctx = pqc::collateral_context(
                openings.clearing_book_id,
                lot.owner_id,
                openings.margin_lot_id,
                lot.defmi_lock_id,
            );
            let expected_collateral = zkfmi_crypto::pqc_proof::AmountOpening::new(
                total_eligible_u64,
                zkfmi_crypto::commitment::HashOpening::from_secret_bytes(openings.collateral_salt),
            )
            .commit(active, &collateral_ctx)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
            let expected_margin = zkfmi_crypto::pqc_proof::AmountOpening::new(
                required_margin_u64,
                zkfmi_crypto::commitment::HashOpening::from_secret_bytes(openings.margin_salt),
            )
            .commit(active, &margin_ctx)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
            let binding = pqc::CollateralCoverageBinding {
                clearing_book_id: openings.clearing_book_id,
                member_id: lot.owner_id,
                collateral_lot_id: lot.lot_id,
                defmi_lock_id: lot.defmi_lock_id,
                margin_lot_id: openings.margin_lot_id,
                excess_lot_id: openings.excess_lot_id,
                expected_collateral,
                expected_margin,
            };
            proof.verify(active, &binding)?;
        }
        let operation = lot.operation_id;
        self.collateral.insert(id_key(&lot.lot_id), lot);
        self.consume_operation(&operation)
    }

    pub fn set_margin(
        &mut self,
        request: MarginUpdate,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        let participant = self
            .participants
            .get(&id_key(&request.participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        let required = request
            .initial_margin
            .checked_add(request.variation_margin)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        let current_encumbered = self
            .margins
            .get(&id_key(&request.participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?
            .encumbered_collateral;
        match participant.status {
            ParticipantStatus::Active => {
                if participant.eligibility.valid_until < now {
                    return Err(DeCcpError::ParticipantNotActive);
                }
            }
            ParticipantStatus::Suspended => {
                // Suspended members may only wind down encumbered margin, never expand it.
                if required > current_encumbered {
                    return Err(DeCcpError::ParticipantNotActive);
                }
            }
            ParticipantStatus::Defaulted | ParticipantStatus::Exited => {
                return Err(DeCcpError::ParticipantNotActive);
            }
        }
        if request.operation_id == ZERO
            || (request.initial_margin == 0 && request.variation_margin > 0)
            || self.operation_used(&request.operation_id)
        {
            return Err(DeCcpError::InvalidMargin);
        }
        let statement = request.statement_digest();
        self.authorities.verify(&statement, approval, now)?;
        if self.eligible_collateral(&request.participant_id, now)? < required {
            return Err(DeCcpError::InsufficientCollateral);
        }
        let total_required_risk = self
            .unsettled_risk(&id_key(&request.participant_id))?
            .checked_add(self.open_cycle_payable_risk(&request.participant_id)?)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        if required < total_required_risk {
            return Err(DeCcpError::InsufficientMargin);
        }
        let account = self
            .margins
            .get_mut(&id_key(&request.participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        if account.sequence != request.expected_sequence {
            return Err(DeCcpError::StaleSequence);
        }
        account.initial_margin = request.initial_margin;
        account.variation_margin = request.variation_margin;
        account.encumbered_collateral = required;
        account.sequence = account
            .sequence
            .checked_add(1)
            .ok_or(DeCcpError::ArithmeticOverflow)?;
        self.consume_operation(&request.operation_id)
    }

    /// Quorum-authorized suspension of an active clearing participant.
    /// Suspended participants cannot submit new obligations, post collateral,
    /// or open new guarantee holds while existing positions wind down.
    #[allow(clippy::too_many_arguments)]
    pub fn suspend_participant(
        &mut self,
        operation_id: Identifier,
        participant_id: Identifier,
        reason_digest: Digest32,
        signed_at: u64,
        valid_until: u64,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        self.transition_participant_status(
            operation_id,
            participant_id,
            ParticipantStatus::Suspended,
            reason_digest,
            signed_at,
            valid_until,
            approval,
            now,
        )
    }

    /// Quorum-authorized reactivation of a suspended clearing participant whose
    /// eligibility attestation is still valid at `now`.
    #[allow(clippy::too_many_arguments)]
    pub fn reactivate_participant(
        &mut self,
        operation_id: Identifier,
        participant_id: Identifier,
        reason_digest: Digest32,
        signed_at: u64,
        valid_until: u64,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        self.transition_participant_status(
            operation_id,
            participant_id,
            ParticipantStatus::Active,
            reason_digest,
            signed_at,
            valid_until,
            approval,
            now,
        )
    }

    /// Quorum-authorized orderly exit of an active or suspended participant
    /// once all encumbered margin, available collateral lots, open/closed cycle
    /// obligations, and active guarantee holds are cleared.
    #[allow(clippy::too_many_arguments)]
    pub fn exit_participant(
        &mut self,
        operation_id: Identifier,
        participant_id: Identifier,
        reason_digest: Digest32,
        signed_at: u64,
        valid_until: u64,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        self.transition_participant_status(
            operation_id,
            participant_id,
            ParticipantStatus::Exited,
            reason_digest,
            signed_at,
            valid_until,
            approval,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn transition_participant_status(
        &mut self,
        operation_id: Identifier,
        participant_id: Identifier,
        target: ParticipantStatus,
        reason_digest: Digest32,
        signed_at: u64,
        valid_until: u64,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [operation_id, participant_id, reason_digest].contains(&ZERO)
            || !executes_within(signed_at, valid_until, now)
            || self.operation_used(&operation_id)
        {
            return Err(DeCcpError::InvalidParticipant);
        }
        let participant = self
            .participants
            .get(&id_key(&participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        match (participant.status, target) {
            (ParticipantStatus::Active, ParticipantStatus::Suspended) => {}
            (ParticipantStatus::Suspended, ParticipantStatus::Active) => {
                if participant.eligibility.valid_until < now
                    || participant.default_fund_remaining == 0
                {
                    return Err(DeCcpError::ParticipantNotActive);
                }
            }
            (
                ParticipantStatus::Active | ParticipantStatus::Suspended,
                ParticipantStatus::Exited,
            ) => {
                if self.participant_has_open_exposure(&participant_id) {
                    return Err(DeCcpError::ParticipantHasOpenExposure);
                }
            }
            _ => return Err(DeCcpError::InvalidParticipant),
        }
        let statement = participant_status_approval_digest(
            &operation_id,
            &participant_id,
            target,
            &reason_digest,
            signed_at,
            valid_until,
        );
        self.authorities.verify(&statement, approval, now)?;
        self.participants
            .get_mut(&id_key(&participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?
            .status = target;
        self.consume_operation(&operation_id)
    }

    pub(super) fn open_cycle_payable_risk(
        &self,
        participant_id: &Identifier,
    ) -> Result<u128, DeCcpError> {
        self.obligations
            .values()
            .filter(|ob| {
                ob.payer_id == *participant_id
                    && self
                        .cycles
                        .get(&id_key(&ob.cycle_id))
                        .is_some_and(|c| c.status == CycleStatus::Open)
            })
            .try_fold(0_u128, |acc, ob| {
                acc.checked_add(ob.risk_value)
                    .ok_or(DeCcpError::ArithmeticOverflow)
            })
    }

    /// Quorum-authorized return of a participant's default fund contribution
    /// once all margin, collateral, obligations, and guarantee holds are zero.
    #[allow(clippy::too_many_arguments)]
    pub fn return_default_fund<P: DeFmiPort>(
        &mut self,
        operation_id: Identifier,
        participant_id: Identifier,
        signed_at: u64,
        valid_until: u64,
        approval: &QuorumApproval,
        receipt: DefmiSettlementReceipt,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [operation_id, participant_id, receipt.receipt_digest].contains(&ZERO)
            || !executes_within(signed_at, valid_until, now)
            || self.operation_used(&operation_id)
        {
            return Err(DeCcpError::InvalidParticipant);
        }
        let participant = self
            .participants
            .get(&id_key(&participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        if !matches!(
            participant.status,
            ParticipantStatus::Active | ParticipantStatus::Suspended
        ) {
            return Err(DeCcpError::ParticipantNotActive);
        }
        if participant.default_fund_remaining == 0 {
            return Err(DeCcpError::InvalidParticipant);
        }
        if self.participant_has_non_fund_exposure(&participant_id) {
            return Err(DeCcpError::ParticipantHasOpenExposure);
        }
        let amount = participant.default_fund_remaining;
        let statement = default_fund_return_approval_digest(
            &operation_id,
            &participant_id,
            amount,
            signed_at,
            valid_until,
        );
        self.authorities.verify(&statement, approval, now)?;
        let expected_context = default_fund_return_context(&participant_id, amount);
        if receipt.context_digest != expected_context {
            return Err(DeCcpError::InvalidSettlementReceipt);
        }
        defmi
            .verify_settlement(&expected_context, &receipt, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let member = self
            .participants
            .get_mut(&id_key(&participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        member.default_fund_remaining = 0;
        // Returning the default fund places the participant into wind-down-only
        // Suspended status; reactivation requires a positive default fund, so
        // only orderly exit remains valid.
        member.status = ParticipantStatus::Suspended;
        self.consume_operation(&operation_id)
    }

    fn participant_has_non_fund_exposure(&self, participant_id: &Identifier) -> bool {
        if self
            .margins
            .get(&id_key(participant_id))
            .is_some_and(|m| m.encumbered_collateral > 0)
        {
            return true;
        }
        if self
            .collateral
            .values()
            .any(|lot| lot.owner_id == *participant_id && lot.status == CollateralStatus::Available)
        {
            return true;
        }
        if self.obligations.values().any(|ob| {
            (ob.payer_id == *participant_id || ob.payee_id == *participant_id)
                && self
                    .cycles
                    .get(&id_key(&ob.cycle_id))
                    .is_some_and(|c| c.status != CycleStatus::Settled)
        }) {
            return true;
        }
        if self.guarantee_holds.values().any(|hold| {
            matches!(
                hold.status,
                GuaranteeHoldStatus::Reserved | GuaranteeHoldStatus::Bound
            ) && self
                .guarantee_facilities
                .get(&id_key(&hold.facility_id))
                .is_some_and(|f| f.guarantor_id == *participant_id)
        }) {
            return true;
        }
        if self.confidential_guarantee_holds.values().any(|hold| {
            matches!(
                hold.status,
                GuaranteeHoldStatus::Reserved | GuaranteeHoldStatus::Bound
            ) && self
                .confidential_guarantee_facilities
                .get(&id_key(&hold.facility_id))
                .is_some_and(|f| f.guarantor_id == *participant_id)
        }) {
            return true;
        }
        false
    }

    pub(super) fn participant_has_open_exposure(&self, participant_id: &Identifier) -> bool {
        if self.participant_has_non_fund_exposure(participant_id) {
            return true;
        }
        self.participants
            .get(&id_key(participant_id))
            .is_some_and(|p| p.default_fund_remaining > 0)
    }

    /// Releases an unencumbered `Available` collateral lot once DeFMI settles
    /// the release back to the participant. Refuses to drop remaining eligible
    /// collateral below the member's encumbered margin requirement.
    pub fn release_collateral<P: DeFmiPort>(
        &mut self,
        operation_id: Identifier,
        lot_id: Identifier,
        receipt: DefmiSettlementReceipt,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [operation_id, lot_id, receipt.receipt_digest].contains(&ZERO)
            || self.operation_used(&operation_id)
        {
            return Err(DeCcpError::ReplayOrStaleOperation);
        }
        let lot = self
            .collateral
            .get(&id_key(&lot_id))
            .ok_or(DeCcpError::UnknownCollateral)?;
        if lot.status != CollateralStatus::Available {
            return Err(DeCcpError::CollateralUnavailable);
        }
        let owner_id = lot.owner_id;
        let lot_eligible = if lot.valid_until >= now {
            lot.eligible_value()?
        } else {
            0
        };
        let owner = self
            .participants
            .get(&id_key(&owner_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        if matches!(
            owner.status,
            ParticipantStatus::Defaulted | ParticipantStatus::Exited
        ) {
            return Err(DeCcpError::ParticipantNotActive);
        }
        let total_eligible = self.eligible_collateral(&owner_id, now)?;
        let remaining_eligible = total_eligible
            .checked_sub(lot_eligible)
            .ok_or(DeCcpError::InvalidState)?;
        let encumbered = self
            .margins
            .get(&id_key(&owner_id))
            .ok_or(DeCcpError::UnknownParticipant)?
            .encumbered_collateral;
        if remaining_eligible < encumbered {
            return Err(DeCcpError::InsufficientCollateral);
        }
        let expected_context = collateral_release_context(&lot_id, &owner_id);
        if receipt.context_digest != expected_context {
            return Err(DeCcpError::InvalidSettlementReceipt);
        }
        defmi
            .verify_settlement(&expected_context, &receipt, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        self.collateral
            .get_mut(&id_key(&lot_id))
            .ok_or(DeCcpError::UnknownCollateral)?
            .status = CollateralStatus::Released;
        self.consume_operation(&operation_id)
    }

    /// Quorum-authorized seizure of a defaulted participant's `Available`
    /// collateral lot backed by a DeFMI seizure settlement receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn seize_collateral<P: DeFmiPort>(
        &mut self,
        operation_id: Identifier,
        lot_id: Identifier,
        case_id: Identifier,
        signed_at: u64,
        valid_until: u64,
        approval: &QuorumApproval,
        receipt: DefmiSettlementReceipt,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [operation_id, lot_id, case_id, receipt.receipt_digest].contains(&ZERO)
            || !executes_within(signed_at, valid_until, now)
            || self.operation_used(&operation_id)
        {
            return Err(DeCcpError::InvalidCollateral);
        }
        let lot = self
            .collateral
            .get(&id_key(&lot_id))
            .ok_or(DeCcpError::UnknownCollateral)?;
        if lot.status != CollateralStatus::Available {
            return Err(DeCcpError::CollateralUnavailable);
        }
        let owner_id = lot.owner_id;
        let lot_was_active_eligible = lot.valid_until >= now;
        let lot_eligible = lot.eligible_value()?;
        let case = self
            .defaults
            .get(&id_key(&case_id))
            .ok_or(DeCcpError::UnknownDefault)?;
        if case.resolution.is_some() {
            return Err(DeCcpError::DefaultAlreadyResolved);
        }
        if case.evidence.participant_id != owner_id {
            return Err(DeCcpError::InvalidCollateral);
        }
        let owner = self
            .participants
            .get(&id_key(&owner_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        if owner.status != ParticipantStatus::Defaulted {
            return Err(DeCcpError::InvalidDefault);
        }
        let statement = collateral_seizure_approval_digest(
            &operation_id,
            &lot_id,
            &case_id,
            signed_at,
            valid_until,
        );
        self.authorities.verify(&statement, approval, now)?;
        let expected_context = collateral_seizure_context(&lot_id, &case_id);
        if receipt.context_digest != expected_context {
            return Err(DeCcpError::InvalidSettlementReceipt);
        }
        defmi
            .verify_settlement(&expected_context, &receipt, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        self.collateral
            .get_mut(&id_key(&lot_id))
            .ok_or(DeCcpError::UnknownCollateral)?
            .status = CollateralStatus::Seized;
        // Deduct seized eligible value from encumbered margin only when the
        // seized lot was active/eligible at `now`, keeping `initial_margin +
        // variation_margin == encumbered_collateral` and never over-deducting
        // valid margin when seizing an already-expired lot.
        if lot_was_active_eligible {
            let remaining_eligible = self.eligible_collateral(&owner_id, now)?;
            if let Some(margin) = self.margins.get_mut(&id_key(&owner_id)) {
                let capped_by_remaining = margin
                    .encumbered_collateral
                    .saturating_sub(remaining_eligible);
                let deduction = lot_eligible
                    .min(margin.encumbered_collateral)
                    .max(capped_by_remaining);
                margin.consume_encumbrance(deduction)?;
            }
        }
        self.consume_operation(&operation_id)
    }
}
