mod cycles;
mod defaults;
mod guarantees;
mod participants;

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{
    hold_shape_is_consistent, id_key, valid_hex_id, AuthoritySet, CcpCapitalization,
    ClearingObligation, ClearingSnapshot, CollateralLot, CollateralStatus,
    ConfidentialGuaranteeFacility, ConfidentialGuaranteeHold, CycleStatus, DeCcpError, DeFmiPort,
    DefaultCase, Digest32, GuaranteeFacility, GuaranteeHold, GuaranteeHoldStatus, Identifier,
    MarginAccount, NettingCycle, Participant, ParticipantStatus, QuorumApproval, ZERO,
};

/// Runtime aggregate. It is intentionally serialization-only: deserializing a
/// struct directly would bypass quorum, DeKYX, and DeFMI verification. Restore
/// implementations must replay verified operations or add a separately
/// authenticated snapshot format.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClearingBook {
    authorities: AuthoritySet,
    participants: BTreeMap<String, Participant>,
    collateral: BTreeMap<String, CollateralLot>,
    margins: BTreeMap<String, MarginAccount>,
    cycles: BTreeMap<String, NettingCycle>,
    obligations: BTreeMap<String, ClearingObligation>,
    guarantee_facilities: BTreeMap<String, GuaranteeFacility>,
    guarantee_holds: BTreeMap<String, GuaranteeHold>,
    confidential_guarantee_facilities: BTreeMap<String, ConfidentialGuaranteeFacility>,
    confidential_guarantee_holds: BTreeMap<String, ConfidentialGuaranteeHold>,
    defaults: BTreeMap<String, DefaultCase>,
    ccp_capital_remaining: u128,
    ccp_capital_defmi_lock_id: Identifier,
    ccp_capital_proof_digest: Digest32,
    ccp_capital_valid_until: u64,
    used_operations: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deployment_crypto_policy: Option<zkfmi_crypto::mode::DeploymentCryptoPolicy>,
}

impl ClearingBook {
    pub fn new<P: DeFmiPort>(
        authorities: AuthoritySet,
        capitalization: CcpCapitalization,
        defmi: &P,
        now: u64,
    ) -> Result<Self, DeCcpError> {
        authorities.validate()?;
        if capitalization.amount == 0
            || capitalization.defmi_lock_id == ZERO
            || capitalization.proof_digest == ZERO
            || capitalization.valid_until < now
        {
            return Err(DeCcpError::InvalidCapital);
        }
        defmi
            .verify_ccp_capital(&capitalization, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        Ok(Self {
            authorities,
            participants: BTreeMap::new(),
            collateral: BTreeMap::new(),
            margins: BTreeMap::new(),
            cycles: BTreeMap::new(),
            obligations: BTreeMap::new(),
            guarantee_facilities: BTreeMap::new(),
            guarantee_holds: BTreeMap::new(),
            confidential_guarantee_facilities: BTreeMap::new(),
            confidential_guarantee_holds: BTreeMap::new(),
            defaults: BTreeMap::new(),
            ccp_capital_remaining: capitalization.amount,
            ccp_capital_defmi_lock_id: capitalization.defmi_lock_id,
            ccp_capital_proof_digest: capitalization.proof_digest,
            ccp_capital_valid_until: capitalization.valid_until,
            used_operations: BTreeSet::new(),
            deployment_crypto_policy: None,
        })
    }

    /// Bind this clearing book to a `DeploymentCryptoPolicy`. Once `PqcMode::On`
    /// is enabled, classical-only `post_collateral` and `prepare_close` without
    /// verified PQC proofs are refused fail-closed.
    pub fn set_deployment_crypto_policy(
        &mut self,
        policy: zkfmi_crypto::mode::DeploymentCryptoPolicy,
    ) -> Result<(), DeCcpError> {
        policy.validate().map_err(|_| DeCcpError::InvalidState)?;
        if let Some(existing) = &self.deployment_crypto_policy {
            existing
                .require_same(&policy)
                .map_err(|_| DeCcpError::InvalidState)?;
        }
        self.deployment_crypto_policy = Some(policy);
        Ok(())
    }

    pub fn deployment_crypto_policy(&self) -> Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy> {
        self.deployment_crypto_policy.as_ref()
    }

    pub fn authority_set(&self) -> &AuthoritySet {
        &self.authorities
    }

    pub fn participant(&self, participant_id: &Identifier) -> Option<&Participant> {
        self.participants.get(&id_key(participant_id))
    }

    pub fn collateral_lot(&self, lot_id: &Identifier) -> Option<&CollateralLot> {
        self.collateral.get(&id_key(lot_id))
    }

    pub fn margin(&self, participant_id: &Identifier) -> Option<&MarginAccount> {
        self.margins.get(&id_key(participant_id))
    }

    pub fn cycle(&self, cycle_id: &Identifier) -> Option<&NettingCycle> {
        self.cycles.get(&id_key(cycle_id))
    }

    pub fn guarantee_facility(&self, facility_id: &Identifier) -> Option<&GuaranteeFacility> {
        self.guarantee_facilities.get(&id_key(facility_id))
    }

    pub fn guarantee_hold(&self, hold_id: &Identifier) -> Option<&GuaranteeHold> {
        self.guarantee_holds.get(&id_key(hold_id))
    }

    pub fn confidential_guarantee_facility(
        &self,
        facility_id: &Identifier,
    ) -> Option<&ConfidentialGuaranteeFacility> {
        self.confidential_guarantee_facilities
            .get(&id_key(facility_id))
    }

    pub fn confidential_guarantee_hold(
        &self,
        hold_id: &Identifier,
    ) -> Option<&ConfidentialGuaranteeHold> {
        self.confidential_guarantee_holds.get(&id_key(hold_id))
    }

    pub fn default_case(&self, case_id: &Identifier) -> Option<&DefaultCase> {
        self.defaults.get(&id_key(case_id))
    }

    pub fn ccp_capital_remaining(&self) -> u128 {
        self.ccp_capital_remaining
    }

    pub fn ccp_capital_lock(&self) -> (Identifier, Digest32, u64) {
        (
            self.ccp_capital_defmi_lock_id,
            self.ccp_capital_proof_digest,
            self.ccp_capital_valid_until,
        )
    }

    pub fn snapshot(&self) -> ClearingSnapshot {
        ClearingSnapshot {
            authorities: self.authorities.clone(),
            participants: self.participants.clone(),
            collateral: self.collateral.clone(),
            margins: self.margins.clone(),
            cycles: self.cycles.clone(),
            obligations: self.obligations.clone(),
            guarantee_facilities: self.guarantee_facilities.clone(),
            guarantee_holds: self.guarantee_holds.clone(),
            confidential_guarantee_facilities: self.confidential_guarantee_facilities.clone(),
            confidential_guarantee_holds: self.confidential_guarantee_holds.clone(),
            defaults: self.defaults.clone(),
            ccp_capital_remaining: self.ccp_capital_remaining,
            ccp_capital_defmi_lock_id: self.ccp_capital_defmi_lock_id,
            ccp_capital_proof_digest: self.ccp_capital_proof_digest,
            ccp_capital_valid_until: self.ccp_capital_valid_until,
            used_operations: self.used_operations.clone(),
            deployment_crypto_policy: self.deployment_crypto_policy.clone(),
        }
    }

    /// Rebuilds a book from a snapshot. `trusted` is the authority set the
    /// operator already trusts; the snapshot must name the same set, the
    /// approval must be that set's quorum over the snapshot digest, and every
    /// internal invariant must hold. Without all three, restore fails closed.
    pub fn restore(
        trusted: &AuthoritySet,
        snapshot: ClearingSnapshot,
        approval: &QuorumApproval,
    ) -> Result<Self, DeCcpError> {
        trusted.validate()?;
        if &snapshot.authorities != trusted {
            return Err(DeCcpError::InvalidAuthoritySet);
        }
        trusted.verify_archived(&snapshot.digest()?, approval)?;
        Self::restore_authenticated(snapshot)
    }

    fn ensure_snapshot_policy(
        snapshot: &ClearingSnapshot,
        expected_policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
    ) -> Result<(), DeCcpError> {
        match (expected_policy, snapshot.deployment_crypto_policy.as_ref()) {
            (Some(exp), Some(actual)) => {
                exp.require_same(actual)
                    .map_err(|_| DeCcpError::InvalidState)?;
            }
            (Some(exp), None) if exp.mode == zkfmi_crypto::mode::PqcMode::On => {
                return Err(DeCcpError::InvalidState);
            }
            (None, Some(actual)) if actual.mode == zkfmi_crypto::mode::PqcMode::On => {
                return Err(DeCcpError::InvalidState);
            }
            _ => {}
        }
        Ok(())
    }

    /// Policy-enforcing snapshot restore: refuses snapshots whose `deployment_crypto_policy`
    /// disagrees with `expected_policy` (preventing policy downgrade via old snapshot replay).
    pub fn restore_for_policy(
        trusted: &AuthoritySet,
        snapshot: ClearingSnapshot,
        approval: &QuorumApproval,
        expected_policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
    ) -> Result<Self, DeCcpError> {
        Self::ensure_snapshot_policy(&snapshot, expected_policy)?;
        Self::restore(trusted, snapshot, approval)
    }

    /// Policy-enforcing authenticated snapshot restore for consensus-committed hosts.
    pub fn restore_authenticated_for_policy(
        snapshot: ClearingSnapshot,
        expected_policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
    ) -> Result<Self, DeCcpError> {
        Self::ensure_snapshot_policy(&snapshot, expected_policy)?;
        Self::restore_authenticated(snapshot)
    }

    /// Rebuilds a book from a snapshot whose authenticity the host has already
    /// established outside DeCCP: a consensus-committed VM state whose root
    /// commits to the snapshot bytes, or a store the host authenticates by
    /// other means. DeCCP still re-runs every structural invariant, so a
    /// tampered or truncated snapshot fails closed; what this route does not
    /// do is demand a separate quorum signature over the snapshot digest.
    /// Storage the host does not authenticate must go through [`Self::restore`].
    pub fn restore_authenticated(snapshot: ClearingSnapshot) -> Result<Self, DeCcpError> {
        let book = Self {
            authorities: snapshot.authorities,
            participants: snapshot.participants,
            collateral: snapshot.collateral,
            margins: snapshot.margins,
            cycles: snapshot.cycles,
            obligations: snapshot.obligations,
            guarantee_facilities: snapshot.guarantee_facilities,
            guarantee_holds: snapshot.guarantee_holds,
            confidential_guarantee_facilities: snapshot.confidential_guarantee_facilities,
            confidential_guarantee_holds: snapshot.confidential_guarantee_holds,
            defaults: snapshot.defaults,
            ccp_capital_remaining: snapshot.ccp_capital_remaining,
            ccp_capital_defmi_lock_id: snapshot.ccp_capital_defmi_lock_id,
            ccp_capital_proof_digest: snapshot.ccp_capital_proof_digest,
            ccp_capital_valid_until: snapshot.ccp_capital_valid_until,
            used_operations: snapshot.used_operations,
            deployment_crypto_policy: snapshot.deployment_crypto_policy,
        };
        if let Some(policy) = &book.deployment_crypto_policy {
            policy.validate().map_err(|_| DeCcpError::InvalidState)?;
        }
        book.validate()?;
        Ok(book)
    }

    /// Structural invariants that every reachable book satisfies. They are
    /// re-checked on restore so persisted input cannot bypass the operations.
    pub fn validate(&self) -> Result<(), DeCcpError> {
        self.authorities.validate()?;
        if self.ccp_capital_defmi_lock_id == ZERO
            || self.ccp_capital_proof_digest == ZERO
            || self.ccp_capital_valid_until == 0
        {
            return Err(DeCcpError::InvalidCapital);
        }
        let mut subject_lines = BTreeSet::new();
        let mut defmi_locks = BTreeSet::from([self.ccp_capital_defmi_lock_id]);
        for (key, participant) in &self.participants {
            if key != &id_key(&participant.participant_id)
                || !self.margins.contains_key(key)
                || !subject_lines.insert(participant.eligibility.subject_line_id)
                || !defmi_locks.insert(participant.default_fund_defmi_lock_id)
            {
                return Err(DeCcpError::InvalidState);
            }
        }
        for key in self.margins.keys() {
            if !self.participants.contains_key(key) {
                return Err(DeCcpError::InvalidState);
            }
        }
        for (key, lot) in &self.collateral {
            if key != &id_key(&lot.lot_id)
                || !self.participants.contains_key(&id_key(&lot.owner_id))
                || !defmi_locks.insert(lot.defmi_lock_id)
            {
                return Err(DeCcpError::InvalidState);
            }
            lot.eligible_value()?;
        }
        for (key, cycle) in &self.cycles {
            let consistent = match cycle.status {
                CycleStatus::Open => {
                    cycle.closed_proposal.is_none() && cycle.defmi_settlement_receipt.is_none()
                }
                CycleStatus::Closed => {
                    self.closed_as_netted(cycle)? && cycle.defmi_settlement_receipt.is_none()
                }
                CycleStatus::Settled => {
                    self.closed_as_netted(cycle)? && cycle.defmi_settlement_receipt.is_some()
                }
            };
            if key != &id_key(&cycle.cycle_id)
                || !consistent
                || cycle.obligations.iter().collect::<BTreeSet<_>>().len()
                    != cycle.obligations.len()
                || cycle.obligations.iter().any(|obligation| {
                    self.obligations
                        .get(&id_key(obligation))
                        .is_none_or(|found| found.cycle_id != cycle.cycle_id)
                })
            {
                return Err(DeCcpError::InvalidState);
            }
        }
        for (key, obligation) in &self.obligations {
            obligation.validate()?;
            if key != &id_key(&obligation.obligation_id)
                || self
                    .cycles
                    .get(&id_key(&obligation.cycle_id))
                    .is_none_or(|cycle| !cycle.obligations.contains(&obligation.obligation_id))
            {
                return Err(DeCcpError::InvalidState);
            }
        }
        let mut facility_ids = BTreeSet::new();
        let mut defmi_holds = BTreeSet::new();
        let mut reserved: BTreeMap<String, u128> = BTreeMap::new();
        let mut consumed: BTreeMap<String, u128> = BTreeMap::new();
        for (key, hold) in &self.guarantee_holds {
            if key != &id_key(&hold.hold_id)
                || !hold_shape_is_consistent(
                    hold.status,
                    hold.bound_exposure_id.is_some(),
                    hold.defmi_settlement_receipt.is_some(),
                )
                || !self
                    .guarantee_facilities
                    .contains_key(&id_key(&hold.facility_id))
                || !defmi_holds.insert(hold.defmi_hold_id)
                || hold.amount == 0
            {
                return Err(DeCcpError::InvalidState);
            }
            let bucket = match hold.status {
                GuaranteeHoldStatus::Reserved | GuaranteeHoldStatus::Bound => &mut reserved,
                GuaranteeHoldStatus::Consumed => &mut consumed,
                GuaranteeHoldStatus::Released => continue,
            };
            let total = bucket.entry(id_key(&hold.facility_id)).or_insert(0);
            *total = total
                .checked_add(hold.amount)
                .ok_or(DeCcpError::ArithmeticOverflow)?;
        }
        for (key, facility) in &self.guarantee_facilities {
            let allocated = facility
                .reserved
                .checked_add(facility.consumed)
                .ok_or(DeCcpError::ArithmeticOverflow)?;
            if key != &id_key(&facility.facility_id)
                || !facility_ids.insert(facility.facility_id)
                || facility.capacity == 0
                || allocated > facility.capacity
                || reserved.get(key).copied().unwrap_or(0) != facility.reserved
                || consumed.get(key).copied().unwrap_or(0) != facility.consumed
                || !self
                    .participants
                    .contains_key(&id_key(&facility.guarantor_id))
            {
                return Err(DeCcpError::InvalidState);
            }
        }
        for (key, facility) in &self.confidential_guarantee_facilities {
            if key != &id_key(&facility.facility_id)
                || !facility_ids.insert(facility.facility_id)
                || facility.capacity_commitment == ZERO
                || facility.latest_facility_state_digest == ZERO
                || !self
                    .participants
                    .contains_key(&id_key(&facility.guarantor_id))
            {
                return Err(DeCcpError::InvalidState);
            }
        }
        for (key, hold) in &self.confidential_guarantee_holds {
            if key != &id_key(&hold.hold_id)
                || !hold_shape_is_consistent(
                    hold.status,
                    hold.bound_exposure_id.is_some(),
                    hold.defmi_settlement_receipt.is_some(),
                )
                || !self
                    .confidential_guarantee_facilities
                    .contains_key(&id_key(&hold.facility_id))
                || !defmi_holds.insert(hold.defmi_hold_id)
                || hold.coverage_commitment == ZERO
                || hold.reserved_state_digest == ZERO
            {
                return Err(DeCcpError::InvalidState);
            }
        }
        for (key, case) in &self.defaults {
            let participant = self
                .participants
                .get(&id_key(&case.evidence.participant_id))
                .ok_or(DeCcpError::InvalidState)?;
            if key != &id_key(&case.case_id)
                || participant.status != ParticipantStatus::Defaulted
                || case.resolution.is_some() != case.defmi_settlement_receipt.is_some()
                || case.resolution.as_ref().is_some_and(|resolution| {
                    resolution.case_id != case.case_id
                        || resolution.participant_id != case.evidence.participant_id
                })
            {
                return Err(DeCcpError::InvalidState);
            }
        }
        if self.used_operations.iter().any(|key| !valid_hex_id(key)) {
            return Err(DeCcpError::InvalidState);
        }
        Ok(())
    }

    fn active_participant(
        &self,
        participant_id: &Identifier,
        now: u64,
    ) -> Result<&Participant, DeCcpError> {
        let participant = self
            .participants
            .get(&id_key(participant_id))
            .ok_or(DeCcpError::UnknownParticipant)?;
        if participant.status != ParticipantStatus::Active
            || participant.eligibility.valid_until < now
        {
            return Err(DeCcpError::ParticipantNotActive);
        }
        Ok(participant)
    }

    fn eligible_collateral(
        &self,
        participant_id: &Identifier,
        now: u64,
    ) -> Result<u128, DeCcpError> {
        self.collateral
            .values()
            .filter(|lot| {
                lot.owner_id == *participant_id
                    && lot.status == CollateralStatus::Available
                    && lot.valid_until >= now
            })
            .try_fold(0_u128, |sum, lot| {
                sum.checked_add(lot.eligible_value()?)
                    .ok_or(DeCcpError::ArithmeticOverflow)
            })
    }

    fn operation_used(&self, operation: &Identifier) -> bool {
        self.used_operations.contains(&id_key(operation))
    }

    fn consume_operation(&mut self, operation: &Identifier) -> Result<(), DeCcpError> {
        if *operation == ZERO || !self.used_operations.insert(id_key(operation)) {
            return Err(DeCcpError::ReplayOrStaleOperation);
        }
        Ok(())
    }
}
