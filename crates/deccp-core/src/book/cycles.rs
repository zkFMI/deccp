use std::collections::{BTreeMap, BTreeSet};

use crate::{
    checked_position_add, checked_risk_add, clearing_leg_context, executes_within, id_key,
    netting_proposal_digest, obligation_root, pqc, ClearingLeg, ClearingObligation, CycleStatus,
    DeCcpError, DeFmiPort, DefmiSettlementReceipt, Digest32, Identifier, InstructionPort,
    NettingCycle, NettingMode, NettingProposal, OpenCycleRequest, QuorumApproval, ZERO,
};

use super::ClearingBook;

impl ClearingBook {
    pub fn open_cycle(
        &mut self,
        request: OpenCycleRequest,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if [
            request.operation_id,
            request.cycle_id,
            request.settlement_asset_id,
            request.policy_digest,
        ]
        .contains(&ZERO)
            || !executes_within(request.opened_at, request.valid_until, now)
            || self.operation_used(&request.operation_id)
            || self.cycles.contains_key(&id_key(&request.cycle_id))
        {
            return Err(DeCcpError::InvalidCycle);
        }
        let statement = request.statement_digest();
        self.authorities.verify(&statement, approval, now)?;
        self.cycles.insert(
            id_key(&request.cycle_id),
            NettingCycle {
                cycle_id: request.cycle_id,
                mode: request.mode,
                settlement_asset_id: request.settlement_asset_id,
                policy_digest: request.policy_digest,
                status: CycleStatus::Open,
                opened_at: now,
                obligations: Vec::new(),
                closed_proposal: None,
                defmi_settlement_receipt: None,
            },
        );
        self.consume_operation(&request.operation_id)
    }

    pub fn submit_obligation<P: InstructionPort>(
        &mut self,
        obligation: ClearingObligation,
        instructions: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        obligation.validate()?;
        self.active_participant(&obligation.payer_id, now)?;
        self.active_participant(&obligation.payee_id, now)?;
        instructions
            .verify_obligation(&obligation, now)
            .map_err(DeCcpError::InstructionRejected)?;
        if self.operation_used(&obligation.operation_id)
            || self
                .obligations
                .contains_key(&id_key(&obligation.obligation_id))
        {
            return Err(DeCcpError::DuplicateObligation);
        }
        let cycle = self
            .cycles
            .get_mut(&id_key(&obligation.cycle_id))
            .ok_or(DeCcpError::UnknownCycle)?;
        if cycle.status != CycleStatus::Open {
            return Err(DeCcpError::CycleNotOpen);
        }
        cycle.obligations.push(obligation.obligation_id);
        let operation = obligation.operation_id;
        self.obligations
            .insert(id_key(&obligation.obligation_id), obligation);
        self.consume_operation(&operation)
    }

    pub(super) fn closed_as_netted(&self, cycle: &NettingCycle) -> Result<bool, DeCcpError> {
        Ok(!cycle.obligations.is_empty()
            && cycle.closed_proposal.as_ref() == Some(&self.net_cycle(cycle)?))
    }

    /// Risk a participant carries on cycles that are closed and not yet
    /// settled. It stays against the participant's margin until DeFMI settles
    /// the cycle: neither a later close nor a margin update may count the
    /// same collateral again.
    pub(super) fn unsettled_risk(&self, participant_key: &str) -> Result<u128, DeCcpError> {
        self.cycles
            .values()
            .filter(|cycle| cycle.status == CycleStatus::Closed)
            .filter_map(|cycle| {
                cycle
                    .closed_proposal
                    .as_ref()?
                    .risk_debits
                    .get(participant_key)
            })
            .try_fold(0_u128, |total, debit| total.checked_add(*debit))
            .ok_or(DeCcpError::ArithmeticOverflow)
    }

    pub fn prepare_close(&self, cycle_id: &Identifier) -> Result<NettingProposal, DeCcpError> {
        if self
            .deployment_crypto_policy
            .as_ref()
            .is_some_and(|p| p.mode == zkfmi_crypto::mode::PqcMode::On)
        {
            return Err(DeCcpError::InvalidCollateral);
        }
        self.prepare_close_unchecked_policy(cycle_id)
    }

    fn prepare_close_unchecked_policy(
        &self,
        cycle_id: &Identifier,
    ) -> Result<NettingProposal, DeCcpError> {
        let cycle = self
            .cycles
            .get(&id_key(cycle_id))
            .ok_or(DeCcpError::UnknownCycle)?;
        if cycle.status != CycleStatus::Open || cycle.obligations.is_empty() {
            return Err(DeCcpError::CycleNotOpen);
        }
        let proposal = self.net_cycle(cycle)?;
        for (participant_key, debit) in &proposal.risk_debits {
            let margin = self
                .margins
                .get(participant_key)
                .ok_or(DeCcpError::UnknownParticipant)?;
            let committed = self
                .unsettled_risk(participant_key)?
                .checked_add(*debit)
                .ok_or(DeCcpError::ArithmeticOverflow)?;
            if margin.encumbered_collateral < committed {
                return Err(DeCcpError::InsufficientMargin);
            }
        }
        Ok(proposal)
    }

    /// Policy-enforcing cycle close preparation: refuses any caller policy that
    /// disagrees with the book's deployment policy, and under `PqcMode::On`
    /// derives every input and output commitment directly from the cycle's
    /// authenticated obligations and netted settlement legs (+ netted offset
    /// when gross obligations exceed net legs).
    pub fn prepare_close_for_policy(
        &self,
        policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
        clearing_book_id: Identifier,
        cycle_id: &Identifier,
        pqc_conservation: Option<(
            &pqc::PqcNettingConservationProof,
            &pqc::NettingConservationOpenings,
        )>,
    ) -> Result<NettingProposal, DeCcpError> {
        let active_policy = self.resolve_effective_policy(policy)?;
        let proposal = self.prepare_close_unchecked_policy(cycle_id)?;
        if let Some(active) = active_policy.filter(|p| p.mode == zkfmi_crypto::mode::PqcMode::On) {
            let (proof, openings) = pqc_conservation.ok_or(DeCcpError::InvalidCollateral)?;
            let cycle = self
                .cycles
                .get(&id_key(cycle_id))
                .ok_or(DeCcpError::UnknownCycle)?;
            let mut obligations = cycle
                .obligations
                .iter()
                .map(|id| {
                    self.obligations
                        .get(&id_key(id))
                        .ok_or(DeCcpError::InvalidState)
                })
                .collect::<Result<Vec<_>, _>>()?;
            obligations.sort_by_key(|obligation| obligation.obligation_id);

            let mut gross_total: u128 = 0;
            let mut input_amounts = Vec::with_capacity(obligations.len());
            for obligation in &obligations {
                gross_total = gross_total
                    .checked_add(obligation.amount)
                    .ok_or(DeCcpError::ArithmeticOverflow)?;
                input_amounts.push(
                    u64::try_from(obligation.amount).map_err(|_| DeCcpError::ArithmeticOverflow)?,
                );
            }
            let mut net_total: u128 = 0;
            let mut output_amounts = Vec::with_capacity(proposal.legs.len() + 1);
            for leg in &proposal.legs {
                net_total = net_total
                    .checked_add(leg.amount)
                    .ok_or(DeCcpError::ArithmeticOverflow)?;
                output_amounts
                    .push(u64::try_from(leg.amount).map_err(|_| DeCcpError::ArithmeticOverflow)?);
            }
            let netted_offset = gross_total
                .checked_sub(net_total)
                .ok_or(DeCcpError::ConservationFailure)?;
            if netted_offset > 0 || output_amounts.is_empty() {
                output_amounts.push(
                    u64::try_from(netted_offset).map_err(|_| DeCcpError::ArithmeticOverflow)?,
                );
            }
            if openings.input_salts.len() != input_amounts.len()
                || openings.output_salts.len() != output_amounts.len()
            {
                return Err(DeCcpError::InvalidCollateral);
            }
            let mut expected_inputs = Vec::with_capacity(input_amounts.len());
            for (idx, (&amount, &salt)) in input_amounts
                .iter()
                .zip(openings.input_salts.iter())
                .enumerate()
            {
                let ctx = pqc::exposure_context(clearing_book_id, *cycle_id, idx as u32);
                let comm = zkfmi_crypto::pqc_proof::AmountOpening::new(
                    amount,
                    zkfmi_crypto::commitment::HashOpening::from_secret_bytes(salt),
                )
                .commit(active, &ctx)
                .map_err(|_| DeCcpError::InvalidCollateral)?;
                expected_inputs.push(comm);
            }
            let mut expected_outputs = Vec::with_capacity(output_amounts.len());
            for (idx, (&amount, &salt)) in output_amounts
                .iter()
                .zip(openings.output_salts.iter())
                .enumerate()
            {
                let ctx = pqc::exposure_context(
                    clearing_book_id,
                    *cycle_id,
                    pqc::OUTPUT_LEG_OFFSET
                        .checked_add(idx as u32)
                        .ok_or(DeCcpError::ArithmeticOverflow)?,
                );
                let comm = zkfmi_crypto::pqc_proof::AmountOpening::new(
                    amount,
                    zkfmi_crypto::commitment::HashOpening::from_secret_bytes(salt),
                )
                .commit(active, &ctx)
                .map_err(|_| DeCcpError::InvalidCollateral)?;
                expected_outputs.push(comm);
            }
            proof.verify(
                active,
                clearing_book_id,
                *cycle_id,
                &expected_inputs,
                &expected_outputs,
            )?;
        }
        Ok(proposal)
    }

    /// The legs and risk debits a cycle's obligations net to. They follow
    /// from the cycle and its obligations alone, so the proposal a closed
    /// cycle carries can be recomputed whenever the book is checked.
    fn net_cycle(&self, cycle: &NettingCycle) -> Result<NettingProposal, DeCcpError> {
        let cycle_id = &cycle.cycle_id;
        let mut obligations = cycle
            .obligations
            .iter()
            .map(|id| {
                self.obligations
                    .get(&id_key(id))
                    .ok_or(DeCcpError::InvalidState)
            })
            .collect::<Result<Vec<_>, _>>()?;
        obligations.sort_by_key(|obligation| obligation.obligation_id);
        let obligation_root = obligation_root(&obligations)?;
        let mut positions: BTreeMap<(Identifier, Identifier), i128> = BTreeMap::new();
        let mut risks: BTreeMap<Identifier, i128> = BTreeMap::new();
        let mut gross_risk_debits: BTreeMap<Identifier, u128> = BTreeMap::new();
        let mut legs = Vec::new();
        for obligation in &obligations {
            let amount =
                i128::try_from(obligation.amount).map_err(|_| DeCcpError::ArithmeticOverflow)?;
            let risk = i128::try_from(obligation.risk_value)
                .map_err(|_| DeCcpError::ArithmeticOverflow)?;
            let asset_is_net = match cycle.mode {
                NettingMode::GrossGross => false,
                NettingMode::GrossNet => obligation.asset_id == cycle.settlement_asset_id,
                NettingMode::NetNet => true,
            };
            if asset_is_net {
                checked_position_add(
                    &mut positions,
                    (obligation.asset_id, obligation.payer_id),
                    -amount,
                )?;
                checked_position_add(
                    &mut positions,
                    (obligation.asset_id, obligation.payee_id),
                    amount,
                )?;
            } else {
                legs.push(ClearingLeg {
                    payer_id: obligation.payer_id,
                    payee_id: obligation.payee_id,
                    asset_id: obligation.asset_id,
                    amount: obligation.amount,
                    instruction_context_digest: clearing_leg_context(
                        cycle_id,
                        &obligation.payer_id,
                        &obligation.payee_id,
                        &obligation.asset_id,
                        obligation.amount,
                        &obligation_root,
                    ),
                });
            }
            if cycle.mode == NettingMode::GrossGross {
                let entry = gross_risk_debits.entry(obligation.payer_id).or_insert(0);
                *entry = entry
                    .checked_add(obligation.risk_value)
                    .ok_or(DeCcpError::ArithmeticOverflow)?;
            } else {
                checked_risk_add(&mut risks, obligation.payer_id, -risk)?;
                checked_risk_add(&mut risks, obligation.payee_id, risk)?;
            }
        }
        let assets: BTreeSet<Identifier> = positions.keys().map(|(asset, _)| *asset).collect();
        for asset in assets {
            let mut debtors: Vec<(Identifier, u128)> = positions
                .iter()
                .filter(|((candidate, _), value)| *candidate == asset && **value < 0)
                .map(|((_, participant), value)| Ok((*participant, value.unsigned_abs())))
                .collect::<Result<Vec<_>, DeCcpError>>()?;
            let mut creditors: Vec<(Identifier, u128)> = positions
                .iter()
                .filter(|((candidate, _), value)| *candidate == asset && **value > 0)
                .map(|((_, participant), value)| {
                    u128::try_from(*value)
                        .map(|amount| (*participant, amount))
                        .map_err(|_| DeCcpError::ArithmeticOverflow)
                })
                .collect::<Result<Vec<_>, DeCcpError>>()?;
            let total_debit = debtors.iter().try_fold(0_u128, |sum, (_, amount)| {
                sum.checked_add(*amount)
                    .ok_or(DeCcpError::ArithmeticOverflow)
            })?;
            let total_credit = creditors.iter().try_fold(0_u128, |sum, (_, amount)| {
                sum.checked_add(*amount)
                    .ok_or(DeCcpError::ArithmeticOverflow)
            })?;
            if total_debit != total_credit {
                return Err(DeCcpError::ConservationFailure);
            }
            let (mut debit_at, mut credit_at) = (0usize, 0usize);
            while debit_at < debtors.len() && credit_at < creditors.len() {
                let amount = debtors[debit_at].1.min(creditors[credit_at].1);
                let payer = debtors[debit_at].0;
                let payee = creditors[credit_at].0;
                legs.push(ClearingLeg {
                    payer_id: payer,
                    payee_id: payee,
                    asset_id: asset,
                    amount,
                    instruction_context_digest: clearing_leg_context(
                        cycle_id,
                        &payer,
                        &payee,
                        &asset,
                        amount,
                        &obligation_root,
                    ),
                });
                debtors[debit_at].1 -= amount;
                creditors[credit_at].1 -= amount;
                if debtors[debit_at].1 == 0 {
                    debit_at += 1;
                }
                if creditors[credit_at].1 == 0 {
                    credit_at += 1;
                }
            }
        }
        let risk_debits_by_id = if cycle.mode == NettingMode::GrossGross {
            gross_risk_debits
        } else {
            risks
                .into_iter()
                .filter_map(|(participant, risk)| {
                    (risk < 0).then_some((participant, risk.unsigned_abs()))
                })
                .collect()
        };
        let risk_debits: BTreeMap<String, u128> = risk_debits_by_id
            .into_iter()
            .map(|(participant, debit)| (id_key(&participant), debit))
            .collect();
        let proposal_digest =
            netting_proposal_digest(cycle_id, cycle.mode, &obligation_root, &legs, &risk_debits);
        Ok(NettingProposal {
            cycle_id: *cycle_id,
            mode: cycle.mode,
            obligation_root,
            legs,
            risk_debits,
            proposal_digest,
        })
    }

    pub fn commit_close(
        &mut self,
        proposal: NettingProposal,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        self.authorities
            .verify(&proposal.proposal_digest, approval, now)?;
        if self.prepare_close(&proposal.cycle_id)? != proposal {
            return Err(DeCcpError::InvalidNettingProposal);
        }
        let cycle = self
            .cycles
            .get_mut(&id_key(&proposal.cycle_id))
            .ok_or(DeCcpError::UnknownCycle)?;
        cycle.status = CycleStatus::Closed;
        cycle.closed_proposal = Some(proposal);
        Ok(())
    }

    /// Policy-enforcing cycle close commit: refuses policy downgrade and under
    /// `PqcMode::On` verifies the state-bound `PqcNettingConservationProof`
    /// before marking the cycle closed.
    pub fn commit_close_for_policy(
        &mut self,
        policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
        clearing_book_id: Identifier,
        proposal: NettingProposal,
        approval: &QuorumApproval,
        pqc_conservation: Option<(
            &pqc::PqcNettingConservationProof,
            &pqc::NettingConservationOpenings,
        )>,
        now: u64,
    ) -> Result<(), DeCcpError> {
        self.authorities
            .verify(&proposal.proposal_digest, approval, now)?;
        if self.prepare_close_for_policy(
            policy,
            clearing_book_id,
            &proposal.cycle_id,
            pqc_conservation,
        )? != proposal
        {
            return Err(DeCcpError::InvalidNettingProposal);
        }
        let cycle = self
            .cycles
            .get_mut(&id_key(&proposal.cycle_id))
            .ok_or(DeCcpError::UnknownCycle)?;
        cycle.status = CycleStatus::Closed;
        cycle.closed_proposal = Some(proposal);
        Ok(())
    }

    pub fn record_cycle_settlement<P: DeFmiPort>(
        &mut self,
        cycle_id: &Identifier,
        proposal_digest: Digest32,
        receipt: DefmiSettlementReceipt,
        defmi: &P,
        now: u64,
    ) -> Result<(), DeCcpError> {
        if receipt.receipt_digest == ZERO || receipt.context_digest != proposal_digest {
            return Err(DeCcpError::InvalidSettlementReceipt);
        }
        defmi
            .verify_settlement(&proposal_digest, &receipt, now)
            .map_err(DeCcpError::DeFmiEvidenceRejected)?;
        let cycle = self
            .cycles
            .get_mut(&id_key(cycle_id))
            .ok_or(DeCcpError::UnknownCycle)?;
        if cycle.status != CycleStatus::Closed
            || cycle
                .closed_proposal
                .as_ref()
                .map(|proposal| proposal.proposal_digest)
                != Some(proposal_digest)
        {
            return Err(DeCcpError::InvalidSettlementReceipt);
        }
        cycle.status = CycleStatus::Settled;
        cycle.defmi_settlement_receipt = Some(receipt.receipt_digest);
        Ok(())
    }
}
