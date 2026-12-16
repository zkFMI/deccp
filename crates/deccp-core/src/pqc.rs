//! Post-quantum clearing policy binding and collateral / net-exposure proofs
//! backed by `zkfmi-crypto::pqc_proof` (SHA-512 commitments + SHAKE256 VOLE-in-the-head).

use crate::{DeCcpError, Identifier, ZERO};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zkfmi_crypto::{
    commitment::HashCommitment,
    mode::{DeploymentCryptoPolicy, ProofSecurity},
    pqc_proof::{
        prove_balance, prove_difference, prove_range, verify_balance, verify_difference,
        verify_range, AmountOpening, BalanceStatement, BalanceWitness, CommittedValue,
        DifferenceStatement, DifferenceWitness, RangeStatement, DEFAULT_PQC_PROOF_LEVEL,
    },
};

const COLLATERAL_CTX_DOMAIN: &[u8] = b"DECCP:PQC-COLLATERAL-LOCK:v2";
const EXPOSURE_CTX_DOMAIN: &[u8] = b"DECCP:PQC-NET-EXPOSURE:v1";
pub(crate) const OUTPUT_LEG_OFFSET: u32 = 0x8000_0000;

pub fn collateral_context(
    clearing_book_id: Identifier,
    member_id: Identifier,
    lot_id: Identifier,
    defmi_lock_id: Identifier,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(COLLATERAL_CTX_DOMAIN);
    hash.update(clearing_book_id);
    hash.update(member_id);
    hash.update(lot_id);
    hash.update(defmi_lock_id);
    hash.finalize().into()
}

pub fn exposure_context(
    clearing_book_id: Identifier,
    cycle_id: Identifier,
    leg_index: u32,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(EXPOSURE_CTX_DOMAIN);
    hash.update(clearing_book_id);
    hash.update(cycle_id);
    hash.update(leg_index.to_be_bytes());
    hash.finalize().into()
}

/// Canonical context parameters required by a verifier to bind a collateral
/// coverage proof to a specific clearing book, member, lot, and DeFMI lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CollateralCoverageBinding {
    pub clearing_book_id: Identifier,
    pub member_id: Identifier,
    pub collateral_lot_id: Identifier,
    pub defmi_lock_id: Identifier,
    pub margin_lot_id: Identifier,
    pub excess_lot_id: Identifier,
    pub expected_collateral: HashCommitment,
    pub expected_margin: HashCommitment,
}

/// Blinding factors allowing [`crate::ClearingBook::post_collateral_for_policy`]
/// to derive expected collateral and margin commitments directly from the
/// authenticated [`crate::CollateralLot`], DeFMI lock, and margin account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CollateralCoverageOpenings {
    pub clearing_book_id: Identifier,
    pub margin_lot_id: Identifier,
    pub excess_lot_id: Identifier,
    pub collateral_salt: [u8; zkfmi_crypto::commitment::OPENING_SALT_BYTES],
    pub margin_salt: [u8; zkfmi_crypto::commitment::OPENING_SALT_BYTES],
}

/// Blinding factors allowing [`crate::ClearingBook::prepare_close_for_policy`]
/// to derive expected input/output commitments directly from the authenticated
/// cycle obligations and netted settlement legs (+ netted offset when gross > net).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NettingConservationOpenings {
    pub input_salts: Vec<[u8; zkfmi_crypto::commitment::OPENING_SALT_BYTES]>,
    pub output_salts: Vec<[u8; zkfmi_crypto::commitment::OPENING_SALT_BYTES]>,
}

/// PQC proof that a member's locked collateral covers a committed margin obligation
/// (`collateral >= required_margin`) without exposing either amount.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcCollateralCoverageProof {
    pub policy: DeploymentCryptoPolicy,
    pub collateral: CommittedValue,
    pub required_margin: CommittedValue,
    pub excess_margin: CommittedValue,
    pub proof: Vec<u8>,
}

impl PqcCollateralCoverageProof {
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        policy: DeploymentCryptoPolicy,
        clearing_book_id: Identifier,
        member_id: Identifier,
        collateral_lot_id: Identifier,
        defmi_lock_id: Identifier,
        collateral: AmountOpening,
        margin_lot_id: Identifier,
        required_margin: AmountOpening,
        excess_lot_id: Identifier,
        excess_margin: AmountOpening,
    ) -> Result<Self, DeCcpError> {
        if clearing_book_id == ZERO
            || member_id == ZERO
            || collateral_lot_id == ZERO
            || defmi_lock_id == ZERO
            || margin_lot_id == ZERO
            || excess_lot_id == ZERO
        {
            return Err(DeCcpError::InvalidCollateral);
        }
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
        let collateral_ctx = collateral_context(
            clearing_book_id,
            member_id,
            collateral_lot_id,
            defmi_lock_id,
        );
        let margin_ctx =
            collateral_context(clearing_book_id, member_id, margin_lot_id, defmi_lock_id);
        let excess_ctx =
            collateral_context(clearing_book_id, member_id, excess_lot_id, defmi_lock_id);
        let stmt = DifferenceStatement {
            policy: policy.clone(),
            before: CommittedValue::new(
                collateral_ctx,
                collateral
                    .commit(&policy, &collateral_ctx)
                    .map_err(|_| DeCcpError::InvalidCollateral)?,
            ),
            delta: CommittedValue::new(
                margin_ctx,
                required_margin
                    .commit(&policy, &margin_ctx)
                    .map_err(|_| DeCcpError::InvalidCollateral)?,
            ),
            after: CommittedValue::new(
                excess_ctx,
                excess_margin
                    .commit(&policy, &excess_ctx)
                    .map_err(|_| DeCcpError::InvalidCollateral)?,
            ),
        };
        let witness = DifferenceWitness {
            before: collateral,
            delta: required_margin,
            after: excess_margin,
        };
        let proof = prove_difference(DEFAULT_PQC_PROOF_LEVEL, &stmt, &witness)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
        Ok(Self {
            policy,
            collateral: stmt.before,
            required_margin: stmt.delta,
            excess_margin: stmt.after,
            proof,
        })
    }

    pub fn verify(
        &self,
        expected_policy: &DeploymentCryptoPolicy,
        binding: &CollateralCoverageBinding,
    ) -> Result<(), DeCcpError> {
        if binding.clearing_book_id == ZERO
            || binding.member_id == ZERO
            || binding.collateral_lot_id == ZERO
            || binding.defmi_lock_id == ZERO
            || binding.margin_lot_id == ZERO
            || binding.excess_lot_id == ZERO
        {
            return Err(DeCcpError::InvalidCollateral);
        }
        expected_policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
        expected_policy
            .require_same(&self.policy)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
        let expected_collateral_ctx = collateral_context(
            binding.clearing_book_id,
            binding.member_id,
            binding.collateral_lot_id,
            binding.defmi_lock_id,
        );
        let expected_margin_ctx = collateral_context(
            binding.clearing_book_id,
            binding.member_id,
            binding.margin_lot_id,
            binding.defmi_lock_id,
        );
        let expected_excess_ctx = collateral_context(
            binding.clearing_book_id,
            binding.member_id,
            binding.excess_lot_id,
            binding.defmi_lock_id,
        );
        if self.collateral.object_context != expected_collateral_ctx
            || self.collateral.commitment != binding.expected_collateral.0.to_vec()
            || self.required_margin.object_context != expected_margin_ctx
            || self.required_margin.commitment != binding.expected_margin.0.to_vec()
            || self.excess_margin.object_context != expected_excess_ctx
        {
            return Err(DeCcpError::InvalidCollateral);
        }
        let stmt = DifferenceStatement {
            policy: self.policy.clone(),
            before: self.collateral.clone(),
            delta: self.required_margin.clone(),
            after: self.excess_margin.clone(),
        };
        verify_difference(DEFAULT_PQC_PROOF_LEVEL, &stmt, &self.proof)
            .map_err(|_| DeCcpError::InvalidCollateral)
    }
}

/// PQC conservation proof for a multilateral netting cycle: total gross obligations in
/// equal total net settlement obligations + netted offsets out.
///
/// Every input/output commitment context is deterministically bound to
/// `(clearing_book_id, cycle_id, leg_index)` and recomputed during verification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcNettingConservationProof {
    pub policy: DeploymentCryptoPolicy,
    pub clearing_book_id: Identifier,
    pub cycle_id: Identifier,
    pub inputs: Vec<CommittedValue>,
    pub outputs: Vec<CommittedValue>,
    pub proof: Vec<u8>,
}

impl PqcNettingConservationProof {
    pub fn prove(
        policy: DeploymentCryptoPolicy,
        clearing_book_id: Identifier,
        cycle_id: Identifier,
        inputs: Vec<AmountOpening>,
        outputs: Vec<AmountOpening>,
    ) -> Result<Self, DeCcpError> {
        if clearing_book_id == ZERO || cycle_id == ZERO || inputs.is_empty() || outputs.is_empty() {
            return Err(DeCcpError::InvalidCollateral);
        }
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
        let mut in_comms = Vec::with_capacity(inputs.len());
        for (idx, opening) in inputs.iter().enumerate() {
            let ctx = exposure_context(clearing_book_id, cycle_id, idx as u32);
            let comm = opening
                .commit(&policy, &ctx)
                .map_err(|_| DeCcpError::InvalidCollateral)?;
            in_comms.push(CommittedValue::new(ctx, comm));
        }
        let mut out_comms = Vec::with_capacity(outputs.len());
        for (idx, opening) in outputs.iter().enumerate() {
            let ctx = exposure_context(
                clearing_book_id,
                cycle_id,
                OUTPUT_LEG_OFFSET
                    .checked_add(idx as u32)
                    .ok_or(DeCcpError::InvalidCollateral)?,
            );
            let comm = opening
                .commit(&policy, &ctx)
                .map_err(|_| DeCcpError::InvalidCollateral)?;
            out_comms.push(CommittedValue::new(ctx, comm));
        }
        let stmt = BalanceStatement {
            policy: policy.clone(),
            inputs: in_comms.clone(),
            outputs: out_comms.clone(),
        };
        let proof = prove_balance(
            DEFAULT_PQC_PROOF_LEVEL,
            &stmt,
            &BalanceWitness { inputs, outputs },
        )
        .map_err(|_| DeCcpError::InvalidCollateral)?;
        Ok(Self {
            policy,
            clearing_book_id,
            cycle_id,
            inputs: in_comms,
            outputs: out_comms,
            proof,
        })
    }

    pub fn verify(
        &self,
        expected_policy: &DeploymentCryptoPolicy,
        expected_book_id: Identifier,
        expected_cycle_id: Identifier,
        expected_inputs: &[HashCommitment],
        expected_outputs: &[HashCommitment],
    ) -> Result<(), DeCcpError> {
        if expected_book_id == ZERO
            || expected_cycle_id == ZERO
            || self.clearing_book_id != expected_book_id
            || self.cycle_id != expected_cycle_id
            || expected_inputs.is_empty()
            || expected_outputs.is_empty()
            || self.inputs.len() != expected_inputs.len()
            || self.outputs.len() != expected_outputs.len()
        {
            return Err(DeCcpError::InvalidCollateral);
        }
        expected_policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
        expected_policy
            .require_same(&self.policy)
            .map_err(|_| DeCcpError::InvalidCollateral)?;
        for (idx, (actual, expected)) in self.inputs.iter().zip(expected_inputs).enumerate() {
            let ctx = exposure_context(expected_book_id, expected_cycle_id, idx as u32);
            if actual.object_context != ctx || actual.commitment != expected.0.to_vec() {
                return Err(DeCcpError::InvalidCollateral);
            }
        }
        for (idx, (actual, expected)) in self.outputs.iter().zip(expected_outputs).enumerate() {
            let ctx = exposure_context(
                expected_book_id,
                expected_cycle_id,
                OUTPUT_LEG_OFFSET
                    .checked_add(idx as u32)
                    .ok_or(DeCcpError::InvalidCollateral)?,
            );
            if actual.object_context != ctx || actual.commitment != expected.0.to_vec() {
                return Err(DeCcpError::InvalidCollateral);
            }
        }
        let stmt = BalanceStatement {
            policy: self.policy.clone(),
            inputs: self.inputs.clone(),
            outputs: self.outputs.clone(),
        };
        verify_balance(DEFAULT_PQC_PROOF_LEVEL, &stmt, &self.proof)
            .map_err(|_| DeCcpError::InvalidCollateral)
    }
}

/// Prove and verify a bounded non-negative PQC clearing amount commitment.
pub fn prove_pqc_lot_amount(
    policy: &DeploymentCryptoPolicy,
    context: [u8; 32],
    opening: &AmountOpening,
) -> Result<(HashCommitment, Vec<u8>), DeCcpError> {
    let comm = opening
        .commit(policy, &context)
        .map_err(|_| DeCcpError::InvalidCollateral)?;
    let stmt = RangeStatement {
        policy: policy.clone(),
        target: CommittedValue::new(context, comm),
        bit_width: 64,
    };
    let proof = prove_range(DEFAULT_PQC_PROOF_LEVEL, &stmt, opening)
        .map_err(|_| DeCcpError::InvalidCollateral)?;
    Ok((comm, proof))
}

pub fn verify_pqc_lot_amount(
    policy: &DeploymentCryptoPolicy,
    context: [u8; 32],
    commitment: HashCommitment,
    proof: &[u8],
) -> Result<(), DeCcpError> {
    let stmt = RangeStatement {
        policy: policy.clone(),
        target: CommittedValue::new(context, commitment),
        bit_width: 64,
    };
    verify_range(DEFAULT_PQC_PROOF_LEVEL, &stmt, proof).map_err(|_| DeCcpError::InvalidCollateral)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkfmi_crypto::{mode::PqcMode, suite::Version};

    #[test]
    fn pqc_collateral_coverage_and_netting_conservation_bind_canonical_context() {
        let policy = DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "deccp-pqc-test".to_owned(),
            mode: PqcMode::On,
        };
        let book = [0x01; 32];
        let member = [0x02; 32];
        let lock_id = [0x44; 32];
        let cov = PqcCollateralCoverageProof::prove(
            policy.clone(),
            book,
            member,
            [0x10; 32],
            lock_id,
            AmountOpening::generate(500).unwrap(),
            [0x11; 32],
            AmountOpening::generate(320).unwrap(),
            [0x12; 32],
            AmountOpening::generate(180).unwrap(),
        )
        .unwrap();
        let binding = CollateralCoverageBinding {
            clearing_book_id: book,
            member_id: member,
            collateral_lot_id: [0x10; 32],
            defmi_lock_id: lock_id,
            margin_lot_id: [0x11; 32],
            excess_lot_id: [0x12; 32],
            expected_collateral: HashCommitment(
                cov.collateral.commitment.clone().try_into().unwrap(),
            ),
            expected_margin: HashCommitment(
                cov.required_margin.commitment.clone().try_into().unwrap(),
            ),
        };
        cov.verify(&policy, &binding).unwrap();

        // Swapping member or DeFMI lock ID must fail.
        let mut wrong_member = binding;
        wrong_member.member_id = [0x99; 32];
        assert!(cov.verify(&policy, &wrong_member).is_err());
        let mut wrong_lock = binding;
        wrong_lock.defmi_lock_id = [0x88; 32];
        assert!(cov.verify(&policy, &wrong_lock).is_err());

        let cycle = [0x09; 32];
        let net = PqcNettingConservationProof::prove(
            policy.clone(),
            book,
            cycle,
            vec![
                AmountOpening::generate(120).unwrap(),
                AmountOpening::generate(80).unwrap(),
            ],
            vec![
                AmountOpening::generate(50).unwrap(),
                AmountOpening::generate(150).unwrap(),
            ],
        )
        .unwrap();
        let expected_in: Vec<HashCommitment> = net
            .inputs
            .iter()
            .map(|c| HashCommitment(c.commitment.clone().try_into().unwrap()))
            .collect();
        let expected_out: Vec<HashCommitment> = net
            .outputs
            .iter()
            .map(|c| HashCommitment(c.commitment.clone().try_into().unwrap()))
            .collect();
        net.verify(&policy, book, cycle, &expected_in, &expected_out)
            .unwrap();

        // Swapping cycle_id in proof or verifier expectation must fail.
        let mut forged = net.clone();
        forged.cycle_id = [0x77; 32];
        assert!(forged
            .verify(&policy, book, [0x77; 32], &expected_in, &expected_out)
            .is_err());
        assert!(net
            .verify(&policy, book, [0x77; 32], &expected_in, &expected_out)
            .is_err());
    }
}
