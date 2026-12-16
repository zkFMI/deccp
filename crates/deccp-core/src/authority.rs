use std::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;

use serde::{Deserialize, Serialize};
use zkfmi_crypto::{
    hybrid::signature::{HybridSigner, HybridVerifier},
    key::{KeyId, KeyPurpose, KeyRecord},
    suite::{Suite, SuiteId, Version},
    traits::Signer as _,
};

use crate::{digest_fields, DeCcpError, Digest32, Identifier, SignatureBytes, ZERO};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityMember {
    pub member_id: Identifier,
    pub key: KeyRecord,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthoritySet {
    pub epoch: u64,
    pub threshold: u16,
    pub members: Vec<AuthorityMember>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthoritySignature {
    pub member_id: Identifier,
    pub key_id: KeyId,
    pub key_version: u32,
    pub signature: SignatureBytes,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuorumApproval {
    pub version: Version,
    pub suite: Suite,
    pub authority_epoch: u64,
    pub authority_digest: Digest32,
    pub statement_digest: Digest32,
    pub signatures: Vec<AuthoritySignature>,
}

impl AuthoritySet {
    pub fn validate(&self) -> Result<(), DeCcpError> {
        if self.epoch == 0
            || self.threshold == 0
            || self.threshold as usize > self.members.len()
            || self.members.is_empty()
            || self.members.len() > 64
        {
            return Err(DeCcpError::InvalidAuthoritySet);
        }
        let mut ids = BTreeSet::new();
        let mut participants = BTreeSet::new();
        let mut key_ids = BTreeSet::new();
        let mut classical = BTreeSet::new();
        let mut pq = BTreeSet::new();
        for member in &self.members {
            let key = &member.key;
            if member.member_id == ZERO
                || key.validate().is_err()
                || key.suite != Suite::new(SuiteId::Ed25519MlDsa65)
                || key.purpose != KeyPurpose::Governance
                || !ids.insert(member.member_id)
                || !participants.insert(key.participant_id.clone())
                || !key_ids.insert(key.key_id.clone())
            {
                return Err(DeCcpError::InvalidAuthoritySet);
            }
            let public: [u8; 32] = key.public_key[..32]
                .try_into()
                .map_err(|_| DeCcpError::InvalidAuthoritySet)?;
            if public == ZERO
                || VerifyingKey::from_bytes(&public).is_err()
                || key.public_key[32..].iter().all(|byte| *byte == 0)
                || !classical.insert(public)
                || !pq.insert(key.public_key[32..].to_vec())
            {
                return Err(DeCcpError::InvalidAuthoritySet);
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Digest32, DeCcpError> {
        self.validate()?;
        let encoded = serde_json::to_vec(self).map_err(|_| DeCcpError::InvalidAuthoritySet)?;
        Ok(digest_fields(b"DECCP:HYBRID-AUTHORITY:v2", &[&encoded]))
    }

    fn signing_message(
        &self,
        statement: &Digest32,
        member: &Identifier,
    ) -> Result<Digest32, DeCcpError> {
        Ok(digest_fields(
            b"DECCP:HYBRID-APPROVAL:v2",
            &[&self.digest()?, member, statement],
        ))
    }

    /// The caller supplies the authoritative execution time, never a request timestamp.
    pub fn verify(
        &self,
        statement: &Digest32,
        approval: &QuorumApproval,
        now: u64,
    ) -> Result<(), DeCcpError> {
        self.verify_at(statement, approval, Some(now))
    }

    /// Integrity-only verification for explicitly requested snapshot restoration.
    /// Every subsequent operation still uses the current execution-time key checks.
    pub(crate) fn verify_archived(
        &self,
        statement: &Digest32,
        approval: &QuorumApproval,
    ) -> Result<(), DeCcpError> {
        self.verify_at(statement, approval, None)
    }

    fn verify_at(
        &self,
        statement: &Digest32,
        approval: &QuorumApproval,
        now: Option<u64>,
    ) -> Result<(), DeCcpError> {
        self.validate()?;
        if approval.suite != Suite::new(SuiteId::Ed25519MlDsa65)
            || approval.authority_epoch != self.epoch
            || approval.authority_digest != self.digest()?
            || &approval.statement_digest != statement
            || approval.signatures.len() > self.members.len()
        {
            return Err(DeCcpError::InvalidQuorumApproval);
        }
        let mut signers = BTreeSet::new();
        for signed in &approval.signatures {
            if !signers.insert(signed.member_id) {
                return Err(DeCcpError::InvalidQuorumApproval);
            }
            let member = self
                .members
                .iter()
                .find(|member| member.member_id == signed.member_id)
                .ok_or(DeCcpError::InvalidQuorumApproval)?;
            let key = &member.key;
            if signed.key_id != key.key_id
                || signed.key_version != key.key_version
                || now.is_some_and(|at| key.valid_at(at).is_err())
            {
                return Err(DeCcpError::InvalidQuorumApproval);
            }
            HybridVerifier
                .verify_hybrid(
                    KeyPurpose::Governance,
                    &key.public_key,
                    &self.signing_message(statement, &signed.member_id)?,
                    &signed.signature,
                )
                .map_err(|_| DeCcpError::InvalidQuorumApproval)?;
        }
        if signers.len() < self.threshold as usize {
            return Err(DeCcpError::InsufficientQuorum);
        }
        Ok(())
    }
}

impl QuorumApproval {
    pub fn sign(
        authorities: &AuthoritySet,
        statement_digest: Digest32,
        signers: &[(Identifier, &HybridSigner)],
    ) -> Result<Self, DeCcpError> {
        authorities.validate()?;
        let mut seen = BTreeSet::new();
        let mut signatures = Vec::new();
        for (member_id, signer) in signers {
            let member = authorities
                .members
                .iter()
                .find(|member| member.member_id == *member_id)
                .ok_or(DeCcpError::InvalidQuorumApproval)?;
            if !seen.insert(*member_id) || signer.public_key() != member.key.public_key {
                return Err(DeCcpError::InvalidQuorumApproval);
            }
            let signature = signer
                .sign_hybrid(
                    KeyPurpose::Governance,
                    &authorities.signing_message(&statement_digest, member_id)?,
                )
                .map_err(|_| DeCcpError::InvalidQuorumApproval)?;
            signatures.push(AuthoritySignature {
                member_id: *member_id,
                key_id: member.key.key_id.clone(),
                key_version: member.key.key_version,
                signature,
            });
        }
        Ok(Self {
            version: Version::V1,
            suite: Suite::new(SuiteId::Ed25519MlDsa65),
            authority_epoch: authorities.epoch,
            authority_digest: authorities.digest()?,
            statement_digest,
            signatures,
        })
    }
}
