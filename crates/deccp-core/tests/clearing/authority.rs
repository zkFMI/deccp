use super::support::{admission, new_book, Defmi, Eligibility, Fixture};
use deccp_core::{ClearingBook, DeCcpError, QuorumApproval};

#[test]
fn admission_uses_consensus_time_and_rejects_future_expired_or_replayed_requests() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    let request = admission(10, 20, 30, 40);
    let approval = fixture.approval(request.statement_digest().unwrap());

    book.admit_participant(request.clone(), &Eligibility, &approval, &Defmi, 101)
        .unwrap();
    assert_eq!(
        book.participant(&request.participant_id)
            .unwrap()
            .admitted_at,
        101
    );
    let after = book.snapshot();
    assert_eq!(
        book.admit_participant(request, &Eligibility, &approval, &Defmi, 102),
        Err(DeCcpError::ReplayOrStaleOperation)
    );
    assert_eq!(book.snapshot(), after);

    let mut book = new_book(&fixture, 100);
    let mut future = admission(11, 21, 31, 40);
    future.admitted_at = 101;
    let approval = fixture.approval(future.statement_digest().unwrap());
    let before = book.snapshot();
    assert_eq!(
        book.admit_participant(future, &Eligibility, &approval, &Defmi, 100),
        Err(DeCcpError::ReplayOrStaleOperation)
    );
    assert_eq!(book.snapshot(), before);

    let mut expired = admission(12, 22, 32, 40);
    expired.eligibility.valid_until = 100;
    let approval = fixture.approval(expired.statement_digest().unwrap());
    assert_eq!(
        book.admit_participant(expired, &Eligibility, &approval, &Defmi, 101),
        Err(DeCcpError::ReplayOrStaleOperation)
    );
    assert_eq!(book.snapshot(), before);
}

#[test]
fn hybrid_authority_rejects_bad_components_epochs_and_expired_keys_without_state_change() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 100);
    let request = admission(10, 20, 30, 40);
    let statement = request.statement_digest().unwrap();
    let good = fixture.approval(statement);
    let before = book.snapshot();
    for mutation in 0..10 {
        let mut bad = good.clone();
        match mutation {
            0 => bad.signatures[0].signature.pq.clear(),
            1 => bad.signatures[0].signature.pq[0] ^= 1,
            2 => bad.signatures[0].signature.classical.clear(),
            3 => bad.signatures[0].signature.classical[0] ^= 1,
            4 => bad.authority_epoch += 1,
            5 => bad.authority_digest[0] ^= 1,
            6 => bad.signatures[0].key_version += 1,
            7 => bad.signatures[1] = bad.signatures[0].clone(),
            8 => {
                bad.signatures.pop();
            }
            _ => bad.suite = zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::Ed25519),
        }
        assert!(book
            .admit_participant(request.clone(), &Eligibility, &bad, &Defmi, 100)
            .is_err());
        assert_eq!(book.snapshot(), before, "mutation {mutation}");
    }
    for revoked in [false, true] {
        let mut expired = Fixture::new();
        for member in &mut expired.authorities.members {
            if revoked {
                member.key.revoked_at = Some(100);
            } else {
                member.key.not_after = 100;
            }
        }
        let mut expired_book = new_book(&expired, 100);
        let before = expired_book.snapshot();
        let approval = expired.approval(statement);
        assert!(expired_book
            .admit_participant(request.clone(), &Eligibility, &approval, &Defmi, 100)
            .is_err());
        assert_eq!(expired_book.snapshot(), before);
        // Archive integrity does not extend an expired key's execution authority.
        let snapshot = expired_book.snapshot();
        let checkpoint = expired.approval(snapshot.digest().unwrap());
        assert_eq!(
            ClearingBook::restore(&expired.authorities, snapshot, &checkpoint).unwrap(),
            expired_book
        );
    }
    let mut repeated = fixture.authorities.clone();
    let pq = repeated.members[0].key.public_key[32..].to_vec();
    repeated.members[1].key.public_key[32..].copy_from_slice(&pq);
    assert_eq!(repeated.validate(), Err(DeCcpError::InvalidAuthoritySet));
    let mut wrong_purpose = fixture.authorities.clone();
    wrong_purpose.members[0].key.purpose = zkfmi_crypto::key::KeyPurpose::Attestation;
    assert_eq!(
        wrong_purpose.validate(),
        Err(DeCcpError::InvalidAuthoritySet)
    );
    let mut legacy = serde_json::to_value(&good).unwrap();
    legacy.as_object_mut().unwrap().remove("suite");
    assert!(serde_json::from_value::<QuorumApproval>(legacy).is_err());
    book.admit_participant(request.clone(), &Eligibility, &good, &Defmi, 100)
        .unwrap();
    let after = book.snapshot();
    assert!(book
        .admit_participant(request, &Eligibility, &good, &Defmi, 100)
        .is_err());
    assert_eq!(book.snapshot(), after);
}
