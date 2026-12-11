use super::support::{admission, admit, collateral, id, new_book, Defmi, Fixture};
use deccp_core::{
    guarantee_facility_approval_digest, margin_approval_digest, ClearingBook, DeCcpError,
    GuaranteeFacility, GuaranteeFacilityStatus, GuaranteeReservation, MarginUpdate, QuorumApproval,
};

#[test]
fn snapshot_restores_only_with_quorum_approval_and_intact_invariants() {
    let fixture = Fixture::new();
    let mut book = new_book(&fixture, 500);
    admit(&mut book, &fixture, admission(10, 20, 30, 50));
    book.post_collateral(collateral(14, 40, 20, 200), &Defmi, 100)
        .unwrap();
    let statement = margin_approval_digest(&id(16), &id(20), 150, 0, 0);
    book.set_margin(
        MarginUpdate {
            operation_id: id(16),
            participant_id: id(20),
            initial_margin: 150,
            variation_margin: 0,
            expected_sequence: 0,
        },
        &fixture.approval(statement),
        100,
    )
    .unwrap();
    let facility = GuaranteeFacility {
        facility_id: id(60),
        guarantor_id: id(20),
        beneficiary_subject_line_id: id(61),
        settlement_asset_id: id(70),
        capacity: 100,
        reserved: 0,
        consumed: 0,
        defmi_facility_id: id(62),
        policy_digest: id(63),
        valid_until: 900,
        sequence: 0,
        status: GuaranteeFacilityStatus::Active,
    };
    let approval = fixture.approval(guarantee_facility_approval_digest(&id(13), &facility));
    book.register_guarantee_facility(id(13), facility, &approval, &Defmi, 100)
        .unwrap();
    book.reserve_guarantee(
        GuaranteeReservation {
            operation_id: id(19),
            hold_id: id(66),
            facility_id: id(60),
            purpose_digest: id(64),
            amount: 10,
            defmi_hold_id: id(67),
            relation_proof_digest: id(65),
            expected_facility_sequence: 0,
            valid_until: 800,
        },
        &Defmi,
        100,
    )
    .unwrap();
    book.validate().unwrap();

    let snapshot = book.snapshot();
    let digest = snapshot.digest().unwrap();
    let restored = ClearingBook::restore(
        &fixture.authorities,
        snapshot.clone(),
        &fixture.approval(digest),
    )
    .unwrap();
    assert_eq!(restored.snapshot(), snapshot);
    assert_eq!(restored, book);

    // One signature is not a quorum, and a foreign authority set is refused.
    let single = QuorumApproval::sign(
        &fixture.authorities,
        digest,
        &[(fixture.keys[0].0, &fixture.keys[0].1)],
    )
    .expect("hybrid quorum");
    assert_eq!(
        ClearingBook::restore(&fixture.authorities, snapshot.clone(), &single).map(|_| ()),
        Err(DeCcpError::InsufficientQuorum)
    );
    let other = Fixture::new();
    assert_eq!(
        ClearingBook::restore(
            &other.authorities,
            snapshot.clone(),
            &other.approval(digest)
        )
        .map(|_| ()),
        Err(DeCcpError::InvalidAuthoritySet)
    );
    // An approved snapshot whose facility accounting disagrees with its holds
    // is refused even though the quorum signed it.
    let mut inflated = snapshot.clone();
    inflated
        .guarantee_facilities
        .values_mut()
        .for_each(|facility| facility.reserved = 0);
    let inflated_digest = inflated.digest().unwrap();
    assert_eq!(
        ClearingBook::restore(
            &fixture.authorities,
            inflated,
            &fixture.approval(inflated_digest)
        )
        .map(|_| ()),
        Err(DeCcpError::InvalidState)
    );
    // The digest covers every field: a changed snapshot fails the old approval.
    let mut altered = snapshot.clone();
    altered.ccp_capital_remaining += 1;
    assert_eq!(
        ClearingBook::restore(&fixture.authorities, altered, &fixture.approval(digest)).map(|_| ()),
        Err(DeCcpError::InvalidQuorumApproval)
    );

    // A host that authenticates its own storage (a consensus-committed VM
    // state) restores without a second quorum signature, but the invariants
    // still run: the same inflated snapshot is refused on that route too.
    let hosted = ClearingBook::restore_authenticated(snapshot.clone()).unwrap();
    assert_eq!(hosted, book);
    let mut inflated = snapshot;
    inflated
        .guarantee_facilities
        .values_mut()
        .for_each(|facility| facility.reserved = 0);
    assert_eq!(
        ClearingBook::restore_authenticated(inflated).map(|_| ()),
        Err(DeCcpError::InvalidState)
    );
}
