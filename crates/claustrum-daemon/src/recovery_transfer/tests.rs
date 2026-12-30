use serde_json::json;

use super::*;

const OWN_FP: &str = "300c9c9603b92a4b39ed3958bf924011";
const PEER_FP: &str = "75877bb41d393b5fb8455ce60ecd8dda";
const THIRD_FP: &str = "648aa5c579fb30f38af744d97d6ec840";
const OWN_BOX: &str = "11111111111111111111111111111111";
const PEER_BOX: &str = "22222222222222222222222222222222";
const THIRD_BOX: &str = "33333333333333333333333333333333";
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PROCESS: &str = "cccccccccccccccccccccccccccccccc";
const PAIRING: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:1";
const NEW_PAIRING: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:2";

fn member(fp: &str) -> String {
    format!("fed-computer:{fp}")
}

fn paired(fp: &str, pairing: &str, sharing: bool) -> VaultSharingSnapshot {
    VaultSharingSnapshot {
        own_fingerprint: OWN_FP.into(),
        members: if sharing {
            vec![credentials_core::federation::VaultSharingMember {
                member_id: member(fp),
                pairing_id: pairing.into(),
            }]
        } else {
            vec![]
        },
        enabled: sharing,
        devices: vec![(fp.into(), pairing.into())],
        computers: vec![(fp.into(), pairing.into())],
        unrecognised: vec![],
        tombstones: vec![],
        returned: vec![],
    }
}

fn peers(fp: &str, machine: &str, pairing: &str, version: &str) -> Arc<Value> {
    Arc::new(json!({"peers":[{
        "fingerprint":fp, "class":"computer", "machine_id":machine, "pairing_id":pairing,
        "key_record":{"keys":{"fleet_record_ed25519":{"pub":"ab".repeat(32),"version":version}}}
    }]}))
}

fn roster() -> Value {
    let recording: Value = serde_json::from_str(include_str!(
        "../../../credentials-module/tests/fixtures/callosum/computers-read-v1.5/cases.json"
    ))
    .unwrap();
    let mut reply = recording["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "claustrum")
        .unwrap()["reply"]
        .clone();
    reply["self"]["fingerprint"] = json!(OWN_FP);
    reply
}

fn local(fleet: &str, removed: bool) -> LocalFacts {
    LocalFacts {
        generation: 0,
        fleet: fleet.into(),
        removed,
        member: member(OWN_FP),
        public_key_id: "abcdef0123456789".into(),
        recovery_key_id: Some(KEY.into()),
    }
}

fn ready() -> PeerEvidence {
    let evidence = PeerEvidence::default();
    evidence.set_box(OWN_BOX);
    evidence.pairing_observed(Some(paired(PEER_FP, PAIRING, true)), Some(false));
    evidence.pairing_committed();
    evidence.peers_observed(Some(peers(PEER_FP, PEER_BOX, PAIRING, "1")));
    evidence.names_observed(Some(Roster::decode(&roster()).unwrap()));
    evidence.local_observed(Some(local(FLEET, false)));
    evidence
}

fn selected(evidence: &PeerEvidence, side: Side) -> Result<Candidate, EvidenceError> {
    PeerEvidence::candidate(&evidence.lock(), side, &member(PEER_FP))
}

#[test]
fn roster_joins_both_identities_not_row_order_or_a_single_shared_value() {
    let evidence = ready();
    let original = selected(&evidence, Side::Receiver).unwrap();
    assert_eq!(original.peer().name, "Work Desk");
    let mut reversed = roster();
    reversed["computers"].as_array_mut().unwrap().reverse();
    evidence.names_observed(Some(Roster::decode(&reversed).unwrap()));
    assert!(selected(&evidence, Side::Receiver).unwrap() == original);

    let mut swapped = roster();
    swapped["computers"][0]["machine_id"] = json!(THIRD_BOX);
    swapped["computers"][1]["machine_id"] = json!(PEER_BOX);
    assert_eq!(swapped["computers"][1]["fingerprint"], THIRD_FP);
    evidence.names_observed(Some(Roster::decode(&swapped).unwrap()));
    assert_eq!(
        selected(&evidence, Side::Receiver).err(),
        Some(EvidenceError::Ineligible)
    );

    for (field, own) in [("fingerprint", OWN_FP), ("machine_id", OWN_BOX)] {
        assert!(Roster::decode(&roster()).is_ok());
        let mut duplicate = roster();
        duplicate["computers"][0][field] = json!(own);
        assert_eq!(
            Roster::decode(&duplicate).err(),
            Some(EvidenceError::Ineligible)
        );
    }

    // HubBindings alone excludes the own box, not the own fingerprint.
    let evidence = ready();
    evidence.pairing_observed(Some(paired(OWN_FP, PAIRING, true)), Some(false));
    evidence.pairing_committed();
    evidence.peers_observed(Some(peers(OWN_FP, PEER_BOX, PAIRING, "1")));
    let state = evidence.lock();
    assert!(HubBindings::join(
        OWN_BOX,
        state.paired.as_deref().unwrap(),
        state.peers.as_deref().unwrap()
    )
    .unwrap()
    .bindings()
    .any(|binding| binding.member_id == member(OWN_FP)));
    assert!(state.candidates.is_empty());
}

#[test]
fn names_are_cleaned_and_checked_locally_without_becoming_cross_peer_proof() {
    let evidence = ready();
    let mut dirty = roster();
    dirty["self"]["name"] = json!("👩\u{200d}💻");
    dirty["computers"][0]["name"] = json!("Stu\u{00ad}dio-2");
    evidence.names_observed(Some(Roster::decode(&dirty).unwrap()));
    let candidate = selected(&evidence, Side::Receiver).unwrap();
    assert_eq!(candidate.own().name, "👩💻");
    assert_eq!(candidate.peer().name, "Studio-2");
    let mut offer = Offer {
        process_id: PROCESS.into(),
        fleet_id: FLEET.into(),
        recovery_key_id: KEY.into(),
        sender_binding_sha256: "dd".repeat(32),
        issued_at_ms: 10,
        sender: Endpoint {
            name: "Studio".into(),
            ..candidate.peer().clone()
        },
        receiver: Endpoint {
            name: "Home Desk".into(),
            ..candidate.own().clone()
        },
    };
    assert_eq!(candidate.check_offer(&offer, KEY), Ok(()));
    offer.fleet_id = KEY.into();
    assert_eq!(
        candidate.check_offer(&offer, KEY),
        Err(EvidenceError::ReplyInvalid)
    );
    offer.fleet_id = FLEET.into();
    let original = offer.clone();
    for (computer, machine, name) in [
        (member(OWN_FP), PEER_BOX, "Studio"), // Shared fingerprint only.
        (member(PEER_FP), OWN_BOX, "Studio"), // Shared machine only.
        (member(THIRD_FP), THIRD_BOX, "Studio"), // Names cannot establish identity.
        (member(PEER_FP), PEER_BOX, "Stu\u{00ad}dio"), // Offered names must already be clean.
    ] {
        assert_eq!(candidate.check_offer(&original, KEY), Ok(()));
        offer.sender = Endpoint {
            computer,
            machine_id: machine.into(),
            name: name.into(),
        };
        assert_eq!(
            candidate.check_offer(&offer, KEY),
            Err(EvidenceError::ReplyInvalid)
        );
    }

    for unusable in [
        Value::Null,
        json!("\u{00ad}"),
        json!("Studio-2"),
        json!("Stud\u{00ad}io-2"),
    ] {
        evidence.names_observed(Some(Roster::decode(&dirty).unwrap()));
        assert!(selected(&evidence, Side::Receiver).is_ok());
        let mut bad = dirty.clone();
        bad["self"]["name"] = unusable;
        evidence.names_observed(Some(Roster::decode(&bad).unwrap()));
        assert_eq!(
            selected(&evidence, Side::Receiver).err(),
            Some(EvidenceError::Ineligible)
        );
    }
    let mut no_name = dirty;
    no_name["computers"][0]
        .as_object_mut()
        .unwrap()
        .remove("name");
    evidence.names_observed(Some(Roster::decode(&no_name).unwrap()));
    assert_eq!(
        selected(&evidence, Side::Receiver).err(),
        Some(EvidenceError::Ineligible)
    );
}

#[test]
fn a_change_and_return_does_not_restore_either_frozen_candidate() {
    let evidence = ready();
    let mut previous = selected(&evidence, Side::Giver).unwrap();
    let mut check_retired = || {
        let current = selected(&evidence, Side::Giver).unwrap();
        assert!(current.generation > previous.generation);
        assert_ne!(
            current.binding_digest(PROCESS, KEY).unwrap(),
            previous.binding_digest(PROCESS, KEY).unwrap()
        );
        previous = current;
    };

    // Neither pairing snapshot has been published, but the observer has already
    // seen sharing turn off. Receiving the restored view does not commit it.
    evidence.pairing_observed(Some(paired(PEER_FP, PAIRING, false)), Some(false));
    evidence.pairing_observed(Some(paired(PEER_FP, PAIRING, true)), Some(false));
    assert_eq!(
        selected(&evidence, Side::Giver).err(),
        Some(EvidenceError::Unavailable)
    );
    evidence.pairing_committed();
    check_retired();

    evidence.pairing_observed(Some(paired(PEER_FP, NEW_PAIRING, true)), Some(false));
    evidence.pairing_committed();
    assert_eq!(
        selected(&evidence, Side::Giver).err(),
        Some(EvidenceError::Ineligible)
    );
    evidence.pairing_observed(Some(paired(PEER_FP, PAIRING, true)), Some(false));
    evidence.pairing_committed();
    check_retired();

    evidence.peers_observed(Some(peers(PEER_FP, PEER_BOX, PAIRING, "2")));
    evidence.peers_observed(Some(peers(PEER_FP, PEER_BOX, PAIRING, "1")));
    check_retired();

    let mut rename = roster();
    rename["computers"][0]["name"] = json!("Work\u{00ad} Desk");
    evidence.names_observed(Some(Roster::decode(&rename).unwrap()));
    // The display did not change; the raw name did.
    assert_eq!(
        selected(&evidence, Side::Receiver).unwrap().peer().name,
        "Work Desk"
    );
    evidence.names_observed(Some(Roster::decode(&roster()).unwrap()));
    check_retired();

    evidence.local_observed(Some(local("", false)));
    assert_eq!(
        selected(&evidence, Side::Giver).err(),
        Some(EvidenceError::Ineligible)
    );
    evidence.local_observed(Some(local(KEY, false)));
    assert_eq!(selected(&evidence, Side::Receiver).unwrap().fleet(), KEY);
    evidence.local_observed(Some(local(FLEET, false)));
    check_retired();

    evidence.pairing_observed(Some(paired(PEER_FP, PAIRING, true)), Some(true));
    assert_eq!(
        selected(&evidence, Side::Giver).err(),
        Some(EvidenceError::KeyUnavailable)
    );
    assert_eq!(
        selected(&evidence, Side::Receiver).err(),
        Some(EvidenceError::ComputerRemoved)
    );
    evidence.pairing_observed(Some(paired(PEER_FP, PAIRING, true)), Some(false));
    evidence.pairing_committed();
    check_retired();

    evidence.local_observed(Some(local(FLEET, true)));
    assert_eq!(
        selected(&evidence, Side::Giver).err(),
        Some(EvidenceError::KeyUnavailable)
    );
    assert_eq!(
        selected(&evidence, Side::Receiver).err(),
        Some(EvidenceError::ComputerRemoved)
    );
    evidence.local_observed(Some(local(FLEET, false)));
    check_retired();

    evidence.peers_observed(None);
    assert_eq!(
        selected(&evidence, Side::Giver).err(),
        Some(EvidenceError::Unavailable)
    );
    evidence.peers_observed(Some(peers(PEER_FP, PEER_BOX, PAIRING, "1")));
    check_retired();
}

#[test]
fn a_local_change_reversed_between_reads_still_retires_the_offer() {
    use credentials_core::recovery::{
        recovery_key_id, RecoveryChange, RecoveryChangeActor, RecoveryKey,
    };

    let (_, _, store, _, _root) = crate::tests::scoped_rig_with_db(31);
    store
        .learn_federation_self_member_if_unset(&member(OWN_FP))
        .unwrap();
    store.fleet_name_current(FLEET).unwrap();
    store.ensure_fleet_keys(42).unwrap();
    let key = RecoveryKey::new([45; 32]);
    store
        .stage_recovery_key(RecoveryChange::Created, &key)
        .unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::Vault)
        .unwrap();
    let id = recovery_key_id(&key);
    let evidence = ready();
    let sample = || {
        evidence.local_observed(Some(transfer_local_facts(&store).unwrap()));
        selected(&evidence, Side::Giver).unwrap()
    };
    let first = sample();
    let digest = first.binding_digest(PROCESS, &id).unwrap();
    assert_eq!(first.check_local(&store), Ok(()));
    assert!(first == sample());

    store.record_removal_from_account(true).unwrap();
    store.record_removal_from_account(false).unwrap();
    assert_eq!(first.check_local(&store), Err(EvidenceError::Changed));
    let second = sample();
    assert_ne!(second.binding_digest(PROCESS, &id).unwrap(), digest);
    assert_eq!(second.check_local(&store), Ok(()));

    store
        .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([46; 32]))
        .unwrap();
    store.discard_pending_recovery_key().unwrap();
    assert_eq!(second.check_local(&store), Err(EvidenceError::Changed));
    assert!(sample().generation > second.generation);
}

#[test]
fn refusal_not_ready_or_unanswered_is_not_a_positive_roster_read() {
    let evidence = ready();
    assert!(evidence.check_keys_read(Some((*peers(PEER_FP, PEER_BOX, PAIRING, "1")).clone())));
    let mut incompatible = (*peers(PEER_FP, PEER_BOX, PAIRING, "2")).clone();
    assert!(!evidence.check_keys_read(Some(incompatible.clone())));
    incompatible["code"] = json!("fed_not_ready");
    assert!(!evidence.check_keys_read(Some(incompatible)));
    assert!(!evidence.check_keys_read(None));
    assert!(!evidence.check_pairing_read(None));
    assert!(!evidence.check_pairing_read(Some(json!({"error":{"code":"fed_not_authorized"}}))));
    assert_eq!(
        Roster::decode(&json!({"code":"fed_not_ready","computers":[]})).err(),
        Some(EvidenceError::Unavailable)
    );
    assert_eq!(
        Roster::decode(&json!({"computers":[]})).err(),
        Some(EvidenceError::Unavailable)
    );
}

#[test]
fn a_fresh_removal_read_retires_the_candidate_before_the_watch_catches_up() {
    let evidence = ready();
    let recording: Value = serde_json::from_str(include_str!(
        "../../../credentials-module/tests/fixtures/callosum/paired-devices-v9/cases.json"
    ))
    .unwrap();
    let mut reply = recording["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "empty")
        .unwrap()["reply"]
        .clone();
    reply["devices"] = json!([{
        "class":"computer", "fingerprint":PEER_FP, "pairing_id":PAIRING,
        "shares":[{"share":"vault","enabled":true}]
    }]);
    assert!(evidence.check_pairing_read(Some(reply.clone())));
    let before = selected(&evidence, Side::Receiver).unwrap();

    reply["self"]["removed_from_account"] = json!(true);
    assert!(!evidence.check_pairing_read(Some(reply.clone())));
    assert_eq!(
        selected(&evidence, Side::Giver).err(),
        Some(EvidenceError::KeyUnavailable)
    );
    assert_eq!(
        selected(&evidence, Side::Receiver).err(),
        Some(EvidenceError::ComputerRemoved)
    );

    reply["self"]
        .as_object_mut()
        .unwrap()
        .remove("removed_from_account");
    assert!(evidence.check_pairing_read(Some(reply)));
    evidence.local_observed(Some(local(FLEET, false)));
    assert!(selected(&evidence, Side::Receiver).unwrap().generation > before.generation);
}

#[test]
fn a_giver_candidate_requires_the_live_receivers_signed_start() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::{
        recovery_transfer::{RequestBody, SignedMutation},
        signing::public_key_ed25519,
        test_support::secret_page::ed25519_pem,
    };

    let evidence = ready();
    let pem = ed25519_pem([77; 32]);
    let published = public_key_ed25519(&pem).unwrap();
    let mut keys = (*peers(PEER_FP, PEER_BOX, PAIRING, "1")).clone();
    keys["peers"][0]["key_record"]["keys"]["fleet_record_ed25519"]["pub"] =
        json!(published.public_key_hex);
    evidence.peers_observed(Some(Arc::new(keys.clone())));
    let candidate = selected(&evidence, Side::Giver).unwrap();
    let mut body = RequestBody {
        v: RequestBody::VERSION.into(),
        action: MutationAction::Start,
        request_id: "ef".repeat(16),
        process_id: PROCESS.into(),
        sender_binding_sha256: candidate.binding_digest(PROCESS, KEY).unwrap(),
        sender: candidate.own().clone(),
        receiver: candidate.peer().clone(),
        fleet_id: FLEET.into(),
        sender_key_id: local(FLEET, false).public_key_id,
        receiver_key_id: published.key_id,
        recovery_key_id: KEY.into(),
        issued_at_ms: 10,
        expires_at_ms: 20,
        receive_key_b64url: Some(URL_SAFE_NO_PAD.encode([0; 1216])),
        request_sha256: None,
    };
    let signed = |body: &RequestBody| {
        SignedMutation::decode(&serde_json::to_vec(&body.sign(&pem).unwrap()).unwrap()).unwrap()
    };
    let start = signed(&body);
    assert_eq!(
        candidate.check_start(&member(PEER_FP), PROCESS, &start),
        Ok(())
    );
    assert_eq!(
        candidate.check_start(&member(THIRD_FP), PROCESS, &start),
        Err(EvidenceError::Ineligible)
    );
    body.fleet_id = KEY.into();
    assert_eq!(
        candidate.check_start(&member(PEER_FP), PROCESS, &signed(&body)),
        Err(EvidenceError::Ineligible)
    );
    body.fleet_id = FLEET.into();
    body.receiver.name = "Elsewhere".into();
    assert_eq!(
        candidate.check_start(&member(PEER_FP), PROCESS, &signed(&body)),
        Err(EvidenceError::Ineligible)
    );

    evidence.peers_observed(None);
    evidence.peers_observed(Some(Arc::new(keys)));
    let current = selected(&evidence, Side::Giver).unwrap();
    assert_eq!(
        current.check_start(&member(PEER_FP), PROCESS, &start),
        Err(EvidenceError::Changed)
    );
}

fn publication_bindings(evidence: &PeerEvidence) -> HubBindings {
    let state = evidence.lock();
    HubBindings::join(
        OWN_BOX,
        state.paired.as_ref().unwrap(),
        state.peers.as_ref().unwrap(),
    )
    .unwrap()
}

#[test]
fn passive_offers_distinguish_verified_empty_unknown_and_ineligible() {
    use publications::{OffersReason, PassiveOffers};
    let evidence = ready();
    let bindings = publication_bindings(&evidence);
    let (_connected, connection) = tokio::sync::watch::channel(0);
    let collecting = evidence.publication_watch(OWN_BOX, Some(&bindings), connection, None);
    let status = (Some(KEY.to_owned()), false, true);
    let report = |names| PassiveOffers::from_read(&evidence.lock(), names, status.clone());
    assert_eq!(report(Ok(())).offers_reason, Some(OffersReason::Unknown));

    collecting.publish(
        &BTreeMap::from([(PEER_BOX.into(), Some(KEY.into()))]),
        status.clone(),
    );
    let suggested = report(Ok(()));
    assert_eq!(suggested.offers_reason, None);
    assert_eq!(suggested.offers.len(), 1);
    assert!(suggested.offers[0].sender == *selected(&evidence, Side::Receiver).unwrap().peer());
    assert_eq!(suggested.offers[0].recovery_key_id, KEY);

    // Sharing is eligibility, not verification of the signed publication.
    evidence.pairing_observed(Some(paired(PEER_FP, PAIRING, false)), Some(false));
    evidence.pairing_committed();
    let hidden = report(Ok(()));
    assert!(hidden.offers.is_empty());
    assert!(hidden.known);
    assert_eq!(hidden.offers_reason, Some(OffersReason::Unusable));
    assert_eq!(
        report(Err(EvidenceError::Unavailable)).offers_reason,
        Some(OffersReason::Unknown)
    );

    evidence.pairing_observed(Some(paired(PEER_FP, PAIRING, true)), Some(false));
    evidence.pairing_committed();
    let mut missing_name = roster();
    missing_name["computers"][0]
        .as_object_mut()
        .unwrap()
        .remove("name");
    evidence.names_observed(Some(Roster::decode(&missing_name).unwrap()));
    assert_eq!(report(Ok(())).offers_reason, Some(OffersReason::Unusable));
    evidence.names_observed(Some(Roster::decode(&roster()).unwrap()));

    evidence.local_observed(Some(local("", false)));
    assert_eq!(report(Ok(())).offers_reason, Some(OffersReason::Unusable));
    evidence.local_observed(Some(local(FLEET, true)));
    assert_eq!(
        report(Ok(())).offers_reason,
        Some(OffersReason::ComputerRemoved)
    );
    evidence.local_observed(Some(local(FLEET, false)));

    collecting.publish(
        &BTreeMap::from([(PEER_BOX.into(), None)]),
        (None, false, true),
    );
    assert_eq!(report(Ok(())).offers_reason, Some(OffersReason::NoKey));
    assert!(report(Ok(())).offers.is_empty());
    collecting.publish(&BTreeMap::new(), (None, false, false));
    assert_eq!(report(Ok(())).offers_reason, Some(OffersReason::Unknown));

    let mut empty = paired(PEER_FP, PAIRING, false);
    empty.devices.clear();
    empty.computers.clear();
    evidence.pairing_observed(Some(empty), Some(false));
    evidence.pairing_committed();
    assert_eq!(report(Ok(())).offers_reason, Some(OffersReason::NoComputer));
    assert_eq!(
        report(Err(EvidenceError::Unavailable)).offers_reason,
        Some(OffersReason::Unknown)
    );
}

#[tokio::test]
async fn passive_publications_reject_a_late_catch_up_after_a_changed_and_returned_key_version() {
    let evidence = ready();
    let bindings = publication_bindings(&evidence);
    let (_connected, connection) = tokio::sync::watch::channel(0);
    let collecting = evidence.publication_watch(OWN_BOX, Some(&bindings), connection.clone(), None);
    let verified = BTreeMap::from([(PEER_BOX.into(), Some(KEY.into()))]);
    let status = (Some(KEY.into()), false, true);
    collecting.publish(&verified, status.clone());
    assert_eq!(evidence.published_keys_for_test(), Some(verified.clone()));

    evidence.peers_observed(Some(peers(PEER_FP, PEER_BOX, PAIRING, "2")));
    assert_eq!(evidence.published_keys_for_test(), None);
    evidence.peers_observed(Some(peers(PEER_FP, PEER_BOX, PAIRING, "1")));
    assert_eq!(publication_bindings(&evidence), bindings);
    crate::tests::federation_fixture_support::wait_for_signal(collecting.changed(Some(&bindings)))
        .await;
    collecting.publish(&verified, status.clone());
    assert_eq!(evidence.published_keys_for_test(), None);
    drop(collecting);

    let next = evidence.publication_watch(OWN_BOX, Some(&bindings), connection, None);
    next.publish(&verified, status);
    assert_eq!(evidence.published_keys_for_test(), Some(verified));
    drop(next);
    assert_eq!(evidence.published_keys_for_test(), None);
}

#[test]
fn one_eligible_sender_does_not_hide_a_conflict_with_an_unshared_computer() {
    use publications::{OffersReason, PassiveOffers};
    let evidence = ready();
    let mut names = roster();
    assert!(names["computers"][1].get("name").is_none());
    names["computers"][1]["name"] = json!("Third Desk");
    evidence.names_observed(Some(Roster::decode(&names).unwrap()));
    let two_computers = || {
        let mut pairing = paired(PEER_FP, PAIRING, true);
        pairing.devices.push((THIRD_FP.into(), NEW_PAIRING.into()));
        pairing
            .computers
            .push((THIRD_FP.into(), NEW_PAIRING.into()));
        pairing
    };
    evidence.pairing_observed(Some(two_computers()), Some(false));
    evidence.pairing_committed();
    let mut keys = (*peers(PEER_FP, PEER_BOX, PAIRING, "1")).clone();
    keys["peers"]
        .as_array_mut()
        .unwrap()
        .push(peers(THIRD_FP, THIRD_BOX, NEW_PAIRING, "2")["peers"][0].clone());
    evidence.peers_observed(Some(Arc::new(keys)));
    let joined = publication_bindings(&evidence);
    let (connection, receiver) = tokio::sync::watch::channel(0);
    let watch = evidence.publication_watch(OWN_BOX, Some(&joined), receiver, None);
    let conflict = (None, true, true);
    let report = || PassiveOffers::from_read(&evidence.lock(), Ok(()), conflict.clone());
    watch.publish(
        &BTreeMap::from([
            (PEER_BOX.into(), Some(KEY.into())),
            (THIRD_BOX.into(), Some(PROCESS.into())),
        ]),
        conflict.clone(),
    );
    let one = report();
    assert!(one.known && one.conflict);
    assert_eq!(one.offers.len(), 1);
    assert_eq!(one.offers[0].sender.computer, member(PEER_FP));
    assert_eq!(one.offers[0].recovery_key_id, KEY);

    let mut pairing = two_computers();
    pairing
        .members
        .push(credentials_core::federation::VaultSharingMember {
            member_id: member(THIRD_FP),
            pairing_id: NEW_PAIRING.into(),
        });
    evidence.pairing_observed(Some(pairing), Some(false));
    evidence.pairing_committed();
    let both = report();
    assert_eq!(both.offers.len(), 2);
    assert_eq!(both.offers[0].sender.computer, member(THIRD_FP));
    assert_eq!(both.offers[0].recovery_key_id, PROCESS);
    assert_eq!(both.offers[1].sender.computer, member(PEER_FP));
    evidence.names_observed(Some(Roster::decode(&roster()).unwrap()));
    let unnamed = report();
    assert!(unnamed.known && unnamed.conflict);
    assert_eq!(unnamed.offers.len(), 1);
    assert_eq!(unnamed.offers[0].sender.computer, member(PEER_FP));
    connection.send_replace(1);
    assert_eq!(report().offers_reason, Some(OffersReason::Unknown));
    assert!(report().offers.is_empty());
}
