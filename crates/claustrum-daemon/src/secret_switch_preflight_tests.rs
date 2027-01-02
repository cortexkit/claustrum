use super::*;
use credentials_core::{key::MasterKey, store::SyncPeerStatus, test_support::TestTempDir};

const NOW: i64 = 1_000_000_000;
const PEER: &str = "11111111111111111111111111111111";
const OTHER: &str = "22222222222222222222222222222222";
const STREAM: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const SELF_MEMBER: &str = "fed-computer:44444444444444444444444444444444";

fn at<T>(value: T, observed_at_ms: i64) -> Option<Observed<T>> {
    Some(Observed {
        value,
        observed_at_ms,
    })
}

fn now<T>(value: T) -> Option<Observed<T>> {
    at(value, NOW)
}

fn member(fingerprint: &str) -> String {
    format!("fed-computer:{fingerprint}")
}

fn local(role: SecretHomeRole) -> SecretSwitchLocalState {
    SecretSwitchLocalState {
        catch_up: SecretCatchUpStatus::Forwarded,
        role,
        secrets_sync: true,
        fleet_records_arrive: true,
    }
}

fn live_peer(fingerprint: &str) -> SyncPeerStatus {
    SyncPeerStatus {
        fingerprint: fingerprint.into(),
        stream_key: STREAM.into(),
        bound: Some(true),
        last_delivered: Some("4".into()),
        last_read: Some("3".into()),
        last_applied: Some("3".into()),
        retained_for_you_floor: Some("4".into()),
        ..SyncPeerStatus::default()
    }
}

/// A live stream whose verified key entry states `mode`.
fn stating(fingerprint: &str, mode: Option<SecretsMode>) -> SyncPeerStatus {
    SyncPeerStatus {
        secrets_mode: mode,
        ..live_peer(fingerprint)
    }
}

fn sync_status(peers: Vec<SyncPeerStatus>) -> SyncStatus {
    SyncStatus {
        health: "ok",
        abandon_id: None,
        recovery_pending: false,
        owned_items: 0,
        outgoing_notes: 0,
        duplicates: 0,
        peers,
        held_rows: Vec::new(),
    }
}

/// A single vault with one paired computer, every source current and every check
/// passing. Each test changes one fact.
fn passing(outgoing: &OutgoingObservations) -> Readiness<'_> {
    outgoing.record_at(PEER, STREAM, Some(true), NOW);
    Readiness {
        now_ms: NOW,
        local: Some(local(SecretHomeRole::Single)),
        approvals_capabilities: now(REQUIRED_APPROVALS_CAPABILITIES
            .iter()
            .map(|capability| capability.to_string())
            .collect()),
        unready_sender: now(None),
        apps: now(Apps::Ready),
        devices: now(PairedComputers {
            self_member: SELF_MEMBER.into(),
            computers: BTreeSet::from([PEER.to_owned()]),
        }),
        sync: now(sync_status(vec![live_peer(PEER)])),
        outgoing,
        confirmed_readers: READERS.iter().map(|(id, _)| id.to_string()).collect(),
    }
}

fn refusal(readiness: &Readiness<'_>) -> Refusal {
    match check(readiness) {
        Preflight::Refused { refusal, .. } => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn sync_not_live(fingerprint: &str) -> Refusal {
    Refusal::SyncNotLive {
        computer: member(fingerprint),
    }
}

#[test]
fn every_check_passing_is_ready_and_the_holder_is_single_or_home() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    assert!(matches!(
        check(&readiness),
        Preflight::Ready { holder: true, .. }
    ));
    readiness.local = Some(local(SecretHomeRole::Home {
        self_member: Some(SELF_MEMBER.into()),
    }));
    assert!(matches!(
        check(&readiness),
        Preflight::Ready { holder: true, .. }
    ));
    readiness.local = Some(local(SecretHomeRole::Remote {
        home_member: member(PEER),
    }));
    readiness.sync = now(sync_status(vec![stating(PEER, Some(SecretsMode::Fleet))]));
    assert!(matches!(
        check(&readiness),
        Preflight::Ready { holder: false, .. }
    ));
}

#[test]
fn a_switched_vault_reports_complete_with_its_catch_up_before_any_other_check() {
    let outgoing = OutgoingObservations::default();
    for catch_up in [SecretCatchUpStatus::Pending, SecretCatchUpStatus::Complete] {
        let readiness = Readiness {
            now_ms: NOW,
            local: Some(SecretSwitchLocalState {
                catch_up,
                role: SecretHomeRole::StoreError,
                secrets_sync: false,
                fleet_records_arrive: false,
            }),
            approvals_capabilities: None,
            unready_sender: None,
            apps: None,
            devices: None,
            sync: None,
            outgoing: &outgoing,
            confirmed_readers: BTreeSet::new(),
        };
        assert_eq!(
            check(&readiness),
            Preflight::Complete {
                catch_up,
                peers: Vec::new()
            }
        );
    }
}

#[test]
fn an_unusable_role_or_state_refuses_before_every_other_check() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = Readiness {
        now_ms: NOW,
        local: Some(SecretSwitchLocalState {
            catch_up: SecretCatchUpStatus::Forwarded,
            role: SecretHomeRole::RemoteSetupIncomplete { self_member: None },
            secrets_sync: false,
            fleet_records_arrive: false,
        }),
        approvals_capabilities: None,
        unready_sender: None,
        apps: None,
        devices: None,
        sync: None,
        outgoing: &outgoing,
        confirmed_readers: BTreeSet::new(),
    };
    assert_eq!(refusal(&readiness), Refusal::RemoteSetupIncomplete);
    assert_eq!(refusal(&readiness).code(), "remote_setup_incomplete");
    readiness.local.as_mut().unwrap().role = SecretHomeRole::StoreError;
    assert_eq!(refusal(&readiness), Refusal::StoreError);
    assert_eq!(refusal(&readiness).code(), "store_error");
    readiness.local = None;
    assert_eq!(refusal(&readiness), Refusal::StoreError);
}

#[test]
fn a_non_holder_waits_for_the_holder_to_state_fleet_in_its_verified_key_entry() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    let local = readiness.local.as_mut().unwrap();
    local.role = SecretHomeRole::Remote {
        home_member: member(PEER),
    };
    local.secrets_sync = false;
    let not_switched = Refusal::HomeNotSwitched {
        home_member: member(PEER),
    };
    let fleet = || stating(PEER, Some(SecretsMode::Fleet));
    let mut unbound = fleet();
    unbound.bound = Some(false);
    let mut second_stream = fleet();
    second_stream.stream_key = "other".into();
    for sync in [
        // No mode stated, or `forwarded`.
        now(sync_status(vec![stating(PEER, None)])),
        now(sync_status(vec![stating(
            PEER,
            Some(SecretsMode::Forwarded),
        )])),
        // `fleet`, but not from the one bound stream.
        now(sync_status(vec![unbound])),
        now(sync_status(vec![fleet(), second_stream])),
        // `fleet` for another computer only.
        now(sync_status(vec![stating(OTHER, Some(SecretsMode::Fleet))])),
        // `fleet` in a sync status too old to trust, or none at all.
        at(sync_status(vec![fleet()]), NOW - MAX_SOURCE_AGE_MS - 1),
        None,
    ] {
        readiness.sync = sync;
        assert_eq!(refusal(&readiness), not_switched);
        assert_eq!(refusal(&readiness).code(), "home_not_switched");
    }
    readiness.sync = now(sync_status(vec![fleet()]));
    assert_eq!(refusal(&readiness), Refusal::SecretsSyncDisabled);
}

#[test]
fn secrets_sync_refuses_before_checking_the_approvals_capabilities() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    readiness.approvals_capabilities = None;
    let local = readiness.local.as_mut().unwrap();
    local.secrets_sync = false;
    assert_eq!(refusal(&readiness), Refusal::SecretsSyncDisabled);
    assert_eq!(refusal(&readiness).code(), "secrets_sync_disabled");
}

#[test]
fn each_missing_approvals_capability_is_named() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    readiness.devices = None;
    for capability in REQUIRED_APPROVALS_CAPABILITIES {
        let mut declared: BTreeSet<String> = REQUIRED_APPROVALS_CAPABILITIES
            .iter()
            .map(|c| c.to_string())
            .collect();
        declared.remove(capability);
        readiness.approvals_capabilities = now(declared);
        assert_eq!(
            refusal(&readiness),
            Refusal::ApprovalsCapabilityMissing { capability }
        );
        assert_eq!(refusal(&readiness).code(), "approvals_capability_missing");
    }
    let first = Refusal::ApprovalsCapabilityMissing {
        capability: "flow-install-grants/v1",
    };
    readiness.approvals_capabilities = None;
    assert_eq!(refusal(&readiness), first);
    readiness.approvals_capabilities = passing(&outgoing).approvals_capabilities;
    readiness
        .approvals_capabilities
        .as_mut()
        .unwrap()
        .observed_at_ms = NOW - MAX_SOURCE_AGE_MS - 1;
    assert_eq!(refusal(&readiness), first);
}

#[test]
fn a_sender_that_cannot_wait_for_the_vaults_card_is_named_after_approvals() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    // The next check fails too, so the order is visible.
    readiness.devices = None;
    let missing = |module| Refusal::SenderCapabilityMissing { module };
    for module in ["aft", "cerebellum"] {
        readiness.unready_sender = now(Some(module));
        assert_eq!(refusal(&readiness), missing(module));
        assert_eq!(refusal(&readiness).code(), "sender_capability_missing");
    }
    // Neither an unreadable catalog nor an old reading shows that every sender is ready.
    readiness.unready_sender = None;
    assert_eq!(refusal(&readiness), missing("aft"));
    readiness.unready_sender = at(None, NOW - MAX_SOURCE_AGE_MS - 1);
    assert_eq!(refusal(&readiness), missing("aft"));
    readiness.unready_sender = now(None);
    assert_eq!(refusal(&readiness).code(), "fleet_delivery_not_ready");
    readiness.unready_sender = now(Some("aft"));
    readiness.approvals_capabilities = None;
    assert_eq!(refusal(&readiness).code(), "approvals_capability_missing");
}

#[test]
fn apps_that_cannot_show_the_new_cards_refuse_after_the_senders() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    // The checks before and after fail too, so the order is visible.
    readiness.devices = None;
    readiness.unready_sender = now(Some("cerebellum"));
    readiness.apps = now(Apps::NotSeen);
    assert_eq!(refusal(&readiness).code(), "sender_capability_missing");
    readiness.unready_sender = now(None);
    assert_eq!(refusal(&readiness).to_string(), "apps_not_seen/transient");
    readiness.apps = now(Apps::Lacks {
        kind: "phone",
        feature: "grant-card-secrets",
        name: Some("Ufuk's old iPhone".into()),
    });
    // The log shows this text, so it doesn't name the device.
    assert_eq!(
        refusal(&readiness).to_string(),
        "apps_feature_missing/permanent: kind=phone feature=grant-card-secrets"
    );
    // Neither no answer nor an old one shows that the apps are ready.
    readiness.apps = None;
    assert_eq!(refusal(&readiness).to_string(), "apps_unreadable/transient");
    readiness.apps = at(Apps::Ready, NOW - MAX_SOURCE_AGE_MS - 1);
    assert_eq!(refusal(&readiness).to_string(), "apps_unreadable/transient");
    readiness.apps = now(Apps::Ready);
    assert_eq!(refusal(&readiness).code(), "fleet_delivery_not_ready");
}

#[test]
fn an_answer_about_the_apps_names_the_first_one_that_lacks_a_feature() {
    let named = |kind, feature, name: Option<&str>| {
        Some(Apps::Lacks {
            kind,
            feature,
            name: name.map(str::to_owned),
        })
    };
    let lacks = |kind, feature| named(kind, feature, None);
    for (apps, expected) in [
        (json!([]), Some(Apps::NotSeen)),
        (json!([{"kind":"desktop","lacks":[]}]), Some(Apps::Ready)),
        (
            json!([{"kind":"desktop","lacks":[],"seen_ms":5},{"kind":"watch","lacks":[]}]),
            Some(Apps::Ready),
        ),
        (
            json!([
                {"kind":"desktop","lacks":[]},
                {"kind":"other_computer","lacks":["secret-use-envelope","grant-card-secrets"]},
                {"kind":"phone","lacks":["grant-card"]},
            ]),
            lacks("other_computer", "grant-card-secrets"),
        ),
        (
            json!([{"kind":"watch","lacks":["grant-card"]}]),
            lacks("unknown", "grant-card"),
        ),
        (
            json!([{"lacks":["grant-card"]}]),
            lacks("unknown", "grant-card"),
        ),
        (
            json!([{"kind":"phone","lacks":["grant-card"],"name":"Zoe's device"}]),
            named("phone", "grant-card", Some("Zoe's device")),
        ),
        // A name that can't be shown doesn't make the answer unreadable.
        (
            json!([{"kind":"phone","lacks":["grant-card"],"name":"a\u{202e}b"}]),
            lacks("phone", "grant-card"),
        ),
        (
            json!([{"kind":"phone","lacks":["grant-card"],"name":7}]),
            lacks("phone", "grant-card"),
        ),
        // Not what was asked about, or not a list.
        (json!([{"kind":"phone","lacks":["x"]}]), None),
        (json!([{"kind":"phone"}]), None),
        (json!([{"kind":"phone","lacks":[7]}]), None),
        (json!({}), None),
    ] {
        assert_eq!(
            decode_apps(&json!({"apps":apps, "more":1})),
            expected,
            "{apps}"
        );
    }
    assert_eq!(
        decode_apps(&json!({"error":{"code":"unknown_method"}})),
        None
    );
}

/// Approvals recorded these with a shorter list of features than the vault asks about; the
/// form of the replies is the same.
#[test]
fn the_vault_reads_the_answers_about_the_apps_that_approvals_recorded() {
    const SUMS: &str = include_str!(
        "../../credentials-module/tests/fixtures/cingulate/consent-app-features-v1/SHA256SUMS"
    );
    let set = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/cingulate/consent-app-features-v1");
    let digest = |bytes: &[u8]| {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(bytes))
    };
    assert_eq!(
        digest(SUMS.as_bytes()),
        "5e32e93fc7b34903858a9ac30141066c8e92c6ad2c4378b0fce4e9b7fdc43393"
    );
    let mut read = std::collections::BTreeMap::new();
    for line in SUMS.lines() {
        let (expected, name) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(set.join(name)).unwrap();
        assert_eq!(digest(&bytes), expected, "{name}");
        if !name.ends_with(".json") {
            continue;
        }
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        for step in file["steps"].as_array().unwrap() {
            if step["request"]["method"] == "consent.app_features" && step["route"] == "module" {
                let reply = step["reply"].get("result").unwrap_or(&step["reply"]);
                let story = step["story"].as_str().unwrap().to_owned();
                read.entry(story)
                    .or_insert_with(Vec::new)
                    .push(decode_apps(reply));
            }
        }
    }
    let phone = Apps::Lacks {
        kind: "phone",
        feature: "grant-card-alternatives",
        name: Some("Zoe's device".into()),
    };
    for (story, expected) in [
        ("nobody yet", Apps::NotSeen),
        ("Alfonso alone", Apps::Ready),
        ("the phone lacks a feature", phone.clone()),
        ("after the phone was updated", Apps::Ready),
        ("three apps", phone),
        ("after the phone was unpaired", Apps::Ready),
    ] {
        assert_eq!(read.remove(story).unwrap(), [Some(expected)], "{story}");
    }
    assert!(!read.is_empty());
    for (story, answers) in read {
        assert!(answers.iter().all(Option::is_none), "{story} is a refusal");
    }
}

#[test]
fn the_catalog_names_the_first_sender_that_does_not_declare_the_capability() {
    let module =
        |id: &str, provides: &[&str]| json!({"module_id":id, "capabilities":{"provides":provides}});
    let ready = |id: &str| module(id, &["x/v1", "secret-use-fleet/v1"]);
    // As the supervisor lists a module that is installed and not running.
    let stopped = |id: &str, provides: &[&str]| {
        let mut entry = module(id, provides);
        entry["state"] = json!("stopped");
        entry["ready"] = json!(false);
        entry
    };
    for (modules, unready) in [
        (vec![], Some("aft")),
        (vec![ready("cerebellum")], Some("aft")),
        (vec![module("aft", &["x/v1"])], Some("aft")),
        (vec![json!({"module_id":"aft"})], Some("aft")),
        // Another module's declaration does not count.
        (vec![module("aft", &[]), ready("cingulate")], Some("aft")),
        (
            vec![module("cerebellum", &[]), module("aft", &[])],
            Some("aft"),
        ),
        (vec![ready("aft")], None),
        (
            vec![ready("aft"), module("cerebellum", &[])],
            Some("cerebellum"),
        ),
        (
            vec![ready("aft"), stopped("cerebellum", &[])],
            Some("cerebellum"),
        ),
        (
            vec![
                ready("aft"),
                json!({"module_id":"cerebellum","state":"disabled"}),
            ],
            Some("cerebellum"),
        ),
        (
            vec![
                stopped("aft", &["secret-use-fleet/v1"]),
                stopped("cerebellum", &["secret-use-fleet/v1"]),
            ],
            None,
        ),
        (vec![ready("aft"), ready("cerebellum")], None),
    ] {
        assert_eq!(
            unready_sender(&json!({"modules":modules})),
            unready,
            "{modules:?}"
        );
        assert_eq!(
            unready_sender(&json!({"catalog_complete":true, "modules":modules})),
            unready,
            "{modules:?}"
        );
    }
    assert_eq!(unready_sender(&json!({})), Some("aft"));
    // While the supervisor says that its list may leave out an installed module.
    assert_eq!(
        unready_sender(&json!({"catalog_complete":false, "modules":[ready("aft")]})),
        Some("cerebellum")
    );
    assert_eq!(
        unready_sender(
            &json!({"catalog_complete":false, "modules":[ready("aft"), ready("cerebellum")]})
        ),
        None
    );
}

#[test]
fn fleet_delivery_needs_a_receipt_from_connected_devices_and_its_device_list() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    readiness.sync = None;
    readiness.local.as_mut().unwrap().fleet_records_arrive = false;
    assert_eq!(
        refusal(&readiness),
        Refusal::FleetDeliveryNotReady {
            computer: Some(SELF_MEMBER.into())
        }
    );
    assert_eq!(refusal(&readiness).code(), "fleet_delivery_not_ready");
    readiness.local.as_mut().unwrap().fleet_records_arrive = true;
    readiness.devices.as_mut().unwrap().observed_at_ms = NOW - MAX_SOURCE_AGE_MS - 1;
    assert_eq!(
        refusal(&readiness),
        Refusal::FleetDeliveryNotReady { computer: None }
    );
    readiness.devices = None;
    assert_eq!(
        refusal(&readiness),
        Refusal::FleetDeliveryNotReady { computer: None }
    );
}

#[test]
fn sync_not_live_names_the_computer_for_each_unfinished_stream() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    readiness.confirmed_readers.clear();
    let mut peers = |change: &dyn Fn(&mut SyncPeerStatus)| {
        let mut peer = live_peer(PEER);
        change(&mut peer);
        readiness.sync = now(sync_status(vec![peer]));
        refusal(&readiness)
    };
    // The peer's list doesn't confirm any of this vault's yet.
    assert_eq!(
        peers(&|peer| peer.retained_for_you_floor = None),
        sync_not_live(PEER)
    );
    assert_eq!(
        peers(&|peer| peer.last_delivered = None),
        sync_not_live(PEER)
    );
    assert_eq!(
        peers(&|peer| peer.conditions.push("list_rejected".into())),
        sync_not_live(PEER)
    );
    assert_eq!(
        peers(&|peer| peer.conditions.push("key_missing".into())),
        sync_not_live(PEER)
    );
    assert_eq!(peers(&|peer| peer.duplicates = 1), sync_not_live(PEER));
    assert_eq!(peers(&|peer| peer.bound = Some(false)), sync_not_live(PEER));
    // Read from two real computers that had gone quiet: each had applied the other's newest
    // list, and neither had written a further one to say so.
    for (delivered, confirmed) in [("9", "8"), ("8", "7")] {
        assert!(matches!(
            peers(&|peer| {
                peer.last_delivered = Some(delivered.into());
                peer.retained_for_you_floor = Some(confirmed.into());
            }),
            Refusal::ReadersUnconfirmed { .. }
        ));
    }

    let mut readiness = passing(&outgoing);
    readiness.confirmed_readers.clear();
    let mut old_stream = live_peer(PEER);
    old_stream.stream_key = "old".into();
    old_stream.bound = Some(false);
    old_stream.conditions.push("key_unverified".into());
    readiness.sync = now(sync_status(vec![live_peer(PEER), old_stream]));
    assert_eq!(refusal(&readiness), sync_not_live(PEER));
    readiness.sync = None;
    assert_eq!(refusal(&readiness), sync_not_live(PEER));

    // Something is waiting to be published, or the writer could not tell.
    for matches_delivered in [Some(false), None] {
        let outgoing = OutgoingObservations::default();
        let readiness = passing(&outgoing);
        outgoing.record_at(PEER, STREAM, matches_delivered, NOW);
        assert_eq!(refusal(&readiness), sync_not_live(PEER));
        assert_eq!(refusal(&readiness).code(), "sync_not_live");
    }
    let empty = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    readiness.outgoing = &empty;
    assert_eq!(refusal(&readiness), sync_not_live(PEER));
}

/// A laptop in a drawer: paired with the person's other computers, but never on since this
/// one came.
#[test]
fn a_computer_that_never_sent_a_list_does_not_hold_the_switch_back() {
    let outgoing = OutgoingObservations::default();
    let off = "55555555555555555555555555555555";
    let mut readiness = passing(&outgoing);
    let computers = &mut readiness.devices.as_mut().unwrap().value.computers;
    computers.insert(off.to_owned());
    assert!(matches!(check(&readiness), Preflight::Ready { .. }));

    let mut with = |change: &dyn Fn(&mut SyncPeerStatus)| {
        let mut peer = SyncPeerStatus {
            fingerprint: off.into(),
            stream_key: "never".into(),
            bound: Some(true),
            last_delivered: Some("2".into()),
            conditions: vec!["key_missing".into()],
            ..SyncPeerStatus::default()
        };
        change(&mut peer);
        readiness.sync = now(sync_status(vec![live_peer(PEER), peer]));
        check(&readiness)
    };
    assert!(matches!(with(&|_| ()), Preflight::Ready { .. }));
    // How the store says it once it has written to that computer.
    assert!(matches!(
        with(&|peer| peer.last_read = Some("0".into())),
        Preflight::Ready { .. }
    ));
    let refused = |answer| match answer {
        Preflight::Refused { refusal, .. } => refusal,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        refused(with(&|peer| peer.last_read = Some("1".into()))),
        sync_not_live(off)
    );
    assert_eq!(
        refused(with(&|peer| peer.last_applied = Some("1".into()))),
        sync_not_live(off)
    );
    assert_eq!(
        refused(with(&|peer| peer.duplicates = 1)),
        sync_not_live(off)
    );
    // Its list came and this vault refused it.
    assert_eq!(
        refused(with(&|peer| peer.conditions.push("list_rejected".into()))),
        sync_not_live(off)
    );
    // Without this vault's own sync state nobody can tell.
    readiness.sync = None;
    assert_eq!(refusal(&readiness), sync_not_live(PEER));
}

#[test]
fn each_unconfirmed_reader_refuses_and_names_every_missing_one() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    for (id, _) in READERS {
        let mut confirmed: BTreeSet<String> =
            READERS.iter().map(|(id, _)| id.to_string()).collect();
        confirmed.remove(id);
        readiness.confirmed_readers = confirmed;
        assert_eq!(
            refusal(&readiness),
            Refusal::ReadersUnconfirmed { readers: vec![id] }
        );
        assert_eq!(refusal(&readiness).code(), "readers_unconfirmed");
    }
    readiness.confirmed_readers = BTreeSet::from(["unrelated".to_owned()]);
    assert_eq!(
        refusal(&readiness),
        Refusal::ReadersUnconfirmed {
            readers: READERS.iter().map(|(id, _)| *id).collect()
        }
    );
}

#[test]
fn readiness_source_age_accepts_300000_ms_and_refuses_300001() {
    assert_eq!(MAX_SOURCE_AGE_MS, 300_000);
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    let oldest = NOW - 300_000;
    readiness
        .approvals_capabilities
        .as_mut()
        .unwrap()
        .observed_at_ms = oldest;
    readiness.unready_sender.as_mut().unwrap().observed_at_ms = oldest;
    readiness.apps.as_mut().unwrap().observed_at_ms = oldest;
    readiness.devices.as_mut().unwrap().observed_at_ms = oldest;
    readiness.sync.as_mut().unwrap().observed_at_ms = oldest;
    outgoing.record_at(PEER, STREAM, Some(true), oldest);
    readiness.local.as_mut().unwrap().role = SecretHomeRole::Remote {
        home_member: member(PEER),
    };
    readiness.sync.as_mut().unwrap().value.peers[0].secrets_mode = Some(SecretsMode::Fleet);
    assert!(matches!(check(&readiness), Preflight::Ready { .. }));

    // The holder's mode is as old as the sync status it was read from.
    let stale = oldest - 1;
    readiness.sync.as_mut().unwrap().observed_at_ms = stale;
    assert_eq!(refusal(&readiness).code(), "home_not_switched");
    readiness.sync.as_mut().unwrap().observed_at_ms = oldest;
    readiness.local.as_mut().unwrap().role = SecretHomeRole::Single;
    readiness
        .approvals_capabilities
        .as_mut()
        .unwrap()
        .observed_at_ms = stale;
    assert_eq!(refusal(&readiness).code(), "approvals_capability_missing");
    readiness
        .approvals_capabilities
        .as_mut()
        .unwrap()
        .observed_at_ms = oldest;
    readiness.unready_sender.as_mut().unwrap().observed_at_ms = stale;
    assert_eq!(refusal(&readiness).code(), "sender_capability_missing");
    readiness.unready_sender.as_mut().unwrap().observed_at_ms = oldest;
    readiness.apps.as_mut().unwrap().observed_at_ms = stale;
    assert_eq!(refusal(&readiness).code(), "apps_unreadable");
    readiness.apps.as_mut().unwrap().observed_at_ms = oldest;
    readiness.devices.as_mut().unwrap().observed_at_ms = stale;
    assert_eq!(refusal(&readiness).code(), "fleet_delivery_not_ready");
    readiness.devices.as_mut().unwrap().observed_at_ms = oldest;
    readiness.sync.as_mut().unwrap().observed_at_ms = stale;
    assert_eq!(refusal(&readiness), sync_not_live(PEER));
    readiness.sync.as_mut().unwrap().observed_at_ms = oldest;
    outgoing.record_at(PEER, STREAM, Some(true), stale);
    assert_eq!(refusal(&readiness), sync_not_live(PEER));
    // A time later than now is not trusted either.
    outgoing.record_at(PEER, STREAM, Some(true), NOW + 1);
    assert_eq!(refusal(&readiness), sync_not_live(PEER));
}

#[test]
fn preflight_reports_each_other_vaults_mode_from_its_verified_key_entry() {
    let outgoing = OutgoingObservations::default();
    let mut readiness = passing(&outgoing);
    let third = "55555555555555555555555555555555";
    readiness
        .devices
        .as_mut()
        .unwrap()
        .value
        .computers
        .extend([OTHER.to_owned(), third.to_owned()]);
    // A vault sync status lists but Connected Devices does not is reported too.
    let fourth = "66666666666666666666666666666666";
    readiness.sync = now(sync_status(vec![
        stating(PEER, Some(SecretsMode::Fleet)),
        stating(OTHER, Some(SecretsMode::Forwarded)),
        stating(third, None),
        stating(fourth, Some(SecretsMode::Fleet)),
    ]));
    // A refused run reports the modes too.
    readiness.local.as_mut().unwrap().secrets_sync = false;
    let modes = |readiness: &Readiness<'_>| {
        let Preflight::Refused { peers, .. } = check(readiness) else {
            panic!("expected a refusal");
        };
        peers
            .iter()
            .map(|peer| (peer.member_id.clone(), peer.mode.as_str()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        modes(&readiness),
        [
            (member(PEER), "fleet"),
            (member(OTHER), "forwarded"),
            (member(third), "unknown"),
            (member(fourth), "fleet"),
        ]
    );
    // A sync status too old to trust lists the same vaults, every one unknown.
    readiness.sync.as_mut().unwrap().observed_at_ms = NOW - MAX_SOURCE_AGE_MS - 1;
    assert_eq!(
        modes(&readiness),
        [
            (member(PEER), "unknown"),
            (member(OTHER), "unknown"),
            (member(third), "unknown"),
            (member(fourth), "unknown"),
        ]
    );
}

#[test]
fn decoders_read_the_approvals_catalog_and_the_paired_computers() {
    let catalog = json!({"modules":[
        {"module_id":"claustrum","capabilities":{"provides":["grant-card-batch/v1"]}},
        {"module_id":"cingulate","capabilities":{"provides":["grant-card-batch/v1","x/v1"]}},
    ]});
    assert_eq!(
        approvals_capabilities(&catalog).unwrap(),
        BTreeSet::from(["grant-card-batch/v1".to_owned(), "x/v1".to_owned()])
    );
    assert_eq!(approvals_capabilities(&json!({})), None);

    let key = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    let mut body = json!({
        "devices":[
            {"class":"computer","fingerprint":PEER,"pairing_id":"p:1"},
            {"class":"computer","fingerprint":OTHER,"pairing_id":"p:2"},
            {"class":"phone","fingerprint":"66666666666666666666666666666666","pairing_id":"p:3"},
        ],
        "self":{"static_public_key_hex":key},
        "tombstones":[],
    });
    let mut public = [0u8; 32];
    for (index, byte) in public.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key[index * 2..index * 2 + 2], 16).unwrap();
    }
    assert_eq!(
        decode_paired_computers(&body).unwrap(),
        PairedComputers {
            self_member: federation::member_id_for_static_key(&public),
            computers: BTreeSet::from([PEER.to_owned(), OTHER.to_owned()]),
        }
    );
    body["devices"][1]["fingerprint"] = json!(PEER);
    assert_eq!(
        decode_paired_computers(&body),
        None,
        "a computer listed twice"
    );
    body["devices"][1]["fingerprint"] = json!("NOT-HEX");
    assert_eq!(decode_paired_computers(&body), None);
    assert_eq!(
        decode_paired_computers(&json!({"devices":[]})),
        None,
        "no self key"
    );
}

/// Every row of every table, so a test can show a run changed nothing.
fn dump(db: &rusqlite::Connection) -> Vec<(String, Vec<String>)> {
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables
        .into_iter()
        .map(|table| {
            let mut statement = db.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let columns = statement.column_count();
            let mut rows: Vec<String> = statement
                .query_map([], |row| {
                    (0..columns)
                        .map(|index| row.get::<_, rusqlite::types::Value>(index))
                        .collect::<Result<Vec<_>, _>>()
                        .map(|values| format!("{values:?}"))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            rows.sort();
            (table, rows)
        })
        .collect()
}

/// Gather and check against `store`, asserting the store is unchanged afterwards.
async fn preflight_without_writes(
    db: &rusqlite::Connection,
    store: &Arc<EncryptedStore>,
    outgoing: &OutgoingObservations,
) -> Preflight {
    let before = dump(db);
    let readiness = gather(Inputs {
        store: Arc::clone(store),
        outbound: None,
        outgoing,
        confirmed_readers: READERS.iter().map(|(id, _)| id.to_string()).collect(),
        budget: Duration::from_millis(50),
        deadline: None,
    })
    .await;
    let outcome = check(&readiness);
    assert_eq!(dump(db), before, "a preflight writes nothing");
    outcome
}

#[tokio::test]
async fn gathering_reads_this_vault_in_check_order_and_writes_nothing() {
    let root = TestTempDir::new("secret-switch-preflight");
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes([93; 32])).unwrap());
    let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let outgoing = OutgoingObservations::default();
    let run = || preflight_without_writes(&db, &store, &outgoing);
    let refused = |outcome: Preflight| match outcome {
        Preflight::Refused { refusal, .. } => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    };

    store.record_secrets_sync(false).unwrap();
    assert_eq!(refused(run().await), Refusal::SecretsSyncDisabled);
    store.record_secrets_sync(true).unwrap();
    // With no Approvals catalog to read, no capability is known.
    assert_eq!(
        refused(run().await),
        Refusal::ApprovalsCapabilityMissing {
            capability: "flow-install-grants/v1"
        }
    );

    let set_home = |value: &str| {
        db.execute(
            "INSERT INTO settings (name, value, updated_at_ms) VALUES ('secrets.home_member', ?1, 0)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            [value],
        )
        .unwrap();
    };
    set_home(&member(PEER));
    assert_eq!(refused(run().await), Refusal::RemoteSetupIncomplete);
    set_home("not a member");
    assert_eq!(refused(run().await), Refusal::StoreError);
    db.execute(
        "DELETE FROM settings WHERE name = 'secrets.home_member'",
        [],
    )
    .unwrap();

    db.execute("UPDATE secret_permission_state SET mode = 'fleet'", [])
        .unwrap();
    assert_eq!(
        run().await,
        Preflight::Complete {
            catch_up: SecretCatchUpStatus::Pending,
            peers: Vec::new()
        }
    );
}
