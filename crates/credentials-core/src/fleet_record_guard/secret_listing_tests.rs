//! The fleet-mode Secrets page (`secret.list` once the vault uses fleet permissions) and
//! this computer's answer to `federation.secret_grant_states`: which grants are listed,
//! where, in which state and order, and what never appears in the reply.

use super::secret_preparation_tests::signed_preparation;
use super::secret_removal_tests::{apply_flow, signer_book, versioned};
use super::*;
use crate::agent_secret::AskingScope;
use crate::store::fleet_records::{
    CopyKey, GrantStateReport, GrantStateReports, ReportedGrantState, GRANT_STATE_FRESH_MS,
};
use crate::store::FleetPageInputs;

const THIRD: &str = "deadbeef300000000000000000000000";
/// The page's clock: late enough that a report can be exactly as old as the freshness
/// window without going below zero, and before the hour-long grant below ends.
const PAGE_NOW: i64 = 1_000_000;
const ONCE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FA1";
const SESSION: &str = "01ARZ3NDEKTSV4RRFFQ69G5FA2";
const SSH_ONCE: &str = "01ARZ3NDEKTSV4RRFFQ69G5FA3";
/// The secret material sealed for `sample` in these tests. It must never be listed.
const MATERIAL: &[u8] = b"listing-canary-material";

fn page(store: &EncryptedStore, reports: &GrantStateReports) -> Value {
    store
        .secret_desktop_list_with(
            FleetPageInputs {
                machine: Some(MACHINE),
                reports: Some(reports),
                ..Default::default()
            },
            || PAGE_NOW,
        )
        .unwrap()
}

fn secret_entry<'a>(page: &'a Value, name: &str) -> &'a Value {
    page["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|secret| secret["name"] == name)
        .unwrap_or_else(|| panic!("no secret {name} in {page}"))
}

fn grant_ids(grants: &Value) -> Vec<String> {
    grants
        .as_array()
        .unwrap()
        .iter()
        .map(|grant| grant["grant_id"].as_str().unwrap().to_owned())
        .collect()
}

/// Seal real material for `sample`, so the page has a secret value it could leak.
pub(super) fn seal_sample(store: &EncryptedStore) {
    seed_secret(store);
    let scope = crate::agent_secret::SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: "header:X-Api-Key".into(),
    };
    let envelope = crate::agent_secret::seal(
        &MasterKey::from_bytes([61; 32]),
        SECRET_INC,
        "sample",
        &scope,
        &crate::agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
            MATERIAL.to_vec(),
        )),
    )
    .unwrap();
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE agent_secrets SET envelope = ?1 WHERE name = 'sample'",
                [envelope],
            )
        })
        .unwrap();
}

/// Accept an agent grant for `sample` the way a signed card answer does.
async fn agent_grant(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    agent: &str,
    duration: AgentPermissionDuration,
    request: &str,
) -> RecordKey {
    let asking = AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: request.into(),
        epoch: 1,
    };
    let stamp = VerifiedAgentStamp::Head {
        scope: &asking,
        agent_id: Some(agent),
    };
    let built = guard
        .prepare_local_fleet_permission(
            store,
            2,
            SecretPreparation::Agent {
                name: "sample",
                stamp,
                duration,
                request_id: request,
                generation: 1,
            },
        )
        .unwrap();
    let signer = key(52);
    let (key, bytes) = signed_preparation(&built, &signer);
    pending_answer(store, request, &bytes);
    assert_eq!(
        deliver(
            guard,
            store,
            &bytes,
            3,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        applied()
    );
    key
}

/// Insert a local `once` or `session` grant as a settled fleet card leaves it.
fn local_grant(
    store: &EncryptedStore,
    id: &str,
    name: &str,
    incarnation: &str,
    duration: &str,
    local_use: Option<&str>,
    last_use: Option<i64>,
) {
    store
        .with_fleet_record_transaction(|tx| {
            let covered = match tx.current_secret_scope(name)? {
                Some((current, scope)) if current == incarnation && local_use.is_none() => {
                    crate::store::secret_coverage::snapshot(
                        tx.test_connection(),
                        incarnation,
                        &scope,
                        None,
                    )?
                }
                _ => None,
            };
            tx.test_execute(
                "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                 scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                 envelope_sha256, agent_id, local_use, last_use_ms, session_epoch, covered)
                 VALUES (?1, ?2, ?3, 'reserved:prefrontal', 'head', 'scope', 'scope', ?4,
                  90000000000, 1, 'digest', ?5, ?6, ?7, 1, ?8)",
                params![
                    id,
                    name,
                    incarnation,
                    duration,
                    AGENT,
                    local_use,
                    last_use,
                    covered
                ],
            )
        })
        .unwrap();
}

fn copy_input(n: u8, target: &str, name: &str) -> GrantInput {
    let mut input = secret_input(n);
    input.computers = vec![target.into()];
    input.rows[0].subject.id = name.into();
    input
}

/// Keep a verified copy of a grant for another computer, issued at `issued`.
async fn keep_copy(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    input: GrantInput,
    issued: u64,
) -> RecordKey {
    let signer = key(52);
    let (key, bytes) = fixtures::device_grant(input, FLEET, issued, UNTIL, &signer);
    assert_eq!(
        deliver(
            guard,
            store,
            &bytes,
            2,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        answer("wrong_computer")
    );
    key
}

fn report(state: ReportedGrantState, received_at_ms: i64) -> GrantStateReport {
    GrantStateReport {
        state,
        sync: None,
        local: false,
        received_at_ms,
    }
}

fn reports(entries: &[(&str, &RecordKey, GrantStateReport)]) -> GrantStateReports {
    entries
        .iter()
        .map(|(computer, key, report)| {
            (
                CopyKey {
                    computer: (*computer).into(),
                    key: (*key).clone(),
                },
                report.clone(),
            )
        })
        .collect()
}

fn member(machine: &str) -> String {
    format!("fed-computer:{machine}")
}

#[test]
fn saved_secret_lists_show_the_signed_flow_destination_and_no_uncovered_rules() {
    use crate::agent_secret::SecretScope;
    use crate::test_support::secret_page::{accept_secret_grant, agent_secret, flow_grant_input};

    let (_dir, _, store) = secret_rig();
    let scope =
        |input| SecretScope::from_input("agent_api_key", &input, Some("header:X-Api-Key")).unwrap();
    let live = scope(json!({"host":"x.test"}));
    agent_secret(&store, "reporting", THIRD, &live);
    let flow = versioned("reporting", 1).flow;
    let signed = scope(json!({"host":"x.test","path_prefix":"/reports"}));
    let input = |scope| {
        flow_grant_input(
            &"55".repeat(16),
            MACHINE,
            "reporting",
            scope,
            &flow,
            Some(vec!["GET".into()]),
        )
    };
    let grant = accept_secret_grant(&store, FLEET, input(&signed), 5, THIRD);
    let covers = json!({"rules":[{"host":"x.test","path_prefix":"/reports"}],"methods":["GET"]});
    let listed = page(&store, &GrantStateReports::default());
    let row = secret_entry(&listed, "reporting");
    assert_eq!(row["revision"], 1);
    assert_eq!(row["edit_keeps"], json!({"permissions":0,"automations":1}));
    assert_eq!(row["fleet_grants"][0]["covers"], covers);
    let permissions = store.secret_permissions_list(None, PAGE_NOW).unwrap();
    assert_eq!(permissions["grants"][0]["covers"], covers);
    let status = || {
        store
            .flow_install_status(&flow.install_id, flow.version, &flow.code_hash, || PAGE_NOW)
            .unwrap()
    };
    assert_eq!(status()["items"][0]["state"], "granted");
    assert!(status()["items"][0].get("covers").is_none());
    let before = row.clone();

    // Missing coverage data must not look like permission for the entire live list.
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "DELETE FROM fleet_secret_covered WHERE grant_id=?1",
                [&grant.id],
            )
        })
        .unwrap();
    let listed = page(&store, &GrantStateReports::default());
    let row = secret_entry(&listed, "reporting");
    let empty = json!({"rules":[],"methods":["GET"]});
    assert_eq!(row["edit_keeps"], json!({"permissions":0,"automations":0}));
    assert_eq!(row["fleet_grants"][0]["covers"], empty);
    let status = status();
    assert_eq!(status["items"][0]["state"], "ended");
    assert_eq!(status["items"][0]["covers"], empty);
    crate::test_support::secret_page::record_secret_edit_sample(
        "flow-coverage.json",
        json!({
            "list":{"method":"secret.list","before":before,"after":row},
            "status":{"method":"secret.flow_install_status","result":status},
        }),
    );
}

#[tokio::test]
async fn saved_secret_lists_only_project_remote_coverage_for_the_same_item() {
    use crate::store::{SyncApplyOutcome, SyncReadContext};
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let owner = THIRD;
    let shared_id = "00000000000000000000000000000090";
    let other_id = "00000000000000000000000000000091";
    let scope = json!({"location":"header:X-Api-Key","rules":[{"host":"a.test","path_prefix":""},{"host":"b.test","path_prefix":""}]});
    let material = crate::agent_secret::SecretMaterial::ApiKey(MATERIAL.to_vec().into());
    let frame = crate::agent_secret::deposit_plaintext(&material);
    let item = json!({"item_id":shared_id,"version":1,"owner":owner,"created_at_ms":10,
        "name":{"domain":"secret","id":"sample"},
        "value":{"kind":"agent_api_key","scope":scope,"material":STANDARD.encode(frame.expose()),
        "lineage":"00000000000000000000000000000092","rule_ids":[null,"00000000000000000000000000000093"]}});
    let list = json!({"kind":"list","generation":"1","items":[item],"notes":[],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
    let context = SyncReadContext {
        fingerprint: owner,
        stream_key: "pair",
        writer_box: owner,
        own_box: MACHINE,
        generation: 1,
    };
    assert_eq!(
        store
            .apply_verified_sync_list(&context, &serde_json::to_vec(&list).unwrap())
            .unwrap(),
        SyncApplyOutcome::Applied
    );

    let mut input = copy_input(8, OTHER, "sample");
    input.rows[0].subject.destination.as_mut().unwrap().r#use = json!({"location":"header:X-Api-Key","rules":[
        {"host":"a.test","path_prefix":"/reports"},{"host":"b.test","path_prefix":"/reports"},{"host":"c.test","path_prefix":"/reports"}]});
    let copy = keep_copy(&guard, &store, input, 1).await;
    let listed = |items| {
        let report = GrantStateReport {
            sync: Some(json!({"items":items})),
            ..report(ReportedGrantState::Live, PAGE_NOW)
        };
        let reply = page(&store, &reports(&[(OTHER, &copy, report)]));
        reply["other_computers"][0]["secrets"][0]["fleet_grants"][0].clone()
    };
    let item = |id, in_use| json!({"item_id":id,"version":1,"in_use":in_use});
    let matching = listed(vec![item(shared_id, true)]);
    for items in [
        vec![item(other_id, true)],
        vec![item(shared_id, false), item(other_id, true)],
    ] {
        assert!(listed(items).get("covers").is_none());
    }
    assert_eq!(
        matching["covers"],
        json!({
            "rules":[{"host":"a.test","path_prefix":"/reports"}],
            "unconfirmed":{"rules":[{"host":"b.test","path_prefix":"/reports"}]}
        })
    );
    let signed = crate::agent_secret::SecretScope::from_input(
        "agent_api_key",
        &json!({"host":"b.test","path_prefix":"/reports"}),
        Some("header:X-Api-Key"),
    )
    .unwrap();
    let input = crate::test_support::secret_page::flow_grant_input(
        &"55".repeat(16),
        OTHER,
        "sample",
        &signed,
        &versioned("reporting", 1).flow,
        Some(vec!["GET".into()]),
    );
    let flow = keep_copy(&guard, &store, input, 1).await;
    let reading = page(
        &store,
        &reports(&[(
            OTHER,
            &flow,
            GrantStateReport {
                sync: Some(json!({"items":[{"item_id":shared_id,"version":1,"in_use":true}]})),
                ..report(ReportedGrantState::Live, PAGE_NOW)
            },
        )]),
    );
    let other = &reading["other_computers"][0];
    let grant = other["secrets"][0]["fleet_grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["covers"]["methods"] == json!(["GET"]))
        .unwrap();
    assert_eq!(
        grant["covers"]["unconfirmed"]["rules"],
        json!([{"host":"b.test","path_prefix":"/reports"}])
    );
    crate::test_support::secret_page::record_secret_edit_sample(
        "flow-remote-coverage.json",
        json!({
            "method":"secret.list", "flow_grant":grant, "legacy_agent_grant":matching,
        }),
    );
}

#[tokio::test]
async fn fleet_page_lists_own_record_once_session_and_ssh_grants_with_typed_holders() {
    let (_dir, _, store) = secret_rig();
    seal_sample(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let head = agent_grant(
        &guard,
        &store,
        AGENT,
        AgentPermissionDuration::Permanent { workers: false },
        "head",
    )
    .await;
    let workers = agent_grant(
        &guard,
        &store,
        "agent_example_b",
        AgentPermissionDuration::Permanent { workers: true },
        "workers",
    )
    .await;
    let hour = agent_grant(
        &guard,
        &store,
        "agent_example_c",
        AgentPermissionDuration::Hour,
        "hour",
    )
    .await;
    let flow = apply_flow(&guard, &store, &versioned("sample", 1), &key(52), 4).await;
    // An API key's local grant records no local use; an SSH key's records the request
    // members and the key, as the vault's own approvals store them.
    local_grant(&store, ONCE, "sample", SECRET_INC, "once", None, None);
    local_grant(
        &store,
        SESSION,
        "sample",
        SECRET_INC,
        "session",
        None,
        Some(7),
    );
    let ssh_request = json!({"program": "ssh", "use": "ssh_sign",
        "target": {"user": "alice", "host": "127.0.0.1", "port": 22},
        "command": "ssh alice@127.0.0.1", "workdir": "/home/alice"});
    let ssh_fingerprint = crate::test_support::secret_page::ssh_fingerprint(
        &crate::test_support::secret_page::ed25519_pem([11; 32]),
    );
    let ssh_use = crate::test_support::secret_page::stored_local_use(
        "signing:deploy",
        crate::test_support::secret_page::LocalUseRequest::Ssh {
            request: &ssh_request,
            fingerprint: &ssh_fingerprint,
        },
    );
    local_grant(
        &store,
        SSH_ONCE,
        "signing:deploy",
        "ssh-inc",
        "once",
        Some(&ssh_use),
        None,
    );

    let listed = page(&store, &GrantStateReports::new());
    assert_eq!(listed["mode"], "fleet");
    assert_eq!(listed["catch_up"], json!({"complete": true}));
    let sample = secret_entry(&listed, "sample");
    // Fleet mode keeps the forwarded-mode `grants` and `flow_grants` arrays present and
    // empty; the grants that serve here are listed in `fleet_grants`.
    assert_eq!(sample["grants"], json!([]));
    assert_eq!(sample["flow_grants"], json!([]));
    let grants = &sample["fleet_grants"];
    let mut expected_order = vec![
        head.id.clone(),
        workers.id.clone(),
        hour.id.clone(),
        flow.id.clone(),
        ONCE.to_owned(),
        SESSION.to_owned(),
    ];
    expected_order.sort();
    assert_eq!(grant_ids(grants), expected_order);
    let by_id = |id: &str| {
        grants
            .as_array()
            .unwrap()
            .iter()
            .find(|grant| grant["grant_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(
        by_id(&head.id),
        json!({"grant_id": head.id, "record_digest": head.digest, "state": "live",
               "holder": {"kind": "agent", "agent_id": AGENT, "workers": false},
               "duration": "permanent"})
    );
    assert_eq!(
        by_id(&workers.id)["holder"],
        json!({"kind": "agent", "agent_id": "agent_example_b", "workers": true})
    );
    let hour_grant = by_id(&hour.id);
    assert_eq!(hour_grant["duration"], "hour");
    assert_eq!(hour_grant["expires_at_ms"], json!(2 + 3_600_000));
    assert_eq!(
        by_id(&flow.id),
        json!({"grant_id": flow.id, "record_digest": flow.digest, "state": "live",
               "holder": {"kind": "flow", "flow_id": "release-flow", "version": 1,
                          "install_id": "install-one"},
               "duration": "version", "methods": ["GET"]})
    );
    assert_eq!(
        by_id(ONCE),
        json!({"grant_id": ONCE, "state": "live", "duration": "once",
               "expires_at_ms": 90000000000_i64,
               "holder": {"kind": "agent", "agent_id": AGENT, "workers": false}})
    );
    let session = by_id(SESSION);
    assert_eq!(
        (&session["duration"], &session["last_use_ms"]),
        (&json!("session"), &json!(7))
    );
    assert!(session.get("record_digest").is_none());
    // The listing shows only the reviewed program, use and target: never the command,
    // working directory or key the grant stores.
    assert_eq!(
        listed["ssh_keys"],
        json!([{"credential_id": "signing:deploy", "incarnation": "ssh-inc",
                "fingerprint": ssh_fingerprint, "grants": [],
                "fleet_grants": [{"grant_id": SSH_ONCE, "state": "live", "duration": "once",
                    "expires_at_ms": 90000000000_i64,
                    "holder": {"kind": "agent", "agent_id": AGENT, "workers": false},
                    "local_use": {"program": "ssh", "use": "ssh_sign",
                        "target": {"user": "alice", "host": "127.0.0.1", "port": 22}}}]}])
    );
    assert!(listed.get("other_computers").is_none());

    // Without its machine id the daemon cannot place a record-backed grant on this
    // computer, so only the local grants remain.
    let unplaced = store
        .secret_desktop_list_with(FleetPageInputs::default(), || PAGE_NOW)
        .unwrap();
    assert_eq!(
        grant_ids(&secret_entry(&unplaced, "sample")["fleet_grants"]),
        [ONCE, SESSION]
    );
}

#[tokio::test]
async fn own_grant_state_follows_drift_last_use_and_a_removal_started_here() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let flow = apply_flow(&guard, &store, &versioned("sample", 1), &key(52), 4).await;
    let state = |store: &EncryptedStore| {
        page(store, &GrantStateReports::new())["secrets"][0]["fleet_grants"][0].clone()
    };
    assert_eq!(state(&store)["state"], "live");
    assert!(state(&store).get("last_use_ms").is_none());
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE fleet_secret_grant_use SET first_released = 1, last_use_ms = 9 WHERE grant_id = ?1",
                [&flow.id],
            )
        })
        .unwrap();
    assert_eq!(state(&store)["last_use_ms"], 9);

    // The secret's destination moved away from the signed one: accepted, but it waits.
    let drift = |location: &str| {
        store
            .with_fleet_record_transaction(|tx| {
                tx.test_execute(
                    "UPDATE agent_secrets SET location = ?1 WHERE name = 'sample'",
                    [location],
                )
            })
            .unwrap()
    };
    drift("header:X-Other");
    assert_eq!(state(&store)["state"], "held");
    drift("header:X-Api-Key");
    assert_eq!(state(&store)["state"], "live");

    // A removal started here shows at once, before any signed revoke exists.
    assert_eq!(
        store
            .secret_permissions_revoke(&flow.id, "operator", 5)
            .unwrap(),
        json!({"outcome": "revoked"})
    );
    assert_eq!(state(&store)["state"], "removed");
    assert_eq!(state(&store)["grant_id"], flow.id.as_str());
}

#[tokio::test]
async fn nothing_is_listed_as_a_fleet_grant_or_copy_until_the_catch_up_completes() {
    let (_dir, _, store) = rig();
    fleet(&store, FLEET);
    commit_switch(&store, 1);
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let copy = keep_copy(&guard, &store, copy_input(8, OTHER, "sample"), 1).await;
    local_grant(&store, SESSION, "sample", SECRET_INC, "session", None, None);
    let fresh = reports(&[(OTHER, &copy, report(ReportedGrantState::Live, PAGE_NOW))]);

    let pending = page(&store, &fresh);
    assert_eq!(pending["mode"], "fleet");
    assert_eq!(pending["catch_up"], json!({"complete": false}));
    assert_eq!(secret_entry(&pending, "sample")["fleet_grants"], json!([]));
    assert!(pending.get("other_computers").is_none());
    assert!(pending.get("ssh_keys").is_none());

    assert!(store.test_answer_fleet_catch_up(FLEET, 0).unwrap());
    let complete = page(&store, &fresh);
    assert_eq!(complete["catch_up"], json!({"complete": true}));
    assert_eq!(
        grant_ids(&secret_entry(&complete, "sample")["fleet_grants"]),
        [SESSION]
    );
    assert_eq!(
        complete["other_computers"],
        json!([{"computer": member(OTHER), "secrets": [{"name": "sample", "fleet_grants": [{
            "grant_id": copy.id, "record_digest": copy.digest, "state": "live",
            "holder": {"kind": "agent", "agent_id": AGENT, "workers": false},
            "duration": "permanent"}]}]}])
    );
}

#[tokio::test]
async fn a_copy_is_live_or_held_only_on_a_fresh_report_for_its_exact_record() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let copy = keep_copy(&guard, &store, copy_input(8, OTHER, "sample"), 1).await;
    let other_digest = RecordKey {
        id: copy.id.clone(),
        digest: "ee".repeat(32),
    };
    let listed = |reports: &GrantStateReports| {
        let page = page(&store, reports);
        let entry = page["other_computers"][0]["secrets"][0].clone();
        (entry["fleet_grants"][0]["state"].clone(), entry)
    };
    let synced = json!({"items": [{"item_id": "item-1", "version": 2}]});
    let cases = [
        (vec![], "unconfirmed"),
        (
            vec![(OTHER, &copy, report(ReportedGrantState::Live, PAGE_NOW))],
            "live",
        ),
        (
            vec![(
                OTHER,
                &copy,
                report(ReportedGrantState::Live, PAGE_NOW - GRANT_STATE_FRESH_MS),
            )],
            "live",
        ),
        (
            vec![(
                OTHER,
                &copy,
                report(
                    ReportedGrantState::Live,
                    PAGE_NOW - GRANT_STATE_FRESH_MS - 1,
                ),
            )],
            "unconfirmed",
        ),
        (
            vec![(OTHER, &copy, report(ReportedGrantState::Live, PAGE_NOW + 1))],
            "unconfirmed",
        ),
        (
            vec![(OTHER, &copy, report(ReportedGrantState::Held, PAGE_NOW))],
            "held",
        ),
        (
            vec![(OTHER, &copy, report(ReportedGrantState::Absent, PAGE_NOW))],
            "unconfirmed",
        ),
        // A report about another digest of the same id, or from another computer, says
        // nothing about this copy.
        (
            vec![(
                OTHER,
                &other_digest,
                report(ReportedGrantState::Live, PAGE_NOW),
            )],
            "unconfirmed",
        ),
        (
            vec![(THIRD, &copy, report(ReportedGrantState::Live, PAGE_NOW))],
            "unconfirmed",
        ),
    ];
    for (entries, expected) in cases {
        let (state, entry) = listed(&reports(&entries));
        assert_eq!(state, expected, "{entries:?}");
        assert!(entry.get("sync").is_none() && entry.get("local").is_none());
    }

    // `sync` and `local` come only from a fresh report, as the target sent them.
    let mut synced_report = report(ReportedGrantState::Live, PAGE_NOW);
    synced_report.sync = Some(synced.clone());
    let (_, entry) = listed(&reports(&[(OTHER, &copy, synced_report.clone())]));
    assert_eq!(entry["sync"], synced);
    assert!(entry.get("local").is_none());
    synced_report.received_at_ms = PAGE_NOW - GRANT_STATE_FRESH_MS - 1;
    let (_, entry) = listed(&reports(&[(OTHER, &copy, synced_report)]));
    assert!(entry.get("sync").is_none());
    let mut local_report = report(ReportedGrantState::Held, PAGE_NOW);
    local_report.local = true;
    let (_, entry) = listed(&reports(&[(OTHER, &copy, local_report.clone())]));
    assert_eq!(entry["local"], true);
    local_report.received_at_ms = PAGE_NOW - GRANT_STATE_FRESH_MS - 1;
    let (_, entry) = listed(&reports(&[(OTHER, &copy, local_report)]));
    assert!(entry.get("local").is_none());
}

/// The other computer refused the first permission and applied the second.
#[tokio::test]
async fn a_refused_copy_isnt_listed_beside_the_live_one_of_the_same_holder() {
    use ReportedGrantState::{Absent, Held, Live};
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let refused = keep_copy(&guard, &store, copy_input(8, OTHER, "sample"), 1).await;
    let holder = |n: u8, agent_id: &str, workers| {
        let mut input = copy_input(n, OTHER, "sample");
        input.rows[0].holder = Holder::Agent {
            agent_id: agent_id.into(),
            workers: Some(workers),
        };
        input
    };
    let second = keep_copy(&guard, &store, holder(9, AGENT, true), 2).await;
    let another_fonso = keep_copy(
        &guard,
        &store,
        holder(12, "agent_00000000000000bb", false),
        5,
    )
    .await;
    let another_key = keep_copy(&guard, &store, copy_input(10, OTHER, "second"), 3).await;
    let another_computer = keep_copy(&guard, &store, copy_input(11, THIRD, "sample"), 4).await;
    let listed = |states: &[(&str, &RecordKey, ReportedGrantState)]| {
        let entries: Vec<_> = states
            .iter()
            .map(|&(computer, key, state)| (computer, key, report(state, PAGE_NOW)))
            .collect();
        let page = page(&store, &reports(&entries));
        let mut shown: Vec<String> = page["other_computers"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|computer| computer["secrets"].as_array().unwrap())
            .flat_map(|secret| secret["fleet_grants"].as_array().unwrap())
            .map(|grant| grant["grant_id"].as_str().unwrap().to_owned())
            .collect();
        shown.sort();
        shown
    };
    let others = [&second, &another_key, &another_computer, &another_fonso];
    let others = others.map(|key| key.id.clone());
    let mut all = vec![refused.id.clone()];
    all.extend(others.clone());
    assert_eq!(
        listed(&[(OTHER, &refused, Absent), (OTHER, &second, Live)]),
        others
    );
    // Without a live one it may still be on its way, and a live one for another key or on
    // another computer says nothing about this one.
    for states in [
        vec![],
        vec![(OTHER, &refused, Absent)],
        vec![(OTHER, &second, Live)],
        vec![(OTHER, &refused, Absent), (OTHER, &second, Held)],
        vec![(OTHER, &refused, Held), (OTHER, &second, Live)],
        vec![
            (OTHER, &refused, Absent),
            (OTHER, &another_key, Live),
            (THIRD, &another_computer, Live),
            (OTHER, &another_fonso, Live),
        ],
    ] {
        assert_eq!(listed(&states), all, "{states:?}");
    }
    // What a person took away is listed as removed, also beside a live one.
    store
        .secret_permissions_revoke(&refused.id, "operator", 3)
        .unwrap();
    assert_eq!(
        listed(&[(OTHER, &refused, Absent), (OTHER, &second, Live)]),
        all
    );
}

#[tokio::test]
async fn a_removed_copy_lists_removed_only_once_its_target_reports_it_gone() {
    let (_dir, _, store) = secret_rig();
    let guard = FleetRecordGuard::new(MACHINE.into());
    let copy = keep_copy(&guard, &store, copy_input(8, OTHER, "sample"), 1).await;
    let state = |report: Option<GrantStateReport>| {
        let reports = report.map_or_else(GrantStateReports::new, |report| {
            reports(&[(OTHER, &copy, report)])
        });
        let row =
            page(&store, &reports)["other_computers"][0]["secrets"][0]["fleet_grants"][0].clone();
        (row["state"].clone(), row.get("removing").cloned())
    };
    let removing = |state: &str| (json!(state), Some(json!(true)));
    let live = || Some(report(ReportedGrantState::Live, PAGE_NOW));
    assert_eq!(state(live()), (json!("live"), None));
    // The signed revoke is only queued here; it hasn't reached the target or come back.
    assert_eq!(
        store
            .secret_permissions_revoke(&copy.id, "operator", 3)
            .unwrap(),
        json!({"outcome": "revoked"})
    );
    assert!(store
        .next_local_fleet_revoke(MACHINE, "")
        .unwrap()
        .is_some());
    // The other computer still serves it, or nothing is known. The page says so, and that
    // the removal is under way.
    assert_eq!(state(live()), removing("live"));
    assert_eq!(
        state(Some(report(ReportedGrantState::Held, PAGE_NOW))),
        removing("held")
    );
    assert_eq!(state(None), removing("unconfirmed"));
    // Its report that the grant is gone stays true however old the report gets.
    for age in [0, GRANT_STATE_FRESH_MS + 1] {
        assert_eq!(
            state(Some(report(ReportedGrantState::Absent, PAGE_NOW - age))),
            (json!("removed"), None)
        );
    }
}

#[tokio::test]
async fn copies_list_one_entry_per_digest_sorted_by_computer_name_id_and_digest() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    // Two digests of one grant id: the same grant issued at two different times.
    let first = keep_copy(&guard, &store, copy_input(9, OTHER, "sample"), 1).await;
    let second = keep_copy(&guard, &store, copy_input(9, OTHER, "sample"), 2).await;
    assert_eq!(first.id, second.id);
    assert_ne!(first.digest, second.digest);
    let lower = keep_copy(&guard, &store, copy_input(8, OTHER, "sample"), 1).await;
    // A name this computer has no secret for still lists under its target.
    let absent_here = keep_copy(&guard, &store, copy_input(10, OTHER, "elsewhere"), 1).await;
    let third = keep_copy(&guard, &store, copy_input(11, THIRD, "sample"), 1).await;

    let listed = page(&store, &GrantStateReports::new());
    let computers = listed["other_computers"].as_array().unwrap();
    assert_eq!(
        computers
            .iter()
            .map(|computer| computer["computer"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [member(OTHER), member(THIRD)]
    );
    // A paired computer goes by its pairing's fingerprint, the id that apps and removals
    // know it by. The other one isn't paired, so only its machine id is known.
    let fingerprint = "f00dcafe200000000000000000000000";
    let paired = [(OTHER.to_owned(), fingerprint.to_owned())].into();
    let named = store
        .secret_desktop_list_with(
            FleetPageInputs {
                machine: Some(MACHINE),
                paired: Some(&paired),
                ..Default::default()
            },
            || PAGE_NOW,
        )
        .unwrap();
    let mut expected = listed["other_computers"].clone();
    expected[0]["computer"] = json!(member(fingerprint));
    expected.as_array_mut().unwrap().reverse();
    assert_eq!(named["other_computers"], expected);
    let names: Vec<_> = computers[0]["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["elsewhere", "sample"]);
    assert!(listed["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .all(|secret| secret["name"] != "elsewhere"));
    assert_eq!(
        grant_ids(&computers[0]["secrets"][0]["fleet_grants"]),
        std::slice::from_ref(&absent_here.id)
    );
    let sample = computers[0]["secrets"][1]["fleet_grants"]
        .as_array()
        .unwrap();
    let mut digests = [first.digest.clone(), second.digest.clone()];
    digests.sort();
    assert_eq!(
        sample
            .iter()
            .map(|grant| (
                grant["grant_id"].as_str().unwrap(),
                grant["record_digest"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        [
            (lower.id.as_str(), lower.digest.as_str()),
            (first.id.as_str(), digests[0].as_str()),
            (first.id.as_str(), digests[1].as_str()),
        ]
    );
    assert_eq!(
        grant_ids(&computers[1]["secrets"][0]["fleet_grants"]),
        [third.id]
    );
}

#[tokio::test]
async fn the_page_carries_no_secret_value_payload_or_payload_digest() {
    let (_dir, _, store) = secret_rig();
    seal_sample(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let built = guard
        .prepare_secret_permission(
            &store,
            2,
            SecretPreparation::FlowSecret(&versioned("sample", 1)),
        )
        .unwrap();
    let (_, bytes) = signed_preparation(&built, &signer);
    assert_eq!(
        deliver(
            &guard,
            &store,
            &bytes,
            3,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        applied()
    );
    let input = copy_input(8, OTHER, "sample");
    let (_, copy_payload) = grant(input.clone(), 1, UNTIL);
    let copy_payload_digest = cingulate_grant::GrantPayload::encode(input.clone(), 1)
        .unwrap()
        .payload_digest();
    let copy = keep_copy(&guard, &store, input, 1).await;
    local_grant(&store, SESSION, "sample", SECRET_INC, "session", None, None);
    let mut synced = report(ReportedGrantState::Live, PAGE_NOW);
    synced.sync = Some(json!({"items": []}));

    let text = page(&store, &reports(&[(OTHER, &copy, synced)])).to_string();
    assert!(text.contains(&built.record_digest) && text.contains(&copy.digest));
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let forbidden = [
        String::from_utf8(MATERIAL.to_vec()).unwrap(),
        hex(MATERIAL),
        crate::gh_manifest::sha256_hex(MATERIAL),
        built.payload_digest.clone(),
        copy_payload_digest,
        URL_SAFE_NO_PAD.encode(&built.payload_bytes),
        URL_SAFE_NO_PAD.encode(&copy_payload),
        hex(&built.payload_bytes),
        hex(&copy_payload),
    ];
    for needle in &forbidden {
        assert!(
            !text.contains(needle.as_str()),
            "the page leaks {needle}: {text}"
        );
    }
    for member in [
        "\"payload",
        "\"material",
        "\"value\"",
        "\"envelope",
        "\"secret\"",
    ] {
        assert!(!text.contains(member), "the page names {member}: {text}");
    }
}

#[tokio::test]
async fn grant_states_answer_only_for_this_computers_exact_records_in_request_order() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let flow = apply_flow(&guard, &store, &versioned("sample", 1), &key(52), 4).await;
    let copy = keep_copy(&guard, &store, copy_input(8, OTHER, "sample"), 1).await;
    let wrong_digest = RecordKey {
        id: flow.id.clone(),
        digest: "ee".repeat(32),
    };
    let unknown = RecordKey {
        id: "ab".repeat(16),
        digest: "cd".repeat(32),
    };
    let ask = |records: &[RecordKey]| {
        store
            .fleet_secret_grant_states(MACHINE, records, PAGE_NOW)
            .unwrap()
    };
    let absent = |key: &RecordKey| json!({"grant_id": key.id, "record_digest": key.digest, "state": "absent"});
    // `sample` exists here and is not synced, so a known grant reports `local: true`.
    assert_eq!(
        ask(&[
            unknown.clone(),
            flow.clone(),
            wrong_digest.clone(),
            copy.clone()
        ]),
        [
            absent(&unknown),
            json!({"grant_id": flow.id, "record_digest": flow.digest, "state": "live",
                   "local": true}),
            absent(&wrong_digest),
            // A copy kept for another computer is never this computer's own grant.
            absent(&copy),
        ]
    );
    // Asked as another computer, this vault's own grant isn't that computer's.
    assert_eq!(
        store
            .fleet_secret_grant_states(OTHER, std::slice::from_ref(&flow), PAGE_NOW)
            .unwrap(),
        [absent(&flow)]
    );
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute(
                "UPDATE agent_secrets SET location = 'header:X-Other' WHERE name = 'sample'",
                [],
            )
        })
        .unwrap();
    assert_eq!(ask(std::slice::from_ref(&flow))[0]["state"], "held");
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("DELETE FROM agent_secrets WHERE name = 'sample'", [])
        })
        .unwrap();
    // Without the secret here the grant waits and the name is neither synced nor local.
    assert_eq!(
        ask(std::slice::from_ref(&flow)),
        [json!({"grant_id": flow.id, "record_digest": flow.digest, "state": "held"})]
    );
}

#[tokio::test]
async fn fleet_guard_pause_reports_own_secret_rows_held_instead_of_absent() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let flow = apply_flow(&guard, &store, &versioned("sample", 1), &key(52), 4).await;
    let row = || page(&store, &GrantStateReports::new())["secrets"][0]["fleet_grants"][0].clone();
    let before = row();
    assert_eq!(before["grant_id"], flow.id);
    assert_eq!(before["state"], "live");

    store.fleet_guard_watch_unsupported();
    let held = row();
    assert_eq!(held["grant_id"], before["grant_id"]);
    assert_eq!(held["state"], "held");
    submit_test_book(&store, json!({"fleet_id": FLEET, "membership": "test"}));
    assert_eq!(row(), before);
}

#[tokio::test]
async fn own_grants_are_held_while_the_computer_is_out_of_the_account() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let flow = apply_flow(&guard, &store, &versioned("sample", 1), &key(52), 4).await;
    let state = || {
        page(&store, &GrantStateReports::new())["secrets"][0]["fleet_grants"][0]["state"].clone()
    };
    assert_eq!(state(), "live");
    store.record_removal_from_account(true).unwrap();
    assert_eq!(state(), "held");
    store.record_removal_from_account(false).unwrap();
    assert_eq!(
        state(),
        "held",
        "return still waits for the fleet's records"
    );
    store.fleet_records_caught_up(FLEET, 10).unwrap();
    assert_eq!(state(), "live");
    store.record_removal_from_account(true).unwrap();
    store
        .secret_permissions_revoke(&flow.id, "operator", 5)
        .unwrap();
    assert_eq!(state(), "removed");
}
