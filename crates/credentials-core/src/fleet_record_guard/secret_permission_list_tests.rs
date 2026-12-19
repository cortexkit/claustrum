//! `permissions.list` and `permissions.revoke` for this computer's accepted fleet secret
//! grants after the switch: one `fleet:` row per row key, decoded from the stored grant,
//! removed through the signed secret removal; local `once` and `session` grants keep
//! their own rows, and other computers' inert copies are never listed.

use super::secret_removal_tests::{
    apply_flow, local_intents, off_target_intents, signer_book, versioned,
};
use super::*;
use crate::agent_secret::AskingScope;

const OTHER_AGENT: &str = "agent_example_b";

fn head_row_key(workers: bool) -> String {
    let holder = if workers { "agent+workers" } else { "agent" };
    format!("{holder}:{AGENT}|secret:sample|*")
}

fn flow_row_key() -> String {
    format!(
        "flow:{MACHINE}:release-flow:install-one:1:{}|secret:sample|*",
        "f".repeat(64)
    )
}

/// Prepare, sign and apply a permanent agent permission for `sample`, answering card
/// `request_id` of generation `generation`.
async fn apply_agent(
    guard: &FleetRecordGuard,
    store: &EncryptedStore,
    signer: &SigningKey,
    workers: bool,
    request_id: &str,
    generation: u64,
) -> RecordKey {
    let scope = AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "H".into(),
        epoch: 4,
    };
    let built = guard
        .prepare_secret_permission(
            store,
            1,
            SecretPreparation::Agent {
                name: "sample",
                stamp: VerifiedAgentStamp::Head {
                    scope: &scope,
                    agent_id: Some(AGENT),
                },
                duration: AgentPermissionDuration::Permanent { workers },
                request_id,
                generation,
            },
        )
        .unwrap();
    let record = Record::decode(&built.record_bytes).unwrap();
    let bytes = signed(&record, Some(&built.payload_bytes), &device(signer), signer);
    pending_answer(store, request_id, &bytes);
    assert_eq!(
        deliver(
            guard,
            store,
            &bytes,
            2,
            &signer_book(signer),
            &Reports::default()
        )
        .await,
        applied()
    );
    record_key(&record)
}

fn listed(store: &EncryptedStore, agent_id: Option<&str>) -> Value {
    store.secret_permissions_list(agent_id, 3).unwrap()["grants"].clone()
}

/// The row keys of the accepted secret rows that would serve a use here.
fn serving_rows(guard: &FleetRecordGuard, store: &EncryptedStore) -> Vec<String> {
    store
        .with_fleet_record_transaction(|tx| {
            Ok(guard
                .fleet_secret_use_candidates(tx, 3, |_, _| true)?
                .into_iter()
                .map(|candidate| candidate.row.row_key)
                .collect())
        })
        .unwrap()
}

fn agent_row(key: &RecordKey, workers: bool) -> Value {
    let row_key = head_row_key(workers);
    json!({
        "module": "claustrum",
        "id": format!("fleet:{row_key}"),
        "holder": {"kind": "agent", "agent_id": AGENT, "workers": workers},
        "agent_id": AGENT,
        "subject_label": "sample",
        "scope": "api_key",
        "scope_label": "use sample on x.test/repos/a",
        "granted_at_ms": 2,
        "fleet": {
            "grant_id": key.id,
            "record_digest": key.digest,
            "row_key": row_key,
            "computers": [MACHINE],
        },
    })
}

#[tokio::test]
async fn head_only_and_with_workers_grants_list_as_two_rows_and_a_fleet_revoke_removes_one() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let head = apply_agent(&guard, &store, &signer, false, "head-card", 1).await;
    let workers = apply_agent(&guard, &store, &signer, true, "workers-card", 2).await;

    // Sorted by id: `+` sorts before `:`, so the with-workers row comes first.
    let both = json!([agent_row(&workers, true), agent_row(&head, false)]);
    assert_eq!(listed(&store, None), both);
    // The head's agent id finds both coverages; another agent finds neither.
    assert_eq!(listed(&store, Some(AGENT)), both);
    assert_eq!(listed(&store, Some(OTHER_AGENT)), json!([]));

    let head_id = format!("fleet:{}", head_row_key(false));
    assert_eq!(
        store
            .secret_permissions_revoke(&head_id, "operator", 3)
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    // Exactly the head-only coverage stops at once; its whole-grant revoke waits for the
    // box id. The with-workers grant still lists and serves.
    assert_eq!(listed(&store, None), json!([agent_row(&workers, true)]));
    assert_eq!(serving_rows(&guard, &store), [head_row_key(true)]);
    assert_eq!(
        local_intents(&store),
        [(head.id.clone(), None, "unbuilt".to_owned())]
    );
    assert_eq!(
        store
            .secret_permissions_revoke(&head_id, "operator", 3)
            .unwrap(),
        json!({"outcome":"not_found"})
    );
    assert_eq!(local_intents(&store).len(), 1);
}

#[tokio::test]
async fn a_flow_grant_lists_under_its_flow_version_with_its_methods_and_revokes_by_row() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    let call = versioned("sample", 1);
    let grant = apply_flow(&guard, &store, &call, &signer, 2).await;

    let row_key = flow_row_key();
    let id = format!("fleet:{row_key}");
    assert_eq!(
        listed(&store, None),
        json!([{
            "module": "claustrum",
            "id": id,
            "holder": {
                "kind": "flow",
                "flow_id": "release-flow",
                "flow_version": 1,
                "flow_install_id": "install-one",
            },
            "subject_label": "sample",
            "scope": "api_key",
            "scope_label": "use sample on x.test/repos/a",
            "methods": ["GET"],
            "granted_at_ms": 2,
            "fleet": {
                "grant_id": grant.id,
                "record_digest": grant.digest,
                "row_key": row_key,
                "computers": [MACHINE],
            },
        }])
    );
    // A flow row belongs to an installed flow version, so an agent filter never finds it.
    assert_eq!(listed(&store, Some(AGENT)), json!([]));

    assert_eq!(
        store.secret_permissions_revoke(&id, "operator", 3).unwrap(),
        json!({"outcome":"revoked"})
    );
    assert_eq!(listed(&store, None), json!([]));
    assert!(serving_rows(&guard, &store).is_empty());
    assert_eq!(
        local_intents(&store),
        [(grant.id, None, "unbuilt".to_owned())]
    );
}

#[tokio::test]
async fn another_computers_inert_copy_is_neither_listed_nor_removed_by_its_row_id() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    // The copy is the head-only agent row for `sample`, so it carries the same row key as
    // this computer's own head-only grant below.
    let mut input = secret_input(8);
    input.computers = vec![OTHER.into()];
    let (_, bytes) = fixtures::device_grant(input, FLEET, 1, UNTIL, &signer);
    assert_eq!(
        deliver(
            &guard,
            &store,
            &bytes,
            2,
            &signer_book(&signer),
            &Reports::default()
        )
        .await,
        answer("wrong_computer")
    );
    assert_eq!(store.fleet_secret_inert_listing().unwrap().copies.len(), 1);
    assert_eq!(listed(&store, None), json!([]));
    let id = format!("fleet:{}", head_row_key(false));
    assert_eq!(
        store.secret_permissions_revoke(&id, "operator", 3).unwrap(),
        json!({"outcome":"not_found"})
    );

    let own = apply_agent(&guard, &store, &signer, false, "head-card", 1).await;
    assert_eq!(listed(&store, None), json!([agent_row(&own, false)]));
    assert_eq!(
        store.secret_permissions_revoke(&id, "operator", 3).unwrap(),
        json!({"outcome":"revoked"})
    );
    // Only the own grant was removed; the copy has no removal queued and stays whole.
    assert_eq!(
        local_intents(&store),
        [(own.id, None, "unbuilt".to_owned())]
    );
    assert!(off_target_intents(&store).is_empty());
    assert!(!store.fleet_secret_inert_listing().unwrap().copies[0].removed);
}

#[tokio::test]
async fn local_once_and_session_grants_keep_todays_row_shape_after_the_switch() {
    const SUDO: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB1";
    const SSH: &str = "01ARZ3NDEKTSV4RRFFQ69G5FB2";
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let sudo = json!({"program":"sudo","use":"sudo_password","target":{"user":"root"}});
    let ssh = json!({"program":"ssh","use":"ssh_sign",
        "target":{"user":"u","host":"ssh.test","port":2222},
        "key":{"credential_id":"sample","fingerprint":"SHA256:fixture"}});
    store
        .with_fleet_record_transaction(|tx| {
            for (id, kind, duration, local) in [
                (SUDO, "head", "once", &sudo),
                (SSH, "worker", "session", &ssh),
            ] {
                tx.test_execute(
                    "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                     scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                     envelope_sha256, agent_id, session_epoch, card_ref, local_use)
                     VALUES (?1, 'sample', ?2, 'reserved:prefrontal', ?3, 'scope-ref', 'scope',
                     ?4, 9000000000000, 1, 'digest', ?5, 1, 'card-1', ?6)",
                    params![id, SECRET_INC, kind, duration, AGENT, local.to_string()],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let local = |id: &str, kind: &str, scope: &str, label: &str| {
        json!({
            "id": id,
            "holder": {"kind": kind, "scope_ref": "scope-ref", "agent_id": AGENT},
            "agent_id": AGENT,
            "module": "claustrum",
            "subject_label": "sample",
            "scope": scope,
            "scope_label": label,
            "granted_at_ms": 1,
            "expires_at_ms": 9_000_000_000_000u64,
            "card_ref": "card-1",
        })
    };
    let expected =
        json!([
        local(SUDO, "agent", "local_sudo", "run sudo as root on this computer, once"),
        local(
            SSH,
            "worker",
            "local_ssh_sign",
            "sign SSH logins to u@ssh.test, port 2222, with key SHA256:fixture, for this session"
        ),
    ]);
    assert_eq!(listed(&store, None), expected);
    assert_eq!(listed(&store, Some(AGENT)), expected);
    assert_eq!(
        store.secret_permissions_revoke(SSH, "operator", 3).unwrap(),
        json!({"outcome":"revoked"})
    );
    assert_eq!(listed(&store, None), json!([expected[0]]));
    assert!(local_intents(&store).is_empty());
}

#[tokio::test]
async fn before_the_switch_fleet_secret_grants_neither_list_nor_revoke() {
    let (_dir, _, store) = secret_rig();
    seed_secret(&store);
    let guard = FleetRecordGuard::new(MACHINE.into());
    let signer = key(52);
    apply_agent(&guard, &store, &signer, false, "head-card", 1).await;
    apply_flow(&guard, &store, &versioned("sample", 1), &signer, 2).await;
    store
        .with_fleet_record_transaction(|tx| {
            tx.test_execute("UPDATE secret_permission_state SET mode = 'forwarded'", [])
        })
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&store.secret_permissions_list(None, 3).unwrap()).unwrap(),
        br#"{"grants":[]}"#
    );
    for id in [
        format!("fleet:{}", head_row_key(false)),
        format!("fleet:{}", flow_row_key()),
    ] {
        assert_eq!(
            store.secret_permissions_revoke(&id, "operator", 3).unwrap(),
            json!({"outcome":"not_found"})
        );
    }
    assert!(local_intents(&store).is_empty());
}
