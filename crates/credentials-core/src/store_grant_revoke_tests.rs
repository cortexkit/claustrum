use super::*;
use crate::store::taxonomy_tests::{ready_sqlite, rig};
use crate::MasterKey;
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use serde_json::Value;
use std::path::Path;

#[path = "store_grant_revoke_reviewed_tests.rs"]
mod reviewed_fold;

const ACCOUNT: &str = "box_11111111111111111111111111111111";
const OTHER_ACCOUNT: &str = "box_22222222222222222222222222222222";
const MACHINE: &str = "11111111111111111111111111111111";
const OTHER_MACHINE: &str = "22222222222222222222222222222222";
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ROW_KEY: &str =
    "agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo";
const ROW_ID: &str =
    "fleet:agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo";
const NOW: i64 = 1_500_200;
const REQUESTED: i64 = 1_500_000;

fn request<'a>(revoke_id: &'a str, grant_id: &'a str) -> GrantRevokeRequest<'a> {
    GrantRevokeRequest {
        account: ACCOUNT,
        revoke_id,
        module: MODULE_ID,
        grant_id,
        granted_at_ms: Some(1_000_000),
        requested_at_ms: REQUESTED,
        device_checked: false,
        fleet: None,
    }
}

fn confirmed(result: GrantRevokeApplication) -> RevokeConfirmation {
    match result {
        GrantRevokeApplication::Confirmed(confirmation) => confirmation,
        other => panic!("expected a confirmed application, got {other:?}"),
    }
}

fn apply(
    store: &EncryptedStore,
    request: &GrantRevokeRequest<'_>,
    machine: Option<&str>,
) -> RevokeConfirmation {
    confirmed(
        store
            .apply_local_grant_revoke_at(request, machine, || NOW)
            .unwrap(),
    )
}

fn outcome(confirmation: &RevokeConfirmation) -> Value {
    let value: Value = serde_json::from_slice(&confirmation.bytes).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 4);
    value["outcome"].clone()
}

fn count(store: &EncryptedStore, sql: &str) -> i64 {
    store
        .with_raw_conn(|db| db.query_row(sql, [], |row| row.get(0)))
        .unwrap()
}

fn reopen(root: &Path, seed: u8) -> EncryptedStore {
    let db = open_sqlite(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: crate::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::open(db, MasterKey::from_bytes([seed; 32])).unwrap()
}

fn seed_local(store: &EncryptedStore, family: &str, id: &str, time: i64) {
    store.with_raw_conn(|db| {
        match family {
            "secret_grants" | "sudo" | "ssh" => db.execute(
                "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,
                     scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,local_use)
                 VALUES (?1,'sample','inc','owner','head','H','scope','hour',?2,?3,'hash',?4)",
                params![id, NOW - 1, time, (family != "secret_grants").then_some(family)],
            ),
            "secret_flow_grants" => db.execute(
                "INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,
                     flow_code_hash,flow_install_id,granted_at_ms,envelope_sha256)
                 VALUES (?1,'sample','inc','flow',1,'hash','install',?2,'hash')",
                params![id, time],
            ),
            "flow_entry_grants" => db.execute(
                "INSERT INTO flow_entry_grants (grant_id,provider,name,flow_id,flow_version,
                     flow_code_hash,flow_install_id,connect_ref,host,location,path_prefix,methods,
                     granted_at_ms,envelope_sha256)
                 VALUES (?1,'openai','CONNECTED','flow',1,'hash',?1,'ref','fixture',
                         'authorization_bearer','/','[\"GET\"]',?2,'hash')",
                params![id, time],
            ),
            _ => unreachable!(),
        }
    }).unwrap();
}

#[test]
fn delayed_local_families_remove_only_older_or_equal_stored_rows() {
    let (_root, store) = rig("grant-revoke-local-families", 61);
    for (n, family) in [
        "secret_grants",
        "sudo",
        "ssh",
        "secret_flow_grants",
        "flow_entry_grants",
    ]
    .into_iter()
    .enumerate()
    {
        let newer = format!("newer-{n}");
        let older = format!("older-{n}");
        let equal = format!("equal-{n}");
        seed_local(&store, family, &newer, REQUESTED + 1);
        seed_local(&store, family, &older, REQUESTED - 1);
        seed_local(&store, family, &equal, REQUESTED);

        let audit = store.audit_tip().unwrap();
        assert_eq!(
            outcome(&apply(&store, &request(&newer, &newer), None)),
            "kept_regranted"
        );
        assert_eq!(store.audit_tip().unwrap(), audit);
        for id in [&equal, &older] {
            let revoke = request(id, id);
            let first = apply(&store, &revoke, None);
            assert_eq!(outcome(&first), "revoked");
            let after = store.audit_tip().unwrap();
            assert_eq!(first, apply(&store, &revoke, None));
            assert_eq!(
                outcome(&apply(&store, &request(&format!("absent-{id}"), id), None)),
                "not_found"
            );
            assert_eq!(store.audit_tip().unwrap(), after);
        }
    }
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secret_grants WHERE grant_id LIKE 'newer-%'"
        ),
        3
    );
    assert_eq!(count(&store, "SELECT count(*) FROM secret_flow_grants"), 1);
    assert_eq!(count(&store, "SELECT count(*) FROM flow_entry_grants"), 1);
}

#[test]
fn confirmation_bytes_commit_with_the_mutation_and_replay_after_restart() {
    let (root, db) = ready_sqlite("grant-revoke-restart", 62);
    let store = EncryptedStore::open(db, MasterKey::from_bytes([62; 32])).unwrap();
    let revoke = request("rvk_42_d823d2414c853b97", "grt_02");
    seed_local(&store, "secret_grants", revoke.grant_id, REQUESTED);
    let before = store.audit_tip().unwrap();
    store
        .with_raw_conn(|db| {
            db.execute_batch(
                "CREATE TEMP TRIGGER fail_confirm BEFORE INSERT ON grant_revoke_confirmations
         BEGIN SELECT RAISE(ABORT, 'fixture confirmation write failure'); END;",
            )
        })
        .unwrap();
    assert!(store
        .apply_local_grant_revoke_at(&revoke, None, || NOW)
        .is_err());
    assert_eq!(store.audit_tip().unwrap(), before);
    assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 1);
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_applications"),
        0
    );
    store
        .with_raw_conn(|db| db.execute_batch("DROP TRIGGER fail_confirm"))
        .unwrap();

    let first = apply(&store, &revoke, None);
    assert_eq!(first.bytes, br#"{"revoke_id":"rvk_42_d823d2414c853b97","grant_id":"grt_02","outcome":"revoked","applied_at_ms":1500200}"#);
    seed_local(&store, "secret_grants", revoke.grant_id, NOW + 100);
    drop(store);
    let store = reopen(&root, 62);
    let audit = store.audit_tip().unwrap();
    assert_eq!(
        first,
        confirmed(
            store
                .apply_local_grant_revoke_at(&revoke, None, || panic!("replay resampled the clock"))
                .unwrap()
        )
    );
    assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 1);
    assert_eq!(store.audit_tip().unwrap(), audit);
    let other = apply(
        &store,
        &GrantRevokeRequest {
            account: OTHER_ACCOUNT,
            ..revoke
        },
        None,
    );
    assert_eq!(outcome(&other), "kept_regranted");
    assert_ne!(other.publish_id, first.publish_id);
}

#[test]
fn checked_upgrade_has_new_bytes_and_never_uses_an_old_confirmation() {
    let (_root, store) = rig("grant-revoke-check", 63);
    let revoke = request("opaque identifier", "synthetic-denial");
    let first = confirmed(
        store
            .apply_with(
                &revoke,
                || NOW,
                false,
                |_, _, checked| {
                    assert!(!checked);
                    Ok(Ok(Some(LocalMutation::row(RevokeOutcome::CheckRequired))))
                },
            )
            .unwrap(),
    );
    assert_eq!(outcome(&first), "check_required");
    let checked = GrantRevokeRequest {
        device_checked: true,
        ..request(revoke.revoke_id, revoke.grant_id)
    };
    let second = confirmed(
        store
            .apply_with(
                &checked,
                || NOW + 1,
                false,
                |_, _, checked| {
                    assert!(checked);
                    Ok(Ok(Some(LocalMutation::row(RevokeOutcome::Revoked))))
                },
            )
            .unwrap(),
    );
    assert_eq!(outcome(&second), "revoked");
    assert_ne!(first.publish_id, second.publish_id);
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        2
    );
    assert_eq!(apply(&store, &revoke, None), second);
    assert_eq!(apply(&store, &checked, None), second);
}

fn name_fleet(store: &EncryptedStore) {
    store
        .with_raw_conn(|db| {
            db.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)",
                [FLEET],
            )
        })
        .unwrap();
}

fn seed_fleet_pair(store: &EncryptedStore, id: &str, machine: &str, accepted: i64, row_key: &str) {
    let computers = cortexkit_fleet_records::Computers::Listed(vec![machine.into()]);
    let computers = serde_json::to_string(&computers).unwrap();
    store.fenced_write(|tx| {
        tx.execute(
            "INSERT INTO fleet_accepted_grants (grant_id,record_digest,issuer,fleet_id,computers,
                 issued_at_ms,deliver_until_ms,replaces,accepted_at_ms,display_mismatch)
             VALUES (?1,'digest','claustrum',?2,?3,1,100,'[]',?4,1)",
            params![id, FLEET, computers, accepted],
        )?;
        tx.execute(
            "INSERT INTO fleet_grant_rows (grant_id,row_key,holder,subject,resource,actions,groups)
             VALUES (?1,?2,'{}','{\"kind\":\"bot\",\"id\":\"github_app:20418\"}','{}',
                     '[{\"id\":\"fixture-action\",\"definition_digest\":\"digest\",\"label\":\"Fixture\",\"effect\":\"allow\",\"checked\":false}]','[]')",
            params![id, row_key],
        )?;
        Ok(())
    }).unwrap();
}

const DELETE_COMMENTS_GROUP: &str = "github.group.delete_comments";
const DELETE_COMMENTS_ID: &str = "fleet:agent:agent_example_a|bot:github_app:20418|repository:github:example-org/demo#github.group.delete_comments";
const DELETE_DIGEST: &str = "synthetic-delete-group";
const COMMENT: &str = "comment_delete";
const REVIEW_COMMENT: &str = "review_comment_delete";
const START: &str = "github.actions.workflow.dispatch";

fn seed_hidden_bot_group(
    store: &EncryptedStore,
    id: &str,
    machine: &str,
    accepted: i64,
    actions: &[&str],
) {
    use crate::agent_policy::github_vocabulary::DEFAULT_GITHUB_VOCABULARY;
    use serde_json::json;

    seed_fleet_pair(store, id, machine, accepted, ROW_KEY);
    let start = DEFAULT_GITHUB_VOCABULARY
        .added_groups()
        .find(|group| group.id == "github.group.start_runs")
        .unwrap()
        .grant_group();
    let groups = json!([start, {"id":DELETE_COMMENTS_GROUP,"digest":DELETE_DIGEST}]);
    // The durable path must find accepted actions even on a hidden row. Use synthetic
    // stored actions to exercise that path independently of the carried vocabulary.
    let actions = actions.iter().map(|id| {
        json!({"id":id,"definition_digest":"synthetic","label":"Fixture","effect":"send","checked":false})
    }).collect::<Vec<_>>();
    store
        .with_raw_conn(|db| {
            db.execute(
                "UPDATE fleet_grant_rows SET actions = ?2, groups = ?3,
               resource = '{\"kind\":\"repository\",\"key\":\"github:example-org/demo\"}'
             WHERE grant_id = ?1 AND row_key = ?4",
                params![id, json!(actions).to_string(), groups.to_string(), ROW_KEY],
            )
        })
        .unwrap();
}

fn live_grants_for(store: &EncryptedStore, action: &str) -> Vec<String> {
    store
        .with_fleet_record_read(|tx| {
            let pairs = crate::fleet_record_guard::effective_revoke_pairs(
                tx,
                FLEET,
                ROW_KEY,
                Some(action),
                NOW as u64,
            )?;
            Ok(pairs.into_iter().map(|grant| grant.key.id).collect())
        })
        .unwrap()
}

#[test]
fn fleet_delete_group_revokes_live_members_and_keeps_partial_regrant() {
    const OLDER: &str = "00000000000000000000000000000001";
    const EQUAL: &str = "00000000000000000000000000000002";
    const NEWER: &str = "00000000000000000000000000000003";
    let (root, store) = rig("grant-revoke-delete-group", 72);
    name_fleet(&store);
    seed_hidden_bot_group(
        &store,
        OLDER,
        MACHINE,
        REQUESTED - 1,
        &[COMMENT, REVIEW_COMMENT],
    );
    seed_hidden_bot_group(&store, EQUAL, OTHER_MACHINE, REQUESTED, &[COMMENT]);
    seed_hidden_bot_group(&store, NEWER, MACHINE, REQUESTED + 1, &[REVIEW_COMMENT]);
    assert_eq!(live_grants_for(&store, COMMENT), [OLDER, EQUAL]);
    assert_eq!(live_grants_for(&store, REVIEW_COMMENT), [OLDER, NEWER]);

    let audit_before = count(&store, "SELECT count(*) FROM audit_log");
    let unknown = format!("{ROW_ID}#github.group.unknown");
    assert_eq!(
        outcome(&apply(
            &store,
            &request("unknown-group", &unknown),
            Some(MACHINE)
        )),
        "not_found"
    );
    assert_eq!(live_grants_for(&store, COMMENT), [OLDER, EQUAL]);
    assert_eq!(live_grants_for(&store, REVIEW_COMMENT), [OLDER, NEWER]);
    assert_eq!(
        count(&store, "SELECT count(*) FROM audit_log"),
        audit_before
    );

    let remove = request("remove-delete-group", DELETE_COMMENTS_ID);
    let removed = apply(&store, &remove, Some(MACHINE));
    assert_eq!(outcome(&removed), "revoked");
    assert!(live_grants_for(&store, COMMENT).is_empty());
    assert_eq!(live_grants_for(&store, REVIEW_COMMENT), [NEWER]);
    assert_eq!(live_grants_for(&store, START), [OLDER, EQUAL, NEWER]);
    let mut after = String::new();
    let mut cancels = Vec::new();
    while let Some(intent) = store.next_local_fleet_revoke(MACHINE, &after).unwrap() {
        after = intent.record_id;
        cancels.push(intent.record_json["cancels"].clone());
    }
    cancels.sort_by_key(Value::to_string);
    assert_eq!(
        cancels,
        [COMMENT, REVIEW_COMMENT].map(|action| {
            serde_json::json!([{"grant_id":OLDER,"row_key":ROW_KEY,"action_id":action}])
        })
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_removals"),
        0
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM fleet_local_action_removals WHERE durable = 1"
        ),
        3
    );
    let declines = store
        .with_raw_conn(|db| {
            let mut stmt =
                db.prepare("SELECT app_id, repo, group_digest FROM bot_grant_declined_groups")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
        })
        .unwrap();
    assert_eq!(
        declines,
        [(20418, "example-org/demo".into(), DELETE_DIGEST.into())]
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM audit_log"),
        audit_before + 1
    );

    drop(store);
    let store = reopen(&root, 72);
    store.prepare_local_fleet_revokes(OTHER_MACHINE).unwrap();
    assert_eq!(apply(&store, &remove, None), removed);
    let keep = request("keep-regranted-member", DELETE_COMMENTS_ID);
    assert_eq!(outcome(&apply(&store, &keep, None)), "kept_regranted");
    assert!(live_grants_for(&store, COMMENT).is_empty());
    assert_eq!(live_grants_for(&store, REVIEW_COMMENT), [NEWER]);
    assert_eq!(live_grants_for(&store, START), [OLDER, EQUAL, NEWER]);
    assert_eq!(
        count(&store, "SELECT count(*) FROM audit_log"),
        audit_before + 1
    );
}

#[test]
fn fleet_delete_group_rolls_back_if_one_member_cannot_be_queued() {
    const GRANT: &str = "00000000000000000000000000000001";
    let (_root, store) = rig("grant-revoke-delete-group-rollback", 73);
    name_fleet(&store);
    seed_hidden_bot_group(
        &store,
        GRANT,
        MACHINE,
        REQUESTED,
        &[COMMENT, REVIEW_COMMENT],
    );
    store
        .with_fleet_record_transaction(|tx| {
            assert!(tx.queue_durable_local_revoke(
                FLEET,
                GRANT,
                (ROW_KEY, Some(REVIEW_COMMENT)),
                false,
                OTHER_MACHINE,
                NOW as u64,
            )?);
            Ok(())
        })
        .unwrap();
    // Leave an intent for the other machine but remove its action-removal record,
    // so this request still sees the action and has to check the intent's scope.
    store
        .with_raw_conn(|db| {
            db.execute(
                "DELETE FROM fleet_local_action_removals WHERE grant_id = ?1 AND action_id = ?2",
                params![GRANT, REVIEW_COMMENT],
            )
        })
        .unwrap();
    let audit_before = count(&store, "SELECT count(*) FROM audit_log");
    let request = request("refuse-delete-group", DELETE_COMMENTS_ID);
    assert_eq!(
        store
            .apply_local_grant_revoke_at(&request, Some(MACHINE), || NOW)
            .unwrap(),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::StoreIntegrity)
    );
    assert_eq!(live_grants_for(&store, COMMENT), [GRANT]);
    assert_eq!(live_grants_for(&store, REVIEW_COMMENT), [GRANT]);
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        1
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM bot_grant_declined_groups"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_applications"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM audit_log"),
        audit_before
    );
}

#[test]
fn fleet_row_narrows_hidden_older_and_equal_pairs_without_touching_siblings() {
    const OLDER: &str = "00000000000000000000000000000001";
    const EQUAL: &str = "00000000000000000000000000000002";
    const NEWER: &str = "00000000000000000000000000000003";
    const SIBLING: &str =
        "agent:agent_example_a|bot:github_app:20418|repository:github:example-org/sibling";
    let (_root, store) = rig("grant-revoke-fleet-times", 64);
    name_fleet(&store);
    for (id, accepted) in [
        (OLDER, REQUESTED - 1),
        (EQUAL, REQUESTED),
        (NEWER, REQUESTED + 1),
    ] {
        seed_fleet_pair(&store, id, MACHINE, accepted, ROW_KEY);
    }
    store.with_raw_conn(|db| {
        db.execute("INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)", [FLEET])?;
        db.execute("INSERT INTO fleet_grant_rows (grant_id,row_key,holder,subject,resource,actions,groups)
             SELECT grant_id,?2,holder,subject,resource,actions,groups FROM fleet_grant_rows
             WHERE grant_id = ?1", params![OLDER, SIBLING])
    }).unwrap();

    let revoke = request("remove-older", ROW_ID);
    assert_eq!(outcome(&apply(&store, &revoke, Some(MACHINE))), "revoked");
    assert_eq!(
        outcome(&apply(&store, &request("keep-newer", ROW_ID), None)),
        "kept_regranted"
    );
    assert_eq!(
        outcome(&apply(&store, &request("no-row", "fleet:missing"), None)),
        "not_found"
    );
    let recorded = store.with_raw_conn(|db| {
        let mut stmt = db.prepare("SELECT fleet_id, grant_id, row_key FROM grant_revoke_narrowed_pairs ORDER BY grant_id")?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
    }).unwrap();
    assert_eq!(
        recorded,
        [
            (FLEET.into(), OLDER.into(), ROW_KEY.into()),
            (FLEET.into(), EQUAL.into(), ROW_KEY.into()),
        ]
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_removals"),
        2
    );
    assert_eq!(count(&store, "SELECT count(*) FROM grant_revoke_applications WHERE suppression OR intent_record_id IS NOT NULL"), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM fleet_local_revoke_intents WHERE kind = 'local' AND state = 'unsent'"), 2);
    store.prepare_local_fleet_revokes(OTHER_MACHINE).unwrap();
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_removals"),
        2
    );
}

#[test]
fn fleet_reservation_wins_id_collisions_across_restart_and_narrows_off_machine() {
    let (root, db) = ready_sqlite("grant-revoke-fleet-reservation", 65);
    let store = EncryptedStore::open(db, MasterKey::from_bytes([65; 32])).unwrap();
    name_fleet(&store);
    seed_fleet_pair(
        &store,
        "00000000000000000000000000000001",
        MACHINE,
        REQUESTED,
        ROW_KEY,
    );
    let first = request("reserved", ROW_ID);
    let collision = request("reserved", "cg_other");
    let audit = store.audit_tip().unwrap();
    assert_eq!(
        store
            .apply_local_grant_revoke_at(&first, None, || NOW)
            .unwrap(),
        GrantRevokeApplication::AwaitingMachine
    );
    assert_eq!(
        store
            .apply_local_grant_revoke_at(&collision, None, || NOW)
            .unwrap(),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::ReusedId)
    );
    assert_eq!(count(&store, "SELECT count(*) FROM grant_revoke_applications WHERE outcome IS NULL AND applied_at_ms IS NULL AND bound_fleet_id IS NULL"), 1);
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_confirmations"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_removals"),
        0
    );
    assert_eq!(store.audit_tip().unwrap(), audit);
    drop(store);

    let store = reopen(&root, 65);
    assert_eq!(
        store
            .apply_local_grant_revoke_at(&collision, None, || NOW)
            .unwrap(),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::ReusedId)
    );
    assert_eq!(
        outcome(&apply(&store, &first, Some(OTHER_MACHINE))),
        "revoked"
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_narrowed_pairs"),
        1
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        0
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM fleet_secret_off_target_removal_intents"
        ),
        0
    );
    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    assert_eq!(
        outcome(&apply(
            &store,
            &request("different-id", ROW_ID),
            Some(MACHINE)
        )),
        "not_found"
    );

    assert_eq!(
        outcome(&apply(&store, &request("local-first", "cg_other"), None)),
        "not_found"
    );
    assert_eq!(
        store
            .apply_local_grant_revoke_at(&request("local-first", ROW_ID), None, || NOW)
            .unwrap(),
        GrantRevokeApplication::Rejected(GrantRevokeRejection::ReusedId)
    );
}

#[test]
fn opaque_id_bounds_and_request_binding_do_not_change_permissions() {
    use GrantRevokeApplication::Rejected;
    use GrantRevokeRejection::{FleetUnsupported, Malformed, MismatchedPair, ReusedId};

    let (_root, store) = rig("grant-revoke-binding", 66);
    let max = "?".repeat(64);
    let too_large = "?".repeat(65);
    seed_local(&store, "secret_grants", "grant-a", REQUESTED);
    let base = || request(&max, "grant-a");
    let run = |request| {
        store
            .apply_local_grant_revoke_at(&request, None, || NOW)
            .unwrap()
    };
    for id in ["", &too_large, "é"] {
        assert_eq!(run(request(id, "grant-a")), Rejected(Malformed));
    }
    let fleet = || {
        Some(ReviewedGrantRevoke {
            grant_id: "fleet-grant",
            row_key: ROW_KEY,
            fleet_id: None,
        })
    };
    assert_eq!(
        run(GrantRevokeRequest {
            fleet: fleet(),
            ..base()
        }),
        Rejected(MismatchedPair)
    );
    assert_eq!(
        run(GrantRevokeRequest {
            fleet: fleet(),
            grant_id: ROW_ID,
            ..base()
        }),
        Rejected(FleetUnsupported)
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM grant_revoke_applications"),
        0
    );
    let wrong_module = GrantRevokeRequest {
        module: "cerebellum",
        fleet: fleet(),
        ..base()
    };
    assert_eq!(outcome(&confirmed(run(wrong_module))), "not_found");
    assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 1);
    assert_eq!(run(base()), Rejected(ReusedId));

    let base = || request("x", "grant-a");
    assert_eq!(outcome(&confirmed(run(base()))), "revoked");
    for conflict in [
        GrantRevokeRequest {
            granted_at_ms: None,
            ..base()
        },
        GrantRevokeRequest {
            requested_at_ms: REQUESTED + 1,
            ..base()
        },
        GrantRevokeRequest {
            module: "cerebellum",
            ..base()
        },
        GrantRevokeRequest {
            grant_id: "grant-b",
            ..base()
        },
    ] {
        assert_eq!(run(conflict), Rejected(ReusedId));
    }
}

#[test]
fn durable_queue_reuses_only_an_open_local_intent_with_the_same_scope() {
    let (_root, store) = rig("grant-revoke-reuse", 67);
    const GRANT: &str = "00000000000000000000000000000001";
    let queue = |machine| {
        store
            .with_fleet_record_transaction(|tx| {
                tx.queue_durable_local_revoke(
                    FLEET,
                    GRANT,
                    (ROW_KEY, None),
                    false,
                    machine,
                    NOW as u64,
                )
            })
            .unwrap()
    };
    let set = |sql: &str| store.with_raw_conn(|db| db.execute(sql, [])).unwrap();

    assert!(queue(MACHINE));
    assert!(queue(MACHINE));
    assert!(!queue(OTHER_MACHINE));
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        1
    );
    set("UPDATE fleet_local_revoke_intents SET state = 'accepted'");
    assert!(queue(MACHINE));
    set("UPDATE fleet_local_revoke_intents SET state = 'signed'");
    assert!(!queue(MACHINE));

    set("UPDATE fleet_local_revoke_intents SET kind = 'reviewed', state = 'unsent'");
    assert!(queue(MACHINE));
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        2
    );
    set(
        "UPDATE fleet_local_revoke_intents SET state = 'unbuilt', machine_id = NULL,
          computers = NULL, record = NULL, record_digest = NULL WHERE kind = 'local'",
    );
    assert!(queue(OTHER_MACHINE));
    assert_eq!(count(&store, "SELECT count(*) FROM fleet_local_revoke_intents WHERE kind = 'local' AND state = 'unbuilt'"), 1);
}

#[test]
fn signed_intent_cleanup_keeps_independent_durable_narrowing() {
    use crate::fleet_record_guard::effective_revoke_pairs;
    use crate::store::fleet_records::{HoldOutcome, RecordAnswer, RecordHeader, RecordKey};
    use cortexkit_fleet_records::{fingerprint, result::State, Computers, Kind, Record, Signer};

    const GRANT: &str = "00000000000000000000000000000001";
    const INTENT: &str = "00000000000000000000000000000002";
    const SECRET_ROW: &str = "agent:agent_example_a|secret:sample|*";
    let (root, store) = rig("grant-revoke-signed-cleanup", 68);
    name_fleet(&store);
    seed_fleet_pair(&store, GRANT, MACHINE, REQUESTED, SECRET_ROW);
    store
        .with_raw_conn(|db| {
            db.execute(
                "UPDATE fleet_grant_rows SET subject = '{\"kind\":\"secret\",\"id\":\"sample\"}'
         WHERE grant_id = ?1",
                [GRANT],
            )
        })
        .unwrap();
    let effective = |store: &EncryptedStore| {
        store
            .with_fleet_record_read(|tx| {
                effective_revoke_pairs(tx, FLEET, SECRET_ROW, None, NOW as u64)
            })
            .unwrap()
            .into_iter()
            .map(|grant| grant.key.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(effective(&store), [GRANT]);

    let provider_id = fleet_permission_id(SECRET_ROW);
    let request = request("independent-durable", &provider_id);
    let confirmation = apply(&store, &request, Some(OTHER_MACHINE));
    assert_eq!(outcome(&confirmation), "revoked");
    assert!(effective(&store).is_empty());
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_local_revoke_intents"),
        0
    );

    // A foreground lookup would skip the already narrowed pair. Queue a separate local
    // intent directly to exercise a signed completion that overlaps the durable application.
    store
        .with_fleet_record_transaction(|tx| {
            tx.queue_local_grant_revoke(
                FLEET,
                GRANT,
                &[SECRET_ROW.into()],
                INTENT.into(),
                Some(OTHER_MACHINE),
                NOW as u64,
            )
        })
        .unwrap();
    let pending = store
        .next_local_fleet_revoke(OTHER_MACHINE, "")
        .unwrap()
        .unwrap();
    assert_eq!(pending.record_id, INTENT);
    let Record::Revoke(revoke) = Record::decode(&pending.record).unwrap() else {
        panic!("expected a revoke record");
    };
    // Secret cancellation requires the grant's exact scope. This verified removal lists
    // the new computer, so it cannot hide a lost narrowing on the previous computer's grant.
    assert_eq!(
        revoke.computers,
        Computers::Listed(vec![OTHER_MACHINE.into()])
    );
    let key = RecordKey {
        id: revoke.id.clone(),
        digest: fingerprint(&pending.record),
    };
    store
        .with_fleet_record_transaction(|tx| {
            let header = RecordHeader {
                key: key.clone(),
                kind: Kind::Revoke,
                fleet_id: FLEET.into(),
                deliver_until_ms: None,
            };
            let answer = |state| RecordAnswer {
                state,
                reason: None,
                superseded_by: None,
            };
            let HoldOutcome::Held { container_hash } = tx.hold(
                &header,
                b"synthetic signed container",
                &answer(State::Waiting),
            )?
            else {
                panic!("expected a held revoke");
            };
            let signer = Signer::Device {
                fingerprint: "fixture-signer".into(),
            };
            assert!(tx.accept_revoke(
                &revoke,
                &key.digest,
                &container_hash,
                &signer,
                &answer(State::Applied)
            )?);
            tx.complete_local_revoke(INTENT, &pending.record)
        })
        .unwrap();

    let assert_retained = |store: &EncryptedStore| {
        assert_eq!(
            count(
                store,
                "SELECT count(*) FROM fleet_local_revoke_intents WHERE state = 'signed'"
            ),
            1
        );
        assert!(
            effective(store).is_empty(),
            "signed cleanup revived the independently narrowed secret pair"
        );
        let ownership = store
            .with_raw_conn(|db| {
                db.query_row(
                    "SELECT p.fleet_id,p.grant_id,p.row_key FROM grant_revoke_narrowed_pairs p
             JOIN fleet_local_removals r USING (grant_id,row_key)
             WHERE p.account = ?1 AND p.revoke_id = ?2",
                    params![ACCOUNT, request.revoke_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )
            })
            .unwrap();
        assert_eq!(ownership, (FLEET.into(), GRANT.into(), SECRET_ROW.into()));
    };
    assert_retained(&store);
    drop(store);
    let store = reopen(&root, 68);
    assert_retained(&store);
    assert_eq!(apply(&store, &request, Some(MACHINE)), confirmation);
}
