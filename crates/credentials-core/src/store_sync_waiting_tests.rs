//! A list from a newer vault: what this build can't read waits, and nothing else does.

use super::{
    abandon::{SyncAbandonOutcome, SyncAbandonPeer},
    apply::NEWER_MEMBER,
    live::UNREADABLE_MEMBER,
    *,
};
use crate::{
    admin_approval::ApprovalGuard,
    store::{
        sync_local::tests::{count, item_meta},
        taxonomy_tests::rig,
    },
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use serde_json::{json, Value};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HERE: &str = "cccccccccccccccccccccccccccccccc";
const X: &str = "11111111111111111111111111111111";
const Y: &str = "22222222222222222222222222222222";
const Z: &str = "33333333333333333333333333333333";
const LEAVES: &str = "44444444444444444444444444444444";
const KEY: &str = "apikey:example";
const OTHER: &str = "apikey:other";
const SEED: u8 = 91;
/// Payload of everything the older vault can't read. It must never be seen anywhere.
const NEWER: &[u8] = b"newer-value-canary";

fn item(id: &str, owner: &str, name: &str, version: u64, payload: &[u8]) -> Value {
    json!({"item_id":id,"owner":owner,"name":{"domain":"credential","id":name},"version":version,
        "created_at_ms":10,"value":{"kind":"api_key","payload":STANDARD.encode(payload),"provider_ids":[]}})
}

/// The same item with a value that a build before `label` can't read.
fn labelled(id: &str, owner: &str, name: &str, version: u64) -> Value {
    let mut item = item(id, owner, name, version, NEWER);
    item["value"]["label"] = json!("label-canary");
    item
}

fn list(generation: u64, items: &[Value], notes: &[Value]) -> Value {
    json!({"kind":"list","generation":generation.to_string(),"items":items,"notes":notes,
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}})
}

fn ctx(owner: &str, generation: u64) -> SyncReadContext<'_> {
    SyncReadContext {
        fingerprint: owner,
        stream_key: "pair",
        writer_box: owner,
        own_box: HERE,
        generation,
    }
}

/// Apply a list as the daemon does, including the hand-over of a writer that started over.
fn receive_bytes(
    store: &EncryptedStore,
    owner: &str,
    generation: u64,
    bytes: &[u8],
) -> SyncApplyOutcome {
    store
        .apply_current_sync_list(&ctx(owner, generation), bytes, || true)
        .unwrap()
        .unwrap()
}

fn receive(store: &EncryptedStore, owner: &str, generation: u64, items: &[Value], notes: &[Value]) {
    let list = serde_json::to_vec(&list(generation, items, notes)).unwrap();
    assert_eq!(
        receive_bytes(store, owner, generation, &list),
        SyncApplyOutcome::Applied
    );
}

fn setup(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = rig(label, SEED);
    ready(&store);
    (root, store)
}

fn ready(store: &EncryptedStore) {
    store
        .fenced_write(|tx| {
            federation_store::write_setting_tx(
                tx,
                crate::federation::MEMBER_MAPPING_SETTING,
                "true",
            )?;
            let token = recovery_id_tx(tx)?.unwrap();
            assert!(end_sync_recovery_tx(tx, &token)?);
            Ok(())
        })
        .unwrap();
}

/// Start the vault again, as an update does.
fn restart(root: &std::path::Path, store: EncryptedStore) -> EncryptedStore {
    drop(store);
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::open(sqlite, MasterKey::from_bytes([SEED; 32])).unwrap()
}

fn serves(store: &EncryptedStore, name: &str) -> Option<Vec<u8>> {
    match store.get(name) {
        Ok(record) => Some(record.payload.expose().to_vec()),
        Err(StoreOpError::NotFound) => None,
        Err(error) => panic!("{error}"),
    }
}

fn feedback(store: &EncryptedStore, owner: &str) -> Value {
    serde_json::to_value(store.sync_feedback_for(owner, "pair").unwrap()).unwrap()
}

fn conditions(store: &EncryptedStore) -> Vec<String> {
    store
        .active_sync_conditions()
        .unwrap()
        .into_iter()
        .collect()
}

fn update_needed(store: &EncryptedStore, name: &str) -> bool {
    store
        .sync_items_status_for_test(name)
        .is_some_and(|sync| sync.update_needed)
}

fn record(payload: &[u8]) -> VaultRecord {
    VaultRecord::new_static(CredentialKind::ApiKey, "fixture", payload.to_vec(), None)
}

type Edit = (&'static str, fn(&mut Value));

/// Remove every member named `later`. Returns whether there was one.
fn without_later(value: &mut Value) -> bool {
    match value {
        Value::Object(fields) => {
            let removed = fields.remove("later").is_some();
            fields
                .values_mut()
                .fold(removed, |any, value| without_later(value) | any)
        }
        Value::Array(values) => values
            .iter_mut()
            .fold(false, |any, value| without_later(value) | any),
        _ => false,
    }
}

#[test]
fn an_item_that_cannot_be_read_costs_only_itself() {
    let edits: &[Edit] = &[
        ("a value member", |item| item["value"]["later"] = json!(1)),
        ("a plan member", |item| {
            item["value"]["plan"] = json!({"plan_tier":"plus","later":1})
        }),
        ("a charge basis", |item| {
            item["value"]["charge_basis"] = json!({"basis":"later"})
        }),
        ("an allowance member", |item| {
            item["value"]["charge_basis"] = json!({"basis":"metered_api",
                "allowance":{"amount":"1","unit":"usd","later":1}})
        }),
        ("a kind", |item| item["value"]["kind"] = json!("later")),
        ("a payload", |item| item["value"]["payload"] = json!("$")),
        ("a value", |item| item["value"] = json!("later")),
        ("no value", |item| {
            item.as_object_mut().unwrap().remove("value");
        }),
        ("a member beside the value", |item| item["later"] = json!(1)),
        ("a domain", |item| {
            item["name"]["domain"] = json!("vault_note")
        }),
        ("a name member", |item| {
            item["name"]["profile"] = json!("work")
        }),
        ("no name", |item| {
            item.as_object_mut().unwrap().remove("name");
        }),
        ("a source member", |item| {
            item["from"] = json!({"owner":B,"item_id":Z,"version":1,"later":1})
        }),
    ];
    for (index, (case, edit)) in edits.iter().enumerate() {
        let (_root, store) = setup(&format!("sync-waiting-one-{index}"));
        let mut later = item(X, A, KEY, 1, NEWER);
        edit(&mut later);
        receive(
            &store,
            A,
            1,
            &[later.clone(), item(Y, A, OTHER, 1, b"readable")],
            &[],
        );
        assert_eq!(
            serves(&store, OTHER).as_deref(),
            Some(&b"readable"[..]),
            "{case}"
        );
        assert_eq!(serves(&store, KEY), None, "{case}");
        assert_eq!(count(&store, "agent_secrets"), 0, "{case}");
        assert_eq!(
            feedback(&store, A)["held"],
            json!([{"item_id":X,"version":1},{"item_id":Y,"version":1}]),
            "{case}"
        );
        assert_eq!(conditions(&store), ["update_needed"], "{case}");

        // The rest of the writer's list goes on: a change, a deletion and a new key.
        receive(
            &store,
            A,
            2,
            &[later.clone(), item(Y, A, OTHER, 2, b"changed")],
            &[],
        );
        assert_eq!(
            serves(&store, OTHER).as_deref(),
            Some(&b"changed"[..]),
            "{case}"
        );
        receive(&store, A, 3, &[later], &[]);
        assert_eq!(serves(&store, OTHER), None, "{case}");

        // Once the writer drops the item, nothing needs an update any more.
        receive(&store, A, 4, &[], &[]);
        assert!(conditions(&store).is_empty(), "{case}");

        // Without the unknown member the same item is an ordinary one.
        let mut known = item(X, B, KEY, 1, NEWER);
        edit(&mut known);
        if without_later(&mut known) {
            known["item_id"] = json!(LEAVES);
            receive(&store, B, 1, &[known], &[]);
            assert_eq!(serves(&store, KEY).as_deref(), Some(NEWER), "{case}");
        }
    }
}

#[test]
fn a_gateway_with_an_unknown_setting_waits_instead_of_losing_it() {
    let (_root, store) = setup("sync-waiting-gateway");
    let provider = format!("{}-gw-acme", crate::gateway::gateway_login_vendors()[0].id);
    let name = format!("apikey:{provider}");
    let gateway = |version: u64| {
        let mut item = item(X, A, &name, version, b"gateway key");
        item["value"]["provider_ids"] = json!([provider]);
        item["value"]["gateway"] = json!({"base_url":"https://gateway.example/v1",
            "auth":{"header":"authorization","scheme":"bearer"},
            "headers":[{"name":"x-team","value":"a"}]});
        item
    };
    receive(&store, A, 1, &[gateway(1)], &[]);
    let before = store.get(&name).unwrap().record_version;
    let edits: &[Edit] = &[
        ("setting", |gateway| gateway["later"] = json!(1)),
        ("auth", |gateway| gateway["auth"]["later"] = json!(1)),
        ("header", |gateway| {
            gateway["headers"][0]["later"] = json!(1)
        }),
    ];
    for (version, (case, edit)) in (2..).zip(edits) {
        let mut later = gateway(version);
        edit(&mut later["value"]["gateway"]);
        receive(&store, A, version, &[later], &[]);
        assert!(update_needed(&store, &name), "{case}");
        assert_eq!(store.get(&name).unwrap().record_version, before, "{case}");
    }
}

#[test]
fn a_wrong_frame_or_kind_refuses_the_list_and_extra_members_do_not() {
    let (_root, store) = setup("sync-waiting-frame");
    let good = || {
        let mut list = list(7, &[item(X, A, KEY, 1, b"value")], &[]);
        list["for_you"]["held"] = json!([{"item_id":Z,"version":1}]);
        list
    };
    let wrong: &[Edit] = &[
        ("generation", |list| list["generation"] = json!("8")),
        ("generation type", |list| list["generation"] = json!(7)),
        ("kind", |list| list["kind"] = json!("list_v2")),
        ("no notes", |list| {
            list.as_object_mut().unwrap().remove("notes");
        }),
        ("item id", |list| list["items"][0]["item_id"] = json!("x")),
        ("item owner", |list| list["items"][0]["owner"] = json!(B)),
        ("item version", |list| {
            list["items"][0]["version"] = json!(0)
        }),
        ("item version type", |list| {
            list["items"][0]["version"] = json!("1")
        }),
        ("item time", |list| {
            list["items"][0]["created_at_ms"] = json!(-1)
        }),
        ("no item time", |list| {
            list["items"][0]
                .as_object_mut()
                .unwrap()
                .remove("created_at_ms");
        }),
        ("item source", |list| {
            list["items"][0]["from"] = json!({"owner":B,"item_id":"x","version":1})
        }),
        ("item source version", |list| {
            list["items"][0]["from"] = json!({"owner":B,"item_id":Z,"later":1})
        }),
        ("item", |list| list["items"][0] = json!("later")),
        ("two items with one id", |list| {
            let item = list["items"][0].clone();
            list["items"].as_array_mut().unwrap().push(item);
        }),
        ("note id", |list| {
            list["notes"] = json!([{"owner":B,"item_id":"x","version":1,"later":1}])
        }),
        ("note without a version", |list| {
            list["notes"] = json!([{"owner":B,"item_id":Z,"later":1}])
        }),
        ("one note twice", |list| {
            list["notes"] = json!([{"owner":B,"item_id":Z,"version":1},
                {"owner":B,"item_id":Z,"version":1,"later":1}])
        }),
        ("feedback floor", |list| {
            list["for_you"]["floor"] = json!("x")
        }),
        ("feedback entry", |list| {
            list["for_you"]["held"][0]["version"] = json!(0)
        }),
    ];
    // The item is unreadable as well, so the frame alone decides.
    for (case, break_it) in wrong {
        let mut bad = good();
        bad["items"][0]["value"]["later"] = json!(1);
        break_it(&mut bad);
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert_eq!(
            receive_bytes(&store, A, 7, &bytes),
            SyncApplyOutcome::Rejected(SyncRejection::InvalidList),
            "{case}"
        );
        assert_eq!(count(&store, "sync_retained_lists"), 0, "{case}");
        assert_eq!(conditions(&store), ["list_rejected"], "{case}");
    }

    let mut extended = good();
    extended["later"] = json!({"any":"thing"});
    extended["for_you"]["later"] = json!(1);
    extended["for_you"]["held"][0]["later"] = json!(1);
    let bytes = serde_json::to_vec(&extended).unwrap();
    assert_eq!(
        receive_bytes(&store, A, 7, &bytes),
        SyncApplyOutcome::Applied
    );
    assert_eq!(serves(&store, KEY).as_deref(), Some(&b"value"[..]));
    assert!(conditions(&store).is_empty());
    assert_eq!(
        receive_bytes(&store, A, 8, br#"{"kind":"ended","later":1}"#),
        SyncApplyOutcome::Ended
    );
}

#[test]
fn a_key_keeps_its_value_while_its_newer_one_waits_whatever_else_arrives() {
    UNREADABLE_MEMBER.set(Some("label"));
    let (_root, store) = setup("sync-waiting-row");
    receive(&store, A, 1, &[item(X, A, KEY, 1, b"earlier")], &[]);
    let incarnation = store.credential_incarnation(KEY).unwrap();
    let kept = || {
        assert_eq!(serves(&store, KEY).as_deref(), Some(&b"earlier"[..]));
        assert_eq!(store.credential_incarnation(KEY).unwrap(), incarnation);
        assert!(update_needed(&store, KEY));
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(count(&store, "sync_owned_items"), 0);
    };
    receive(&store, A, 2, &[labelled(X, A, KEY, 2)], &[]);
    kept();
    // Another computer's version of the name, older than the waiting one or newer.
    let mut second = item(Y, B, KEY, 1, b"another computer");
    second["created_at_ms"] = json!(5);
    receive(&store, B, 1, &[second.clone()], &[]);
    kept();
    second["version"] = json!(2);
    second["value"]["payload"] = json!(STANDARD.encode(b"changed there"));
    receive(&store, B, 2, &[second], &[]);
    kept();
    receive(&store, B, 3, &[], &[]);
    kept();
    store
        .prepare_sync_publish(&[(A, "pair", A), (B, "pair", B)], |_, _, _| true, || true)
        .unwrap();
    kept();

    // Its own computer can still delete it.
    receive(&store, A, 3, &[], &[]);
    assert_eq!(serves(&store, KEY), None);
}

#[test]
fn a_waiting_replacement_of_another_computers_item_does_not_clear_the_row() {
    UNREADABLE_MEMBER.set(Some("label"));
    for own in [false, true] {
        let (_root, store) = setup(&format!("sync-waiting-replaced-{own}"));
        let (replaced, owner) = if own {
            store.create(KEY, &record(b"earlier")).unwrap();
            // An own item is published before another computer can replace it.
            receive(&store, B, 1, &[], &[]);
            let (id, _) = item_meta(&store, SyncName::Credential(KEY)).unwrap();
            (id, HERE)
        } else {
            receive(&store, B, 1, &[item(Y, B, KEY, 1, b"earlier")], &[]);
            (Y.to_owned(), B)
        };
        let note = json!({"owner":owner,"item_id":replaced,"version":1});
        receive(&store, A, 1, &[labelled(X, A, KEY, 1)], &[note]);
        assert_eq!(serves(&store, KEY).as_deref(), Some(&b"earlier"[..]));
        // The owner of the replaced item has heard of it and drops the item.
        receive(&store, B, 2, &[], &[]);
        store
            .prepare_sync_publish(&[(A, "pair", A)], |_, _, _| true, || true)
            .unwrap();
        assert_eq!(serves(&store, KEY).as_deref(), Some(&b"earlier"[..]));
        assert_eq!(count(&store, "sync_owned_items"), 0, "nothing is published");
        assert!(update_needed(&store, KEY));
    }
}

#[test]
fn a_name_with_a_waiting_item_cannot_be_changed_here() {
    UNREADABLE_MEMBER.set(Some("label"));
    let (_root, store) = setup("sync-waiting-refusals");
    receive(&store, A, 1, &[item(X, A, KEY, 1, b"earlier")], &[]);
    receive(
        &store,
        A,
        2,
        &[labelled(X, A, KEY, 2), labelled(Z, A, OTHER, 1)],
        &[],
    );
    receive(&store, B, 1, &[item(Y, B, KEY, 1, b"another")], &[]);
    let row = store.get(KEY).unwrap().record_version;
    let reviewed = store.sync_items_for("credential", KEY).unwrap().unwrap();
    assert_eq!(reviewed.len(), 1, "only the item that can be read");
    let admin = AuditCtx::admin(AuditOp::Overwrite);
    let exempt = ApprovalGuard::EXEMPT;
    let person = SyncChangeReview::Person(Some(&reviewed));
    let hash = payload_hash(b"earlier");
    let changes: Vec<(&str, Result<(), StoreOpError>)> = vec![
        (
            "check",
            store.check_credential_sync_change(KEY, Some(&reviewed)),
        ),
        (
            "check without a set",
            store.check_credential_sync_change(KEY, None),
        ),
        (
            "keep here check",
            store.check_keep_here_sync_change("credential", KEY, Some(&reviewed)),
        ),
        (
            "remove",
            store
                .remove_audited_with_review(KEY, admin, person, IncarnationFence::NONE)
                .map(drop),
        ),
        (
            "remove by a module",
            store.remove_audited(KEY, admin).map(drop),
        ),
        (
            "replace",
            store
                .replace_login_key_reviewed(KEY, &record(b"x"), "t", Some(&reviewed), &[], None)
                .map(drop),
        ),
        (
            "replace by a module",
            store.overwrite_cas_audited(KEY, &record(b"x"), &hash, admin),
        ),
        (
            "keep on this computer",
            store.keep_on_this_computer_only_approved(
                KEY,
                ReviewedRow::default(),
                Some(&reviewed),
                "t",
                exempt,
            ),
        ),
        (
            "mark for this computer",
            store.set_this_computer_only_approved(KEY, ReviewedRow::default(), true, "t", exempt),
        ),
        (
            "replace and mark",
            store
                .overwrite_cas_audited_approved(
                    KEY,
                    &record(b"x"),
                    &hash,
                    admin,
                    exempt,
                    SyncChangeReview::MarkThisComputerOnly,
                )
                .map(drop),
        ),
        (
            "categories",
            store
                .set_categories_audited(KEY, SetCategoryMode::Add, &["custom".into()], admin)
                .map(drop),
        ),
        (
            "plan",
            store.set_plan_audited(KEY, Some("plus"), admin).map(drop),
        ),
        (
            "resolve",
            store.resolve_sync_candidate(
                &SyncResolve {
                    id: format!("credential:{KEY}"),
                    keep: Y.into(),
                    candidates: None,
                },
                "t",
            ),
        ),
        ("create", store.create(OTHER, &record(b"x"))),
    ];
    for (case, result) in changes {
        let error = result.expect_err(case);
        assert!(
            matches!(error, StoreOpError::SyncUpdateNeeded),
            "{case}: {error}"
        );
        assert_eq!(error.wire_code(), Some("sync_update_needed"), "{case}");
        assert_eq!(
            error.to_string(),
            "This key was changed by a newer CortexKit on another of your computers. Update CortexKit here first."
        );
    }
    assert_eq!(serves(&store, KEY).as_deref(), Some(&b"earlier"[..]));
    assert_eq!(store.get(KEY).unwrap().record_version, row);
    assert_eq!(serves(&store, OTHER), None);
    for table in ["sync_owned_items", "sync_replace_notes"] {
        assert_eq!(count(&store, table), 0, "{table}: nothing is published");
    }

    // Switching the key off on this computer changes no value, so it goes on.
    store.retire_and_revoke_all_audited(KEY, admin).unwrap();
    assert_eq!(count(&store, "sync_replace_notes"), 0);

    // A key of the same name that is kept on this computer is not concerned.
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE credentials SET this_computer_only = 1 WHERE credential_id = ?1",
                [KEY],
            )
        })
        .unwrap();
    store
        .overwrite_unconditional_audited(KEY, &record(b"mine alone"), admin)
        .unwrap();
    assert_eq!(serves(&store, KEY).as_deref(), Some(&b"mine alone"[..]));
    assert_eq!(count(&store, "sync_owned_items"), 0);
}

#[test]
fn a_secret_that_waits_keeps_its_row_and_cannot_be_deleted() {
    use crate::agent_secret::{deposit_plaintext, SecretMaterial};
    let (_root, store) = setup("sync-waiting-secret");
    let material = SecretMaterial::ApiKey(b"fixture-service-key".to_vec().into());
    let secret = |version: u64, extra: bool| {
        let mut item = json!({"item_id":X,"owner":A,"name":{"domain":"secret","id":"demo"},
            "version":version,"created_at_ms":10,"value":{"kind":"agent_api_key",
                "scope":{"host":"x.test","path_prefix":"","location":"authorization_bearer"},
                "material":STANDARD.encode(deposit_plaintext(&material).expose())}});
        if extra {
            item["value"]["scope"]["tls"] = json!("private");
        }
        item
    };
    receive(&store, A, 1, &[secret(1, false)], &[]);
    receive(&store, A, 2, &[secret(2, true)], &[]);
    let row = &store.secret_desktop_list(|| 1_000).unwrap()["secrets"][0];
    assert_eq!(row["name"], "demo");
    assert_eq!(row["sync"], json!({"items":[],"update_needed":true}));
    assert!(matches!(
        store.check_secret_sync_change("demo", None),
        Err(StoreOpError::SyncUpdateNeeded)
    ));
    assert!(matches!(
        store.secret_operator_delete_reviewed("demo", "t", SyncChangeReview::Internal),
        Err(StoreOpError::SyncUpdateNeeded)
    ));
    assert_eq!(count(&store, "agent_secrets"), 1);
    assert_eq!(count(&store, "sync_replace_notes"), 0);
}

#[test]
fn a_waiting_item_is_kept_byte_for_byte_and_taken_in_by_the_update_alone() {
    UNREADABLE_MEMBER.set(Some("label"));
    let (root, store) = setup("sync-waiting-heal");
    receive(&store, A, 1, &[item(X, A, KEY, 1, b"earlier")], &[]);
    // Members out of order, an odd number and odd spacing: only the same text is the same item.
    let raw = format!(
        r#"{{ "version":2, "item_id":"{X}","value":{{"provider_ids":[], "payload":"{}", "label":"label-canary","kind":"api_key"}},"created_at_ms":10,"owner":"{A}","name":{{"id":"{KEY}","domain":"credential"}}}}"#,
        STANDARD.encode(NEWER)
    );
    let later = format!(
        r#"{{"item_id":"{Z}","owner":"{A}","name":{{"domain":"vault_note","id":"n"}},"version":1,"created_at_ms":10,"value":{{"b":1.50,"a":18446744073709551616}},"signed_by":[ 1 ]}}"#
    );
    let leaves = item(LEAVES, A, "apikey:leaves", 1, b"leaves");
    let plain = format!(
        r#"{{"kind":"list","generation":"2","items":[{raw},{later},{leaves}],"notes":[],"for_you":{{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}}}}"#
    );
    assert_eq!(
        receive_bytes(&store, A, 2, plain.as_bytes()),
        SyncApplyOutcome::Applied
    );
    let kept = |store: &EncryptedStore| {
        let (blob, floor): (Vec<u8>, String) = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT envelope, floor FROM sync_retained_lists WHERE fingerprint = ?1",
                    [A],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(floor, "2");
        let binding = RecordBinding {
            credential_id: &retained_binding_id(A),
            record_version: 1,
        };
        let text = envelope::open(&store.key, &blob, &binding).unwrap();
        let text = std::str::from_utf8(&text).unwrap().to_owned();
        assert!(text.contains(&raw) && text.contains(&later));
    };
    kept(&store);
    // The list is sealed again when another name of it leaves sync.
    store
        .fenced_write(|tx| {
            discard_peer_name_tx(tx, &store.key, SyncName::Credential("apikey:leaves"))
        })
        .unwrap();
    receive(&store, B, 1, &[item(Y, B, OTHER, 1, b"b")], &[]);
    kept(&store);

    // Another start of the same build changes nothing.
    let store = restart(&root, store);
    kept(&store);
    assert_eq!(serves(&store, KEY).as_deref(), Some(&b"earlier"[..]));
    assert!(update_needed(&store, KEY));

    UNREADABLE_MEMBER.set(None);
    let store = restart(&root, store);
    assert_eq!(serves(&store, KEY).as_deref(), Some(NEWER));
    assert!(!update_needed(&store, KEY));
    assert_eq!(
        conditions(&store),
        ["update_needed"],
        "the item of the unknown domain still waits"
    );
    kept(&store);
    let reviewed = store.sync_items_for("credential", KEY).unwrap();
    store
        .check_credential_sync_change(KEY, reviewed.as_deref())
        .unwrap();
}

#[test]
fn a_changed_waiting_item_at_one_version_is_a_broken_history() {
    let (_root, store) = setup("sync-waiting-history");
    let mut later = item(X, A, KEY, 1, NEWER);
    later["later"] = json!(1);
    receive(&store, A, 1, &[later.clone()], &[]);
    let mut again = later.clone();
    receive(&store, A, 2, &[again.clone()], &[]);
    again["later"] = json!(2);
    let list = serde_json::to_vec(&list(3, &[again.clone()], &[])).unwrap();
    assert_eq!(
        receive_bytes(&store, A, 3, &list),
        SyncApplyOutcome::Rejected(SyncRejection::HistoryRegressed)
    );
    // At a higher version it may change, even its kind.
    again["version"] = json!(2);
    again["value"]["kind"] = json!("later");
    receive(&store, A, 4, &[again], &[]);
}

#[test]
fn a_note_with_an_unknown_member_deletes_nothing_until_it_can_be_read() {
    let (root, store) = setup("sync-waiting-note");
    receive(&store, B, 1, &[item(Y, B, KEY, 1, b"noted")], &[]);
    let note = json!({"owner":B,"item_id":Y,"version":1,"later":"canary"});
    receive(&store, A, 1, &[item(X, A, OTHER, 1, b"other")], &[note]);
    assert_eq!(serves(&store, KEY).as_deref(), Some(&b"noted"[..]));
    assert_eq!(serves(&store, OTHER).as_deref(), Some(&b"other"[..]));
    assert_eq!(feedback(&store, A)["notes_done"], json!([]));
    assert_eq!(feedback(&store, B)["deleted"], json!([]));
    assert_eq!(count(&store, "sync_deletion_memory"), 0);
    assert_eq!(conditions(&store), ["update_needed"]);
    assert!(!update_needed(&store, KEY), "the key itself can be read");

    NEWER_MEMBER.set(Some("later"));
    let store = restart(&root, store);
    assert_eq!(serves(&store, KEY), None);
    assert_eq!(
        feedback(&store, A)["notes_done"],
        json!([{"owner":B,"item_id":Y,"version":1}])
    );
    assert!(conditions(&store).is_empty());
}

#[test]
fn a_waiting_value_is_passed_on_when_its_computer_is_gone() {
    UNREADABLE_MEMBER.set(Some("label"));
    let (root, store) = setup("sync-waiting-removed");
    receive(&store, A, 1, &[item(X, A, KEY, 1, b"earlier")], &[]);
    let mut beside = item(Y, A, OTHER, 1, NEWER);
    beside["later"] = json!({"about":Y});
    receive(&store, A, 2, &[labelled(X, A, KEY, 2), beside.clone()], &[]);
    let target = store.sync_removal_targets().unwrap().pop().unwrap();
    assert!(store.confirm_sync_removal(HERE, &target, || true).unwrap());

    // The value can go on under an item of this vault, unread but complete. The member
    // beside the other one may be about that very item, so it can only be kept.
    let owned: (i64, String, i64) = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM sync_owned_items), from_item_id, from_version FROM sync_owned_items",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        })
        .unwrap();
    assert_eq!(owned, (1, X.to_owned(), 2));
    assert_eq!(serves(&store, KEY).as_deref(), Some(&b"earlier"[..]));
    assert_eq!(serves(&store, OTHER), None);
    assert!(update_needed(&store, KEY));
    assert!(store.check_sync_owned_items_for_publish(B, "pair").unwrap());
    let deleted = feedback(&store, A)["deleted"].clone();
    assert_eq!(deleted, json!([{"item_id":X,"version":2}]));

    UNREADABLE_MEMBER.set(None);
    NEWER_MEMBER.set(Some("later"));
    let store = restart(&root, store);
    assert_eq!(serves(&store, KEY).as_deref(), Some(NEWER));
    assert_eq!(serves(&store, OTHER).as_deref(), Some(NEWER));
    assert_eq!(count(&store, "sync_owned_items"), 2, "both are taken over");
    assert!(conditions(&store).is_empty());
}

/// The older vault says that it holds the newer one's item. When the newer vault then starts
/// over from a backup, it must not give the value up for one that nobody can hand back.
#[test]
fn a_sender_that_starts_over_keeps_what_the_older_vault_only_holds() {
    let (_sender_root, sender) = setup("sync-waiting-sender");
    sender.create(KEY, &record(b"backed up")).unwrap();
    let (id, _) = item_meta(&sender, SyncName::Credential(KEY)).unwrap();

    let (root, older) = setup("sync-waiting-older");
    // The newer value was published after the backup was made.
    let mut later = item(&id, A, KEY, 2, NEWER);
    later["later"] = json!(1);
    receive(&older, A, 1, &[later], &[]);
    let said = feedback(&older, A);
    assert_eq!(said["held"], json!([{"item_id":id,"version":2}]));

    let answer = |feedback: Value, generation: u64| {
        let mut list = list(generation, &[], &[]);
        list["for_you"] = feedback;
        serde_json::to_vec(&list).unwrap()
    };
    let facts = sender
        .sync_restore_feedback_from_verified_list(&ctx(B, 1), &answer(said, 1))
        .unwrap()
        .unwrap();
    let peer = SyncAbandonPeer {
        fingerprint: B,
        stream_key: "pair",
        writer_box: B,
        observed_own_generation: None,
        earlier_own_entry: false,
        feedback: Some(&facts),
    };
    let SyncAbandonOutcome::Abandoned { abandon_id } =
        sender.abandon_sync(HERE, None, &[peer]).unwrap()
    else {
        panic!("not abandoned");
    };
    assert_eq!(count(&sender, "sync_owned_items"), 0);

    let mut empty = list(2, &[], &[]);
    empty["abandon_id"] = json!(abandon_id);
    assert_eq!(
        receive_bytes(&older, A, 2, &serde_json::to_vec(&empty).unwrap()),
        SyncApplyOutcome::Applied
    );
    let said = feedback(&older, A);
    assert_eq!(said["held"], json!([]));
    assert_eq!(said["deleted"], json!([]), "nobody has taken it over");
    assert_eq!(count(&older, "sync_owned_items"), 0);
    assert_eq!(count(&older, "sync_replace_notes"), 0);

    sender
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE sync_peers SET delivered_generation = written_generation",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        receive_bytes(&sender, B, 2, &answer(said, 2)),
        SyncApplyOutcome::Applied
    );
    assert_eq!(serves(&sender, KEY).as_deref(), Some(&b"backed up"[..]));
    let (republished, version) = item_meta(&sender, SyncName::Credential(KEY)).unwrap();
    assert_ne!(republished, id);
    assert_eq!(version, 1);

    // The older vault may use the republished earlier value meanwhile, but writes no note
    // against it. Once updated, it hands the newer one back.
    let mut copy = item(&republished, A, KEY, 1, b"backed up");
    copy["from"] = json!({"owner":HERE,"item_id":id,"version":1});
    let mut third = list(3, &[copy], &[]);
    third["abandon_id"] = json!(abandon_id);
    assert_eq!(
        receive_bytes(&older, A, 3, &serde_json::to_vec(&third).unwrap()),
        SyncApplyOutcome::Applied
    );
    assert_eq!(count(&older, "sync_replace_notes"), 0);
    NEWER_MEMBER.set(Some("later"));
    let older = restart(&root, older);
    assert_eq!(serves(&older, KEY).as_deref(), Some(NEWER));
    assert_eq!(count(&older, "sync_owned_items"), 1);
}

#[test]
fn nothing_of_a_waiting_item_but_its_id_is_shown_or_logged() {
    UNREADABLE_MEMBER.set(Some("label"));
    let logs = crate::test_support::log_capture::CapturedLogs::new();
    let shown = logs.during(|| {
        // An item that is ignored because of its name has a log line, also when its value
        // can't be read. The line comes once per name and process.
        const KEPT: &str = "apikey:kept-here-by-the-quiet-test";
        let (_kept_root, keeps) = setup("sync-waiting-quiet-kept");
        keeps.create(KEPT, &record(b"kept")).unwrap();
        keeps
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE credentials SET this_computer_only = 1 WHERE credential_id = ?1",
                    [KEPT],
                )
            })
            .unwrap();
        receive(&keeps, A, 1, &[labelled(Z, A, KEPT, 1)], &[]);

        let (root, store) = setup("sync-waiting-quiet");
        receive(&store, A, 1, &[item(X, A, KEY, 1, b"earlier")], &[]);
        let mut unknown = item(Y, A, "name-canary", 1, NEWER);
        unknown["name"]["domain"] = json!("domain-canary");
        unknown["beside"] = json!("beside-canary");
        receive(
            &store,
            A,
            2,
            &[
                labelled(X, A, KEY, 2),
                unknown,
                labelled(Z, A, "apikey:new-canary", 1),
            ],
            &[],
        );
        let refused = store
            .check_credential_sync_change(KEY, None)
            .unwrap_err()
            .to_string();
        let store = restart(&root, store);
        let status = store.sync_status().unwrap();
        let (rows, _) =
            credential_inventory_read_only(&root.join("store.db"), Some(&store.key)).unwrap();
        assert_eq!(rows.rows.len(), 1);
        let sync: Vec<_> = rows.sync.iter().map(|(id, row)| (id, &row.live)).collect();
        let audit = store.read_audit(None).unwrap();
        [
            refused,
            serde_json::to_string(&status).unwrap(),
            serde_json::to_string(&sync).unwrap(),
            feedback(&store, A).to_string(),
            format!("{audit:?}"),
        ]
        .concat()
    });
    let newer = STANDARD.encode(NEWER);
    logs.assert_never_logged(
        "apikey:kept-here-by-the-quiet-test",
        ["canary", newer.as_str()],
    );
    assert!(shown.contains(X), "the id may be shown");
    assert!(!shown.contains("canary"), "{shown}");
    assert!(!shown.contains(&newer), "{shown}");
}

#[test]
fn a_change_or_deletion_that_comes_by_sync_ends_an_open_transfer_of_the_key() {
    use crate::federation::{NewOutgoingTransfer, OutgoingTransferState, SealedTransfer};
    let (_root, store) = setup("sync-ends-transfer");
    let send = |transfer_id: &str| {
        store
            .commit_outgoing_transfer_audited(&NewOutgoingTransfer {
                transfer_id: transfer_id.into(),
                receiver_member: format!("fed-computer:{A}"),
                credential_id: KEY.into(),
                sealed: SealedTransfer {
                    enc: vec![1; 32],
                    ciphertext: vec![2; 48],
                    aad: transfer_id.as_bytes().to_vec(),
                },
                created_at_ms: 1,
            })
            .unwrap();
    };
    let state = |transfer_id| {
        let row = store.outgoing_transfer(transfer_id).unwrap();
        row.unwrap().state
    };
    receive(&store, B, 1, &[item(Y, B, KEY, 1, b"first")], &[]);
    send(X);
    let mut moved = item(Y, B, KEY, 2, b"first");
    moved["value"]["provider_ids"] = json!(["example"]);
    receive(&store, B, 2, &[moved], &[]);
    assert_eq!(state(X), OutgoingTransferState::Pending, "the same value");
    receive(&store, B, 3, &[item(Y, B, KEY, 3, b"second")], &[]);
    assert_eq!(state(X), OutgoingTransferState::Abandoned);

    send(Z);
    let note = json!({"owner":B,"item_id":Y,"version":3});
    receive(&store, A, 1, &[], &[note]);
    assert_eq!(serves(&store, KEY), None);
    assert_eq!(state(Z), OutgoingTransferState::Abandoned);
}
