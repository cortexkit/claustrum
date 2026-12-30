//! A connection that an automation asks for again after the key is connected: the person
//! approves the exact key, and the grant stays the connection's.

use super::*;

const KEY: &str = "openai";
const CARD: &str = "card";

fn set_fleet(store: &EncryptedStore) {
    let changed = store
        .fenced_write(|tx| tx.execute("UPDATE secret_permission_state SET mode='fleet'", []))
        .unwrap();
    assert_eq!(changed, 1);
}

/// A vault with fleet permissions and an automation whose connection got its key after the
/// approval.
fn connected(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = setup(label);
    set_fleet(&store);
    approve(&store, &request(&store, &call(KEY, "/apps"), &card()));
    connect_api_key(&store, key_id(), CARD);
    (root, store)
}

fn card() -> EntryApprovalSelector {
    provider(KEY, Some(CARD))
}

fn key_id() -> &'static str {
    row(KEY).default_id
}

fn next_version() -> SecretFlowApproval {
    let mut next = call(KEY, "/apps");
    next.flow.version += 1;
    next.flow.code_hash = "0b".repeat(32);
    next
}

/// Whether the automation gets the key, by the provider and by the exact key. Both selectors
/// must give the same answer.
async fn key_use(
    store: &EncryptedStore,
    approval: &SecretFlowApproval,
) -> Result<(), EntryFlowError> {
    let mut use_call = release_call(approval, KEY, "/apps");
    let by_provider = store
        .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
        .await;
    use_call.selector = EntryFlowUseSelector::Credential(key_id().into());
    let by_key = store
        .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
        .await;
    assert_eq!(by_provider, by_key);
    by_provider.map(|reply| assert_eq!(reply["status"], "released"))
}

fn status_of(store: &EncryptedStore, approval: &SecretFlowApproval) -> Value {
    connect_status(store, &approval.flow)["items"].clone()
}

fn credential_item(state: &str) -> Value {
    json!([{"kind":"credential", "name":"review-key", "state":state}])
}

fn pending_item(reply: &Value) -> Value {
    json!([{"kind":"credential", "name":"review-key", "state":"pending",
        "request_id":reply["request_id"]}])
}

fn reopen(root: &std::path::Path) -> EncryptedStore {
    let sqlite = cortexkit_store::open_sqlite(&cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([172; 32])).unwrap()
}

#[tokio::test]
async fn a_connected_key_serves_before_and_after_a_second_approval_and_a_restart() {
    let (root, store) = connected("bound-again");
    let approval = call(KEY, "/apps");
    assert_eq!(key_use(&store, &approval).await, Ok(()));

    let again = request(&store, &approval, &card());
    let statement: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(again["statement_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(statement["v"], "ck-secret-flow-credential-statement/v2");
    assert!(
        !statement.to_string().contains(CARD),
        "the person signs the key, not the reference"
    );
    assert_eq!(request(&store, &approval, &card()), again);
    assert_eq!(key_use(&store, &approval).await, Ok(()));

    approve(&store, &again);
    assert_eq!(status_of(&store, &approval), credential_item("granted"));
    assert_eq!(key_use(&store, &approval).await, Ok(()));

    drop(store);
    let store = reopen(&root);
    assert_eq!(status_of(&store, &approval), credential_item("granted"));
    assert_eq!(key_use(&store, &approval).await, Ok(()));
}

#[tokio::test]
async fn a_new_version_of_an_automation_gets_the_connected_key_after_its_own_approval() {
    let (root, store) = connected("bound-new-version");
    let next = next_version();
    let asked = request(&store, &next, &card());
    drop(store);
    // The reference survives a restart between the request and the answer.
    let store = reopen(&root);
    assert_eq!(status_of(&store, &next), pending_item(&asked));
    assert_eq!(
        key_use(&store, &next).await,
        Err(SecretError::NotFound.into())
    );

    approve(&store, &asked);
    assert_eq!(status_of(&store, &next), credential_item("granted"));
    assert_eq!(key_use(&store, &next).await, Ok(()));
    // The version before it isn't cut off.
    assert_eq!(key_use(&store, &call(KEY, "/apps")).await, Ok(()));
}

/// The rows that a vault left behind before it kept the reference.
#[tokio::test]
async fn a_grant_without_its_reference_asks_again_and_serves_nothing() {
    let (_root, store) = connected("bound-old-grant");
    let approval = call(KEY, "/apps");
    store
        .fenced_write(|tx| {
            tx.execute_batch(
                "UPDATE flow_entry_grants SET connect_ref=NULL;
                 DELETE FROM flow_entry_requests WHERE consumed=1;",
            )
        })
        .unwrap();
    assert_eq!(status_of(&store, &approval), credential_item("ended"));
    let not_found: Result<(), EntryFlowError> = Err(SecretError::NotFound.into());
    assert_eq!(key_use(&store, &approval).await, not_found);

    let asked = request(&store, &approval, &card());
    assert_eq!(status_of(&store, &approval), pending_item(&asked));
    assert_eq!(key_use(&store, &approval).await, not_found);
    approve(&store, &asked);
    assert_eq!(status_of(&store, &approval), credential_item("granted"));
    assert_eq!(key_use(&store, &approval).await, Ok(()));
}

/// Its approval would take away the grant that works and put an unusable one in its place.
#[tokio::test]
async fn a_request_without_its_reference_cannot_replace_a_working_grant() {
    let (_root, store) = connected("bound-old-request");
    let next = next_version();
    let approval = call(KEY, "/apps");
    let old = [&approval, &next].map(|call| request(&store, call, &card()));
    store
        .fenced_write(|tx| tx.execute("UPDATE flow_entry_requests SET bound_connect_ref=NULL", []))
        .unwrap();
    for reply in &old {
        assert_eq!(
            refusal(&store, reply)["results"][0]["code"],
            "approval_invalid"
        );
    }
    assert_eq!(key_use(&store, &approval).await, Ok(()));
    assert_eq!(
        status_of(&store, &next)[0]["state"],
        "ended",
        "nobody can grant it any more"
    );

    let asked = request(&store, &next, &card());
    assert_ne!(asked["request_id"], old[1]["request_id"]);
    assert_eq!(status_of(&store, &next), pending_item(&asked));
    approve(&store, &asked);
    assert_eq!(key_use(&store, &next).await, Ok(()));
}

/// Requests from before the vault kept the connection's reference can't be approved any more,
/// and the automation is told to ask again. They stay for a late answer and must not use up
/// the limit.
#[tokio::test]
async fn requests_without_their_reference_dont_fill_the_limit() {
    let (_root, store) = connected("bound-old-limit");
    let limit = crate::agent_secret::MAX_FLOW_SECRET_PENDING_PER_INSTALL;
    let calls: Vec<SecretFlowApproval> = (0..=limit)
        .map(|n| {
            let mut call = next_version();
            call.flow.version += n as u64;
            call
        })
        .collect();
    let (one_too_many, calls) = calls.split_last().unwrap();
    let file_all = || -> Vec<Value> {
        let replies = calls
            .iter()
            .map(|call| request(&store, call, &card()))
            .collect();
        assert_eq!(
            store.request_entry_flow_approval(one_too_many, &card(), PROVIDER_CATALOG, || NOW),
            Err(SecretError::PendingLimit.into())
        );
        replies
    };
    let old = file_all();
    store
        .fenced_write(|tx| tx.execute("UPDATE flow_entry_requests SET bound_connect_ref=NULL", []))
        .unwrap();

    let new = file_all();
    approve(&store, &new[0]);
    for (old, new) in old.iter().zip(&new) {
        assert_ne!(old["request_id"], new["request_id"]);
        assert_eq!(
            refusal(&store, old)["results"][0]["code"],
            "approval_invalid"
        );
    }
    assert_eq!(status_of(&store, &calls[0]), credential_item("granted"));
    assert_eq!(key_use(&store, &calls[0]).await, Ok(()));
}

/// An automation that has to ask again may choose another key or name.
#[test]
fn a_grant_or_request_without_its_reference_doesnt_block_another_key_or_name() {
    let rows = [
        (
            "DELETE FROM flow_entry_requests",
            "UPDATE flow_entry_grants SET connect_ref=NULL",
        ),
        (
            "DELETE FROM flow_entry_grants",
            "UPDATE flow_entry_requests SET bound_connect_ref=NULL",
        ),
    ];
    for (only, lose_reference) in rows {
        for (name, reference) in [("review-key", "other-card"), ("other-name", CARD)] {
            let (_root, store) = connected("bound-old-conflict");
            request(&store, &call(KEY, "/apps"), &card());
            connect_api_key(&store, &format!("{}:other", key_id()), "other-card");
            let run = |sql: &str| store.fenced_write(|tx| tx.execute(sql, [])).unwrap();
            let mut next = call(KEY, "/apps");
            next.name = name.into();
            let selector = provider(KEY, Some(reference));

            run(only);
            assert_eq!(
                store.request_entry_flow_approval(&next, &selector, PROVIDER_CATALOG, || NOW),
                Err(EntryFlowError::GrantConflict),
                "{only}, {name}: a working one still holds its place"
            );
            assert_eq!(run(lose_reference), 1, "{lose_reference}");
            approve(&store, &request(&store, &next, &selector));
            let items = status_of(&store, &next);
            assert!(
                items
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| item["name"] == name && item["state"] == "granted"),
                "{lose_reference}, {name}: {items}"
            );
        }
    }
}

fn replace_key(store: &EncryptedStore) {
    store
        .overwrite_unconditional_audited(
            key_id(),
            &record(CredentialKind::ApiKey, b"another fixture"),
            AuditCtx::admin(AuditOp::Overwrite),
        )
        .unwrap();
}

fn remove_key(store: &EncryptedStore) {
    store
        .remove_audited(key_id(), AuditCtx::admin(AuditOp::Remove))
        .unwrap();
}

/// Nobody can approve a request for a key that is gone, so the automation has to ask again
/// instead of waiting, and the request must not stand in the way of the new one.
#[test]
fn a_request_ends_when_its_key_changes_before_the_approval() {
    type Change = fn(&EncryptedStore);
    let changes: [(&str, Change); 2] = [("replaced", replace_key), ("removed", remove_key)];
    for (label, change) in changes {
        let (_root, store) = connected(&format!("bound-pending-{label}"));
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)
                     ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                    ["a".repeat(32)],
                )
            })
            .unwrap();
        let approved = call(KEY, "/apps");
        let mut waiting = call(KEY, "/apps");
        waiting.flow.install_id = "install-two".into();
        let asked = [&approved, &waiting].map(|call| request(&store, call, &card()));
        let connection = |state: &str| json!({"kind":"connect", "name":"review-key", "state":state, "bound":true});
        let credential = |state: &str, reply: &Value| {
            json!({"kind":"credential", "name":"review-key", "state":state,
                "request_id":reply["request_id"]})
        };
        let holds_fence = |call: &SecretFlowApproval| {
            store
                .with_fleet_record_transaction(|tx| {
                    tx.connection_holds_fence(&call.flow, &call.name, Some(KEY), Some(NOW))
                })
                .unwrap()
        };
        assert_eq!(
            status_of(&store, &approved),
            json!([connection("granted"), credential("pending", &asked[0])])
        );
        assert_eq!(
            status_of(&store, &waiting),
            json!([credential("pending", &asked[1])])
        );
        assert!(holds_fence(&waiting));

        change(&store);
        for reply in &asked {
            assert_eq!(
                refusal(&store, reply),
                EntryFlowError::CredentialReplaced.body(),
                "{label}"
            );
        }
        assert_eq!(
            status_of(&store, &approved),
            json!([
                connection(if label == "replaced" {
                    "granted"
                } else {
                    "ended"
                }),
                credential("ended", &asked[0])
            ]),
            "{label}"
        );
        assert_eq!(
            status_of(&store, &waiting),
            json!([credential("ended", &asked[1])]),
            "{label}"
        );
        assert!(holds_fence(&approved), "{label}: its grant is still there");
        assert!(!holds_fence(&waiting), "{label}");

        // A replacement keeps the connection. A removal leaves it waiting for a key.
        // Neither can reuse an approval request for the previous value.
        let again = store
            .request_entry_flow_approval_on_machine(
                Some("deadbeef100000000000000000000000"),
                &waiting,
                &card(),
                true,
                PROVIDER_CATALOG,
                || NOW,
            )
            .unwrap();
        assert_ne!(again["request_id"], asked[1]["request_id"], "{label}");
        assert!(again["grant"].is_null(), "{label}");
    }
}

#[tokio::test]
async fn a_second_approval_follows_replacement_but_not_removal() {
    let removed = |store: &EncryptedStore| {
        remove_key(store);
        // The reference gets a new key, which nobody has approved for the automation.
        connect_api_key(store, key_id(), CARD);
    };
    type Change<'a> = &'a dyn Fn(&EncryptedStore);
    let changes: [(&str, Change); 2] = [("replaced", &replace_key), ("removed", &removed)];
    for (label, change) in changes {
        let (_root, store) = connected(&format!("bound-{label}"));
        let approval = call(KEY, "/apps");
        approve(&store, &request(&store, &approval, &card()));
        store.mark_needs_reauth_retaining_intent(key_id()).unwrap();
        assert_eq!(
            key_use(&store, &approval).await,
            Err(EntryFlowError::CredentialUnavailable)
        );
        assert_eq!(
            status_of(&store, &approval),
            credential_item("pending"),
            "{label}"
        );

        change(&store);
        if label == "replaced" {
            assert_eq!(key_use(&store, &approval).await, Ok(()));
            assert_eq!(status_of(&store, &approval), credential_item("granted"));
        } else {
            assert_eq!(
                key_use(&store, &approval).await,
                Err(EntryFlowError::CredentialReplaced)
            );
            assert_eq!(status_of(&store, &approval), credential_item("ended"));
        }
    }
}

/// The switch to fleet permissions retires saved keys and keeps connections. A connection
/// that was approved twice before it is still a connection.
#[tokio::test]
async fn a_second_approval_before_the_switch_leaves_a_connection_behind() {
    let (_root, store) = setup("bound-before-switch");
    let approval = call(KEY, "/apps");
    connect_api_key(&store, key_id(), CARD);
    approve(&store, &request(&store, &approval, &card()));
    assert_eq!(status_of(&store, &approval), credential_item("granted"));
    let retired = store
        .with_fleet_record_transaction(|tx| tx.secret_switch_retire_set())
        .unwrap();
    assert!(retired.flow_entry_grants.is_empty());
    set_fleet(&store);
    assert_eq!(key_use(&store, &approval).await, Ok(()));
}
