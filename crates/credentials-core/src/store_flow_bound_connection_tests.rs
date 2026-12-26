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
    assert_eq!(key_use(&store, &next).await, Err(SecretError::NotFound.into()));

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
        .fenced_write(|tx| {
            tx.execute("UPDATE flow_entry_requests SET bound_connect_ref=NULL", [])
        })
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

#[tokio::test]
async fn a_second_approval_ends_with_the_key_it_was_given_for() {
    let replaced = |store: &EncryptedStore| {
        store
            .overwrite_unconditional_audited(
                key_id(),
                &record(CredentialKind::ApiKey, b"another fixture"),
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
    };
    let removed = |store: &EncryptedStore| {
        store
            .remove_audited(key_id(), AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        // The reference gets a new key, which nobody has approved for the automation.
        connect_api_key(store, key_id(), CARD);
    };
    let changes: [(&str, &dyn Fn(&EncryptedStore)); 2] =
        [("replaced", &replaced), ("removed", &removed)];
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
        assert_eq!(
            key_use(&store, &approval).await,
            Err(EntryFlowError::CredentialReplaced),
            "{label}"
        );
        assert_eq!(
            status_of(&store, &approval),
            credential_item("ended"),
            "{label}"
        );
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
