use super::*;
use crate::agent_secret::{ApprovalItem, SecretPut, USE_ENVELOPE_TAG};
use crate::store::{
    taxonomy_tests::rig, DesktopApproval, DesktopApprovalCheck, DesktopApprovalOp,
    TokenKeyWriteMode,
};
use claustrum_providers::catalog::{AuthDescriptor, AuthScheme, PROVIDER_CATALOG};

const NOW: i64 = 1_700_000_000_000;
const FP: &str = "00000000000000000000000000000011";
const MEMBER: &str = "fed-computer:00000000000000000000000000000011";
const HOME: &str = "fed-computer:00000000000000000000000000000022";

fn setup(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = rig(label, 172);
    store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    (root, store)
}

fn row(provider: &str) -> FlowProvider {
    FlowProvider::by_key(PROVIDER_CATALOG, provider).unwrap()
}

fn call(provider: &str, path: &str) -> SecretFlowApproval {
    SecretFlowApproval {
        name: "review-key".into(),
        flow: FlowIdentity {
            flow_id: "release watcher".into(),
            version: 3,
            code_hash: "0a".repeat(32),
            install_id: "install-one".into(),
        },
        target: UseTarget::ApiKey {
            scheme: "https".into(),
            port: 443,
            host: row(provider).hosts[0].into(),
            path: path.into(),
        },
        methods: Some(vec!["GET".into()]),
    }
}

fn provider(key: &str, reference: Option<&str>) -> EntryApprovalSelector {
    EntryApprovalSelector::Provider {
        provider: key.into(),
        connect_ref: reference.map(str::to_owned),
    }
}

fn request(
    store: &EncryptedStore,
    call: &SecretFlowApproval,
    selector: &EntryApprovalSelector,
) -> Value {
    store
        .request_entry_flow_approval(call, selector, PROVIDER_CATALOG, || NOW)
        .unwrap()
}

fn record(kind: CredentialKind, bytes: &[u8]) -> VaultRecord {
    VaultRecord::new_static(kind, "operator", bytes.to_vec(), None)
}

fn entry_item(reply: &Value) -> ApprovalItem {
    let bytes = URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    ApprovalItem {
        request_id: reply["request_id"].as_str().unwrap().into(),
        statement_sha256: phone::hex(&payload_hash(&bytes)),
    }
}

fn envelope(items: Vec<ApprovalItem>) -> ApprovalEnvelope {
    ApprovalEnvelope {
        v: std::str::from_utf8(USE_ENVELOPE_TAG).unwrap().into(),
        items,
        decision: "allow".into(),
        duration: "version".into(),
        grant_expires_at_ms: 0,
        device_fingerprint: FP.into(),
        issued_at_ms: NOW as u64,
    }
}

fn check(store: &EncryptedStore, envelope: &ApprovalEnvelope) -> DesktopApprovalCheck {
    store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            envelope.canonical_bytes().unwrap(),
            None,
            NOW,
        )
        .unwrap()
}

fn plan(store: &EncryptedStore, reply: &Value) -> DesktopApproval {
    match check(store, &envelope(vec![entry_item(reply)])) {
        DesktopApprovalCheck::Confirm(plan) => plan,
        DesktopApprovalCheck::Reply(reply) => panic!("expected a prompt, got {reply}"),
    }
}

fn approve(store: &EncryptedStore, reply: &Value) {
    let response = store
        .commit_desktop_approval(plan(store, reply), || NOW)
        .unwrap();
    assert_eq!(response["results"][0]["outcome"], "granted");
}

fn refusal(store: &EncryptedStore, reply: &Value) -> Value {
    match check(store, &envelope(vec![entry_item(reply)])) {
        DesktopApprovalCheck::Reply(reply) => reply,
        DesktopApprovalCheck::Confirm(_) => panic!("refused request produced a prompt"),
    }
}

fn put_agent_secret(store: &EncryptedStore, call: &SecretFlowApproval) {
    let UseTarget::ApiKey { host, .. } = &call.target else {
        unreachable!()
    };
    store
        .secret_put_audited(
            &SecretPut {
                kind: "agent_api_key".into(),
                name: call.name.clone(),
                host: Some(host.clone()),
                path_prefix: None,
                location: Some("authorization_bearer".into()),
                origin: None,
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: URL_SAFE_NO_PAD.encode(
                    agent_secret::deposit_plaintext(&agent_secret::SecretMaterial::ApiKey(
                        crate::secret::Secret::new(b"fixture-key".to_vec()),
                    ))
                    .expose(),
                ),
            },
            "operator",
        )
        .unwrap();
}

#[test]
fn flow_entry_approval_target_boundaries() {
    let (_root, store) = setup("flow-entry-target");
    let key = "appstoreconnect";
    let selector = provider(key, Some("card"));
    let mut at_limit = call(key, &format!("/{}", "a".repeat(507)));
    let second = call(key, &format!("/{}", "a".repeat(508)));
    request(&store, &at_limit, &selector);
    assert_eq!(
        store.request_entry_flow_approval(&second, &selector, PROVIDER_CATALOG, || NOW),
        Err(SecretError::InvalidParams.into())
    );

    at_limit.target = call(key, "/").target;
    at_limit.methods = Some(
        ["GET", "POST", "PUT", "PATCH", "DELETE"]
            .map(str::to_owned)
            .to_vec(),
    );
    request(&store, &at_limit, &selector);
    at_limit.methods.as_mut().unwrap().push("HEAD".into());
    assert_eq!(
        store.request_entry_flow_approval(&at_limit, &selector, PROVIDER_CATALOG, || NOW),
        Err(SecretError::InvalidParams.into())
    );
    at_limit.methods = Some(vec!["HEAD".into()]);
    assert_eq!(
        store.request_entry_flow_approval(&at_limit, &selector, PROVIDER_CATALOG, || NOW),
        Err(SecretError::InvalidParams.into())
    );
}

#[test]
fn flow_entry_approval_provider_resolves_before_target_then_chooses_every_active_entry() {
    let (_root, store) = setup("flow-entry-choice");
    let key = "openai";
    let row = row(key);
    let mut call = call(key, "/apps");
    let selector = provider(key, None);
    let wrong = EntryApprovalSelector::Credential(row.default_id.into());
    assert_eq!(
        store.request_entry_flow_approval(&call, &selector, PROVIDER_CATALOG, || NOW),
        Err(EntryFlowError::NeedsConnect(Some(key.into())))
    );
    if let UseTarget::ApiKey { port, .. } = &mut call.target {
        *port = 8443;
    }
    assert_eq!(
        store.request_entry_flow_approval(
            &call,
            &provider("missing", None),
            PROVIDER_CATALOG,
            || NOW
        ),
        Err(EntryFlowError::UnknownProvider)
    );
    assert_eq!(
        store.request_entry_flow_approval(&call, &wrong, PROVIDER_CATALOG, || NOW),
        Err(EntryFlowError::NeedsConnect(None))
    );
    assert_eq!(
        store.request_entry_flow_approval(&call, &selector, PROVIDER_CATALOG, || NOW),
        Err(EntryFlowError::HostNotAllowed)
    );
    if let UseTarget::ApiKey { port, .. } = &mut call.target {
        *port = 443;
    }

    store
        .create(row.default_id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    for i in (0..39).rev() {
        store
            .create(
                &format!("{}:{i:02}", row.default_id),
                &record(CredentialKind::ApiKey, b"fixture"),
            )
            .unwrap();
    }
    let oauth = format!("{}:oauth", row.default_id);
    let tokens = crate::OAuthCredential::import(
        "opencode",
        br#"{"access":"fixture-access","refresh":"fixture-refresh","expires":1700000000000}"#,
    )
    .unwrap();
    store
        .create(
            &oauth,
            &VaultRecord::new_oauth("operator", "openai", tokens, b"fixture".to_vec()),
        )
        .unwrap();
    let inactive = format!("{}:inactive", row.default_id);
    store
        .create(&inactive, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    store.mark_needs_reauth_retaining_intent(&inactive).unwrap();
    for id in [oauth, inactive] {
        assert_eq!(
            store.request_entry_flow_approval(
                &call,
                &EntryApprovalSelector::Credential(id),
                PROVIDER_CATALOG,
                || NOW
            ),
            Err(EntryFlowError::NeedsConnect(None))
        );
    }
    let err = store
        .request_entry_flow_approval(&call, &selector, PROVIDER_CATALOG, || NOW)
        .unwrap_err()
        .body();
    let items = err["error"]["candidates"].as_array().unwrap();
    assert_eq!(err["error"]["code"], "entry_choice_required");
    assert_eq!(err["error"]["class"], "permanent");
    assert_eq!(items.len(), 40);
    assert_eq!(items[0], json!({"id":row.default_id,"label":null}));
    for (i, item) in items[1..].iter().enumerate() {
        assert_eq!(
            *item,
            json!({"id":format!("{}:{i:02}",row.default_id),"label":format!("{i:02}")})
        );
    }
    assert_eq!(
        request(&store, &call, &wrong)["status"],
        "approval_required"
    );
}

#[test]
fn flow_entry_approval_reuses_identity_and_refuses_catalog_drift_until_requested_again() {
    let (_root, store) = setup("flow-entry-drift");
    let key = "openai";
    let id = row(key).default_id;
    let mut call = call(key, "/apps");
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let original = request(&store, &call, &provider(key, Some("card1")));
    assert_eq!(
        original,
        request(&store, &call, &provider(key, Some("card2")))
    );
    assert_eq!(
        original,
        request(&store, &call, &EntryApprovalSelector::Credential(id.into()))
    );
    let without_method = original.clone();
    call.methods = Some(vec!["GET".into(), "POST".into()]);
    let prior = request(&store, &call, &provider(key, None));
    assert_ne!(prior["request_id"], without_method["request_id"]);
    call.methods.as_mut().unwrap().reverse();
    assert_eq!(prior, request(&store, &call, &provider(key, None)));

    let mut modified = PROVIDER_CATALOG.api_key_provider(key).unwrap().clone();
    modified.auth = Some(AuthDescriptor {
        header: "x-api-key",
        scheme: AuthScheme::Raw,
    });
    let modified = [modified];
    let drifted = ProviderCatalog {
        api_keys: &modified,
        ..PROVIDER_CATALOG
    };
    let envelope = envelope(vec![entry_item(&prior)]);
    for catalog in [
        drifted,
        ProviderCatalog {
            api_keys: &[],
            ..PROVIDER_CATALOG
        },
    ] {
        assert!(matches!(
            store
                .store
                .with_conn(|conn| store.check_entry_approval(
                    conn,
                    &envelope,
                    Some(MEMBER),
                    catalog,
                    NOW
                ))
                .unwrap(),
            Err(EntryFlowError::ProviderNotFlowUsable)
        ));
    }
    let new = store
        .request_entry_flow_approval(&call, &provider(key, None), drifted, || NOW)
        .unwrap();
    assert_ne!(prior["request_id"], new["request_id"]);
    assert_eq!(
        refusal(&store, &prior)["results"][0]["code"],
        "approval_invalid"
    );
    let new_envelope = self::envelope(vec![entry_item(&new)]);
    assert!(store
        .store
        .with_conn(|conn| store.check_entry_approval(
            conn,
            &new_envelope,
            Some(MEMBER),
            drifted,
            NOW
        ))
        .unwrap()
        .is_ok());
}

fn seed_binding(store: &EncryptedStore, provider: &str, reference: &str, id: &str) {
    store.fenced_write(|tx| {
        let (pin, _) = store.local_flow_entry(tx, id, false)?.unwrap();
        tx.execute("INSERT INTO flow_connect_bindings(provider,connect_ref,credential_id,incarnation,fingerprint) VALUES(?1,?2,?3,?4,?5)", params![provider,reference,pin.id,pin.incarnation,pin.fingerprint])?;
        Ok(())
    }).unwrap();
}

fn binding(store: &EncryptedStore, key: &str, reference: &str) -> Option<EntryPin> {
    store
        .store
        .with_conn(|conn| connect_binding(conn, key, reference))
        .unwrap()
}

fn bind_audits(store: &EncryptedStore) -> Vec<audit::AuditEntry> {
    store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.op == AuditOp::FlowGrantBind.as_str())
        .collect()
}

fn connect_api_key(store: &EncryptedStore, id: &str, reference: &str) {
    store
        .create_login_key_with_connect_ref(
            PROVIDER_CATALOG,
            id,
            &record(CredentialKind::ApiKey, b"fixture"),
            reference,
            "conn-7",
        )
        .unwrap();
}

#[test]
fn flow_entry_binding_first_matching_creation_pins_every_approved_grant() {
    let (_root, store) = setup("flow-entry-first-bind");
    let key = "openai";
    let reference = "card";
    let selector = provider(key, Some(reference));
    let mut call = call(key, "/apps");
    approve(&store, &request(&store, &call, &selector));
    call.flow.install_id = "install-two".into();
    approve(&store, &request(&store, &call, &selector));

    store
        .create(
            row(key).default_id,
            &record(CredentialKind::ApiKey, b"plain fixture"),
        )
        .unwrap();
    connect_api_key(&store, row("anthropic").default_id, reference);
    assert!(binding(&store, key, reference).is_none());
    assert!(bind_audits(&store).is_empty());

    let id = "apikey:openai:first";
    connect_api_key(&store, id, reference);
    let pin = binding(&store, key, reference).unwrap();
    assert_eq!(pin.id, id);
    assert_eq!(pin.incarnation, store.credential_incarnation(id).unwrap());
    assert_eq!(
        pin.fingerprint,
        audit::payload_fingerprint(&store.audit_key, b"fixture")
    );
    let grants = store
        .store
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT credential_id, incarnation, fingerprint, replaced FROM flow_entry_grants",
            )?;
            let grants = stmt
                .query_map([], |row| EntryPin::read_optional(row, 0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(grants)
        })
        .unwrap();
    assert_eq!(grants, vec![Some(pin.clone()), Some(pin.clone())]);

    let rows = bind_audits(&store);
    assert_eq!(rows.len(), 2);
    let mut hashes = Vec::new();
    for row in &rows {
        assert_eq!(row.actor, "conn-7");
        assert_eq!(row.credential_id.as_deref(), Some(id));
        hashes.push(row.payload_hash.clone().unwrap());
    }
    hashes.sort_unstable();
    let mut expected = ["install-one", "install-two"].map(|install| {
        let fields = format!(
            "openai\ncard\nrelease watcher\n3\n{}\n{install}\nreview-key",
            "0a".repeat(32)
        );
        hex32(&audit::payload_fingerprint(
            &store.audit_key,
            fields.as_bytes(),
        ))
    });
    expected.sort_unstable();
    assert_eq!(hashes, expected);

    connect_api_key(&store, "apikey:openai:second", reference);
    assert_eq!(binding(&store, key, reference), Some(pin));
    assert_eq!(bind_audits(&store), rows);
}

#[test]
fn flow_entry_binding_ignores_removed_grants_and_unapproved_requests() {
    let (_root, store) = setup("flow-entry-non-grants");
    let key = "openai";
    let call = call(key, "/apps");
    let removed = request(&store, &call, &provider(key, Some("removed")));
    approve(&store, &removed);
    assert_eq!(
        store
            .fenced_write(|tx| tx.execute("DELETE FROM flow_entry_grants", []))
            .unwrap(),
        1
    );
    let pending = request(&store, &call, &provider(key, Some("pending")));
    connect_api_key(&store, "apikey:openai:removed", "removed");
    connect_api_key(&store, "apikey:openai:pending", "pending");

    let counts = store.store.with_conn(|conn| conn.query_row(
        "SELECT (SELECT count(*) FROM flow_entry_grants), consumed FROM flow_entry_requests WHERE request_id=?1",
        [pending["request_id"].as_str().unwrap()],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?)),
    )).unwrap();
    assert_eq!(counts, (0, false));
    assert!(bind_audits(&store).is_empty());
}

fn reject_bind_audits(store: &EncryptedStore) {
    store
        .fenced_write(|tx| {
            tx.execute_batch(
        "CREATE TRIGGER reject_bind BEFORE INSERT ON audit_log WHEN NEW.op='flow_grant_bind' \
         BEGIN SELECT RAISE(FAIL,'injected binding audit failure'); END;"
    )
        })
        .unwrap();
}

#[test]
fn flow_entry_binding_failure_rolls_back_the_token_key_creation_and_grant() {
    let (_root, store) = setup("flow-entry-bind-rollback");
    let key = "appstoreconnect";
    let id = row(key).default_id;
    let call = call(key, "/apps");
    let selector = provider(key, Some("card"));
    approve(&store, &request(&store, &call, &selector));
    let audit_before = store.read_audit(None).unwrap();
    reject_bind_audits(&store);

    let create = || {
        store.store_token_key_audited(
            id,
            b"fixture-fields".to_vec(),
            &["fixture-provider".into()],
            &["connector".into()],
            TokenKeyWriteMode::Connect {
                catalog: PROVIDER_CATALOG,
                reference: "card",
            },
            "conn-7",
        )
    };
    assert!(create().is_err());
    assert!(matches!(store.meta(id), Err(StoreOpError::NotFound)));
    assert!(binding(&store, key, "card").is_none());
    assert!(store
        .store
        .with_conn(|conn| conn.query_row(
            "SELECT credential_id IS NULL FROM flow_entry_grants",
            [],
            |r| r.get::<_, bool>(0)
        ))
        .unwrap());
    assert_eq!(store.read_audit(None).unwrap(), audit_before);

    store
        .fenced_write(|tx| tx.execute_batch("DROP TRIGGER reject_bind"))
        .unwrap();
    let incarnation = create().unwrap();
    assert_eq!(
        binding(&store, key, "card").unwrap().incarnation,
        incarnation
    );
    assert_eq!(bind_audits(&store).len(), 1);
}

#[test]
fn flow_entry_approval_source_conflicts_and_explicit_credential_overrides_unbound_connect() {
    let (_root, store) = setup("flow-entry-conflict");
    let key = "openai";
    let id = row(key).default_id;
    let mut call = call(key, "/apps");
    let connect = request(&store, &call, &provider(key, Some("card1")));
    let conflict = request(&store, &call, &provider(key, Some("card2")));
    assert_ne!(connect["request_id"], conflict["request_id"]);
    assert_eq!(
        plan(&store, &connect).summary(),
        "Allow the automation release watcher to use the OpenAI (API Key) key connected on this card."
    );
    approve(&store, &connect);
    assert_eq!(
        store.request_entry_flow_approval(
            &call,
            &provider(key, Some("card2")),
            PROVIDER_CATALOG,
            || NOW
        ),
        Err(EntryFlowError::GrantConflict)
    );
    assert_eq!(
        refusal(&store, &conflict),
        EntryFlowError::GrantConflict.body()
    );
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let cred = request(&store, &call, &provider(key, None));
    assert_eq!(
        plan(&store, &cred).summary(),
        format!("Allow the automation release watcher to use the key {id}.")
    );
    approve(&store, &cred);
    assert_eq!(
        refusal(&store, &conflict),
        EntryFlowError::GrantConflict.body()
    );
    assert_eq!(
        store
            .store
            .with_conn(|c| c.query_row(
                "SELECT connect_ref,credential_id FROM flow_entry_grants",
                [],
                |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?))
            ))
            .unwrap(),
        (None, id.into())
    );

    call.name = "other-name".into();
    assert_eq!(
        store.request_entry_flow_approval(&call, &provider(key, None), PROVIDER_CATALOG, || NOW),
        Err(EntryFlowError::GrantConflict)
    );
    call.name = "review-key".into();
    let other = format!("{id}:other");
    store
        .create(&other, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    assert_eq!(
        store.request_entry_flow_approval(
            &call,
            &EntryApprovalSelector::Credential(other),
            PROVIDER_CATALOG,
            || NOW
        ),
        Err(EntryFlowError::GrantConflict)
    );
    if let UseTarget::ApiKey { path, .. } = &mut call.target {
        *path = "/new".into();
    }
    let same_source = request(&store, &call, &EntryApprovalSelector::Credential(id.into()));
    assert_ne!(same_source["request_id"], cred["request_id"]);
    approve(&store, &same_source);
}

#[test]
fn flow_entry_approval_bound_pair_keeps_its_source_during_reapproval() {
    let (_root, store) = setup("flow-entry-bound-pair");
    let key = "openai";
    let id = row(key).default_id;
    let mut call = call(key, "/apps");
    let selector = provider(key, Some("card"));
    let before_connect = request(&store, &call, &selector);
    connect_api_key(&store, id, "card");
    store.mark_needs_reauth_retaining_intent(id).unwrap();
    assert!(bind_audits(&store).is_empty());
    approve(&store, &before_connect);
    assert_eq!(bind_audits(&store).len(), 1);
    if let UseTarget::ApiKey { path, .. } = &mut call.target {
        *path = "/new".into();
    }
    let same_pair = request(&store, &call, &selector);
    approve(&store, &same_pair);
    assert_eq!(
        store.request_entry_flow_approval(
            &call,
            &provider(key, Some("different-card")),
            PROVIDER_CATALOG,
            || NOW
        ),
        Err(EntryFlowError::GrantConflict)
    );
    assert_eq!(
        store
            .store
            .with_conn(|c| c.query_row(
                "SELECT connect_ref,credential_id FROM flow_entry_grants",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            ))
            .unwrap(),
        ("card".into(), id.into())
    );
}

#[test]
fn flow_entry_binding_keeps_the_first_pin_even_after_removal() {
    let (_root, store) = setup("flow-entry-bind-deleted");
    let key = "openai";
    let id = row(key).default_id;
    let pending = request(&store, &call(key, "/apps"), &provider(key, Some("card")));
    connect_api_key(&store, id, "card");
    let first = binding(&store, key, "card").unwrap();
    store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    connect_api_key(&store, id, "card");
    assert_ne!(store.credential_incarnation(id).unwrap(), first.incarnation);
    assert_eq!(binding(&store, key, "card"), Some(first));
    assert_eq!(
        refusal(&store, &pending),
        EntryFlowError::CredentialReplaced.body()
    );
    assert!(bind_audits(&store).is_empty());
}

#[test]
fn flow_entry_approval_overwrites_mark_pins_in_all_three_tables_without_reviving_old_bytes() {
    let (_root, store) = setup("flow-entry-overwrites");
    let key = "openai";
    let id = row(key).default_id;
    let mut call = call(key, "/apps");
    let selector = provider(key, None);
    let a = record(CredentialKind::ApiKey, b"fixture-a");
    let b = record(CredentialKind::ApiKey, b"fixture-b");
    store.create(id, &a).unwrap();
    seed_binding(&store, key, "pair", id);
    let grant = request(&store, &call, &selector);
    store.mark_needs_reauth_retaining_intent(id).unwrap();
    approve(&store, &grant);
    let overwrite = || AuditCtx::admin(AuditOp::Overwrite);
    store
        .overwrite_unconditional_audited(id, &a, overwrite())
        .unwrap();
    if let UseTarget::ApiKey { path, .. } = &mut call.target {
        *path = "/other".into();
    }
    let live = request(&store, &call, &selector);
    let pending = plan(&store, &live);
    let marks = || {
        store.store.with_conn(|c| c.query_row(
        "SELECT (SELECT replaced FROM flow_entry_requests WHERE request_id=?1), (SELECT replaced FROM flow_entry_grants), (SELECT replaced FROM flow_connect_bindings)",
        [live["request_id"].as_str().unwrap()], |r| Ok([r.get::<_,bool>(0)?,r.get(1)?,r.get(2)?]),
    )).unwrap()
    };
    assert_eq!(marks(), [false; 3]);
    store
        .overwrite_cas_audited(id, &a, &payload_hash(a.payload.expose()), overwrite())
        .unwrap();
    assert_eq!(marks(), [false; 3]);
    store
        .overwrite_cas_audited(id, &b, &payload_hash(a.payload.expose()), overwrite())
        .unwrap();
    assert_eq!(marks(), [true; 3]);
    store
        .overwrite_unconditional_audited(id, &a, overwrite())
        .unwrap();
    assert_eq!(marks(), [true; 3]);
    assert_eq!(
        store.commit_desktop_approval(pending, || NOW).unwrap(),
        EntryFlowError::CredentialReplaced.body()
    );
    assert_eq!(
        refusal(&store, &live),
        EntryFlowError::CredentialReplaced.body()
    );
    call.name = "different-name".into();
    let next = request(&store, &call, &selector);
    approve(&store, &next);
    assert_eq!(
        store
            .store
            .with_conn(
                |c| c.query_row("SELECT COUNT(*) FROM flow_entry_grants", [], |r| r
                    .get::<_, i64>(0))
            )
            .unwrap(),
        1
    );
}

#[test]
fn flow_entry_approval_token_key_replacement_refuses_the_old_incarnation() {
    let (_root, store) = setup("flow-entry-token-replacement");
    let key = "appstoreconnect";
    let id = row(key).default_id;
    let mut call = call(key, "/apps");
    let selector = EntryApprovalSelector::Credential(id.into());
    let original = store
        .store_token_key_audited(
            id,
            b"fixture-fields".to_vec(),
            &[],
            &[],
            TokenKeyWriteMode::Create,
            "operator",
        )
        .unwrap();
    let first = request(&store, &call, &selector);
    let statement: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(first["statement_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        statement["credential"],
        json!({"id":id,"incarnation":original,"name":call.name})
    );
    assert_eq!(statement["use"]["location"], "authorization_bearer");
    assert!(!statement.to_string().contains("fingerprint"));
    approve(&store, &first);
    if let UseTarget::ApiKey { path, .. } = &mut call.target {
        *path = "/new".into();
    }
    let old = request(&store, &call, &selector);
    let next = store
        .store_token_key_audited(
            id,
            b"fixture-fields".to_vec(),
            &[],
            &[],
            TokenKeyWriteMode::Replace,
            "operator",
        )
        .unwrap();
    assert_ne!(original, next);
    assert_eq!(
        refusal(&store, &old),
        EntryFlowError::CredentialReplaced.body()
    );
    call.name = "updated".into();
    approve(&store, &request(&store, &call, &selector));
}

#[test]
fn flow_entry_approval_and_name_form_share_limit_and_expire_in_both_directions() {
    let (_root, store) = setup("flow-entry-pending-limits");
    let key = "openai";
    let mut call = call(key, "/apps");
    put_agent_secret(&store, &call);
    for version in 1..=15 {
        call.flow.version = version;
        assert!(store.secret_request_flow_approval(&call, || NOW).is_ok());
    }
    call.flow.version = 16;
    let selector = provider(key, Some("card"));
    let entry = request(&store, &call, &selector);
    assert_eq!(request(&store, &call, &selector), entry);
    call.flow.version = 17;
    assert!(matches!(
        store.secret_request_flow_approval(&call, || NOW),
        Err(SecretError::PendingLimit)
    ));
    assert_eq!(
        store.request_entry_flow_approval(&call, &selector, PROVIDER_CATALOG, || NOW),
        Err(SecretError::PendingLimit.into())
    );
    let expiry = NOW + FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS;
    assert!(store.secret_request_flow_approval(&call, || expiry).is_ok());
    assert_eq!(
        store
            .store
            .with_conn(
                |c| c.query_row("SELECT COUNT(*) FROM flow_entry_requests", [], |r| r
                    .get::<_, i64>(0))
            )
            .unwrap(),
        0
    );

    assert!(store
        .request_entry_flow_approval(&call, &selector, PROVIDER_CATALOG, || expiry
            + FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS)
        .is_ok());
    assert_eq!(
        store
            .store
            .with_conn(|c| c
                .query_row("SELECT COUNT(*) FROM secret_pending_requests", [], |r| r
                    .get::<_, i64>(0)))
            .unwrap(),
        0
    );
}

#[test]
fn flow_entry_approval_envelope_is_bound_to_its_row_and_separate_from_agent_secret() {
    let (_root, store) = setup("flow-entry-separated");
    let key = "openai";
    let id = row(key).default_id;
    let mut call = call(key, "/apps");
    put_agent_secret(&store, &call);
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let agent = store
        .secret_request_flow_approval(&call, || NOW)
        .unwrap()
        .reply;
    let selector = provider(key, None);
    let entry = request(&store, &call, &selector);
    assert_ne!(agent["request_id"], entry["request_id"]);
    let list_before = store.secret_desktop_list(|| NOW).unwrap();
    assert!(!list_before
        .to_string()
        .contains(entry["request_id"].as_str().unwrap()));
    if let UseTarget::ApiKey { path, .. } = &mut call.target {
        *path = "/new".into();
    }
    let other = request(&store, &call, &selector);
    let mut wrong = entry_item(&entry);
    wrong.request_id = entry_item(&other).request_id;
    assert!(
        matches!(check(&store, &envelope(vec![wrong])), DesktopApprovalCheck::Reply(reply)
        if reply["results"][0]["code"] == "approval_invalid")
    );
    let mut wrong = entry_item(&entry);
    wrong.request_id = entry_item(&agent).request_id;
    assert!(
        matches!(check(&store, &envelope(vec![wrong])), DesktopApprovalCheck::Reply(reply)
        if reply["results"][0]["code"] == "approval_invalid")
    );
    approve(&store, &agent);
    let list_with_agent_grant = store.secret_desktop_list(|| NOW).unwrap();
    approve(&store, &entry);
    assert_eq!(
        store.secret_desktop_list(|| NOW).unwrap(),
        list_with_agent_grant
    );
    assert_eq!(store.store.with_conn(|c| c.query_row(
        "SELECT (SELECT COUNT(*) FROM secret_flow_grants), (SELECT COUNT(*) FROM flow_entry_grants)",
        [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    )).unwrap(), (1, 1));
}

#[test]
fn flow_entry_approval_remote_role_keeps_only_single_local_entry_on_the_desktop() {
    let (_root, store) = setup("flow-entry-remote-desktop");
    store
        .set_secret_home_audited(Some(HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    let call = call("openai", "/apps");
    let local = request(&store, &call, &provider("openai", Some("local-card")));
    let unknown = ApprovalItem {
        request_id: "00000000000000000000000000".into(),
        statement_sha256: "00".repeat(32),
    };
    let DesktopApprovalCheck::Reply(redirect) = check(&store, &envelope(vec![unknown])) else {
        panic!("unknown request should stay remote")
    };
    assert!(redirect.to_string().contains(HOME));
    let unknown = ApprovalItem {
        request_id: "00000000000000000000000000".into(),
        statement_sha256: "00".repeat(32),
    };
    let DesktopApprovalCheck::Reply(mixed) =
        check(&store, &envelope(vec![entry_item(&local), unknown]))
    else {
        panic!("mixed requests must stay remote")
    };
    assert_eq!(mixed, redirect);
    let mut wrong_computer = envelope(vec![entry_item(&local)]);
    wrong_computer.device_fingerprint = "00000000000000000000000000000022".into();
    assert!(
        matches!(check(&store, &wrong_computer), DesktopApprovalCheck::Reply(reply) if reply == redirect)
    );
    approve(&store, &local);
}
