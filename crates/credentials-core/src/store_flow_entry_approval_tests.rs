use super::*;
use crate::agent_secret::{ApprovalItem, SecretPut, USE_ENVELOPE_TAG};
use crate::secret::SecretString;
use crate::store::fleet_records::{DeviceObservation, DeviceSnapshot};
use crate::store::{
    flow_entries::connect_binding, taxonomy_tests::rig, DesktopApproval, DesktopApprovalCheck,
    DesktopApprovalOp, DesktopBatchCheck, DesktopBatchItem, GrantOperation, PhoneOperation,
    SelectorKind, TokenKeyWriteMode,
};
use claustrum_providers::catalog::{AuthDescriptor, AuthScheme, PROVIDER_CATALOG};

#[path = "store_flow_bound_connection_tests.rs"]
mod bound_connection_tests;
#[path = "store_flow_install_grant_tests.rs"]
mod install_grant_tests;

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
            query: None,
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

fn request_with_legacy_conflict(
    store: &EncryptedStore,
    first: &Value,
    call: &SecretFlowApproval,
    selector: &EntryApprovalSelector,
) -> Value {
    // Hide the first row from request admission, then put it back unchanged to
    // model conflicting requests recorded before the vault checked pending rows.
    let set_version = |version| {
        store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE flow_entry_requests SET flow_version=?1 WHERE request_id=?2",
                    params![version, first["request_id"].as_str().unwrap()],
                )
            })
            .unwrap();
    };
    let version = sql_i64(call.flow.version).unwrap();
    set_version(version + 1);
    let second = request(store, call, selector);
    set_version(version);
    second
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

pub(in crate::store) fn approve_openai_automation(store: &EncryptedStore) -> EntryFlowUse {
    store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let approval = call("openai", "/apps");
    approve(store, &request(store, &approval, &provider("openai", None)));
    release_call(&approval, "openai", "/apps")
}

#[test]
fn flow_entry_batch_rolls_back_if_an_item_becomes_invalid_after_an_earlier_apply() {
    let (_root, store) = setup("flow-entry-batch-rollback");
    let provider_key = "openai";
    let id = row(provider_key).default_id;
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let selector = EntryApprovalSelector::Credential(id.into());
    let one = call(provider_key, "/apps");
    let mut two = call(provider_key, "/apps");
    two.flow.install_id = "install-two".into();
    let prepare = || {
        let items = [&one, &two]
            .into_iter()
            .map(|call| DesktopBatchItem::Flow {
                bytes: envelope(vec![entry_item(&request(&store, call, &selector))])
                    .canonical_bytes()
                    .unwrap(),
                card_ref: None,
            })
            .collect();
        let DesktopBatchCheck::Confirm(plan) =
            store.check_desktop_approval_batch(items, NOW).unwrap()
        else {
            panic!("expected a batch confirmation");
        };
        plan
    };
    let stale = json!({"error":{"code":"approval_stale","class":"permanent"}});

    let batch = prepare();
    store
        .fenced_write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER invalidate_later_entry_request AFTER INSERT ON flow_entry_grants
         WHEN NEW.flow_install_id = 'install-one' BEGIN
             UPDATE flow_entry_requests SET replaced = 1 WHERE flow_install_id = 'install-two';
         END;",
            )
        })
        .unwrap();
    let audit_before = store.read_audit(None).unwrap().len();
    assert_eq!(
        store.commit_desktop_approval_batch(batch, || NOW).unwrap(),
        stale
    );
    assert_eq!(store.read_audit(None).unwrap().len(), audit_before);
    assert_eq!(
        store.secret_permissions_list(None, NOW).unwrap(),
        json!({"grants":[]})
    );
    let untouched = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT count(*) FROM flow_entry_requests WHERE consumed=0 AND replaced=0",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .unwrap();
    assert_eq!(untouched, 2);

    let batch = prepare();
    store
        .overwrite_unconditional_audited(
            id,
            &record(CredentialKind::ApiKey, b"changed fixture"),
            AuditCtx::admin(AuditOp::Overwrite),
        )
        .unwrap();
    let audit_before = store.read_audit(None).unwrap().len();
    assert_eq!(
        store.commit_desktop_approval_batch(batch, || NOW).unwrap(),
        stale
    );
    assert_eq!(store.read_audit(None).unwrap().len(), audit_before);
    assert_eq!(
        store.secret_permissions_list(None, NOW).unwrap(),
        json!({"grants":[]})
    );
}

#[test]
fn flow_entry_grant_rows_follow_credential_permissions_and_are_revocable() {
    let (_root, store) = setup("flow-entry-visibility-and-revocation");
    let key = "openai";
    let pending = call(key, "/apps");
    put_agent_secret(&store, &pending);
    let id = row(key).default_id;
    store
        .create_read_grant_audited(
            "reserved",
            "example-plugin",
            SelectorKind::Exact,
            id,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    approve(
        &store,
        &request(&store, &pending, &provider(key, Some("unbound"))),
    );
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let mut bound = call(key, "/apps");
    bound.flow.install_id = "install-bound".into();
    let selector = EntryApprovalSelector::Credential(id.into());
    approve(&store, &request(&store, &bound, &selector));
    assert_eq!(
        store
            .with_raw_conn(|conn| {
                conn.query_row(
        "SELECT COUNT(*) FROM flow_entry_grants WHERE provenance = 'card' AND granted_at_ms = ?1",
        [NOW], |r| r.get::<_, i64>(0),
    )
            })
            .unwrap(),
        2
    );
    let mut another_target = call(key, "/next");
    another_target.flow = bound.flow.clone();
    let still_pending = request(&store, &another_target, &selector);
    let bound_grant = "00000000000000000000000001";
    let pending_grant = "00000000000000000000000002";
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE flow_entry_grants SET grant_id=?1 WHERE credential_id IS NULL",
                [pending_grant],
            )?;
            tx.execute(
                "UPDATE flow_entry_grants SET grant_id=?1 WHERE credential_id IS NOT NULL",
                [bound_grant],
            )?;
            Ok(())
        })
        .unwrap();
    let list = store.secret_permissions_list(None, NOW).unwrap();
    let rows = list["grants"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows[0]["id"].as_str().unwrap().starts_with("cg_"));
    assert_eq!(rows[1]["id"], bound_grant);
    assert_eq!(
        rows[1]["subject_label"],
        format!("OpenAI (API Key) key {id}")
    );
    assert_eq!(rows[2]["id"], pending_grant);
    assert_eq!(
        rows[2]["subject_label"],
        "OpenAI (API Key) key connected on this card"
    );

    let phone = |op| {
        store
            .secret_phone_operation(FP, Some("fixture-pairing"), NOW, &op, || true, || NOW)
            .unwrap()
    };
    phone(PhoneOperation::Register {
        deposit_pub: crate::kem::public_half(&crate::kem::generate_key().unwrap())
            .unwrap()
            .0,
        approval_pub: p256::ecdsa::SigningKey::from_slice(&[42; 32])
            .unwrap()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
    });
    let secrets = phone(PhoneOperation::List);
    assert_eq!(secrets["secrets"][0]["name"], pending.name);
    assert_eq!(secrets["secrets"][0]["grants"], json!([]));
    assert_eq!(
        phone(PhoneOperation::Revoke {
            grant_id: pending_grant.into()
        }),
        json!({"outcome":"revoked"})
    );
    assert_eq!(
        store
            .revoke_flow_grants(&bound.flow.install_id, Some(bound.flow.version))
            .unwrap(),
        1
    );
    let exists: bool = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM flow_entry_requests WHERE request_id=?1)",
                [still_pending["request_id"].as_str().unwrap()],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert!(!exists);
    assert_eq!(
        store.secret_permissions_list(None, NOW).unwrap()["grants"],
        json!([rows[0]])
    );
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
                port: None,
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
                        crate::secret::Secret::new(b"fixture-service-key".to_vec()),
                    ))
                    .expose(),
                ),
            },
            "operator",
        )
        .unwrap();
}

fn submit_paired(store: &EncryptedStore, envelope: &ApprovalEnvelope) -> Value {
    submit_paired_at(store, envelope, NOW)
}

fn submit_paired_at(store: &EncryptedStore, envelope: &ApprovalEnvelope, now: i64) -> Value {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    let signer = SigningKey::from_slice(&[0x76; 32]).unwrap();
    let key = signer.verifying_key().to_encoded_point(false);
    let bytes = envelope.canonical_bytes().unwrap();
    let signature: Signature = signer.sign(&bytes);
    store
        .fenced_write(|tx| {
            store.secret_approval_tx(
                tx,
                FP,
                super::desktop::ApprovalAuthority::Paired {
                    class: crate::federation::ApproverClass::App,
                    public_key: key.as_bytes(),
                    signature: signature.to_der().as_bytes(),
                },
                &bytes,
                Some("install-card"),
                false,
                now,
            )
        })
        .unwrap()
        .unwrap()
}

#[test]
fn paired_mixed_approval_refuses_the_conflict_and_grants_the_other_items() {
    let (_root, store) = setup("paired-mixed-conflict");
    let key = "openai";
    let id = row(key).default_id;
    let other = format!("{id}:other");
    for (id, material) in [(id, b"fixture one"), (other.as_str(), b"fixture two")] {
        store
            .create(id, &record(CredentialKind::ApiKey, material))
            .unwrap();
    }
    let cred = call(key, "/apps");
    let first = request(&store, &cred, &EntryApprovalSelector::Credential(id.into()));
    let conflict = request_with_legacy_conflict(
        &store,
        &first,
        &cred,
        &EntryApprovalSelector::Credential(other),
    );
    let connect = request(
        &store,
        &call("anthropic", "/v1"),
        &provider("anthropic", Some("new-key")),
    );
    put_agent_secret(&store, &cred);
    let agent = store
        .secret_request_flow_approval(&cred, || NOW)
        .unwrap()
        .reply;
    let batch = envelope(
        [&conflict, &agent, &connect]
            .into_iter()
            .map(entry_item)
            .collect(),
    );

    assert_eq!(
        submit_paired(&store, &envelope(vec![entry_item(&first)])),
        json!({
            "results":[{"request_id":first["request_id"],"outcome":"granted"}]
        })
    );
    assert_eq!(
        submit_paired(&store, &batch),
        json!({"results":[
            {"request_id":conflict["request_id"],"outcome":"refused","code":"grant_conflict"},
            {"request_id":agent["request_id"],"outcome":"granted"},
            {"request_id":connect["request_id"],"outcome":"granted"}
        ]})
    );
    assert_eq!(store.store.with_conn(|conn| conn.query_row(
        "SELECT (SELECT COUNT(*) FROM secret_flow_grants), (SELECT COUNT(*) FROM flow_entry_grants), \
          (SELECT credential_id FROM flow_entry_grants WHERE provider='openai')",
        [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)),
    )).unwrap(), (1, 2, id.to_owned()));
}

#[test]
fn paired_mixed_approval_exact_resend_replays_without_writes() {
    let (_root, store) = setup("paired-mixed-replay");
    let call = call("openai", "/apps");
    put_agent_secret(&store, &call);
    let agent = store
        .secret_request_flow_approval(&call, || NOW)
        .unwrap()
        .reply;
    let entry = request(&store, &call, &provider("openai", Some("new-key")));
    let batch = envelope(vec![entry_item(&agent), entry_item(&entry)]);
    let reply = submit_paired(&store, &batch);
    assert_eq!(
        reply,
        json!({"results":[
            {"request_id":agent["request_id"],"outcome":"granted"},
            {"request_id":entry["request_id"],"outcome":"granted"}
        ]})
    );
    let audit = store.read_audit(None).unwrap();
    let expiry = NOW + FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS;
    for now in [NOW, NOW + 121_000, expiry - 1] {
        assert_eq!(submit_paired_at(&store, &batch, now), reply);
    }
    assert_eq!(store.read_audit(None).unwrap(), audit);
}

#[test]
fn a_saved_key_answer_dated_up_to_120_seconds_before_the_request_counts() {
    for (behind_ms, now, counts) in [(120_000, NOW, true), (120_001, NOW - 1, false)] {
        let (_root, store) = setup(&format!("single-entry-behind-{behind_ms}"));
        let call = call("openai", "/apps");
        let entry = request(&store, &call, &provider("openai", Some("new-key")));
        let mut approval = envelope(vec![entry_item(&entry)]);
        approval.issued_at_ms = (NOW - behind_ms) as u64;
        assert_eq!(
            submit_paired_at(&store, &approval, now)["results"][0]["outcome"],
            if counts { "granted" } else { "refused" },
            "{behind_ms} ms behind"
        );
    }
}

/// Each answer below is wrong in one way only, so only the condition for that can refuse it.
/// The accepted answers beside the time limits show that nothing else is wrong with them.
#[test]
fn an_answer_to_a_saved_key_request_counts_once_in_time_and_for_its_own_vault() {
    const SKEW: i64 = SECRET_ISSUE_SKEW_LIMIT_MS;
    const END: i64 = NOW + FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS;
    let filed = |label: &str| {
        let (root, store) = setup(&format!("single-entry-{label}"));
        let entry = request(
            &store,
            &call("openai", "/apps"),
            &provider("openai", Some("new-key")),
        );
        (root, store, entry)
    };
    let answer = |store: &EncryptedStore, entry: &Value, duration: &str, issued: i64, now: i64| {
        let mut approval = envelope(vec![entry_item(entry)]);
        approval.issued_at_ms = issued as u64;
        approval.duration = duration.into();
        let reply = submit_paired_at(store, &approval, now);
        match reply["results"][0]["outcome"].as_str() {
            Some("granted") => true,
            Some("refused") => {
                assert_eq!(reply["results"][0]["code"], "approval_invalid", "{reply}");
                false
            }
            _ => panic!("{reply}"),
        }
    };
    let grants = |store: &EncryptedStore| {
        store
            .store
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM flow_entry_grants", [], |r| {
                    r.get::<_, i64>(0)
                })
            })
            .unwrap()
    };

    // The first answer uses the request up; a new one, signed a moment later, finds it used.
    let (_root, store, entry) = filed("used");
    assert!(answer(&store, &entry, "version", NOW, NOW));
    store
        .fenced_write(|tx| tx.execute("DELETE FROM flow_entry_grants", []))
        .unwrap();
    assert!(!answer(&store, &entry, "version", NOW + 1, NOW + 1));
    assert_eq!(grants(&store), 0);

    for (label, duration, issued, now, counts) in [
        ("last-moment", "version", END - 1, END - 1, true),
        ("request-over", "version", END - 1, END, false),
        ("signed-after-the-end", "version", END, END - 1, false),
        ("in-the-window", "version", NOW, NOW + SKEW, true),
        ("after-the-window", "version", NOW, NOW + SKEW + 1, false),
        ("before-the-window", "version", NOW + SKEW + 1, NOW, false),
        ("other-duration", "permanent", NOW, NOW, false),
    ] {
        let (_root, store, entry) = filed(label);
        assert_eq!(
            answer(&store, &entry, duration, issued, now),
            counts,
            "{label}"
        );
        assert_eq!(grants(&store), i64::from(counts), "{label}");
    }

    // A request that this vault filed under another member id, or one it has no id for now.
    for (label, sql) in [
        (
            "other-member",
            "UPDATE settings SET value='fed-computer:00000000000000000000000000000022'
              WHERE name='federation.self_member'",
        ),
        (
            "no-member",
            "DELETE FROM settings WHERE name='federation.self_member'",
        ),
    ] {
        let (_root, store, entry) = filed(label);
        let changed = store.fenced_write(|tx| tx.execute(sql, [])).unwrap();
        assert_eq!(changed, 1, "{label}");
        assert!(!answer(&store, &entry, "version", NOW, NOW), "{label}");
        assert_eq!(grants(&store), 0, "{label}");
    }

    // `version` belongs to `allow` and has no end of its own. The envelope's own reading
    // refuses any other pair, so an answer that passes the duration check always has both.
    let other_pairs: [fn(&mut ApprovalEnvelope); 2] = [
        |approval| approval.decision = "delete".into(),
        |approval| approval.grant_expires_at_ms = 1,
    ];
    for change in other_pairs {
        let (_root, _store, entry) = filed("envelope");
        let mut approval = envelope(vec![entry_item(&entry)]);
        let read = |approval: &ApprovalEnvelope| {
            ApprovalEnvelope::parse_canonical(&approval.canonical_bytes().unwrap(), FP).err()
        };
        assert_eq!(read(&approval), None);
        change(&mut approval);
        assert_eq!(read(&approval), Some(SecretError::ApprovalInvalid));
    }
}

/// A lone connection request takes its own path through the approval.
#[test]
fn single_entry_resend_is_answered_until_a_day_after_the_flow_request_expires() {
    let (_root, store) = setup("single-entry-replay");
    let call = call("openai", "/apps");
    let entry = request(&store, &call, &provider("openai", Some("new-key")));
    let approval = envelope(vec![entry_item(&entry)]);
    let reply = submit_paired(&store, &approval);
    assert_eq!(reply["results"][0]["outcome"], "granted");
    let audit = store.read_audit(None).unwrap();
    let end = NOW + FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS + 86_400_000;
    for now in [NOW + 121_000, end - 1] {
        assert_eq!(submit_paired_at(&store, &approval, now), reply);
    }
    assert_eq!(
        submit_paired_at(&store, &approval, end)["results"][0]["code"],
        "approval_invalid"
    );
    assert_eq!(store.read_audit(None).unwrap(), audit);
}

fn release_call(approval: &SecretFlowApproval, key: &str, path: &str) -> EntryFlowUse {
    EntryFlowUse {
        selector: EntryFlowUseSelector::Provider(key.into()),
        flow: approval.flow.clone(),
        scheme: "https".into(),
        host: row(key).hosts[0].into(),
        port: 443,
        path: path.into(),
        query: None,
        method: "GET".into(),
    }
}

fn release_audit(store: &EncryptedStore, op: AuditOp) -> Vec<audit::AuditEntry> {
    store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|row| row.op == op.as_str())
        .collect()
}

#[tokio::test]
async fn flow_entry_release_static_binding_checks_target_and_pin_and_records_use() {
    let (_root, store) = setup("flow-entry-static-release");
    let key = "openai";
    let id = row(key).default_id;
    let approval = call(key, "/apps");
    let mut use_call = release_call(&approval, key, "/apps2");
    approve(
        &store,
        &request(&store, &approval, &provider(key, Some("card"))),
    );
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(SecretError::NotFound.into())
    );
    use_call.path = "/apps".into();
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(EntryFlowError::NeedsConnect(None))
    );
    let permissions = || store.secret_permissions_list(None, NOW).unwrap();
    assert_eq!(
        permissions()["grants"][0]["subject_label"],
        "OpenAI (API Key) key connected on this card"
    );

    connect_api_key(&store, id, "card");
    store.mark_needs_reauth_retaining_intent(id).unwrap();
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(EntryFlowError::CredentialUnavailable)
    );
    store
        .overwrite_unconditional_audited(
            id,
            &record(CredentialKind::ApiKey, b"fixture"),
            AuditCtx::admin(AuditOp::Overwrite),
        )
        .unwrap();

    let mut providers = PROVIDER_CATALOG.api_keys.to_vec();
    providers
        .iter_mut()
        .find(|row| row.key == key)
        .unwrap()
        .auth = Some(AuthDescriptor {
        header: "x-api-key",
        scheme: AuthScheme::Raw,
    });
    let drifted = ProviderCatalog {
        api_keys: &providers,
        ..PROVIDER_CATALOG
    };
    assert_eq!(
        store.use_flow_entry(&use_call, drifted, || NOW).await,
        Err(EntryFlowError::ProviderNotFlowUsable)
    );

    let expected = json!({"status":"released","kind":"agent_api_key","key_b64url":"Zml4dHVyZQ","location":"authorization_bearer"});
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 1)
            .await
            .unwrap(),
        expected
    );
    use_call.path = "/apps/1".into();
    use_call.query = Some(SecretString::new("ignored=%31".into()));
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 2)
            .await
            .unwrap(),
        expected
    );
    let list = permissions();
    let grant = &list["grants"][0];
    assert_eq!(grant["subject_label"], format!("OpenAI (API Key) key {id}"));
    assert_eq!(
        grant["holder"],
        json!({"kind":"flow", "flow_id":"release watcher", "flow_version":3,"flow_install_id":"install-one"})
    );
    assert_eq!(grant["methods"], json!(["GET"]));
    assert_eq!(grant["last_use_ms"], NOW + 2);
    assert_eq!(
        store.secret_permissions_list(Some("agent"), NOW).unwrap(),
        json!({"grants":[]})
    );
    let first = release_audit(&store, AuditOp::SecretFirstRelease);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].credential_id.as_deref(), Some(id));
    assert_eq!(first[0].actor, "reserved:basal");
    assert!(release_audit(&store, AuditOp::TokenKeyMint).is_empty());

    store
        .overwrite_unconditional_audited(
            id,
            &record(CredentialKind::ApiKey, b"different"),
            AuditCtx::admin(AuditOp::Overwrite),
        )
        .unwrap();
    let released = store
        .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 3)
        .await
        .unwrap();
    assert_eq!(released["key_b64url"], URL_SAFE_NO_PAD.encode(b"different"));
    store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    connect_api_key(&store, id, "card");
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(EntryFlowError::CredentialReplaced)
    );
    let refusal_count = store.store.with_conn(|conn| conn.query_row(
        "SELECT COUNT(*) FROM auth_events WHERE credential_id=?1 AND kind='secret_use_refusal' AND detail='credential_replaced'", [id], |r| r.get::<_,i64>(0),
    )).unwrap();
    assert_eq!(refusal_count, 1);
    let grant_id = grant["id"].as_str().unwrap();
    assert_eq!(
        store
            .secret_permissions_revoke(grant_id, "fixture", NOW)
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(SecretError::NotFound.into())
    );
}

#[tokio::test]
async fn flow_entry_release_provider_approval_uses_the_same_grant_with_either_selector() {
    let (_root, store) = setup("flow-entry-credential-selector");
    let key = "openai";
    let id = row(key).default_id;
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let approval = call(key, "/apps");
    approve(&store, &request(&store, &approval, &provider(key, None)));

    let mut use_call = release_call(&approval, key, "/apps");
    let expected = json!({
        "status":"released", "kind":"agent_api_key", "key_b64url":"Zml4dHVyZQ",
        "location":"authorization_bearer"
    });
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Ok(expected.clone())
    );
    use_call.selector = EntryFlowUseSelector::Credential(id.into());
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 1)
            .await,
        Ok(expected)
    );
    let grants = store.secret_permissions_list(None, NOW + 1).unwrap();
    assert_eq!(grants["grants"].as_array().unwrap().len(), 1);
    assert_eq!(grants["grants"][0]["last_use_ms"], NOW + 1);
    let first = release_audit(&store, AuditOp::SecretFirstRelease);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].credential_id.as_deref(), Some(id));
}

fn create_release_token_key(store: &EncryptedStore) -> (p256::ecdsa::SigningKey, String) {
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    let key = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
    let fields = serde_json::to_vec(&json!({
        "issuer_id":"00000000-0000-0000-0000-000000000001", "key_id":"FIXTURE001", "private_key":pem.as_str(),
    })).unwrap();
    let incarnation = store
        .store_token_key_audited(
            row("appstoreconnect").default_id,
            fields,
            &[],
            &[],
            TokenKeyWriteMode::Create { media: None },
            "fixture",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap()
        .0;
    (key, incarnation)
}

fn assert_scoped_release(reply: Value, signing: &p256::ecdsa::SigningKey, scope: &str) {
    use p256::ecdsa::{signature::Verifier as _, Signature};
    let jwt = URL_SAFE_NO_PAD
        .decode(reply["key_b64url"].as_str().unwrap())
        .unwrap();
    let jwt = std::str::from_utf8(&jwt).unwrap();
    let (signed, sig) = jwt.rsplit_once('.').unwrap();
    let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).unwrap()).unwrap();
    signing
        .verifying_key()
        .verify(signed.as_bytes(), &sig)
        .unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    let decode = |segment| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
    };
    assert_eq!(
        decode(header),
        json!({"alg":"ES256","kid":"FIXTURE001","typ":"JWT"})
    );
    assert_eq!(
        decode(claims),
        json!({"iss":"00000000-0000-0000-0000-000000000001","aud":"appstoreconnect-v1",
        "iat":1700000000,"exp":1700001140,"scope":[scope]})
    );
    assert_eq!(
        reply,
        json!({"status":"released","kind":"agent_api_key","key_b64url":URL_SAFE_NO_PAD.encode(jwt),"location":"authorization_bearer"})
    );
}

#[tokio::test]
async fn flow_entry_release_token_scope_is_byte_exact_and_kept_tokens_still_record_release() {
    let (_root, store) = setup("flow-entry-token-release");
    let key = "appstoreconnect";
    let id = row(key).default_id;
    let (signing, incarnation) = create_release_token_key(&store);
    let approval = call(key, "/apps");
    approve(&store, &request(&store, &approval, &provider(key, None)));
    let mut use_call = release_call(&approval, key, "/apps/18");

    let warm = store
        .read_token_key(
            PROVIDER_CATALOG,
            TokenKeyReadRequest {
                id,
                incarnation: &incarnation,
                scope: Some(&["GET /apps/18".into()]),
                min_ttl_ms: None,
                force_refresh: false,
                settings_only: false,
                actor: "fixture",
            },
            || NOW,
        )
        .await
        .unwrap()
        .unwrap();
    let reply = store
        .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 1)
        .await
        .unwrap();
    assert_eq!(reply["key_b64url"], URL_SAFE_NO_PAD.encode(&*warm.token));
    assert_scoped_release(reply, &signing, "GET /apps/18");
    assert_eq!(release_audit(&store, AuditOp::TokenKeyMint).len(), 1);
    assert_eq!(release_audit(&store, AuditOp::SecretFirstRelease).len(), 1);

    let checks = [
        ("", "GET /apps/18?"),
        (
            "opaque=%2f+%2F&x=?raw",
            "GET /apps/18?opaque=%2f+%2F&x=?raw",
        ),
    ];
    for (query, expected) in checks {
        use_call.query = Some(SecretString::new(query.into()));
        let reply = store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 2)
            .await
            .unwrap();
        assert_scoped_release(reply, &signing, expected);
    }
    let query = "q".repeat(512 - "GET /apps/18?".len());
    use_call.query = Some(SecretString::new(query.clone()));
    let reply = store
        .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 3)
        .await
        .unwrap();
    assert_scoped_release(reply, &signing, &format!("GET /apps/18?{query}"));

    use_call.query = Some(SecretString::new(format!("{query}q")));
    let before = store.read_audit(None).unwrap();
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 4)
            .await,
        Err(EntryFlowError::ScopeInvalid)
    );
    assert_eq!(store.read_audit(None).unwrap(), before);
    for (method, port, path) in [
        ("HEAD", 443, "/apps/18"),
        ("POST", 443, "/apps/18"),
        ("GET", 8443, "/apps/18"),
        ("GET", 443, "/apps2"),
    ] {
        use_call.method = method.into();
        use_call.port = port;
        use_call.path = path.into();
        assert_eq!(
            store
                .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 4)
                .await,
            Err(SecretError::NotFound.into())
        );
    }
    let last_use = store.secret_permissions_list(None, NOW).unwrap();
    assert_eq!(last_use["grants"][0]["last_use_ms"], NOW + 3);
    let mints = release_audit(&store, AuditOp::TokenKeyMint);
    assert_eq!(mints.len(), 4);
    for row in &mints {
        assert_eq!(
            row.credential_id.as_deref(),
            Some("tokenkey:appstoreconnect|scope:[\"GET /apps/18\"]")
        );
    }
    assert_eq!(
        mints
            .iter()
            .filter(|row| row.actor == "reserved:basal")
            .count(),
        3
    );
    let first = release_audit(&store, AuditOp::SecretFirstRelease);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].credential_id.as_deref(), Some(id));
}

#[tokio::test]
async fn grant_revoke_barrier_flow_token_rechecks_full_candidate_count_at_commit() {
    let (root, store) = setup("flow-entry-token-gate-candidates");
    let key = "appstoreconnect";
    create_release_token_key(&store);
    let approval = call(key, "/apps");
    approve(&store, &request(&store, &approval, &provider(key, None)));
    let mut use_call = release_call(&approval, key, "/apps/18");
    use_call.selector = EntryFlowUseSelector::Credential(row(key).default_id.into());
    store.grant_revoke_barrier().arm();
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(EntryFlowError::GrantRevocationsPending),
    );

    // Synthetic state: the first grant can serve while closed, but a second
    // grant with the same credential selector appears before token commit.
    let db = root.join("store.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute("UPDATE flow_entry_grants SET provenance='operator'", [])
        .unwrap();
    store.before_token_commit(move || {
        rusqlite::Connection::open(db).unwrap().execute(
            "INSERT INTO flow_entry_grants (grant_id,provider,name,flow_id,flow_version,flow_code_hash,flow_install_id,\
             connect_ref,credential_id,incarnation,fingerprint,host,location,path_prefix,methods,granted_at_ms,envelope_sha256,provenance) \
             SELECT 'fixture-added', 'fixture-provider', name,flow_id,flow_version,flow_code_hash,flow_install_id,\
             connect_ref,credential_id,incarnation,fingerprint,host,location,path_prefix,methods,granted_at_ms,envelope_sha256,'card' \
             FROM flow_entry_grants", [],
        ).unwrap();
    });
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(SecretError::NotFound.into()),
    );
    assert!(release_audit(&store, AuditOp::TokenKeyMint).is_empty());
    assert!(release_audit(&store, AuditOp::SecretFirstRelease).is_empty());
    let consumed = store.with_raw_conn(|conn| conn.query_row(
        "SELECT count(*) FROM flow_entry_grants WHERE first_released OR last_use_ms IS NOT NULL", [], |r| r.get::<_, i64>(0),
    )).unwrap();
    assert_eq!(consumed, 0);
}

/// A token is signed outside the transaction, so its grant is checked once more before the
/// token is handed over. Each change below happens while the token is being signed and leaves
/// alone everything else that is checked, so only its own condition can stop the release.
#[tokio::test]
async fn flow_entry_release_stops_when_the_grant_or_its_key_changes_during_signing() {
    type Change = fn(&EncryptedStore);
    let cases: [(&str, Change, Option<EntryFlowError>); 4] = [
        ("nothing", |_| {}, None),
        (
            "removals-arrive",
            |store| store.grant_revoke_barrier().arm(),
            Some(EntryFlowError::GrantRevocationsPending),
        ),
        (
            // The approved key is marked replaced on the grant; the stored key is the same.
            "grant-marked",
            |store| {
                let changed = store
                    .fenced_write(|tx| tx.execute("UPDATE flow_entry_grants SET replaced=1", []));
                assert_eq!(changed.unwrap(), 1);
            },
            Some(EntryFlowError::CredentialReplaced),
        ),
        (
            // The stored key has other bytes; its lifetime and the grant are the same.
            "other-bytes",
            |store| {
                store.replace_envelope_for_test(
                    row("appstoreconnect").default_id,
                    record(CredentialKind::TokenKey, b"another-key"),
                );
            },
            Some(EntryFlowError::CredentialReplaced),
        ),
    ];
    for (label, change, refusal) in cases {
        let (_root, store) = setup(&format!("flow-entry-signing-{label}"));
        let store = std::sync::Arc::new(store);
        let key = "appstoreconnect";
        create_release_token_key(&store);
        let approval = call(key, "/apps");
        approve(&store, &request(&store, &approval, &provider(key, None)));
        let use_call = release_call(&approval, key, "/apps/18");

        let (changed, was_changed) = std::sync::mpsc::channel();
        let during = std::sync::Arc::clone(&store);
        store.before_token_commit(move || {
            change(&during);
            changed.send(()).unwrap();
        });
        let answer = store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await;
        was_changed
            .try_recv()
            .unwrap_or_else(|_| panic!("{label}: no token was signed"));
        let released = usize::from(refusal.is_none());
        assert_eq!(
            answer.map(|reply| reply["status"].clone()),
            refusal.map_or(Ok(json!("released")), Err),
            "{label}"
        );
        for op in [AuditOp::TokenKeyMint, AuditOp::SecretFirstRelease] {
            assert_eq!(release_audit(&store, op).len(), released, "{label}");
        }
    }
}

#[tokio::test]
async fn flow_entry_release_first_use_and_token_mint_roll_back_together() {
    let (_root, store) = setup("flow-entry-release-atomic");
    let key = "appstoreconnect";
    create_release_token_key(&store);
    let approval = call(key, "/");
    approve(&store, &request(&store, &approval, &provider(key, None)));
    let use_call = release_call(&approval, key, "/outside-prefix");
    store
        .store
        .with_conn(|conn| {
            conn.execute_batch(
        "CREATE TRIGGER reject_test_mint BEFORE INSERT ON audit_log WHEN NEW.op='token_key_mint' \
         BEGIN SELECT RAISE(ABORT,'fixture mint audit failure'); END;",
    )
        })
        .unwrap();
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(SecretError::StoreError.into())
    );
    assert!(release_audit(&store, AuditOp::SecretFirstRelease).is_empty());
    let state = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT first_released,last_use_ms FROM flow_entry_grants",
                [],
                |r| Ok((r.get::<_, bool>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
        })
        .unwrap();
    assert_eq!(state, (false, None));
    store
        .store
        .with_conn(|conn| conn.execute_batch("DROP TRIGGER reject_test_mint"))
        .unwrap();
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW + 1)
            .await
            .unwrap()["status"],
        "released"
    );
    assert_eq!(release_audit(&store, AuditOp::SecretFirstRelease).len(), 1);
    assert_eq!(release_audit(&store, AuditOp::TokenKeyMint).len(), 1);
}

#[test]
fn a_flow_never_asks_to_send_a_providers_key_to_another_address() {
    let (_root, store) = setup("flow-entry-other-address");
    let selector = provider("openai", Some("card"));
    let asked = |scheme: &str, host: &str, port: u16| {
        let mut call = call("openai", "/apps");
        call.target = UseTarget::ApiKey {
            scheme: scheme.into(),
            query: None,
            port,
            host: host.into(),
            path: "/apps".into(),
        };
        store.request_entry_flow_approval(&call, &selector, PROVIDER_CATALOG, || NOW)
    };
    let host = row("openai").hosts[0];
    for (scheme, other, port) in [
        ("https", "evil.test", 443),
        ("http", host, 443),
        ("https", host, 8443),
    ] {
        assert_eq!(
            asked(scheme, other, port),
            Err(EntryFlowError::HostNotAllowed),
            "{scheme}://{other}:{port}"
        );
    }
    assert!(asked("https", host, 443).is_ok());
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
fn pending_entry_refuses_a_second_credential_for_one_provider_without_writing() {
    let (_root, store) = setup("pending-entry-second-credential");
    let key = "openai";
    let id = row(key).default_id;
    let other = format!("{id}:other");
    for (id, material) in [(id, b"fixture one"), (other.as_str(), b"fixture two")] {
        store
            .create(id, &record(CredentialKind::ApiKey, material))
            .unwrap();
    }
    let call = call(key, "/apps");
    let first = EntryApprovalSelector::Credential(id.into());
    let pending = request(&store, &call, &first);
    let audit_before = store.read_audit(None).unwrap();
    assert_eq!(
        store.request_entry_flow_approval(
            &call,
            &EntryApprovalSelector::Credential(other),
            PROVIDER_CATALOG,
            || NOW
        ),
        Err(EntryFlowError::GrantConflict)
    );
    assert_eq!(store.read_audit(None).unwrap(), audit_before);
    assert_eq!(
        store.secret_permissions_list(None, NOW).unwrap(),
        json!({"grants":[]})
    );
    assert_eq!(
        store
            .store
            .with_conn(
                |conn| conn.query_row("SELECT count(*) FROM flow_entry_requests", [], |r| r
                    .get::<_, i64>(0))
            )
            .unwrap(),
        1
    );
    assert_eq!(request(&store, &call, &first), pending);
}

#[test]
fn pending_entry_refuses_provider_under_a_different_name() {
    let (_root, store) = setup("pending-entry-provider-name");
    let key = "openai";
    let id = row(key).default_id;
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let mut call = call(key, "/apps");
    request(&store, &call, &EntryApprovalSelector::Credential(id.into()));
    call.name = "other-name".into();
    assert_eq!(
        store.request_entry_flow_approval(&call, &provider(key, None), PROVIDER_CATALOG, || NOW),
        Err(EntryFlowError::GrantConflict)
    );
}

#[test]
fn pending_entry_reuses_an_identical_request_even_with_a_legacy_conflict() {
    let (_root, store) = setup("pending-entry-reuse");
    let key = "openai";
    let call = call(key, "/apps");
    let first = provider(key, Some("card1"));
    let pending = request(&store, &call, &first);
    let other = provider(key, Some("card2"));
    let legacy = request_with_legacy_conflict(&store, &pending, &call, &other);
    assert_ne!(pending["request_id"], legacy["request_id"]);
    assert_eq!(request(&store, &call, &first), pending);
}

#[test]
fn pending_entry_allows_request_after_replacement() {
    let (_root, store) = setup("pending-entry-replacement");
    let key = "openai";
    let id = row(key).default_id;
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let selector = EntryApprovalSelector::Credential(id.into());
    let mut call = call(key, "/apps");
    let before = request(&store, &call, &selector);
    store
        .overwrite_unconditional_audited(
            id,
            &record(CredentialKind::ApiKey, b"replacement"),
            AuditCtx::admin(AuditOp::Overwrite),
        )
        .unwrap();
    call.name = "new-name".into();
    let after = request(&store, &call, &selector);
    assert_ne!(after["request_id"], before["request_id"]);
    assert_eq!(after["status"], "approval_required");
    approve(&store, &after);
}

#[test]
fn pending_entry_refuses_a_different_connect_ref_but_allows_a_same_named_cred() {
    let (_root, store) = setup("pending-entry-connect");
    let key = "openai";
    let call = call(key, "/apps");
    let pending = request(&store, &call, &provider(key, Some("card1")));
    assert_eq!(
        store.request_entry_flow_approval(
            &call,
            &provider(key, Some("card2")),
            PROVIDER_CATALOG,
            || NOW
        ),
        Err(EntryFlowError::GrantConflict)
    );
    let id = row(key).default_id;
    store
        .create(id, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let cred = request(&store, &call, &EntryApprovalSelector::Credential(id.into()));
    assert_eq!(cred["status"], "approval_required");
    assert_ne!(pending["request_id"], cred["request_id"]);
}

#[test]
fn pending_entry_stops_conflicting_at_expiry() {
    let (_root, store) = setup("pending-entry-expiry");
    let key = "openai";
    let call = call(key, "/apps");
    let first = request(&store, &call, &provider(key, Some("card1")));
    let expiry = first["expires_at_ms"].as_i64().unwrap();
    let request_at = |now| {
        store.request_entry_flow_approval(
            &call,
            &provider(key, Some("card2")),
            PROVIDER_CATALOG,
            || now,
        )
    };
    assert_eq!(request_at(expiry - 1), Err(EntryFlowError::GrantConflict));
    let second = request_at(expiry).unwrap();
    assert_eq!(second["status"], "approval_required");
    assert_ne!(first["request_id"], second["request_id"]);
}

#[test]
fn pending_entry_does_not_conflict_across_providers_or_flow_identities() {
    let (_root, store) = setup("pending-entry-scope");
    let key = "openai";
    let id = row(key).default_id;
    let other = format!("{id}:other");
    let anthropic = row("anthropic").default_id;
    for id in [id, &other, anthropic] {
        store
            .create(id, &record(CredentialKind::ApiKey, b"fixture"))
            .unwrap();
    }
    let mut original = call(key, "/apps");
    let first = request(
        &store,
        &original,
        &EntryApprovalSelector::Credential(id.into()),
    );
    let second = request(
        &store,
        &call("anthropic", "/v1"),
        &EntryApprovalSelector::Credential(anthropic.into()),
    );
    assert_ne!(first["request_id"], second["request_id"]);
    let other = EntryApprovalSelector::Credential(other);
    original.flow.version += 1;
    let different_version = request(&store, &original, &other);
    original.flow.version -= 1;
    original.flow.code_hash = "ab".repeat(32);
    let different_code = request(&store, &original, &other);
    assert_ne!(first["request_id"], different_version["request_id"]);
    assert_ne!(first["request_id"], different_code["request_id"]);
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

    let mut modified = *PROVIDER_CATALOG.api_key_provider(key).unwrap();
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
                    &envelope.items[0],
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
            &new_envelope.items[0],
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

fn try_connect_api_key(
    store: &EncryptedStore,
    id: &str,
    reference: &str,
) -> Result<(), StoreOpError> {
    store
        .create_login_key_with_connect_ref(
            PROVIDER_CATALOG,
            id,
            &record(CredentialKind::ApiKey, b"fixture"),
            reference,
            "conn-7",
            None,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .map(|_| ())
}

fn connect_api_key(store: &EncryptedStore, id: &str, reference: &str) {
    try_connect_api_key(store, id, reference).unwrap();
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

    let audit = store.audit_tip().unwrap();
    assert!(matches!(
        try_connect_api_key(&store, "apikey:openai:second", reference),
        Err(StoreOpError::ConnectRefBound)
    ));
    assert!(matches!(
        store.meta("apikey:openai:second"),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(store.audit_tip().unwrap(), audit);
    assert_eq!(binding(&store, key, reference), Some(pin));
    assert_eq!(bind_audits(&store), rows);
}

#[test]
fn connect_ref_bound_precedes_exists_even_when_key_needs_reauth() {
    let (_root, store) = setup("connect-ref-exists");
    let id = "apikey:openai:existing";
    connect_api_key(&store, id, "card");
    store.mark_needs_reauth_retaining_intent(id).unwrap();
    assert!(matches!(
        try_connect_api_key(&store, id, "card"),
        Err(StoreOpError::ConnectRefBound)
    ));
    assert!(matches!(
        try_connect_api_key(&store, id, "other"),
        Err(StoreOpError::AlreadyExists)
    ));
}

#[test]
fn connect_ref_bound_racing_saves_commit_only_one_key() {
    let (_root, store) = setup("connect-ref-race");
    let before = store.read_audit(None).unwrap().len();
    let barrier = std::sync::Barrier::new(2);
    let save = |id| {
        barrier.wait();
        (id, try_connect_api_key(&store, id, "card"))
    };
    let results = std::thread::scope(|scope| {
        let a = scope.spawn(|| save("apikey:openai:a"));
        let b = scope.spawn(|| save("apikey:openai:b"));
        [a.join().unwrap(), b.join().unwrap()]
    });
    let pin = binding(&store, "openai", "card").unwrap();
    for (id, result) in results {
        if id == pin.id {
            result.unwrap();
            assert_eq!(pin.incarnation, store.credential_incarnation(id).unwrap());
        } else {
            assert!(matches!(result, Err(StoreOpError::ConnectRefBound)));
            assert!(matches!(store.meta(id), Err(StoreOpError::NotFound)));
        }
    }
    assert_eq!(store.read_audit(None).unwrap().len(), before + 1);
}

#[test]
fn connect_ref_bound_non_flow_keys_do_not_claim_a_reference() {
    let (_root, store) = setup("connect-ref-non-flow");
    connect_api_key(&store, "apikey:kagi:one", "card");
    connect_api_key(&store, "apikey:kagi:two", "card");
    assert!(binding(&store, "kagi", "card").is_none());
    assert!(matches!(
        try_connect_api_key(&store, "apikey:kagi:one", "card"),
        Err(StoreOpError::AlreadyExists)
    ));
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
                media: None,
            },
            "conn-7",
            crate::admin_approval::ApprovalGuard::EXEMPT,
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
    let (incarnation, _, _) = create().unwrap();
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
    let conflict =
        request_with_legacy_conflict(&store, &connect, &call, &provider(key, Some("card2")));
    assert_ne!(connect["request_id"], conflict["request_id"]);
    assert_eq!(
        plan(&store, &connect).summary(),
        "Allow the automation release watcher to use the OpenAI (API Key) key you connect to it."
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
    assert!(store
        .store
        .with_conn(|conn| conn.query_row(
            "SELECT consumed FROM flow_entry_requests WHERE request_id=?1",
            [before_connect["request_id"].as_str().unwrap()],
            |r| r.get::<_, bool>(0)
        ))
        .unwrap());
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

fn connect_status(store: &EncryptedStore, flow: &FlowIdentity) -> Value {
    store
        .flow_install_status(&flow.install_id, flow.version, &flow.code_hash, || NOW)
        .unwrap()
}

#[tokio::test]
async fn connect_ref_bound_reuses_dead_binding_without_moving_old_grants() {
    let (_root, store) = setup("flow-entry-bind-deleted");
    let key = "openai";
    let id = row(key).default_id;
    let selector = provider(key, Some("card"));
    let original = call(key, "/apps");
    approve(&store, &request(&store, &original, &selector));
    let mut filed_early = call(key, "/apps");
    filed_early.flow.install_id = "early".into();
    let pending = request(&store, &filed_early, &selector);
    connect_api_key(&store, id, "card");
    let first = binding(&store, key, "card").unwrap();
    store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();

    let ended =
        json!({"items":[{"kind":"connect","name":original.name,"state":"ended","bound":true}]});
    assert_eq!(connect_status(&store, &original.flow), ended);
    let mut filed_after_removal = call(key, "/apps");
    filed_after_removal.flow.install_id = "after-removal".into();
    approve(&store, &request(&store, &filed_after_removal, &selector));
    assert_eq!(
        connect_status(&store, &filed_after_removal.flow),
        json!({"items":[{"kind":"connect","name":original.name,"state":"pending"}]})
    );

    connect_api_key(&store, id, "card");
    let second = binding(&store, key, "card").unwrap();
    assert_eq!(
        second.incarnation,
        store.credential_incarnation(id).unwrap()
    );
    assert_ne!(second.incarnation, first.incarnation);
    assert!(!second.replaced);
    approve(&store, &pending);
    let granted =
        json!({"items":[{"kind":"connect","name":original.name,"state":"granted","bound":true}]});
    assert_eq!(connect_status(&store, &filed_early.flow), granted);
    assert_eq!(connect_status(&store, &filed_after_removal.flow), granted);
    assert_eq!(connect_status(&store, &original.flow), ended);
    assert_eq!(
        store
            .use_flow_entry(
                &release_call(&original, key, "/apps"),
                PROVIDER_CATALOG,
                || NOW
            )
            .await,
        Err(EntryFlowError::CredentialReplaced)
    );
    assert_eq!(
        store
            .use_flow_entry(
                &release_call(&filed_early, key, "/apps"),
                PROVIDER_CATALOG,
                || NOW
            )
            .await
            .unwrap()["status"],
        "released"
    );
    assert_eq!(bind_audits(&store).len(), 3);
}

#[test]
fn connect_ref_stays_bound_through_replacement_but_not_deletion() {
    let (_root, store) = setup("connect-ref-replace");
    let key = "openai";
    let id = row(key).default_id;
    let approval = call(key, "/apps");
    approve(
        &store,
        &request(&store, &approval, &provider(key, Some("card"))),
    );
    connect_api_key(&store, id, "card");
    let next = record(CredentialKind::ApiKey, b"next fixture");
    store
        .replace_login_key_reviewed(id, &next, "conn-7", None, &[])
        .unwrap();
    assert!(matches!(
        try_connect_api_key(&store, "apikey:openai:other", "card"),
        Err(StoreOpError::ConnectRefBound)
    ));
    assert_eq!(
        connect_status(&store, &approval.flow)["items"][0]["state"],
        "granted"
    );

    store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert_eq!(
        connect_status(&store, &approval.flow)["items"][0]["state"],
        "ended"
    );
    connect_api_key(&store, "apikey:openai:other", "card");
    assert_eq!(
        binding(&store, key, "card").unwrap().id,
        "apikey:openai:other"
    );
    assert_eq!(
        connect_status(&store, &approval.flow)["items"][0]["state"],
        "ended"
    );
}

#[test]
fn flow_entry_approval_overwrites_end_requests_but_carry_grants_and_bindings() {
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
    assert_eq!(marks(), [true, false, false]);
    assert_eq!(
        binding(&store, key, "pair").unwrap().fingerprint,
        store
            .store
            .with_conn(
                |c| c.query_row("SELECT fingerprint FROM flow_entry_grants", [], |r| r
                    .get::<_, Vec<u8>>(0))
            )
            .unwrap()
    );
    use crate::admin_approval::ApprovalContext;
    use crate::admin_ops::{
        apply_terminal, AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1,
    };
    let reply = apply_terminal(
        &store,
        AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: id.into(),
            record: Box::new(a),
            mode: StoreMode::ReplaceUnconditional,
            audit_op: AdminAuditOp::Overwrite,
        },
        "offline-cli",
        ApprovalContext::Offline,
        None,
    )
    .unwrap();
    assert_eq!(reply, json!({"stored":true,"automations_kept":1}));
    assert_eq!(marks(), [true, false, false]);
    assert_eq!(
        store.commit_desktop_approval(pending, || NOW).unwrap(),
        EntryFlowError::CredentialReplaced.body()
    );
    assert_eq!(
        refusal(&store, &live),
        EntryFlowError::CredentialReplaced.body()
    );
    call.name = "different-name".into();
    assert_eq!(
        store.request_entry_flow_approval(&call, &selector, PROVIDER_CATALOG, || NOW),
        Err(EntryFlowError::GrantConflict)
    );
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

#[tokio::test]
async fn replacing_a_key_with_old_bytes_does_not_revive_a_stale_automation_grant() {
    let (_root, store) = setup("flow-entry-stale-pin");
    let key = "openai";
    let id = row(key).default_id;
    let old = record(CredentialKind::ApiKey, b"fixture-previous");
    let current = record(CredentialKind::ApiKey, b"fixture-current");
    store.create(id, &current).unwrap();
    let approval = call(key, "/apps");
    approve(&store, &request(&store, &approval, &provider(key, None)));
    let use_call = release_call(&approval, key, "/apps");
    assert!(store
        .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
        .await
        .is_ok());

    // Model an old grant whose fingerprint no longer matches but was never marked replaced.
    let stale = audit::payload_fingerprint(&store.audit_key, old.payload.expose());
    assert_eq!(
        store
            .fenced_write(|tx| tx.execute(
                "UPDATE flow_entry_grants SET fingerprint = ?1",
                [stale.as_slice()]
            ))
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(EntryFlowError::CredentialReplaced)
    );

    store
        .overwrite_unconditional_audited(id, &old, AuditCtx::admin(AuditOp::Overwrite))
        .unwrap();
    assert_eq!(
        store
            .use_flow_entry(&use_call, PROVIDER_CATALOG, || NOW)
            .await,
        Err(EntryFlowError::CredentialReplaced),
        "returning to the previous bytes must not let an automation use its stale grant"
    );
}

#[test]
fn flow_pin_carry_audit_failure_rolls_back_cas_replacement_and_pins() {
    use crate::admin_approval::ApprovalGuard;
    let (_root, store) = setup("flow-pin-carry-rollback");
    let key = "openai";
    let id = row(key).default_id;
    let mut call = call(key, "/apps");
    let selector = provider(key, Some("card"));
    let original = record(CredentialKind::ApiKey, b"fixture-original");
    let replacement = record(CredentialKind::ApiKey, b"fixture-replacement");
    approve(&store, &request(&store, &call, &selector));
    store
        .create_login_key_with_connect_ref(
            PROVIDER_CATALOG,
            id,
            &original,
            "card",
            "operator",
            None,
            ApprovalGuard::EXEMPT,
        )
        .unwrap();
    if let UseTarget::ApiKey { path, .. } = &mut call.target {
        *path = "/new".into();
    }
    let pending = request(&store, &call, &selector);
    let before = binding(&store, key, "card").unwrap();
    let audit_before = store.read_audit(None).unwrap();
    let pins = || {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT fingerprint, replaced FROM flow_entry_grants",
                    [],
                    |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, bool>(1)?)),
                )
            })
            .unwrap()
    };

    store
        .fenced_write(|tx| {
            tx.execute_batch(
        "CREATE TRIGGER reject_carry BEFORE INSERT ON audit_log WHEN NEW.op='flow_pins_carried' \
         BEGIN SELECT RAISE(FAIL,'injected carry audit failure'); END;"
    )
        })
        .unwrap();
    let replace = || {
        store.overwrite_cas_audited_approved(
            id,
            &replacement,
            &payload_hash(original.payload.expose()),
            AuditCtx::admin(AuditOp::Overwrite),
            ApprovalGuard::EXEMPT,
            SyncChangeReview::Internal,
        )
    };
    assert!(replace()
        .unwrap_err()
        .to_string()
        .contains("injected carry audit failure"));
    assert_eq!(store.get(id).unwrap().record_version, 1);
    assert!(store.get(id).unwrap().payload.expose() == original.payload.expose());
    assert_eq!(binding(&store, key, "card").as_ref(), Some(&before));
    assert_eq!(pins(), (before.fingerprint.clone(), false));
    assert_eq!(store.read_audit(None).unwrap(), audit_before);

    store
        .fenced_write(|tx| tx.execute_batch("DROP TRIGGER reject_carry"))
        .unwrap();
    let mut reply = json!({});
    replace().unwrap().report(&mut reply);
    assert_eq!(reply, json!({"automations_kept":1}));
    let after = binding(&store, key, "card").unwrap();
    assert_ne!(before.fingerprint, after.fingerprint);
    assert_eq!(pins(), (after.fingerprint.clone(), false));
    assert_eq!(
        refusal(&store, &pending),
        EntryFlowError::CredentialReplaced.body()
    );
    let rows = store.read_audit(None).unwrap();
    let row = rows
        .iter()
        .find(|row| row.op == "flow_pins_carried")
        .unwrap();
    let fields = format!(
        "{}\n{}\n1",
        phone::hex(&before.fingerprint),
        phone::hex(&after.fingerprint)
    );
    let fingerprint = hex32(&audit::payload_fingerprint(
        &store.audit_key,
        fields.as_bytes(),
    ));
    assert_eq!(row.credential_id.as_deref(), Some(id));
    assert_eq!(row.payload_hash.as_deref(), Some(fingerprint.as_str()));
}

#[test]
fn flow_entry_approval_token_key_replacement_carries_grants_but_ends_old_requests() {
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
            TokenKeyWriteMode::Create { media: None },
            "operator",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap()
        .0;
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
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap()
        .0;
    assert_ne!(original, next);
    assert_eq!(
        refusal(&store, &old),
        EntryFlowError::CredentialReplaced.body()
    );
    let pin = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT incarnation, replaced FROM flow_entry_grants",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)),
            )
        })
        .unwrap();
    assert_eq!(pin, (next, false));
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

    // Filing the next request drops the answered one. The same bytes still get their reply.
    let mut next = self::call("openai", "/apps");
    next.flow.install_id = "another-install".into();
    request(&store, &next, &provider("openai", Some("next-card")));
    let answered = entry_item(&local);
    let rows: i64 = store
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM flow_entry_requests WHERE request_id=?1",
                [&answered.request_id],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(rows, 0);
    let id = answered.request_id.clone();
    let DesktopApprovalCheck::Reply(again) = check(&store, &envelope(vec![answered])) else {
        panic!("an answered envelope never asks the person again")
    };
    assert_eq!(
        again,
        json!({"results":[{"request_id":id,"outcome":"granted"}]})
    );
}

/// A binary must keep serving and removing on a store one migration
/// behind the secret permission tables. On a current store each step below also
/// reads or updates those tables. On the older store it must skip them instead:
/// no preparation or fleet secret grant can exist there, and the vault is in
/// forwarded mode.
#[tokio::test]
async fn entry_serving_and_removal_work_one_migration_behind_secret_permissions() {
    let behind = crate::store::SECRET_PERMISSION_SCHEMA_VERSION - 1;
    let (_root, sqlite) =
        crate::store::taxonomy_tests::sqlite("flow-entry-behind-secret-permissions", 173);
    crate::store::migrate_through_for_test(&sqlite, behind).unwrap();
    let store = EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([173; 32])).unwrap();
    store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let key = "openai";
    let id = row(key).default_id;
    let approval = call(key, "/apps");

    // Seed the approved connection in the old row format. Filing and approving write columns
    // that this schema doesn't have yet.
    let hash = "0c".repeat(32);
    store
        .fenced_write(|tx| {
            let inserted = tx.execute(
                "INSERT INTO flow_entry_grants (grant_id, flow_install_id, flow_version, flow_id,
                 flow_code_hash, provider, name, host, path_prefix, methods, connect_ref,
                 location, granted_at_ms, envelope_sha256)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '/apps', '[\"GET\"]', 'card',
                 'authorization_bearer', ?9, ?10)",
                params![
                    super::next_secret_grant_id(tx, NOW)?,
                    approval.flow.install_id,
                    sql_i64(approval.flow.version)?,
                    approval.flow.flow_id,
                    approval.flow.code_hash,
                    key,
                    approval.name,
                    row(key).hosts[0],
                    NOW,
                    hash
                ],
            )?;
            assert_eq!(inserted, 1);
            append_audit_tx(
                tx,
                &store.audit_key,
                &AuditRecord {
                    op: AuditOp::SecretGrantCreate,
                    credential_id: Some(format!("secret-flow|{}", approval.flow.install_id)),
                    payload_hash: Some(hash),
                    actor: format!("desktop_confirmed:{MEMBER}"),
                    alarm: None,
                },
            )?;
            Ok(())
        })
        .unwrap();
    connect_api_key(&store, id, "card");
    // Serving the entry reads the permission mode, which reads as forwarded here.
    assert_eq!(
        store
            .use_flow_entry(
                &release_call(&approval, key, "/apps"),
                PROVIDER_CATALOG,
                || NOW
            )
            .await,
        Ok(json!({
            "status":"released", "kind":"agent_api_key", "key_b64url":"Zml4dHVyZQ",
            "location":"authorization_bearer"
        }))
    );
    // A flow secret release reads the same mode before it looks for a local grant.
    put_agent_secret(&store, &approval);
    let flow_use = crate::agent_secret::SecretFlowUse {
        name: approval.name.clone(),
        flow: approval.flow.clone(),
        target: approval.target.clone(),
        method: Some("GET".into()),
    };
    assert_eq!(
        store.secret_flow_use(&flow_use, || NOW).err(),
        Some(SecretError::NotFound)
    );
    // A forwarded vault records no head stamps, so this succeeds without writing.
    let head = crate::agent_secret::AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "H".into(),
        epoch: 4,
    };
    store
        .record_secret_head_stamp(crate::fleet_record_guard::VerifiedAgentStamp::Head {
            scope: &head,
            agent_id: None,
        })
        .unwrap();
    // Revoking the flow cancels its preparations, deleting the secret deactivates
    // preparations for its incarnation, and removing the credential deactivates
    // preparations pinned to it.
    assert_eq!(
        store
            .revoke_flow_grants(&approval.flow.install_id, None)
            .unwrap(),
        1
    );
    store
        .secret_operator_delete_audited(&approval.name, "operator")
        .unwrap();
    store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert_eq!(
        store
            .store
            .with_conn(crate::store::read_schema_version)
            .unwrap(),
        behind
    );
}

#[test]
fn fleet_connection_item_commits_with_the_consent_key_and_its_filing_generation() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    let (_root, store) = setup("fleet-connection-consent");
    let consent = SigningKey::from_slice(&[0x5a; 32]).unwrap();
    let public = consent
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let fingerprint = cortexkit_fleet_records::fingerprint(&public);
    store
        .fenced_write(|tx| {
            tx.execute("UPDATE secret_permission_state SET mode='fleet'", [])?;
            tx.execute(
                "INSERT INTO fleet_counted_device_keys (fingerprint,public_key,fleet_since_ms,is_local,state, answer_since_ms) \
                 VALUES (?1,?2,100,0,'counting', 100)",
                params![fingerprint, public],
            )
        })
        .unwrap();
    // No phone key is registered with this vault; the consent key from the key book signs.
    let submit = |reply: &Value| {
        let mut batch = envelope(vec![entry_item(reply)]);
        batch.device_fingerprint = fingerprint.clone();
        let bytes = batch.canonical_bytes().unwrap();
        let signature: Signature = consent.sign(&bytes);
        store
            .secret_phone_operation(
                FP,
                Some("pair-A"),
                NOW,
                &PhoneOperation::Approve {
                    envelope: bytes,
                    signature: signature.to_der().as_bytes().to_vec(),
                    digests: None,
                    card_ref: None,
                },
                || true,
                || NOW,
            )
            .unwrap()
    };
    let connect = request(
        &store,
        &call("anthropic", "/v1"),
        &provider("anthropic", Some("new-key")),
    );
    let statement: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(connect["statement_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(statement["v"], "ck-secret-flow-connect-statement/v2");
    assert_eq!(statement["mode"], "fleet");
    assert_eq!(
        submit(&connect),
        json!({"results":[{"request_id":connect["request_id"],"outcome":"granted"}]})
    );

    // Issuing the statement is its filing: a device re-paired afterwards cannot answer it.
    let second = request(
        &store,
        &call("openai", "/apps"),
        &provider("openai", Some("other-key")),
    );
    store
        .fenced_write(|tx| {
            tx.execute(
                "UPDATE fleet_counted_device_keys SET fleet_since_ms=200, answer_since_ms=200",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        submit(&second),
        json!({"results":[{"request_id":second["request_id"],"outcome":"refused","code":"pairing_revoked"}]})
    );
    assert_eq!(
        store
            .store
            .with_conn(|conn| conn
                .query_row("SELECT COUNT(*) FROM flow_entry_grants", [], |r| r
                    .get::<_, i64>(0)))
            .unwrap(),
        1
    );
}

#[test]
fn a_first_time_key_answers_a_flow_entry_filed_before_it_and_a_returned_key_does_not() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    let (_root, store) = setup("fleet-connection-first-time");
    store
        .fenced_write(|tx| tx.execute("UPDATE secret_permission_state SET mode='fleet'", []))
        .unwrap();
    let key = SigningKey::from_slice(&[0x5b; 32]).unwrap();
    let other = SigningKey::from_slice(&[0x5c; 32]).unwrap();
    let public = key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let fingerprint = cortexkit_fleet_records::fingerprint(&public);
    // A Connected Devices read listing the device since `since`, or no device at all.
    let observe = |since: Option<u64>, at: u64| {
        let snapshot = DeviceSnapshot {
            devices: since
                .map(|fleet_since_ms| DeviceObservation {
                    device_fingerprint: "device".into(),
                    pairing_id: "pair".into(),
                    approval_key_fingerprint: fingerprint.clone(),
                    approval_public_key: Some(public.clone()),
                    fleet_records: true,
                    fleet_since_ms,
                })
                .into_iter()
                .collect(),
            own_apps: Vec::new(),
            self_app: None,
            removed_from_account: false,
            left_out: Default::default(),
        };
        store.reconcile_fleet_devices(Some(&snapshot), at).unwrap();
    };
    let submit = |reply: &Value, signer: &SigningKey| {
        let mut batch = envelope(vec![entry_item(reply)]);
        batch.device_fingerprint = fingerprint.clone();
        let bytes = batch.canonical_bytes().unwrap();
        let signature: Signature = signer.sign(&bytes);
        store.secret_phone_operation(
            FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::Approve {
                envelope: bytes,
                signature: signature.to_der().as_bytes().to_vec(),
                digests: None,
                card_ref: None,
            },
            || true,
            || NOW,
        )
    };
    let open = |reply: &Value| {
        store
            .store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT consumed=0 FROM flow_entry_requests WHERE request_id=?1",
                    [reply["request_id"].as_str().unwrap()],
                    |r| r.get::<_, bool>(0),
                )
            })
            .unwrap()
    };

    let first = request(
        &store,
        &call("anthropic", "/v1"),
        &provider("anthropic", Some("new-key")),
    );
    observe(Some(100), 110);
    assert_eq!(submit(&first, &other), Err(SecretError::ApprovalInvalid));
    assert!(open(&first));
    assert_eq!(
        submit(&first, &key).unwrap(),
        json!({"results":[{"request_id":first["request_id"],"outcome":"granted"}]})
    );

    observe(None, 200);
    let second = request(
        &store,
        &call("openai", "/apps"),
        &provider("openai", Some("other-key")),
    );
    observe(Some(300), 310);
    let revoked = json!({"results":[{"request_id":second["request_id"],"outcome":"refused",
        "code":"pairing_revoked"}]});
    assert_eq!(submit(&second, &other).unwrap(), revoked);
    assert!(open(&second));
    assert_eq!(submit(&second, &key).unwrap(), revoked);
    assert!(!open(&second));
}

#[test]
fn fleet_bound_connect_ref_files_a_credential_v2_statement() {
    let (_root, store) = setup("fleet-bound-connect-statement");
    let key = "openai";
    let id = row(key).default_id;
    let reference = "connected-card";
    connect_api_key(&store, id, reference);
    store
        .fenced_write(|tx| tx.execute("UPDATE secret_permission_state SET mode='fleet'", []))
        .unwrap();
    let call = call(key, "/apps");
    let selector = provider(key, Some(reference));
    let reply = request(&store, &call, &selector);
    let statement: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(reply["statement_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(statement["v"], "ck-secret-flow-credential-statement/v2");
    assert_eq!(statement["mode"], "fleet");
    assert_eq!(statement["credential"]["id"], id);
    assert_eq!(request(&store, &call, &selector), reply);
}
