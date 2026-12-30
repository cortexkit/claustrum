use super::*;
use crate::{
    operator_confirmation::{confirmed, StandIn},
    operator_op_tests::Rig,
    tests::federation_fixture_support::{self as support, Ledger, Reply, SharedCallosumStandIn},
};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    enrollment::{enrollment_secret_hash, RequestedGrant, RequestedGrantSelector},
    settings::SafetySettings,
    store::{GrantOperation, SelectorKind},
};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

const GIVEN: &str = "permissions.report_given";
const REMOVED: &str = "permissions.report_removed";

fn grant(selector: &str, revoke: bool) -> Value {
    let op = if revoke {
        "admin.grant_revoke_v2"
    } else {
        "admin.grant_create_v2"
    };
    json!({"op":op, "v":2,"principal_kind":"reserved","principal_id":"notes-reader",
        "selector_kind":"exact","selector":selector,"operation":"read"})
}

async fn admin(rig: &Rig, op: Value) -> Value {
    let params = rig.signed_admin_params(&op).await;
    let reply: Value = serde_json::from_slice(&rig.request("admin.op", params).await.body).unwrap();
    assert!(
        reply.get("result").is_some(),
        "admin operation did not commit: {reply}"
    );
    reply["result"].clone()
}

/// The listed rows as the history gets them: each text names its credential.
fn named(mut rows: Value) -> Value {
    for row in rows.as_array_mut().unwrap() {
        assert_eq!(row["scope_label"], "can read the secret of this credential");
        row["scope_label"] = json!(format!(
            "can read the secret of {}",
            row["subject_label"].as_str().unwrap()
        ));
    }
    rows
}

fn catalog(caps: &[&str], complete: bool) -> Value {
    json!({"catalog_complete":complete,
        "modules":[{"module_id":"cingulate", "capabilities":{"provides":caps}}]})
}

fn configure(stand: &SharedCallosumStandIn) -> OutboundClient {
    let modules = catalog(&["history-given/v1", "history-removals/v1"], true)["modules"]
        .as_array()
        .unwrap()
        .clone();
    stand.set_catalog_modules(modules);
    for method in [GIVEN, REMOVED] {
        stand.answer(
            support::TARGET_MODULE,
            method,
            Reply::Ok(json!({"recorded":true})),
        );
    }
    OutboundClient::for_daemon(
        stand.connection_file(),
        "claustrum",
        Some("terminal-history"),
    )
}

fn recorded(stand: &SharedCallosumStandIn) -> Vec<Value> {
    stand
        .ledger()
        .into_iter()
        .filter_map(|entry| match entry {
            Ledger::Request {
                target,
                method,
                params,
            } if method == GIVEN || method == REMOVED => {
                assert_eq!(target, "cingulate");
                Some(json!({"method":method, "params":params}))
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn terminal_history_catalog_unknown_keeps_both_and_proven_absence_drops_only_one_kind() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    admin(&rig, grant("apikey:openai:notes", false)).await;
    admin(&rig, grant("apikey:openai:notes", true)).await;
    let end = rig.store.terminal_history_end().unwrap();
    assert_ne!(end, 0);
    for unknown in [
        None,
        Some(catalog(&[], false)),
        Some(json!({"catalog_complete":true,"modules":[{}]})),
    ] {
        pass(
            &rig.store,
            || async { unknown },
            |_, _| async { panic!("report without advertised capability") },
        )
        .await;
        for kind in [Kind::Given, Kind::Removed] {
            assert!(rig
                .store
                .next_terminal_report(kind, 0, end)
                .unwrap()
                .is_some());
        }
    }
    pass(
        &rig.store,
        || async { Some(catalog(&["history-removals/v1"], true)) },
        |kind, _| async move {
            assert_eq!(kind.method(), REMOVED);
            false // The capable module is away; nothing in this kind was acknowledged.
        },
    )
    .await;
    assert!(rig
        .store
        .next_terminal_report(Kind::Given, 0, end)
        .unwrap()
        .is_none());
    assert!(rig
        .store
        .next_terminal_report(Kind::Removed, 0, end)
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn terminal_history_lost_reply_and_store_error_retry_the_same_report() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    admin(&rig, grant("apikey:openai:notes", false)).await;
    let root = support::temp_root("terminal-history-retry");
    let stand = SharedCallosumStandIn::start(&root).await;
    let client = configure(&stand);
    for reply in [
        Reply::Drop,
        Reply::RouteRefusal("elicitation_store_error".into()),
        Reply::Ok(json!({"recorded":true})),
    ] {
        stand.answer(support::TARGET_MODULE, GIVEN, reply);
        send_pending(&rig.store, &client).await;
    }
    let calls = recorded(&stand);
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0], calls[1]);
    assert_eq!(calls[0], calls[2]);
    assert_eq!(rig.store.terminal_history_end().unwrap(), 0);
}

#[tokio::test]
async fn terminal_history_next_daemon_sends_an_offline_commit() {
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::{admin_approval::ApprovalContext, key::MasterKey};
    let (surface, store, path, _vault) = crate::tests::tmp_surface_with_store(113);
    drop(surface);
    let command = serde_json::from_value(grant("apikey:openai:offline-notes", false)).unwrap();
    credentials_core::admin_ops::apply_terminal(
        &store,
        command,
        "offline-cli",
        ApprovalContext::Offline,
        None,
    )
    .unwrap();
    let end = store.terminal_history_end().unwrap();
    let (_, committed) = store
        .next_terminal_report(Kind::Given, 0, end)
        .unwrap()
        .unwrap();
    drop(store);

    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: credentials_core::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let reopened =
        Arc::new(EncryptedStore::open(sqlite, MasterKey::from_bytes([113; 32])).unwrap());
    let root = support::temp_root("terminal-history-reopened");
    let stand = SharedCallosumStandIn::start(&root).await;
    let client = configure(&stand);
    send_pending(&reopened, &client).await;
    assert_eq!(
        recorded(&stand),
        [json!({"method":GIVEN, "params":committed})]
    );
    assert_eq!(reopened.terminal_history_end().unwrap(), 0);
}

#[tokio::test]
async fn terminal_history_plugin_approval_records_new_rows_not_grants_it_kept() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let requested = |selector: &str| RequestedGrant {
        selector: RequestedGrantSelector::Exact(selector.into()),
        operation: GrantOperation::Read,
    };
    let prior = "apikey:openai:plugin-prior";
    let new = "apikey:openai:plugin-new";
    rig.store
        .create_read_grant_audited(
            "enrolled",
            "notes-plugin",
            SelectorKind::Exact,
            prior,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let request = rig
        .store
        .propose_enrollment_with_requested_grants_by(
            None,
            "notes-plugin",
            &enrollment_secret_hash(&"af".repeat(32)).unwrap(),
            Some("Notes plugin"),
            Some(&[requested(prior), requested(new)]),
        )
        .unwrap();
    admin(
        &rig,
        json!({"op":"admin.enroll_approve","v":2,"request_id":request.request_id,
        "final_name":"notes-plugin","grant_requested":true,"keep_grants":true}),
    )
    .await;
    let end = rig.store.terminal_history_end().unwrap();
    let (_, given) = rig
        .store
        .next_terminal_report(Kind::Given, 0, end)
        .unwrap()
        .unwrap();
    let list = rig
        .store
        .secret_permissions_list(None, crate::secret_phone::wall_now_ms())
        .unwrap();
    assert_eq!(list["grants"].as_array().unwrap().len(), 2);
    let new_row = list["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["subject_label"] == new)
        .unwrap();
    assert_eq!(given["rows"], named(json!([new_row])));
    assert_eq!(given["rows"][0]["holder"]["label"], "Notes plugin");
}

#[tokio::test]
async fn terminal_history_only_admin_op_from_the_terminal_reports_the_same_secret_revoke() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let material = URL_SAFE_NO_PAD.encode(
        deposit_plaintext(&SecretMaterial::ApiKey(
            b"inert-history-test-value".to_vec().into(),
        ))
        .expose(),
    );
    let put = admin(
        &rig,
        json!({"op":"admin.secret_put","v":2,"name":"notes-key","kind":"agent_api_key",
        "host":"example.test","location":"authorization_bearer","material_b64url":material}),
    )
    .await;
    let incarnation = put["incarnation"].as_str().unwrap();
    let id = "01HF7YAT000000000000000003";
    let seed_grant = || {
        rig.db().execute(
        "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256)
         VALUES (?1,'notes-key',?2,'reserved:aft','head','fixture','scope','permanent',0,1,?3)",
        [id, incarnation, &"00".repeat(32)],
    ).unwrap()
    };
    let revoke = json!({"op":"admin.secret_revoke_grant","v":2,"grant_id":id});
    assert_eq!(seed_grant(), 1);
    let desktop = rig.request("operator.op", revoke.clone()).await;
    let desktop: Value = serde_json::from_slice(&desktop.body).unwrap();
    assert_eq!(desktop, json!({"result":{"outcome":"revoked"}}));
    assert_eq!(rig.store.terminal_history_end().unwrap(), 0);

    assert_eq!(seed_grant(), 1);
    let generic = admin(&rig, json!({"op":"permissions.revoke","v":1,"id":id})).await;
    assert_eq!(generic["outcome"], "revoked");
    assert_eq!(rig.store.terminal_history_end().unwrap(), 0);

    assert_eq!(seed_grant(), 1);
    let row = admin(&rig, json!({"op":"permissions.list","v":1})).await["grants"][0].clone();
    assert_eq!(admin(&rig, revoke).await["outcome"], "revoked");
    let end = rig.store.terminal_history_end().unwrap();
    let (_, report) = rig
        .store
        .next_terminal_report(Kind::Removed, 0, end)
        .unwrap()
        .unwrap();
    assert_eq!(report["rows"], json!([row]));
    assert!(!report.to_string().contains(&material));
}

#[tokio::test]
async fn terminal_history_records_the_production_sender_samples() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let confirmer = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    let relaxed = "apikey:openai:relaxed-notes";
    let checked = "apikey:openai:checked-notes";
    admin(&rig, grant(relaxed, false)).await;
    let before = rig
        .store
        .secret_permissions_list(None, crate::secret_phone::wall_now_ms())
        .unwrap()["grants"]
        .clone();
    let before = named(before);
    admin(&rig, grant(relaxed, true)).await;
    assert!(confirmer.requests.lock().unwrap().is_empty());
    rig.store
        .record_safety_raises(SafetySettings::STRICT)
        .unwrap();
    admin(&rig, grant(checked, false)).await;
    assert_eq!(confirmer.requests.lock().unwrap().len(), 1);

    rig.enroll("notes-plugin");
    for i in 0..66 {
        rig.store
            .create_read_grant_audited(
                "enrolled",
                "notes-plugin",
                SelectorKind::Exact,
                &format!("apikey:openai:sample-{i}"),
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    let listed = rig
        .store
        .secret_permissions_list(None, crate::secret_phone::wall_now_ms())
        .unwrap();
    admin(
        &rig,
        json!({"op":"admin.enroll_revoke","v":2,"name":"notes-plugin"}),
    )
    .await;
    assert_eq!(confirmer.requests.lock().unwrap().len(), 1);
    let root = support::temp_root("terminal-history-samples");
    let stand = SharedCallosumStandIn::start(&root).await;
    let client = configure(&stand);
    send_pending(&rig.store, &client).await;
    let calls = recorded(&stand);
    assert_eq!(calls.len(), 4);
    let params = |i: usize| &calls[i]["params"];
    assert_eq!(params(0)["by"], json!({"place":"this_computer"}));
    assert_eq!(params(0)["rows"], before);
    assert_eq!(
        params(1)["by"],
        json!({"place":"this_computer","verified":true})
    );
    assert_eq!(params(2)["by"], json!({"place":"this_computer"}));
    assert_eq!(params(2)["rows"], before);
    assert_eq!(params(3)["by"], json!({"place":"this_computer"}));
    assert_eq!(params(3)["more"], 2);
    let rows = listed["grants"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["holder"]["name"] == "notes-plugin")
        .take(64)
        .collect::<Vec<_>>();
    assert_eq!(params(3)["rows"], named(json!(rows)));
    assert_eq!(rig.store.terminal_history_end().unwrap(), 0);

    check_samples(&[
        ("given-relaxed.json", &calls[0]),
        ("given-verified.json", &calls[1]),
        ("removed-unverified.json", &calls[2]),
        ("removed-overflow.json", &calls[3]),
    ]);
}

fn check_samples(calls: &[(&str, &Value)]) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/terminal-history-v1");
    let record = std::env::var_os("CK_EMIT_SECRET_VECTORS").as_deref() == Some("1".as_ref());
    let mut sums = String::new();
    for (name, call) in calls {
        let sample = json!({"reporter":{"harness":"", "principal":"reserved:claustrum", "scoped":false},
            "reports":[{"call":call, "reply":{"result":{"recorded":true}}}]});
        if record {
            fs::write(
                dir.join(name),
                format!("{}\n", serde_json::to_string_pretty(&sample).unwrap()),
            )
            .unwrap();
        }
        let bytes = fs::read(dir.join(name)).unwrap();
        let expected = serde_json::from_slice::<Value>(&bytes).unwrap();
        assert_eq!(stable_fields(sample), stable_fields(expected), "{name}");
        use std::fmt::Write as _;
        writeln!(sums, "{:x}  {name}", Sha256::digest(bytes)).unwrap();
    }
    if record {
        fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
    }
    assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
}

fn stable_fields(mut sample: Value) -> Value {
    let params = &mut sample["reports"][0]["call"]["params"];
    let id = params.as_object_mut().unwrap().remove("id").unwrap();
    let id = id.as_str().unwrap();
    assert!(
        (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    );
    for field in ["given_at_ms", "removed_at_ms"] {
        if let Some(time) = params.as_object_mut().unwrap().remove(field) {
            assert!(time.as_u64().unwrap() > 0);
            params[field] = json!(0);
        }
    }
    for row in params["rows"].as_array_mut().unwrap() {
        assert!(row["granted_at_ms"].as_u64().unwrap() > 0);
        row["granted_at_ms"] = json!(0);
    }
    sample
}
