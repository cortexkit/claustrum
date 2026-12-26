use super::*;
use crate::desktop_confirm::{ConfirmFailure, OperatorConfirmation};
use credentials_core::settings::{MediaKeysForNewKeys, SafetySettings, TerminalWidening};
use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};
use tokio::sync::oneshot;

type Decision = Result<OperatorConfirmReply, ConfirmFailure>;
struct HeldConfirmation(mpsc::UnboundedSender<(OperatorConfirmRequest, oneshot::Sender<Decision>)>);

#[async_trait::async_trait]
impl OperatorConfirmation for HeldConfirmation {
    async fn confirm(&self, request: OperatorConfirmRequest) -> Decision {
        let (decide, decided) = oneshot::channel();
        self.0.send((request, decide)).unwrap();
        decided.await.unwrap()
    }
}

const KEY: &str = "opaque:admin-local-mark";

fn set(id: &str, value: bool) -> Value {
    json!({"op":"admin.set_this_computer_only", "v":1, "credential_id":id, "this_computer_only":value})
}

async fn signed(rig: &Rig, op: &Value) -> Value {
    let response = rig
        .request(OP_ADMIN_OP, rig.signed_admin_params(op).await)
        .await;
    serde_json::from_slice(&response.body).unwrap()
}

fn rig_with_unowned_row() -> Rig {
    let rig = Rig::new(vec![]);
    rig.db().execute("DELETE FROM sync_state", []).unwrap();
    rig.store
        .create(
            KEY,
            &VaultRecord::new_static(CredentialKind::Opaque, "fixture", vec![1], None),
        )
        .unwrap();
    rig
}

fn marked(rig: &Rig) -> bool {
    rig.db()
        .query_row(
            "SELECT this_computer_only FROM credentials WHERE credential_id = ?1",
            [KEY],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn this_computer_only_write_versions_require_an_explicit_upgrade() {
    use credentials_core::admin_ops::AdminOpBody;

    for (name, old, newest) in [
        ("admin.store", 1, 3),
        ("admin.store_with_categories", 1, 2),
        ("admin.store_with_media_choice", 2, 3),
        ("admin.gateway_create", 2, 3),
    ] {
        let record = VaultRecord::new_static(CredentialKind::ApiKey, "fixture", vec![1], None);
        let mut body = json!({
            "op":name, "v":old, "id":"apikey:fixture", "record":record,
            "audit_op":"put", "mode":{"kind":"create"}, "categories":["llm-provider"],
            "media":false, "base_url":"fixture", "auth_header":"Authorization",
            "auth_scheme":"bearer", "headers":[], "provider_ids":[],
        });
        let accepts = |body: &Value| {
            serde_json::from_value::<AdminOpBody>(body.clone())
                .unwrap()
                .has_valid_schema_version()
        };
        assert!(
            accepts(&body),
            "{name} no longer accepts its original version"
        );
        body["this_computer_only"] = json!(true);
        assert!(
            !accepts(&body),
            "{name} accepted a mark on its original version"
        );
        body["v"] = json!(old + 1);
        assert!(
            accepts(&body),
            "{name} refused a supported version with a mark"
        );
        body["v"] = json!(newest);
        assert!(accepts(&body), "{name} refused its newest version");
        body["v"] = json!(newest + 1);
        assert!(!accepts(&body), "{name} accepted an unknown version");
    }
}

#[tokio::test]
async fn this_computer_only_signed_refusals_and_repeated_values_do_not_write_audit() {
    const OAUTH: &str = "oauth:anthropic:admin-local-mark";
    let rig = rig_with_unowned_row();
    rig.bind_desktop().await;
    rig.store
        .create(OAUTH, &oauth_record("anthropic", None))
        .unwrap();
    let before = rig.store.read_audit(None).unwrap();
    let mut stale = set(KEY, true);
    stale["incarnation"] = json!("0".repeat(32));
    for (op, refusal) in [
        (set("opaque:missing", true), "not_found/permanent"),
        (stale, "not_found/permanent"),
        (
            set(OAUTH, true),
            "this_computer_only_not_applicable/permanent",
        ),
    ] {
        let reply = signed(&rig, &op).await;
        assert_eq!(reply["code"], "admin_refused");
        assert_eq!(reply["message"], refusal);
    }
    assert_eq!(
        signed(&rig, &set(KEY, false)).await["result"]["this_computer_only"],
        false
    );
    assert_eq!(rig.store.read_audit(None).unwrap(), before);
    for _ in 0..2 {
        assert_eq!(
            signed(&rig, &set(KEY, true)).await["result"]["this_computer_only"],
            true
        );
    }
    let audit = rig.store.read_audit(None).unwrap();
    assert_eq!(audit.len(), before.len() + 1);
    assert!(audit
        .iter()
        .any(|entry| entry.op == "set_this_computer_only"
            && entry.credential_id.as_deref()
                == Some("this_computer_only:opaque:admin-local-mark|0|1")));
    assert!(marked(&rig));
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);

    let reply = rig.request(OP_OPERATOR_OP, set(KEY, false)).await;
    let reply: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(reply["result"]["error"]["code"], "operator_op_not_allowed");
    assert!(marked(&rig));
}

#[tokio::test]
async fn this_computer_only_only_clearing_prompts_at_careful_and_locked() {
    for media in [MediaKeysForNewKeys::Automatic, MediaKeysForNewKeys::Ask] {
        let rig = rig_with_unowned_row();
        rig.bind_desktop().await;
        rig.store
            .record_safety_raises(SafetySettings {
                media_keys_for_new_keys: media,
                terminal_widening: TerminalWidening::Approve,
            })
            .unwrap();
        let (prompts, mut received) = mpsc::unbounded_channel();
        rig.admin
            .attach_desktop_confirmation(Arc::new(HeldConfirmation(prompts)));
        for value in [false, true, true] {
            let op = set(KEY, value);
            let reply = tokio::select! {
                biased;
                _ = received.recv() => panic!("a no-op or a narrowing change prompted"),
                reply = signed(&rig, &op) => reply,
            };
            assert_eq!(reply["result"]["this_computer_only"], value);
        }
        assert!(marked(&rig));
        let op = set(KEY, false);
        let request = signed(&rig, &op);
        tokio::pin!(request);
        let (prompt, decide) = tokio::select! {
            biased;
            _ = &mut request => panic!("clearing returned without confirmation"),
            prompt = received.recv() => prompt.unwrap(),
        };
        let prompt = serde_json::to_value(prompt).unwrap();
        assert_eq!(prompt["op"], "operator.confirm");
        assert!(prompt["summary"].as_str().unwrap().contains(KEY));
        assert!(marked(&rig), "the mark must wait for the person");
        assert!(decide
            .send(Ok(serde_json::from_value(confirmed()).unwrap()))
            .is_ok());
        assert_eq!(request.await["result"]["this_computer_only"], false);
        assert!(!marked(&rig));
        let audit = rig.store.read_audit(None).unwrap();
        assert!(audit
            .iter()
            .any(|entry| entry.op == "set_this_computer_only"
                && entry.credential_id.as_deref()
                    == Some("this_computer_only:opaque:admin-local-mark|1|0")));
    }
}

fn keep(id: &str, items: Option<&Value>) -> Value {
    let mut op = set(id, true);
    op["v"] = json!(2);
    if let Some(items) = items {
        op["items"] = items.clone();
    }
    op
}

fn owned_items(rig: &Rig, id: &str) -> i64 {
    rig.db()
        .query_row(
            "SELECT count(*) FROM sync_owned_items WHERE name = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn this_computer_only_v2_prompts_only_for_a_synced_key_and_a_decline_changes_nothing() {
    const SYNCED: &str = "opaque:admin-local-synced";
    // KEY was saved before sync started, so it has no sync items.
    let rig = rig_with_unowned_row();
    rig.db()
        .execute(
            "INSERT INTO sync_state (singleton, seeded, current_box) VALUES (1, 1, ?1)",
            ["a".repeat(32)],
        )
        .unwrap();
    rig.store
        .create(
            SYNCED,
            &VaultRecord::new_static(CredentialKind::Opaque, "fixture", vec![2], None),
        )
        .unwrap();
    let items = rig
        .store
        .sync_items_for("credential", SYNCED)
        .unwrap()
        .expect("the synced fixture has a live item");
    let items = serde_json::to_value(items).unwrap();
    assert_eq!(owned_items(&rig, SYNCED), 1);
    rig.bind_desktop().await;
    rig.store
        .record_safety_raises(SafetySettings {
            media_keys_for_new_keys: MediaKeysForNewKeys::Automatic,
            terminal_widening: TerminalWidening::Approve,
        })
        .unwrap();
    let (prompts, mut received) = mpsc::unbounded_channel();
    rig.admin
        .attach_desktop_confirmation(Arc::new(HeldConfirmation(prompts)));

    for (op, refusal) in [
        (keep(KEY, Some(&items)), "not_found/permanent"),
        (keep(SYNCED, None), "statement_outdated/permanent"),
    ] {
        let reply = tokio::select! {
            biased;
            _ = received.recv() => panic!("a refused set prompted"),
            reply = signed(&rig, &op) => reply,
        };
        assert_eq!(reply["code"], "admin_refused");
        assert!(
            reply["message"].as_str().unwrap().starts_with(refusal),
            "{reply}"
        );
    }
    let op = keep(KEY, None);
    let reply = tokio::select! {
        biased;
        _ = received.recv() => panic!("a key with no sync items prompted"),
        reply = signed(&rig, &op) => reply,
    };
    assert_eq!(reply["result"]["this_computer_only"], true);
    assert!(marked(&rig));

    let audit = rig.store.read_audit(None).unwrap();
    for decline in [true, false] {
        let op = keep(SYNCED, Some(&items));
        let request = signed(&rig, &op);
        tokio::pin!(request);
        let (prompt, decide) = tokio::select! {
            biased;
            _ = &mut request => panic!("deleting copies elsewhere returned without confirmation"),
            prompt = received.recv() => prompt.unwrap(),
        };
        let prompt = serde_json::to_value(prompt).unwrap();
        assert_eq!(prompt["op"], "operator.confirm");
        assert_eq!(
            prompt["summary"],
            format!("Stop syncing {SYNCED} and delete it from all other computers")
        );
        let decision = if decline {
            Err(ConfirmFailure::Refused(
                serde_json::from_value(json!({
                    "code": "operator_declined", "message": "declined", "detail": {"reason": "person"}
                }))
                .unwrap(),
            ))
        } else {
            Ok(serde_json::from_value(confirmed()).unwrap())
        };
        assert!(decide.send(decision).is_ok());
        let reply = request.await;
        if decline {
            assert_eq!(reply["message"], "approval_declined/permanent");
            assert_eq!(rig.store.read_audit(None).unwrap(), audit);
            assert_eq!(owned_items(&rig, SYNCED), 1);
            assert!(rig
                .store
                .sync_items_for("credential", SYNCED)
                .unwrap()
                .is_some());
        } else {
            assert_eq!(reply["result"]["this_computer_only"], true);
            assert_eq!(owned_items(&rig, SYNCED), 0);
        }
    }
    let marked_synced: bool = rig
        .db()
        .query_row(
            "SELECT this_computer_only FROM credentials WHERE credential_id = ?1",
            [SYNCED],
            |row| row.get(0),
        )
        .unwrap();
    assert!(marked_synced);
}

fn secret_put(name: &str, local_program: bool) -> credentials_core::agent_secret::SecretPut {
    use base64::Engine as _;
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
    use credentials_core::secret::Secret;
    let material = if local_program {
        SecretMaterial::LocalProgram(Secret::new("fixture password".into()))
    } else {
        SecretMaterial::ApiKey(Secret::new(b"fixture-service-key".to_vec()))
    };
    SecretPut {
        port: None,
        name: name.into(),
        kind: if local_program {
            "local_program"
        } else {
            "agent_api_key"
        }
        .into(),
        host: (!local_program).then(|| "x.test".into()),
        path_prefix: None,
        location: (!local_program).then(|| "authorization_bearer".into()),
        origin: None,
        rules: None,
        origins: None,
        program: local_program.then(|| "sudo".into()),
        r#use: local_program.then(|| "sudo_password".into()),
        targets: local_program.then(|| json!([{"user": "root"}])),
        material_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(deposit_plaintext(&material).expose()),
    }
}

fn keep_secret(name: &str, items: Option<&Value>) -> Value {
    let mut op = json!({"op":"admin.secret_set_this_computer_only", "v":1, "name":name, "this_computer_only":true});
    if let Some(items) = items {
        op["items"] = items.clone();
    }
    op
}

fn secret_marked(rig: &Rig, name: &str) -> bool {
    rig.db()
        .query_row(
            "SELECT this_computer_only FROM agent_secrets WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn secret_this_computer_only_prompts_only_for_a_synced_secret_and_refuses_local_programs() {
    use credentials_core::audit::{AuditCtx, AuditOp};
    const NEVER: &str = "admin-never-synced";
    const SYNCED: &str = "admin-synced";
    const LOCAL: &str = "admin-local-program";
    // NEVER and LOCAL are saved before sync starts, so they have no sync items. The vault
    // wasn't told the id of its computer either, without which LOCAL can't sync later.
    let rig = Rig::new(vec![]);
    rig.db().execute("DELETE FROM sync_state", []).unwrap();
    rig.store
        .secret_put_audited(&secret_put(NEVER, false), "operator")
        .unwrap();
    rig.store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    rig.store
        .secret_put_audited(&secret_put(LOCAL, true), "operator")
        .unwrap();
    rig.db()
        .execute(
            "INSERT INTO sync_state (singleton, seeded, current_box) VALUES (1, 1, ?1)",
            ["a".repeat(32)],
        )
        .unwrap();
    rig.store
        .secret_put_audited(&secret_put(SYNCED, false), "operator")
        .unwrap();
    let items = rig
        .store
        .sync_items_for("secret", SYNCED)
        .unwrap()
        .expect("the synced fixture has a live item");
    let items = serde_json::to_value(items).unwrap();
    assert_eq!(owned_items(&rig, SYNCED), 1);
    rig.bind_desktop().await;
    rig.store
        .record_safety_raises(SafetySettings {
            media_keys_for_new_keys: MediaKeysForNewKeys::Automatic,
            terminal_widening: TerminalWidening::Approve,
        })
        .unwrap();
    let (prompts, mut received) = mpsc::unbounded_channel();
    rig.admin
        .attach_desktop_confirmation(Arc::new(HeldConfirmation(prompts)));

    for (op, refusal) in [
        (
            keep_secret(LOCAL, None),
            "this_computer_only_not_applicable/permanent",
        ),
        (keep_secret(NEVER, Some(&items)), "not_found/permanent"),
        (keep_secret(SYNCED, None), "statement_outdated/permanent"),
    ] {
        let reply = tokio::select! {
            biased;
            _ = received.recv() => panic!("a refused change prompted"),
            reply = signed(&rig, &op) => reply,
        };
        assert_eq!(reply["code"], "admin_refused");
        assert!(
            reply["message"].as_str().unwrap().starts_with(refusal),
            "{reply}"
        );
    }
    assert!(!secret_marked(&rig, LOCAL));
    let op = keep_secret(NEVER, None);
    let reply = tokio::select! {
        biased;
        _ = received.recv() => panic!("a secret with no sync items prompted"),
        reply = signed(&rig, &op) => reply,
    };
    assert_eq!(reply["result"]["this_computer_only"], true);
    assert!(secret_marked(&rig, NEVER));

    let audit = rig.store.read_audit(None).unwrap();
    for decline in [true, false] {
        let op = keep_secret(SYNCED, Some(&items));
        let request = signed(&rig, &op);
        tokio::pin!(request);
        let (prompt, decide) = tokio::select! {
            biased;
            _ = &mut request => panic!("deleting copies elsewhere returned without confirmation"),
            prompt = received.recv() => prompt.unwrap(),
        };
        let prompt = serde_json::to_value(prompt).unwrap();
        assert_eq!(prompt["op"], "operator.confirm");
        assert_eq!(
            prompt["summary"],
            format!("Stop syncing secret {SYNCED} and delete it from all other computers")
        );
        let decision = if decline {
            Err(ConfirmFailure::Refused(
                serde_json::from_value(json!({
                    "code": "operator_declined", "message": "declined", "detail": {"reason": "person"}
                }))
                .unwrap(),
            ))
        } else {
            Ok(serde_json::from_value(confirmed()).unwrap())
        };
        assert!(decide.send(decision).is_ok());
        let reply = request.await;
        if decline {
            assert_eq!(reply["message"], "approval_declined/permanent");
            assert_eq!(rig.store.read_audit(None).unwrap(), audit);
            assert_eq!(owned_items(&rig, SYNCED), 1);
            assert!(!secret_marked(&rig, SYNCED));
        } else {
            assert_eq!(reply["result"]["this_computer_only"], true);
            assert_eq!(owned_items(&rig, SYNCED), 0);
            assert!(secret_marked(&rig, SYNCED));
        }
    }
}
