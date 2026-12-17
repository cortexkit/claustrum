use super::*;
use crate::desktop_confirm::{ConfirmFailure, OperatorConfirmation};
use credentials_core::charge_basis::ChargeBasis;
use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};
use tokio::sync::oneshot;

include!("charge_basis_samples.rs");

#[path = "charge_allowance_admin_samples.rs"]
mod allowance_samples;

const KEY: &str = "apikey:openai:charge-basis-sample";
const OAUTH: &str = "oauth:anthropic:charge-basis-sample";

type Decision = Result<OperatorConfirmReply, ConfirmFailure>;
type Prompt = (OperatorConfirmRequest, oneshot::Sender<Decision>);

struct HeldConfirmation(mpsc::UnboundedSender<Prompt>);

#[async_trait::async_trait]
impl OperatorConfirmation for HeldConfirmation {
    async fn confirm(&self, request: OperatorConfirmRequest) -> Decision {
        let (decide, decided) = oneshot::channel();
        self.0.send((request, decide)).unwrap();
        decided.await.unwrap()
    }
}

fn set(id: &str, value: Value) -> Value {
    json!({"op":"admin.set_charge_basis", "v":2, "credential_id":id, "charge_basis":value})
}

fn set_with_incarnation(incarnation: &str, value: Value) -> Value {
    let mut op = set(KEY, value);
    op["incarnation"] = json!(incarnation);
    op
}

fn assert_not_found(reply: &Value) {
    assert_eq!(reply["result"]["error"]["code"], "not_found");
    assert_eq!(reply["result"]["error"]["class"], "permanent");
}

fn key_record() -> VaultRecord {
    VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"fixture".to_vec(), None)
}

fn rig() -> Rig {
    use credentials_core::settings::{SafetySettings, TerminalWidening};

    let rig = Rig::new(vec![]);
    rig.store.create(KEY, &key_record()).unwrap();
    rig.store
        .create(OAUTH, &oauth_record("anthropic", None))
        .unwrap();
    rig.store
        .record_safety_raises(SafetySettings {
            terminal_widening: TerminalWidening::Approve,
            ..SafetySettings::default()
        })
        .unwrap();
    rig
}

fn override_value(rig: &Rig) -> Option<ChargeBasis> {
    rig.store
        .charge_basis_inventory()
        .unwrap()
        .override_for(KEY, &rig.store.credential_incarnation(KEY).unwrap())
}

fn sample(method: &str, op: &Value, frame: Frame) -> Value {
    json!({"method":method, "op":op, "frame_type":format!("{:?}", frame.header.ty),
        "reply":serde_json::from_slice::<Value>(&frame.body).unwrap()})
}

async fn signed(rig: &Rig, op: &Value) -> Value {
    sample(
        OP_ADMIN_OP,
        op,
        rig.request(OP_ADMIN_OP, rig.signed_admin_params(op).await)
            .await,
    )
}

async fn require_confirmation_sample(
    rig: &Rig,
    asked: &mut mpsc::UnboundedReceiver<Prompt>,
    method: &str,
    op: &Value,
    approve: bool,
) -> Value {
    let params = if method == OP_ADMIN_OP {
        rig.signed_admin_params(op).await
    } else {
        op.clone()
    };
    let request = rig.request(method, params);
    tokio::pin!(request);
    let (prompt, decide) = tokio::select! {
        biased;
        _ = &mut request => panic!("subscription write returned before confirmation"),
        prompt = asked.recv() => prompt.unwrap(),
    };
    let prompt = serde_json::to_value(prompt).unwrap();
    for text in [KEY, "for charge-basis-sample", "subscription_included"] {
        assert!(
            prompt["summary"].as_str().unwrap().contains(text),
            "{prompt}"
        );
    }
    assert_eq!(prompt["op"], "operator.confirm");
    assert_eq!(override_value(rig), None, "no write before the decision");
    let result = if approve {
        Ok(serde_json::from_value(confirmed()).unwrap())
    } else {
        Err(ConfirmFailure::Refused(
            serde_json::from_value(refused(
                subc_protocol::error_codes::OPERATOR_DECLINED,
                json!({"reason":"person"}),
            ))
            .unwrap(),
        ))
    };
    assert!(decide.send(result).is_ok());
    let mut captured = sample(method, op, request.await);
    captured["confirmation"] = prompt;
    captured
}

async fn desktop_without_prompt(
    rig: &Rig,
    asked: &mut mpsc::UnboundedReceiver<Prompt>,
    op: &Value,
) -> Value {
    let reply = tokio::select! {
        biased;
        _ = asked.recv() => panic!("a non-widening charge basis change asked for confirmation"),
        reply = rig.request(OP_OPERATOR_OP, op.clone()) => reply,
    };
    sample(OP_OPERATOR_OP, op, reply)
}

#[tokio::test]
async fn charge_basis_sample_admin_and_desktop_record_real_replies() {
    let rig = rig();
    rig.bind_desktop().await;
    let (wake, mut asked) = mpsc::unbounded_channel();
    rig.admin
        .attach_desktop_confirmation(Arc::new(HeldConfirmation(wake)));
    let metered = set(KEY, json!("metered_api"));
    let clear = set(KEY, Value::Null);
    let included = set(KEY, json!("subscription_included"));
    let before = rig.store.read_audit(None).unwrap().len();
    let set_reply = signed(&rig, &metered).await;
    assert_eq!(set_reply["reply"]["result"]["charge_basis"], "metered_api");
    assert_eq!(override_value(&rig), Some(ChargeBasis::MeteredApi));
    let clear_reply = signed(&rig, &clear).await;
    assert!(clear_reply["reply"]["result"]
        .get("charge_basis")
        .unwrap()
        .is_null());
    assert_eq!(override_value(&rig), None);

    let not_allowed = signed(&rig, &set(OAUTH, json!("metered_api"))).await;
    assert_eq!(
        not_allowed["reply"]["message"],
        "charge_basis_override_not_allowed/permanent"
    );
    let not_found = signed(
        &rig,
        &set(
            "apikey:openai:charge-basis-absent",
            json!("subscription_included"),
        ),
    )
    .await;
    assert_eq!(not_found["reply"]["message"], "not_found/permanent");
    let bad_value = signed(&rig, &set(KEY, json!("not_a_basis"))).await;
    assert!(bad_value["reply"]["message"]
        .as_str()
        .unwrap()
        .contains("admin op body not decodable"));
    for refusal in [&not_allowed, &not_found, &bad_value] {
        assert_eq!(refusal["reply"]["code"], "admin_refused");
    }
    assert_eq!(rig.store.read_audit(None).unwrap().len(), before + 2);

    let declined =
        require_confirmation_sample(&rig, &mut asked, OP_OPERATOR_OP, &included, false).await;
    assert_eq!(
        declined["reply"]["result"]["error"]["code"],
        "approval_declined"
    );
    assert_eq!(override_value(&rig), None);
    assert_eq!(rig.store.read_audit(None).unwrap().len(), before + 2);
    let confirmed_terminal =
        require_confirmation_sample(&rig, &mut asked, OP_ADMIN_OP, &included, true).await;
    assert_eq!(
        confirmed_terminal["reply"]["result"]["charge_basis"],
        "subscription_included"
    );

    // Both operations must return without prompting, including changing an existing
    // subscription override back to metered billing.
    let desktop_set = desktop_without_prompt(&rig, &mut asked, &metered).await;
    assert_eq!(
        desktop_set["reply"]["result"]["charge_basis"],
        "metered_api"
    );
    let desktop_clear = desktop_without_prompt(&rig, &mut asked, &clear).await;
    assert!(desktop_clear["reply"]["result"]
        .get("charge_basis")
        .unwrap()
        .is_null());
    let confirmed_desktop =
        require_confirmation_sample(&rig, &mut asked, OP_OPERATOR_OP, &included, true).await;
    assert_eq!(
        confirmed_desktop["reply"]["result"]["charge_basis"],
        "subscription_included"
    );
    assert_eq!(
        override_value(&rig),
        Some(ChargeBasis::SubscriptionIncluded)
    );
    let audit = rig.store.read_audit(None).unwrap();
    let target = format!("charge_basis:{KEY}||subscription_included");
    let last = audit.iter().find(|row| {
        row.op == "set_charge_basis"
            && row.actor == "operator_app:alfonso-desktop"
            && row.credential_id.as_deref() == Some(target.as_str())
    });
    assert!(
        last.is_some(),
        "desktop confirmation must write an audit transition with its actor"
    );
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
    let mut cases = json!({
        "set":set_reply, "clear":clear_reply, "not_allowed":not_allowed, "not_found":not_found,
        "bad_value":bad_value, "careful_admin_confirmation":confirmed_terminal,
        "careful_desktop_declined":declined, "careful_desktop_confirmed":confirmed_desktop,
        "desktop_metered_without_confirmation":desktop_set, "desktop_clear_without_confirmation":desktop_clear,
    });
    let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
    bytes.push(b'\n');
    pin_charge_basis_sample("admin.json", &bytes);

    let first = "00000000000000000000000000000001";
    let replacement = "00000000000000000000000000000002";
    rig.store.force_credential_incarnation_for_test(KEY, first);
    rig.store
        .remove_audited(KEY, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    rig.store.create(KEY, &key_record()).unwrap();
    rig.store
        .force_credential_incarnation_for_test(KEY, replacement);

    let matching = set_with_incarnation(replacement, json!("metered_api"));
    let matching_reply = desktop_without_prompt(&rig, &mut asked, &matching).await;
    assert_eq!(
        matching_reply["reply"]["result"],
        json!({"charge_basis":"metered_api"})
    );
    assert_eq!(override_value(&rig), Some(ChargeBasis::MeteredApi));
    let before_stale = rig.store.read_audit(None).unwrap().len();
    let stale = set_with_incarnation(first, Value::Null);
    let stale_reply = desktop_without_prompt(&rig, &mut asked, &stale).await;
    assert_not_found(&stale_reply["reply"]);
    assert_eq!(override_value(&rig), Some(ChargeBasis::MeteredApi));
    assert_eq!(rig.store.read_audit(None).unwrap().len(), before_stale);
    cases["desktop_matching_incarnation"] = matching_reply;
    cases["desktop_stale_incarnation"] = stale_reply;
    let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
    bytes.push(b'\n');
    pin_charge_basis_v1_1_sample("admin.json", &bytes);
}

#[tokio::test]
async fn charge_basis_incarnation_is_rechecked_after_confirmation() {
    let rig = rig();
    rig.bind_desktop().await;
    let (wake, mut asked) = mpsc::unbounded_channel();
    rig.admin
        .attach_desktop_confirmation(Arc::new(HeldConfirmation(wake)));
    let incarnation = rig.store.credential_incarnation(KEY).unwrap();
    let request = rig.request(
        OP_OPERATOR_OP,
        set_with_incarnation(&incarnation, json!("subscription_included")),
    );
    tokio::pin!(request);
    let (_prompt, decide) = tokio::select! {
        biased;
        _ = &mut request => panic!("subscription write returned before confirmation"),
        prompt = asked.recv() => prompt.unwrap(),
    };

    rig.store
        .remove_audited(KEY, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    rig.store.create(KEY, &key_record()).unwrap();
    assert_ne!(rig.store.credential_incarnation(KEY).unwrap(), incarnation);
    let set_by_id = desktop_without_prompt(&rig, &mut asked, &set(KEY, json!("metered_api"))).await;
    assert_eq!(
        set_by_id["reply"]["result"],
        json!({"charge_basis":"metered_api"})
    );
    let before_stale = rig.store.read_audit(None).unwrap().len();

    assert!(decide
        .send(Ok(serde_json::from_value(confirmed()).unwrap()))
        .is_ok());
    let reply: Value = serde_json::from_slice(&request.await.body).unwrap();
    assert_not_found(&reply);
    assert_eq!(override_value(&rig), Some(ChargeBasis::MeteredApi));
    assert_eq!(rig.store.read_audit(None).unwrap().len(), before_stale);
}
