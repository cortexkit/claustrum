use super::*;
use crate::operator_confirmation::{confirmed, StandIn};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

const README: &[u8] = include_bytes!("../fixtures/connect-ref-bound-v1/README.md");
const APPROVAL_TIME: i64 = 1_700_000_000_000;

fn assert_bound_error(call: &Value) {
    let error = &call["reply"]["body"]["result"]["error"];
    assert_eq!(error["code"], "connect_ref_bound");
    assert_eq!(error["class"], "permanent");
}

fn key_start(credential_id: &str) -> Value {
    json!({"provider":PROVIDER,"id":credential_id,"replace":false,"connect_ref":REFERENCE})
}

fn write_counts(rig: &Rig) -> [i64; 7] {
    rig.db().query_row(
        "SELECT (SELECT count(*) FROM credentials), (SELECT count(*) FROM flow_connect_bindings),
                (SELECT count(*) FROM flow_entry_grants), (SELECT count(*) FROM credential_provider_ids),
                (SELECT count(*) FROM secret_deposit_tombstones), (SELECT count(*) FROM audit_log),
                (SELECT count(*) FROM sync_owned_items)",
        [],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?]),
    ).unwrap()
}

async fn desktop() -> Vec<Value> {
    let rig = sample_rig(2).await;
    let loser = capture(&rig, "login.start", key_start(THIRD)).await;
    let started = &loser["reply"]["body"]["result"];
    assert_eq!(started["mode"], "key");
    let session = id(started).to_owned();
    let mut steps = vec![loser];
    steps.extend(key_session(&rig, SECOND, Some(REFERENCE), SECOND_KEY).await);

    let before = write_counts(&rig);
    let pin = binding(&rig);
    let watch = CapturedWatch::start(&rig, &session).await;
    let mut complete = capture(
        &rig,
        "login.complete",
        json!({"session":session,"key":THIRD_KEY}),
    )
    .await;
    assert_eq!(complete["reply"]["body"]["result"], json!({}));
    complete["params"]["key"] = json!("<api-key>");
    steps.push(json!({"method":"login.watch","params":{"session":session},"replies":watch.finish(failure("connect_ref_bound")).await}));
    steps.push(complete);
    assert!(matches!(rig.store.meta(THIRD), Err(StoreOpError::NotFound)));
    assert_eq!(binding(&rig), pin);
    for credential_id in [THIRD, SECOND] {
        steps.push(refused_start(&rig, key_start(credential_id), "connect_ref_bound").await);
    }
    assert_eq!(write_counts(&rig), before);

    for (label, expected_id) in [
        ("work", Some("tokenkey:appstoreconnect:work")),
        ("extra", None),
        ("work", None),
    ] {
        let mut params = token_key_tests::create_params();
        params["connect_ref"] = json!(REFERENCE);
        params["label"] = json!(label);
        let before = write_counts(&rig);
        let mut call = capture(&rig, "key.create", params).await;
        call["params"]["fields"]["private_key"] = json!("<private-key>");
        if let Some(expected_id) = expected_id {
            let result = &mut call["reply"]["body"]["result"];
            assert_eq!(result["id"], expected_id);
            assert_eq!(
                result["incarnation"],
                rig.store.credential_incarnation(expected_id).unwrap()
            );
            result["incarnation"] = json!("<incarnation>");
        } else {
            assert_bound_error(&call);
            assert_eq!(write_counts(&rig), before);
        }
        steps.push(call);
    }
    steps
}

fn request_again(rig: &Rig, flow: &FlowIdentity) -> Value {
    let params = json!({"provider":PROVIDER,"connect_ref":REFERENCE,"name":NAME,
        "flow":{"install_id":flow.install_id,"version":flow.version,"code_hash":flow.code_hash,"flow_id":flow.flow_id},
        "target":{"scheme":"https","host":PROVIDER_CATALOG.api_key_provider(PROVIDER).unwrap().hosts[0],"path":"/apps"},
        "methods":["GET"]});
    let crate::secret_use::UseAnswer::Reply(mut reply) = crate::secret_use::serve_flow_approval(
        &rig.store,
        Some(&reserved("basal")),
        &params,
        || APPROVAL_TIME,
    ) else {
        panic!("expected a flow approval reply");
    };
    assert_eq!(reply["status"], "approval_required", "{reply}");
    let mut statement: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(reply["statement_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(statement["connect"]["connect_ref"], REFERENCE);
    approve_connection_request(rig, &reply, APPROVAL_TIME);
    statement["request_id"] = json!("<request-id>");
    reply["request_id"] = json!("<request-id>");
    reply.as_object_mut().unwrap().remove("statement_b64url");
    json!({"method":"secret.request_flow_approval","params":params,
        "reply":{"frame":"Response","body":{"result":reply}},"decoded_statement":statement})
}

async fn phone() -> Vec<Value> {
    let rig = sample_rig(0).await;
    let old = approve_second(&rig);
    let phone = phone::Phone::register(&rig).await;
    let first = phone.deposit(&rig, 1, Some("work"), SECOND_KEY).await;
    let first_incarnation = rig.store.credential_incarnation(SECOND).unwrap();
    assert_eq!(
        first["reply"]["body"]["result"],
        json!({"id":SECOND,"incarnation":first_incarnation})
    );
    assert_second_key_bound(&rig);
    let before = write_counts(&rig);
    let replay = capture(&rig, "key.deposit", first["params"].clone()).await;
    assert_eq!(replay, first);
    let extra = phone.deposit(&rig, 2, Some("extra"), THIRD_KEY).await;
    assert_bound_error(&extra);
    let same = phone.deposit(&rig, 3, Some("work"), THIRD_KEY).await;
    assert_bound_error(&same);
    assert_eq!(write_counts(&rig), before);
    assert_second_key_bound(&rig);

    let extra_params = extra["params"].clone();
    let mut steps = vec![
        phone::pin_reply_incarnation(first),
        phone::pin_reply_incarnation(replay),
        extra,
        same,
    ];
    bind_desktop(&rig).await;
    StandIn::attach(&rig.admin, Ok(confirmed()), None);
    let remove = capture(
        &rig,
        "operator.op",
        json!({"op":"admin.remove","v":1,"id":SECOND}),
    )
    .await;
    assert_eq!(remove["reply"]["body"]["result"]["removed"], true);
    steps.push(remove);
    let ended = status(&rig, &old).await;
    assert_eq!(
        ended["reply"]["body"]["result"],
        json!({"items":[{"kind":"connect","name":NAME,"state":"ended","bound":true}]})
    );
    steps.push(ended.clone());

    let new = FlowIdentity {
        install_id: "install-two".into(),
        ..old.clone()
    };
    steps.push(request_again(&rig, &new));
    let pending = status(&rig, &new).await;
    assert_status(&pending, false);
    steps.push(pending);

    phone::bind_phone(&rig).await;
    let mut now_saved = capture(&rig, "key.deposit", extra_params).await;
    let second_incarnation = rig.store.credential_incarnation(THIRD).unwrap();
    assert_eq!(
        now_saved["reply"]["body"]["result"],
        json!({"id":THIRD,"incarnation":second_incarnation})
    );
    now_saved["reply"]["body"]["result"]["incarnation"] = json!("00000000000000000000000000000003");
    steps.push(now_saved);
    let granted = status(&rig, &new).await;
    assert_status(&granted, true);
    steps.push(granted);
    let old_after_save = status(&rig, &old).await;
    assert_eq!(old_after_save, ended);
    steps.push(old_after_save);
    steps
}

#[test]
fn connect_ref_bound_samples_are_producer_generated_and_pinned() {
    crate::test_support::run_recording(|| async {
        let serialize = |steps| {
            let corpus = json!({"v":"ck-connect-ref-bound-samples/v1","steps":steps});
            let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
            assert!(!bytes.contains("sk-synthetic-"));
            assert!(!bytes.contains("BEGIN PRIVATE KEY"));
            bytes
        };
        pin_samples(
            "connect-ref-bound-v1",
            &[
                ("README.md", README),
                ("desktop.json", serialize(desktop().await).as_bytes()),
                ("phone.json", serialize(phone().await).as_bytes()),
            ],
        );
    });
}

#[tokio::test]
async fn connect_ref_bound_login_completion_can_save_after_intervening_key_is_removed() {
    let rig = sample_rig(2).await;
    let start = capture(&rig, "login.start", key_start(THIRD)).await;
    let started = &start["reply"]["body"]["result"];
    assert_eq!(started["mode"], "key");
    let session = id(started);
    key_session(&rig, SECOND, Some(REFERENCE), SECOND_KEY).await;
    assert_second_key_bound(&rig);
    rig.store
        .remove_audited(SECOND, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    let watch = CapturedWatch::start(&rig, session).await;
    let complete = capture(
        &rig,
        "login.complete",
        json!({"session":session,"key":THIRD_KEY}),
    )
    .await;
    assert_eq!(complete["reply"]["body"]["result"], json!({}));
    watch
        .finish(json!({"event":"done","id":THIRD,"identity":{},"notes":[]}))
        .await;
    assert_eq!(
        binding(&rig),
        Some((
            THIRD.into(),
            rig.store.credential_incarnation(THIRD).unwrap()
        ))
    );
}
