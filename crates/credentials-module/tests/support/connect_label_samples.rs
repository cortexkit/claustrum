use super::*;
use credentials_core::agent_secret::FlowIdentity;
use credentials_core::refresh_adapters::fixture::FixtureTransport;

const README: &[u8] = include_bytes!("../fixtures/login-connect-label-v1/README.md");
const PROVIDER: &str = "openai";
const NAME: &str = "openai-second";
const REFERENCE: &str = "install:openai-second";
const SECOND: &str = "apikey:openai:work";
const THIRD: &str = "apikey:openai:extra";
const ADDED_AT_MS: i64 = 1_755_000_000_000;
const DEFAULT_KEY: &str = "sk-synthetic-openai-default";
const SECOND_KEY: &str = "sk-synthetic-openai-second";
const THIRD_KEY: &str = "sk-synthetic-openai-third";

#[path = "connect_label_phone_samples.rs"]
mod phone;

#[path = "connect_ref_bound_samples.rs"]
mod bound;

#[path = "key_replace_samples.rs"]
mod key_replace;

async fn capture(rig: &Rig, method: &str, params: Value) -> Value {
    let reply = sample(&raw_reply(rig, method, params.clone()).await);
    assert_eq!(reply["frame"], "Response", "{method}");
    json!({"method":method, "params":params, "reply":reply})
}

async fn capture_provider(rig: &Rig) -> Value {
    let mut call = capture(rig, "login.providers", json!({})).await;
    let result = call["reply"]["body"]["result"].as_object_mut().unwrap();
    result.retain(|name, _| name == "providers");
    let rows = result.get_mut("providers").unwrap().as_array_mut().unwrap();
    rows.retain(|row| row["id"] == KEY_ID);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["provider"], PROVIDER);
    assert_eq!(rows[0]["mode"], "key");
    // This sample was published before key rows had `key_url`, so it keeps its bytes.
    let row = rows[0].as_object_mut().unwrap();
    assert!(row.remove("key_url").is_some());
    call
}

/// Published before key rows had `key_url`, so the recorded reply keeps its bytes.
async fn capture_describe(rig: &Rig) -> Value {
    let mut call = capture(rig, "connect.describe", json!({"providers":[PROVIDER]})).await;
    let row = call["reply"]["body"]["result"]["providers"][PROVIDER]
        .as_object_mut()
        .unwrap();
    assert!(row.remove("key_url").is_some());
    call
}

async fn key_session(
    rig: &Rig,
    credential_id: &str,
    reference: Option<&str>,
    key: &str,
) -> [Value; 3] {
    let mut params = json!({"provider":PROVIDER, "id":credential_id, "replace":false});
    if let Some(reference) = reference {
        params["connect_ref"] = json!(reference);
    }
    let started = capture(rig, "login.start", params).await;
    let start = &started["reply"]["body"]["result"];
    assert_eq!(
        start["mode"], "key",
        "login.start code: {}",
        start["error"]["code"]
    );
    let session = id(start).to_owned();
    let watch = CapturedWatch::start(rig, &session).await;
    let mut completed = capture(rig, "login.complete", json!({"session":session,"key":key})).await;
    assert_eq!(completed["reply"]["body"]["result"], json!({}));
    completed["params"]["key"] = json!("<api-key>");
    let replies = watch
        .finish(json!({"event":"done", "id":credential_id, "identity":{}, "notes":[]}))
        .await;
    [
        started,
        json!({"method":"login.watch", "params":{"session":session}, "replies":replies}),
        completed,
    ]
}

async fn refused_start(rig: &Rig, params: Value, code: &str) -> Value {
    let audit = rig.store.audit_tip().unwrap();
    let sessions = || {
        let registry = rig.routes.3.registry();
        (registry.active, registry.entries.len())
    };
    let before = sessions();
    let call = capture(rig, "login.start", params).await;
    let error = &call["reply"]["body"]["result"]["error"];
    assert_eq!(error["code"], code);
    assert_eq!(error["class"], "permanent");
    assert_eq!(sessions(), before);
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    call
}

async fn status(rig: &Rig, flow: &FlowIdentity) -> Value {
    rig.bind_basal().await;
    let call = capture(rig, "secret.flow_install_status", json!({
        "flow_install_id":flow.install_id, "flow_version":flow.version, "flow_code_hash":flow.code_hash,
    })).await;
    bind_desktop(rig).await;
    call
}

fn assert_status(call: &Value, bound: bool) {
    let expected = if bound {
        json!({"kind":"connect", "name":NAME, "state":"granted", "bound":true})
    } else {
        json!({"kind":"connect", "name":NAME, "state":"pending"})
    };
    assert_eq!(call["reply"]["body"]["result"], json!({"items":[expected]}));
}

fn binding(rig: &Rig) -> Option<(String, String)> {
    use rusqlite::OptionalExtension;

    rig.db()
        .query_row(
            "SELECT credential_id, incarnation FROM flow_connect_bindings \
             WHERE provider=?1 AND connect_ref=?2",
            [PROVIDER, REFERENCE],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .unwrap()
}

fn assert_second_key_bound(rig: &Rig) {
    assert_eq!(
        binding(rig),
        Some((
            SECOND.into(),
            rig.store.credential_incarnation(SECOND).unwrap()
        ))
    );
}

async fn sample_rig(probes: usize) -> Rig {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(FixtureTransport::new(
            (0..probes)
                .map(|_| {
                    Ok(HttpResponse {
                        status: 200,
                        body: b"{}".to_vec(),
                    })
                })
                .collect(),
        ))),
        ..sample_hooks()
    });
    bind_desktop(&rig).await;
    for seed in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(seed, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    rig
}

fn approve_second(rig: &Rig) -> FlowIdentity {
    // File the request while no OpenAI key is present, so the selector cannot
    // resolve to an existing credential instead of a connection.
    approve_named_connect(rig, PROVIDER, NAME, REFERENCE)
}

fn assert_connected(call: &Value) {
    assert_eq!(
        call["reply"]["body"]["result"]["providers"][PROVIDER]["connected"],
        true
    );
}

async fn connectors_list(rig: &Rig) -> Value {
    for id in [KEY_ID, SECOND] {
        rig.db()
            .execute(
                "UPDATE credentials SET created_at_ms = ?1 WHERE credential_id = ?2",
                rusqlite::params![ADDED_AT_MS, id],
            )
            .unwrap();
    }
    let mut listing = capture(rig, "connectors.list", json!({})).await;
    let result = &mut listing["reply"]["body"]["result"];
    let rows = result["rows"].as_array_mut().unwrap();
    assert_eq!(rows.len(), 2);
    for (index, (row, id)) in rows.iter_mut().zip([KEY_ID, SECOND]).enumerate() {
        assert_eq!(row["id"], id);
        assert_eq!(row["fusiform_provider_id"], PROVIDER);
        assert_eq!(
            row["incarnation"],
            rig.store.credential_incarnation(id).unwrap()
        );
        // Keep the live incarnations intact: changing the second key's would
        // invalidate the connection pin that the rest of the test checks.
        row["incarnation"] = json!(format!("{:032x}", index + 1));
    }
    assert_eq!(rows[1]["label"], "work");
    let version = result["version"].as_str().unwrap();
    assert!(version.len() == 64 && version.bytes().all(|byte| byte.is_ascii_hexdigit()));
    result["version"] = json!("<version>");
    listing
}

async fn record_desktop() -> Vec<Value> {
    let rig = sample_rig(2).await;
    let mut steps = vec![capture_provider(&rig).await];
    let flow = approve_second(&rig);
    steps.extend(key_session(&rig, KEY_ID, None, DEFAULT_KEY).await);

    let described = capture_describe(&rig).await;
    assert_connected(&described);
    steps.push(described);
    let pending = status(&rig, &flow).await;
    assert_status(&pending, false);
    assert_eq!(binding(&rig), None);
    steps.push(pending.clone());

    for (params, code) in [
        (
            json!({"provider":PROVIDER, "replace":false, "connect_ref":REFERENCE}),
            "invalid_params",
        ),
        (
            json!({"provider":PROVIDER, "id":KEY_ID, "replace":false, "connect_ref":REFERENCE}),
            "exists",
        ),
        (
            json!({"provider":PROVIDER, "id":KEY_ID, "replace":true, "connect_ref":REFERENCE}),
            "invalid_params",
        ),
    ] {
        steps.push(refused_start(&rig, params, code).await);
        let unchanged = status(&rig, &flow).await;
        assert_eq!(unchanged, pending);
        steps.push(unchanged);
    }

    steps.extend(key_session(&rig, SECOND, Some(REFERENCE), SECOND_KEY).await);
    let granted = status(&rig, &flow).await;
    assert_status(&granted, true);
    assert_second_key_bound(&rig);
    let pin = binding(&rig);
    steps.push(granted.clone());
    steps.push(connectors_list(&rig).await);

    steps.push(
        refused_start(
            &rig,
            json!({"provider":PROVIDER,"id":THIRD,"replace":false,"connect_ref":REFERENCE}),
            "connect_ref_bound",
        )
        .await,
    );
    assert!(matches!(rig.store.meta(THIRD), Err(StoreOpError::NotFound)));
    assert_second_key_bound(&rig);
    assert_eq!(binding(&rig), pin);
    let unchanged = status(&rig, &flow).await;
    assert_eq!(unchanged, granted);
    steps.push(unchanged);
    steps
}

#[test]
fn login_connect_label_samples_are_producer_generated_and_pinned() {
    crate::test_support::run_recording(|| async {
        let desktop = record_desktop().await;
        let phone = phone::record().await;
        let serialize = |steps| {
            let corpus = json!({"v":"ck-login-connect-label-samples/v1", "steps":steps});
            let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
            assert!(
                !bytes.contains("sk-synthetic-"),
                "sample unexpectedly contains private input"
            );
            bytes
        };
        pin_samples(
            "login-connect-label-v1",
            &[
                ("README.md", README),
                ("login-connect-label.json", serialize(desktop).as_bytes()),
                (
                    "key-deposit-connect-label.json",
                    serialize(phone).as_bytes(),
                ),
            ],
        );
    });
}
