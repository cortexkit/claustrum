use super::*;
use credentials_core::refresh_adapters::fixture::FixtureTransport;
use credentials_core::settings::SafetySettings;

const SERVICE: &str = "fixture-media-service";
const KEY_PLACEHOLDER: &str = "<api-key>";
const INCARNATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The published v1 samples predate the `client` member that marks sign-ins needing
/// the person's own OAuth app, so it is projected out to keep them as published.
/// The live catalog tests pin the member itself.
fn published_v1_rows(mut reply: Value) -> Value {
    let mut marked = 0;
    for row in reply["body"]["result"]["providers"].as_array_mut().unwrap() {
        marked += usize::from(row.as_object_mut().unwrap().remove("client").is_some());
    }
    assert_eq!(marked, 2, "google-workspace and slack carry the mark");
    crate::login_daemon::as_published_before_plan_warnings(
        reply["body"]["result"]["providers"].as_array_mut().unwrap(),
    );
    reply
}

async fn capture_login(rig: &Rig, label: &str, media: bool) -> Value {
    let credential_id = format!("apikey:openai:{label}");
    let params = json!({"provider":"openai", "id":credential_id, "replace":false, "media":media});
    let started = sample(&raw_reply(rig, "login.start", params.clone()).await);
    let start = &started["body"]["result"];
    assert_eq!(start["mode"], "key");

    let session = id(start);
    let watch = CapturedWatch::start(rig, session).await;
    let completed =
        sample(&raw_reply(rig, "login.complete", json!({"session":session,"key":KEY})).await);
    assert_eq!(completed, json!({"frame":"Response", "body":{"result":{}}}));
    let notes = if media { vec![] } else { vec!["media_dropped"] };
    let frames = watch
        .finish(json!({"event":"done", "id":credential_id, "identity":{}, "notes":notes}))
        .await;
    json!({
        "login.start": {"params":params, "reply":started},
        "login.watch": {"params":{"session":session}, "replies":frames},
        "login.complete": {"params":{"session":session,"key":KEY_PLACEHOLDER}, "reply":completed},
    })
}

async fn capture_apikey(rig: &Rig, label: &str, media: bool) -> Value {
    let name = format!("{SERVICE}:{label}");
    let frame = raw_reply(
        rig,
        "apikey.create",
        json!({"name":name,"key":KEY,"media":media}),
    )
    .await;
    let mut reply = sample(&frame);
    let result = &mut reply["body"]["result"];
    let id = format!("apikey:{name}");
    assert_eq!(frame.header.ty, FrameType::Response);
    assert_eq!(result["id"], id);
    assert_eq!(
        result["incarnation"],
        rig.store.credential_incarnation(&id).unwrap()
    );
    assert_eq!(
        result.get("media_dropped"),
        (!media).then_some(&Value::Bool(true))
    );
    result["incarnation"] = json!(INCARNATION);
    json!({"params":{"name":name,"key":KEY_PLACEHOLDER,"media":media}, "reply":reply})
}

#[tokio::test]
async fn vault_safety_settings_samples_are_producer_generated_and_pinned() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(FixtureTransport::new(
            (0..2)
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
    let automatic = published_v1_rows(sample(&raw_reply(&rig, "login.providers", json!({})).await));
    rig.store
        .record_safety_raises(SafetySettings::STRICT)
        .unwrap();
    let ask = published_v1_rows(sample(&raw_reply(&rig, "login.providers", json!({})).await));

    rig.store
        .set_registered_provider_audited(
            SERVICE,
            &["media-provider".into()],
            &[],
            AuditCtx::admin(AuditOp::ProviderSet),
        )
        .unwrap();
    let corpus = json!({
        "v":"ck-vault-safety-settings-samples/v1",
        "login.providers":{
            "automatic":{"params":{}, "reply":automatic},
            "ask":{"params":{}, "reply":ask},
        },
        "key_session":{
            "media_true":capture_login(&rig, "media-yes", true).await,
            "media_false":capture_login(&rig, "media-no", false).await,
        },
        "apikey.create":{
            "media_true":capture_apikey(&rig, "media-yes", true).await,
            "media_false":capture_apikey(&rig, "media-no", false).await,
        },
    });
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    assert!(
        !bytes.contains(KEY),
        "sample unexpectedly contains private input"
    );
    pin_samples(
        "vault-safety-settings-v1",
        &[("vault-safety-settings.json", bytes.as_bytes())],
    );
}
