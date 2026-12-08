use super::super::token_key_tests::{create_params, created};
use super::*;
use credentials_core::catalog::{CredentialCategory, PROVIDER_CATALOG};
use credentials_core::refresh_adapters::fixture::FixtureTransport;
use credentials_core::settings::{MediaKeysForNewKeys, SafetySettings};

const README: &[u8] = include_bytes!("../fixtures/connect-media-v1/README.md");

async fn ask_rig() -> Rig {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(FixtureTransport::new(vec![Ok(HttpResponse {
            status: 200,
            body: b"{}".to_vec(),
        })]))),
        ..sample_hooks()
    });
    rig.store
        .record_safety_raises(SafetySettings {
            media_keys_for_new_keys: MediaKeysForNewKeys::Ask,
            ..SafetySettings::default()
        })
        .unwrap();
    bind_desktop(&rig).await;
    rig
}

fn assert_bound(rig: &Rig, provider: &str, reference: &str, credential: &str) {
    let binding: (String, String) = rig
        .db()
        .query_row(
            "SELECT credential_id, incarnation FROM flow_connect_bindings \
             WHERE provider=?1 AND connect_ref=?2",
            [provider, reference],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(binding.0, credential);
    assert_eq!(
        binding.1,
        rig.store.credential_incarnation(credential).unwrap()
    );
}

async fn capture_login(reference: &str, media: bool) -> Value {
    let rig = ask_rig().await;
    approve_connect(&rig, "openai", reference);
    let params = json!({
        "provider":"openai", "id":KEY_ID, "replace":false, "connect_ref":reference, "media":media,
    });
    let started = sample(&raw_reply(&rig, "login.start", params.clone()).await);
    assert_eq!(started["frame"], "Response");
    let start = &started["body"]["result"];
    assert_eq!(
        start["mode"], "key",
        "login.start code: {}",
        start["error"]["code"]
    );

    let session = id(start);
    let watch = CapturedWatch::start(&rig, session).await;
    let completed =
        sample(&raw_reply(&rig, "login.complete", json!({"session":session,"key":KEY})).await);
    assert_eq!(completed, json!({"frame":"Response", "body":{"result":{}}}));
    let notes = if media { vec![] } else { vec!["media_dropped"] };
    let frames = watch
        .finish(json!({"event":"done", "id":KEY_ID, "identity":{}, "notes":notes}))
        .await;
    assert_eq!(
        rig.store
            .categories(KEY_ID)
            .unwrap()
            .iter()
            .any(|group| group == "media-provider"),
        media,
    );
    assert_bound(&rig, "openai", reference, KEY_ID);
    json!({
        "login.start": {"params":params, "reply":started},
        "login.watch": {"params":{"session":session}, "replies":frames},
        "login.complete": {"params":{"session":session,"key":"<api-key>"}, "reply":completed},
    })
}

async fn capture_key_create() -> Value {
    assert!(PROVIDER_CATALOG
        .token_keys
        .iter()
        .all(|row| !row.categories.contains(&CredentialCategory::MediaProvider)));

    let rig = ask_rig().await;
    let reference = "install:token-key";
    let mut params = create_params();
    let provider = params["provider"].as_str().unwrap().to_owned();
    approve_connect(&rig, &provider, reference);
    params["connect_ref"] = json!(reference);
    params["media"] = json!(false);
    let credential = "tokenkey:appstoreconnect";
    let (_, reply) = created(&rig, params.clone(), credential).await;
    assert_bound(&rig, &provider, reference, credential);
    params["fields"] = json!({
        "issuer_id":"<issuer_id>", "key_id":"<key_id>", "private_key":"<private_key>",
    });
    json!({"params":params, "reply":reply})
}

async fn capture_null_media() -> Value {
    let rig = ask_rig().await;
    let reference = "install:media-null";
    approve_connect(&rig, "openai", reference);
    let params = json!({
        "provider":"openai", "id":KEY_ID, "replace":false, "connect_ref":reference, "media":null,
    });
    let reply = sample(&raw_reply(&rig, "login.start", params.clone()).await);
    assert_eq!(
        reply,
        json!({"frame":"Response", "body":{"result":{"error":{
            "code":"invalid_params", "class":"permanent", "message":"The login parameters are invalid.",
        }}}})
    );
    json!({"params":params, "reply":reply})
}

#[tokio::test]
async fn connect_media_samples_are_producer_generated_and_pinned() {
    let corpus = json!({
        "v":"ck-connect-media-samples/v1",
        "key_session":{
            "media_true":capture_login("install:media-yes", true).await,
            "media_false":capture_login("install:media-no", false).await,
        },
        "key.create":{"media_false":capture_key_create().await},
        "login.start":{"media_null":capture_null_media().await},
    });
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    for private in [KEY, "BEGIN PRIVATE KEY"] {
        assert!(
            !bytes.contains(private),
            "sample unexpectedly contains private input"
        );
    }
    pin_samples(
        "connect-media-v1",
        &[
            ("README.md", README),
            ("connect-media.json", bytes.as_bytes()),
        ],
    );
}
