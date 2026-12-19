use super::*;
use credentials_core::refresh_adapters::fixture::FixtureTransport;

const README: &[u8] = include_bytes!("../fixtures/login-labelled-key-v1/README.md");
const LABELLED_ID: &str = "apikey:openai:work";
const INCARNATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ADDED_AT_MS: i64 = 1_755_000_000_000;

fn labelled_params(id: &str) -> Value {
    json!({"provider":"openai", "id":id, "replace":false})
}

/// Runs one key session to its `done` event and returns the recorded frames.
async fn key_session(rig: &Rig, credential_id: &str) -> Value {
    let params = labelled_params(credential_id);
    let started = sample(&raw_reply(rig, "login.start", params.clone()).await);
    assert_eq!(started["frame"], "Response");
    let start = &started["body"]["result"];
    assert_eq!(
        start["mode"], "key",
        "login.start code: {}",
        start["error"]["code"]
    );
    let session = id(start).to_owned();
    let watch = CapturedWatch::start(rig, &session).await;
    let completed =
        sample(&raw_reply(rig, "login.complete", json!({"session":session,"key":KEY})).await);
    assert_eq!(completed, json!({"frame":"Response", "body":{"result":{}}}));
    let frames = watch
        .finish(json!({"event":"done", "id":credential_id, "identity":{}, "notes":[]}))
        .await;
    json!({
        "login.start": {"params":params, "reply":started},
        "login.watch": {"params":{"session":session}, "replies":frames},
        "login.complete": {"params":{"session":session,"key":"<api-key>"}, "reply":completed},
    })
}

/// A refused start must leave no session and no new audit row behind.
async fn refused_start(rig: &Rig, id: &str, code: &str) -> Value {
    let audit = rig.store.read_audit(None).unwrap();
    let params = labelled_params(id);
    let reply = sample(&raw_reply(rig, "login.start", params.clone()).await);
    assert_eq!(reply["frame"], "Response");
    assert_eq!(reply["body"]["result"]["error"]["code"], code);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    assert_eq!(rig.routes.3.registry().active, 0);
    json!({"params":params, "reply":reply})
}

#[tokio::test]
async fn login_labelled_key_samples_are_producer_generated_and_pinned() {
    let probe_ok = || {
        Ok(HttpResponse {
            status: 200,
            body: b"{}".to_vec(),
        })
    };
    let rig = rig(TestHooks {
        transport: Some(Arc::new(FixtureTransport::new(vec![
            probe_ok(),
            probe_ok(),
        ]))),
        ..sample_hooks()
    });
    bind_desktop(&rig).await;
    // The test vault starts with two unrelated seed records; drop them so the
    // listing holds only the two OpenAI keys.
    for seed in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(seed, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    // The vault already holds the provider's default key, stored by the same
    // key flow, before the labelled second key is added.
    key_session(&rig, KEY_ID).await;

    let labelled = key_session(&rig, LABELLED_ID).await;
    let exists = refused_start(&rig, LABELLED_ID, "exists").await;
    let invalid = refused_start(&rig, "apikey:openai:two words", "invalid_params").await;
    assert!(matches!(
        rig.store.meta("apikey:openai:two words"),
        Err(StoreOpError::NotFound)
    ));

    // The labelled key gets the same default provider ids and groups as the
    // provider's default key.
    let default_meta = rig.store.meta(KEY_ID).unwrap();
    let labelled_meta = rig.store.meta(LABELLED_ID).unwrap();
    assert!(!default_meta.provider_ids.is_empty());
    assert_eq!(labelled_meta.provider_ids, default_meta.provider_ids);
    assert_eq!(labelled_meta.categories, default_meta.categories);
    assert!(labelled_meta
        .categories
        .iter()
        .any(|group| group == "llm-provider"));
    for id in [KEY_ID, LABELLED_ID] {
        rig.store
            .force_credential_incarnation_for_test(id, INCARNATION);
        rig.db()
            .execute(
                "UPDATE credentials SET created_at_ms = ?1 WHERE credential_id = ?2",
                rusqlite::params![ADDED_AT_MS, id],
            )
            .unwrap();
    }
    let inventory = sample(&raw_reply(&rig, "connectors.list", json!({})).await);
    let rows = inventory["body"]["result"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (row, id) in rows.iter().zip([KEY_ID, LABELLED_ID]) {
        assert_eq!(row["id"], id);
        assert_eq!(row["fusiform_provider_id"], "openai", "{id}");
        assert!(
            row["groups"]
                .as_array()
                .unwrap()
                .iter()
                .any(|group| group == "llm-provider"),
            "{id}"
        );
    }
    assert_eq!(rows[1]["label"], "work");

    let corpus = json!({
        "v":"ck-login-labelled-key-samples/v1",
        "labelled":labelled,
        "connectors.list":inventory,
        "exists":exists,
        "invalid_params":invalid,
    });
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    assert!(
        !bytes.contains(KEY),
        "sample unexpectedly contains private input"
    );
    pin_samples(
        "login-labelled-key-v1",
        &[
            ("README.md", README),
            ("login-labelled-key.json", bytes.as_bytes()),
        ],
    );
}
