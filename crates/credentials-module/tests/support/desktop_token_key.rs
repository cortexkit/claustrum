use super::*;
use crate::operator_op_tests::desktop_samples::sample;
use credentials_core::catalog::PROVIDER_CATALOG;
use credentials_core::store::TokenKeyReadRequest;
use p256::pkcs8::{EncodePrivateKey, LineEnding};

const PROVIDER: &str = "appstoreconnect";
const ID: &str = "tokenkey:appstoreconnect";
const ISSUER: &str = "f143c594-25ec-48d3-992c-523af3a1c423";
const KEY_ID: &str = "FIXTURE001";
const NOW: i64 = 20_000_123;

fn private_key() -> p256::SecretKey {
    p256::SecretKey::from_slice(&[42; 32]).unwrap()
}

pub(super) fn create_params() -> Value {
    let pem = private_key().to_pkcs8_pem(LineEnding::LF).unwrap();
    json!({"provider":PROVIDER,"fields":{"issuer_id":ISSUER,"key_id":KEY_ID,"private_key":pem.as_str()}})
}

async fn desktop() -> Rig {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    rig
}

fn snapshot(rig: &Rig) -> (Option<(i64, String)>, u64, Value) {
    (
        rig.store.audit_tip().unwrap(),
        rig.store.grants_generation().unwrap(),
        crate::connectors::list(&rig.store, 0).unwrap().0,
    )
}

async fn refused(rig: &Rig, params: Value, code: &str, field: Option<&str>) -> Value {
    let before = snapshot(rig);
    let frame = raw_reply(rig, "key.create", params).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let captured = sample(&frame);
    let mut error = json!({"code":code,"class":"permanent"});
    match code {
        "not_found" => error["message"] = json!("The requested item was not found."),
        "exists" => error["message"] = json!("The requested item already exists."),
        "connect_ref_bound" => error["message"] = json!("This connection already has a key."),
        "statement_outdated" => {
            error["message"] = json!(credentials_core::agent_secret::STATEMENT_OUTDATED_MESSAGE)
        }
        _ => {}
    }
    if let Some(field) = field {
        error["field"] = json!(field);
    }
    assert!(
        captured["body"]["result"] == json!({"error": error}),
        "unexpected refusal for {code}"
    );
    assert_eq!(snapshot(rig), before, "{code} changed the vault");
    captured
}

pub(super) async fn created(rig: &Rig, params: Value, id: &str) -> (String, Value) {
    let frame = raw_reply(rig, "key.create", params).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let mut captured = sample(&frame);
    let result = &mut captured["body"]["result"];
    assert!(
        result["id"] == id && result.as_object().unwrap().len() == 2,
        "expected id and incarnation only"
    );
    let incarnation = result["incarnation"].as_str().unwrap().to_owned();
    assert_eq!(rig.store.credential_incarnation(id).unwrap(), incarnation);
    result["incarnation"] = json!("<incarnation>");
    (incarnation, captured)
}

fn connector<'a>(list: &'a Value, id: &str) -> &'a Value {
    list["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()
}

#[tokio::test]
async fn desktop_token_key_local_create_is_atomic() {
    let rig = desktop().await;
    super::commit_tests::start_sync(&rig.store);
    let mut local = create_params();
    local["this_computer_only"] = json!(true);
    let mut cases = Vec::new();
    for (field, value) in [
        ("this_computer_only", json!(false)),
        ("this_computer_only", Value::Null),
        ("this_computer_only", json!("true")),
        ("replace", json!(true)),
        ("connect_ref", json!("fixture")),
        ("items", json!([])),
        ("provider", json!("other")),
    ] {
        let mut bad = local.clone();
        bad[field] = value;
        let reply = refused(&rig, bad.clone(), "invalid_params", None).await;
        bad["fields"] = json!("<synthetic fields>");
        cases.push(json!({"params":bad,"reply":reply}));
    }
    for (label, id) in [
        (None, ID),
        (Some("release"), "tokenkey:appstoreconnect:release"),
    ] {
        let mut params = local.clone();
        if let Some(label) = label {
            params["label"] = json!(label);
        }
        let (incarnation, reply) = created(&rig, params.clone(), id).await;
        let list = snapshot(&rig).2;
        let row = connector(&list, id);
        assert_eq!(row["incarnation"], incarnation);
        assert_eq!(row["this_computer_only"], true);
        assert!(row.get("sync").is_none());
        assert!(rig
            .store
            .sync_items_for("credential", id)
            .unwrap()
            .is_none());
        let duplicate = refused(&rig, params.clone(), "exists", None).await;
        params["fields"] = json!("<synthetic fields>");
        cases.push(json!({"params":params,"reply":reply,"duplicate":duplicate}));
    }
    let mut shared = create_params();
    shared["label"] = json!("shared");
    let id = "tokenkey:appstoreconnect:shared";
    created(&rig, shared, id).await;
    assert_eq!(
        rig.store
            .sync_items_for("credential", id)
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    // Record only this feature's capability, so adding another one to the vault
    // doesn't change bytes that readers have pinned.
    const CAPABILITY: &str = "token-key-local-create/v1";
    let mut provides = crate::manifest("claustrum", None)
        .capabilities
        .unwrap()
        .provides;
    provides.retain(|capability| capability == CAPABILITY);
    assert_eq!(provides, [CAPABILITY]);
    let output = json!({"capabilities":{"provides":provides},"cases":cases});
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/token-key-local-create-v1/cases.json");
    let bytes = serde_json::to_string_pretty(&output).unwrap() + "\n";
    assert!(!bytes.contains("PRIVATE KEY"));
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &bytes).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), bytes);
}

#[tokio::test]
async fn sync_change_sets_key_create_without_items_asks_for_an_update() {
    let rig = desktop().await;
    created(&rig, create_params(), ID).await;
    let mut replace = create_params();
    replace["replace"] = json!(true);
    // A replacement without a set still works while the key is local.
    created(&rig, replace.clone(), ID).await;

    super::commit_tests::start_sync(&rig.store);
    let items = rig.store.sync_items_for("credential", ID).unwrap();
    assert_eq!(items.as_ref().map(Vec::len), Some(1));
    refused(&rig, replace.clone(), "statement_outdated", None).await;

    // A route without the desktop stamp refuses before looking at the synced key.
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let frame = raw_reply(&rig, "key.create", replace.clone()).await;
    assert_operator_carrier_required(frame.header.ty, &frame.body, "key.create");
    bind_desktop(&rig).await;

    // An unknown id keeps the uniform refusal.
    rig.store
        .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    refused(&rig, replace, "not_found", None).await;
}

#[tokio::test]
async fn sync_change_sets_key_create_with_items_replaces_a_synced_key() {
    let rig = desktop().await;
    created(&rig, create_params(), ID).await;
    super::commit_tests::start_sync(&rig.store);
    let mut replace = create_params();
    replace["replace"] = json!(true);
    replace["items"] = json!(rig.store.sync_items_for("credential", ID).unwrap());
    created(&rig, replace, ID).await;
}

#[tokio::test]
async fn desktop_token_key_is_hidden_from_connector_category_grants() {
    use credentials_core::store::{GrantOperation, SelectorKind, SetCategoryMode};

    const ORDINARY_ID: &str = "apikey:connector-fixture";
    let rig = desktop().await;
    created(&rig, create_params(), ID).await;
    rig.store
        .create_audited(
            ORDINARY_ID,
            &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"inert".to_vec(), None),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    rig.store
        .set_categories_audited(
            ORDINARY_ID,
            SetCategoryMode::Set,
            &["connector".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();

    let grant = |selector, value, operation| {
        rig.store
            .create_read_grant_audited(
                "reserved",
                "plexus",
                selector,
                value,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    };
    for operation in [GrantOperation::Read, GrantOperation::List] {
        grant(SelectorKind::Category, "connector", operation);
    }
    let epoch = EPOCH + 1;
    rig.bind(epoch, reserved("plexus"), None, None).await;
    let vault = &rig;
    let scoped = |corr, method: &'static str, params| async move {
        let mut replies = request_on(vault, (CHANNEL, epoch), corr, method, params).await;
        frame_result(next_reply(&mut replies, method).await)
    };
    let read = scoped(1, "credential.get_scoped", json!({"credential_id":ID})).await;
    let list = scoped(2, "credential.list_scoped", json!({})).await;
    let rows = list["credentials"].as_array().unwrap();
    assert_eq!(
        (
            read["error"]["code"].as_str(),
            rows.iter().any(|row| row["id"] == ID)
        ),
        (Some("not_found"), false),
        "a connector category grant must neither read nor list a new token key"
    );
    assert!(read.get("payload").is_none());
    assert!(rows.iter().any(|row| row["id"] == ORDINARY_ID));
    let ordinary = scoped(
        3,
        "credential.get_scoped",
        json!({"credential_id":ORDINARY_ID}),
    )
    .await;
    assert!(ordinary["payload"] == json!(b"inert"));

    grant(SelectorKind::Exact, ID, GrantOperation::Read);
    let exact = scoped(4, "credential.get_scoped", json!({"credential_id":ID})).await;
    assert_eq!(exact["credential_id"], ID);
    let jwt: Vec<u8> = serde_json::from_value(exact["payload"].clone()).unwrap();
    assert_eq!(jwt.split(|byte| *byte == b'.').count(), 3);
    let audit = rig.store.read_audit(None).unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|row| row.op == "token_key_mint" && row.credential_id.as_deref() == Some(ID))
            .count(),
        1
    );
}

#[tokio::test]
async fn desktop_token_key_create_refuses_a_second_key_for_the_bound_pair() {
    let rig = desktop().await;
    approve_connect(&rig, PROVIDER, "card");
    let mut plain = create_params();
    plain["label"] = json!("plain");
    created(&rig, plain, "tokenkey:appstoreconnect:plain").await;
    let db = rig.db();
    let binding_count = || {
        db.query_row("SELECT count(*) FROM flow_connect_bindings", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(binding_count(), 0);

    let mut connect = create_params();
    connect["connect_ref"] = json!("card");
    let (incarnation, _) = created(&rig, connect.clone(), ID).await;
    connect["label"] = json!("second");
    refused(&rig, connect, "connect_ref_bound", None).await;
    assert!(matches!(
        rig.store.meta("tokenkey:appstoreconnect:second"),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(binding_count(), 1);
    assert_eq!(db.query_row(
        "SELECT credential_id, incarnation FROM flow_connect_bindings WHERE provider=?1 AND connect_ref='card'",
        [PROVIDER], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    ).unwrap(), (ID.into(), incarnation.clone()));
    assert_eq!(
        db.query_row(
            "SELECT credential_id, incarnation FROM flow_entry_grants",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        )
        .unwrap(),
        (ID.into(), incarnation)
    );
    let rows = rig.store.read_audit(None).unwrap();
    let bound = rows
        .iter()
        .filter(|row| row.op == "flow_grant_bind")
        .collect::<Vec<_>>();
    assert_eq!(bound.len(), 1);
    assert_eq!(bound[0].actor, format!("conn-{CHANNEL}"));
    assert_eq!(bound[0].credential_id.as_deref(), Some(ID));
}

async fn mint(rig: &Rig, incarnation: &str) -> u64 {
    rig.store
        .read_token_key(
            PROVIDER_CATALOG,
            TokenKeyReadRequest {
                id: ID,
                incarnation,
                scope: None,
                force_refresh: false,
                settings_only: false,
                min_ttl_ms: None,
                actor: "test-reader",
            },
            || NOW,
        )
        .await
        .unwrap()
        .unwrap()
        .record_version
}

fn report(rig: &Rig, incarnation: &str, version: u64) {
    assert!(rig
        .store
        .report_token_key_auth_failure(ID, incarnation, version, 401, "test-reader", || NOW)
        .unwrap());
}

#[tokio::test]
async fn desktop_token_key_watch_ignores_mint_notices_refusal_and_recovers_on_replace() {
    let rig = desktop().await;
    let (first, _) = created(&rig, create_params(), ID).await;
    let stored = rig.store.get(ID).unwrap();
    let meta = rig.store.meta(ID).unwrap();
    assert!(meta.categories.is_empty());
    assert!(meta.provider_ids.is_empty());
    assert_eq!(meta.token_ends_at_ms, None);
    assert_eq!(stored.kind, CredentialKind::TokenKey);
    assert!(
        stored.oauth.is_none()
            && stored.refresh_adapter.is_none()
            && stored.expires_at_ms.is_none()
    );
    assert!(
        serde_json::from_slice::<Value>(stored.payload.expose()).unwrap()
            == create_params()["fields"]
    );

    let audit = rig.store.read_audit(None).unwrap();
    let writes: Vec<_> = audit
        .iter()
        .filter(|row| row.credential_id.as_deref() == Some(ID))
        .collect();
    assert_eq!(writes.len(), 1);
    assert_eq!((&*writes[0].op, &*writes[0].actor), ("put", "conn-7"));

    let added_at_ms: i64 = rig
        .db()
        .query_row(
            "SELECT created_at_ms FROM credentials WHERE credential_id = ?1",
            [ID],
            |row| row.get(0),
        )
        .unwrap();
    let before = call(&rig, "connectors.list", json!({})).await;
    assert_eq!(
        connector(&before, ID),
        &json!({
            "id":ID,"kind":"token_key","incarnation":first,"name":"App Store Connect",
            "added_at_ms":added_at_ms,
            "provider":PROVIDER,"groups":[],"permissions":[],
            "status":{"state":"ok"},"setup":[{"step":"key","state":"done","where":"computer"}],
        })
    );

    let mut completed = rig.surface.watches.completed.subscribe();
    let mut stream = request(&rig, 42, "connectors.watch", json!({})).await;
    let initial = next_reply(&mut stream, "initial connectors snapshot").await;
    wait_for_event("initial connectors projection", completed.changed())
        .await
        .unwrap();
    assert_eq!(initial.header.ty, FrameType::StreamData);
    let initial = serde_json::from_slice::<Value>(&initial.body).unwrap();
    assert_eq!(initial["seq"], 1);
    assert_eq!(initial["version"], before["version"]);

    let version = mint(&rig, &first).await;
    wait_for_event("connectors projection after mint", completed.changed())
        .await
        .unwrap();
    assert_eq!(call(&rig, "connectors.list", json!({})).await, before);
    assert!(
        stream.try_recv().is_err(),
        "mint published a connector change"
    );

    report(&rig, &first, version);
    assert_eq!(mint(&rig, &first).await, version);
    report(&rig, &first, version);
    let notice = next_reply(&mut stream, "key refused").await;
    let notice = serde_json::from_slice::<Value>(&notice.body).unwrap();
    let refused = call(&rig, "connectors.list", json!({})).await;
    assert_eq!(notice["seq"], 2);
    assert_eq!(notice["version"], refused["version"]);
    let row = connector(&refused, ID);
    assert_eq!(row["status"]["state"], "key_refused");
    assert_eq!(
        row["setup"],
        json!([{"step":"key","state":"needed","where":"computer","remedy":"replace_key"}])
    );
    assert!(row.get("token_ends_at_ms").is_none());

    let mut replace = create_params();
    replace["replace"] = json!(true);
    let (second, _) = created(&rig, replace, ID).await;
    assert_ne!(first, second);
    let notice = next_reply(&mut stream, "key replaced").await;
    let notice = serde_json::from_slice::<Value>(&notice.body).unwrap();
    let restored = call(&rig, "connectors.list", json!({})).await;
    assert_eq!(notice["seq"], 3);
    assert_eq!(notice["version"], restored["version"]);
    assert_eq!(connector(&restored, ID)["status"]["state"], "ok");
    assert_eq!(connector(&restored, ID)["incarnation"], second);
    let audit = rig.store.read_audit(None).unwrap();
    let writes: Vec<_> = audit
        .iter()
        .filter(|row| row.credential_id.as_deref() == Some(ID))
        .map(|row| row.op.as_str())
        .collect();
    assert_eq!(
        writes,
        [
            "put",
            "token_key_mint",
            "token_key_mint",
            "report_auth_failure",
            "overwrite"
        ]
    );
    assert_eq!(audit.last().unwrap().actor, "conn-7");
}

#[tokio::test]
async fn desktop_token_key_label_and_connect_ref_boundaries() {
    let rig = desktop().await;
    for (field, allowed, refused_values) in [
        (
            "label",
            "-".repeat(64),
            vec![
                "a".repeat(65),
                "".into(),
                "a:b".into(),
                "a\"b".into(),
                "a\\b".into(),
                "é".into(),
            ],
        ),
        (
            "connect_ref",
            ":".repeat(128),
            vec!["a".repeat(129), "".into(), "a b".into(), "é".into()],
        ),
    ] {
        for value in refused_values {
            let mut params = create_params();
            params[field] = json!(value);
            refused(&rig, params, "invalid_params", None).await;
        }
        let mut null = create_params();
        null[field] = Value::Null;
        refused(&rig, null, "invalid_params", None).await;
        let mut params = create_params();
        params[field] = json!(allowed);
        let id = if field == "label" {
            format!("{ID}:{allowed}")
        } else {
            ID.to_owned()
        };
        created(&rig, params, &id).await;
    }
}

#[tokio::test]
async fn desktop_token_key_samples_are_producer_generated_and_pinned() {
    let rig = desktop().await;
    let listed = call(&rig, "login.providers", json!({})).await;
    let rows = listed["providers"].as_array().unwrap();
    let row = rows.iter().find(|row| row["id"] == ID).unwrap();
    assert_eq!(
        row,
        &json!({
            "id":ID,"provider":PROVIDER,"display_name":"App Store Connect","mode":"key",
            "device_option":false,"account_id":"none","fields":[
                {"name":"issuer_id","label":"Issuer ID","kind":"text","max_bytes":36},
                {"name":"key_id","label":"Key ID","kind":"text","max_bytes":10},
                {"name":"private_key","label":"Private key (.p8)","kind":"file","max_bytes":4096},
            ],
        })
    );

    let mut starts = Vec::new();
    for mut params in [
        json!({"provider":PROVIDER}),
        json!({"id":ID}),
        json!({"id":"tokenkey:unknown:work"}),
    ] {
        for replace in [None, Some(false), Some(true)] {
            if let Some(replace) = replace {
                params["replace"] = json!(replace);
            }
            let before = snapshot(&rig);
            let frame = raw_reply(&rig, "login.start", params.clone()).await;
            assert_eq!(frame.header.ty, FrameType::Response);
            let captured = sample(&frame);
            error(&captured["body"]["result"], "use_key_create", "permanent");
            assert_eq!(snapshot(&rig), before);
            starts.push(json!({"params":params,"reply":captured}));
        }
    }

    let mut cases = serde_json::Map::new();
    let untrusted = super::rig(TestHooks::default());
    untrusted.bind(EPOCH, Principal::Direct, None, None).await;
    let before = snapshot(&untrusted);
    let frame = raw_reply(&untrusted, "key.create", json!({})).await;
    assert_operator_carrier_required(frame.header.ty, &frame.body, "key.create");
    assert_eq!(snapshot(&untrusted), before);
    cases.insert("unstamped".into(), sample(&frame));

    let mut replace = create_params();
    replace["replace"] = json!(true);
    cases.insert(
        "not_found".into(),
        refused(&rig, replace.clone(), "not_found", None).await,
    );
    let mut no_binding = replace.clone();
    no_binding["connect_ref"] = json!("install:card-1");
    cases.insert(
        "replace_with_connect_ref".into(),
        refused(&rig, no_binding, "invalid_params", None).await,
    );
    let mut with_token = create_params();
    with_token["enrollment_token"] = json!("not-admission");
    cases.insert(
        "unexpected_member".into(),
        refused(&rig, with_token, "invalid_params", None).await,
    );

    for (provider, name, code) in [
        ("openai", "single_field_provider", "wrong_provider_mode"),
        ("notion", "sign_in_provider", "wrong_provider_mode"),
        ("unlisted-provider", "unknown_provider", "unknown_provider"),
    ] {
        let mut params = create_params();
        params["provider"] = json!(provider);
        cases.insert(name.into(), refused(&rig, params, code, None).await);
    }

    let mut missing = create_params();
    missing["fields"].as_object_mut().unwrap().remove("key_id");
    cases.insert(
        "missing_field".into(),
        refused(&rig, missing, "invalid_fields", None).await,
    );
    let mut extra = create_params();
    extra["fields"]["private-fixture-unexpected-name"] = json!("private-fixture-unexpected-value");
    cases.insert(
        "extra_field".into(),
        refused(&rig, extra, "invalid_fields", None).await,
    );
    for (name, field, value) in [
        (
            "invalid_issuer_id",
            "issuer_id",
            json!("private-fixture-issuer"),
        ),
        ("invalid_key_id", "key_id", json!("bad-id")),
        ("invalid_field_type", "key_id", Value::Null),
        (
            "invalid_pem",
            "private_key",
            json!("private-fixture-invalid-pem"),
        ),
        (
            "sec1_pem",
            "private_key",
            json!(private_key().to_sec1_pem(LineEnding::LF).unwrap().as_str()),
        ),
        ("oversized_pem", "private_key", json!("x".repeat(4097))),
    ] {
        let mut params = create_params();
        params["fields"][field] = value;
        cases.insert(
            name.into(),
            refused(&rig, params, "invalid_field", Some(field)).await,
        );
    }

    let (first, put) = created(&rig, create_params(), ID).await;
    cases.insert("create".into(), put);
    cases.insert(
        "exists".into(),
        refused(&rig, create_params(), "exists", None).await,
    );
    let (second, overwrite) = created(&rig, replace, ID).await;
    assert_ne!(first, second);
    cases.insert("replace".into(), overwrite);
    let mut label = create_params();
    label["label"] = json!("work");
    let labelled_id = format!("{ID}:work");
    let (_, labelled) = created(&rig, label, &labelled_id).await;
    cases.insert("create_labelled".into(), labelled);
    let reply = call(&rig, "connectors.list", json!({})).await;
    let inventory_row = |id: &str| {
        let mut row = connector(&reply, id).clone();
        assert_eq!(row["groups"], json!([]));
        assert!(row.get("category").is_none());
        row["incarnation"] = json!("<incarnation>");
        row.as_object_mut().unwrap().remove("added_at_ms");
        row
    };
    let labelled_row = inventory_row(&labelled_id);
    assert_eq!(labelled_row["label"], "work");
    assert_eq!(labelled_row["name"], "App Store Connect");
    let corpus = json!({
        "v":"ck-token-key-desktop-samples/v1.1",
        "login.providers_row":row,
        "login.start":starts,
        "key.create":cases,
        "connectors.list_row":inventory_row(ID),
        "connectors.list_labelled_row":labelled_row,
    });
    pin_samples(&corpus);
}

fn pin_samples(corpus: &Value) {
    let bytes = serde_json::to_string_pretty(corpus).unwrap() + "\n";
    for private in [
        ISSUER,
        KEY_ID,
        "BEGIN PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
        "private-fixture-",
        "bad-id",
        "not-admission",
    ] {
        assert!(
            !bytes.contains(private),
            "sample unexpectedly contains private input"
        );
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/token-key-v1.1/desktop-key.json");
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &bytes).unwrap();
    }
    assert!(
        std::fs::read_to_string(path).unwrap() == bytes,
        "desktop-key.json drifted"
    );
}
