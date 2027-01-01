use super::*;
use crate::operator_op_tests::desktop_samples::sample;
use subc_protocol::peer::{
    CallerAttestation, CallerClaim, CallerOrigin, RouteBindPeer, SettingsCredentials,
};

const KEY: &str = "fixture-private-desktop-key";
const HEADER_VALUE: &str = "fixture-fixed-header-value";
const GATEWAY_ID: &str = "apikey:openai-gw-acme";
const KEY_ID: &str = "apikey:unlisted-service";
const NAMED: &str = "unlisted-service";
const INCARNATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn key_rig() -> Rig {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    for seed in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(seed, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    rig
}

fn gateway() -> Value {
    json!({
        "vendor":"openai", "name":"acme", "base_url":"HTTPS://Gateway.Example.Com/v1/",
        "auth":{"header":"Authorization", "scheme":"bearer"},
        "headers":{"Z-Team":format!(" {HEADER_VALUE} "), "a-project":"project"},
        "key":KEY,
    })
}

fn named(name: &str) -> Value {
    json!({"name":name, "key":KEY})
}

fn snapshot(rig: &Rig) -> (Option<(i64, String)>, u64, Value) {
    (
        rig.store.audit_tip().unwrap(),
        rig.store.grants_generation().unwrap(),
        crate::connectors::list(&rig.store, 0).unwrap().0,
    )
}

async fn refused(rig: &Rig, method: &str, params: Value, code: &str) -> Value {
    let before = snapshot(rig);
    let frame = raw_reply(rig, method, params).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let captured = sample(&frame);
    assert_eq!(captured["body"]["result"]["error"]["code"], code);
    assert_eq!(snapshot(rig), before, "{method}: {code} changed the vault");
    captured
}

async fn empty_key(rig: &Rig, method: &str, mut params: Value) -> Value {
    params["key"] = json!("   ");
    let captured = refused(rig, method, params, "empty_key").await;
    assert_eq!(
        captured["body"]["result"]["error"],
        json!({"code":"empty_key", "class":"permanent", "message":"Enter the API key."}),
    );
    captured
}

async fn unstamped(rig: &Rig, method: &str, params: Value) -> Value {
    let before = snapshot(rig);
    let frame = raw_reply(rig, method, params).await;
    assert_operator_carrier_required(frame.header.ty, &frame.body, method);
    assert_eq!(
        snapshot(rig),
        before,
        "{method} wrote without a desktop stamp"
    );
    sample(&frame)
}

#[tokio::test]
async fn gateway_create_refuses_unstamped_route_before_parameter_validation() {
    let rig = key_rig();
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    unstamped(&rig, "gateway.create", gateway()).await;
    unstamped(&rig, "gateway.create", json!({})).await;
    assert!(matches!(
        rig.store.meta(GATEWAY_ID),
        Err(StoreOpError::NotFound)
    ));
}

#[tokio::test]
async fn apikey_create_refuses_catalog_provider_even_with_a_label() {
    let rig = key_rig();
    bind_desktop(&rig).await;
    for (name, id, login_id) in [
        ("openai", "apikey:openai", "apikey:openai"),
        ("openai:work", "apikey:openai:work", "apikey:openai"),
        (
            "telegram-bot:clio",
            "apikey:telegram-bot:clio",
            "apikey:telegram-bot",
        ),
    ] {
        let captured = refused(&rig, "apikey.create", named(name), "catalog_provider").await;
        assert_eq!(captured["body"]["result"]["error"]["login_id"], login_id);
        assert!(matches!(rig.store.meta(id), Err(StoreOpError::NotFound)));
    }
}

fn assert_audit(rig: &Rig, ops: &[AuditOp]) {
    let entries = rig.store.read_audit(Some(ops.len())).unwrap();
    assert_eq!(entries.len(), ops.len());
    for (entry, op) in entries.iter().zip(ops) {
        assert_eq!(entry.op, op.as_str());
        assert_eq!(entry.actor, "operator_app:alfonso-desktop");
    }
}

async fn created(rig: &Rig, method: &str, params: Value, expected_id: &str) -> Value {
    let frame = raw_reply(rig, method, params).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let mut captured = sample(&frame);
    let incarnation = rig.store.credential_incarnation(expected_id).unwrap();
    assert!(incarnation.len() == 32 && incarnation.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        captured["body"]["result"],
        json!({"id":expected_id, "incarnation":incarnation})
    );
    assert!(rig.store.get(expected_id).unwrap().payload.expose() == KEY.as_bytes());
    // Sample files use a stable incarnation, after checking the actual write's receipt.
    captured["body"]["result"]["incarnation"] = json!(INCARNATION);
    captured
}

#[tokio::test]
async fn apikey_create_uses_saved_defaults_and_rolls_back_if_stamping_ids_fails() {
    let rig = key_rig();
    bind_desktop(&rig).await;
    rig.store
        .set_registered_provider_audited(
            NAMED,
            &["web-search".into()],
            &["saved-route".into()],
            AuditCtx::admin(AuditOp::ProviderSet),
        )
        .unwrap();
    let registered = rig.store.registered_providers().unwrap();
    created(&rig, "apikey.create", named(NAMED), KEY_ID).await;
    let meta = rig.store.meta(KEY_ID).unwrap();
    assert_eq!(meta.categories, ["web-search"]);
    assert_eq!(meta.provider_ids, ["saved-route"]);
    assert_audit(&rig, &[AuditOp::Put, AuditOp::SetProviders]);

    // Fail after the ordinary create has inserted the record and audit row.
    rig.db()
        .execute_batch(
            "CREATE TRIGGER reject_test_provider_id BEFORE INSERT ON credential_provider_ids \
         BEGIN SELECT RAISE(ABORT, 'fixture provider-id failure'); END;",
        )
        .unwrap();
    refused(
        &rig,
        "apikey.create",
        named("unlisted-service:rollback"),
        "store_error",
    )
    .await;
    assert!(matches!(
        rig.store.meta("apikey:unlisted-service:rollback"),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(rig.store.registered_providers().unwrap(), registered);
}

async fn capture_gateway() -> Value {
    let rig = key_rig();
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let unstamped = unstamped(&rig, "gateway.create", gateway()).await;
    bind_desktop(&rig).await;

    let mut invalid = serde_json::Map::new();
    for (rule, field, value) in [
        ("credential_id", "name", json!("two words")),
        ("base_url", "base_url", json!("http://gateway.example.com")),
        (
            "base_url_path",
            "base_url",
            json!("https://gateway.example.com/v1/messages"),
        ),
        (
            "base_url_length",
            "base_url",
            json!(format!("https://gateway.example.com/{}", "x".repeat(512))),
        ),
        (
            "auth",
            "auth",
            json!({"header":"authorization","scheme":"basic"}),
        ),
        (
            "header_count",
            "headers",
            json!((0..9)
                .map(|i| (format!("x-{i}"), HEADER_VALUE))
                .collect::<std::collections::BTreeMap<_, _>>()),
        ),
        (
            "header_name",
            "headers",
            json!({"authorization":HEADER_VALUE}),
        ),
        (
            "header_value",
            "headers",
            json!({"x-team":format!(r#"{{"example":"{HEADER_VALUE}"}}"#)}),
        ),
        ("provider_id", "vendor", json!("unlisted-vendor")),
    ] {
        let mut params = gateway();
        params[field] = value;
        let captured = refused(&rig, "gateway.create", params, "invalid_gateway_settings").await;
        assert_eq!(captured["body"]["result"]["error"]["rule"], rule);
        invalid.insert(rule.into(), captured);
    }
    for (field, value, rule) in [
        (
            "headers",
            json!({"X-Team":"one", "x-team":"two"}),
            "header_name",
        ),
        ("vendor", json!("openai-gw-other"), "provider_id"),
    ] {
        let mut params = gateway();
        params[field] = value;
        let captured = refused(&rig, "gateway.create", params, "invalid_gateway_settings").await;
        assert_eq!(captured["body"]["result"]["error"]["rule"], rule);
    }
    let mut params = gateway();
    params["auth"]["extra"] = json!(true);
    let malformed = refused(&rig, "gateway.create", params, "invalid_params").await;
    let mut params = gateway();
    params["auth"] = json!(["authorization", "bearer"]);
    refused(&rig, "gateway.create", params, "invalid_params").await;

    let empty_key = empty_key(&rig, "gateway.create", gateway()).await;
    let success = created(&rig, "gateway.create", gateway(), GATEWAY_ID).await;
    let stored = rig.store.gateway_settings(GATEWAY_ID).unwrap().unwrap();
    assert_eq!(stored.settings.base_url, "https://gateway.example.com/v1");
    assert_eq!(stored.settings.auth.header, "authorization");
    let headers: Vec<_> = stored
        .settings
        .headers
        .iter()
        .map(|h| (h.name.as_str(), h.value.as_str()))
        .collect();
    assert!(headers == [("a-project", "project"), ("z-team", HEADER_VALUE)]);
    let meta = rig.store.meta(GATEWAY_ID).unwrap();
    assert_eq!(meta.categories, ["llm-gateway"]);
    assert_eq!(meta.provider_ids, ["openai-gw-acme"]);
    assert_audit(&rig, &[AuditOp::Put, AuditOp::GatewayCreate]);
    let exists = refused(&rig, "gateway.create", gateway(), "exists").await;
    json!({"success":success, "unstamped":unstamped, "invalid_gateway_settings":invalid,
        "invalid_params":malformed, "empty_key":empty_key, "exists":exists})
}

async fn capture_named() -> Value {
    let rig = key_rig();
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let unstamped = unstamped(&rig, "apikey.create", named(NAMED)).await;
    bind_desktop(&rig).await;
    let malformed = refused(
        &rig,
        "apikey.create",
        json!({"name":NAMED, "key":KEY, "extra":true}),
        "invalid_params",
    )
    .await;
    refused(
        &rig,
        "apikey.create",
        json!({"name":NAMED, "key":KEY, "enrollment_token":"fixture"}),
        "invalid_params",
    )
    .await;
    let invalid_name = refused(&rig, "apikey.create", named("two words"), "invalid_name").await;
    assert_eq!(
        invalid_name["body"]["result"]["error"]["message"],
        "use a provider name and optionally one non-empty :label, without spaces"
    );
    let gateway_name = refused(
        &rig,
        "apikey.create",
        named("openai-gw-acme"),
        "gateway_name",
    )
    .await;
    let catalog_provider =
        refused(&rig, "apikey.create", named("openai"), "catalog_provider").await;
    assert_eq!(
        catalog_provider["body"]["result"]["error"]["login_id"],
        "apikey:openai"
    );
    let empty_key = empty_key(&rig, "apikey.create", named(NAMED)).await;
    let success = created(&rig, "apikey.create", named(NAMED), KEY_ID).await;
    assert_audit(&rig, &[AuditOp::Put]);
    let label_id = "apikey:unlisted-service:work";
    let label = created(
        &rig,
        "apikey.create",
        named("unlisted-service:work"),
        label_id,
    )
    .await;
    let exists = refused(&rig, "apikey.create", named(NAMED), "exists").await;
    assert!(rig.store.registered_providers().unwrap().is_empty());

    for id in [KEY_ID, label_id] {
        assert!(rig.store.provider_ids(id).unwrap().is_empty());
        rig.store
            .force_credential_incarnation_for_test(id, INCARNATION);
    }
    let inventory = sample(&raw_reply(&rig, "connectors.list", json!({})).await);
    let rows = inventory["body"]["result"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (row, id) in rows.iter().zip([KEY_ID, label_id]) {
        assert_eq!(row["id"], id);
        assert_eq!(row["groups"], json!([]));
        assert!(row.get("gateway").is_none());
        assert!(row.get("category").is_none());
    }
    json!({"success":success, "success_with_label":label, "inventory":inventory,
        "unstamped":unstamped, "invalid_params":malformed, "invalid_name":invalid_name,
        "gateway_name":gateway_name, "catalog_provider":catalog_provider, "exists":exists,
        "empty_key":empty_key})
}

pub(super) async fn capture() -> Value {
    let captures = json!({"v":"ck-desktop-key-create-samples/v1",
        "gateway.create":capture_gateway().await, "apikey.create":capture_named().await});
    let samples = captures.to_string();
    assert!(!samples.contains(KEY));
    assert!(!samples.contains(HEADER_VALUE));
    captures
}

#[tokio::test]
async fn mcp_remote_key_samples_are_producer_generated_and_pinned() {
    use credentials_core::store::{GrantOperation, SelectorKind};

    const NAME: &str = "mcp-remote:example.com-0123abcd";
    const ID: &str = "apikey:mcp-remote:example.com-0123abcd";
    let rig = key_rig();
    bind_desktop(&rig).await;

    let mut refusals = serde_json::Map::new();
    for (case, name) in [
        ("missing_label", "mcp-remote".into()),
        ("short_hash", "mcp-remote:example.com-0123abc".into()),
        ("uppercase_hash", "mcp-remote:example.com-0123ABCd".into()),
        (
            "long_host",
            format!("mcp-remote:{}-0123abcd", "a".repeat(56)),
        ),
        ("colon_in_label", "mcp-remote:example:com-0123abcd".into()),
    ] {
        let reply = refused(&rig, "apikey.create", named(&name), "invalid_name").await;
        refusals.insert(case.into(), json!({"name": name, "reply": reply}));
    }

    let success = created(&rig, "apikey.create", named(NAME), ID).await;
    let before = rig.store.get(ID).unwrap();
    let exists = refused(
        &rig,
        "apikey.create",
        json!({"name":NAME, "key":"different-fake-key"}),
        "exists",
    )
    .await;
    let after = rig.store.get(ID).unwrap();
    assert!(
        after.payload.expose() == before.payload.expose(),
        "a duplicate create changed the stored key"
    );
    assert!(rig.store.meta(ID).unwrap().provider_ids.is_empty());
    rig.store
        .force_credential_incarnation_for_test(ID, INCARNATION);
    rig.db()
        .execute(
            "UPDATE credentials SET created_at_ms = 1755000000000 WHERE credential_id = ?1",
            [ID],
        )
        .unwrap();
    let inventory = sample(&raw_reply(&rig, "connectors.list", json!({})).await);
    let providers = call(&rig, "login.providers", json!({})).await;
    assert!(providers["providers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["provider"] != "mcp-remote"));

    for operation in [GrantOperation::Read, GrantOperation::List] {
        rig.store
            .create_read_grant_audited(
                "reserved",
                "plexus",
                SelectorKind::Category,
                "connector",
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    let epoch = EPOCH + 1;
    rig.bind(epoch, reserved("plexus"), None, None).await;
    let vault = &rig;
    let scoped = |corr, method: &'static str, params| async move {
        let mut replies = request_on(vault, (CHANNEL, epoch), corr, method, params).await;
        let frame = next_reply(&mut replies, method).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        sample(&frame)
    };
    let read = scoped(1, "credential.get_scoped", json!({"credential_id":ID})).await;
    let list = scoped(2, "credential.list_scoped", json!({})).await;
    let result = &read["body"]["result"];
    assert_eq!(
        result["credential_id"], ID,
        "connector category grant must read the new remote MCP key"
    );
    assert!(result["payload"] == json!(KEY.as_bytes()));
    let rows = list["body"]["result"]["credentials"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], ID);
    assert_eq!(rows[0]["categories"], json!(["connector"]));
    let rows = inventory["body"]["result"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], ID);
    assert_eq!(rows[0]["groups"], json!(["connector"]));

    let corpus = json!({
        "v": "ck-mcp-remote-key-samples/v1",
        "apikey.create": {"name": NAME, "reply": success, "exists": exists, "refusals": refusals},
        "connectors.list": inventory,
        "credential.get_scoped": read,
        "credential.list_scoped": list,
    });
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    super::desktop_samples::pin_samples(
        "mcp-remote-key-v1",
        &[
            (
                "README.md",
                include_bytes!("../fixtures/mcp-remote-key-v1/README.md"),
            ),
            ("mcp-remote-key.json", bytes.as_bytes()),
        ],
    );
}

async fn local_settings_read(
    rig: &Rig,
    case: &str,
    route: Route,
    module: &str,
    settings: Option<SettingsCredentials>,
    id: &str,
    served: bool,
) -> Value {
    let mut caller = CallerAttestation::new(
        "local-server-example",
        1,
        1,
        CallerClaim::Own,
        false,
        CallerOrigin::Release,
        "approved",
    )
    .unwrap();
    if let Some(settings) = settings {
        caller = caller.with_settings_credentials(settings);
    }
    let peer = RouteBindPeer::new().with_caller(Some(caller));
    let (bind, ack) = rig.bind_on(route, reserved(module), peer, None).await;
    let method = "credential.get_scoped";
    let params = json!({"credential_id": id});
    let mut replies = request_on(rig, route, 1, method, params.clone()).await;
    let frame = next_reply(&mut replies, method).await;
    assert_eq!(frame.header.ty, FrameType::Response, "{case}");
    let mut reply = sample(&frame);
    let result = &mut reply["body"]["result"];
    if served {
        assert_eq!(result["credential_id"], id, "{case}");
        assert!(
            result["payload"] == json!(KEY.as_bytes()),
            "{case}: wrong key bytes"
        );
        result["payload"] = json!("<api-key>");
    } else {
        assert_eq!(result["error"]["code"], "not_found", "{case}");
    }
    json!({
        "case": case,
        "bind": {"request": bind, "reply": sample(&ack)},
        "method": method,
        "params": params,
        "reply": reply,
    })
}

async fn local_key_inventory(rig: &Rig, id: &str) -> Value {
    let method = "connectors.list";
    let params = json!({});
    let frame = raw_reply(rig, method, params.clone()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let reply = sample(&frame);
    let rows = reply["body"]["result"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], id);
    assert_eq!(rows[0]["groups"], json!([]));
    json!({"method": method, "params": params, "reply": reply})
}

#[tokio::test]
async fn local_server_key_samples_are_producer_generated_and_pinned() {
    const NAME: &str = "mcp-env-acme-files:FILES_TOKEN";
    const ID: &str = "apikey:mcp-env-acme-files:FILES_TOKEN";
    const ADAPTER: &str = "mcp-stdio-adapter";
    const OPAQUE_ID: &str = "opaque:acme-files";
    let rig = key_rig();
    bind_desktop(&rig).await;

    let method = "apikey.create";
    let mut params = named(NAME);
    let success = created(&rig, method, params.clone(), ID).await;
    let exists = refused(&rig, method, params.clone(), "exists").await;
    params["key"] = json!("<api-key>");
    let mut gateway_params = named("mcp-env-acme-gw-files:FILES_TOKEN");
    let gateway = refused(&rig, method, gateway_params.clone(), "gateway_name").await;
    gateway_params["key"] = json!("<api-key>");

    // The inventory version covers the row's creation time and incarnation.
    rig.store
        .force_credential_incarnation_for_test(ID, INCARNATION);
    rig.db()
        .execute(
            "UPDATE credentials SET created_at_ms = 1755000000000 WHERE credential_id = ?1",
            [ID],
        )
        .unwrap();
    let inventory = local_key_inventory(&rig, ID).await;

    const ADAPTER_CHANNEL: u16 = CHANNEL + 1;
    let no_reference = local_settings_read(
        &rig,
        "no_reference",
        (ADAPTER_CHANNEL, EPOCH),
        ADAPTER,
        None,
        ID,
        false,
    )
    .await;
    let referenced = local_settings_read(
        &rig,
        "approved_reference",
        (ADAPTER_CHANNEL, EPOCH + 1),
        ADAPTER,
        Some(SettingsCredentials::new(1, [ID]).unwrap()),
        ID,
        true,
    )
    .await;
    let other_module = local_settings_read(
        &rig,
        "other_module",
        (CHANNEL + 2, EPOCH),
        "plexus",
        None,
        ID,
        false,
    )
    .await;
    let mut removed = local_settings_read(
        &rig,
        "server_removed",
        (ADAPTER_CHANNEL, EPOCH + 2),
        ADAPTER,
        Some(SettingsCredentials::new(2, Vec::<String>::new()).unwrap()),
        ID,
        false,
    )
    .await;
    removed["inventory"] = local_key_inventory(&rig, ID).await;
    assert_eq!(removed["inventory"], inventory);

    rig.store
        .create(
            OPAQUE_ID,
            &VaultRecord::new_static(CredentialKind::Opaque, "fixture", b"inert".to_vec(), None),
        )
        .unwrap();
    let opaque = local_settings_read(
        &rig,
        "opaque_reference",
        (ADAPTER_CHANNEL, EPOCH + 3),
        ADAPTER,
        Some(SettingsCredentials::new(3, [OPAQUE_ID]).unwrap()),
        OPAQUE_ID,
        false,
    )
    .await;

    let corpus = json!({
        "v": "ck-local-server-key-samples/v1",
        "steps": [
            {"case": "create", "method": method, "params": params, "reply": success},
            {"case": "duplicate", "method": method, "params": params, "reply": exists},
            {"case": "gateway_name", "method": method, "params": gateway_params, "reply": gateway},
            inventory,
            no_reference,
            referenced,
            other_module,
            removed,
            opaque,
        ],
    });
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    assert!(!bytes.contains(KEY));
    super::desktop_samples::pin_samples(
        "local-server-key-v1",
        &[
            (
                "README.md",
                include_bytes!("../fixtures/local-server-key-v1/README.md"),
            ),
            ("local-server-key.json", bytes.as_bytes()),
        ],
    );
}
