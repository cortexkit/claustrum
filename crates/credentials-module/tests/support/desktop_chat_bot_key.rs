use super::*;
use subc_protocol::peer::{CallerAttestation, CallerClaim, CallerOrigin, RouteBindPeer};

const TELEGRAM: &str = "apikey:telegram-bot";
const DISCORD: &str = "apikey:discord-bot";
const SLACK: &str = "apikey:slack-bot";

fn telegram() -> String {
    format!("000000:{}", "_".repeat(30))
}

fn discord() -> String {
    format!("a.b.{}", "_".repeat(46))
}

fn slack(prefix: &str) -> String {
    format!("{prefix}-{}", "fixture".repeat(3))
}

fn params(provider: &str) -> Value {
    let fields = match provider {
        "telegram-bot" => json!({"bot_token": format!("  {}\n", telegram())}),
        "discord-bot" => json!({"bot_token": discord()}),
        "slack-bot" => {
            json!({"user_token":slack("xoxp"),"bot_token":slack("xoxb"),"app_token":slack("xapp")})
        }
        _ => unreachable!(),
    };
    json!({"provider":provider,"fields":fields})
}

async fn declared_scope(rig: &Rig, epoch: u32, module: &str, category: &str) {
    let mut grants = vec![json!({"category":category,"operation":"read"})];
    if category != "chat-bot" {
        grants.push(json!({"category":category,"operation":"list"}));
    }
    let grants = json!({"v":1,"grants":grants});
    let caller = CallerAttestation::new(
        module,
        1,
        1,
        CallerClaim::Own,
        true,
        CallerOrigin::Release,
        "approved",
    )
    .unwrap()
    .with_declaration(grants.as_object().unwrap().clone(), "digest");
    rig.bind_on(
        (CHANNEL, epoch),
        reserved(module),
        RouteBindPeer::new().with_caller(Some(caller)),
        None,
    )
    .await;
}

#[tokio::test]
async fn chat_bot_key_is_invisible_to_connector_and_llm_declarations() {
    let rig = desktop().await;
    created(&rig, params("telegram-bot"), TELEGRAM).await;
    for (epoch, module, category, control, label) in [
        (
            EPOCH + 1,
            "plexus",
            "connector",
            "apikey:connector-fixture",
            "connector",
        ),
        (
            EPOCH + 2,
            "striatum",
            "llm-provider",
            "apikey:openai",
            "model",
        ),
    ] {
        use credentials_core::store::SetCategoryMode;
        rig.store
            .create_audited(
                control,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "api_key",
                    label.as_bytes().to_vec(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Put),
            )
            .unwrap();
        rig.store
            .set_categories_audited(
                control,
                SetCategoryMode::Set,
                &[category.into()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        declared_scope(&rig, epoch, module, category).await;
        let read = frame_result(
            scoped(
                &rig,
                epoch,
                1,
                "credential.get_scoped",
                json!({"credential_id":TELEGRAM}),
            )
            .await,
        );
        assert_eq!(read["error"]["code"], "not_found");
        assert!(read.get("payload").is_none());
        let read = frame_result(
            scoped(
                &rig,
                epoch,
                2,
                "credential.get_scoped",
                json!({"credential_id":control}),
            )
            .await,
        );
        assert!(read["payload"] == json!(label.as_bytes()));
        let list = frame_result(scoped(&rig, epoch, 3, "credential.list_scoped", json!({})).await);
        let rows = list["credentials"].as_array().unwrap();
        assert!(rows.iter().any(|row| row["id"] == control));
        assert!(!rows.iter().any(|row| row["id"] == TELEGRAM));
    }
}

#[tokio::test]
async fn chat_bot_key_replacement_checks_namespace_kind_and_sync_review() {
    let rig = desktop().await;
    let mut other = params("discord-bot");
    other["label"] = json!("work");
    let discord_id = format!("{DISCORD}:work");
    let (unchanged, _) = created(&rig, other, &discord_id).await;

    let mut replace = params("telegram-bot");
    replace["label"] = json!("work");
    replace["replace"] = json!(true);
    refused(&rig, replace.clone(), "not_found", None).await;

    let telegram = credentials_core::catalog::field_key_provider("telegram-bot").unwrap();
    let target_other = rig.store.store_field_key_audited(
        &discord_id,
        telegram,
        b"{}".to_vec(),
        true,
        None,
        "test",
        credentials_core::admin_approval::ApprovalGuard::EXEMPT,
    );
    assert!(matches!(
        target_other,
        Err(credentials_core::store::StoreOpError::NotFound)
    ));
    assert_eq!(
        rig.store.credential_incarnation(&discord_id).unwrap(),
        unchanged
    );

    let id = format!("{TELEGRAM}:work");
    rig.store
        .create_audited(
            &id,
            &VaultRecord::new_static(CredentialKind::Opaque, "fixture", b"inert".to_vec(), None),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    refused(&rig, replace.clone(), "not_found", None).await;
    rig.store
        .remove_audited(&id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    super::super::commit_tests::start_sync(&rig.store);
    let mut create = params("telegram-bot");
    create["label"] = json!("work");
    let (first, _) = created(&rig, create.clone(), &id).await;
    refused(&rig, create, "exists", None).await;
    refused(&rig, replace.clone(), "statement_outdated", None).await;
    replace["items"] = json!(rig
        .store
        .sync_items_for("credential", &id)
        .unwrap()
        .unwrap());
    let (next, _) = created(&rig, replace, &id).await;
    assert_ne!(first, next);
    assert_eq!(rig.store.categories(&id).unwrap(), ["chat-bot"]);
}

#[tokio::test]
async fn chat_bot_key_refuses_automation_options_and_wrong_field_sets() {
    let rig = desktop().await;
    for provider in ["telegram-bot", "discord-bot", "slack-bot"] {
        for (field, value) in [
            ("media", json!(true)),
            ("media", json!(false)),
            ("connect_ref", json!("install:card")),
            ("this_computer_only", json!(true)),
        ] {
            let mut request = params(provider);
            request[field] = value;
            refused(&rig, request, "invalid_params", None).await;
        }
        let mut request = params(provider);
        request["fields"]["extra"] = json!("fixture");
        refused(&rig, request, "invalid_fields", None).await;
        let start = call(&rig, "login.start", json!({"provider":provider})).await;
        assert_eq!(start["error"]["code"], "use_key_create");
    }
}

async fn scoped(rig: &Rig, epoch: u32, corr: u64, method: &str, params: Value) -> Frame {
    let mut replies = request_on(rig, (CHANNEL, epoch), corr, method, params).await;
    next_reply(&mut replies, method).await
}

#[tokio::test]
async fn chat_bot_key_samples_pin_forms_refusals_and_canonical_scoped_payload() {
    let rig = desktop().await;
    let listed = call(&rig, "login.providers", json!({})).await;
    let rows = listed["providers"].as_array().unwrap();
    let ids = ["telegram-bot", "discord-bot", "slack-bot"];
    let describe = call(&rig, "connect.describe", json!({"providers":ids})).await;
    let mut cases = serde_json::Map::new();
    for (provider, id, label, expected_fields, wrong) in [
        (
            ids[0],
            TELEGRAM,
            "Telegram bot",
            json!([{"name":"bot_token","label":"Bot token","kind":"secret","max_bytes":512}]),
            json!({"bot_token":discord()}),
        ),
        (
            ids[1],
            DISCORD,
            "Discord bot",
            json!([{"name":"bot_token","label":"Bot token","kind":"secret","max_bytes":512}]),
            json!({"bot_token":telegram()}),
        ),
        (
            ids[2],
            SLACK,
            "Slack bot",
            json!([
                {"name":"user_token","label":"User token (xoxp-…)","kind":"secret","max_bytes":512},
                {"name":"bot_token","label":"Bot token (xoxb-…)","kind":"secret","max_bytes":512},
                {"name":"app_token","label":"App-level token (xapp-…)","kind":"secret","max_bytes":512},
            ]),
            json!({"user_token":slack("xoxb"),"bot_token":slack("xoxp"),"app_token":slack("xapp")}),
        ),
    ] {
        let row = rows.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(
            row,
            &json!({"id":id,"provider":provider,"mode":"key","display_name":label,"device_option":false,"account_id":"none","fields":expected_fields})
        );
        assert_eq!(
            describe["providers"][provider],
            json!({"connected":false,"display_name":label,"mode":"key","fields":expected_fields})
        );
        let wrong_field = if id == SLACK {
            "user_token"
        } else {
            "bot_token"
        };
        let wrong = refused(
            &rig,
            json!({"provider":provider,"fields":wrong}),
            "invalid_field",
            Some(wrong_field),
        )
        .await;
        let (_, create) = created(&rig, params(provider), id).await;
        cases.insert(
            provider.into(),
            json!({"login.providers":row,"key.create":create,"wrong_form":wrong}),
        );
    }
    let connected = call(&rig, "connect.describe", json!({"providers":ids})).await;
    let inventory = call(&rig, "connectors.list", json!({})).await;
    for (provider, id) in ids.into_iter().zip([TELEGRAM, DISCORD, SLACK]) {
        assert_eq!(connected["providers"][provider]["connected"], true);
        let mut row = connector(&inventory, id).clone();
        assert_eq!(row["groups"], json!(["chat-bot"]));
        assert_eq!(row["category"], "chat_bot");
        assert_eq!(row["kind"], "api_key");
        assert_eq!(row["provider"], provider);
        assert_eq!(
            row["name"],
            cases[provider]["login.providers"]["display_name"]
        );
        row["incarnation"] = json!("<incarnation>");
        row.as_object_mut().unwrap().remove("added_at_ms");
        cases.get_mut(provider).unwrap()["connectors.list"] = row;
    }

    let epoch = EPOCH + 1;
    declared_scope(&rig, epoch, "wernicke", "chat-bot").await;
    let frame = scoped(
        &rig,
        epoch,
        1,
        "credential.get_scoped",
        json!({"credential_id":SLACK}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let mut read = sample(&frame);
    let expected = format!(
        r#"{{"app_token":"{}","bot_token":"{}","user_token":"{}"}}"#,
        slack("xapp"),
        slack("xoxb"),
        slack("xoxp")
    );
    let body = &mut read["body"]["result"];
    assert_eq!(body["credential_id"], SLACK);
    assert!(
        body["payload"] == json!(expected.as_bytes()),
        "scoped read did not return the exact canonical field bytes"
    );
    body["payload"] = json!(
        br#"{"app_token":"<app token>","bot_token":"<bot token>","user_token":"<user token>"}"#
            .as_slice()
    );
    let path = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/chat-bot-key-v1/desktop.json");
    let mut corpus = json!({"v":"ck-chat-bot-key/v1","providers":cases,"connect.describe":describe,"credential.get_scoped":read});
    corpus.sort_all_objects();
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &bytes).unwrap();
    }
    assert!(
        std::fs::read_to_string(path).unwrap() == bytes,
        "desktop bot key samples drifted"
    );
}
