use crate::test_support::key_deposit_aad as sender_aad;
use credentials_core::{
    catalog::PROVIDER_CATALOG,
    kem,
    record::{RecordIdentity, VaultRecord},
};

const KEY_OP: &str = crate::secret_phone::KEY_DEPOSIT_OP;
const DESCRIBE: &str = crate::connect_describe::OP;
const INFO: &[u8] = "ck-key-deposit/v1".as_bytes();
const PHONE_DEPOSIT_SK: [u8; 32] = [19; 32];
const FIRST_DEPOSIT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
const STATIC_KEY: &str = " \tfixture-api-key\n ";
const CARD: &str = "install-card:01";
const SHARED_FLOW_CHANNEL: u16 = 215;
const SHARED_BOUND_ID: &str = "apikey:openai:work";
const EXACT_FLOW_SAMPLES: &str = "secret-use-credential-v1";

async fn phone(rig: &Rig, method: &str, params: &Value, lookup: Option<Value>, now: i64) -> Frame {
    use crate::secret_phone::APPROVAL_TEST_CLOCK_MS;
    let old = APPROVAL_TEST_CLOCK_MS.replace(Some(now));
    let answer = crate::secret_phone::serve_with_lookup(
        Arc::clone(&rig.store),
        PHONE_FP,
        Some("production"),
        method,
        params,
        tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE,
        async move { lookup },
    )
    .await;
    APPROVAL_TEST_CLOCK_MS.set(old);
    let (writer, mut replies) = mpsc::channel(1);
    let header = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        PHONE_CHANNEL,
        1,
        1,
        vec![],
    )
    .unwrap()
    .header;
    crate::send_phone_answer(&writer, header, answer)
        .await
        .unwrap();
    replies.try_recv().unwrap()
}

async fn paired_phone(rig: &Rig, method: &str, params: &Value, now: i64) -> Frame {
    phone(rig, method, params, Some(paired_devices()), now).await
}

async fn register(rig: &Rig) -> (String, Vec<u8>) {
    rig.store.ensure_secret_deposit_key().unwrap();
    let keys = paired_phone(rig, "secret.deposit_keys", &json!({}), NOW).await;
    let vault = sc_unhex(result(&keys)["keys"][0]["pub"].as_str().unwrap());
    let pem = kem::pem_from_scalar(&PHONE_DEPOSIT_SK);
    let (phone_pub, _) = kem::public_half(&pem).unwrap();
    let signer = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
    let params = json!({
        "deposit_pub":sc_hex(&phone_pub),
        "approval_pub":sc_hex(signer.verifying_key().to_encoded_point(false).as_bytes()),
    });
    assert_eq!(
        result(&paired_phone(rig, "secret.phone_keys_register", &params, NOW).await),
        json!({"status":"stored"})
    );
    (pem, vault)
}

fn outer(deposit: &str, provider: &str) -> Value {
    json!({"deposit_id":deposit,"member_id":SELF_MEMBER,"provider":provider,
        "enc_b64url":sc_b64(&[0; 32]),"ciphertext_b64url":"AA"})
}

fn sealed(keys: &(String, Vec<u8>), mut request: Value, plaintext: &[u8], info: &[u8]) -> Value {
    let aad = sender_aad(&request);
    let (enc, ct) = kem::seal_auth(
        &keys.0,
        &keys.1,
        plaintext,
        info,
        aad.as_bytes(),
    )
    .unwrap();
    request["enc_b64url"] = json!(sc_b64(&enc));
    request["ciphertext_b64url"] = json!(sc_b64(&ct));
    request
}

fn permanent(code: &str) -> Value {
    json!({"error":{"code":code,"class":"permanent"}})
}

fn transport(frame: &Frame, code: &str) {
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], code);
    assert!(body.get("class").is_none());
}

fn record_sample(params: &Value, frame: &Frame) -> Value {
    let mut params = params.clone();
    for (field, placeholder) in [
        ("enc_b64url", "<enc_b64url>"),
        ("ciphertext_b64url", "<ciphertext_b64url>"),
    ] {
        if params[field].is_string() {
            params[field] = json!(placeholder);
        }
    }
    let mut body: Value = serde_json::from_slice(&frame.body).unwrap();
    if body["result"]["incarnation"].is_string() {
        body["result"]["incarnation"] = json!("<incarnation>");
    }
    json!({"params":params,"frame":if frame.header.ty == FrameType::Response {"Response"} else {"Error"},"body":body})
}

fn pin_sample(folder: &str, filename: &str, mut sample: Value) {
    sample.sort_all_objects();
    let bytes = serde_json::to_string_pretty(&sample).unwrap() + "\n";
    assert!(!bytes.contains("fixture-api-key"));
    assert!(!bytes.contains("BEGIN PRIVATE KEY"));
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
        .join("tests/fixtures")
        .join(folder)
        .join(filename);
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &bytes).unwrap();
    }
    assert!(
        std::fs::read_to_string(path).unwrap() == bytes,
        "{filename} drifted"
    );
}

#[test]
fn phone_connect_sample_checksums_cover_every_published_file() {
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        return;
    }
    for folder in [
        "chat-bot-key-v1",
        "token-key-v1",
        "token-key-v1.1",
        "connect-flow-v1",
        "connect-flow-v1.1",
        "connect-flow-v1.2",
        "connect-flow-v1.3",
        "connect-flow-v1.4",
        "connect-flow-v1.5",
        "connect-flow-v1.6",
        "connect-flow-v1.7",
        "connect-flow-v1.8",
        "login-providers-own-client-v1",
        "login-warning-v1",
        "login-provider-note-v1",
    ] {
        let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
            .join("tests/fixtures")
            .join(folder);
        let mut files = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "SHA256SUMS")
            .collect::<Vec<_>>();
        files.sort();
        let expected = files
            .into_iter()
            .map(|file| {
                let bytes = std::fs::read(dir.join(&file)).unwrap();
                format!("{}  {file}\n", sc_sha256_hex(&bytes))
            })
            .collect::<String>();
        assert_eq!(
            std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn chat_bot_key_phone_deposit_is_create_only_and_pins_the_reply() {
    use credentials_core::record::CredentialKind;

    let (rig, _stand) = setup(true, true, confirmed()).await;
    let keys = register(&rig).await;
    let mut request = outer(FIRST_DEPOSIT, "telegram-bot");
    request["label"] = json!("work");
    let id = "apikey:telegram-bot:work";
    let token = format!("000000:{}", "_".repeat(30));
    let plaintext = serde_json::to_vec(&json!({"bot_token":format!(" {token}\n")})).unwrap();
    for (field, value) in [
        ("replace", json!(true)),
        ("media", json!(true)),
        ("this_computer_only", json!(true)),
        ("connect_ref", json!("install:card")),
    ] {
        let mut bad = request.clone();
        bad[field] = value;
        let bad = sealed(&keys, bad, &plaintext, INFO);
        transport(&paired_phone(&rig, KEY_OP, &bad, NOW).await, "invalid_params");
    }
    let request = sealed(&keys, request, &plaintext, INFO);
    let frame = paired_phone(&rig, KEY_OP, &request, NOW).await;
    let incarnation = rig.store.credential_incarnation(id).unwrap();
    assert_eq!(result(&frame), json!({"id":id,"incarnation":incarnation}));
    assert_eq!(rig.store.categories(id).unwrap(), ["chat-bot"]);
    assert!(rig.store.provider_ids(id).unwrap().is_empty());
    let stored = rig.store.get(id).unwrap();
    assert_eq!(stored.kind, CredentialKind::ApiKey);
    assert!(stored.payload.expose() == format!(r#"{{"bot_token":"{token}"}}"#).as_bytes());
    let replay = paired_phone(&rig, KEY_OP, &request, NOW).await;
    assert_eq!(result(&replay), result(&frame));
    pin_sample("chat-bot-key-v1", "phone.json", record_sample(&request, &frame));
}

#[tokio::test]
async fn key_take_back_phone_receipt_checks_fingerprint_pairing_and_process() {
    use crate::{key_take_back, secret_phone};

    async fn call_as(
        rig: &Rig,
        fingerprint: &str,
        pairing: &str,
        receipts: &Arc<key_take_back::Receipts>,
        method: &str,
        params: &Value,
    ) -> Frame {
        let old = secret_phone::APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
        let answer = secret_phone::serve_with_test_lookup(
            Arc::clone(&rig.store), fingerprint, Some("production"), method, params,
            tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE,
            async { Some(json!({"devices":[{"class":"phone","fingerprint":fingerprint,"pairing_id":pairing}]})) },
            None, Some(Arc::clone(receipts)),
        ).await;
        secret_phone::APPROVAL_TEST_CLOCK_MS.set(old);
        let (writer, mut replies) = mpsc::channel(1);
        let header = Frame::build_with_version(PROTOCOL_VERSION, FrameType::Request,
            Flags::new(false, Priority::Interactive, false), PHONE_CHANNEL, 1, 1, vec![]).unwrap().header;
        crate::send_phone_answer(&writer, header, answer).await.unwrap();
        replies.try_recv().unwrap()
    }

    let (rig, _stand) = setup(true, true, confirmed()).await;
    let keys = register(&rig).await;
    let receipts = &rig.admin.key_receipts;
    let mut request = outer(FIRST_DEPOSIT, "telegram-bot");
    request["label"] = json!("undo");
    let plaintext = serde_json::to_vec(&json!({"bot_token":format!("000000:{}", "_".repeat(30))})).unwrap();
    let deposit = sealed(&keys, request, &plaintext, INFO);
    let saved = call_as(&rig, PHONE_FP, "pair-home", receipts, KEY_OP, &deposit).await;
    let params = result(&saved);
    assert_eq!(params["id"], "apikey:telegram-bot:undo");
    let refused = permanent("not_found");
    let op = key_take_back::OP;
    assert_eq!(result(&route(&rig, op, params.clone()).await), refused);

    let unrelated = [
        ("00000000000000000000000000000032", "pair-home"),
        (PHONE_FP, "pair-again"),
    ];
    let (phone_pub, _) = kem::public_half(&keys.0).unwrap();
    let signer = p256::ecdsa::SigningKey::from_slice(&[21; 32]).unwrap();
    let registration = json!({
        "deposit_pub":sc_hex(&phone_pub),
        "approval_pub":sc_hex(signer.verifying_key().to_encoded_point(false).as_bytes()),
    });
    for (fingerprint, pairing) in unrelated {
        let register = call_as(&rig, fingerprint, pairing, receipts, "secret.phone_keys_register", &registration).await;
        assert_eq!(result(&register), json!({"status":"stored"}));
        assert_eq!(result(&call_as(&rig, fingerprint, pairing, receipts, op, &params).await), refused);
    }

    // A replay after restarting the daemon still returns the creation reply; it cannot
    // create a receipt in the fresh process or extend the original process's deadline.
    let restarted = Arc::default();
    assert_eq!(result(&call_as(&rig, PHONE_FP, "pair-home", &restarted, KEY_OP, &deposit).await), params);
    assert_eq!(result(&call_as(&rig, PHONE_FP, "pair-home", &restarted, op, &params).await), refused);

    let removed = call_as(&rig, PHONE_FP, "pair-home", receipts, op, &params).await;
    assert_eq!(result(&removed), json!({}));
    let repeated = call_as(&rig, PHONE_FP, "pair-home", receipts, op, &params).await;
    assert_eq!(result(&repeated), refused);
    let id = params["id"].as_str().unwrap();
    assert!(rig.store.get(id).is_err());
    assert!(rig.store.read_audit(None).unwrap().iter().any(|entry| {
        entry.op == "remove" && entry.credential_id.as_deref() == Some(id)
            && entry.actor == format!("fed-phone:{PHONE_FP}")
    }));
    let request = json!({"id": id, "incarnation":"<incarnation>"});
    pin_sample("chat-bot-key-v1", "phone-take-back.json", json!({
        "remove":record_sample(&request, &removed),"repeat":record_sample(&request, &repeated),
    }));
}

fn table_count(conn: &rusqlite::Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn deposit_counts(conn: &rusqlite::Connection) -> [i64; 7] {
    [
        "credentials",
        "credential_provider_ids",
        "credential_categories",
        "flow_connect_bindings",
        "flow_entry_grants",
        "secret_deposit_tombstones",
        "audit_log",
    ]
    .map(|table| table_count(conn, table))
}

#[test]
fn connect_describe_count_accepts_32_and_refuses_33_and_empty() {
    let accepts = |providers: &[String]| {
        crate::secret_phone::parse_connect_describe(&json!({"providers":providers})).is_ok()
    };
    let providers: Vec<_> = (0..33).map(|n| format!("provider-{n}")).collect();
    assert!(accepts(&providers[..1]));
    assert!(accepts(&providers[..32]));
    assert!(!accepts(&providers));
    assert!(!accepts(&providers[..0]));
    assert!(accepts(&["p".repeat(64)]));
    assert!(!accepts(&["p".repeat(65)]));
    assert!(!accepts(&[String::new()]));
    assert!(!accepts(&["id".into(), "id".into()]));
    assert!(!accepts(&["AppStoreConnect".into()]));
    assert!(!accepts(&["appstore:connect".into()]));
}

#[test]
fn connect_describe_resource_count_accepts_32_and_refuses_33() {
    let succeeds = |count| {
        let resources: Vec<_> = (0..count).map(|i| format!("https://example.test/mcp/{i}")).collect();
        crate::secret_phone::parse_connect_describe(&json!({"providers":["mcp"], "resources":resources})).is_ok()
    };
    assert!(succeeds(0));
    assert!(succeeds(32));
    assert!(!succeeds(33));
    for bad in [json!(["http://example.test/mcp"]), json!([null]), json!(null)] {
        assert!(crate::secret_phone::parse_connect_describe(&json!({"providers":["mcp"], "resources":bad})).is_err());
    }
}

#[tokio::test]
async fn phone_key_deposit_binds_and_replays_in_one_write_and_refuses_replacement_details() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    let keys = register(&rig).await;
    let row = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    let basal = subc_protocol::Principal::Reserved {
        module_id: "basal".into(),
    };
    let channel = 215;
    bind_reserved_route(
        &rig.surface,
        &rig.admin,
        &rig.routes,
        channel,
        1,
        "basal",
        "",
    )
    .await;
    let target = json!({"scheme":"https","host":row.hosts[0],"path":"/apps"});
    let mut ask = secret_golden("request_flow_approval.request.api_key");
    ask["provider"] = json!(row.key);
    ask["target"] = target.clone();
    ask["connect_ref"] = json!(CARD);
    let request = sc_use_answer(crate::secret_use::serve_flow_approval(
        &rig.store,
        Some(&basal),
        &ask,
        || NOW,
    ));
    assert_eq!(request["status"], "approval_required");
    let bytes = sc_unb64(request["statement_b64url"].as_str().unwrap());
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        statement["connect"],
        json!({"connect_ref":CARD,"name":ask["name"],"provider":"openai"})
    );
    assert_eq!(statement["request_id"], request["request_id"]);
    statement["request_id"] = json!("<request_id>");
    let item = json!({"request_id":request["request_id"],"statement_sha256":sc_sha256_hex(&bytes)});
    let approval = route(
        &rig,
        "secret.approve",
        use_params(&[item], COMPUTER_FP, NOW, "version"),
    )
    .await;
    assert_eq!(
        result(&approval)["results"][0]["outcome"],
        "granted",
        "{}",
        result(&approval)
    );
    assert_eq!(
        one_summary(&stand),
        format!(
            "Allow the automation daily-fetch to use the {} key you connect to it.",
            row.display_name
        )
    );

    let mut use_params = secret_golden("use.request.flow.api_key");
    use_params.as_object_mut().unwrap().remove("name");
    use_params["provider"] = json!(row.key);
    use_params["target"] = target.clone();
    let unbound = rig.route(channel, "secret.use", use_params.clone()).await;
    assert_eq!(result(&unbound)["error"]["code"], "needs_connect");

    let mut params = outer(FIRST_DEPOSIT, row.key);
    params["connect_ref"] = json!(CARD);
    params["label"] = json!("work");
    let plaintext = serde_json::to_vec(&json!({"key":STATIC_KEY})).unwrap();
    params = sealed(&keys, params, &plaintext, INFO);
    let conn = db(&rig);
    let write_counts = deposit_counts(&conn);
    let mut with_replacement = params.clone();
    with_replacement["replaces"] = json!({"incarnation":"1".repeat(32),"revision":1});
    let refused = paired_phone(&rig, KEY_OP, &with_replacement, NOW).await;
    assert_eq!(
        deposit_counts(&conn),
        write_counts,
        "a deposit with replacement details must not create or bind a new provider key"
    );
    transport(&refused, "invalid_params");

    conn.execute_batch("CREATE TRIGGER reject_phone_bind BEFORE INSERT ON audit_log WHEN NEW.op='flow_grant_bind' \
        BEGIN SELECT RAISE(ABORT, 'fixture rejected binding audit'); END;").unwrap();
    let refused = paired_phone(&rig, KEY_OP, &params, NOW + 1).await;
    assert_eq!(
        result(&refused),
        agent_secret::SecretError::StoreError.body()
    );
    assert_eq!(deposit_counts(&conn), write_counts);
    assert_eq!(
        result(&rig.route(channel, "secret.use", use_params.clone()).await)["error"]["code"],
        "needs_connect"
    );
    conn.execute_batch("DROP TRIGGER reject_phone_bind")
        .unwrap();

    let stored_frame = paired_phone(&rig, KEY_OP, &params, NOW + 2).await;
    let stored = result(&stored_frame);
    let id = format!("{}:work", row.default_id);
    assert_eq!(stored["id"], id);
    let incarnation = stored["incarnation"].as_str().unwrap();
    assert_eq!(incarnation.len(), 32);
    assert_eq!(
        conn.query_row(
            "SELECT target, incarnation FROM secret_deposit_tombstones WHERE deposit_id=?1",
            [FIRST_DEPOSIT],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        )
        .unwrap(),
        (id.clone(), incarnation.to_owned())
    );
    assert_eq!(conn.query_row("SELECT credential_id, incarnation FROM flow_connect_bindings WHERE provider='openai' AND connect_ref=?1", [CARD],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_,String>(1)?))).unwrap(), (id.clone(), incarnation.to_owned()));
    assert_eq!(
        rig.store.provider_ids(&id).unwrap(),
        row.default_provider_ids
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM credential_categories WHERE credential_id=?1",
            [&id],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        row.categories.len() as i64
    );
    let audit = rig.store.read_audit(None).unwrap();
    for op in [AuditOp::Put, AuditOp::FlowGrantBind] {
        assert_eq!(
            audit
                .iter()
                .filter(|entry| entry.op == op.as_str()
                    && entry.credential_id.as_deref() == Some(id.as_str())
                    && entry.actor == format!("fed-phone:{PHONE_FP}"))
                .count(),
            1
        );
    }
    let after_store = deposit_counts(&conn);
    let resent = paired_phone(&rig, KEY_OP, &params, NOW + 3).await;
    assert_eq!(resent.body, stored_frame.body);
    assert_eq!(deposit_counts(&conn), after_store);
    assert_eq!(
        conn.query_row(
            "SELECT observed_at_ms FROM secret_phone_observations WHERE fingerprint=?1",
            [PHONE_FP],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        NOW + 3
    );

    let release = rig.route(channel, "secret.use", use_params.clone()).await;
    let mut released = result(&release);
    assert_eq!(released["location"], "authorization_bearer");
    assert!(sc_unb64(released["key_b64url"].as_str().unwrap()) == STATIC_KEY.trim().as_bytes());
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM audit_log WHERE op='token_key_mint'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    released["key_b64url"] = json!("<key_b64url>");

    let mut asked_sample = request;
    asked_sample["request_id"] = json!("<request_id>");
    asked_sample["statement_b64url"] = json!("<statement_b64url>");
    // Check an exact-id request yields the other statement family now the key exists.
    let mut by_entry = ask.clone();
    by_entry.as_object_mut().unwrap().remove("provider");
    by_entry.as_object_mut().unwrap().remove("connect_ref");
    by_entry["credential"] = json!(&id);
    let cred = sc_use_answer(crate::secret_use::serve_flow_approval(
        &rig.store,
        Some(&basal),
        &by_entry,
        || NOW,
    ));
    let cred_bytes = sc_unb64(cred["statement_b64url"].as_str().unwrap());
    let mut cred_statement: Value = serde_json::from_slice(&cred_bytes).unwrap();
    assert_eq!(cred_statement["credential"]["incarnation"], incarnation);
    assert_eq!(cred_statement["request_id"], cred["request_id"]);
    cred_statement["request_id"] = json!("<request_id>");
    cred_statement["credential"]["incarnation"] = json!("<incarnation>");

    rig.store
        .remove_audited(&id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    let deleted = paired_phone(&rig, KEY_OP, &params, NOW + 4).await;
    assert_eq!(
        result(&deleted),
        agent_secret::SecretError::DepositConflict.body()
    );

    pin_sample(
        "connect-flow-v1",
        "provider-flow.json",
        json!({
            "secret.request_flow_approval": {"by_provider":{"params":ask,"result":asked_sample,"statement":statement},
                "by_entry":{"params":by_entry,"statement":cred_statement}},
            "secret.use":{"params":use_params,"unbound":result(&unbound),"released":released},
            "phone_deposit":{"stored":record_sample(&params, &stored_frame),"resent":record_sample(&params, &resent),
                "deleted":record_sample(&params, &deleted),"failed_audit":record_sample(&params, &refused)},
        }),
    );
}

async fn bind_shared_flow_route(rig: &Rig) {
    bind_reserved_route(
        &rig.surface,
        &rig.admin,
        &rig.routes,
        SHARED_FLOW_CHANNEL,
        1,
        "basal",
        "",
    )
    .await;
}

fn shared_flow_requests() -> (Value, Value) {
    let row = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    let mut first = secret_golden("request_flow_approval.request.api_key");
    first["provider"] = json!(row.key);
    first["connect_ref"] = json!(CARD);
    first["target"] = json!({"scheme":"https","host":row.hosts[0],"path":"/apps"});
    let mut second = first.clone();
    second["flow"] = json!({
        "flow_id":"weekly-fetch", "version":8, "code_hash":"a".repeat(64), "install_id":"install-B"
    });
    (first, second)
}

fn request_shared_flow(rig: &Rig, ask: &Value) -> Value {
    let basal = subc_protocol::Principal::Reserved {
        module_id: "basal".into(),
    };
    sc_use_answer(crate::secret_use::serve_flow_approval(
        &rig.store,
        Some(&basal),
        ask,
        || NOW,
    ))
}

fn shared_flow_statement(ask: &Value, reply: &Value) -> (Vec<u8>, Value) {
    assert_eq!(reply["status"], "approval_required", "{reply}");
    let bytes = sc_unb64(reply["statement_b64url"].as_str().unwrap());
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement["request_id"], reply["request_id"]);
    assert_eq!(statement["flow"], ask["flow"]);
    (bytes, statement)
}

fn assert_connect_statement(statement: &Value, ask: &Value) {
    assert_eq!(statement["v"], "ck-secret-flow-connect-statement/v1");
    assert!(statement.get("credential").is_none());
    assert_eq!(
        statement["connect"],
        json!({"connect_ref":CARD,"name":ask["name"],"provider":"openai"})
    );
}

async fn approve_shared_flow(rig: &Rig, reply: &Value, bytes: &[u8]) {
    let item = json!({"request_id":reply["request_id"],"statement_sha256":sc_sha256_hex(bytes)});
    let approved = route(
        rig,
        "secret.approve",
        use_params(&[item], COMPUTER_FP, NOW, "version"),
    )
    .await;
    assert_eq!(result(&approved)["results"][0]["outcome"], "granted");
}

fn shared_flow_release_params(ask: &Value) -> Value {
    let mut params = secret_golden("use.request.flow.api_key");
    params.as_object_mut().unwrap().remove("name");
    params["provider"] = ask["provider"].clone();
    params["target"] = ask["target"].clone();
    for (attr, field) in [
        ("flow_id", "flow_id"),
        ("flow_version", "version"),
        ("flow_code_hash", "code_hash"),
        ("flow_install_id", "install_id"),
    ] {
        params["stamp"]["attributes"][attr] = ask["flow"][field].clone();
    }
    params
}

async fn release_shared_flow_sample(rig: &Rig, ask: &Value) -> Value {
    let params = shared_flow_release_params(ask);
    let frame = rig
        .route(SHARED_FLOW_CHANNEL, "secret.use", params.clone())
        .await;
    let mut reply = result(&frame);
    assert_eq!(reply["status"], "released");
    assert!(sc_unb64(reply["key_b64url"].as_str().unwrap()) == STATIC_KEY.trim().as_bytes());
    reply["key_b64url"] = json!("<key_b64url>");
    json!({"params":params,"result":reply})
}

async fn approve_exact_flow_credential(rig: &Rig, ask: &Value, id: &str) {
    let mut ask = ask.clone();
    let fields = ask.as_object_mut().unwrap();
    fields.remove("provider");
    fields.remove("connect_ref");
    ask["credential"] = json!(id);
    let reply = request_shared_flow(rig, &ask);
    let (bytes, statement) = shared_flow_statement(&ask, &reply);
    assert_eq!(statement["credential"]["id"], id);
    approve_shared_flow(rig, &reply, &bytes).await;
}

fn exact_flow_use_params(ask: &Value, id: &str) -> Value {
    let mut params = shared_flow_release_params(ask);
    params.as_object_mut().unwrap().remove("provider");
    params["credential"] = json!(id);
    params
}

#[tokio::test]
async fn secret_use_credential_samples_release_only_the_granted_entry() {
    use credentials_core::record::CredentialKind;
    let (rig, _) = setup(true, true, confirmed()).await;
    bind_shared_flow_route(&rig).await;
    let row = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    let record = |bytes: &str| {
        VaultRecord::new_static(CredentialKind::ApiKey, "fixture", bytes.as_bytes().to_vec(), None)
    };
    let other_key = "other-fixture-api-key";
    rig.store.create(SHARED_BOUND_ID, &record(STATIC_KEY)).unwrap();
    rig.store.create(row.default_id, &record(other_key)).unwrap();
    let (ask, _) = shared_flow_requests();
    approve_exact_flow_credential(&rig, &ask, SHARED_BOUND_ID).await;

    let wrong = exact_flow_use_params(&ask, row.default_id);
    let ungranted = rig.route(SHARED_FLOW_CHANNEL, "secret.use", wrong.clone()).await;
    assert!(result(&ungranted) == permanent("not_found"), "an ungranted id must not release a key from the same provider");

    let mut other_flow = ask.clone();
    other_flow["flow"]["install_id"] = json!("install-B");
    approve_exact_flow_credential(&rig, &other_flow, row.default_id).await;
    let foreign_grant = rig.route(SHARED_FLOW_CHANNEL, "secret.use", wrong.clone()).await;
    assert!(result(&foreign_grant) == permanent("not_found"), "another install's grant must not release a key");
    let other_params = exact_flow_use_params(&other_flow, row.default_id);
    let other_release = rig.route(SHARED_FLOW_CHANNEL, "secret.use", other_params).await;
    assert!(sc_unb64(result(&other_release)["key_b64url"].as_str().unwrap()) == other_key.as_bytes());

    let mut params = exact_flow_use_params(&ask, SHARED_BOUND_ID);
    params["target"]["query"] = json!("limit=1");
    let released = rig.route(SHARED_FLOW_CHANNEL, "secret.use", params.clone()).await;
    let reply = result(&released);
    assert_eq!(reply["status"], "released");
    assert_eq!(reply["kind"], "agent_api_key");
    assert_eq!(reply["location"], "authorization_bearer");
    assert!(sc_unb64(reply["key_b64url"].as_str().unwrap()) == STATIC_KEY.as_bytes());
    let mut sample = record_sample(&params, &released);
    sample["body"]["result"]["key_b64url"] = json!("<key_b64url>");

    rig.store
        .overwrite_unconditional_audited(
            SHARED_BOUND_ID, &record("replacement-fixture-key"), AuditCtx::admin(AuditOp::Overwrite),
        )
        .unwrap();
    let kept = rig.route(SHARED_FLOW_CHANNEL, "secret.use", params.clone()).await;
    assert!(sc_unb64(result(&kept)["key_b64url"].as_str().unwrap()) == b"replacement-fixture-key");
    // Only another key under the same id ends the permission.
    rig.store.remove_audited(SHARED_BOUND_ID, AuditCtx::admin(AuditOp::Remove)).unwrap();
    rig.store.create(SHARED_BOUND_ID, &record(STATIC_KEY)).unwrap();
    let replaced = rig.route(SHARED_FLOW_CHANNEL, "secret.use", params.clone()).await;
    assert!(result(&replaced) == permanent("credential_replaced"));

    pin_sample(EXACT_FLOW_SAMPLES, "api-key.json", json!({
        "method": "secret.use",
        "cases": {
            "released": sample,
            "not_found": record_sample(&wrong, &foreign_grant),
            "credential_replaced": record_sample(&params, &replaced),
        }
    }));
}

#[tokio::test]
async fn secret_use_credential_samples_check_selector_and_target_grammar() {
    let (rig, _) = setup(true, true, confirmed()).await;
    bind_shared_flow_route(&rig).await;
    let (ask, _) = shared_flow_requests();
    let params = exact_flow_use_params(&ask, SHARED_BOUND_ID);
    let mut none = params.clone();
    none.as_object_mut().unwrap().remove("credential");
    let no_selector = rig.route(SHARED_FLOW_CHANNEL, "secret.use", none.clone()).await;
    assert_eq!(result(&no_selector), permanent("invalid_request"));

    let mut both = params.clone();
    both["provider"] = json!("openai");
    let two_selectors = rig.route(SHARED_FLOW_CHANNEL, "secret.use", both.clone()).await;
    assert_eq!(result(&two_selectors), permanent("invalid_request"));
    let mut name_and_credential = params.clone();
    name_and_credential["name"] = Value::Null;
    let mut all = both.clone();
    all["name"] = json!("key");
    for malformed in [name_and_credential, all] {
        let frame = rig.route(SHARED_FLOW_CHANNEL, "secret.use", malformed).await;
        assert_eq!(result(&frame), permanent("invalid_request"));
    }

    let mut invalid_id = params.clone();
    invalid_id["credential"] = Value::Null;
    let mut no_method = params.clone();
    no_method.as_object_mut().unwrap().remove("method");
    let mut login = no_method.clone();
    let host = ask["target"]["host"].as_str().unwrap();
    login["target"] = json!({"origin":format!("https://{host}")});
    let mut invalid_query = params;
    invalid_query["target"]["query"] = json!("?limit=1");
    for malformed in [invalid_id, no_method, login, invalid_query] {
        let frame = rig.route(SHARED_FLOW_CHANNEL, "secret.use", malformed).await;
        transport(&frame, "invalid_params");
    }

    pin_sample(EXACT_FLOW_SAMPLES, "grammar.json", json!({
        "method": "secret.use",
        "cases": {
            "no_selector": record_sample(&none, &no_selector),
            "two_selectors": record_sample(&both, &two_selectors),
        }
    }));
}

#[tokio::test]
async fn secret_use_credential_samples_release_a_token_with_its_exact_query_scope() {
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    let (rig, _) = setup(true, true, confirmed()).await;
    bind_shared_flow_route(&rig).await;
    let row = PROVIDER_CATALOG.token_key_provider("appstoreconnect").unwrap();
    let signer = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let pem = signer.to_pkcs8_pem(LineEnding::LF).unwrap();
    let created = route(&rig, "key.create", json!({"provider":row.key,"fields":{
        "issuer_id":"00000000-0000-0000-0000-000000000001", "key_id":"FIXTURE001", "private_key":pem.as_str(),
    }})).await;
    assert_eq!(result(&created)["id"], row.default_id);
    let mut ask = secret_golden("request_flow_approval.request.api_key");
    ask["target"] = json!({"scheme":"https","host":row.hosts[0],"path":"/apps"});
    approve_exact_flow_credential(&rig, &ask, row.default_id).await;
    let mut params = exact_flow_use_params(&ask, row.default_id);
    params["target"]["query"] = json!("sort=%2F&limit=1");

    let released = rig.route(SHARED_FLOW_CHANNEL, "secret.use", params.clone()).await;
    let reply = result(&released);
    assert_eq!(reply["status"], "released");
    assert_eq!(reply["kind"], "agent_api_key");
    assert_eq!(reply["location"], "authorization_bearer");
    let jwt = sc_unb64(reply["key_b64url"].as_str().unwrap());
    let (signed, sig) = std::str::from_utf8(&jwt).unwrap().rsplit_once('.').unwrap();
    let public = signer.verifying_key().to_encoded_point(false);
    assert!(ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_FIXED, public.as_bytes(),
    ).verify(signed.as_bytes(), &sc_unb64(sig)).is_ok());
    let claims: Value = serde_json::from_slice(&sc_unb64(signed.split_once('.').unwrap().1)).unwrap();
    assert!(claims["scope"] == json!(["GET /apps?sort=%2F&limit=1"]));

    let mut sample = record_sample(&params, &released);
    sample["body"]["result"]["key_b64url"] = json!("<jwt_b64url>");
    sample["jwt_scope"] = claims["scope"].clone();
    pin_sample(EXACT_FLOW_SAMPLES, "token-key.json", json!({
        "method": "secret.use",
        "cases": {"released": sample},
    }));
}

#[test]
fn secret_use_credential_sample_checksums_match_the_published_files() {
    let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
        .join("tests/fixtures")
        .join(EXACT_FLOW_SAMPLES);
    let expected = ["README.md", "api-key.json", "grammar.json", "token-key.json"]
        .into_iter()
        .map(|file| {
            let bytes = std::fs::read(dir.join(file)).unwrap();
            format!("{}  {file}\n", sc_sha256_hex(&bytes))
        })
        .collect::<String>();
    assert_eq!(std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), expected);
}

async fn deposit_shared_flow_key(rig: &Rig, keys: &(String, Vec<u8>), bind: bool) -> (Value, Frame) {
    let (mut params, id, key, now) = if bind {
        let mut params = outer(FIRST_DEPOSIT, "openai");
        params["connect_ref"] = json!(CARD);
        params["label"] = json!("work");
        (params, SHARED_BOUND_ID, STATIC_KEY, NOW + 1)
    } else {
        (
            outer("01ARZ3NDEKTSV4RRFFQ69G5FAX", "openai"),
            "apikey:openai",
            "other-fixture-api-key",
            NOW + 2,
        )
    };
    let plaintext = serde_json::to_vec(&json!({"key":key})).unwrap();
    params = sealed(keys, params, &plaintext, INFO);
    let deposit = paired_phone(rig, KEY_OP, &params, now).await;
    assert_eq!(result(&deposit)["id"], id);
    (params, deposit)
}

#[tokio::test]
async fn key_deposit_v1_known_answer_vectors() {
    use credentials_core::record::CredentialKind;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};

    let (rig, _) = setup(true, true, confirmed()).await;
    let vault_sk = [29; 32];
    let vault_pem = kem::pem_from_scalar(&vault_sk);
    rig.store
        .create(
            agent_secret::DEPOSIT_KEY_ID,
            &VaultRecord::new_static(
                CredentialKind::KemKey,
                "fixture",
                vault_pem.as_bytes().to_vec(),
                None,
            ),
        )
        .unwrap();
    let (phone_pem, vault_pk) = register(&rig).await;
    let (phone_pk, _) = kem::public_half(&phone_pem).unwrap();
    assert_eq!(kem::public_half(&vault_pem).unwrap().0, vault_pk);

    let (first, second) = shared_flow_requests();
    for ask in [first, second] {
        let reply = request_shared_flow(&rig, &ask);
        let (bytes, _) = shared_flow_statement(&ask, &reply);
        approve_shared_flow(&rig, &reply, &bytes).await;
    }

    let p8 = p256::SecretKey::from_slice(&[42; 32])
        .unwrap()
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap();
    let appstoreconnect = outer("01ARZ3NDEKTSV4RRFFQ69G5FAX", "appstoreconnect");
    let mut openai = outer(FIRST_DEPOSIT, "openai");
    openai["label"] = json!("work");
    openai["connect_ref"] = json!(CARD);
    let cases = [
        (
            "appstoreconnect.json",
            appstoreconnect,
            json!({
                "issuer_id": "00000000-0000-0000-0000-000000000001",
                "key_id": "FIXTURE001",
                "private_key": p8.as_str(),
            }),
            [45; 32],
            "tokenkey:appstoreconnect",
        ),
        (
            "openai.json",
            openai,
            json!({"key":" \tknown-answer-example-key\n "}),
            [46; 32],
            SHARED_BOUND_ID,
        ),
    ];
    let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/vectors/key-deposit-v1");
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    let pin = |name, bytes: &[u8]| {
        let path = dir.join(name);
        if emit {
            std::fs::write(&path, bytes).unwrap();
        }
        assert_eq!(std::fs::read(path).unwrap(), bytes, "{name} drifted");
    };
    let byte_forms = |bytes: &[u8]| {
        json!({"hex": sc_hex(bytes), "utf8": std::str::from_utf8(bytes).unwrap()})
    };
    let mut sums = String::new();
    for (index, (name, mut params, fields, ikm_e, id)) in cases.into_iter().enumerate() {
        let aad = sender_aad(&params);
        let plaintext = serde_json::to_vec(&fields).unwrap();
        let (enc, ct) = kem::seal_auth_with_ephemeral_ikm(
            &phone_pem,
            &vault_pk,
            &plaintext,
            INFO,
            aad.as_bytes(),
            ikm_e,
        )
        .unwrap();
        assert_eq!(
            kem::open_auth(&vault_pem, &phone_pk, &enc, &ct, INFO, aad.as_bytes()).unwrap(),
            plaintext,
        );
        params["enc_b64url"] = json!(sc_b64(&enc));
        params["ciphertext_b64url"] = json!(sc_b64(&ct));
        let request = json!({"method": KEY_OP, "params": params});
        let frame = paired_phone(
            &rig,
            request["method"].as_str().unwrap(),
            &request["params"],
            NOW + 1 + index as i64,
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Response);
        let mut reply: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(reply["result"]["id"], id, "{name}: key.deposit reply {reply}");
        let incarnation = reply["result"]["incarnation"].as_str().unwrap();
        assert_eq!(sc_hex(&sc_unhex(incarnation)), incarnation);
        assert_eq!(incarnation.len(), 32);
        assert_eq!(rig.store.credential_incarnation(id).unwrap(), incarnation);
        if id == SHARED_BOUND_ID {
            let stored = rig.store.get(id).unwrap();
            assert!(
                stored.payload.expose() == b"known-answer-example-key",
                "{name}: stored key must not include surrounding whitespace"
            );
        }
        if let Some(reference) = request["params"]["connect_ref"].as_str() {
            let bound: i64 = db(&rig)
                .query_row(
                    "SELECT count(*) FROM flow_entry_grants WHERE provider = 'openai' \
                     AND connect_ref = ?1 AND credential_id = ?2 AND incarnation = ?3",
                    rusqlite::params![reference, id, incarnation],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(bound, 2);
        }
        // The vault assigns a fresh incarnation to each created credential.
        reply["result"]["incarnation"] = json!("<incarnation>");
        let mut sample = json!({
            "hpke": {
                "mode": 2, "kem_id": 32, "kdf_id": 1, "aead_id": 3,
                "info": byte_forms(INFO), "ikm_e_hex": sc_hex(&ikm_e),
                "phone": {"sk_hex": sc_hex(&PHONE_DEPOSIT_SK), "pk_hex": sc_hex(&phone_pk)},
                "vault": {"sk_hex": sc_hex(&vault_sk), "pk_hex": sc_hex(&vault_pk)},
            },
            "aad": byte_forms(aad.as_bytes()),
            "plaintext": byte_forms(&plaintext),
            "request": request,
            "reply": {"frame": "Response", "body": reply},
        });
        sample.sort_all_objects();
        let bytes = serde_json::to_string_pretty(&sample).unwrap() + "\n";
        sums.push_str(&format!("{}  {name}\n", sc_sha256_hex(bytes.as_bytes())));
        pin(name, bytes.as_bytes());
    }
    pin("SHA256SUMS", sums.as_bytes());
}

async fn prepare_shared_flow_with_two_entries(rig: &Rig) -> (Value, [Value; 2], String) {
    bind_shared_flow_route(rig).await;
    let keys = register(rig).await;
    let (first, second) = shared_flow_requests();
    let reply = request_shared_flow(rig, &first);
    let (bytes, statement) = shared_flow_statement(&first, &reply);
    assert_connect_statement(&statement, &first);
    approve_shared_flow(rig, &reply, &bytes).await;
    let (params, bound) = deposit_shared_flow_key(rig, &keys, true).await;
    let incarnation = result(&bound)["incarnation"].as_str().unwrap().to_owned();
    let (other_params, other) = deposit_shared_flow_key(rig, &keys, false).await;
    let deposits = [record_sample(&params, &bound), record_sample(&other_params, &other)];
    (second, deposits, incarnation)
}

fn shared_approval_sample(ask: &Value, mut reply: Value, mut statement: Value) -> Value {
    reply["request_id"] = json!("<request_id>");
    reply["statement_b64url"] = json!("<statement_b64url>");
    statement["request_id"] = json!("<request_id>");
    json!({"params":ask,"result":reply,"statement":statement})
}

#[tokio::test]
async fn connect_flow_pending_grant_conflict_sample() {
    let (rig, _) = setup(true, true, confirmed()).await;
    let default_id = PROVIDER_CATALOG.api_key_provider("openai").unwrap().default_id;
    for (id, material) in [(default_id, b"fixture one"), (SHARED_BOUND_ID, b"fixture two")] {
        rig.store.create(id, &VaultRecord::new_static(
            credentials_core::record::CredentialKind::ApiKey, "fixture", material.to_vec(), None,
        )).unwrap();
    }
    let (mut first, _) = shared_flow_requests();
    let fields = first.as_object_mut().unwrap();
    fields.remove("connect_ref");
    fields.remove("provider");
    first["credential"] = json!(default_id);
    let mut second = first.clone();
    second["credential"] = json!(SHARED_BOUND_ID);

    let reply = request_shared_flow(&rig, &first);
    let (_, mut statement) = shared_flow_statement(&first, &reply);
    assert_eq!(statement["credential"]["id"], default_id);
    statement["credential"]["incarnation"] = json!("<incarnation>");
    let refused = request_shared_flow(&rig, &second);
    assert_eq!(refused, permanent("grant_conflict"));
    assert_eq!(table_count(&db(&rig), "flow_entry_requests"), 1);
    assert_eq!(table_count(&db(&rig), "flow_entry_grants"), 0);

    pin_sample("connect-flow-v1.3", "pending-grant-conflict.json", json!({
        "secret.request_flow_approval": {
            "first":shared_approval_sample(&first, reply, statement),
            "second":{"params":second,"result":refused},
        }
    }));
}

#[tokio::test]
async fn connect_flow_statement_adds_only_the_fleet_tag_and_mode() {
    let (rig, _) = setup(true, true, confirmed()).await;
    let (ask, _) = shared_flow_requests();
    let reply = request_shared_flow(&rig, &ask);
    let (forwarded_bytes, mut forwarded) = shared_flow_statement(&ask, &reply);
    assert_connect_statement(&forwarded, &ask);
    assert!(forwarded.get("mode").is_none());
    assert_eq!(serde_json::to_vec(&forwarded).unwrap(), forwarded_bytes);

    db(&rig).execute_batch(
        "BEGIN; UPDATE secret_permission_state SET mode='fleet';
         UPDATE flow_entry_requests SET consumed=1; COMMIT;",
    ).unwrap();
    let fresh = request_shared_flow(&rig, &ask);
    let (fleet_bytes, fleet) = shared_flow_statement(&ask, &fresh);
    assert_ne!(fresh["request_id"], reply["request_id"]);
    assert_eq!(credentials_core::agent_secret::use_statement_mode(&fleet), None);
    forwarded["request_id"] = fresh["request_id"].clone();
    forwarded["v"] = json!("ck-secret-flow-connect-statement/v2");
    forwarded["mode"] = json!("fleet");
    forwarded.sort_all_objects();
    assert_eq!(fleet_bytes, serde_json::to_vec(&forwarded).unwrap());
}

#[tokio::test]
async fn connect_flow_shared_ref_requested_before_deposit_releases_both() {
    let (rig, _) = setup(true, true, confirmed()).await;
    bind_shared_flow_route(&rig).await;
    let keys = register(&rig).await;
    let (first, second) = shared_flow_requests();
    let mut flows = Vec::new();
    for ask in [first, second] {
        let reply = request_shared_flow(&rig, &ask);
        let (bytes, statement) = shared_flow_statement(&ask, &reply);
        assert_connect_statement(&statement, &ask);
        approve_shared_flow(&rig, &reply, &bytes).await;
        let params = shared_flow_release_params(&ask);
        let unbound = result(&rig.route(SHARED_FLOW_CHANNEL, "secret.use", params).await);
        assert_eq!(unbound, permanent("needs_connect"));
        let approval = shared_approval_sample(&ask, reply, statement);
        flows.push((ask, approval, unbound));
    }

    let (params, deposit) = deposit_shared_flow_key(&rig, &keys, true).await;
    let mut samples = Vec::new();
    for (ask, approval, unbound) in flows {
        samples.push(json!({
            "secret.request_flow_approval":approval,
            "secret.use":{"unbound":unbound,"released":release_shared_flow_sample(&rig, &ask).await},
        }));
    }
    pin_sample(
        "connect-flow-v1.1",
        "before-deposit.json",
        json!({"flows":samples,"phone_deposit":record_sample(&params, &deposit)}),
    );
}

#[tokio::test]
async fn connect_flow_shared_ref_live_binding_pins_later_request() {
    let (rig, _) = setup(true, true, confirmed()).await;
    let (ask, deposits, incarnation) = prepare_shared_flow_with_two_entries(&rig).await;

    let reply = request_shared_flow(&rig, &ask);
    let (bytes, mut statement) = shared_flow_statement(&ask, &reply);
    assert_eq!(statement["v"], "ck-secret-flow-credential-statement/v1");
    assert!(statement.get("connect").is_none());
    assert_eq!(
        statement["credential"],
        json!({"id":SHARED_BOUND_ID,"incarnation":incarnation,"name":ask["name"]})
    );
    approve_shared_flow(&rig, &reply, &bytes).await;
    let released = release_shared_flow_sample(&rig, &ask).await;
    statement["credential"]["incarnation"] = json!("<incarnation>");
    pin_sample(
        "connect-flow-v1.1",
        "live-binding.json",
        json!({
            "phone_deposits":deposits,
            "secret.request_flow_approval":shared_approval_sample(&ask, reply, statement),
            "secret.use":released,
        }),
    );
}

#[test]
fn connect_flow_published_replaced_binding_requires_entry_choice() {
    let sample: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module/tests/fixtures/connect-flow-v1.1/replaced-binding.json"
    ))).unwrap();
    assert_eq!(
        sample["secret.request_flow_approval"]["result"],
        json!({"error":{"code":"entry_choice_required","class":"permanent","candidates":[
            {"id":"apikey:openai","label":null}, {"id":SHARED_BOUND_ID,"label":"work"}
        ]}})
    );
}

const ROTATED_KEY: &[u8] = b"replacement-fixture-api-key";

async fn carry_admin_replace(rig: &Rig) -> Frame {
    use credentials_core::admin_auth::{AdminMacKey, TranscriptParts};
    use credentials_core::admin_ops::{AdminAuditOp, StoreMode, ADMIN_OP_SCHEMA_V1};
    use credentials_core::record::CredentialKind;

    let challenge = result(&rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, "admin.challenge", json!({})).await);
    let op = AdminOpBody::Store {
     this_computer_only: None,
     items: None,
     v: ADMIN_OP_SCHEMA_V1,
     id: SHARED_BOUND_ID.into(),
     record: Box::new(VaultRecord::new_static(CredentialKind::ApiKey, "fixture", ROTATED_KEY.to_vec(), None)),
     mode: StoreMode::ReplaceUnconditional,
     audit_op: AdminAuditOp::Overwrite,
    }.to_bytes().unwrap();
    let key = MasterKey::from_bytes([FIXTURE_SEED; MASTER_KEY_LEN]);
    let nonce = sc_unhex(challenge["nonce_hex"].as_str().unwrap()).try_into().unwrap();
    let vault_id = sc_unhex(challenge["vault_id_hex"].as_str().unwrap()).try_into().unwrap();
    let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
        vault_id: &vault_id, key_id: key.key_id(), nonce: &nonce, op_body: &op,
    });
    rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, "admin.op", json!({
        "op_body": String::from_utf8(op).unwrap(), "tag_hex": sc_hex(&tag),
    })).await
}

fn carry_summaries(stand: &StandIn) -> Vec<String> {
    stand.requests.lock().unwrap().iter().map(|request| {
        serde_json::to_value(request).unwrap()["summary"].as_str().unwrap().to_owned()
    }).collect()
}

#[tokio::test]
async fn flow_pin_carry_admin_replacement_resolves_to_new_key_without_a_prompt() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    let (ask, _, incarnation) = prepare_shared_flow_with_two_entries(&rig).await;
    stand.requests.lock().unwrap().clear();
    let replaced = carry_admin_replace(&rig).await;
    let replacement = result(&replaced);
    assert_eq!(replacement, json!({"stored":true,"automations_kept":1}));
    assert!(carry_summaries(&stand).is_empty());

    let reply = request_shared_flow(&rig, &ask);
    let (_, statement) = shared_flow_statement(&ask, &reply);
    assert_eq!(statement["credential"], json!({"id":SHARED_BOUND_ID,"incarnation":incarnation,"name":ask["name"]}));
    // The original automation releases the new bytes without a fresh approval.
    let (first, _) = shared_flow_requests();
    let release_params = shared_flow_release_params(&first);
    let released = result(&rig.route(SHARED_FLOW_CHANNEL, "secret.use", release_params).await);
    assert_eq!(released["status"], "released");
    assert!(sc_unb64(released["key_b64url"].as_str().unwrap()) == ROTATED_KEY);
    pin_sample("key-replace-kept-v1", "admin-replacement.json", json!({
        "admin.op":{"id":SHARED_BOUND_ID,"mode":"replace_unconditional","result":replacement},
    }));
}

/// Accept a signed permission on the shared key for `install`, as if its record had passed the
/// guard. Returns the request that the person said yes to.
fn accept_fleet_permission(rig: &Rig, install: &str) -> SecretFlowApproval {
    use credentials_core::fleet_record_guard::{FleetRecordGuard, SecretPreparation};
    let provider = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    let target = UseTarget::ApiKey {
        scheme: "https".into(), host: provider.hosts[0].into(), port: 443, path: "/apps".into(), query: None,
    };
    let call = batch_flow_call("key", "daily-fetch", install, target);
    FleetRecordGuard::new("deadbeef100000000000000000000000".into())
        .prepare_flow_install_grant(&rig.store, NOW, SecretPreparation::FlowCredential {
            call: &call, credential_id: SHARED_BOUND_ID, provider: provider.key,
        })
        .unwrap();
    db(rig).execute_batch(
        "BEGIN;
         INSERT INTO fleet_accepted_grants (grant_id, record_digest, issuer, fleet_id, computers,
             issued_at_ms, deliver_until_ms, replaces, accepted_at_ms)
           SELECT record_id, record_digest, 'claustrum', json_extract(CAST(record AS TEXT), '$.fleet_id'),
             json_extract(CAST(record AS TEXT), '$.computers'), 1, 2, '[]', 1
           FROM secret_prepared_records WHERE active = 1;
         INSERT INTO fleet_grant_rows (grant_id, row_key, holder, subject, resource, actions)
           SELECT record_id, 'flow:' || flow_install_id, json_extract(CAST(payload AS TEXT), '$.rows[0].holder'),
             json_extract(CAST(payload AS TEXT), '$.rows[0].subject'), 'null',
             (SELECT json_group_array(json_set(value, '$.checked', json('true')))
              FROM json_each(CAST(payload AS TEXT), '$.rows[0].actions'))
           FROM secret_prepared_records WHERE active = 1;
         INSERT INTO fleet_secret_grant_use (grant_id, row_key, destination, methods, incarnation,
             credential_id, entry_fingerprint, entry_replaced, binding_name, resolved_provider)
           SELECT record_id, 'flow:' || flow_install_id, destination, '[\"GET\"]', incarnation,
             credential_id, entry_fingerprint, 0, binding_name, resolved_provider
           FROM secret_prepared_records WHERE active = 1;
         UPDATE secret_prepared_records SET active = 0;
         COMMIT;",
    ).unwrap();
    call
}

#[tokio::test]
async fn flow_pin_carry_keeps_signed_permissions_without_presence_on_a_fleet_vault() {
    let no_presence = refused(subc_protocol::error_codes::OPERATOR_PRESENCE_UNAVAILABLE, json!({"reason":"no_presence"}));
    let (rig, stand) = setup(true, true, no_presence).await;
        rig.store.create(SHARED_BOUND_ID, &VaultRecord::new_static(
            credentials_core::record::CredentialKind::ApiKey, "fixture", b"fixture one".to_vec(), None,
        )).unwrap();
        credentials_core::test_support::secret_page::switched(&rig.store, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true);
        let calls = ["install-A", "install-B"].map(|install| accept_fleet_permission(&rig, install));
        let status = |call: &SecretFlowApproval| {
            let flow = &call.flow;
            let status = rig.store.flow_install_status(&flow.install_id, flow.version, &flow.code_hash, || NOW).unwrap();
            status["items"][0]["state"].clone()
        };
        for call in &calls {
            assert_eq!(status(call), "granted");
        }
        assert_eq!(result(&carry_admin_replace(&rig).await), json!({"stored":true,"automations_kept":2}));
        assert!(carry_summaries(&stand).is_empty());
        for call in &calls {
            assert_eq!(status(call), "granted");
        }
}

#[test]
fn flow_pin_carry_published_admin_replies_remain_readable() {
    let read = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
    let kept = read(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module/tests/fixtures/connect-flow-v1.2/confirmed-replacement.json")));
    let waiting = read(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module/tests/fixtures/connect-flow-v1.2/unavailable-replacement.json")));
    assert_eq!(kept["admin.op"]["result"], json!({"stored":true,"automations_kept":1}));
    assert_eq!(waiting["admin.op"]["result"], json!({"stored":true,"automations_waiting":1}));
}

#[tokio::test]
async fn flow_pin_carry_no_prompt_without_live_pins() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    let keys = register(&rig).await;
    // The ref is bound, but no flow has approved a grant for it yet.
    deposit_shared_flow_key(&rig, &keys, true).await;
    assert_eq!(result(&carry_admin_replace(&rig).await), json!({"stored":true}));
    assert!(stand.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn flow_pin_carry_uses_the_mandatory_confirmation_once() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    prepare_shared_flow_with_two_entries(&rig).await;
    rig.store.retire_and_revoke_all_audited(SHARED_BOUND_ID, AuditCtx::admin(AuditOp::Invalidate)).unwrap();
    use credentials_core::settings::{SafetySettings, TerminalWidening};
    rig.store.record_safety_raises(SafetySettings { terminal_widening: TerminalWidening::Approve, ..Default::default() }).unwrap();
    stand.requests.lock().unwrap().clear();
    stand.set_reply(Ok(refused(subc_protocol::error_codes::OPERATOR_DECLINED, json!({"reason":"person"}))));
    transport(&carry_admin_replace(&rig).await, "admin_refused");
    assert_eq!(rig.store.meta(SHARED_BOUND_ID).unwrap().state.as_str(), "retired");
    assert_eq!(carry_summaries(&stand), ["Revive apikey:openai:work; keep 1 automation using the new key"]);
    stand.requests.lock().unwrap().clear();
    stand.set_reply(Ok(confirmed()));
    assert_eq!(result(&carry_admin_replace(&rig).await), json!({"stored":true,"automations_kept":1}));
    assert_eq!(carry_summaries(&stand), ["Revive apikey:openai:work; keep 1 automation using the new key"]);
}

#[tokio::test]
async fn flow_pin_carry_delete_then_create_frees_the_reference_but_moves_no_grant() {
    let (rig, _) = setup(true, true, confirmed()).await;
    let (ask, _, old_incarnation) = prepare_shared_flow_with_two_entries(&rig).await;
    rig.store.remove_audited(SHARED_BOUND_ID, AuditCtx::admin(AuditOp::Remove)).unwrap();
    rig.store.create_login_key_with_connect_ref(
        PROVIDER_CATALOG, SHARED_BOUND_ID,
        &VaultRecord::new_static(credentials_core::record::CredentialKind::ApiKey, "fixture", ROTATED_KEY.to_vec(), None),
        CARD, "fixture", None, credentials_core::admin_approval::ApprovalGuard::EXEMPT,
    ).unwrap();
    let new_incarnation = rig.store.credential_incarnation(SHARED_BOUND_ID).unwrap();
    assert_ne!(old_incarnation, new_incarnation);
    // The new key takes the reference, so a new request offers it, but only with a new approval.
    let reply = request_shared_flow(&rig, &ask);
    let (_, statement) = shared_flow_statement(&ask, &reply);
    assert_eq!(statement["credential"]["incarnation"], new_incarnation);
    let approved: Vec<String> = db(&rig).prepare("SELECT incarnation FROM flow_entry_grants").unwrap()
        .query_map([], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(approved, [old_incarnation]);
    let earlier = shared_flow_release_params(&shared_flow_requests().0);
    let refused = result(&rig.route(SHARED_FLOW_CHANNEL, "secret.use", earlier).await);
    assert!(refused.get("status").is_none(), "{refused}");
}

#[tokio::test]
async fn flow_pin_carry_desktop_token_key_moves_the_incarnation() {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    let (rig, stand) = setup(true, true, confirmed()).await;
    bind_shared_flow_route(&rig).await;
    let mut ask = shared_flow_requests().0;
    let provider = PROVIDER_CATALOG.token_key_provider("appstoreconnect").unwrap();
    ask["provider"] = json!(provider.key);
    ask["target"]["host"] = json!(provider.hosts[0]);
    let request = request_shared_flow(&rig, &ask);
    let (bytes, _) = shared_flow_statement(&ask, &request);
    approve_shared_flow(&rig, &request, &bytes).await;
    let params = shared_flow_release_params(&ask);
    let unbound = result(&rig.route(SHARED_FLOW_CHANNEL, "secret.use", params.clone()).await);
    assert_eq!(unbound, permanent("needs_connect"));
    let key = p256::SecretKey::from_slice(&[21; 32]).unwrap();
    let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
    let fields = |key_id| {
        json!({"issuer_id":"00000000-0000-0000-0000-000000000001", "key_id":key_id, "private_key":pem.as_str()})
    };
    let initial = result(&route(&rig, "key.create", json!({"provider":provider.key,"fields":fields("FIXTURE001"),"connect_ref":CARD})).await);
    assert_eq!(initial["id"], provider.default_id);
    assert!(rig.store.meta(provider.default_id).unwrap().categories.is_empty());
    let released = result(&rig.route(SHARED_FLOW_CHANNEL, "secret.use", params).await);
    assert_eq!(released["status"], "released");
    assert_eq!(released["location"], "authorization_bearer");
    let jwt = sc_unb64(released["key_b64url"].as_str().unwrap());
    let (signed, sig) = std::str::from_utf8(&jwt).unwrap().rsplit_once('.').unwrap();
    assert!(ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_FIXED,
        key.public_key().to_encoded_point(false).as_bytes(),
    ).verify(signed.as_bytes(), &sc_unb64(sig)).is_ok());
    let claims: Value = serde_json::from_slice(&sc_unb64(signed.split_once('.').unwrap().1)).unwrap();
    assert!(claims["scope"] == json!(["GET /apps"]));

    stand.requests.lock().unwrap().clear();
    let replacement = result(&route(&rig, "key.create", json!({"provider":provider.key,"fields":fields("FIXTURE002"),"replace":true})).await);
    assert_eq!(replacement["automations_kept"], 1);
    let incarnation = replacement["incarnation"].as_str().unwrap();
    assert_ne!(initial["incarnation"], incarnation);
    let stored: (String, String) = db(&rig).query_row(
        "SELECT b.incarnation, g.incarnation FROM flow_connect_bindings b JOIN flow_entry_grants g USING (provider, connect_ref)",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(stored, (incarnation.to_owned(), incarnation.to_owned()));
    assert!(carry_summaries(&stand).is_empty());
}

#[tokio::test]
async fn phone_key_deposit_samples_cover_preflight_envelope_fields_and_replay() {
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    let (rig, _) = setup(true, true, confirmed()).await;
    let conn = db(&rig);
    let mut cases = serde_json::Map::new();
    let baseline = outer(FIRST_DEPOSIT, "appstoreconnect");
    let preflight_counts = deposit_counts(&conn);

    for (name, provider, wanted) in [
        ("unknown_provider", "missing-provider", "unknown_provider"),
        ("sign_in_only", "cursor", "wrong_provider_mode"),
        (
            "needs_account_id",
            "cloudflare-workers-ai",
            "account_id_required",
        ),
    ] {
        let params = outer(FIRST_DEPOSIT, provider);
        let frame = phone(&rig, KEY_OP, &params, None, NOW).await;
        assert_eq!(result(&frame), permanent(wanted));
        cases.insert(name.to_owned(), record_sample(&params, &frame));
    }
    for (name, field, value) in [
        ("null_label", "label", Value::Null),
        ("null_connect_ref", "connect_ref", Value::Null),
        ("quote_in_label", "label", json!("a\"b")),
        ("backslash_in_label", "label", json!("a\\b")),
        ("non_ascii_label", "label", json!("é")),
        ("unknown_field", "extra", json!(false)),
    ] {
        let mut params = baseline.clone();
        params[field] = value;
        let frame = phone(&rig, KEY_OP, &params, None, NOW).await;
        transport(&frame, "invalid_params");
        cases.insert(name.to_owned(), record_sample(&params, &frame));
    }
    let mut too_big = outer(FIRST_DEPOSIT, "missing-provider");
    let max = crate::secret_phone::MAX_DEPOSIT_CIPHERTEXT;
    too_big["ciphertext_b64url"] = json!(sc_b64(&vec![0; max]));
    let boundary = phone(&rig, KEY_OP, &too_big, None, NOW).await;
    assert_eq!(result(&boundary), permanent("unknown_provider"));
    too_big["ciphertext_b64url"] = json!(sc_b64(&vec![0; max + 1]));
    let oversize = phone(&rig, KEY_OP, &too_big, None, NOW).await;
    assert_eq!(
        result(&oversize),
        agent_secret::SecretError::LimitExceeded.body()
    );
    cases.insert(
        "limit_exceeded".to_owned(),
        record_sample(&too_big, &oversize),
    );
    assert_eq!(table_count(&conn, "secret_phone_observations"), 0);

    for (name, lookup, error) in [
        (
            "pairing_unavailable",
            None,
            agent_secret::SecretError::PairingUnavailable,
        ),
        (
            "no_pairing",
            Some(json!({"devices":[]})),
            agent_secret::SecretError::PhoneNotRegistered,
        ),
        (
            "unregistered",
            Some(paired_devices()),
            agent_secret::SecretError::PhoneNotRegistered,
        ),
    ] {
        let frame = phone(&rig, KEY_OP, &baseline, lookup, NOW).await;
        assert_eq!(result(&frame), error.body());
        cases.insert(name.to_owned(), record_sample(&baseline, &frame));
    }
    assert_eq!(deposit_counts(&conn), preflight_counts);
    rig.set_home(Some(HOME_MEMBER));
    let role = paired_phone(&rig, KEY_OP, &baseline, NOW + 1).await;
    assert_eq!(
        result(&role),
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME_MEMBER}})
    );
    assert_eq!(
        conn.query_row(
            "SELECT observed_at_ms FROM secret_phone_observations WHERE fingerprint=?1",
            [PHONE_FP],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        NOW
    );
    cases.insert("remote_role".to_owned(), record_sample(&baseline, &role));
    rig.set_home(None);

    let keys = register(&rig).await;
    let pem = p256::ecdsa::SigningKey::from_slice(&[42; 32])
        .unwrap()
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap();
    let fields = json!({"issuer_id":"00000000-0000-0000-0000-000000000001", "key_id":"FIXTURE001", "private_key":pem.as_str()});
    let valid = sealed(
        &keys,
        baseline.clone(),
        &serde_json::to_vec(&fields).unwrap(),
        INFO,
    );
    let mut cases_before_create = Vec::new();
    for (name, field, value) in [
        ("edited_label", "label", json!("new-label")),
        ("edited_connect_ref", "connect_ref", json!(CARD)),
        ("edited_provider", "provider", json!("openai")),
        ("wrong_member", "member_id", json!(HOME_MEMBER)),
    ] {
        let mut params = valid.clone();
        params[field] = value;
        cases_before_create.push((name, params, agent_secret::SecretError::NotFound.body()));
    }
    cases_before_create.push((
        "legacy_hpke_info",
        sealed(
            &keys,
            baseline.clone(),
            &serde_json::to_vec(&fields).unwrap(),
            agent_secret::DEPOSIT_INFO,
        ),
        agent_secret::SecretError::NotFound.body(),
    ));
    cases_before_create.push((
        "invalid_fields",
        sealed(&keys, baseline.clone(), br#"{"key":"<key>"}"#, INFO),
        permanent("invalid_fields"),
    ));
    cases_before_create.push(("invalid_private_key", sealed(&keys, baseline.clone(), &serde_json::to_vec(&json!({"issuer_id":fields["issuer_id"],"key_id":fields["key_id"],"private_key":"not-pem"})).unwrap(), INFO),
        json!({"error":{"code":"invalid_field","class":"permanent","field":"private_key"}})));
    cases_before_create.push((
        "blank_key",
        sealed(
            &keys,
            outer(FIRST_DEPOSIT, "openai"),
            br#"{"key":" \t "}"#,
            INFO,
        ),
        json!({"error":{"code":"invalid_field","class":"permanent","field":"key"}}),
    ));
    let before_create = deposit_counts(&conn);
    for (name, params, want) in cases_before_create {
        let frame = paired_phone(&rig, KEY_OP, &params, NOW + 2).await;
        assert_eq!(result(&frame), want, "{name}");
        assert_eq!(deposit_counts(&conn), before_create, "{name}");
        cases.insert(name.to_owned(), record_sample(&params, &frame));
    }

    let stored = paired_phone(&rig, KEY_OP, &valid, NOW + 3).await;
    assert_eq!(result(&stored)["id"], "tokenkey:appstoreconnect");
    assert!(result(&stored)["incarnation"].is_string());
    assert!(rig.store.meta("tokenkey:appstoreconnect").unwrap().categories.is_empty());
    let described = route(&rig, DESCRIBE, json!({"providers":["appstoreconnect"]})).await;
    assert_eq!(result(&described)["providers"]["appstoreconnect"]["connected"], true);
    cases.insert("stored".to_owned(), record_sample(&valid, &stored));
    let after_create = deposit_counts(&conn);
    let mut edited = valid.clone();
    edited["label"] = json!("new-label");
    let fresh_envelope = sealed(&keys, baseline, &serde_json::to_vec(&fields).unwrap(), INFO);
    for (name, params) in [
        ("replay_edited_outer", edited),
        ("replay_new_envelope", fresh_envelope),
    ] {
        let frame = paired_phone(&rig, KEY_OP, &params, NOW + 4).await;
        assert_eq!(
            result(&frame),
            agent_secret::SecretError::DepositConflict.body()
        );
        assert_eq!(deposit_counts(&conn), after_create);
        cases.insert(name.to_owned(), record_sample(&params, &frame));
    }
    let new_id = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
    let exists = sealed(
        &keys,
        outer(new_id, "appstoreconnect"),
        &serde_json::to_vec(&fields).unwrap(),
        INFO,
    );
    let frame = paired_phone(&rig, KEY_OP, &exists, NOW + 5).await;
    assert_eq!(result(&frame), permanent("exists"));
    cases.insert("existing_id".to_owned(), record_sample(&exists, &frame));

    let mut legacy = secret_golden("deposit.request.api_key");
    legacy["member_id"] = json!(SELF_MEMBER);
    legacy["deposit_id"] = json!(FIRST_DEPOSIT);
    let clash = paired_phone(&rig, "secret.deposit", &legacy, NOW + 6).await;
    assert_eq!(
        result(&clash),
        agent_secret::SecretError::DepositConflict.body()
    );
    assert_eq!(deposit_counts(&conn), after_create);

    legacy["deposit_id"] = json!(new_id);
    let scope = SecretScope::ApiKey {
        host: legacy["host"].as_str().unwrap().to_owned(),
        path_prefix: legacy["path_prefix"].as_str().map(str::to_owned),
        location: legacy["location"].as_str().unwrap().to_owned(),
    };
    let aad = agent_secret::deposit_aad(
        new_id,
        SELF_MEMBER,
        legacy["name"].as_str().unwrap(),
        &scope,
    )
    .unwrap();
    let plaintext = agent_secret::deposit_plaintext(&SecretMaterial::ApiKey(
        credentials_core::secret::Secret::new(b"synthetic-deposit-key".to_vec()),
    ));
    let (enc, ct) = kem::seal_auth(
        &keys.0,
        &keys.1,
        plaintext.expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    legacy["enc_b64url"] = json!(sc_b64(&enc));
    legacy["ciphertext_b64url"] = json!(sc_b64(&ct));
    let legacy_stored = paired_phone(&rig, "secret.deposit", &legacy, NOW + 6).await;
    assert_eq!(result(&legacy_stored)["status"], "stored");
    let mut cross_op = outer(new_id, "openai");
    cross_op["enc_b64url"] = legacy["enc_b64url"].clone();
    cross_op["ciphertext_b64url"] = legacy["ciphertext_b64url"].clone();
    let cross_counts = deposit_counts(&conn);
    let clashes = paired_phone(&rig, KEY_OP, &cross_op, NOW + 7).await;
    assert_eq!(
        result(&clashes),
        agent_secret::SecretError::DepositConflict.body()
    );
    assert_eq!(deposit_counts(&conn), cross_counts);
    cases.insert(
        "replay_cross_operation".to_owned(),
        record_sample(&cross_op, &clashes),
    );

    pin_sample(
        "token-key-v1",
        "phone-key.json",
        json!({"method":KEY_OP,
        "hpke_info_hex":sc_hex(INFO), "cases":cases}),
    );
}

#[tokio::test]
async fn connect_describe_samples_pin_catalog_and_connected_only_on_both_routes() {
    let (rig, _) = setup(true, true, confirmed()).await;
    let params = json!({"providers":["appstoreconnect","openai","cursor","unknown-id"]});
    let mut cases = serde_json::Map::new();
    let desktop = rig
        .route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, params.clone())
        .await;
    assert_eq!(desktop.header.ty, FrameType::Response);
    let catalog = crate::login_daemon::providers();
    let fields = catalog["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "appstoreconnect")
        .unwrap()["fields"]
        .clone();
    let key_url = credentials_core::catalog::api_key_provider("openai").unwrap().dashboard_url;
    let expected = json!({"providers":{
        "appstoreconnect":{"connected":false,"display_name":"App Store Connect","mode":"key","fields":fields},
        "openai":{"connected":false,"display_name":"OpenAI (API Key)","mode":"key","key_url":key_url},
        "cursor":{"unknown":true},"unknown-id":{"unknown":true}
    }});
    assert_eq!(result(&desktop), expected);
    cases.insert(
        "desktop_disconnected".into(),
        record_sample(&params, &desktop),
    );

    let unregistered = paired_phone(&rig, DESCRIBE, &params, NOW).await;
    assert_eq!(
        result(&unregistered),
        agent_secret::SecretError::PhoneNotRegistered.body()
    );
    cases.insert(
        "phone_unregistered".into(),
        record_sample(&params, &unregistered),
    );
    register(&rig).await;
    let openai_login = PROVIDER_CATALOG
        .logins
        .iter()
        .find(|row| row.key == "openai")
        .unwrap();
    let id = format!("{}:private-label", openai_login.default_id);
    let oauth = VaultRecord::new_oauth(
        "fixture",
        openai_login.adapter_name,
        credentials_core::oauth::OAuthCredential {
            access_token: "never-described".to_owned().into(),
            refresh_token: "never-described".to_owned().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        b"never-described".to_vec(),
    )
    .with_identity(RecordIdentity {
        account_id: Some("private-account".into()),
        ..Default::default()
    });
    rig.store.create(&id, &oauth).unwrap();
    let mut connected = expected.clone();
    connected["providers"]["openai"]["connected"] = json!(true);
    let phone_reply = paired_phone(&rig, DESCRIBE, &params, NOW + 1).await;
    assert_eq!(result(&phone_reply), connected);
    cases.insert(
        "phone_connected".into(),
        record_sample(&params, &phone_reply),
    );
    let desktop = rig
        .route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, params.clone())
        .await;
    assert_eq!(desktop.body, phone_reply.body);
    cases.insert("desktop_connected".into(), record_sample(&params, &desktop));

    let exact = "https://example.test/team/mcp";
    let other_path = "https://example.test/other/mcp";
    let idp = "https://mcp.notion.com/mcp";
    let mut mcp = oauth.clone();
    mcp.refresh_adapter = Some("mcp".into());
    mcp.resource = Some(exact.into());
    rig.store.create("oauth:mcp:public", &mcp).unwrap();
    mcp.resource = Some(other_path.into());
    rig.store.create("oauth:mcp:inactive", &mcp).unwrap();
    db(&rig).execute("UPDATE credentials SET state='needs_reauth' WHERE credential_id='oauth:mcp:inactive'", []).unwrap();
    let mut notion = oauth.clone();
    notion.refresh_adapter = Some("hosted-mcp".into());
    rig.store.create("oauth:notion:sample", &notion).unwrap();
    let resource_params = json!({"providers":["mcp"], "resources":[exact, other_path, idp]});
    let resource_result = json!({
        "providers":{"mcp":{"display_name":"MCP server", "mode":"browser"}},
        "resources":{(exact):{"connected":true}, (other_path):{"connected":false}, (idp):{"connected":true}},
    });
    let resources_desktop = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, resource_params.clone()).await;
    let resources_phone = paired_phone(&rig, DESCRIBE, &resource_params, NOW + 1).await;
    assert_eq!(result(&resources_desktop), resource_result);
    assert_eq!(resources_desktop.body, resources_phone.body);
    cases.insert("desktop_mcp_resources".into(), record_sample(&resource_params, &resources_desktop));
    cases.insert("phone_mcp_resources".into(), record_sample(&resource_params, &resources_phone));

    let conn = db(&rig);
    conn.execute(
        "UPDATE credentials SET state='needs_reauth' WHERE credential_id=?1",
        [&id],
    )
    .unwrap();
    rig.store
        .remote_add_audited(&credentials_core::federation::NewRemoteRecord {
            credential_id: format!("{}:remote", openai_login.default_id),
            home_member: HOME_MEMBER.to_owned(),
            refresh_adapter: Some(openai_login.adapter_name.to_owned()),
            home_version: 1,
            categories: vec![],
            detected_plan: None,
            provider_ids: vec![],
            identity: Default::default(),
        })
        .unwrap();
    assert_eq!(
        result(&paired_phone(&rig, DESCRIBE, &params, NOW + 2).await),
        expected
    );
    rig.set_home(Some(HOME_MEMBER));
    let role = paired_phone(&rig, DESCRIBE, &params, NOW + 3).await;
    assert_eq!(result(&role)["error"]["code"], "secret_home_elsewhere");
    cases.insert("phone_remote_role".into(), record_sample(&params, &role));
    assert_eq!(
        result(
            &rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, params.clone())
                .await
        ),
        expected
    );

    // This real phone-bound route reaches pairing; only the stand-in supplies an answer.
    let routed_phone = rig.route(PHONE_CHANNEL, DESCRIBE, params.clone()).await;
    assert_eq!(
        result(&routed_phone),
        agent_secret::SecretError::PairingUnavailable.body()
    );
    cases.insert(
        "phone_pairing_unavailable".into(),
        record_sample(&params, &routed_phone),
    );
    let refused = rig.route(PRINCIPAL_CHANNEL, DESCRIBE, params.clone()).await;
    assert_operator_carrier_required(refused.header.ty, &refused.body, DESCRIBE);
    cases.insert("untrusted_route".into(), record_sample(&params, &refused));
    let retired = rig
        .route(PHONE_CHANNEL, "connectors.connected", params.clone())
        .await;
    assert_eq!(result(&retired), agent_secret::SecretError::NotFound.body());
    let denied_deposit = rig
        .route_at(
            DESKTOP_CHANNEL,
            CONFIRM_EPOCH,
            KEY_OP,
            outer(FIRST_DEPOSIT, "openai"),
        )
        .await;
    assert_eq!(
        result(&denied_deposit),
        agent_secret::SecretError::NotFound.body()
    );

    let bad = json!({"providers":["openai","openai"]});
    let bad_phone = phone(&rig, DESCRIBE, &bad, None, NOW + 4).await;
    let bad_desktop = rig
        .route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, bad.clone())
        .await;
    for (name, frame) in [
        ("invalid_phone", bad_phone),
        ("invalid_desktop", bad_desktop),
    ] {
        transport(&frame, "invalid_params");
        cases.insert(name.into(), record_sample(&bad, &frame));
    }
    // The v1 sample predates the `key_url` member, so it is pinned without it.
    let mut stripped = 0;
    for case in cases.values_mut() {
        if let Some(openai) = case.pointer_mut("/body/result/providers/openai") {
            stripped += usize::from(openai.as_object_mut().unwrap().remove("key_url").is_some());
        }
    }
    assert_eq!(stripped, 3);
    pin_sample(
        "connect-flow-v1",
        "connect-describe.json",
        json!({"method": DESCRIBE,"cases":cases}),
    );
}

/// The phone builds its key page from this reply, so a key row says where the key is made.
#[tokio::test]
async fn connect_describe_key_url_sample_on_both_routes() {
    let (rig, _) = setup(true, true, confirmed()).await;
    register(&rig).await;
    let params = json!({"providers":["github","openai","appstoreconnect","google-workspace"]});
    let desktop = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, params.clone()).await;
    let phone = paired_phone(&rig, DESCRIBE, &params, NOW + 1).await;
    for frame in [&desktop, &phone] {
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply = result(frame);
        for id in ["github", "openai"] {
            let row = credentials_core::catalog::api_key_provider(id).unwrap();
            assert_eq!(reply["providers"][id]["key_url"], row.dashboard_url);
        }
        // A key made of several fields and a browser sign-in have no such page.
        for id in ["appstoreconnect", "google-workspace"] {
            assert!(reply["providers"][id].get("key_url").is_none());
        }
    }
    pin_sample("connect-flow-v1.6", "connect-describe.json", json!({
        "method": DESCRIBE,
        "cases": {
            "desktop": record_sample(&params, &desktop),
            "phone": record_sample(&params, &phone)
        }
    }));
}

#[tokio::test]
async fn login_providers_own_client_sample_on_both_routes() {
    let (rig, _) = setup(true, true, confirmed()).await;
    register(&rig).await;
    let login = PROVIDER_CATALOG.logins.iter().find(|row| row.key == "google-workspace").unwrap();
    let oauth = VaultRecord::new_oauth(
        "fixture",
        login.adapter_name,
        credentials_core::oauth::OAuthCredential {
            access_token: "synthetic-access".to_owned().into(),
            refresh_token: "synthetic-refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: Some("synthetic-client".into()),
            client_secret: Some("synthetic-client-secret".to_owned().into()),
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec!["openid".into(), "email".into()],
        },
        b"synthetic-credential".to_vec(),
    ).with_identity(RecordIdentity {
        account_id: Some("synthetic-account".into()),
        ..Default::default()
    });
    rig.store.create(&format!("{}:synthetic-account", login.default_id), &oauth).unwrap();
    let params = json!({});
    let desktop = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, "login.providers", params.clone()).await;
    let phone = rig.route(PHONE_CHANNEL, "login.providers", params.clone()).await;
    for frame in [&desktop, &phone] {
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply = result(frame);
        let rows = reply["providers"].as_array().unwrap();
        for id in ["oauth:google-workspace", "oauth:slack"] {
            let row = rows.iter().find(|row| row["id"] == id).unwrap();
            assert_eq!(row["client"], "own");
        }
        for id in ["oauth:notion", "apikey:openai"] {
            let row = rows.iter().find(|row| row["id"] == id).unwrap();
            assert!(row.get("client").is_none());
        }
        for row in rows {
            if row["id"] != "oauth:google-workspace" && row["id"] != "oauth:slack" {
                assert!(row.get("client").is_none());
            }
        }
    }
    pin_sample("login-providers-own-client-v1", "login-providers.json", without_note(json!({
        "method": "login.providers",
        "cases": {
            "desktop": record_sample(&params, &desktop),
            "phone": record_sample(&params, &phone)
        }
    })));
}

/// Only the plans whose provider forbids this use carry the warning, on both routes, with
/// an API-key entry of the same list to turn to.
#[tokio::test]
async fn login_providers_warning_sample_on_both_routes() {
    let (rig, _) = setup(true, true, confirmed()).await;
    register(&rig).await;
    let params = json!({});
    let desktop = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, "login.providers", params.clone()).await;
    let phone = rig.route(PHONE_CHANNEL, "login.providers", params.clone()).await;
    for frame in [&desktop, &phone] {
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply = result(frame);
        let rows = reply["providers"].as_array().unwrap();
        let warned: Vec<_> = rows.iter().filter(|row| row.get("warning").is_some()).collect();
        let ids: Vec<_> = warned.iter().map(|row| row["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["antigravity:google", "oauth:anthropic"]);
        for row in warned {
            let instead = rows.iter().find(|other| other["id"] == row["warning"]["instead"]).unwrap();
            assert_eq!(instead["mode"], "key");
        }
    }
    pin_sample("login-warning-v1", "login-providers.json", without_note(json!({
        "method": "login.providers",
        "cases": {
            "desktop": record_sample(&params, &desktop),
            "phone": record_sample(&params, &phone)
        }
    })));
}

const GOOGLE_KEY_NOTE: &str = "Without billing, Google may use what you send to improve its products, except in the EEA, Switzerland and the UK.";

/// The two published `login-providers` sets predate `note`, so each pins its recorded
/// bytes while live replies carry `note` only on Google's API-key row.
fn without_note(mut sample: Value) -> Value {
    let mut stripped = 0;
    for case in ["desktop", "phone"] {
        let rows = sample["cases"][case]["body"]["result"]["providers"]
            .as_array_mut()
            .unwrap();
        for row in rows {
            let removed = row.as_object_mut().unwrap().remove("note");
            if let Some(note) = removed {
                assert_eq!(row["id"], "apikey:google");
                assert_eq!(note.as_str(), Some(GOOGLE_KEY_NOTE));
                stripped += 1;
            }
        }
    }
    assert_eq!(stripped, 2, "live lists carry Google's note on both routes");
    sample
}

/// Only Google's API-key row carries the billing note, on both routes.
#[tokio::test]
async fn login_providers_note_sample_on_both_routes() {
    let (rig, _) = setup(true, true, confirmed()).await;
    register(&rig).await;
    let params = json!({});
    let desktop = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, "login.providers", params.clone()).await;
    let phone = rig.route(PHONE_CHANNEL, "login.providers", params.clone()).await;
    for frame in [&desktop, &phone] {
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply = result(frame);
        let rows = reply["providers"].as_array().unwrap();
        let google: Vec<_> = rows.iter().filter(|row| row["id"] == "apikey:google").collect();
        assert_eq!(google.len(), 1);
        assert_eq!(google[0]["mode"], "key");
        assert_eq!(google[0]["note"], GOOGLE_KEY_NOTE);
        assert!(google[0].get("key_url").is_some());
        for row in rows {
            assert_ne!(row.get("note"), Some(&Value::Null));
            if row["id"] != "apikey:google" {
                assert!(row.get("note").is_none(), "{} carried note", row["id"]);
            }
        }
    }
    pin_sample("login-provider-note-v1", "login-providers.json", json!({
        "method": "login.providers",
        "cases": {
            "desktop": record_sample(&params, &desktop),
            "phone": record_sample(&params, &phone)
        }
    }));
}

/// A phone must learn about the media choice before saving. Its deposit receipt has no
/// room for the choice, even on a vault that can tell the desktop after a save.
#[tokio::test]
async fn connect_describe_media_choice_on_both_routes() {
    let (rig, _) = setup(true, true, confirmed()).await;
    register(&rig).await;
    let params = json!({"providers":["elevenlabs","voyage"]});
    let mut cases = json!({});
    for (index, setting) in ["automatic", "ask"].into_iter().enumerate() {
        if setting == "ask" {
            rig.store.record_safety_raises(credentials_core::settings::SafetySettings::STRICT).unwrap();
        }
        let desktop = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, params.clone()).await;
        let phone = paired_phone(&rig, DESCRIBE, &params, NOW + index as i64 + 1).await;
        for frame in [&desktop, &phone] {
            assert_eq!(frame.header.ty, FrameType::Response);
            let reply = result(frame);
            let media = &reply["providers"]["elevenlabs"];
            let other = &reply["providers"]["voyage"];
            assert_eq!(media["mode"], "key");
            assert_eq!(other["mode"], "key");
            assert_eq!(media.get("media_choice"), (setting == "ask").then_some(&Value::Bool(true)));
            assert!(other.get("media_choice").is_none());
        }
        cases[setting] = json!({
            "desktop": record_sample(&params, &desktop),
            "phone": record_sample(&params, &phone),
        });
    }
    pin_sample("connect-flow-v1.8", "connect-describe.json", json!({"method": DESCRIBE, "cases": cases}));
}

/// `connect.describe` carries `note` beside `key_url` for `google` and for no other provider.
#[tokio::test]
async fn connect_describe_note_sample_on_both_routes() {
    let (rig, _) = setup(true, true, confirmed()).await;
    register(&rig).await;
    let params = json!({"providers":["google","github","openai","appstoreconnect","google-workspace"]});
    let desktop = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, params.clone()).await;
    let phone = paired_phone(&rig, DESCRIBE, &params, NOW + 1).await;
    for frame in [&desktop, &phone] {
        assert_eq!(frame.header.ty, FrameType::Response);
        let reply = result(frame);
        let providers = reply["providers"].as_object().unwrap();
        assert_eq!(providers["google"]["mode"], "key");
        assert_eq!(providers["google"]["note"], GOOGLE_KEY_NOTE);
        assert!(providers["google"].get("key_url").is_some());
        for id in ["github", "openai"] {
            assert_eq!(providers[id]["mode"], "key");
            assert!(providers[id].get("key_url").is_some());
            assert!(providers[id].get("note").is_none(), "{id} carried note");
        }
        assert!(providers["appstoreconnect"].get("fields").is_some());
        assert!(providers["appstoreconnect"].get("note").is_none());
        assert_eq!(providers["google-workspace"]["mode"], "browser");
        assert!(providers["google-workspace"].get("note").is_none());
    }
    pin_sample("connect-flow-v1.7", "connect-describe.json", json!({
        "method": DESCRIBE,
        "cases": {
            "desktop": record_sample(&params, &desktop),
            "phone": record_sample(&params, &phone)
        }
    }));
}

#[tokio::test]
async fn connect_describe_own_client_sample_on_both_routes() {
    let (rig, _) = setup(true, true, confirmed()).await;
    register(&rig).await;
    let login = PROVIDER_CATALOG.logins.iter().find(|row| row.key == "google-workspace").unwrap();
    let oauth = VaultRecord::new_oauth(
        "fixture",
        login.adapter_name,
        credentials_core::oauth::OAuthCredential {
            access_token: "synthetic-access".to_owned().into(),
            refresh_token: "synthetic-refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: Some("synthetic-client".into()),
            client_secret: Some("synthetic-client-secret".to_owned().into()),
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec!["openid".into(), "email".into()],
        },
        b"synthetic-credential".to_vec(),
    ).with_identity(RecordIdentity {
        account_id: Some("synthetic-account".into()),
        ..Default::default()
    });
    rig.store.create(&format!("{}:synthetic-account", login.default_id), &oauth).unwrap();
    let params = json!({"providers":["google-workspace","slack"]});
    let desktop = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, DESCRIBE, params.clone()).await;
    let phone = paired_phone(&rig, DESCRIBE, &params, NOW + 1).await;
    let expected = json!({"providers":{
        "google-workspace":{"client":"own","connected":true,"display_name":"Google Workspace","mode":"browser"},
        "slack":{"client":"own","connected":false,"display_name":"Slack","mode":"browser"}
    }});
    for frame in [&desktop, &phone] {
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(result(frame), expected);
    }
    let catalog = crate::login_daemon::providers();
    for id in ["google-workspace", "slack"] {
        let row = catalog["providers"].as_array().unwrap().iter()
            .find(|row| row["provider"] == id).unwrap();
        assert_eq!(expected["providers"][id]["display_name"], row["display_name"]);
    }
    let cases = json!({
        "desktop": record_sample(&params, &desktop),
        "phone": record_sample(&params, &phone)
    });
    pin_sample("connect-flow-v1.5", "connect-describe.json", json!({"method": DESCRIBE, "cases": cases}));
    // The v1.4 sample predates the `client` member, so it is pinned without it.
    let mut legacy = cases;
    for case in ["desktop", "phone"] {
        for id in ["google-workspace", "slack"] {
            let entry = legacy[case]["body"]["result"]["providers"][id].as_object_mut().unwrap();
            assert_eq!(entry.remove("client"), Some(json!("own")));
        }
    }
    pin_sample("connect-flow-v1.4", "connect-describe.json", json!({"method": DESCRIBE, "cases": legacy}));
}

async fn record_own_client_start(rig: &Rig, params: Value) -> Value {
    let frame = rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, "login.start", params.clone()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let mut sample = record_sample(&params, &frame);
    let reply = &mut sample["body"]["result"];
    assert_eq!(reply["mode"], "loopback");
    let session = reply["session"].as_str().unwrap();
    assert_eq!(session.len(), 32);
    assert!(session.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    let mut url = reqwest::Url::parse(reply["url"].as_str().unwrap()).unwrap();
    let expected_host = if params["provider"] == "slack" { "slack.com" } else { "accounts.google.com" };
    assert_eq!(url.host_str(), Some(expected_host));
    let mut query: Vec<_> = url.query_pairs().into_owned().collect();
    for (key, value) in &mut query {
        if ["state", "code_challenge", "redirect_uri"].contains(&key.as_str()) {
            assert!(!value.is_empty());
        }
        match key.as_str() {
            "state" => *value = "fixed-fixture-state".into(),
            "code_challenge" => *value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            "redirect_uri" => {
                let redirect = reqwest::Url::parse(value).unwrap();
                assert_eq!(redirect.scheme(), "http");
                assert_eq!(redirect.host_str(), Some("127.0.0.1"));
                assert!(redirect.port().is_some());
                assert_eq!(redirect.path(), "/oauth2callback");
                *value = "http://127.0.0.1:49152/oauth2callback".into();
            }
            _ => {}
        }
    }
    for key in ["state", "code_challenge", "redirect_uri"] {
        assert_eq!(query.iter().filter(|(k, _)| k == key).count(), 1);
    }
    url.query_pairs_mut().clear().extend_pairs(query);
    reply["url"] = json!(url.as_str());
    reply["session"] = json!("<session>");
    sample
}

#[tokio::test]
async fn connect_flow_own_client_start_samples() {
    let (rig, _) = setup(true, true, confirmed()).await;
    let mut cases = serde_json::Map::new();
    for (provider, id, first_scope, added_scope, account) in [
        ("google-workspace", "oauth:google-workspace:work", "https://www.googleapis.com/auth/gmail.send", "https://www.googleapis.com/auth/calendar.events", "synthetic-google-account"),
        ("slack", "oauth:slack:team", "search:read", "channels:read", "synthetic-team:synthetic-user"),
    ] {
        let client_id = format!("synthetic-{provider}-client");
        let client_secret = format!("synthetic-{provider}-secret");
        let first = json!({"provider":provider,"id":id,"replace":false,"client_id":client_id,"client_secret":client_secret,"scopes":[first_scope]});
        cases.insert(format!("{provider}_first"), record_own_client_start(&rig, first).await);
        let login = PROVIDER_CATALOG.logins.iter().find(|row| row.key == provider).unwrap();
        let mut scopes = vec![first_scope.to_owned()];
        if provider == "google-workspace" {
            scopes.extend(["openid".into(), "email".into()]);
        }
        let oauth = VaultRecord::new_oauth("fixture", login.adapter_name,
            credentials_core::oauth::OAuthCredential {
                access_token: "synthetic-access".to_owned().into(),
                refresh_token: "synthetic-refresh".to_owned().into(),
                expires_at_ms: None,
                token_url: String::new(),
                client_id: Some(client_id),
                client_secret: Some(client_secret.into()),
                mcp_token_auth: None,
                service_resource: None,
                scopes,
            }, b"synthetic-credential".to_vec())
            .with_identity(RecordIdentity { account_id: Some(account.into()), ..Default::default() });
        rig.store.create(id, &oauth).unwrap();
        let replacement = json!({"provider":provider,"id":id,"replace":true,"scopes":[first_scope, added_scope]});
        cases.insert(format!("{provider}_reconsent"), record_own_client_start(&rig, replacement).await);
    }
    pin_sample("connect-flow-v1.4", "login-start.json", json!({"method":"login.start","cases":cases}));
}

#[tokio::test]
async fn connect_flow_token_release_samples_keep_query_only_in_the_verified_token() {
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    let (rig, _) = setup(true, true, confirmed()).await;
    let row = PROVIDER_CATALOG
        .token_key_provider("appstoreconnect")
        .unwrap();
    let signer = p256::ecdsa::SigningKey::from_slice(&[42; 32]).unwrap();
    let pem = signer.to_pkcs8_pem(LineEnding::LF).unwrap();
    let created = route(&rig, "key.create", json!({"provider":row.key,"fields":{
        "issuer_id":"00000000-0000-0000-0000-000000000001", "key_id":"FIXTURE001", "private_key":pem.as_str(),
    }})).await;
    assert_eq!(result(&created)["id"], row.default_id);
    let basal = subc_protocol::Principal::Reserved {
        module_id: "basal".into(),
    };
    let mut ask = secret_golden("request_flow_approval.request.api_key");
    let target = json!({"scheme":"https","host":row.hosts[0],"path":"/apps"});
    ask["provider"] = json!(row.key);
    ask["target"] = target.clone();
    let mut ask_with_query = ask.clone();
    ask_with_query["target"]["query"] = json!("limit=1");
    assert!(matches!(
        crate::secret_use::serve_flow_approval(&rig.store, Some(&basal), &ask_with_query, || NOW),
        crate::secret_use::UseAnswer::InvalidParams
    ));
    let asked = sc_use_answer(crate::secret_use::serve_flow_approval(
        &rig.store,
        Some(&basal),
        &ask,
        || NOW,
    ));
    assert_eq!(asked["status"], "approval_required");
    let statement = sc_unb64(asked["statement_b64url"].as_str().unwrap());
    let item =
        json!({"request_id":asked["request_id"],"statement_sha256":sc_sha256_hex(&statement)});
    let approval = route(
        &rig,
        "secret.approve",
        use_params(&[item], COMPUTER_FP, NOW, "version"),
    )
    .await;
    assert_eq!(result(&approval)["results"][0]["outcome"], "granted");

    let mut params = secret_golden("use.request.flow.api_key");
    params.as_object_mut().unwrap().remove("name");
    params["provider"] = json!(row.key);
    params["target"] = target.clone();
    let release = |params: &Value| {
        let store = rig.store.clone();
        let basal = basal.clone();
        let params = params.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                sc_use_answer(crate::secret_use::serve(
                    &store,
                    Some(&basal),
                    &params,
                    || NOW,
                ))
            })
            .await
            .unwrap()
        }
    };
    let mut cases = serde_json::Map::new();
    let mut query_samples = serde_json::Map::new();
    for (name, query) in [
        ("without_query", None),
        ("with_query", Some("sort=%2F&limit=1")),
    ] {
        let mut input = params.clone();
        if let Some(query) = query {
            input["target"]["query"] = json!(query);
        }
        let mut reply = release(&input).await;
        assert_eq!(reply["status"], "released");
        assert_eq!(reply["location"], "authorization_bearer");
        let jwt = sc_unb64(reply["key_b64url"].as_str().unwrap());
        let jwt = std::str::from_utf8(&jwt).unwrap();
        let (signed, sig) = jwt.rsplit_once('.').unwrap();
        let public = signer.verifying_key().to_encoded_point(false);
        assert!(ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            public.as_bytes()
        )
        .verify(signed.as_bytes(), &sc_unb64(sig))
        .is_ok());
        let body: Value =
            serde_json::from_slice(&sc_unb64(signed.split_once('.').unwrap().1)).unwrap();
        let expected = query.map_or_else(
            || "GET /apps".to_owned(),
            |query| format!("GET /apps?{query}"),
        );
        assert!(body["scope"] == json!([expected]));
        reply["key_b64url"] = json!("<jwt_b64url>");
        if query.is_some() {
            query_samples.insert("token_key".into(), json!({
                "params":input, "result":reply, "jwt_scope":body["scope"]
            }));
            input["target"]["query"] = json!("<query>");
        }
        cases.insert(name.to_owned(), json!({"params":input,"result":reply}));
    }
    let mut outside = params.clone();
    outside["target"]["path"] = json!("/apps2");
    assert_eq!(release(&outside).await, permanent("not_found"));
    outside["target"]["query"] = json!("path=/apps");
    assert_eq!(release(&outside).await, permanent("not_found"));

    let mut malformed = params.clone();
    for query in [Value::Null, json!(""), json!("?x"), json!("x".repeat(2049))] {
        malformed["target"]["query"] = query;
        assert_eq!(release(&malformed).await, json!({"transport":"invalid_params"}));
    }
    malformed["target"]["query"] = json!("x".repeat(2048));
    assert_eq!(release(&malformed).await, permanent("scope_invalid"));

    let mut oversized = params.clone();
    oversized["target"]["query"] = json!("q".repeat(512));
    assert_eq!(release(&oversized).await, permanent("scope_invalid"));
    oversized["target"]["query"] = json!("<oversized_query>");
    cases.insert(
        "scope_invalid".into(),
        json!({"params":oversized,"result":permanent("scope_invalid")}),
    );

    let conn = db(&rig);
    let audit_rows = || {
        conn.query_row(
            "SELECT count(*) FROM audit_log WHERE op='token_key_mint'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    assert_eq!(audit_rows(), 2);
    for n in 2..60 {
        params["target"]["path"] = json!(format!("/apps/fixture-{n}"));
        assert_eq!(release(&params).await["status"], "released");
    }
    params["target"]["path"] = json!("/apps/over-budget");
    let limited = release(&params).await;
    assert_eq!(
        limited,
        json!({"error":{"code":"rate_limited","class":"transient"}})
    );
    assert_eq!(audit_rows(), 60);
    cases.insert(
        "rate_limited".into(),
        json!({"params":params,"result":limited}),
    );
    let audit = rig.store.read_audit(None).unwrap();
    assert!(audit.iter().all(|row| row
        .credential_id
        .as_deref()
        .is_none_or(|id| !id.contains("sort=%2F"))));
    pin_sample(
        "connect-flow-v1",
        "token-flow.json",
        json!({"method":"secret.use","cases":cases}),
    );
    query_samples.insert(
        "agent_api_key".into(),
        agent_key_query_release_sample(&rig).await,
    );
    pin_sample(
        "connect-flow-v1",
        "secret-use-query.json",
        json!({"method":"secret.use","cases":query_samples}),
    );
}

async fn agent_key_query_release_sample(rig: &Rig) -> Value {
    let mut request = secret_golden("use.request.api_key");
    let name = request["name"].as_str().unwrap();
    seed_api(rig, name, 5);
    let aft = subc_protocol::Principal::Reserved {
        module_id: "aft".into(),
    };
    let release = |params: &Value| {
        sc_use_answer(crate::secret_use::serve(&rig.store, Some(&aft), params, || NOW))
    };
    let pending = release(&request);
    assert_eq!(pending["status"], "approval_required");
    let statement = sc_unb64(pending["statement_b64url"].as_str().unwrap());
    let item =
        json!({"request_id":pending["request_id"],"statement_sha256":sc_sha256_hex(&statement)});
    let approved = route(
        rig,
        "secret.approve",
        use_params(&[item], COMPUTER_FP, NOW, "permanent"),
    )
    .await;
    assert_eq!(result(&approved)["results"][0]["outcome"], "granted");

    let mut reply = release(&request);
    assert_eq!(
        reply,
        json!({"status":"released","kind":"agent_api_key","key_b64url":sc_b64(b"fixture"),"location":"authorization_bearer"})
    );
    request["target"]["query"] = json!("per_page=1&search=hello%20world");
    assert_eq!(release(&request), reply);

    let mut refused = request.clone();
    refused["target"]["port"] = json!(8443);
    let mut elsewhere = permanent("not_found");
    elsewhere["error"]["reason"] = json!("other_destination");
    assert_eq!(release(&refused), elsewhere);
    refused["target"].as_object_mut().unwrap().remove("query");
    assert_eq!(release(&refused), elsewhere);

    reply["key_b64url"] = json!("<key_b64url>");
    json!({"params":request,"result":reply})
}
