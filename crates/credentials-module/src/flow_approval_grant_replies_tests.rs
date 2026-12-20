//! Recorded replies of `secret.request_flow_approval` from the real handler on a `"fleet"`
//! vault, for Automations and Approvals to replay: one key, two keys, a saved key beside a
//! connection, and a binding that disagrees with its signed row, which a reader rejects.
//! The published v1 fixture stays unchanged; only the live fleet connection gains a mode tag.

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use credentials_core::fleet_record_guard::with_fixed_ids;

const MACHINE: &str = "deadbeef100000000000000000000000";
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MEMBER: &str = "fed-computer:deadbeef100000000000000000000000";
const NOW: i64 = 1_800_000_000_000;
const FIXTURE: &str = include_str!("../tests/fixtures/flow-approval-grant-replies-v1.json");

struct Rig {
    _root: credentials_core::test_support::TestTempDir,
    store: Arc<EncryptedStore>,
    db: rusqlite::Connection,
}

fn rig(seed: u8, fleet: bool) -> Rig {
    let root =
        credentials_core::test_support::TestTempDir::new(format!("flow-grant-replies-{seed}"));
    let db_path = root.join("store.db");
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: db_path.to_string_lossy().into_owned(),
        },
    };
    let sqlite = cortexkit_store::open_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = Arc::new(
        EncryptedStore::open(
            sqlite,
            credentials_core::key::MasterKey::from_bytes([seed; 32]),
        )
        .unwrap(),
    );
    store
        .set_federation_self_member_audited(
            MEMBER,
            credentials_core::audit::AuditCtx::admin(
                credentials_core::audit::AuditOp::FederationSelfSet,
            ),
        )
        .unwrap();
    let db = rusqlite::Connection::open(db_path).unwrap();
    if fleet {
        db.execute_batch(&format!(
            "BEGIN; UPDATE secret_permission_state SET mode='fleet';
             INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', '{FLEET}', 0);
             COMMIT;"
        ))
        .unwrap();
    }
    Rig {
        _root: root,
        store,
        db,
    }
}

impl Rig {
    /// Store an agent secret as the operator's put does, so today's statement path can open
    /// its sealed scope.
    fn put_secret(&self, name: &str, login: bool) {
        use credentials_core::agent_secret::{self as secrets, SecretMaterial, SecretPut};
        use credentials_core::secret::Secret;
        let material = if login {
            SecretMaterial::SiteLogin {
                username: Secret::new("user".into()),
                password: Secret::new("pass".into()),
                otpauth: None,
            }
        } else {
            SecretMaterial::ApiKey(Secret::new(b"sk-example".to_vec()))
        };
        let api = |value: &str| (!login).then(|| value.to_owned());
        self.store
            .secret_put_audited(
                &SecretPut {
                    kind: if login { "site_login" } else { "agent_api_key" }.into(),
                    name: name.into(),
                    host: api("api.example.test"),
                    path_prefix: api("/v1"),
                    location: api("header:X-Api-Key"),
                    origin: login.then(|| "https://login.example.test".into()),
                    rules: None,
                    origins: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: URL_SAFE_NO_PAD
                        .encode(secrets::deposit_plaintext(&material).expose()),
                },
                "operator",
            )
            .unwrap();
    }

    fn put_saved_key(&self, id: &str) {
        self.store
            .create(
                id,
                &credentials_core::VaultRecord::new_static(
                    credentials_core::CredentialKind::ApiKey,
                    "operator",
                    b"fixture".to_vec(),
                    None,
                ),
            )
            .unwrap();
    }

    fn ask_on(&self, machine: Option<&str>, request: &Value) -> Value {
        match serve_approval_on_machine(
            &self.store,
            machine,
            Some(&Principal::Reserved {
                module_id: "basal".into(),
            }),
            request,
            || NOW,
        ) {
            UseAnswer::Reply(reply) => reply,
            UseAnswer::InvalidParams => json!({"transport":"invalid_params"}),
        }
    }

    fn ask(&self, request: &Value) -> Value {
        self.ask_on(Some(MACHINE), request)
    }

    fn count(&self, table: &str) -> i64 {
        self.db
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }
}

fn host(provider: &str) -> &'static str {
    credentials_core::catalog::PROVIDER_CATALOG
        .api_key_provider(provider)
        .unwrap()
        .hosts[0]
}

/// The id a saved OpenAI key takes when it has no label.
fn saved_key_id() -> &'static str {
    credentials_core::catalog::PROVIDER_CATALOG
        .api_key_provider("openai")
        .unwrap()
        .default_id
}

fn flow() -> Value {
    json!({"flow_id":"daily-fetch","version":7,"code_hash":"0123456789abcdef".repeat(4),
        "install_id":"install-A"})
}

fn api_request(fields: Value, host: &str) -> Value {
    let mut request = json!({"flow":flow(), "target":{"scheme":"https","host":host,"path":"/v1"},
        "methods":["GET"], "client_features":["flow-install-grants"]});
    for (key, value) in fields.as_object().unwrap() {
        request[key] = value.clone();
    }
    request
}

fn login_request(name: &str, origin: &str) -> Value {
    json!({"name":name, "flow":flow(), "target":{"origin":origin},
        "client_features":["flow-install-grants"]})
}

fn decoded(reply: &Value, member: &str) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(reply["grant"][member].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}

/// A reader's check of the signed-row reply: exactly its four members, and a binding that is
/// the payload's single row (holder, subject, destination and `methods`) with the record's
/// deadline.
fn reader_accepts(reply: &Value) -> bool {
    let keys = |value: &Value| -> Vec<String> {
        value
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default()
    };
    let record = decoded(reply, "record_b64url");
    let payload = decoded(reply, "payload_b64url");
    let binding = &reply["binding"];
    let [row] = payload["rows"].as_array().unwrap().as_slice() else {
        return false;
    };
    let subject = &row["subject"];
    let subject_ok = match subject["kind"].as_str() {
        Some("secret") => {
            binding.get("credential").is_none()
                && subject["id"] == binding["name"]
                && subject["destination"] == binding["destination"]
        }
        Some("credential") => {
            subject["id"]
                == format!(
                    "credential:{}",
                    binding["credential"].as_str().unwrap_or("")
                )
                && subject["destination"] == binding["destination"]
        }
        _ => false,
    };
    let mut reply_keys = keys(reply);
    reply_keys.sort();
    let mut grant_keys = keys(&reply["grant"]);
    grant_keys.sort();
    reply_keys == ["binding", "deliver_until_ms", "grant", "request_id"]
        && grant_keys == ["payload_b64url", "record_b64url"]
        && record["deliver_until_ms"] == reply["deliver_until_ms"]
        && record["id"] == payload["grant_id"]
        && binding["holder"] == row["holder"]
        && binding.get("methods") == row.get("methods").filter(|methods| !methods.is_null())
        && subject_ok
}

/// A connection statement's request id carries 80 random bits the vault draws itself. The
/// sample keeps its time part and zeroes the random part, in the reply and in the statement
/// bytes alike, so the fixture stays byte-stable.
fn pin_statement_request_id(reply: &mut Value) {
    let drawn = reply["request_id"].as_str().unwrap().to_owned();
    let pinned = format!("{}{}", &drawn[..10], "0".repeat(16));
    let statement = URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    let statement = String::from_utf8(statement)
        .unwrap()
        .replace(&drawn, &pinned);
    reply["request_id"] = json!(pinned);
    reply["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(statement));
}

fn call(request: Value, reply: Value) -> Value {
    let form = if reply.get("grant").is_some() {
        "grant"
    } else {
        "statement"
    };
    json!({"request": request, "reply": reply, "form": form})
}

#[test]
fn recorded_fleet_flow_approval_replies_match_the_fixture() {
    let rig = rig(41, true);
    rig.put_secret("release-key", false);
    rig.put_secret("site-login", true);
    rig.put_saved_key(saved_key_id());
    let mut cases = Vec::new();
    with_fixed_ids(0x0101_0000, || {
        let one = api_request(json!({"name":"release-key"}), "api.example.test");
        let one_reply = rig.ask(&one);
        cases.push(json!({"case":"one-key", "reader":"accepts",
            "calls":[call(one.clone(), one_reply.clone())]}));

        let login = login_request("site-login", "https://login.example.test");
        let login_reply = rig.ask(&login);
        cases.push(json!({"case":"two-keys", "reader":"accepts",
            "calls":[call(one.clone(), one_reply.clone()), call(login, login_reply)]}));

        let saved = api_request(
            json!({"name":"fetch-key", "credential":saved_key_id()}),
            host("openai"),
        );
        let connection = api_request(
            // Automations names a provider-form key after its provider.
            json!({"name":"anthropic", "provider":"anthropic", "connect_ref":"new-key"}),
            host("anthropic"),
        );
        let saved_reply = rig.ask(&saved);
        let mut connection_reply = rig.ask(&connection);
        pin_statement_request_id(&mut connection_reply);
        cases.push(
            json!({"case":"saved-key-plus-connection", "reader":"accepts",
            "calls":[call(saved, saved_reply), call(connection, connection_reply)]}),
        );

        let mut mismatch = one_reply;
        mismatch["binding"]["methods"] = json!(["GET", "POST"]);
        cases.push(json!({"case":"binding-mismatch", "reader":"rejects",
            "calls":[call(one, mismatch)]}));
    });

    for case in &cases {
        let accepts = case["reader"] == "accepts";
        for call in case["calls"].as_array().unwrap() {
            if call["form"] == "grant" {
                assert_eq!(reader_accepts(&call["reply"]), accepts, "{case}");
            } else {
                assert_eq!(call["reply"]["status"], "approval_required", "{case}");
            }
        }
    }
    // The connection item files a request; the name and saved-key items do not.
    assert_eq!(rig.count("flow_entry_requests"), 1);
    assert_eq!(rig.count("secret_pending_requests"), 0);

    let mut recorded: Vec<Value> = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(
        serde_json::to_string_pretty(&recorded).unwrap() + "\n",
        FIXTURE
    );
    let connection = recorded
        .iter_mut()
        .find(|case| case["case"] == "saved-key-plus-connection")
        .unwrap()
        .pointer_mut("/calls/1/reply/statement_b64url")
        .unwrap();
    let bytes = URL_SAFE_NO_PAD
        .decode(connection.as_str().unwrap())
        .unwrap();
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement["v"], "ck-secret-flow-connect-statement/v1");
    assert!(statement.get("mode").is_none());
    statement["v"] = json!("ck-secret-flow-connect-statement/v2");
    statement["mode"] = json!("fleet");
    statement.sort_all_objects();
    *connection = json!(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&statement).unwrap()));
    assert_eq!(recorded, cases);
}

#[test]
fn client_features_are_checked_in_both_modes_and_read_only_in_fleet() {
    let forwarded = rig(42, false);
    forwarded.put_secret("release-key", false);
    let fleet = rig(43, true);
    fleet.put_secret("release-key", false);
    let declared = api_request(json!({"name":"release-key"}), "api.example.test");
    let invalid = json!({"transport":"invalid_params"});
    let too_many: Vec<String> = (0..17).map(|n| format!("f{n}")).collect();
    for features in [
        json!(null),
        json!(too_many),
        json!(["x".repeat(65)]),
        json!(["flow-install-grants", "flow-install-grants"]),
    ] {
        let mut request = declared.clone();
        request["client_features"] = features;
        assert_eq!(forwarded.ask(&request), invalid);
        assert_eq!(fleet.ask(&request), invalid);
    }

    // While the vault forwards the member is accepted and ignored: today's statement reply.
    let today = forwarded.ask(&declared);
    assert_eq!(today["status"], "approval_required");
    assert!(today.get("statement_b64url").is_some());

    let mut undeclared = declared.clone();
    undeclared["client_features"] = json!(["something-else"]);
    let required = json!({"error":{"code":"client_feature_required","class":"permanent",
        "detail":{"feature":"flow-install-grants"}}});
    assert_eq!(fleet.ask(&undeclared), required);
    undeclared
        .as_object_mut()
        .unwrap()
        .remove("client_features");
    assert_eq!(fleet.ask(&undeclared), required);
    // The flow holder's computer is this vault's box id, never an input.
    assert_eq!(
        fleet.ask_on(None, &declared),
        json!({"error":{"code":"not_found","class":"permanent"}})
    );
    let mut fifth = declared.clone();
    fifth["flow"]["machine_id"] = json!(MACHINE);
    assert_eq!(fleet.ask(&fifth), invalid);
    assert_eq!(fleet.count("secret_pending_requests"), 0);
    assert_eq!(fleet.count("secret_prepared_records"), 0);

    let reply = fleet.ask(&declared);
    assert!(reader_accepts(&reply), "{reply}");
    assert_eq!(reply["binding"]["holder"]["machine_id"], MACHINE);
}

/// Verify the client-feature cases in `flow-requests.json` that do not depend on fleet v1
/// connections. The live fleet connection cases are pinned by the `connect-flow-v2` producer.
#[test]
fn flow_request_reader_samples_from_real_handlers() {
    let forwarded = rig(44, false);
    forwarded.put_secret("release-key", false);
    let fleet = rig(45, true);
    fleet.put_secret("release-key", false);

    let declared = api_request(json!({"name":"release-key"}), "api.example.test");
    let mut undeclared = declared.clone();
    undeclared
        .as_object_mut()
        .unwrap()
        .remove("client_features");
    let declared_connection = api_request(
        json!({"name":"anthropic", "provider":"anthropic", "connect_ref":"new-key"}),
        host("anthropic"),
    );
    let mut undeclared_connection = declared_connection.clone();
    undeclared_connection
        .as_object_mut()
        .unwrap()
        .remove("client_features");

    let mut cases = Vec::new();
    let mut record = |case: &str, mode: &str, calls: Vec<Value>| {
        cases.push(json!({"case":case, "mode":mode, "calls":calls}));
    };
    let ask = |rig: &Rig, request: &Value| {
        json!({"method":"secret.request_flow_approval", "request":request,
            "reply":rig.ask(request)})
    };

    let reply = ask(&fleet, &declared);
    assert!(reader_accepts(&reply["reply"]), "{reply}");
    record("declared", "fleet", vec![reply]);

    let reply = ask(&fleet, &undeclared);
    assert_eq!(
        reply["reply"],
        json!({"error":{"code":"client_feature_required","class":"permanent",
            "detail":{"feature":"flow-install-grants"}}})
    );
    record("undeclared-refused", "fleet", vec![reply]);

    let reply = ask(&forwarded, &undeclared_connection);
    assert_eq!(reply["reply"]["status"], "approval_required");
    record("connection-item", "forwarded", vec![reply]);

    // While the vault forwards, `client_features` is accepted and ignored.
    let reply = ask(&forwarded, &declared);
    assert_eq!(reply["reply"]["status"], "approval_required");
    assert!(reply["reply"].get("statement_b64url").is_some());
    record("member-present", "forwarded", vec![reply]);

    crate::secret_fleet_samples::pin("flow-requests.json", &Value::Array(cases), &[b"sk-example"]);
}
