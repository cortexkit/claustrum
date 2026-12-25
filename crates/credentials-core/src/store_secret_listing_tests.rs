// Flow grants as the three listings render them: the provider's `permissions.list`, the
// phone's `secret.list` and the operator's `ck auth secret` reader.
use super::super::phone;
use super::*;
use crate::agent_secret::{self, SecretMaterial, SecretScope, SecretUse};
use crate::secret::Secret;
use crate::store::PhoneOperation;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};

const FP: &str = "11111111111111111111111111111111";
const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
const INC: &str = "00000000000000000000000000000001";
const LOGIN_INC: &str = "00000000000000000000000000000002";
const NOW: i64 = 1_700_000_000_000;
const CODE_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn signer() -> SigningKey {
    SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}

/// A vault whose self member and registered phone let a real approval through.
fn list_setup(tag: &str) -> (crate::test_support::TestTempDir, Arc<EncryptedStore>) {
    let (root, store) = rig(tag, 94);
    store.ensure_secret_deposit_key().unwrap();
    store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    phone(
        &store,
        &PhoneOperation::Register {
            deposit_pub: vec![2; 32],
            approval_pub: signer()
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        },
        NOW,
    )
    .unwrap();
    (root, Arc::new(store))
}

fn phone(
    store: &EncryptedStore,
    op: &PhoneOperation,
    now: i64,
) -> Result<Value, agent_secret::SecretError> {
    store.secret_phone_operation(FP, Some("pair-A"), now, op, || true, || now)
}

fn envelope(items: Vec<Value>, duration: &str, issued: i64) -> Value {
    json!({"v":"ck-secret-use-envelope/v1","items":items,"decision":"allow","duration":duration,"grant_expires_at_ms":0,"device_fingerprint":FP,"issued_at_ms":issued})
}

fn signed(envelope: &Value, delete: bool) -> PhoneOperation {
    let bytes = serde_json::to_vec(envelope).unwrap();
    let signature: Signature = signer().sign(&bytes);
    let signature = signature.to_der().as_bytes().to_vec();
    if delete {
        PhoneOperation::DeleteCommit {
            envelope: bytes,
            signature,
        }
    } else {
        PhoneOperation::Approve {
            envelope: bytes,
            signature,
            digests: None,
            card_ref: None,
        }
    }
}

fn scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: "header:X-Api-Key".into(),
    }
}

fn call() -> SecretUse {
    SecretUse {
        name: "key".into(),
        sender: agent_secret::SecretSender::Aft,
        scope: agent_secret::AskingScope {
            owner: "reserved:prefrontal-core".into(),
            kind: "head".into(),
            scope_ref: "H".into(),
            epoch: 7,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some("agent-A".into()),
        target: agent_secret::UseTarget::ApiKey {
            scheme: "https".into(),
            query: None,
            host: "x.test".into(),
            port: 443,
            path: "/repos/a/canary-token".into(),
        },
    }
}

fn seed(store: &EncryptedStore, name: &str, scope: &SecretScope, material: &SecretMaterial) {
    let incarnation = incarnation(name);
    let blob = agent_secret::seal(&store.key, incarnation, name, scope, material).unwrap();
    let (host, prefix, location, origin) = phone::columns(scope);
    store
        .fenced_write(|tx| {
            tx.execute("INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,record_version,key_id,envelope,created_at_ms) VALUES (?1,?2,?3,'active',?4,?5,?6,?7,1,?8,?9,?10)", rusqlite::params![name, scope.kind(), incarnation, host, prefix, location, origin, store.key_id.to_hex(), blob, NOW]).map(|_| ())
        })
        .unwrap();
}

fn use_reply(store: &EncryptedStore, call: &SecretUse, now: i64) -> Value {
    store
        .secret_use(call, || now)
        .map_or_else(|e| e.error.body(), |o| o.reply)
}

fn seed_secret(store: &EncryptedStore, name: &str, incarnation: &str, login: bool) {
    store
        .store
        .with_conn(|conn| {
            if login {
                conn.execute(
                    "INSERT INTO agent_secrets (name,kind,incarnation,state,origin,record_version,key_id,envelope,created_at_ms) VALUES (?1,'site_login',?2,'active','https://x.test',1,'key',x'00',1)",
                    rusqlite::params![name, incarnation],
                )?;
            } else {
                conn.execute(
                    "INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,record_version,key_id,envelope,created_at_ms) VALUES (?1,'agent_api_key',?2,'active','x.test','/repos/a','authorization_bearer',1,'key',x'00',1)",
                    rusqlite::params![name, incarnation],
                )?;
            }
            Ok(())
        })
        .unwrap();
}

/// One live flow grant, written directly: these listings are plaintext readers, and the
/// signed-envelope path that creates the same row in production is covered separately.
fn incarnation(name: &str) -> &'static str {
    if name == "key" {
        INC
    } else {
        LOGIN_INC
    }
}

fn seed_flow_grant(store: &EncryptedStore, grant_id: &str, name: &str, install: &str) {
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,flow_code_hash,flow_install_id,methods,granted_at_ms,envelope_sha256,card_ref,last_use_ms) VALUES (?1,?2,?3,'daily-fetch',7,?4,?5,'[\"GET\"]',10,?6,'flow-card',12)",
                rusqlite::params![grant_id, name, incarnation(name), CODE_HASH, install, format!("{grant_id:0>64}")],
            )?;
            Ok(())
        })
        .unwrap();
}

fn seed_agent_grant(store: &EncryptedStore, grant_id: &str, name: &str, agent: Option<&str>) {
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,agent_id) VALUES (?1,?2,?3,'reserved:prefrontal-core','head','H','scope','permanent',0,10,'digest',?4)",
                rusqlite::params![grant_id, name, incarnation(name), agent],
            )?;
            Ok(())
        })
        .unwrap();
}

fn seed_extended_secret(
    store: &EncryptedStore,
    name: &str,
    kind: &str,
    incarnation: &str,
    scope_json: &str,
    location: Option<&str>,
) {
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO agent_secrets (name,kind,incarnation,state,location,scope_json,record_version,key_id,envelope,created_at_ms) VALUES (?1,?2,?3,'active',?4,?5,1,'key',x'00',1)",
                rusqlite::params![name, kind, incarnation, location, scope_json],
            )?;
            Ok(())
        })
        .unwrap();
}

fn check_multi_host_list_vectors(operation: &str) -> usize {
    let vectors: Value = serde_json::from_str(include_str!(
        "../tests/vectors/multi-host/secret-list-v2.json"
    ))
    .unwrap();
    let mut checked = 0;
    for case in vectors["cases"].as_array().unwrap() {
        if case["operation"] != operation {
            continue;
        }
        let setup = &case["setup"];
        let Some(scope) = setup.get("stored_scope") else {
            let (_root, store) = list_setup(case["case"].as_str().unwrap());
            let name = setup["name"].as_str().unwrap();
            seed_extended_secret(
                &store,
                name,
                setup["kind"].as_str().unwrap(),
                incarnation(name),
                setup["scope_json"].as_str().unwrap(),
                Some("header:X-Api-Key"),
            );
            let refusal = if operation == "secret.list" {
                phone(&store, &PhoneOperation::List, NOW).unwrap_err()
            } else {
                seed_agent_grant(&store, "agent", name, Some("agent-A"));
                store.secret_permissions_list(None, NOW).unwrap_err()
            };
            assert_eq!(
                refusal.body()["error"]["code"],
                case["expect"]["code"],
                "{}",
                case["case"]
            );
            checked += 1;
            continue;
        };
        let (_root, store) = list_setup(case["case"].as_str().unwrap());
        let name = setup["name"].as_str().unwrap();
        let kind = setup["kind"].as_str().unwrap();
        let array = if kind == "agent_api_key" {
            "rules"
        } else {
            "origins"
        };
        let raw = serde_json::to_string(&scope[array]).unwrap();
        let inc = if operation == "secret.list" {
            "00000000000000000000000000000149"
        } else {
            incarnation(name)
        };
        seed_extended_secret(&store, name, kind, inc, &raw, scope["location"].as_str());
        if operation == "secret.list" {
            assert_eq!(
                phone(&store, &PhoneOperation::List, NOW).unwrap(),
                case["expect"],
                "{}",
                case["case"]
            );
        } else {
            let flow = setup["grant_kind"] == "flow";
            if flow {
                seed_flow_grant(&store, "flow", name, "install-A");
            } else {
                seed_agent_grant(&store, "agent", name, Some("agent-A"));
            }
            let listed = store.secret_permissions_list(None, NOW).unwrap();
            assert_eq!(listed["grants"].as_array().unwrap().len(), 1);
            let row = &listed["grants"][0];
            assert_eq!(
                row["scope_label"], case["expect"]["scope_label"],
                "{}",
                case["case"]
            );
            assert_eq!(row["holder"]["kind"], if flow { "flow" } else { "agent" });
            if !flow {
                assert_eq!(
                    store.secret_permissions_list(Some("agent-A"), NOW).unwrap(),
                    listed
                );
            }
        }
        checked += 1;
    }
    checked
}

#[test]
fn multi_host_list_vectors_match_phone() {
    assert_eq!(check_multi_host_list_vectors("secret.list"), 3);
}

#[test]
fn multi_host_list_vectors_match_permissions() {
    assert_eq!(check_multi_host_list_vectors("permissions.list"), 5);
}

#[test]
fn multi_host_list_corrupt_scopes_return_store_error() {
    let cases = [
        (
            "key",
            "agent_api_key",
            Some("header:X-Api-Key"),
            vec![
                "not-json",
                "[]",
                r#"[{"host":"a.x.test","path_prefix":""}]"#,
                r#"[{"host":"a.x.test","path_prefix":""},{"host":"a.x.test","path_prefix":""}]"#,
                r#"[{"host":"b.x.test","path_prefix":""},{"host":"a.x.test","path_prefix":""}]"#,
            ],
        ),
        (
            "login",
            "site_login",
            None,
            vec![
                "not-json",
                "[]",
                r#"["https://x.test"]"#,
                r#"["https://x.test","https://x.test:443"]"#,
                r#"["https://y.test","https://x.test"]"#,
            ],
        ),
    ];
    for (name, kind, location, corrupt_scopes) in cases {
        for raw in corrupt_scopes {
            let (_root, store) = list_setup("multi-host-list-corrupt");
            seed_extended_secret(&store, name, kind, incarnation(name), raw, location);
            let listed = phone(&store, &PhoneOperation::List, NOW);
            assert_eq!(
                listed,
                Err(agent_secret::SecretError::StoreError),
                "{kind}: {raw}"
            );
            seed_agent_grant(&store, "agent", name, Some("agent-A"));
            assert_eq!(
                store.secret_permissions_list(Some("agent-A"), NOW),
                Err(agent_secret::SecretError::StoreError),
                "agent {kind}: {raw}"
            );
            store
                .store
                .with_conn(|conn| conn.execute("DELETE FROM secret_grants", []).map(|_| ()))
                .unwrap();
            seed_flow_grant(&store, "flow", name, "install-A");
            assert_eq!(
                store.secret_permissions_list(None, NOW),
                Err(agent_secret::SecretError::StoreError),
                "flow {kind}: {raw}"
            );
        }
    }
}

#[test]
fn permissions_list_names_each_flow_holder_and_omits_it_for_an_agent_filter() {
    let (_root, store) = rig("flow-permissions-list", 91);
    seed_secret(&store, "key", INC, false);
    seed_secret(&store, "login", LOGIN_INC, true);
    seed_agent_grant(&store, "agent-grant", "key", Some("agent-A"));
    for (grant_id, name, install) in [
        ("flow-a", "key", "install-A"),
        ("flow-b", "key", "install-B"),
    ] {
        seed_flow_grant(&store, grant_id, name, install);
    }
    let listed = store.secret_permissions_list(None, NOW).unwrap();
    let rows = listed["grants"].as_array().unwrap();
    let flow_rows: Vec<&Value> = rows
        .iter()
        .filter(|row| row["holder"]["kind"] == "flow")
        .collect();
    assert_eq!(flow_rows.len(), 2, "{listed}");
    for (row, install) in flow_rows.iter().zip(["install-A", "install-B"]) {
        assert_eq!(
            row["holder"],
            json!({"kind":"flow","flow_id":"daily-fetch","flow_version":7,"flow_install_id":install})
        );
        assert_eq!(row["methods"], json!(["GET"]));
        assert_eq!(row["scope"], "api_key");
        assert_eq!(row["subject_label"], "key");
        // A flow grant has no wall-clock expiry and belongs to no agent.
        assert!(row.get("expires_at_ms").is_none(), "{row}");
        assert!(row.get("agent_id").is_none(), "{row}");
        assert_eq!(row["card_ref"], "flow-card");
    }
    assert_ne!(flow_rows[0]["id"], flow_rows[1]["id"]);
    // The agent grant keeps exactly the shape it had, and the agent filter excludes flow
    // grants outright: they belong to an installed version, never to an agent.
    let filtered = store.secret_permissions_list(Some("agent-A"), NOW).unwrap();
    assert_eq!(
        filtered["grants"].as_array().unwrap().len(),
        1,
        "{filtered}"
    );
    assert_eq!(filtered["grants"][0]["holder"]["kind"], "agent");
}

#[test]
fn permissions_list_omits_methods_for_a_flow_site_login() {
    let (_root, store) = rig("flow-permissions-login", 92);
    seed_secret(&store, "login", INC, true);
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,flow_code_hash,flow_install_id,methods,granted_at_ms,envelope_sha256) VALUES ('flow-login','login',?1,'daily-fetch',7,?2,'install-A',NULL,10,'digest')",
                rusqlite::params![INC, CODE_HASH],
            )?;
            Ok(())
        })
        .unwrap();
    let listed = store.secret_permissions_list(None, NOW).unwrap();
    let row = &listed["grants"][0];
    assert_eq!(row["scope"], "site_login");
    assert_eq!(
        row["holder"],
        json!({"kind":"flow","flow_id":"daily-fetch","flow_version":7,"flow_install_id":"install-A"})
    );
    assert!(row.get("methods").is_none(), "{row}");
}

#[test]
fn secret_list_carries_an_agents_id_and_a_flows_identity() {
    let (_root, store) = rig("flow-secret-list", 93);
    seed_secret(&store, "key", INC, false);
    seed_secret(&store, "login", LOGIN_INC, true);
    seed_agent_grant(&store, "agent-grant", "key", Some("agent-A"));
    seed_agent_grant(&store, "anonymous-grant", "login", None);
    seed_flow_grant(&store, "flow-a", "key", "install-A");
    let listed = store.secret_phone_operation(
        FP,
        Some("pair-A"),
        NOW,
        &PhoneOperation::List,
        || true,
        || NOW,
    );
    // The phone preflight refuses an unregistered device, which is the only reason this
    // store answers without a registered key: check that too, then register and list.
    assert!(listed.is_err(), "{listed:?}");
    store
        .store
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO secret_phone_keys (fingerprint,pairing_id,deposit_pub,approval_pub,created_at_ms) VALUES (?1,'pair-A',zeroblob(32),zeroblob(65),1)",
                [FP],
            )?;
            Ok(())
        })
        .unwrap();
    let listed = store
        .secret_phone_operation(
            FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::List,
            || true,
            || NOW,
        )
        .unwrap();
    let secrets = listed["secrets"].as_array().unwrap();
    let key = secrets.iter().find(|s| s["name"] == "key").unwrap();
    let login = secrets.iter().find(|s| s["name"] == "login").unwrap();
    assert_eq!(key["grants"][0]["agent_id"], "agent-A");
    // An agent-less grant still names the key, as null, so the phone can render one shape.
    assert_eq!(login["grants"][0]["agent_id"], Value::Null);
    assert!(login["grants"][0].get("agent_id").is_some());
    let flow = &key["flow_grants"][0];
    assert_eq!(
        flow,
        &json!({
            "grant_id":"flow-a",
            "flow":{"flow_id":"daily-fetch","version":7,"install_id":"install-A"},
            "duration":"version",
            "methods":["GET"],
            "last_use_ms":12
        })
    );
    assert!(flow.get("scope").is_none() && flow.get("coverage").is_none());
    assert!(flow.get("expires_at_ms").is_none());
    assert!(login["flow_grants"].as_array().unwrap().is_empty());
}

#[test]
fn a_grant_approved_for_an_agent_lists_that_exact_agent_id() {
    // The seeded grants above exercise the reader; this one starts from the statement an
    // agent really asks for, so `secret.list` cannot drift from what the approval stored.
    let (_root, store) = list_setup("flow-agent-id");
    seed(
        &store,
        "key",
        &scope(),
        &SecretMaterial::ApiKey(Secret::new(b"material-canary".to_vec())),
    );
    let request = use_reply(&store, &call(), NOW);
    assert_eq!(request["status"], "approval_required", "{request}");
    let statement = URL_SAFE_NO_PAD
        .decode(request["statement_b64url"].as_str().unwrap())
        .unwrap();
    let envelope = envelope(
        vec![json!({
            "request_id":request["request_id"],
            "statement_sha256":phone::hex(&payload_hash(&statement)),
        })],
        "permanent",
        NOW,
    );
    let approved = phone(&store, &signed(&envelope, false), NOW).unwrap();
    assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
    let stored_agent: Option<String> = store
        .store
        .with_conn(|conn| conn.query_row("SELECT agent_id FROM secret_grants", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(stored_agent.as_deref(), Some("agent-A"));
    let listed = store
        .secret_phone_operation(
            FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::List,
            || true,
            || NOW,
        )
        .unwrap();
    assert_eq!(listed["secrets"][0]["grants"][0]["agent_id"], "agent-A");
}

#[test]
fn secret_worker_agent_vectors_are_emitted_by_real_statements_and_listing() {
    const REQUEST_ID: &str = "01HF7YAT000000000000000001";
    const ASKER: &str = "fed-computer:11111111111111111111111111111111";
    let mut worker = call();
    worker.scope.kind = "worker".into();
    worker.scope.scope_ref = "W".into();
    // The module derives this display attribution from a worker stamp's
    // on_behalf_of_agent; the core stores it without granting head authority.
    worker.agent_id = Some("agent_x".into());
    let multi_host = SecretScope::ApiKeyRules {
        rules: vec![
            agent_secret::SecretRule {
                port: None,
                host: "x.test".into(),
                path_prefix: Some("/repos/a".into()),
            },
            agent_secret::SecretRule {
                port: None,
                host: "y.test".into(),
                path_prefix: None,
            },
        ],
        location: "header:X-Api-Key".into(),
    };
    let local =
        agent_secret::approval_statement(REQUEST_ID, MEMBER, INC, &worker, &scope(), NOW + 600_000);
    let forwarded = agent_secret::approval_statement_for_asker(
        REQUEST_ID,
        MEMBER,
        INC,
        &worker,
        &scope(),
        NOW + 600_000,
        ASKER,
    );
    let extended = agent_secret::approval_statement(
        REQUEST_ID,
        MEMBER,
        INC,
        &worker,
        &multi_host,
        NOW + 600_000,
    );
    let mut anonymous = call();
    anonymous.scope = worker.scope.clone();
    anonymous.agent_id = None;
    let unnamed = agent_secret::approval_statement(
        REQUEST_ID,
        MEMBER,
        INC,
        &anonymous,
        &scope(),
        NOW + 600_000,
    );
    let mut vectors = Vec::new();
    for (case, statement, version, expected_agent) in [
        (
            "worker-local-v1",
            local,
            "ck-secret-use-statement/v1",
            json!("agent_x"),
        ),
        (
            "worker-forwarded-v2",
            forwarded,
            "ck-secret-use-statement/v2",
            json!("agent_x"),
        ),
        (
            "worker-multi-host-v3",
            extended,
            "ck-secret-use-statement/v3",
            json!("agent_x"),
        ),
        (
            "worker-without-agent",
            unnamed,
            "ck-secret-use-statement/v1",
            Value::Null,
        ),
    ] {
        assert_eq!(statement["v"], version);
        assert_eq!(statement.get("agent_id"), Some(&expected_agent));
        assert_eq!(statement["scope"]["kind"], "worker");
        let bytes = serde_json::to_vec(&statement).unwrap();
        vectors.push(json!({
            "case": case, "statement": statement,
            "statement_b64url": URL_SAFE_NO_PAD.encode(&bytes),
            "statement_sha256": phone::hex(&payload_hash(&bytes)),
        }));
    }

    let (_root, store) = list_setup("worker-agent-vectors");
    seed(
        &store,
        "key",
        &scope(),
        &SecretMaterial::ApiKey(Secret::new(b"material-canary".to_vec())),
    );
    let asked = use_reply(&store, &worker, NOW);
    assert_eq!(asked["status"], "approval_required", "{asked}");
    let statement = URL_SAFE_NO_PAD
        .decode(asked["statement_b64url"].as_str().unwrap())
        .unwrap();
    let approval = envelope(
        vec![json!({
            "request_id": asked["request_id"],
            "statement_sha256": phone::hex(&payload_hash(&statement)),
        })],
        "permanent",
        NOW,
    );
    let approved = phone(&store, &signed(&approval, false), NOW).unwrap();
    assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
    let listed = phone(&store, &PhoneOperation::List, NOW).unwrap();
    let mut row = listed["secrets"][0]["grants"][0].clone();
    assert_eq!(row["agent_id"], "agent_x");
    assert_eq!(row["scope"]["kind"], "worker");
    assert!(row["grant_id"].is_string());
    // Approval generates a fresh random grant id. Only that opaque id is replaced
    // for the phone fixture; all other fields are the real secret.list row.
    row["grant_id"] = json!("01HF7YAT000000000000000002");
    vectors.push(json!({"case":"worker-grant-secret-list", "grant":row}));
    let emitted = json!({"vectors":vectors});
    let pinned = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/secret-worker-agent-v1.json");
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::write(&pinned, serde_json::to_vec_pretty(&emitted).unwrap()).unwrap();
        println!("emitted worker agent statement and listing vectors");
    } else {
        let expected: Value = serde_json::from_slice(
            &std::fs::read(&pinned).expect("pinned worker agent statement and listing vectors"),
        )
        .unwrap();
        assert_eq!(
            emitted, expected,
            "vault-emitted worker agent vectors changed"
        );
    }
}

/// The phone changes a synced secret with the versions its list shows, so its rows carry
/// Desktop's `sync` and `sync_conflict`. A paired desktop app's rows don't, and neither
/// does a secret kept on this computer only.
#[test]
fn only_a_phones_secret_list_carries_the_sync_members_desktop_gets() {
    use crate::federation::{ApproverClass, ApproverDevice, ApproverPairing, PhoneProof};
    use crate::store::SyncReadContext;
    use base64::engine::general_purpose::STANDARD;
    use sha2::{Digest, Sha256};
    const OWN: &str = "cccccccccccccccccccccccccccccccc";
    let (_root, store) = list_setup("secret-list-sync");
    let publish = |owner: &str, item: &str, value: &[u8]| {
        let material = SecretMaterial::ApiKey(value.to_vec().into());
        let list = json!({"kind":"list","generation":"1","notes":[],
            "items":[{"item_id":item,"owner":owner,"name":{"domain":"secret","id":"shared"},
                "version":1,"created_at_ms":10,"value":{"kind":"agent_api_key",
                    "scope":{"host":"x.test","path_prefix":"","location":"authorization_bearer"},
                    "material":STANDARD.encode(agent_secret::deposit_plaintext(&material).expose())}}],
            "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
        store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: owner,
                    stream_key: "fixture",
                    writer_box: owner,
                    own_box: OWN,
                    generation: 1,
                },
                &serde_json::to_vec(&list).unwrap(),
            )
            .unwrap();
    };
    let approval_pub = signer()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let app = |op: &PhoneOperation| {
        store.secret_approver_operation(
            ApproverDevice {
                class: ApproverClass::App,
                fingerprint: FP,
            },
            Some(&ApproverPairing {
                id: "pair-app".into(),
                approval_key_fingerprint: Some(format!("{:x}", Sha256::digest(&approval_pub))),
                phone_proof: PhoneProof::Unreported,
            }),
            NOW,
            op,
            || true,
            || NOW,
        )
    };
    app(&PhoneOperation::Register {
        deposit_pub: vec![2; 32],
        approval_pub: approval_pub.clone(),
    })
    .unwrap();
    publish(&"a".repeat(32), &"1".repeat(32), b"first");
    for conflicting in [false, true] {
        if conflicting {
            publish(&"b".repeat(32), &"2".repeat(32), b"second");
        }
        let phone = phone(&store, &PhoneOperation::List, NOW).unwrap();
        let desktop = store.secret_desktop_list(|| NOW).unwrap();
        assert_eq!(phone, desktop);
        let row = &phone["secrets"][0];
        assert_eq!(
            row["sync"]["items"].as_array().unwrap().len(),
            1 + usize::from(conflicting)
        );
        assert_eq!(row.get("sync_conflict").is_some(), conflicting);
        let mut without = phone.clone();
        let row = without["secrets"][0].as_object_mut().unwrap();
        row.remove("sync");
        row.remove("sync_conflict");
        assert_eq!(app(&PhoneOperation::List).unwrap(), without);
    }
    let items = store.sync_items_for("secret", "shared").unwrap().unwrap();
    let op = serde_json::from_value(json!({"op":"admin.secret_set_this_computer_only","v":1,
        "name":"shared","this_computer_only":true,"items":items}))
    .unwrap();
    let exempt = crate::admin_approval::ApprovalContext::Exempt;
    crate::admin_ops::apply(&store, op, "fixture", exempt).unwrap();
    let kept = phone(&store, &PhoneOperation::List, NOW).unwrap();
    assert_eq!(kept["secrets"][0]["this_computer_only"], true);
    assert!(kept["secrets"][0].get("sync").is_none(), "{kept}");
}
