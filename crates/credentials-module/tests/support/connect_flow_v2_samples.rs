//! Selector-form flow approvals, recorded from the real vault handlers.

use super::fleet_local::desktop_samples::ScriptedSubc;
use super::*;
use crate::secret_phone::APPROVAL_TEST_CLOCK_MS;
use crate::secret_use::{serve_flow_approval_on_machine, UseAnswer};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use credentials_core::{fleet_record_guard::with_fixed_ids, CredentialKind, VaultRecord};
use rusqlite::OptionalExtension;
use subc_protocol::FrameType;

#[path = "approvals_list_replay.rs"]
mod approvals_list_replay;
#[path = "flow_install_status_samples.rs"]
mod flow_install_status_samples;
#[path = "permissions_entry_row_samples.rs"]
mod permissions_entry_row_samples;

const SET: &str = "connect-flow-v2.1";
const NOW: i64 = 1_800_000_000_000;
const MEMBER: &str = SAMPLE_MEMBER;
const CONNECT_V1: &str = "ck-secret-flow-connect-statement/v1";
const CONNECT_V2: &str = "ck-secret-flow-connect-statement/v2";
const CREDENTIAL_V1: &str = "ck-secret-flow-credential-statement/v1";
const CREDENTIAL_V2: &str = "ck-secret-flow-credential-statement/v2";
/// The phone's Connected Devices fingerprint; its route is `fed-phone:<this>`.
const PHONE: &str = "11111111111111111111111111111111";
const PAIRING: &str = "pair-A";
/// Synthetic credential material, which the sample must never carry.
const SAVED_KEY_MATERIAL: &[u8] = b"fixture";

/// The approval key the phone registers with each vault through `secret.phone_keys_register`.
fn registered_key() -> SigningKey {
    SigningKey::from_slice(&[0x6b; 32]).unwrap()
}

fn public(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `method` on the phone's route, through the handler the route calls, with Connected
/// Devices listing the phone's pairing and the clock fixed at `NOW`.
async fn phone(rig: &Rig, method: &str, params: &Value) -> Value {
    let prev = APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
    let answer = crate::secret_phone::serve_with_lookup(
        Arc::clone(&rig.store),
        PHONE,
        Some("production"),
        method,
        params,
        tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE,
        async {
            Some(json!({"devices":[{"class":"phone","fingerprint":PHONE,"pairing_id":PAIRING}]}))
        },
    )
    .await;
    APPROVAL_TEST_CLOCK_MS.set(prev);
    let crate::secret_phone::PhoneAnswer::Reply(reply) = answer else {
        panic!("{method}: expected a phone reply");
    };
    reply
}

/// Register the phone's deposit and approval keys with `rig`'s vault.
async fn register(rig: &Rig) -> Value {
    let params =
        json!({"deposit_pub":hex(&[0x42; 32]), "approval_pub":hex(&public(&registered_key()))});
    let reply = phone(rig, "secret.phone_keys_register", &params).await;
    assert_eq!(reply, json!({"status":"stored"}));
    json!({"method":"secret.phone_keys_register", "request":params, "reply":reply})
}

/// `secret.request_flow_approval` as Automations sends it.
fn flow_ask_at(rig: &Rig, request: &Value, now: i64) -> Value {
    flow_ask_at_on_machine(rig, MIGRATION_MACHINE, request, now)
}

fn flow_ask_at_on_machine(rig: &Rig, machine: &str, request: &Value, now: i64) -> Value {
    let UseAnswer::Reply(reply) = serve_flow_approval_on_machine(
        &rig.store,
        Some(machine),
        Some(&subc_protocol::Principal::Reserved {
            module_id: "basal".into(),
        }),
        request,
        || now,
    ) else {
        panic!("expected a flow request reply");
    };
    json!({"method":"secret.request_flow_approval", "request":request, "reply":reply})
}

/// Ask for a connection item and return the vault's statement reply under a fixed request id.
///
/// The vault draws 80 random bits for a statement's request id, and the phone signs that id,
/// so a sample must fix it before the phone answers. The first ask files the statement; the
/// test then renames the filed request to an id that keeps the drawn time part and ends in
/// `serial`, in every table that holds it, with the statement bytes rewritten to match. The
/// recorded reply is the second ask's: the vault hands back a request it filed for the same
/// item only when the stored statement equals the one it would build for that id, so the
/// recording proves the rewritten bytes are the vault's own.
fn ask_entry(rig: &Rig, request: &Value, serial: u8) -> Value {
    ask_entry_on_machine(rig, MIGRATION_MACHINE, request, serial)
}

fn sample_entry(rig: &Rig, request: &Value, serial: u8) -> Value {
    ask_entry_on_machine(rig, SAMPLE_MACHINE, request, serial)
}

fn ask_entry_on_machine(rig: &Rig, machine: &str, request: &Value, serial: u8) -> Value {
    let first = flow_ask_at_on_machine(rig, machine, request, NOW)["reply"].clone();
    assert_eq!(first["status"], "approval_required", "{first}");
    let drawn = first["request_id"].as_str().unwrap().to_owned();
    let fixed = format!("{}{:016}", &drawn[..10], serial);
    let statement = String::from_utf8(
        URL_SAFE_NO_PAD
            .decode(first["statement_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
    .replace(&drawn, &fixed)
    .into_bytes();
    let db = rig.db();
    db.execute_batch("PRAGMA foreign_keys = OFF; BEGIN;")
        .unwrap();
    db
        .execute(
            "UPDATE flow_entry_requests SET request_id = ?1, statement_bytes = ?2 WHERE request_id = ?3",
            rusqlite::params![fixed, statement, drawn],
        )
        .unwrap();
    db
        .execute(
            "UPDATE secret_filed_requests SET request_id = ?1, statement_bytes = ?2, statement_sha256 = ?3
              WHERE request_id = ?4",
            rusqlite::params![fixed, statement, sha256_hex(&statement), drawn],
        )
        .unwrap();
    db.execute(
        "UPDATE secret_filed_request_generations SET request_id = ?1 WHERE request_id = ?2",
        rusqlite::params![fixed, drawn],
    )
    .unwrap();
    db.execute_batch("COMMIT;").unwrap();

    let call = flow_ask_at_on_machine(rig, machine, request, NOW);
    let reply = &call["reply"];
    assert_eq!(reply["status"], "approval_required", "{call}");
    assert_eq!(reply["request_id"], fixed.as_str());
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(reply["statement_b64url"].as_str().unwrap())
            .unwrap(),
        statement
    );
    assert_eq!(reply["expires_at_ms"], first["expires_at_ms"]);
    json!({"method":call["method"], "request":call["request"], "reply":reply,
        "statement":serde_json::from_slice::<Value>(&statement).unwrap()})
}

/// The phone's `secret.approve` params for the statement in `reply`: an envelope naming
/// `fingerprint` as its signer, signed by `key`.
fn approval_envelope(reply: &Value, fingerprint: &str) -> Vec<u8> {
    let statement = URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![credentials_core::agent_secret::ApprovalItem {
            request_id: reply["request_id"].as_str().unwrap().into(),
            statement_sha256: sha256_hex(&statement),
        }],
        decision: "allow".into(),
        duration: "version".into(),
        grant_expires_at_ms: 0,
        device_fingerprint: fingerprint.into(),
        issued_at_ms: u64::try_from(NOW).unwrap(),
    }
    .canonical_bytes()
    .unwrap()
}

fn approve_params(reply: &Value, fingerprint: &str, key: &SigningKey) -> Value {
    sign(&approval_envelope(reply, fingerprint), key)
}

fn sign(envelope: &[u8], key: &SigningKey) -> Value {
    // RFC 6979 signatures: the same key and bytes give the same signature on every run.
    let signature: Signature = key.sign(envelope);
    json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(envelope),
        "signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
}

/// What the vault holds for the connection request after an answer: whether the request is
/// consumed, how many connection grants exist, and how many answers it saved for resends.
fn vault_after(rig: &Rig, request_id: &str) -> Value {
    let db = rig.db();
    let consumed: Option<bool> = db
        .query_row(
            "SELECT consumed FROM flow_entry_requests WHERE request_id = ?1",
            [request_id],
            |row| row.get(0),
        )
        .optional()
        .unwrap();
    let count = |table| {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    json!({"request_consumed":consumed, "flow_entry_grants":count("flow_entry_grants"),
        "saved_approval_replies":count("secret_approval_replies")})
}

fn approve_call(params: &Value, reply: &Value, after: Value) -> Value {
    json!({"method":"secret.approve", "request":params, "reply":reply, "vault_after":after})
}

fn init(rig: &Rig, fleet: bool) {
    rig.store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    if fleet {
        rig.db()
            .execute_batch(&format!(
                "BEGIN; UPDATE secret_permission_state SET mode='fleet';
             INSERT OR IGNORE INTO settings (name, value, updated_at_ms)
               VALUES ('fleet.current', '{MIGRATION_FLEET}', 0); COMMIT;"
            ))
            .unwrap();
    }
}

/// Count the signer before issuing statements so each filing records its current generation.
fn count_key(rig: &Rig, key: &SigningKey) -> String {
    let public = public(key);
    let fingerprint = sha256_hex(&public);
    rig.db().execute(
        "INSERT INTO fleet_counted_device_keys (fingerprint,public_key,fleet_since_ms,is_local,state, answer_since_ms)
         VALUES (?1,?2,100,0,'counting', 100)",
        rusqlite::params![fingerprint, public],
    ).unwrap();
    fingerprint
}

fn api_request(provider: &str, fields: Value) -> Value {
    let host = credentials_core::catalog::PROVIDER_CATALOG
        .api_key_provider(provider)
        .unwrap()
        .hosts[0];
    let mut request = json!({"flow":{"flow_id":"daily-fetch", "version":7,
        "code_hash":"0123456789abcdef".repeat(4), "install_id":"install-A"},
        "target":{"scheme":"https","host":host,"path":"/v1"},
        "methods":["GET"], "client_features":["flow-install-grants"]});
    request
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    request
}

fn connection_request(provider: &str) -> Value {
    api_request(
        provider,
        json!({"name":provider, "provider":provider, "connect_ref":"new-key"}),
    )
}

fn saved_key_id() -> &'static str {
    credentials_core::catalog::PROVIDER_CATALOG
        .api_key_provider("openai")
        .unwrap()
        .default_id
}

fn record() -> VaultRecord {
    VaultRecord::new_static(
        CredentialKind::ApiKey,
        "operator",
        SAVED_KEY_MATERIAL.to_vec(),
        None,
    )
}

fn saved_key_ask(rig: &Rig, fixed_ids: u128) -> Value {
    saved_key_ask_on_machine(rig, MIGRATION_MACHINE, fixed_ids)
}

fn saved_key_ask_on_machine(rig: &Rig, machine: &str, fixed_ids: u128) -> Value {
    rig.store.create(saved_key_id(), &record()).unwrap();
    let request = api_request(
        "openai",
        json!({"name":"fetch-key", "credential":saved_key_id()}),
    );
    let call = with_fixed_ids(fixed_ids, || {
        flow_ask_at_on_machine(rig, machine, &request, NOW)
    });
    let payload: Value =
        serde_json::from_slice(&decoded(&call["reply"]["grant"]["payload_b64url"])).unwrap();
    assert_eq!(
        payload["rows"][0]["subject"]["id"],
        format!("credential:{}", saved_key_id())
    );
    call
}

fn case(name: &str, vault: &str, calls: Vec<Value>) -> Value {
    json!({"case":name, "vault":vault, "calls":calls})
}

fn id(call: &Value) -> &str {
    call["reply"]["request_id"].as_str().unwrap()
}

fn assert_statement(call: &Value, tag: &str, mode: Option<&str>) {
    assert_eq!(call["statement"]["v"], tag);
    assert_eq!(
        call["statement"].get("mode"),
        mode.map(|mode| json!(mode)).as_ref()
    );
    assert_eq!(call["statement"]["durations"], json!(["version"]));
}

fn grant_reply(request_id: &str) -> Value {
    json!({"results":[{"request_id":request_id, "outcome":"granted"}]})
}

fn refusal(request_id: &str, code: &str) -> Value {
    json!({"results":[{"request_id":request_id, "outcome":"refused", "code":code}]})
}

async fn approve_phone(
    rig: &Rig,
    call: &Value,
    fingerprint: &str,
    key: &SigningKey,
    expected: Value,
) -> Value {
    let params = approve_params(&call["reply"], fingerprint, key);
    let reply = phone(rig, "secret.approve", &params).await;
    assert_eq!(reply, expected);
    approve_call(&params, &reply, vault_after(rig, id(call)))
}

async fn fleet_phone_cases(consent: &SigningKey) -> Vec<Value> {
    let rig = Rig::new(vec![]);
    init(&rig, true);
    let fingerprint = count_key(&rig, consent);
    let registration = register(&rig).await;
    let mut request = connection_request("anthropic");
    let features = request
        .as_object_mut()
        .unwrap()
        .remove("client_features")
        .unwrap();
    let undeclared = sample_entry(&rig, &request, 1);
    assert_statement(&undeclared, CONNECT_V2, Some("fleet"));
    assert!(undeclared["reply"].get("grant").is_none());
    request["client_features"] = features;
    let declared = sample_entry(&rig, &request, 1);
    assert_eq!(declared["reply"], undeclared["reply"]);
    let saved = saved_key_ask_on_machine(&rig, SAMPLE_MACHINE, 0x0202_0000);
    let payload: Value =
        serde_json::from_slice(&decoded(&saved["reply"]["grant"]["payload_b64url"])).unwrap();
    assert_distinct_computer_ids(
        &decoded(&declared["reply"]["statement_b64url"]),
        &payload["rows"][0]["holder"]["machine_id"],
    );

    let before = vault_after(&rig, id(&declared));
    assert_eq!(
        before,
        json!({"request_consumed":false, "flow_entry_grants":0, "saved_approval_replies":0})
    );
    let wrong_key = approve_phone(
        &rig,
        &declared,
        &fingerprint,
        &registered_key(),
        json!({"error":{"code":"approval_invalid","class":"permanent"}}),
    )
    .await;
    assert_eq!(wrong_key["vault_after"], before);
    let wrong_fingerprint = approve_phone(
        &rig,
        &declared,
        PHONE,
        &registered_key(),
        refusal(id(&declared), "approval_key_unknown"),
    )
    .await;
    assert_eq!(wrong_fingerprint["vault_after"], before);
    let approved = approve_phone(
        &rig,
        &declared,
        &fingerprint,
        consent,
        grant_reply(id(&declared)),
    )
    .await;
    assert_eq!(
        approved["vault_after"],
        json!({"request_consumed":true, "flow_entry_grants":1, "saved_approval_replies":1})
    );

    vec![
        case("connection-item", "fleet", vec![registration, undeclared]),
        case("declared-connection-only", "fleet", vec![declared.clone()]),
        case(
            "mixed-flow-and-connection-batch",
            "fleet",
            vec![saved, declared],
        ),
        case(
            "registered-key-refused",
            "fleet",
            vec![wrong_key, wrong_fingerprint],
        ),
        case("consent-key-granted", "fleet", vec![approved]),
    ]
}

async fn switch_case(consent: &SigningKey) -> Value {
    use super::super::secret_switch::{all_readers, ready, start};

    let f = ready().await;
    let rig = &f.rig;
    init(rig, false);
    let connection = sample_entry(rig, &connection_request("anthropic"), 2);
    assert_statement(&connection, CONNECT_V1, None);
    let request_id = id(&connection);
    let switched = start(&f, &all_readers()).await.unwrap();
    assert_eq!(switched["switched"], true);
    assert_eq!(switched["consumed_requests"], json!([request_id]));
    let db = rig.db();
    let filed_mode: String = db
        .query_row(
            "SELECT mode FROM secret_filed_requests WHERE request_id=?1",
            [request_id],
            |r| r.get(0),
        )
        .unwrap();
    let after_switch = vault_after(rig, request_id);
    assert_eq!(filed_mode, "forwarded");
    assert_eq!(after_switch["request_consumed"], true);
    let fingerprint = count_key(rig, consent);
    let reply = approve_phone(
        rig,
        &connection,
        &fingerprint,
        consent,
        refusal(request_id, "mode_changed"),
    )
    .await;
    assert_eq!(reply["vault_after"], after_switch);

    // Filing the replacement removes the consumed pending row, leaving only the retained statement.
    let _ = flow_ask_at_on_machine(rig, SAMPLE_MACHINE, &connection_request("anthropic"), NOW);
    let late = approve_phone(
        rig,
        &connection,
        &fingerprint,
        consent,
        refusal(request_id, "mode_changed"),
    )
    .await;
    assert_eq!(late["vault_after"]["request_consumed"], Value::Null);
    assert_eq!(late["vault_after"]["flow_entry_grants"], 0);
    case(
        "v1-superseded-after-switch",
        "forwarded-to-fleet",
        vec![
            connection,
            json!({"switch":{"consumed_requests":switched["consumed_requests"], "retained_mode":filed_mode}}),
            reply,
            late,
        ],
    )
}

/// The wire envelope carries only the hash. Seed the crafted v2 bytes in the request row so
/// the handler resolves the wrong-mode statement rather than just refusing an unknown hash.
async fn home_refuses_v2(rig: &Rig, original: &Value, tag: &str) -> Value {
    let mut crafted = original.clone();
    crafted["statement"]["v"] = json!(tag);
    crafted["statement"]["mode"] = json!("fleet");
    crafted["statement"].sort_all_objects();
    let bytes = serde_json::to_vec(&crafted["statement"]).unwrap();
    crafted["reply"]["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(&bytes));
    rig.db()
        .execute(
            "UPDATE flow_entry_requests SET statement_bytes=?1 WHERE request_id=?2",
            rusqlite::params![bytes, id(original)],
        )
        .unwrap();
    let before = vault_after(rig, id(original));
    let approval = approve_phone(
        rig,
        &crafted,
        PHONE,
        &registered_key(),
        refusal(id(original), "mode_changed"),
    )
    .await;
    assert_eq!(
        approval["vault_after"]["request_consumed"],
        before["request_consumed"]
    );
    assert_eq!(
        approval["vault_after"]["flow_entry_grants"],
        before["flow_entry_grants"]
    );
    json!({"crafted_statement":crafted["statement"], "approval":approval})
}

async fn home_connection_cases() -> [Value; 2] {
    let home = Rig::new(vec![]);
    init(&home, false);
    let registered = register(&home).await;
    let call = sample_entry(&home, &connection_request("anthropic"), 3);
    assert_statement(&call, CONNECT_V1, None);
    let approved = approve_phone(
        &home,
        &call,
        PHONE,
        &registered_key(),
        grant_reply(id(&call)),
    )
    .await;
    assert_eq!(approved["vault_after"]["flow_entry_grants"], 1);
    let other = sample_entry(&home, &connection_request("openai"), 4);
    assert_statement(&other, CONNECT_V1, None);
    let refused = home_refuses_v2(&home, &other, CONNECT_V2).await;
    [
        case(
            "home-v1-registered-key-granted",
            "forwarded",
            vec![registered, call, approved],
        ),
        case(
            "home-connection-v2-refused",
            "forwarded",
            vec![other, refused],
        ),
    ]
}

/// The `secret.use` of a run of the automation in `request`, on its own route.
async fn automation_uses_key(rig: &Rig, request: &Value) -> Value {
    let flow = &request["flow"];
    let params = json!({"provider":request["provider"], "method":"GET",
        "target":{"scheme":"https", "host":request["target"]["host"], "port":443, "path":"/v1/models"},
        "stamp":{"owner":{"kind":"reserved", "module_id":"prefrontal-core"}, "ref":"H",
            "scope_epoch":7, "kind":"head", "owner_authorized":true,
            "attributes":{"agent_id":"agent-A", "flow_id":flow["flow_id"],
                "flow_version":flow["version"], "flow_code_hash":flow["code_hash"],
                "flow_install_id":flow["install_id"]}}});
    rig.bind_basal().await;
    let frame = rig.request("secret.use", params).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    body["result"].clone()
}

async fn bound_case(fleet: bool, key: &SigningKey, serial: u8) -> Value {
    let rig = Rig::new(vec![]);
    init(&rig, fleet);
    let fingerprint = if fleet {
        count_key(&rig, key)
    } else {
        PHONE.to_owned()
    };
    let registration = register(&rig).await;
    let request = connection_request("openai");
    let first = sample_entry(&rig, &request, serial);
    let initial_approval =
        approve_phone(&rig, &first, &fingerprint, key, grant_reply(id(&first))).await;
    rig.store
        .create_login_key_with_connect_ref(
            credentials_core::catalog::PROVIDER_CATALOG,
            saved_key_id(),
            &record(),
            "new-key",
            "sample",
            None,
            credentials_core::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();
    let incarnation = "00000000000000000000000000000007";
    rig.store
        .force_credential_incarnation_for_test(saved_key_id(), incarnation);
    let db = rig.db();
    for table in ["flow_connect_bindings", "flow_entry_grants"] {
        assert_eq!(
            db.execute(
                &format!("UPDATE {table} SET incarnation=?1 WHERE credential_id=?2"),
                [incarnation, saved_key_id()]
            )
            .unwrap(),
            1
        );
    }
    let bound = sample_entry(&rig, &request, serial + 1);
    let (tag, mode) = if fleet {
        (CREDENTIAL_V2, Some("fleet"))
    } else {
        (CREDENTIAL_V1, None)
    };
    assert_statement(&bound, tag, mode);
    assert_eq!(
        bound["statement"]["credential"],
        json!({"id":saved_key_id(), "incarnation":incarnation, "name":"openai"})
    );
    let (name, vault, approval) = if fleet {
        let query = json!({"flow_install_id":"install-A", "flow_version":7,
            "flow_code_hash":"0123456789abcdef".repeat(4)});
        let before = flow_install_status_samples::status(&rig, &query, NOW);
        assert_eq!(
            before["items"],
            json!([
                {"kind":"connect", "name":"openai", "state":"granted", "bound":true},
                {"kind":"credential", "name":"openai", "state":"pending", "request_id":id(&bound)}
            ])
        );
        let released = json!({"status":"released", "kind":"agent_api_key",
            "key_b64url":URL_SAFE_NO_PAD.encode(SAVED_KEY_MATERIAL), "location":"authorization_bearer"});
        assert_eq!(automation_uses_key(&rig, &request).await, released);
        let approval =
            approve_phone(&rig, &bound, &fingerprint, key, grant_reply(id(&bound))).await;
        assert_eq!(approval["vault_after"]["request_consumed"], true);
        assert_eq!(approval["vault_after"]["flow_entry_grants"], 1);
        let after = flow_install_status_samples::status(&rig, &query, NOW);
        assert_eq!(
            after["items"],
            json!([
                {"kind":"credential", "name":"openai", "state":"granted"}
            ])
        );
        // The next run still gets the key.
        assert_eq!(automation_uses_key(&rig, &request).await, released);
        ("fleet-bound-credential-v2-granted", "fleet", approval)
    } else {
        (
            "home-credential-v2-refused",
            "forwarded",
            home_refuses_v2(&rig, &bound, CREDENTIAL_V2).await,
        )
    };
    case(
        name,
        vault,
        vec![registration, first, initial_approval, bound, approval],
    )
}

async fn approve_desktop(rig: &Rig, entry: &Value) -> Value {
    let mut subc = ScriptedSubc::attach(rig);
    approve_desktop_with(rig, entry, &mut subc).await
}

async fn approve_desktop_with(rig: &Rig, entry: &Value, subc: &mut ScriptedSubc) -> Value {
    rig.store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let request_id = id(entry);
    let before = vault_after(rig, request_id);
    let fingerprint = MEMBER.strip_prefix("fed-computer:").unwrap();
    let envelope = approval_envelope(&entry["reply"], fingerprint);
    let params = json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(envelope)});
    let prev = APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
    let mut approval = subc
        .answer_confirmation(rig, &params, true, || {
            assert_eq!(
                vault_after(rig, request_id),
                before,
                "vault wrote before operator.confirm"
            );
        })
        .await;
    APPROVAL_TEST_CLOCK_MS.set(prev);
    assert_eq!(approval["reply"], json!({"result":grant_reply(request_id)}));
    approval["vault_after"] = vault_after(rig, request_id);
    assert_eq!(approval["vault_after"]["request_consumed"], true);
    assert_eq!(
        approval["vault_after"]["flow_entry_grants"],
        before["flow_entry_grants"].as_i64().unwrap() + 1
    );
    approval
}

async fn paired_desktop_case() -> Value {
    use crate::app_approval_samples::{Fixture, ROUTE};

    let (app, key) = Fixture::with_approval_key().await;
    let rig = &app.rig;
    init(rig, true);
    let fingerprint = count_key(rig, &key);
    let entry = sample_entry(rig, &connection_request("anthropic"), 10);
    assert_statement(&entry, CONNECT_V2, Some("fleet"));
    let params = approve_params(&entry["reply"], &fingerprint, &key);
    let reply = app
        .send("secret.approve", &params, NOW, FrameType::Response)
        .await;
    assert_eq!(reply, json!({"result":grant_reply(id(&entry))}));
    let after = vault_after(rig, id(&entry));
    assert_eq!(after["request_consumed"], true);
    assert_eq!(after["flow_entry_grants"], 1);
    let mut approval = approve_call(&params, &reply, after);
    approval["route"] = json!(ROUTE);
    approval["consent_public_key_hex"] = json!(hex(&public(&key)));
    case(
        "paired-desktop-consent-key-granted",
        "fleet",
        vec![entry, approval],
    )
}

async fn mixed_desktop_case() -> Value {
    let mut answers = Answers::with_machine(SAMPLE_MACHINE).await;
    answers.now = NOW;
    let rig = &answers.f.rig;
    init(rig, true);
    let saved = saved_key_ask_on_machine(rig, SAMPLE_MACHINE, 0x0202_0001);
    let entry = sample_entry(rig, &connection_request("anthropic"), 11);
    assert_statement(&entry, CONNECT_V2, Some("fleet"));
    let approval = approve_desktop(rig, &entry).await;
    let grant = &saved["reply"]["grant"];
    let record = decoded(&grant["record_b64url"]);
    let payload = decoded(&grant["payload_b64url"]);
    let record_value: Value = serde_json::from_slice(&record).unwrap();
    let record_id = record_value["id"].as_str().unwrap();
    let good = sign_filed_grant(&record, &payload, &answers.device);
    let other = sign_filed_grant(&record, &payload, &device_key(77));
    let bad = with_wrong_signature(&good, &other);
    let (state, reason) = answers.deliver(&bad).await;
    assert_eq!(
        (state, reason.as_deref()),
        (ResultState::Refused, Some("signature_invalid"))
    );
    let db = rig.db();
    let accepted: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM fleet_accepted_grants WHERE grant_id=?1)",
            [record_id],
            |r| r.get(0),
        )
        .unwrap();
    let rows: i64 = db
        .query_row(
            "SELECT count(*) FROM fleet_grant_rows WHERE grant_id=?1",
            [record_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!accepted);
    assert_eq!(rows, 0);
    let after = vault_after(rig, id(&entry));
    assert_eq!(after, approval["vault_after"]);
    let delivery = json!({"record_id":record_id, "container_b64url":URL_SAFE_NO_PAD.encode(bad),
        "consent_public_key_hex":hex(&public(&answers.device)),
        "result":{"state":"refused", "reason":reason},
        "vault_after":{"connection":after,"saved_key":{"accepted":accepted,"rows":rows}}});
    case(
        "desktop-mixed-install-partial-outcome",
        "fleet",
        vec![saved, entry, approval, delivery],
    )
}

#[tokio::test]
async fn connect_flow_v2_samples_are_pinned() {
    let consent = device_key(0x5a);
    let mut cases = fleet_phone_cases(&consent).await;
    cases.push(switch_case(&consent).await);
    cases.extend(home_connection_cases().await);
    let desktop = Rig::new(vec![]);
    desktop.bind_desktop().await;
    init(&desktop, true);
    let entry = sample_entry(&desktop, &connection_request("anthropic"), 5);
    assert_statement(&entry, CONNECT_V2, Some("fleet"));
    let approval = approve_desktop(&desktop, &entry).await;
    cases.push(case(
        "trusted-desktop-unsigned-granted",
        "fleet",
        vec![entry, approval],
    ));
    cases.push(bound_case(true, &consent, 6).await);
    cases.push(bound_case(false, &registered_key(), 8).await);
    cases.push(paired_desktop_case().await);
    cases.push(mixed_desktop_case().await);

    let samples = json!({"samples":SET, "at_ms":NOW, "vault_member_id":MEMBER,
        "phone":{"fingerprint":PHONE, "pairing_id":PAIRING, "build":"production",
            "registered_approval_public_key_hex":hex(&public(&registered_key())),
            "registered_approval_key_fingerprint":sha256_hex(&public(&registered_key())),
            "consent_public_key_hex":hex(&public(&consent)),
            "consent_key_fingerprint":sha256_hex(&public(&consent))}, "cases":cases});
    let text = samples.to_string();
    for form in [
        URL_SAFE_NO_PAD.encode(SAVED_KEY_MATERIAL),
        hex(SAVED_KEY_MATERIAL),
    ] {
        assert!(!text.contains(&form), "a sample carries secret material");
    }
    crate::phone_sample_pin::pin(SET, "CK_EMIT_SECRET_VECTORS", &samples);
}

#[test]
fn phone_fleet_connect_samples_are_pinned() {
    let cases = include_bytes!("../fixtures/phone-fleet-connect-v1/cases.json");
    let sums = include_str!("../fixtures/phone-fleet-connect-v1/SHA256SUMS");
    assert_eq!(sums, format!("{}  cases.json\n", sha256_hex(cases)));
    let historical: Value = serde_json::from_slice(cases).unwrap();
    assert_eq!(historical["samples"], "phone-fleet-connect-v1");
}
