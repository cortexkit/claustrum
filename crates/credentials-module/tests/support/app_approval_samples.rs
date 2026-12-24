//! Records paired desktop answers from the real route with a scripted Callosum roster.

#[path = "../vectors/vault-app-approval-vectors-v2.1/record.rs"]
mod flow_entries;
#[path = "phone_key_proofs.rs"]
mod phone_key_proofs;
#[path = "secret_approve_digests_samples.rs"]
mod secret_approve_digests_samples;

use super::*;
use crate::{
    manifest_propose::tests::manifest_binding_vectors,
    operator_op_tests::Rig,
    secret_phone::BROKER_ACTION_TEST_CLOCK_MS,
    tests::{
        bind_reserved_route, federation_fixture_support as support, phone_attestation_bind,
        tmp_surface_with_store, SC_FP,
    },
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2},
    agent_secret::{
        self, AgentApprovalSubject, ApprovalEnvelope, AskingScope, SecretMaterial, SecretScope,
    },
    audit::{AuditCtx, AuditOp},
    broker_action::{check_statement, BrokerActionShape},
    key::{MasterKey, MASTER_KEY_LEN},
    secret::Secret,
    store::{AccessRequestOutcome, GrantOperation, SelectorKind},
    test_support::TestTempDir,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use support::{wait_for_signal, Reply, SharedCallosumStandIn};

const FP: &str = "11223344556677889900112233445566";
pub(super) const ROUTE: &str = "fed-app:11223344556677889900112233445566";
const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
const PAIRING: &str = "app-pair-fixture";
const ROSTER: &str = "callosum.paired_devices_read";
const REGISTER: &str = "secret.phone_keys_register";
const ACCESS_ID_INPUT: &[u8] = b"paired desktop access request sample";
const NOW: i64 = 4_000_000_000_000;
const STORE_SEED: u8 = 47;
const RSA_SPKI: &[u8] = include_bytes!("../fixtures/app-approval-rsa/public-key.spki");
const RSA_E3_SPKI: &[u8] = include_bytes!("../fixtures/app-approval-rsa/exponent-three.spki");
const RSA_PKCS8: &[u8] = include_bytes!("../fixtures/app-approval-rsa/synthetic-signing-key.pkcs8");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn signer() -> SigningKey {
    SigningKey::from_slice(&[0x76; 32]).unwrap()
}

fn replacement_signer() -> SigningKey {
    SigningKey::from_slice(&[0x77; 32]).unwrap()
}

fn roster(proof: Option<&str>, pairing: &str) -> Value {
    let mut device = json!({"class":"app", "fingerprint":FP, "pairing_id":pairing});
    if let Some(proof) = proof {
        device["approval_key_fingerprint"] = json!(proof);
    }
    json!({"devices":[device]})
}

fn signed(mut envelope: Value) -> Value {
    envelope.sort_all_objects();
    signed_bytes(&serde_json::to_vec(&envelope).unwrap())
}

fn signed_bytes(bytes: &[u8]) -> Value {
    let signature: Signature = signer().sign(bytes);
    json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(bytes),
        "signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
}

pub(super) struct Fixture {
    pub(super) rig: Rig,
    stand: SharedCallosumStandIn,
    _root: TestTempDir,
}

impl Fixture {
    pub(super) async fn with_approval_key() -> (Self, SigningKey) {
        let fixture = Self::new().await;
        let key = signer();
        let public = key.verifying_key().to_encoded_point(false);
        fixture.answer_roster(roster(Some(&digest(public.as_bytes())), PAIRING));
        (fixture, key)
    }

    pub(super) async fn new() -> Self {
        let (_, store, db_path, root) = tmp_surface_with_store(STORE_SEED);
        let rig = Rig::from_store(store, db_path, root, vec![]);
        let root = support::temp_root("app-approval");
        let stand = SharedCallosumStandIn::start(&root).await;
        assert!(rig
            .admin
            .home()
            .attach_outbound(federation::OutboundClient::for_daemon(
                stand.connection_file(),
                "claustrum",
                Some("app-approval"),
            )));
        rig.store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        rig.store
            .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        rig.store
            .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
            .unwrap();
        let f = Self {
            rig,
            stand,
            _root: root,
        };
        f.bind(ROUTE).await;
        f
    }

    async fn bind(&self, harness: &str) {
        // No peer_build stamp: the desktop proves the key through the Callosum roster.
        bind_reserved_route(
            &self.rig.surface,
            &self.rig.admin,
            &self.rig.routes,
            7,
            1,
            "callosum",
            harness,
        )
        .await;
    }

    fn answer_roster(&self, body: Value) {
        self.stand
            .answer(support::TARGET_MODULE, ROSTER, Reply::Ok(body));
    }

    pub(super) async fn send(
        &self,
        method: &str,
        params: &Value,
        now: i64,
        expect: FrameType,
    ) -> Value {
        let prev = BROKER_ACTION_TEST_CLOCK_MS.replace(Some(now));
        let frame = wait_for_signal(self.rig.request(method, params.clone())).await;
        BROKER_ACTION_TEST_CLOCK_MS.set(prev);
        assert_eq!(frame.header.ty, expect, "{method}");
        serde_json::from_slice(&frame.body).unwrap()
    }

    fn count(&self, sql: &str) -> i64 {
        self.rig.db().query_row(sql, [], |row| row.get(0)).unwrap()
    }
}

fn refusal(code: &str) -> Value {
    json!({"result":{"error":{"code":code,"class":"permanent"}}})
}

fn access_params(f: &Fixture) -> (Value, String) {
    let request_id = digest(ACCESS_ID_INPUT);
    let request_key = "app-sample-access";
    EncryptedStore::fix_access_request_id_for_test(request_key, &request_id);
    let op = AdminOpBody::GrantCreateV2 {
        v: ADMIN_OP_SCHEMA_V2,
        principal_kind: "reserved".into(),
        principal_id: "sample-module".into(),
        selector_kind: SelectorKind::Exact,
        selector: "apikey:sample-access".into(),
        operation: GrantOperation::Read,
    };
    let AccessRequestOutcome::File(filing) = f
        .rig
        .store
        .request_access(request_key, &op, || NOW)
        .unwrap()
    else {
        panic!("the app registration should make the access request fileable");
    };
    assert_eq!(filing.request_id, request_id);
    let hash = digest(&URL_SAFE_NO_PAD.decode(&filing.statement_b64url).unwrap());
    (
        signed(
            json!({"v":"ck-vault-access-envelope/v1", "decision":"allow",
        "device_fingerprint":FP, "issued_at_ms":NOW, "request_id":request_id,
        "statement_sha256":hash}),
        ),
        filing.statement_b64url,
    )
}

fn secret_params(f: &Fixture) -> (Value, String) {
    const INCARNATION: &str = "bb112233445566778899001122334455";
    const REQUEST_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const NAME: &str = "sample-secret";
    const HOST: &str = "approval.example.test";
    const EXPIRY: i64 = NOW + 60_000;
    let db = f.rig.db();
    let scope = SecretScope::ApiKey {
        host: HOST.into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    let key = MasterKey::from_bytes([STORE_SEED; MASTER_KEY_LEN]);
    let blob = agent_secret::seal(
        &key,
        INCARNATION,
        NAME,
        &scope,
        &SecretMaterial::ApiKey(Secret::new(b"inert sample material".to_vec())),
    )
    .unwrap();
    // The sample fixes the incarnation and request id; the production secret put
    // and request creation generate new ids, which would change the signed bytes.
    db.execute(
        "INSERT INTO agent_secrets (name,kind,incarnation,state,host,location,record_version,key_id,envelope,created_at_ms)
         VALUES (?1,'agent_api_key',?2,'active',?3,'authorization_bearer',1,?4,?5,?6)",
        rusqlite::params![NAME, INCARNATION, HOST, key.key_id().to_hex(), blob, NOW],
    ).unwrap();
    let asking = AskingScope {
        owner: "reserved:prefrontal-core".into(),
        kind: "head".into(),
        scope_ref: "fixture".into(),
        epoch: 1,
    };
    let statement = agent_secret::approval_statement_for_asker(
        REQUEST_ID,
        MEMBER,
        INCARNATION,
        AgentApprovalSubject {
            name: NAME,
            scope: &asking,
            coverage: "scope",
            agent_id: None,
        },
        &scope,
        EXPIRY,
        "",
    );
    let bytes = serde_json::to_vec(&statement).unwrap();
    let hash = digest(&bytes);
    db.execute(
        "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,mapped_owner,mapped_kind,mapped_ref,mapped_epoch,coverage,statement_bytes,statement_sha256,request_expires_at_ms)
         VALUES (?1,'approve',?2,?3,?4,?5,?6,?7,1,'scope',?8,?9,?10)",
        rusqlite::params![REQUEST_ID, NAME, INCARNATION, MEMBER, asking.owner, asking.kind, asking.scope_ref, bytes, hash, EXPIRY],
    ).unwrap();
    (
        signed(json!({"v":"ck-secret-use-envelope/v1", "decision":"allow",
        "device_fingerprint":FP, "issued_at_ms":NOW, "duration":"permanent", "grant_expires_at_ms":0,
        "items":[{"request_id":REQUEST_ID,"statement_sha256":hash}]})),
        URL_SAFE_NO_PAD.encode(&bytes),
    )
}

async fn record_response(
    f: &Fixture,
    name: &str,
    method: &str,
    route: &str,
    params: Value,
    expected: Value,
) -> Value {
    let body = f.send(method, &params, NOW, FrameType::Response).await;
    assert_eq!(body, expected, "{name}");
    json!({"name":name,"method":method,"route":route,"params":params,"frame":"response","body":body})
}

async fn record_phone_sample(
    f: &Fixture,
    name: &str,
    method: &str,
    params: Value,
    now: i64,
    expected: Value,
) -> Value {
    let body = f.send(method, &params, now, FrameType::Response).await;
    assert_eq!(body, expected, "{name}");
    json!({"name":name,"method":method,"route":ROUTE,"params":params,"frame":"response","body":body,"at_ms":now})
}

fn sample_case(bytes: &[u8], list: &str, key: &str, name: &str) -> Value {
    let corpus: Value = serde_json::from_slice(bytes).unwrap();
    corpus[list]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case[key] == name)
        .unwrap_or_else(|| panic!("missing phone sample {name}"))
        .clone()
}

fn decode(bytes: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(bytes.as_str().unwrap()).unwrap()
}

fn secret_sample_params(case: &Value) -> (ApprovalEnvelope, Value) {
    let bytes = decode(&case["envelope_b64url"]);
    let mut envelope: ApprovalEnvelope = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(envelope.canonical_bytes().unwrap(), bytes);
    envelope.device_fingerprint = FP.into();
    let params = signed_bytes(&envelope.canonical_bytes().unwrap());
    (envelope, params)
}

fn seed_secret_statement(db: &rusqlite::Connection, fixed: &Value, now: i64) -> String {
    let bytes = decode(&fixed["statement_b64url"]);
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    let name = statement["secret"]["name"].as_str().unwrap();
    let incarnation = statement["secret"]["incarnation"].as_str().unwrap();
    let kind = statement["secret"]["kind"].as_str().unwrap();
    let target = &statement["use"];
    let host = target["host"].as_str();
    let path = target["path_prefix"].as_str();
    let location = target["location"].as_str();
    let origin = target["origin"].as_str();
    let scope = SecretScope::from_columns(kind, host, path, location, origin, None).unwrap();
    let material = if origin.is_some() {
        SecretMaterial::SiteLogin {
            username: Secret::new("inert sample user".into()),
            password: Secret::new("inert sample password".into()),
            otpauth: None,
        }
    } else {
        SecretMaterial::ApiKey(Secret::new(b"inert sample material".to_vec()))
    };
    let key = MasterKey::from_bytes([STORE_SEED; MASTER_KEY_LEN]);
    let blob = agent_secret::seal(&key, incarnation, name, &scope, &material).unwrap();
    db.execute(
        "INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,record_version,key_id,envelope,created_at_ms)
         VALUES (?1,?2,?3,'active',?4,?5,?6,?7,1,?8,?9,?10)",
        rusqlite::params![name, kind, incarnation, host, path, location, origin, key.key_id().to_hex(), blob, now],
    ).unwrap();

    let scope = &statement["scope"];
    let flow = &statement["flow"];
    let methods = target.get("methods").map(Value::to_string);
    let hash = digest(&bytes);
    assert_eq!(fixed["statement_sha256"], hash);
    assert_eq!(statement["member_id"], MEMBER);
    db.execute(
        "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,mapped_owner,mapped_kind,mapped_ref,mapped_epoch,coverage,agent_id,statement_bytes,statement_sha256,request_expires_at_ms,flow_id,flow_version,flow_code_hash,flow_install_id,methods)
         VALUES (?1,'approve',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
        rusqlite::params![statement["request_id"].as_str().unwrap(), name, incarnation, MEMBER,
            scope["owner"].as_str(), scope["kind"].as_str(), scope["ref"].as_str(), scope["epoch"].as_i64(),
            statement["coverage"].as_str(), statement["agent_id"].as_str(), bytes, hash,
            statement["request_expires_at_ms"].as_i64().unwrap(),
            flow["flow_id"].as_str(), flow["version"].as_i64(), flow["code_hash"].as_str(),
            flow["install_id"].as_str(), methods],
    ).unwrap();
    name.to_owned()
}

async fn record_hour_sample(f: &Fixture) -> (Value, Value) {
    let phone = sample_case(
        crate::tests::SECRET_CONTRACT_VECTORS.as_bytes(),
        "vectors",
        "case",
        "approval",
    );
    let fixed = &phone["statements"][0];
    let (envelope, params) = secret_sample_params(&phone);
    let now = i64::try_from(envelope.issued_at_ms).unwrap();
    let db = f.rig.db();
    let name = seed_secret_statement(&db, fixed, now);
    let case = record_phone_sample(
        f,
        "app_secret_hour_approval",
        "secret.approve",
        params,
        now,
        json!({"result":{"results":phone["results"]}}),
    )
    .await;
    let (duration, expiry): (String, i64) = db
        .query_row(
            "SELECT duration, expires_at_ms FROM secret_grants WHERE secret_name = ?1",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(envelope.items.len(), 1);
    assert_eq!(envelope.duration, "hour");
    assert_eq!(duration, "hour");
    assert_eq!(expiry, now + 3_600_000);
    assert_eq!(u64::try_from(expiry).unwrap(), envelope.grant_expires_at_ms);
    (case, fixed["statement_b64url"].clone())
}

async fn record_broker_sample(f: &Fixture) -> (Value, Value) {
    let bytes = include_bytes!("../vectors/broker-action/cases.json");
    let issue = sample_case(bytes, "cases", "name", "mint_head");
    let approval = sample_case(bytes, "cases", "name", "approve_phone");
    let fixed = &issue["body"]["result"]["statement_b64url"];
    let checked = check_statement(fixed.as_str().unwrap()).unwrap();
    let statement = checked.statement();
    let BrokerActionShape::OneLeg {
        kind,
        method,
        request_sha256,
    } = &statement.shape
    else {
        panic!("the phone sample approves a single broker action");
    };
    let legs = json!([{"kind":kind,"method":method,"resource":statement.resource,"request_sha256":request_sha256}]);
    f.rig.db().execute(
        "INSERT INTO broker_action_requests (request_id,principal,agent_id,scope_json,statement_bytes,statement_sha256,policy_version,identity,legs_json,created_at_ms,expires_at_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        rusqlite::params![statement.request_id, issue["route"].as_str().unwrap(), statement.agent_id,
            serde_json::to_string(&statement.scope).unwrap(), checked.bytes(), checked.sha256(),
            i64::try_from(statement.policy_version).unwrap(), statement.identity, legs.to_string(),
            issue["at_ms"].as_i64().unwrap(), i64::try_from(statement.expires_at_ms).unwrap()],
    ).unwrap();
    let mut envelope: Value =
        serde_json::from_slice(&decode(&approval["params"]["envelope_b64url"])).unwrap();
    envelope["device_fingerprint"] = json!(FP);
    let case = record_phone_sample(
        f,
        "app_broker_action_approval",
        approval["method"].as_str().unwrap(),
        signed(envelope),
        approval["at_ms"].as_i64().unwrap(),
        approval["body"].clone(),
    )
    .await;
    (case, fixed.clone())
}

async fn record_flow_sample(register: &Value, valid_roster: &Value) -> (Value, [Value; 2]) {
    let phone = sample_case(
        crate::tests::SECRET_FLOW_CONTRACT_VECTORS.as_bytes(),
        "vectors",
        "case",
        "flow-version",
    );
    let (envelope, params) = secret_sample_params(&phone);
    let now = i64::try_from(envelope.issued_at_ms).unwrap();
    // The hour and flow phone samples reuse a request ID for different statements.
    let f = Fixture::new().await;
    f.answer_roster(valid_roster.clone());
    assert_eq!(
        f.send(REGISTER, register, now, FrameType::Response).await,
        json!({"result":{"status":"stored"}})
    );
    let db = f.rig.db();
    let statements: Vec<_> = phone["statements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|fixed| {
            seed_secret_statement(&db, fixed, now);
            fixed["statement_b64url"].clone()
        })
        .collect();
    let case = record_phone_sample(
        &f,
        "app_flow_secret_approval",
        "secret.approve",
        params,
        now,
        json!({"result":phone["result"]}),
    )
    .await;
    assert_eq!(f.count("SELECT count(*) FROM secret_flow_grants"), 2);
    (case, statements.try_into().unwrap())
}

#[test]
fn app_approval_samples_regenerate_byte_for_byte() {
    crate::test_support::run_recording(record_app_approval_samples);
}

async fn record_app_approval_samples() {
    let f = Fixture::new().await;
    let key = signer().verifying_key().to_encoded_point(false);
    let hash = digest(key.as_bytes());
    let replacement_key = replacement_signer().verifying_key().to_encoded_point(false);
    let changed = digest(replacement_key.as_bytes());
    let register = json!({"deposit_pub":hex(&[0x42; 32]), "approval_pub":hex(key.as_bytes())});
    let valid_roster = roster(Some(&hash), PAIRING);
    let db = f.rig.db();
    let data_version = || {
        db.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    let mut cases = vec![];

    f.bind("fed-app:1122334455667788990011223344556A").await;
    cases.push(
        record_response(
            &f,
            "malformed_app_suffix",
            REGISTER,
            "fed-app:1122334455667788990011223344556A",
            register.clone(),
            refusal("not_found"),
        )
        .await,
    );
    f.bind(ROUTE).await;

    for (name, body) in [
        ("registration_proof_missing", roster(None, PAIRING)),
        (
            "registration_proof_mismatch",
            roster(Some(&changed), PAIRING),
        ),
    ] {
        f.answer_roster(body);
        let version = data_version();
        cases.push(
            record_response(
                &f,
                name,
                REGISTER,
                ROUTE,
                register.clone(),
                refusal("approval_key_unproven"),
            )
            .await,
        );
        assert_eq!(data_version(), version, "{name} must not write");
    }
    f.answer_roster(valid_roster.clone());
    let version = data_version();
    let missing_deposit = json!({"approval_pub":hex(key.as_bytes())});
    let error = f
        .send(REGISTER, &missing_deposit, NOW, FrameType::Error)
        .await;
    assert_eq!(error["code"], "invalid_params");
    assert_eq!(data_version(), version);

    let (secret, secret_statement) = secret_params(&f);
    let version = data_version();
    cases.push(
        record_response(
            &f,
            "unregistered_app_key",
            "secret.approve",
            ROUTE,
            secret.clone(),
            refusal("phone_not_registered"),
        )
        .await,
    );
    assert_eq!(data_version(), version);
    cases.push(
        record_response(
            &f,
            "register_app_keys",
            REGISTER,
            ROUTE,
            register.clone(),
            json!({"result":{"status":"stored"}}),
        )
        .await,
    );

    let version = data_version();
    for method in ["key.deposit", "secret.deposit"] {
        assert_eq!(
            f.send(method, &json!({}), NOW, FrameType::Response).await,
            refusal("not_found")
        );
    }
    assert_eq!(data_version(), version);

    f.rig.store.ensure_secret_deposit_key().unwrap();
    let keys = f
        .send("secret.deposit_keys", &json!({}), NOW, FrameType::Response)
        .await;
    assert_eq!(keys["result"]["member_id"], MEMBER);
    assert_eq!(keys["result"]["keys"][0]["state"], "current");

    let (access, access_statement) = access_params(&f);
    cases.push(record_response(&f, "app_access_approval", "access.approve", ROUTE, access.clone(),
        json!({"result":{"state":"approved","request_id":digest(ACCESS_ID_INPUT),"result":{"grant_created":true}}}),
    ).await);
    let version = data_version();
    f.answer_roster(roster(Some(&hash), "replacement-app-pair"));
    assert_eq!(
        f.send("secret.approve", &secret, NOW + 1, FrameType::Response)
            .await,
        refusal("phone_not_registered")
    );
    f.answer_roster(roster(Some(&changed), PAIRING));
    cases.push(
        record_response(
            &f,
            "changed_proof_on_access_replay",
            "access.approve",
            ROUTE,
            access,
            refusal("approval_key_unproven"),
        )
        .await,
    );
    assert_eq!(
        f.send("secret.approve", &secret, NOW + 1, FrameType::Response)
            .await,
        refusal("approval_key_unproven")
    );
    f.answer_roster(roster(None, PAIRING));
    assert_eq!(
        f.send(
            "policy.approve_action",
            &secret,
            NOW + 2,
            FrameType::Response
        )
        .await,
        refusal("approval_key_unproven")
    );
    assert_eq!(
        f.send(
            "secret.delete",
            &json!({"name":"sample-secret"}),
            NOW + 2,
            FrameType::Response
        )
        .await,
        refusal("approval_key_unproven")
    );
    assert_eq!(data_version(), version);
    assert_eq!(f.count("SELECT consumed FROM secret_pending_requests"), 0);

    // The seal continuation must get the same current-key check before it can
    // inspect an envelope or claim a pending recovery request.
    let seal = json!({
        "envelope_b64url":"AA", "signature_b64url":"AA", "credential_id_b64url":"AA",
        "kem_ciphertext_b64url":URL_SAFE_NO_PAD.encode([0; 1088]),
        "sealed_prf_b64url":URL_SAFE_NO_PAD.encode([0; 72]),
    });
    assert_eq!(
        f.send(
            "recovery.passkey_seal_phone",
            &seal,
            NOW,
            FrameType::Response
        )
        .await,
        refusal("approval_key_unproven")
    );
    f.answer_roster(valid_roster.clone());
    assert_eq!(
        f.send(
            "recovery.passkey_seal_phone",
            &seal,
            NOW,
            FrameType::Response
        )
        .await,
        refusal("approval_invalid")
    );
    assert_eq!(data_version(), version);
    let mut wrong_device: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(secret["envelope_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    wrong_device["device_fingerprint"] = json!("0".repeat(32));
    assert_eq!(
        f.send(
            "secret.approve",
            &signed(wrong_device),
            NOW,
            FrameType::Response
        )
        .await,
        refusal("approval_invalid")
    );
    cases.push(record_response(&f, "app_secret_approval", "secret.approve", ROUTE, secret,
        json!({"result":{"results":[{"request_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","outcome":"granted"}]}}),
    ).await);
    assert_eq!(f.count("SELECT consumed FROM secret_pending_requests"), 1);
    let audit = f.rig.store.read_audit(None).unwrap();
    for operation in [
        "secret_phone_register",
        "access_approval",
        "secret_grant_create",
    ] {
        let row = audit
            .iter()
            .find(|row| row.op == operation)
            .unwrap_or_else(|| panic!("missing {operation}"));
        assert_eq!(row.actor, ROUTE);
    }

    let (hour, hour_statement) = record_hour_sample(&f).await;
    let (manifest, manifest_statement, at, expected) =
        manifest_binding_vectors::app_approval_request(&f.rig.store, &db, FP, &signer());
    let manifest = record_phone_sample(
        &f,
        "app_manifest_approval",
        manifest["method"].as_str().unwrap(),
        manifest["params"].clone(),
        at,
        expected,
    )
    .await;
    let (broker, broker_statement) = record_broker_sample(&f).await;
    let (flow, [flow_api_key, flow_site_login]) =
        record_flow_sample(&register, &valid_roster).await;
    cases.extend([hour, manifest, broker, flow]);

    let audit = f.rig.store.read_audit(None).unwrap();
    let mut new_deposit_only = register_params(key.as_bytes());
    new_deposit_only["deposit_pub"] = json!(hex(&[0x43; 32]));
    cases.push(
        record_response(
            &f,
            "replacement_refused_while_stored_key_proven",
            REGISTER,
            ROUTE,
            new_deposit_only,
            refusal("phone_key_conflict"),
        )
        .await,
    );
    assert_eq!(f.rig.store.read_audit(None).unwrap(), audit);

    let new_deposit = [0x43; 32];
    let replacement =
        json!({"deposit_pub":hex(&new_deposit), "approval_pub":hex(replacement_key.as_bytes())});
    let version = data_version();
    for proof in [Some(hash.as_str()), None] {
        f.answer_roster(roster(proof, PAIRING));
        assert_eq!(
            f.send(REGISTER, &replacement, NOW, FrameType::Response)
                .await,
            refusal("approval_key_unproven")
        );
        assert_eq!(data_version(), version);
    }
    let grants = f.count("SELECT count(*) FROM secret_grants");
    f.answer_roster(roster(Some(&changed), PAIRING));
    cases.push(
        record_response(
            &f,
            "replace_app_keys_after_proof_moves",
            REGISTER,
            ROUTE,
            replacement.clone(),
            json!({"result":{"status":"replaced"}}),
        )
        .await,
    );
    let stored: (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT deposit_pub, approval_pub FROM secret_phone_keys",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(stored.0, new_deposit);
    assert_eq!(stored.1, replacement_key.as_bytes());
    assert_eq!(f.count("SELECT count(*) FROM secret_phone_keys"), 1);
    assert_eq!(f.count("SELECT count(*) FROM secret_grants"), grants);

    let replaced_audit = f.rig.store.read_audit(None).unwrap();
    assert_eq!(replaced_audit.len(), audit.len() + 1);
    let row = replaced_audit
        .iter()
        .find(|row| row.op == "secret_phone_replace")
        .unwrap();
    assert_eq!(row.actor, ROUTE);
    assert_eq!(row.credential_id, Some(format!("secret-phone|{FP}")));
    let mut payload = Sha256::new();
    for field in [
        PAIRING.as_bytes(),
        key.as_bytes(),
        &new_deposit,
        replacement_key.as_bytes(),
    ] {
        payload.update((field.len() as u64).to_le_bytes());
        payload.update(field);
    }
    assert_eq!(row.payload_hash, Some(format!("{:x}", payload.finalize())));
    assert_eq!(f.rig.store.verify_audit_chain().unwrap(), None);

    cases.push(
        record_response(
            &f,
            "retry_app_keys_after_replacement",
            REGISTER,
            ROUTE,
            replacement,
            json!({"result":{"status":"already_stored"}}),
        )
        .await,
    );
    assert_eq!(f.rig.store.read_audit(None).unwrap(), replaced_audit);

    let mut bytes = serde_json::to_vec_pretty(&json!({
        "samples":"vault-app-approval-vectors-v1", "at_ms":NOW,
        "callosum_paired_devices_read_fixtures":{
            "matching":valid_roster, "missing":roster(None, PAIRING), "different":roster(Some(&changed), PAIRING),
        },
        "statement_b64url":{"access":access_statement,"secret":secret_statement,"secret_hour":hour_statement,
            "manifest":manifest_statement,"broker_action":broker_statement,
            "flow_api_key":flow_api_key,"flow_site_login":flow_site_login},
        "cases":cases,
    })).unwrap();
    pin_samples("vault-app-approval-vectors-v1", &mut bytes);
}

#[tokio::test]
async fn app_key_replacement_rolls_back_without_audit_and_pending_answers_use_the_new_key() {
    let f = Fixture::new().await;
    let key = signer().verifying_key().to_encoded_point(false);
    f.answer_roster(roster(Some(&digest(key.as_bytes())), PAIRING));
    let original = register_params(key.as_bytes());
    assert_eq!(
        f.send(REGISTER, &original, NOW, FrameType::Response).await,
        json!({"result":{"status":"stored"}})
    );
    let (old_answer, _) = secret_params(&f);
    let signer = replacement_signer();
    let new_key = signer.verifying_key().to_encoded_point(false);
    let mut replacement = register_params(new_key.as_bytes());
    replacement["deposit_pub"] = json!(hex(&[0x43; 32]));
    let new_roster = roster(Some(&digest(new_key.as_bytes())), PAIRING);
    f.answer_roster(new_roster.clone());

    let db = f.rig.db();
    db.execute_batch(
        "CREATE TRIGGER reject_replace_audit BEFORE INSERT ON audit_log
        WHEN NEW.op = 'secret_phone_replace' BEGIN SELECT RAISE(ABORT, 'audit refused'); END;",
    )
    .unwrap();
    assert_eq!(
        f.send(REGISTER, &replacement, NOW, FrameType::Response)
            .await,
        json!({"result":{"error":{"code":"store_error","class":"transient"}}})
    );
    db.execute_batch("DROP TRIGGER reject_replace_audit")
        .unwrap();
    f.answer_roster(roster(Some(&digest(key.as_bytes())), PAIRING));
    assert_eq!(
        f.send(REGISTER, &original, NOW, FrameType::Response).await,
        json!({"result":{"status":"already_stored"}})
    );

    f.answer_roster(new_roster);
    assert_eq!(
        f.send(REGISTER, &replacement, NOW, FrameType::Response)
            .await,
        json!({"result":{"status":"replaced"}})
    );
    assert_eq!(
        f.send("secret.approve", &old_answer, NOW, FrameType::Response)
            .await,
        refusal("approval_invalid")
    );
    assert_eq!(f.count("SELECT consumed FROM secret_pending_requests"), 0);

    let mut new_answer = old_answer;
    let envelope = URL_SAFE_NO_PAD
        .decode(new_answer["envelope_b64url"].as_str().unwrap())
        .unwrap();
    let signature: Signature = signer.sign(&envelope);
    new_answer["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()));
    assert_eq!(
        f.send("secret.approve", &new_answer, NOW, FrameType::Response)
            .await,
        json!({"result":{"results":[{"request_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","outcome":"granted"}]}})
    );
    assert_eq!(f.count("SELECT consumed FROM secret_pending_requests"), 1);
}

fn pin_samples(set: &str, bytes: &mut Vec<u8>) {
    bytes.push(b'\n');
    let sums = format!("{}  cases.json\n", digest(bytes));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(set);
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    for (name, bytes) in [
        ("cases.json", bytes.as_slice()),
        ("SHA256SUMS", sums.as_bytes()),
    ] {
        let path = dir.join(name);
        let pinned = std::fs::read(&path).unwrap_or_default();
        if emit && pinned != bytes {
            std::fs::write(&path, bytes).unwrap();
        } else {
            assert!(
                pinned == bytes,
                "{name} differs; regenerate with CK_EMIT_SECRET_VECTORS=1"
            );
        }
    }
}

fn register_params(key: &[u8]) -> Value {
    json!({"deposit_pub":hex(&[0x42; 32]), "approval_pub":hex(key)})
}

fn sign_with_rsa(params: &Value, key: &ring::signature::RsaKeyPair) -> Value {
    let mut params = params.clone();
    let bytes = URL_SAFE_NO_PAD
        .decode(params["envelope_b64url"].as_str().unwrap())
        .unwrap();
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        &bytes,
        &mut signature,
    )
    .unwrap();
    params["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(signature));
    params
}

async fn record_invalid_registration(f: &Fixture, name: &str, route: &str, key: &[u8]) -> Value {
    let params = register_params(key);
    let body = f.send(REGISTER, &params, NOW, FrameType::Error).await;
    assert_eq!(body["code"], "invalid_params", "{name}");
    assert_eq!(f.count("SELECT count(*) FROM secret_phone_keys"), 0);
    assert_eq!(f.count("SELECT count(*) FROM secret_phone_observations"), 0);
    json!({"name":name,"method":REGISTER,"route":route,"params":params,"frame":"error","body":body})
}

#[tokio::test]
async fn app_approval_samples_rsa_v2_regenerate_byte_for_byte() {
    let f = Fixture::new().await;
    let mut cases = vec![];
    let wrong_exponent = roster(Some(&digest(RSA_E3_SPKI)), PAIRING);
    f.answer_roster(wrong_exponent.clone());
    cases.push(record_invalid_registration(&f, "rsa_exponent_three", ROUTE, RSA_E3_SPKI).await);

    let phone_route = format!("fed-phone:{SC_FP}");
    let phone = json!({"devices":[{"class":"phone", "fingerprint":SC_FP, "pairing_id":PAIRING}]});
    f.answer_roster(phone.clone());
    phone_attestation_bind(
        &f.rig.surface,
        &f.rig.admin,
        &f.rig.routes,
        7,
        1,
        Some(json!("production")),
    )
    .await;
    cases.push(
        record_invalid_registration(
            &f,
            "rsa_registration_on_attested_phone",
            &phone_route,
            RSA_SPKI,
        )
        .await,
    );
    f.bind(ROUTE).await;

    // The fingerprint is the hash of the submitted SPKI, not the inner PKCS#1
    // object. Even a roster proving the same key's inner bytes must not match.
    let rsa = ring::signature::RsaKeyPair::from_pkcs8(RSA_PKCS8).unwrap();
    let inner_only = roster(Some(&digest(rsa.public().as_ref())), PAIRING);
    f.answer_roster(inner_only.clone());
    cases.push(
        record_response(
            &f,
            "rsa_registration_proof_over_inner_key",
            REGISTER,
            ROUTE,
            register_params(RSA_SPKI),
            refusal("approval_key_unproven"),
        )
        .await,
    );
    assert_eq!(f.count("SELECT count(*) FROM secret_phone_keys"), 0);
    assert_eq!(f.count("SELECT count(*) FROM secret_phone_observations"), 0);

    let matching = roster(Some(&digest(RSA_SPKI)), PAIRING);
    f.answer_roster(matching.clone());
    cases.push(
        record_response(
            &f,
            "rsa_register_app_keys",
            REGISTER,
            ROUTE,
            register_params(RSA_SPKI),
            json!({"result":{"status":"stored"}}),
        )
        .await,
    );
    let stored: Vec<u8> = f
        .rig
        .db()
        .query_row("SELECT approval_pub FROM secret_phone_keys", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert!(stored == RSA_SPKI, "registration must store the raw DER");

    let (secret, secret_statement) = secret_params(&f);
    cases.push(
        record_response(
            &f,
            "p256_signature_against_rsa_key",
            "secret.approve",
            ROUTE,
            secret.clone(),
            refusal("approval_invalid"),
        )
        .await,
    );
    assert_eq!(f.count("SELECT consumed FROM secret_pending_requests"), 0);
    let secret = sign_with_rsa(&secret, &rsa);
    let signature = URL_SAFE_NO_PAD
        .decode(secret["signature_b64url"].as_str().unwrap())
        .unwrap();
    assert_eq!(signature.len(), 256);
    for wrong_size in [255, 257] {
        let mut wrong_signature = signature.clone();
        wrong_signature.resize(wrong_size, 0);
        let mut wrong = secret.clone();
        wrong["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(wrong_signature));
        assert_eq!(
            f.send("secret.approve", &wrong, NOW, FrameType::Response)
                .await,
            refusal("approval_invalid")
        );
        assert_eq!(f.count("SELECT consumed FROM secret_pending_requests"), 0);
    }
    cases.push(record_response(&f, "rsa_app_secret_approval", "secret.approve", ROUTE, secret,
        json!({"result":{"results":[{"request_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","outcome":"granted"}]}}),
    ).await);
    assert_eq!(f.count("SELECT consumed FROM secret_pending_requests"), 1);

    let (access, access_statement) = access_params(&f);
    cases.push(record_response(&f, "rsa_app_access_approval", "access.approve", ROUTE, sign_with_rsa(&access, &rsa),
        json!({"result":{"state":"approved","request_id":digest(ACCESS_ID_INPUT),"result":{"grant_created":true}}}),
    ).await);

    let mut bytes = serde_json::to_vec_pretty(&json!({
        "samples":"vault-app-approval-vectors-v2", "at_ms":NOW,
        "callosum_paired_devices_read_fixtures":{
            "matching":matching, "phone":phone, "wrong_exponent":wrong_exponent, "inner_key_only":inner_only,
        },
        "statement_b64url":{"access":access_statement,"secret":secret_statement}, "cases":cases,
    })).unwrap();
    pin_samples("vault-app-approval-vectors-v2", &mut bytes);
}

#[test]
fn callosum_desktop_approver_rows_decode_through_paired_device_reader() {
    use credentials_core::federation::{ApproverClass, ApproverDevice};

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/callosum-desktop-approver-v1");
    // The vendored bytes must match SOURCE, so a changed file fails here.
    let source = std::fs::read_to_string(dir.join("SOURCE"))
        .expect("callosum-desktop-approver-v1/SOURCE must exist");
    assert!(
        source.contains("https://github.com/cortexkit/callosum"),
        "SOURCE must name the Callosum repository"
    );
    assert!(
        source.contains("desktop-approver-v1.0"),
        "SOURCE must name the Callosum tag"
    );
    assert!(
        source.contains("870fb6208c1deeee1515529f51a037fa84dca51f"),
        "SOURCE must name the Callosum commit"
    );
    for (name, expected) in [
        (
            "cases.json",
            "dd4298b0cc02970b067cc5ceccfa1ac8d001631ebabf0548cda335d412c78910",
        ),
        (
            "SHA256SUMS",
            "5d94b95a4fa9fd2ac62e1a113d2ff2d65594a758d09014e12cbd0ec77331ff4b",
        ),
        (
            "README.md",
            "c39801f7a3af0f5b81ad29a27192675c43e794d1840edad16010896a1a9386e2",
        ),
    ] {
        assert!(source.contains(expected), "SOURCE must pin {name}");
        let bytes = std::fs::read(dir.join(name)).expect("vendored file must exist");
        assert_eq!(digest(&bytes), expected, "{name} must match the SOURCE pin");
    }
    // SHA256SUMS must pin cases.json, so `sha256sum -c SHA256SUMS` and this test agree.
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    assert!(
        sums.contains(
            "dd4298b0cc02970b067cc5ceccfa1ac8d001631ebabf0548cda335d412c78910  cases.json"
        ),
        "SHA256SUMS must pin cases.json"
    );

    let bytes = std::fs::read(dir.join("cases.json")).unwrap();
    let cases: Value = serde_json::from_slice(&bytes).expect("cases.json is JSON");
    let with_key = &cases["paired_devices"]["with_key"];
    let without_key = &cases["paired_devices"]["without_key"];

    // The published app row carries its pairing, fingerprint and approval-key proof.
    assert_eq!(with_key["class"], "app");
    assert_eq!(with_key["fingerprint"], "75877bb41d393b5fb8455ce60ecd8dda");
    assert_eq!(
        with_key["pairing_id"],
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1"
    );
    assert_eq!(
        with_key["approval_key_fingerprint"],
        "d12fb2a6953f71ca1db2bb3853709e1afa1835b83c0dd113b64eeadeddeb4913"
    );
    // The unknown `shares` member must not break the vault's reader.
    assert!(
        with_key.get("shares").is_some(),
        "the published row carries an unknown shares member"
    );

    // The vault's paired-desktop approval check reads this row through the real
    // `callosum.paired_devices_read` row decoder, wrapped in the reply shape it takes.
    let app = ApproverDevice {
        class: ApproverClass::App,
        fingerprint: "75877bb41d393b5fb8455ce60ecd8dda",
    };
    let body = serde_json::json!({"devices": [with_key]});
    match crate::federation::ingress::decode_approver_pairing(&body, app) {
        crate::federation::ingress::Lookup::Found(pairing) => {
            assert_eq!(pairing.id, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
            assert_eq!(
                pairing.approval_key_fingerprint.as_deref(),
                Some("d12fb2a6953f71ca1db2bb3853709e1afa1835b83c0dd113b64eeadeddeb4913")
            );
        }
        crate::federation::ingress::Lookup::Absent
        | crate::federation::ingress::Lookup::Unavailable => {
            panic!("with_key must decode as a paired app row")
        }
    }
    // The row is for an app, so the same fingerprint asked for as a phone is absent.
    let phone = ApproverDevice {
        class: ApproverClass::Phone,
        fingerprint: "75877bb41d393b5fb8455ce60ecd8dda",
    };
    match crate::federation::ingress::decode_approver_pairing(&body, phone) {
        crate::federation::ingress::Lookup::Absent => {}
        crate::federation::ingress::Lookup::Found(_) => {
            panic!("the app row must not read as a phone pairing")
        }
        crate::federation::ingress::Lookup::Unavailable => {
            panic!("the app row must not read as unavailable")
        }
    }

    // The row before registration carries no approval-key proof.
    assert_eq!(without_key["class"], "app");
    assert_eq!(
        without_key["fingerprint"],
        "75877bb41d393b5fb8455ce60ecd8dda"
    );
    assert_eq!(
        without_key["pairing_id"],
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1"
    );
    assert!(
        without_key.get("approval_key_fingerprint").is_none(),
        "without_key must carry no approval-key proof"
    );
    let body = serde_json::json!({"devices": [without_key]});
    match crate::federation::ingress::decode_approver_pairing(&body, app) {
        crate::federation::ingress::Lookup::Found(pairing) => {
            assert_eq!(pairing.id, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
            assert_eq!(pairing.approval_key_fingerprint, None);
            // The vault's approval check maps a missing app proof to
            // `approval_key_unproven` (see `secret_approver_operation`'s register
            // branch and `registered_approval_key`): no key can prove it.
            assert!(
                !pairing.proves_approval_key(&[0x42; 32]),
                "a missing proof must prove no key"
            );
            assert_eq!(
                credentials_core::agent_secret::SecretError::ApprovalKeyUnproven.code(),
                "approval_key_unproven"
            );
        }
        crate::federation::ingress::Lookup::Absent
        | crate::federation::ingress::Lookup::Unavailable => {
            panic!("without_key must decode with no approval key")
        }
    }
}

#[test]
fn callosum_desktop_approver_v2_rsa_rows_decode_through_paired_device_reader() {
    use credentials_core::federation::{ApproverClass, ApproverDevice};

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/callosum-desktop-approver-v2");
    // The vendored bytes must match SOURCE, so a changed file fails here.
    let source = std::fs::read_to_string(dir.join("SOURCE"))
        .expect("callosum-desktop-approver-v2/SOURCE must exist");
    assert!(
        source.contains("https://github.com/cortexkit/callosum"),
        "SOURCE must name the Callosum repository"
    );
    assert!(
        source.contains("desktop-approver-v2.0"),
        "SOURCE must name the Callosum tag"
    );
    assert!(
        source.contains("81f7079beadd14f5ad1790fbb0069d9cc213938b"),
        "SOURCE must name the Callosum commit"
    );
    for (name, expected) in [
        (
            "cases.json",
            "cd9e207901645525c2494378ea10d7347210d9ed9d602f461b4e634bda794acc",
        ),
        (
            "SHA256SUMS",
            "e75db10e952cf919ae578203101fc4841ff32fbdbe4b4968f0f903bc18624410",
        ),
        (
            "README.md",
            "39495cab4ef33574560bd5b13051793e865c1a8579d15656698e31b32f5a7b21",
        ),
    ] {
        assert!(source.contains(expected), "SOURCE must pin {name}");
        let bytes = std::fs::read(dir.join(name)).expect("vendored file must exist");
        assert_eq!(digest(&bytes), expected, "{name} must match the SOURCE pin");
    }
    // SHA256SUMS must pin cases.json, so `sha256sum -c SHA256SUMS` and this test agree.
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    assert!(
        sums.contains(
            "cd9e207901645525c2494378ea10d7347210d9ed9d602f461b4e634bda794acc  cases.json"
        ),
        "SHA256SUMS must pin cases.json"
    );

    let bytes = std::fs::read(dir.join("cases.json")).unwrap();
    let cases: Value = serde_json::from_slice(&bytes).expect("cases.json is JSON");
    let row = &cases["paired_device"];

    // The published app row carries its pairing, fingerprint and approval-key proof.
    assert_eq!(row["class"], "app");
    assert_eq!(row["fingerprint"], "75877bb41d393b5fb8455ce60ecd8dda");
    assert_eq!(row["pairing_id"], "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
    assert_eq!(
        row["approval_key_fingerprint"],
        "67261d9a3a5483bbbe22eee2d6b3561dc31d8eb45615b0585e34f10344e246e3"
    );
    // The `shares` member must not break the vault's reader.
    assert!(
        row.get("shares").is_some(),
        "the published row carries a shares member"
    );

    // The vault's paired-desktop approval check reads this row through the real
    // `callosum.paired_devices_read` row decoder, wrapped in the reply shape it takes.
    let app = ApproverDevice {
        class: ApproverClass::App,
        fingerprint: "75877bb41d393b5fb8455ce60ecd8dda",
    };
    let body = serde_json::json!({"devices": [row]});
    match crate::federation::ingress::decode_approver_pairing(&body, app) {
        crate::federation::ingress::Lookup::Found(pairing) => {
            assert_eq!(pairing.id, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1");
            assert_eq!(
                pairing.approval_key_fingerprint.as_deref(),
                Some("67261d9a3a5483bbbe22eee2d6b3561dc31d8eb45615b0585e34f10344e246e3")
            );

            // The published RSA approval key rides in the vouch as base64 SPKI DER.
            let encoded = cases["target"]["vouch"]["approval_key"]
                .as_str()
                .expect("target.vouch carries the published approval key");
            let spki = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .expect("the published approval key is base64");
            assert_eq!(spki.len(), 294, "the RSA SPKI decodes to 294 bytes");
            // The vault's registration-time validation accepts this key form.
            agent_secret::validate_approval_key(&spki)
                .expect("the published RSA approval key must validate");
            // Its SHA-256 is the fingerprint the row proves.
            assert_eq!(
                digest(&spki),
                "67261d9a3a5483bbbe22eee2d6b3561dc31d8eb45615b0585e34f10344e246e3"
            );
            assert_eq!(
                cases["target"]["result"]["fingerprint"].as_str(),
                Some("67261d9a3a5483bbbe22eee2d6b3561dc31d8eb45615b0585e34f10344e246e3")
            );
            // The vault's registration proof check accepts this key against this row.
            assert!(
                pairing.proves_approval_key(&spki),
                "the row must prove the published RSA key"
            );
        }
        crate::federation::ingress::Lookup::Absent
        | crate::federation::ingress::Lookup::Unavailable => {
            panic!("paired_device must decode as a paired app row")
        }
    }
}
