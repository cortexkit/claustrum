// Requests, replies and signed bytes for API-key rules that name a port or an IP address,
// recorded from the vault's own handlers with fixed test keys, ids and times.
//
// `tests/fixtures/secret-rule-port-v1/README.md` describes the files.

use super::*;
use credentials_core::{
    admin_approval::ApprovalContext,
    admin_ops::{self, AdminOpBody},
    agent_secret::{self, SecretMaterial, SecretScope},
    kem,
    secret::Secret,
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use serde_json::Value;
use std::collections::BTreeMap;
use subc_protocol::Principal;

const SAMPLES: &str = "tests/fixtures/secret-rule-port-v1";
const SEED: u8 = 173;
const NOW: i64 = 1_700_000_000_000;
const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
const PHONE: &str = "11111111111111111111111111111111";
const PEER: &str = "33333333333333333333333333333333";
const LOCATION: &str = "header:x-api-key";
const KEY: &[u8] = b"example-service-key-0001";

struct Case {
    name: &'static str,
    /// The rules as a person or an app gives them, in the order given.
    rules: Value,
    /// A target the scope covers, and one that differs only in the port.
    covered: (&'static str, Option<u16>, &'static str),
    other_port: Option<u16>,
}

fn cases() -> [Case; 4] {
    [
        Case {
            name: "name-and-port",
            rules: json!([{"host":"nas.home.example","port":8443}]),
            covered: ("nas.home.example", Some(8443), "/status"),
            other_port: None,
        },
        Case {
            name: "ipv4",
            rules: json!([{"host":"192.0.2.10"}]),
            covered: ("192.0.2.10", None, "/status"),
            other_port: Some(8443),
        },
        Case {
            name: "ipv6-and-port",
            rules: json!([{"host":"2001:db8::1","path_prefix":"/v1","port":8443}]),
            covered: ("2001:db8::1", Some(8443), "/v1/items"),
            other_port: None,
        },
        Case {
            name: "mixed",
            rules: json!([
                {"host":"nas.home.example","port":8443},
                {"host":"nas.home.example"},
                {"host":"2001:db8::1","path_prefix":"/v1","port":8443},
                {"host":"nas.home.example","port":80},
                {"host":"api.example","path_prefix":"/v1"},
                {"host":"192.0.2.10"},
            ]),
            covered: ("nas.home.example", Some(80), "/status"),
            other_port: Some(8444),
        },
    ]
}

impl Case {
    /// The scope members of a request: several rules, or one that needs the list form.
    fn scope(&self) -> Value {
        let rules = self.rules.as_array().unwrap();
        match rules.as_slice() {
            [rule] if rule.get("port").is_none() => rule.clone(),
            _ => json!({"rules": rules}),
        }
    }

    fn target(&self, port: Option<u16>) -> Value {
        let (host, _, path) = self.covered;
        let mut target = json!({"scheme":"https","host":host,"path":path});
        if let Some(port) = port {
            target["port"] = json!(port);
        }
        target
    }
}

struct Rig {
    store: Arc<EncryptedStore>,
    sql: rusqlite::Connection,
    master: MasterKey,
    ids: u64,
    _root: TestTempDir,
}

fn phone_deposit_key() -> String {
    kem::pem_from_scalar(&[3; 32])
}

fn approval_key() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

fn approval_public() -> Vec<u8> {
    let point = approval_key().verifying_key().to_encoded_point(false);
    point.as_bytes().to_vec()
}

fn aft() -> Principal {
    Principal::Reserved {
        module_id: "aft".into(),
    }
}

fn stamp() -> Value {
    json!({
        "owner":{"kind":"reserved","module_id":"prefrontal"}, "ref":"H", "scope_epoch":7,
        "kind":"head", "attributes":{"agent_id":"agent-A"}, "owner_authorized":true
    })
}

fn answered(answer: crate::secret_use::UseAnswer) -> Value {
    match answer {
        crate::secret_use::UseAnswer::Reply(reply) => reply,
        crate::secret_use::UseAnswer::InvalidParams => json!({"error":"invalid_params"}),
    }
}

impl Rig {
    async fn new() -> Self {
        let (_surface, _admin, store, path, root) = scoped_rig_with_db(SEED);
        store
            .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
            .unwrap();
        store
            .set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet))
            .unwrap();
        let recipient = kem::pem_from_scalar(&[9; 32]).into_bytes();
        store
            .create(
                agent_secret::DEPOSIT_KEY_ID,
                &VaultRecord::new_static(CredentialKind::KemKey, "test", recipient, None),
            )
            .unwrap();
        store.set_port_rules_ready(true);
        let rig = Self {
            store,
            sql: rusqlite::Connection::open(path).unwrap(),
            master: MasterKey::from_bytes([SEED; MASTER_KEY_LEN]),
            ids: 0,
            _root: root,
        };
        let deposit_pub = kem::public_half(&phone_deposit_key()).unwrap().0;
        let registered = rig
            .phone(
                "secret.phone_keys_register",
                &json!({"deposit_pub":sc_hex(&deposit_pub),"approval_pub":sc_hex(&approval_public())}),
            )
            .await;
        assert_eq!(registered["status"], "stored");
        rig
    }

    async fn phone(&self, method: &str, params: &Value) -> Value {
        crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(NOW));
        let answer = crate::secret_phone::serve_with_lookup(
            Arc::clone(&self.store),
            PHONE,
            Some("production"),
            method,
            params,
            tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE,
            async {
                Some(json!({"devices":[
                    {"class":"phone","fingerprint":PHONE,"pairing_id":"pair-A"}
                ]}))
            },
        )
        .await;
        crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(None);
        match answer {
            crate::secret_phone::PhoneAnswer::Reply(reply) => reply,
            crate::secret_phone::PhoneAnswer::InvalidParams(_) => json!({"error":"invalid_params"}),
            _ => panic!("unexpected answer to {method}"),
        }
    }

    fn next_id(&mut self) -> u64 {
        self.ids += 1;
        self.ids
    }

    /// Replace the random incarnation of a new row. Sealing and opening stay the vault's.
    fn pin_incarnation(&mut self, name: &str, scope: &SecretScope, reply: &mut Value) {
        let old = reply["incarnation"].as_str().unwrap().to_owned();
        let new = format!("{:032x}", self.next_id());
        let blob: Vec<u8> = self
            .sql
            .query_row("SELECT envelope FROM agent_secrets WHERE name=?1", [name], |row| row.get(0))
            .unwrap();
        let material = agent_secret::open(&self.master, &old, name, scope, &blob).unwrap();
        let blob = agent_secret::seal(&self.master, &new, name, scope, &material).unwrap();
        let tx = self.sql.transaction().unwrap();
        credentials_core::test_support::secret_fixtures::pin_incarnation(&tx, name, &new, Some(&blob)).unwrap();
        tx.execute("UPDATE secret_deposit_tombstones SET incarnation=?1 WHERE incarnation=?2", [&new, &old])
            .unwrap();
        tx.commit().unwrap();
        reply["incarnation"] = json!(new);
    }

    /// Replace the random id of a new approval request, inside its statement too. The caller
    /// asks again to get the vault's own reply for it.
    fn pin_request(&mut self, reply: &Value) {
        let old = reply["request_id"].as_str().unwrap();
        let new = format!("01HF7YAT00{:016}", self.next_id());
        let statement = String::from_utf8(sc_unb64(reply["statement_b64url"].as_str().unwrap()))
            .unwrap()
            .replace(old, &new);
        self.sql
            .execute(
                "UPDATE secret_pending_requests SET request_id=?1, statement_bytes=?2, statement_sha256=?3 WHERE request_id=?4",
                rusqlite::params![new, statement.as_bytes(), sc_sha256_hex(statement.as_bytes()), old],
            )
            .unwrap();
    }

    fn put(&mut self, name: &str, scope: &Value) -> Value {
        let mut op = json!({
            "op":"admin.secret_put","v":2,"kind":"agent_api_key","name":name,"host":null,
            "path_prefix":null,"location":LOCATION,"origin":null,"material_b64url":sc_b64(plaintext().expose()),
        });
        for (member, value) in scope.as_object().unwrap() {
            op[member] = value.clone();
        }
        let body: AdminOpBody = serde_json::from_value(op.clone()).unwrap();
        assert_eq!(serde_json::to_value(&body).unwrap(), op, "{name} is not the vault's own form");
        let mut reply = match admin_ops::apply(&self.store, body, "operator", ApprovalContext::Exempt) {
            Ok(reply) => reply,
            Err(error) => json!({"error":{"code":error.wire_code(),"class":error.wire_class()}}),
        };
        if reply.get("incarnation").is_some() {
            self.pin_incarnation(name, &parsed(scope), &mut reply);
        }
        json!({"case":name,"op_body":op,"reply":reply})
    }

    fn ask(&self, name: &str, target: &Value) -> (Value, Value) {
        let params = json!({"name":name,"stamp":stamp(),"target":target});
        let reply = crate::secret_use::serve(&self.store, Some(&aft()), &params, || NOW);
        (params, answered(reply))
    }

    fn install(&self, name: &str, target: &Value) -> (Value, Value) {
        let params = json!({
            "name":name,"target":target,"methods":["GET"],
            "flow":{"flow_id":"daily-fetch","version":7,"install_id":"install-A",
                "code_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
        });
        let basal = Principal::Reserved {
            module_id: "basal".into(),
        };
        let reply =
            crate::secret_use::serve_flow_approval(&self.store, Some(&basal), &params, || NOW);
        (params, answered(reply))
    }

    fn targets(&self, names: &[&str]) -> Value {
        let params = json!({"names":names,"stamp":stamp()});
        let reply = answered(crate::secret_use::serve_targets(&self.store, Some(&aft()), &params));
        json!({"request":{"method":"secret.targets","params":params},"reply":reply})
    }
}

fn parsed(scope: &Value) -> SecretScope {
    SecretScope::from_input("agent_api_key", scope, Some(LOCATION)).unwrap()
}

fn plaintext() -> Secret<Vec<u8>> {
    agent_secret::deposit_plaintext(&SecretMaterial::ApiKey(Secret::new(KEY.to_vec())))
}

fn statement(reply: &Value) -> Value {
    let bytes = sc_unb64(reply["statement_b64url"].as_str().unwrap());
    serde_json::from_slice(&bytes).unwrap()
}

/// A phone's deposit with fixed keys, so that a phone can compare its own seal.
async fn deposit(rig: &mut Rig, index: u8, case: &Case) -> Value {
    let scope = case.scope();
    let name = format!("phone-{}", case.name);
    let deposit_id = format!("01HF7YAT0000000000000001{index:02}");
    let ephemeral = [index + 0x40; 32];
    let aad = agent_secret::deposit_aad(&deposit_id, MEMBER, &name, &parsed(&scope)).unwrap();
    let recipient = kem::public_half(&kem::pem_from_scalar(&[9; 32])).unwrap().0;
    let (enc, ciphertext) = kem::seal_auth_with_ephemeral_ikm(
        &phone_deposit_key(),
        &recipient,
        plaintext().expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
        ephemeral,
    )
    .unwrap();
    let mut params = json!({
        "deposit_id":deposit_id,"member_id":MEMBER,"name":name,"kind":"agent_api_key",
        "location":LOCATION,"enc_b64url":sc_b64(&enc),"ciphertext_b64url":sc_b64(&ciphertext),
    });
    for (member, value) in scope.as_object().unwrap() {
        params[member] = value.clone();
    }
    let mut reply = rig.phone("secret.deposit", &params).await;
    assert_eq!(reply["status"], "stored", "{name}");
    rig.pin_incarnation(&name, &parsed(&scope), &mut reply);
    let sealed =
        agent_secret::sealed_body(&parsed(&scope), &SecretMaterial::ApiKey(Secret::new(KEY.to_vec())));
    json!({
        "case":case.name,
        "request":{"method":"secret.deposit","params":params},
        "reply":reply,
        "ephemeral_ikm_hex":sc_hex(&ephemeral),
        "aad_hex":sc_hex(&aad),
        "sealed_body_hex":sc_hex(sealed.unwrap().expose()),
    })
}

/// A use without a permission, its approval on the phone, and the use after it.
async fn used(rig: &mut Rig, case: &Case) -> Value {
    let covered = case.target(case.covered.1);
    let (_, first) = rig.ask(case.name, &covered);
    rig.pin_request(&first);
    let (params, asked) = rig.ask(case.name, &covered);
    let bytes = sc_unb64(asked["statement_b64url"].as_str().unwrap());
    let envelope = agent_secret::ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![agent_secret::ApprovalItem {
            request_id: asked["request_id"].as_str().unwrap().into(),
            statement_sha256: sc_sha256_hex(&bytes),
        }],
        decision: "allow".into(),
        duration: "hour".into(),
        grant_expires_at_ms: (NOW + 3_600_000) as u64,
        device_fingerprint: PHONE.into(),
        issued_at_ms: NOW as u64,
    }
    .canonical_bytes()
    .unwrap();
    let signature: Signature = approval_key().sign(&envelope);
    let approval = json!({
        "envelope_b64url":sc_b64(&envelope),"signature_b64url":sc_b64(signature.to_der().as_bytes()),
    });
    let approved = rig.phone("secret.approve", &approval).await;
    assert_eq!(approved["results"][0]["outcome"], "granted", "{}", case.name);
    let (_, released) = rig.ask(case.name, &covered);
    assert_eq!(released["status"], "released", "{}", case.name);
    let (refused_params, refused) = rig.ask(case.name, &case.target(case.other_port));
    assert_eq!(refused["error"]["reason"], "other_destination", "{}", case.name);
    json!({
        "case":case.name,
        "request":{"method":"secret.use","params":params},
        "approval_required":asked,
        "statement":statement(&asked),
        "approve":{"request":{"method":"secret.approve","params":approval},"reply":approved},
        "released":released,
        "other_port":{"request":{"method":"secret.use","params":refused_params},"reply":refused},
    })
}

fn installed(rig: &mut Rig, name: &str, case: &str, target: &Value) -> Value {
    let (params, first) = rig.install(name, target);
    let mut sample = json!({
        "case":case,"request":{"method":"secret.request_flow_approval","params":params},
    });
    if first["status"] == "approval_required" {
        rig.pin_request(&first);
        let (_, reply) = rig.install(name, target);
        sample["statement"] = statement(&reply);
        assert!(!sample["statement"]["use"].to_string().contains("\"port\""));
        sample["reply"] = reply;
    } else {
        sample["reply"] = first;
    }
    sample
}

async fn record() -> BTreeMap<&'static str, Value> {
    let mut files = BTreeMap::new();
    let cases = cases();

    let mut rig = Rig::new().await;
    rig.store.set_port_rules_ready(false);
    let old = rig.put("old-approvals", &cases[0].scope());
    let mut without_ports = rig.phone("secret.list", &json!({})).await;
    assert!(without_ports.get("rule_ports").is_none());
    assert_eq!(old["reply"]["error"]["code"], "secret_port_unsupported");
    rig.store.set_port_rules_ready(true);
    let mut puts: Vec<_> = cases.iter().map(|case| rig.put(case.name, &case.scope())).collect();
    puts.push(old);
    files.insert("put.json", json!(puts));

    let mut uses = Vec::new();
    let mut listed = rig.phone("secret.list", &json!({})).await;
    assert_eq!(listed["rule_ports"], true);
    for case in &cases {
        uses.push(used(&mut rig, case).await);
    }
    files.insert("use.json", json!(uses));

    let nas = |port: Option<u16>| cases[0].target(port);
    let flows = vec![
        installed(&mut rig, "name-and-port", "only-a-rule-with-a-port", &nas(None)),
        installed(&mut rig, "mixed", "only-the-requested-destination", &nas(None)),
        installed(&mut rig, "mixed", "a-target-with-a-port", &nas(Some(8443))),
        installed(&mut rig, "ipv4", "an-address-as-the-only-host", &cases[1].target(None)),
        installed(&mut rig, "mixed", "an-address-among-other-hosts", &cases[1].target(None)),
    ];
    assert_eq!(flows[0]["reply"]["error"]["code"], "not_found");
    assert_eq!(flows[2]["reply"]["error"], "invalid_params");
    for (index, host) in [(1, "nas.home.example"), (3, "192.0.2.10"), (4, "192.0.2.10")] {
        assert_eq!(flows[index]["statement"]["v"], "ck-secret-flow-statement/v1");
        let fields = &flows[index]["statement"]["use"];
        assert_eq!(fields["host"], host);
        assert_eq!(fields["path_prefix"], "/status");
        assert_eq!(fields["methods"], json!(["GET"]));
        assert!(fields.get("rules").is_none());
    }
    files.insert("flow.json", json!(flows));

    files.insert(
        "targets.json",
        json!([
            {"case":"every-key","exchange":rig.targets(&["name-and-port","ipv4","ipv6-and-port","mixed"])},
            {"case":"an-address-on-443","exchange":rig.targets(&["ipv4"])},
            {"case":"an-unknown-name","exchange":rig.targets(&["absent"])},
        ]),
    );

    // The same rows with a computer whose vault is too old, and one refused address.
    rig.store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    rig.store
        .record_sync_peer_features(vec![(PEER.into(), "stream".into(), Vec::new())], || true)
        .unwrap();
    let (kept, dropped) = ("name-and-port", "ipv4");
    let rows = |reply: &Value, name: &str| -> Value {
        let mut rows = reply["secrets"].as_array().unwrap().clone();
        rows.retain(|row| row["name"] == name);
        for row in &mut rows {
            // Grant ids are random and have nothing to do with the address.
            row["grants"] = json!([]);
        }
        json!({"rule_ports":reply["rule_ports"],"secrets":rows})
    };
    let mut waiting = rows(&rig.phone("secret.list", &json!({})).await, kept);
    assert_eq!(waiting["secrets"][0]["waiting_computers"], json!([format!("fed-computer:{PEER}")]));
    rig.sql
        .execute("UPDATE agent_secrets SET host='127.1' WHERE name=?1", [dropped])
        .unwrap();
    let mut refused = rows(&rig.phone("secret.list", &json!({})).await, dropped);
    assert_eq!(refused["secrets"][0]["unusable_reason"], "address_refused");
    for reply in [&mut listed, &mut without_ports, &mut waiting, &mut refused] {
        crate::test_support::project_legacy_secret_list(reply);
    }
    files.insert(
        "list.json",
        json!([
            {"case":"every-form","request":{"method":"secret.list","params":{}},"reply":listed},
            {"case":"a-port-would-be-refused-now","reply":without_ports},
            {"case":"not-on-another-computer-yet","reply":waiting},
            {"case":"an-address-refused-now","reply":refused},
        ]),
    );

    let mut phone = Rig::new().await;
    let mut deposits = Vec::new();
    for (index, case) in (1..).zip(&cases) {
        deposits.push(deposit(&mut phone, index, case).await);
    }
    let mut flat = deposits[0]["request"]["params"].clone();
    flat.as_object_mut().unwrap().remove("rules");
    flat["host"] = json!("nas.home.example");
    flat["port"] = json!(8443);
    let reply = phone.phone("secret.deposit", &flat).await;
    assert_eq!(reply["error"], "invalid_params");
    deposits.push(json!({
        "case":"a-port-beside-host","request":{"method":"secret.deposit","params":flat},"reply":reply,
    }));
    let public = |scalar: u8| kem::public_half(&kem::pem_from_scalar(&[scalar; 32])).unwrap().0;
    files.insert(
        "deposit.json",
        json!({
            "keys":{
                "phone_deposit_private_hex":sc_hex(&[3; 32]),"phone_deposit_public_hex":sc_hex(&public(3)),
                "vault_deposit_private_hex":sc_hex(&[9; 32]),"vault_deposit_public_hex":sc_hex(&public(9)),
                "info":String::from_utf8(agent_secret::DEPOSIT_INFO.to_vec()).unwrap(),
                "plaintext_hex":sc_hex(plaintext().expose()),
            },
            "cases":deposits,
        }),
    );

    files
}

fn check_published_features(recorded: &[u8]) {
    use base64::Engine as _;
    use credentials_core::sync_seal::{features_entry_signing_input, FeaturesEntry};

    let sample: Value = serde_json::from_slice(recorded).unwrap();
    assert_eq!(sample["hub_key"], format!("{PEER}.features"));
    let entry = &sample["entry"];
    let body = entry["body"].as_str().unwrap();
    let public_key = sc_unhex(sample["fleet_record_ed25519_hex"].as_str().unwrap());
    let signature = base64::engine::general_purpose::STANDARD
        .decode(entry["signature_b64"].as_str().unwrap()).unwrap();
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(&features_entry_signing_input(body), &signature).unwrap();
    let features: FeaturesEntry = serde_json::from_str(body).unwrap();
    assert!(features.capabilities_of(PEER).unwrap().iter().any(|name| name == "secret-rule-port/v1"));
}

#[tokio::test]
async fn secret_rule_port_samples_are_recorded_from_the_real_handlers() {
    let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join(SAMPLES);
    let current = dir.with_file_name("secret-rule-port-v1.1");
    let mut files: BTreeMap<String, Vec<u8>> = record()
        .await
        .into_iter()
        .map(|(name, value)| {
            let text = format!("{}\n", serde_json::to_string_pretty(&value).unwrap());
            (name.to_owned(), text.into_bytes())
        })
        .collect();
    let flow = files.remove("flow.json").unwrap();
    let released_flow = std::fs::read(dir.join("flow.json")).unwrap();
    check_released_flow(&released_flow);
    files.insert("flow.json".into(), released_flow);
    files.insert("README.md".into(), std::fs::read(dir.join("README.md")).unwrap());
    // The signed features entry names only what the vault read when this set was published.
    let features = std::fs::read(dir.join("sync-features.json")).unwrap();
    check_published_features(&features);
    files.insert("sync-features.json".into(), features);
    check_samples(&dir, files, false);
    check_samples(&current, BTreeMap::from([
        ("README.md".into(), std::fs::read(current.join("README.md")).unwrap()),
        ("flow.json".into(), flow),
    ]), std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1"));
}

fn check_samples(dir: &std::path::Path, mut files: BTreeMap<String, Vec<u8>>, emit: bool) {
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", sc_sha256_hex(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if emit {
        for (name, bytes) in files.iter().filter(|(name, _)| *name != "README.md") {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
    }
    for (name, bytes) in &files {
        let committed = std::fs::read(dir.join(name)).unwrap();
        assert!(&committed == bytes, "{name} differs from what the vault answers");
    }
}

fn check_released_flow(bytes: &[u8]) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let rows: Vec<Value> = serde_json::from_slice(bytes).unwrap();
    let mut statements = 0;
    for row in rows {
        let Some(encoded) = row["reply"]["statement_b64url"].as_str() else { continue };
        let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        let statement: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(statement, row["statement"]);
        let secret = &statement["secret"];
        let mut destination = statement["use"].clone();
        let methods: Vec<String> = serde_json::from_value(
            destination.as_object_mut().unwrap().remove("methods").unwrap(),
        ).unwrap();
        let scope = SecretScope::from_use(secret["kind"].as_str().unwrap(), &destination).unwrap();
        let rebuilt = agent_secret::flow_approval_statement_for_asker(
            statement["request_id"].as_str().unwrap(),
            statement["member_id"].as_str().unwrap(),
            secret["incarnation"].as_str().unwrap(),
            secret["name"].as_str().unwrap(),
            &serde_json::from_value(statement["flow"].clone()).unwrap(),
            &scope,
            Some(&methods),
            statement["request_expires_at_ms"].as_i64().unwrap(),
            "",
        ).unwrap();
        assert_eq!(serde_json::to_vec(&rebuilt).unwrap(), bytes);
        statements += 1;
    }
    assert_eq!(statements, 2);
}
