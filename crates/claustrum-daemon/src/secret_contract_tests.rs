// Wire-contract tests for the agent-secret surface (docs/wire-contract-v1.md §15).
//
// Included into the daemon's `tests` module so each test's full name is
// `tests::<name>`, which is how scripts/fast-check.py pins required protections.
//
// The §15 golden examples are the contract: every test below reads them from the doc,
// pins their key sets with literals written here (not derived from the vault), proves
// the vault's own parser accepts each golden request and refuses it with a key removed
// or added, and compares the vault's real reply against the golden reply's key set.
// Hosts and origins come only from the doc, so this file holds no URL literals.

const SECRET_CONTRACT_DOC: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/wire-contract-v1.md"
));
pub(super) const SECRET_CONTRACT_VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../credentials-core/tests/vectors/secret-approval-v1.json"
));

/// The flow approval vectors behind the §15 flow statement and `version` envelope goldens.
pub(super) const SECRET_FLOW_CONTRACT_VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../credentials-core/tests/vectors/secret-flow-approval-v1.json"
));
/// The forwarded-statement vectors behind the §15 v2 statement goldens: the same cases
/// the real statement encoders emit for an asking computer, pinned byte for byte.
const SECRET_USE_V2_CONTRACT_VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../credentials-core/tests/vectors/secret-approval-v2.json"
));
const SECRET_FLOW_V2_CONTRACT_VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../credentials-core/tests/vectors/secret-flow-approval-v2.json"
));
pub(super) const SC_FP: &str = "11111111111111111111111111111111";
const SC_MEMBER: &str = "fed-computer:22222222222222222222222222222222";
const SC_UNKNOWN_REQUEST: &str = "00000000000000000000000000";

/// Every golden id the §15 text carries. `every_secret_golden_example_in_the_wire_contract_is_checked`
/// requires this list and the doc's markers to be the same set, so a golden added to the
/// doc without a test, or a test whose golden was deleted, fails.
/// The goldens that are one JSON string, not an object: the exact base64url envelope bytes
/// the phone signs for a `version` approval, and the exact aad string a member vault sends
/// the secret home, each checked byte for byte. They are the only blocks `secret_golden`
/// cannot parse, so they are named here.
const SECRET_GOLDEN_STRING_IDS: &[&str] = &["envelope.flow.bytes", "federation.secret_use.aad"];

const SECRET_GOLDEN_IDS: &[&str] = &[
    "basic_auth.disabled",
    "basic_auth.not_found",
    "basic_auth.ambiguous",
    "use.request.basic_auth_by_target",
    "usage.report_scoped.request",
    "usage.report_scoped.result",
    "phone_keys_register.request",
    "phone_keys_register.result",
    "deposit_keys.request",
    "deposit_keys.result",
    "deposit.request.api_key",
    "deposit.request.site_login",
    "deposit.result.stored",
    "deposit.result.already_stored",
    "approve.request",
    "approve.result",
    "list.request",
    "list.result",
    "list.result.flow",
    "delete.request.name",
    "delete.result.statement",
    "delete.request.signed",
    "delete.result",
    "revoke_grant.request",
    "revoke_grant.result",
    "use.request.api_key",
    "use.request.api_key.defaults",
    "use.request.site_login",
    "use.request.local_program",
    "use.result.released.local_program",
    "ssh_sign.request",
    "ssh_sign.result.signed",
    "federation.secret_ssh_sign.request",
    "federation.secret_ssh_sign.result.sealed",
    "use.result.released.api_key",
    "use.result.released.site_login",
    "use.result.approval_required",
    "use.result.not_found.other_destination",
    "use.request.flow.api_key",
    "use.request.flow.site_login",
    "request_flow_approval.request.api_key",
    "request_flow_approval.request.site_login",
    "request_flow_approval.result",
    "revoke_flow_grants.request",
    "revoke_flow_grants.result",
    "revoke_flow_grants.request.all_versions",
    "revoke_flow_grants.result.none",
    "statement.use",
    "statement.delete",
    "statement.flow",
    "envelope.allow",
    "envelope.delete",
    "envelope.flow",
    "envelope.flow.bytes",
    "error.result",
    "error.phone_not_attested",
    "home.request",
    "home.result.single",
    "home.result.home",
    "home.result.remote",
    "home.refused.elsewhere",
    "federation.secret_use.aad",
    "federation.secret_use.request",
    "federation.secret_use.result.sealed",
    "federation.secret_use.result.approval_required",
    "statement.use.v2",
    "statement.flow.v2",
    "federation.secret_request_flow_approval.request",
    "federation.secret_request_flow_approval.result",
    "federation.secret_revoke_flow_grants.request",
    "federation.secret_revoke_flow_grants.result",
];

/// The raw JSON text of one `<!-- golden:<id> -->` block in the wire contract.
fn secret_golden_text(id: &str) -> &'static str {
    let marker = format!("<!-- golden:{id} -->\n```json\n");
    let found: Vec<usize> = SECRET_CONTRACT_DOC
        .match_indices(&marker)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        found.len(),
        1,
        "docs/wire-contract-v1.md must carry golden `{id}` exactly once"
    );
    let start = found[0] + marker.len();
    let end = SECRET_CONTRACT_DOC[start..]
        .find("\n```")
        .unwrap_or_else(|| panic!("golden `{id}` has no closing fence"));
    &SECRET_CONTRACT_DOC[start..start + end]
}

fn secret_golden(id: &str) -> serde_json::Value {
    secret_optional_golden(id).unwrap_or_else(|| panic!("golden `{id}` is missing from §15"))
}

/// The golden's value, or `None` when the wire contract carries no such block.
/// Only the block that pins an optional key uses this; other callers want `secret_golden`.
fn secret_optional_golden(id: &str) -> Option<serde_json::Value> {
    let marker = format!("<!-- golden:{id} -->\n```json\n");
    let blocks: Vec<usize> = SECRET_CONTRACT_DOC
        .match_indices(&marker)
        .map(|(at, _)| at)
        .collect();
    match blocks.as_slice() {
        [] => None,
        [at] => {
            let start = at + marker.len();
            let end = SECRET_CONTRACT_DOC[start..]
                .find("\n```")
                .unwrap_or_else(|| panic!("golden `{id}` has no closing fence"));
            Some(
                serde_json::from_str(&SECRET_CONTRACT_DOC[start..start + end])
                    .unwrap_or_else(|e| panic!("golden `{id}` is not JSON: {e}")),
            )
        }
        _ => panic!("docs/wire-contract-v1.md must carry golden `{id}` at most once"),
    }
}

/// A golden block that holds one JSON string rather than an object.
fn secret_golden_string(id: &str) -> String {
    serde_json::from_str(secret_golden_text(id))
        .unwrap_or_else(|e| panic!("golden `{id}` is not a JSON string: {e}"))
}

/// Every object key path in `value`: `a`, `a.b`, and `a[].b` for objects inside arrays.
/// Arrays contribute the union of their elements, so one example can show an optional
/// key that only some elements carry.
fn secret_shape(value: &serde_json::Value) -> std::collections::BTreeSet<String> {
    fn walk(value: &serde_json::Value, prefix: &str, out: &mut std::collections::BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    out.insert(path.clone());
                    walk(child, &path, out);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(item, &format!("{prefix}[]"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = std::collections::BTreeSet::new();
    walk(value, "", &mut out);
    out
}

fn secret_keys(paths: &str) -> std::collections::BTreeSet<String> {
    paths.split_whitespace().map(str::to_owned).collect()
}

/// The golden's key set equals the literal pinned here, which is written independently
/// of both the doc and the vault: renaming a field in either fails.
fn assert_secret_golden_shape(id: &str, pinned: &str) -> serde_json::Value {
    let golden = secret_golden(id);
    assert_eq!(
        secret_shape(&golden),
        secret_keys(pinned),
        "golden `{id}` changed its key set"
    );
    golden
}

/// The vault's real reply has exactly the golden's key set.
fn assert_secret_reply_matches(id: &str, reply: &serde_json::Value) {
    assert_eq!(
        secret_shape(reply),
        secret_shape(&secret_golden(id)),
        "the vault's reply differs in key set from golden `{id}`: {reply}"
    );
}

pub(super) fn sc_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sc_unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn sc_b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn sc_unb64(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .expect("base64url")
}

fn sc_sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sc_hex(&sha2::Sha256::digest(bytes))
}

fn sc_now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn sc_answer(answer: crate::secret_phone::PhoneAnswer) -> serde_json::Value {
    match answer {
        crate::secret_phone::PhoneAnswer::Reply(value) => value,
        crate::secret_phone::PhoneAnswer::ConnectDescription { providers, resources, connected } => {
            connect_describe::reply(&providers, resources.as_deref(), &connected)
        }
        crate::secret_phone::PhoneAnswer::PushSecrets(_) => panic!("alert secrets have their own samples"),
        crate::secret_phone::PhoneAnswer::InvalidParams(_) => {
            json!({"transport":"invalid_params"})
        }
        crate::secret_phone::PhoneAnswer::PermissionsOperatorRequired => {
            json!({"transport":"permissions_operator_required"})
        }
    }
}

fn sc_use_answer(answer: crate::secret_use::UseAnswer) -> serde_json::Value {
    match answer {
        crate::secret_use::UseAnswer::Reply(value) => value,
        crate::secret_use::UseAnswer::InvalidParams => json!({"transport":"invalid_params"}),
    }
}

/// A test vault with this computer's member id, the deposit key and one phone
/// registered under pairing `pair-A`, driven through the phone transport with an
/// injected pairing lookup.
struct SecretFlow {
    _root: TestTempDir,
    surface: Arc<ReadSurface>,
    store: Arc<EncryptedStore>,
    signer: p256::ecdsa::SigningKey,
    phone_pem: String,
    vault_pub: Vec<u8>,
    deposit_keys_reply: serde_json::Value,
    register_reply: serde_json::Value,
}

impl SecretFlow {
    async fn new(seed: u8) -> Self {
        let (surface, store, _db, root) = tmp_surface_with_store(seed);
        store.ensure_secret_deposit_key().expect("deposit key");
        store
            .set_federation_self_member_audited(
                SC_MEMBER,
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .expect("self member");
        let signer = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).expect("signer");
        let phone_pem = credentials_core::kem::pem_from_scalar(&[3; 32]);
        let mut flow = SecretFlow {
            _root: root,
            surface,
            store,
            signer,
            phone_pem,
            vault_pub: Vec::new(),
            deposit_keys_reply: json!(null),
            register_reply: json!(null),
        };
        flow.deposit_keys_reply = flow.phone("secret.deposit_keys", json!({})).await;
        flow.vault_pub = sc_unhex(
            flow.deposit_keys_reply["keys"][0]["pub"]
                .as_str()
                .expect("deposit key pub"),
        );
        flow.register_reply = flow
            .phone("secret.phone_keys_register", flow.register_request())
            .await;
        assert_eq!(flow.register_reply, json!({"status":"stored"}));
        flow
    }

    /// The golden registration request, carrying this test phone's real keys.
    fn register_request(&self) -> serde_json::Value {
        let mut request = secret_golden("phone_keys_register.request");
        let (deposit_pub, _) =
            credentials_core::kem::public_half(&self.phone_pem).expect("phone public key");
        request["deposit_pub"] = json!(sc_hex(&deposit_pub));
        request["approval_pub"] = json!(sc_hex(
            self.signer
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
        ));
        request
    }

    async fn phone(&self, method: &str, params: serde_json::Value) -> serde_json::Value {
        self.phone_on_build(method, params, Some("production"))
            .await
    }

    async fn phone_on_build(
        &self,
        method: &str,
        params: serde_json::Value,
        peer_build: Option<&str>,
    ) -> serde_json::Value {
        sc_answer(
            crate::secret_phone::serve_with_lookup(
                Arc::clone(&self.store),
                SC_FP,
                peer_build,
                method,
                &params,
                tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE,
                async {
                    Some(json!({"devices":[{"class":"phone","fingerprint":SC_FP,"pairing_id":"pair-A"}]}))
                },
            )
            .await,
        )
    }

    /// Seal `material` to the vault's deposit key for the golden deposit request `id`.
    fn deposit_request(
        &self,
        id: &str,
        material: &credentials_core::agent_secret::SecretMaterial,
    ) -> serde_json::Value {
        use credentials_core::agent_secret::{self as secrets, SecretScope};
        let mut request = secret_golden(id);
        let text = |key: &str| request[key].as_str().expect("golden text").to_owned();
        let scope = if request["kind"] == "agent_api_key" {
            SecretScope::ApiKey {
                host: text("host"),
                path_prefix: request["path_prefix"].as_str().map(str::to_owned),
                location: text("location"),
            }
        } else {
            SecretScope::SiteLogin {
                origin: text("origin"),
            }
        };
        let aad = secrets::deposit_aad(
            &text("deposit_id"),
            &text("member_id"),
            &text("name"),
            &scope,
        )
        .expect("aad");
        let plaintext = secrets::deposit_plaintext(material);
        let (enc, ciphertext) = credentials_core::kem::seal_auth(
            &self.phone_pem,
            &self.vault_pub,
            plaintext.expose(),
            secrets::DEPOSIT_INFO,
            &aad,
        )
        .expect("seal deposit");
        request["enc_b64url"] = json!(sc_b64(&enc));
        request["ciphertext_b64url"] = json!(sc_b64(&ciphertext));
        request
    }

    async fn deposit_both(&self) -> (serde_json::Value, serde_json::Value) {
        use credentials_core::{agent_secret::SecretMaterial, secret::Secret};
        let api = self.deposit_request(
            "deposit.request.api_key",
            &SecretMaterial::ApiKey(Secret::new(b"sk-example-fixture".to_vec())),
        );
        let login = self.deposit_request(
            "deposit.request.site_login",
            &SecretMaterial::SiteLogin {
                username: Secret::new("alice".to_owned()),
                password: Secret::new("correct horse".to_owned()),
                otpauth: Some(Secret::new(
                    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".to_owned(),
                )),
            },
        );
        (
            self.phone("secret.deposit", api).await,
            self.phone("secret.deposit", login).await,
        )
    }

    fn use_secret(&self, sender: &str, params: &serde_json::Value) -> serde_json::Value {
        sc_use_answer(crate::secret_use::serve(
            &self.store,
            Some(&subc_protocol::Principal::Reserved {
                module_id: sender.into(),
            }),
            params,
            sc_now_ms,
        ))
    }

    /// The golden envelope with this flow's items and decision, signed by the registered
    /// approval key, inside the golden request `golden_request`. Starting from the golden
    /// envelope means a key renamed in the doc reaches the vault's strict parser.
    fn signed(
        &self,
        golden_request: &str,
        items: serde_json::Value,
        duration: &str,
        grant_expires_at_ms: i64,
        issued_at_ms: i64,
    ) -> serde_json::Value {
        use p256::ecdsa::signature::Signer as _;
        let decision = if duration == "none" {
            "delete"
        } else {
            "allow"
        };
        let mut envelope = secret_golden(if decision == "delete" {
            "envelope.delete"
        } else {
            "envelope.allow"
        });
        envelope["items"] = items;
        envelope["decision"] = json!(decision);
        envelope["duration"] = json!(duration);
        envelope["grant_expires_at_ms"] = json!(grant_expires_at_ms);
        envelope["device_fingerprint"] = json!(SC_FP);
        envelope["issued_at_ms"] = json!(issued_at_ms);
        // serde_json sorts object keys and these values are ASCII strings and small
        // integers, so this is the RFC 8785 canonical form the vault requires.
        let bytes = serde_json::to_vec(&envelope).expect("envelope bytes");
        let signature: p256::ecdsa::Signature = self.signer.sign(&bytes);
        let mut request = secret_golden(golden_request);
        request["envelope_b64url"] = json!(sc_b64(&bytes));
        request["signature_b64url"] = json!(sc_b64(signature.to_der().as_bytes()));
        request
    }

    async fn approve(
        &self,
        statement_reply: &serde_json::Value,
        duration: &str,
        with_unknown: bool,
    ) -> serde_json::Value {
        let statement = statement_reply["statement_b64url"]
            .as_str()
            .unwrap_or_else(|| panic!("no statement to approve: {statement_reply}"));
        let mut items = vec![json!({
            "request_id": statement_reply["request_id"],
            "statement_sha256": sc_sha256_hex(&sc_unb64(statement)),
        })];
        if with_unknown {
            items.push(json!({"request_id":SC_UNKNOWN_REQUEST,"statement_sha256":"0".repeat(64)}));
        }
        let issued = sc_now_ms();
        let expiry = match duration {
            "hour" => issued + 3_600_000,
            "permanent" | "version" => 0,
            other => panic!("unsupported test duration {other}"),
        };
        let request = self.signed("approve.request", json!(items), duration, expiry, issued);
        self.phone("secret.approve", request).await
    }

    /// Deposit both kinds, ask for both, approve both, and release both once.
    async fn granted_and_used(&self) -> (serde_json::Value, serde_json::Value) {
        self.deposit_both().await;
        let api_statement = self.use_secret("aft", &secret_golden("use.request.api_key"));
        let login_statement =
            self.use_secret("cerebellum", &secret_golden("use.request.site_login"));
        let approved = self.approve(&api_statement, "permanent", false).await;
        assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
        let approved = self.approve(&login_statement, "hour", false).await;
        assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
        (
            self.use_secret("aft", &secret_golden("use.request.api_key")),
            self.use_secret("cerebellum", &secret_golden("use.request.site_login")),
        )
    }
}

/// The phone parser accepts the golden request; refuses it with any required key
/// removed, any key renamed, or an unknown key added; and still accepts it with each
/// optional key removed.
fn assert_phone_request_key_set_is_closed(
    method: &str,
    golden: &serde_json::Value,
    optional: &[&str],
) {
    use credentials_core::agent_secret::SecretError;
    let parse = |params: &serde_json::Value| crate::secret_phone::parse(method, params, false);
    assert!(parse(golden).is_ok(), "{method} refused its golden request");
    let object = golden.as_object().expect("request object");
    for key in object.keys() {
        let mut without = golden.clone();
        without.as_object_mut().unwrap().remove(key);
        if optional.contains(&key.as_str()) {
            assert!(
                parse(&without).is_ok(),
                "{method} must accept {key} omitted"
            );
        } else {
            assert!(
                matches!(parse(&without), Err(SecretError::InvalidParams)),
                "{method} must refuse a request without {key}"
            );
        }
        let mut renamed = without.clone();
        renamed[format!("{key}_renamed")] = object[key].clone();
        assert!(
            matches!(parse(&renamed), Err(SecretError::InvalidParams)),
            "{method} must refuse {key} under another name"
        );
    }
    let mut extra = golden.clone();
    extra["unexpected"] = json!(true);
    assert!(
        matches!(parse(&extra), Err(SecretError::InvalidParams)),
        "{method} must refuse an unknown key"
    );
}

#[tokio::test]
async fn secret_phone_keys_register_request_and_result_key_sets_match_the_contract() {
    let golden =
        assert_secret_golden_shape("phone_keys_register.request", "deposit_pub approval_pub");
    assert_phone_request_key_set_is_closed("secret.phone_keys_register", &golden, &[]);
    assert_secret_golden_shape("phone_keys_register.result", "status");
    let flow = SecretFlow::new(201).await;
    assert_secret_reply_matches("phone_keys_register.result", &flow.register_reply);
    let again = flow
        .phone("secret.phone_keys_register", flow.register_request())
        .await;
    assert_eq!(again, json!({"status":"already_stored"}));
    assert_secret_reply_matches("phone_keys_register.result", &again);
}

#[tokio::test]
async fn secret_deposit_keys_request_and_result_key_sets_match_the_contract() {
    let golden = assert_secret_golden_shape("deposit_keys.request", "");
    assert_phone_request_key_set_is_closed("secret.deposit_keys", &golden, &[]);
    assert_secret_golden_shape(
        "deposit_keys.result",
        "member_id keys keys[].state keys[].key_id keys[].pub",
    );
    let flow = SecretFlow::new(202).await;
    assert_secret_reply_matches("deposit_keys.result", &flow.deposit_keys_reply);
    assert_eq!(flow.deposit_keys_reply["member_id"], SC_MEMBER);
}

#[tokio::test]
async fn secret_deposit_request_and_result_key_sets_match_the_contract() {
    let api = assert_secret_golden_shape(
        "deposit.request.api_key",
        "deposit_id member_id name kind host path_prefix location enc_b64url ciphertext_b64url",
    );
    assert_phone_request_key_set_is_closed("secret.deposit", &api, &["path_prefix"]);
    let login = assert_secret_golden_shape(
        "deposit.request.site_login",
        "deposit_id member_id name kind origin enc_b64url ciphertext_b64url",
    );
    assert_phone_request_key_set_is_closed("secret.deposit", &login, &[]);
    // A login deposit never carries the API-key scope keys, nor an API key the login one.
    for (golden, foreign) in [(&login, "host"), (&login, "location"), (&api, "origin")] {
        let mut mixed = golden.clone();
        mixed[foreign] = api.get(foreign).or(login.get(foreign)).unwrap().clone();
        assert!(crate::secret_phone::parse("secret.deposit", &mixed, false).is_err());
    }
    assert_secret_golden_shape("deposit.result.stored", "status incarnation");
    assert_secret_golden_shape("deposit.result.already_stored", "status");

    let flow = SecretFlow::new(203).await;
    let (api_reply, login_reply) = flow.deposit_both().await;
    assert_eq!(api_reply["status"], "stored", "{api_reply}");
    assert_eq!(login_reply["status"], "stored", "{login_reply}");
    assert_secret_reply_matches("deposit.result.stored", &api_reply);
    assert_secret_reply_matches("deposit.result.stored", &login_reply);
    // The incarnation is 32 lowercase hex, as the golden shows.
    assert_eq!(api_reply["incarnation"].as_str().unwrap().len(), 32);
    use credentials_core::{agent_secret::SecretMaterial, secret::Secret};
    let first = flow.deposit_request(
        "deposit.request.api_key",
        &SecretMaterial::ApiKey(Secret::new(b"sk-example-fixture".to_vec())),
    );
    // A fresh seal under the stored deposit id has a different digest: conflict.
    let conflict = flow.phone("secret.deposit", first).await;
    assert_eq!(
        conflict,
        credentials_core::agent_secret::SecretError::DepositConflict.body()
    );
}

#[tokio::test]
async fn secret_deposit_retry_answers_the_already_stored_key_set() {
    let flow = SecretFlow::new(204).await;
    use credentials_core::{agent_secret::SecretMaterial, secret::Secret};
    let request = flow.deposit_request(
        "deposit.request.api_key",
        &SecretMaterial::ApiKey(Secret::new(b"sk-example-fixture".to_vec())),
    );
    assert_eq!(
        flow.phone("secret.deposit", request.clone()).await["status"],
        "stored"
    );
    let retry = flow.phone("secret.deposit", request).await;
    assert_eq!(retry, json!({"status":"already_stored"}));
    assert_secret_reply_matches("deposit.result.already_stored", &retry);
}

#[tokio::test]
async fn secret_use_request_and_result_key_sets_match_the_contract() {
    let stamp = "stamp stamp.owner stamp.owner.kind stamp.owner.module_id stamp.ref \
                 stamp.scope_epoch stamp.kind stamp.attributes stamp.attributes.agent_id \
                 stamp.owner_authorized";
    let api = assert_secret_golden_shape(
        "use.request.api_key",
        &format!("name coverage {stamp} target target.scheme target.host target.port target.path"),
    );
    let defaults = assert_secret_golden_shape(
        "use.request.api_key.defaults",
        &format!("name {stamp} target target.scheme target.host target.path"),
    );
    let login = assert_secret_golden_shape(
        "use.request.site_login",
        &format!(
            "name {stamp} stamp.parent stamp.parent.owner stamp.parent.owner.kind \
             stamp.parent.owner.module_id stamp.parent.ref stamp.parent.scope_epoch \
             stamp.parent_state target target.origin"
        ),
    );
    // The golden stamps are real subc ScopeStamps.
    for golden in [&api, &defaults, &login] {
        serde_json::from_value::<subc_protocol::scope::ScopeStamp>(golden["stamp"].clone())
            .expect("golden stamp decodes as subc's ScopeStamp");
    }
    assert_secret_golden_shape(
        "use.result.released.api_key",
        "status kind key_b64url location",
    );
    assert_secret_golden_shape(
        "use.result.released.site_login",
        "status kind username password totp",
    );
    assert_secret_golden_shape(
        "use.result.approval_required",
        "status request_id statement_b64url expires_at_ms",
    );

    let flow = SecretFlow::new(205).await;
    flow.deposit_both().await;
    let asked = flow.use_secret("aft", &api);
    assert_eq!(asked["status"], "approval_required", "{asked}");
    assert_secret_reply_matches("use.result.approval_required", &asked);
    // Omitting coverage and port is the same call, so it reuses the same request.
    assert_eq!(flow.use_secret("aft", &defaults), asked);
    let login_asked = flow.use_secret("cerebellum", &login);
    assert_eq!(login_asked["status"], "approval_required", "{login_asked}");
    assert_secret_reply_matches("use.result.approval_required", &login_asked);

    // The key set is closed. Name and coverage are optional; missing required
    // keys, renamed keys and caller-supplied agent names return invalid_params.
    let invalid = json!({"transport":"invalid_params"});
    let object = api.as_object().unwrap().clone();
    for key in object.keys() {
        let mut without = api.clone();
        without.as_object_mut().unwrap().remove(key);
        let answer = flow.use_secret("aft", &without);
        if key == "coverage" {
            assert_eq!(answer, asked, "coverage defaults to scope");
        } else if key == "name" {
            assert_eq!(answer, secret_golden("basic_auth.not_found"),
                "the covering header secret is not a Basic sign-in candidate");
        } else {
            assert_eq!(answer, invalid, "secret.use without {key}");
        }
        let mut renamed = without.clone();
        renamed[format!("{key}_renamed")] = object[key].clone();
        assert_eq!(flow.use_secret("aft", &renamed), invalid, "{key} renamed");
    }
    for extra in ["unexpected", "display_name"] {
        let mut params = api.clone();
        params[extra] = json!("Alice");
        assert_eq!(flow.use_secret("aft", &params), invalid, "{extra}");
    }
    for key in ["scheme", "host", "path"] {
        let mut params = api.clone();
        params["target"].as_object_mut().unwrap().remove(key);
        assert_eq!(
            flow.use_secret("aft", &params),
            invalid,
            "target without {key}"
        );
    }
    let mut params = api.clone();
    params["target"]["unexpected"] = json!(1);
    assert_eq!(flow.use_secret("aft", &params), invalid);
    let mut params = login.clone();
    params["target"]["host"] = api["target"]["host"].clone();
    assert_eq!(flow.use_secret("cerebellum", &params), invalid);
    let mut params = api.clone();
    params["target"]["host"] = json!("elsewhere.test");
    assert_eq!(
        flow.use_secret("aft", &params),
        secret_golden("use.result.not_found.other_destination")
    );
    // A stamp missing a field the mapping needs is a refusal, not grammar.
    let not_found =
        json!({"error":{"code":"not_found","class":"permanent","reason":"no_fonso"}});
    for key in ["owner", "ref", "scope_epoch", "kind", "owner_authorized"] {
        let mut params = api.clone();
        params["stamp"].as_object_mut().unwrap().remove(key);
        assert_eq!(
            flow.use_secret("aft", &params),
            not_found,
            "stamp without {key}"
        );
    }

    let approved = flow.approve(&asked, "permanent", false).await;
    assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
    let approved = flow.approve(&login_asked, "hour", false).await;
    assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
    let released = flow.use_secret("aft", &api);
    assert_eq!(released["status"], "released", "{released}");
    assert_secret_reply_matches("use.result.released.api_key", &released);
    assert_eq!(
        released["location"],
        api_location(),
        "location comes from the record"
    );
    let released = flow.use_secret("cerebellum", &login);
    assert_eq!(released["status"], "released", "{released}");
    assert_secret_reply_matches("use.result.released.site_login", &released);
}

fn api_location() -> serde_json::Value {
    secret_golden("deposit.request.api_key")["location"].clone()
}

#[tokio::test]
async fn secret_flow_requests_results_and_the_pinned_flow_vectors_match_the_contract() {
    assert_secret_golden_shape(
        "request_flow_approval.request.api_key",
        "name flow flow.flow_id flow.version flow.code_hash flow.install_id target \
         target.scheme target.host target.port target.path methods",
    );
    assert_secret_golden_shape(
        "request_flow_approval.request.site_login",
        "name flow flow.flow_id flow.version flow.code_hash flow.install_id target \
         target.origin",
    );
    assert_secret_golden_shape(
        "request_flow_approval.result",
        "status request_id statement_b64url expires_at_ms",
    );
    let flow_stamp = "stamp stamp.owner stamp.owner.kind stamp.owner.module_id stamp.ref \
                      stamp.scope_epoch stamp.kind stamp.owner_authorized";
    let api = assert_secret_golden_shape(
        "use.request.flow.api_key",
        &format!(
            "name {flow_stamp} stamp.attributes stamp.attributes.agent_id \
             stamp.attributes.flow_id stamp.attributes.flow_version \
             stamp.attributes.flow_code_hash stamp.attributes.flow_install_id \
             target target.scheme target.host target.port target.path method"
        ),
    );
    let login = assert_secret_golden_shape(
        "use.request.flow.site_login",
        &format!(
            "name {flow_stamp} stamp.attributes stamp.attributes.agent_id \
             stamp.attributes.flow_id stamp.attributes.flow_version \
             stamp.attributes.flow_code_hash stamp.attributes.flow_install_id \
             target target.origin"
        ),
    );
    // The flow stamps are real subc ScopeStamps, and the nested identity names the same
    // installed version the flat stamp attributes do.
    for golden in [&api, &login] {
        serde_json::from_value::<subc_protocol::scope::ScopeStamp>(golden["stamp"].clone())
            .expect("flow golden stamp decodes as subc's ScopeStamp");
    }
    for (stone, nested_id) in [
        ("request_flow_approval.request.api_key", "flow"),
        ("request_flow_approval.request.site_login", "flow"),
        ("use.request.flow.api_key", "stamp/attributes"),
    ] {
        // The nested request object and the flat stamp attributes name one identity: the
        // one the shared flow test helpers stamp and install.
        let nested = secret_golden(stone);
        let expected = sf_identity();
        let (id, version, code_hash, install_id) = if nested_id == "flow" {
            let flow = &nested["flow"];
            (
                flow["flow_id"].clone(),
                flow["version"].clone(),
                flow["code_hash"].clone(),
                flow["install_id"].clone(),
            )
        } else {
            let attributes = &nested["stamp"]["attributes"];
            (
                attributes["flow_id"].clone(),
                attributes["flow_version"].clone(),
                attributes["flow_code_hash"].clone(),
                attributes["flow_install_id"].clone(),
            )
        };
        assert_eq!(id, expected["flow_id"], "{stone}");
        assert_eq!(version, expected["version"], "{stone}");
        assert_eq!(code_hash, expected["code_hash"], "{stone}");
        assert_eq!(install_id, expected["install_id"], "{stone}");
    }
    assert_secret_golden_shape(
        "revoke_flow_grants.request",
        "flow_install_id flow_version",
    );
    assert_secret_golden_shape("revoke_flow_grants.request.all_versions", "flow_install_id");
    assert_secret_golden_shape("revoke_flow_grants.result", "status grants");
    assert_secret_golden_shape("revoke_flow_grants.result.none", "status grants");
    assert_secret_golden_shape(
        "statement.flow",
        "v request_id member_id flow flow.flow_id flow.version flow.code_hash \
         flow.install_id secret secret.name secret.kind secret.incarnation use use.host \
         use.path_prefix use.location use.methods durations request_expires_at_ms",
    );
    let envelope = "v items items[].request_id items[].statement_sha256 decision duration \
                    grant_expires_at_ms device_fingerprint issued_at_ms";
    assert_secret_golden_shape("envelope.flow", envelope);

    // Every flow golden that is a pinned vector is the vector's own bytes.
    let flow_vectors: serde_json::Value = serde_json::from_str(SECRET_FLOW_CONTRACT_VECTORS)
        .expect("pinned flow approval vectors");
    let case = |vectors: &serde_json::Value, name: &str| {
        vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["case"] == name)
            .unwrap_or_else(|| panic!("vector case {name}"))
            .clone()
    };
    let crlf = case(&flow_vectors, "flow-version");
    assert_eq!(
        secret_golden_text("statement.flow"),
        String::from_utf8(sc_unb64(
            crlf["statements"][0]["statement_b64url"].as_str().unwrap()
        ))
        .expect("UTF-8")
    );
    assert_eq!(
        secret_golden_text("envelope.flow"),
        String::from_utf8(sc_unb64(crlf["envelope_b64url"].as_str().unwrap()))
            .expect("UTF-8")
    );
    assert_eq!(
        secret_golden("request_flow_approval.result")["statement_b64url"],
        crlf["statements"][0]["statement_b64url"]
    );
    assert_eq!(
        secret_golden_string("envelope.flow.bytes"),
        crlf["envelope_b64url"].as_str().unwrap()
    );

    let flow = SecretFlow::new(226).await;
    flow.deposit_both().await;
    for (golden_id, use_id) in [
        (
            "request_flow_approval.request.api_key",
            "use.result.released.api_key",
        ),
        (
            "request_flow_approval.request.site_login",
            "use.result.released.site_login",
        ),
    ] {
        let install = secret_golden(golden_id);
        let asked = sf_request(&flow, &install);
        assert_eq!(asked["status"], "approval_required", "{asked}");
        assert_secret_reply_matches("request_flow_approval.result", &asked);
        // The issued statement matches the golden, except that a login statement's `use`
        // holds only `origin` where the golden shows an API key's fields. Its identity and
        // methods are the ones the install request named.
        let statement: serde_json::Value =
            serde_json::from_slice(&sc_unb64(asked["statement_b64url"].as_str().unwrap()))
                .unwrap();
        // A login statement's `use` is the origin alone, where the golden shows an API
        // key's host, prefix, location and methods; every other key is the golden's.
        let golden_shape = secret_shape(&secret_golden("statement.flow"));
        let shape: std::collections::BTreeSet<String> = secret_shape(&statement)
            .into_iter()
            .filter(|path| !path.starts_with("use.") || golden_shape.contains(path))
            .collect();
        assert!(shape.is_subset(&golden_shape), "{statement}");
        assert_eq!(statement["v"], "ck-secret-flow-statement/v1");
        assert_eq!(statement["flow"], install["flow"], "{golden_id}");
        assert_eq!(statement["durations"], json!(["version"]));
        assert_eq!(
            statement["use"].get("methods").is_some(),
            install.get("methods").is_some(),
            "{golden_id}"
        );
        assert_eq!(
            flow.approve(&asked, "version", false).await["results"][0]["outcome"],
            "granted"
        );
        // A run stamped with that installed version releases, in the golden reply shape.
        let released = flow.use_secret("basal", &sf_run(golden_id.ends_with("site_login")));
        assert_eq!(released["status"], "released", "{released}");
        assert_secret_reply_matches(use_id, &released);
        assert_eq!(
            sf_revoke(&flow, &secret_golden("revoke_flow_grants.request"))["status"],
            "revoked"
        );
    }
    // Both requests are gone with their grants, so a versionless revoke finds nothing.
    let repeat = sf_revoke(&flow, &secret_golden("revoke_flow_grants.request.all_versions"));
    assert_eq!(repeat, secret_golden("revoke_flow_grants.result.none"));
}

#[tokio::test]
async fn secret_approve_request_and_result_key_sets_match_the_contract() {
    let golden = assert_secret_golden_shape(
        "approve.request",
        "envelope_b64url signature_b64url card_ref",
    );
    assert_phone_request_key_set_is_closed("secret.approve", &golden, &["card_ref"]);
    assert_secret_golden_shape(
        "approve.result",
        "results results[].request_id results[].outcome results[].code",
    );
    let flow = SecretFlow::new(206).await;
    flow.deposit_both().await;
    let asked = flow.use_secret("aft", &secret_golden("use.request.api_key"));
    let reply = flow.approve(&asked, "permanent", true).await;
    assert_eq!(
        reply,
        json!({"results":[
            {"request_id":asked["request_id"],"outcome":"granted"},
            {"request_id":SC_UNKNOWN_REQUEST,"outcome":"refused","code":"approval_invalid"},
        ]})
    );
    assert_secret_reply_matches("approve.result", &reply);
}

#[tokio::test]
async fn secret_list_request_and_result_key_sets_match_the_contract() {
    let golden = assert_secret_golden_shape("list.request", "");
    assert_phone_request_key_set_is_closed("secret.list", &golden, &[]);
    assert_secret_golden_shape(
        "list.result",
        "secrets secrets[].name secrets[].kind secrets[].incarnation secrets[].state \
         secrets[].host secrets[].path_prefix secrets[].location secrets[].origin \
         secrets[].grants secrets[].grants[].grant_id secrets[].grants[].scope \
         secrets[].grants[].scope.owner secrets[].grants[].scope.kind \
         secrets[].grants[].scope.ref secrets[].grants[].coverage \
         secrets[].grants[].duration secrets[].grants[].expires_at_ms \
         secrets[].grants[].last_use_ms secrets[].grants[].agent_id \
         secrets[].flow_grants",
    );
    let flow = SecretFlow::new(207).await;
    flow.granted_and_used().await;
    // The reply names each agent grant's `agent_id`, and the flow grants live in their own
    // array with `flow` and duration `version` in place of a scope and coverage. This store
    // holds agent grants only, so its flow arrays are empty and every other golden key is
    // the real reply's.
    let listed = flow.phone("secret.list", json!({})).await;
    assert_eq!(listed["secrets"][0]["grants"][0]["agent_id"], "agent-A");
    for secret in listed["secrets"].as_array().unwrap() {
        assert!(secret["flow_grants"].as_array().unwrap().is_empty());
        assert!(secret["revision"].as_u64().is_some_and(|revision| revision > 0));
        let expected = (secret["kind"] == "agent_api_key").then(|| json!([]));
        assert_eq!(secret.get("programs"), expected.as_ref());
    }
    // The live list adds to the published example: revisions, program places, and what an
    // edit would keep.
    let reply = secret_shape(&listed);
    let golden = secret_shape(&secret_golden("list.result"));
    assert!(golden.is_subset(&reply), "the reply lacks a golden key: {listed}");
    let newer: std::collections::BTreeSet<String> = reply.difference(&golden).cloned().collect();
    let expected_newer = [
        "secrets[].edit_keeps",
        "secrets[].edit_keeps.automations",
        "secrets[].edit_keeps.permissions",
        "secrets[].programs",
        "secrets[].revision",
    ]
    .map(String::from)
    .into();
    assert_eq!(newer, expected_newer, "unexpected keys on the live list");
    // The permanent grant omits its expiry; the hour grant carries one.
    let grants: Vec<&serde_json::Value> = listed["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|secret| &secret["grants"][0])
        .collect();
    for grant in grants {
        assert_eq!(
            grant.get("expires_at_ms").is_some(),
            grant["duration"] != "permanent",
            "{grant}"
        );
    }
}

/// The `flow_grants` half of the `secret.list` reply: the golden row shape once a flow
/// grant exists, with the properties an empty flow array cannot show — the flow identity
/// in place of an asking scope, duration `version`, no expiry, and `methods` only for an
/// API key.
#[tokio::test]
async fn secret_list_flow_grant_rows_carry_the_golden_keys_and_no_expiry() {
    let flow = SecretFlow::new(224).await;
    flow.deposit_both().await;
    for login in [false, true] {
        let asked = sf_request(&flow, &sf_install(login));
        assert_eq!(asked["status"], "approval_required", "{asked}");
        assert_eq!(
            flow.approve(&asked, "version", false).await["results"][0]["outcome"],
            "granted"
        );
    }
    let mut listed = flow.phone("secret.list", json!({})).await;
    crate::test_support::project_legacy_secret_list(&mut listed);
    assert_secret_reply_matches("list.result.flow", &listed);
    // Neither grant has released anything yet, so neither row carries `last_use_ms`: the
    // reply leaves it out until the first release.
    let without_methods = |value: &serde_json::Value| -> std::collections::BTreeSet<String> {
        secret_shape(value)
            .into_iter()
            .filter(|path| !path.starts_with("methods"))
            .collect()
    };
    let golden = secret_keys("grant_id flow flow.flow_id flow.version flow.install_id duration");
    let mut rows = 0;
    for secret in listed["secrets"].as_array().unwrap() {
        for row in secret["flow_grants"].as_array().unwrap() {
            rows += 1;
            assert_eq!(without_methods(row), golden, "flow row keys: {row}");
            assert_eq!(row["duration"], "version", "{row}");
            assert_eq!(
                row.get("methods").is_some(),
                secret["kind"] == "agent_api_key",
                "{row}"
            );
        }
    }
    assert_eq!(rows, 2, "one flow grant per deposited secret: {listed}");
}

#[tokio::test]
async fn secret_delete_request_and_result_key_sets_match_the_contract() {
    let name = assert_secret_golden_shape("delete.request.name", "name");
    assert_phone_request_key_set_is_closed("secret.delete", &name, &[]);
    let signed =
        assert_secret_golden_shape("delete.request.signed", "envelope_b64url signature_b64url");
    assert_phone_request_key_set_is_closed("secret.delete", &signed, &[]);
    // A card_ref belongs to approve only.
    let mut with_card = signed.clone();
    with_card["card_ref"] = json!("card-1");
    assert!(crate::secret_phone::parse("secret.delete", &with_card, false).is_err());
    assert_secret_golden_shape(
        "delete.result.statement",
        "status request_id statement_b64url expires_at_ms",
    );
    assert_secret_golden_shape(
        "delete.result",
        "results results[].request_id results[].outcome",
    );

    let flow = SecretFlow::new(208).await;
    flow.deposit_both().await;
    let step_one = flow.phone("secret.delete", name).await;
    assert_eq!(step_one["status"], "approval_required", "{step_one}");
    assert_secret_reply_matches("delete.result.statement", &step_one);
    let statement: serde_json::Value =
        serde_json::from_slice(&sc_unb64(step_one["statement_b64url"].as_str().unwrap())).unwrap();
    assert_secret_reply_matches("statement.delete", &statement);
    let items = json!([{
        "request_id": step_one["request_id"],
        "statement_sha256": sc_sha256_hex(&sc_unb64(step_one["statement_b64url"].as_str().unwrap())),
    }]);
    let request = flow.signed(
        "delete.request.signed",
        items,
        "none",
        step_one["expires_at_ms"].as_i64().unwrap(),
        sc_now_ms(),
    );
    let step_two = flow.phone("secret.delete", request).await;
    assert_eq!(
        step_two,
        json!({"results":[{"request_id":step_one["request_id"],"outcome":"granted"}]})
    );
    assert_secret_reply_matches("delete.result", &step_two);
}

#[tokio::test]
async fn secret_revoke_grant_request_and_result_key_sets_match_the_contract() {
    let golden = assert_secret_golden_shape("revoke_grant.request", "grant_id");
    assert_phone_request_key_set_is_closed("secret.revoke_grant", &golden, &[]);
    assert_secret_golden_shape("revoke_grant.result", "outcome");
    let flow = SecretFlow::new(209).await;
    flow.granted_and_used().await;
    let listed = flow.phone("secret.list", json!({})).await;
    let mut request = golden.clone();
    request["grant_id"] = listed["secrets"][0]["grants"][0]["grant_id"].clone();
    let revoked = flow.phone("secret.revoke_grant", request.clone()).await;
    assert_eq!(revoked, json!({"outcome":"revoked"}));
    assert_secret_reply_matches("revoke_grant.result", &revoked);
    let again = flow.phone("secret.revoke_grant", request).await;
    assert_eq!(again, json!({"outcome":"not_found"}));
    assert_secret_reply_matches("revoke_grant.result", &again);
}

/// The signed byte layouts in §15 equal the pinned phone-app (iOS) test vectors byte for
/// byte, and the statement the vault really issues has the golden statement's key set.
#[tokio::test]
async fn secret_statement_and_envelope_key_sets_match_the_contract_and_the_pinned_vectors() {
    assert_secret_golden_shape(
        "statement.use",
        "v request_id member_id scope scope.owner scope.kind scope.ref scope.epoch agent_id \
         coverage secret secret.name secret.kind secret.incarnation use use.host \
         use.path_prefix use.location durations request_expires_at_ms",
    );
    assert_secret_golden_shape(
        "statement.delete",
        "v request_id member_id secret secret.name secret.kind secret.incarnation \
         request_expires_at_ms",
    );
    let envelope = "v items items[].request_id items[].statement_sha256 decision duration \
                    grant_expires_at_ms device_fingerprint issued_at_ms";
    assert_secret_golden_shape("envelope.allow", envelope);
    assert_secret_golden_shape("envelope.delete", envelope);

    let vectors: serde_json::Value =
        serde_json::from_str(SECRET_CONTRACT_VECTORS).expect("pinned vectors");
    let case = |name: &str| {
        vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["case"] == name)
            .unwrap_or_else(|| panic!("vector case {name}"))
            .clone()
    };
    let decoded = |b64: &serde_json::Value| {
        String::from_utf8(sc_unb64(b64.as_str().unwrap())).expect("UTF-8")
    };
    let approval = case("approval");
    let delete = case("delete");
    assert_eq!(
        secret_golden_text("statement.use"),
        decoded(&approval["statements"][0]["statement_b64url"])
    );
    assert_eq!(
        secret_golden_text("envelope.allow"),
        decoded(&approval["envelope_b64url"])
    );
    assert_eq!(
        secret_golden_text("statement.delete"),
        decoded(&delete["statements"][0]["statement_b64url"])
    );
    assert_eq!(
        secret_golden_text("envelope.delete"),
        decoded(&delete["envelope_b64url"])
    );
    let approve = secret_golden("approve.request");
    assert_eq!(approve["envelope_b64url"], approval["envelope_b64url"]);
    assert_eq!(approve["signature_b64url"], approval["signature_b64url"]);
    let signed_delete = secret_golden("delete.request.signed");
    assert_eq!(signed_delete["envelope_b64url"], delete["envelope_b64url"]);
    assert_eq!(
        signed_delete["signature_b64url"],
        delete["signature_b64url"]
    );
    assert_eq!(
        secret_golden("use.result.approval_required")["statement_b64url"],
        approval["statements"][0]["statement_b64url"]
    );
    assert_eq!(
        secret_golden("delete.result.statement")["statement_b64url"],
        delete["statements"][0]["statement_b64url"]
    );

    // The statement the vault issues today has the golden's key set, with the agent
    // named by the stamp's agent id.
    let flow = SecretFlow::new(210).await;
    flow.deposit_both().await;
    let use_request = secret_golden("use.request.api_key");
    let asked = flow.use_secret("aft", &use_request);
    let statement: serde_json::Value =
        serde_json::from_slice(&sc_unb64(asked["statement_b64url"].as_str().unwrap())).unwrap();
    assert_secret_reply_matches("statement.use", &statement);
    assert_eq!(
        statement["agent_id"],
        use_request["stamp"]["attributes"]["agent_id"]
    );
    let login = flow.use_secret("cerebellum", &secret_golden("use.request.site_login"));
    let statement: serde_json::Value =
        serde_json::from_slice(&sc_unb64(login["statement_b64url"].as_str().unwrap())).unwrap();
    assert_eq!(
        statement["use"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec!["origin"],
        "a login statement's use object is the origin alone"
    );
}

/// The secret-home goldens in §15: the request, one reply per role row, and the
/// remote-role refusal, through the real phone parser and the real store.
#[tokio::test]
async fn secret_home_request_and_replies_match_the_contract() {
    use credentials_core::store::SecretHomeRole;
    assert_secret_golden_shape("home.request", "");
    let request = secret_golden("home.request");
    assert_phone_request_key_set_is_closed("secret.home", &request, &[]);
    assert_secret_golden_shape("home.result.single", "home home_member_id");
    assert_secret_golden_shape("home.result.home", "home home_member_id");
    assert_secret_golden_shape("home.result.remote", "home home_member_id");
    let elsewhere = assert_secret_golden_shape(
        "home.refused.elsewhere",
        "error error.class error.code error.remedy_member",
    );
    assert_eq!(elsewhere["error"]["code"], "secret_home_elsewhere");
    assert_eq!(elsewhere["error"]["class"], "permanent");

    let flow = SecretFlow::new(213).await;
    // Unset: a single computer serves its own secrets.
    assert_eq!(flow.store.secret_home_role(), SecretHomeRole::Single);
    assert_secret_reply_matches(
        "home.result.single",
        &flow.phone("secret.home", request.clone()).await,
    );
    // `self`: the home, named by its self id.
    flow.store
        .set_secret_home_audited(Some("self"), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert_secret_reply_matches(
        "home.result.home",
        &flow.phone("secret.home", request.clone()).await,
    );
    assert_eq!(secret_golden("home.result.home")["home_member_id"], SC_MEMBER);
    // Another member: a remote naming the home. The phone ops refuse with the golden
    // body, before any registration check or state write.
    const REMOTE: &str = "fed-computer:44444444444444444444444444444444";
    flow.store
        .set_secret_home_audited(Some(REMOTE), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert_eq!(secret_golden("home.result.remote")["home_member_id"], REMOTE);
    assert_secret_reply_matches(
        "home.result.remote",
        &flow.phone("secret.home", request.clone()).await,
    );
    assert_eq!(secret_golden("home.refused.elsewhere")["error"]["remedy_member"], REMOTE);
    let audit_rows = flow.store.read_audit(None).unwrap().len();
    assert_eq!(
        flow.phone("secret.list", secret_golden("list.request")).await,
        elsewhere
    );
    assert_eq!(
        flow.phone("secret.deposit_keys", secret_golden("deposit_keys.request")).await,
        elsewhere
    );
    assert_eq!(flow.store.read_audit(None).unwrap().len(), audit_rows);
    // A setting naming a member while the self id equals it is the setup refusal,
    // naming this vault: the phone never mistakes it for an answer.
    flow.store
        .set_federation_self_member_audited(REMOTE, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    let refused = flow.phone("secret.home", request.clone()).await;
    assert_eq!(refused["error"]["code"], "remote_setup_incomplete");
    assert_eq!(refused["error"]["remedy_member"], REMOTE);
    flow.store
        .set_federation_self_member_audited(SC_MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    // Clearing the setting serves locally again, with nothing refused away.
    flow.store
        .set_secret_home_audited(None, AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert_eq!(
        flow.phone("secret.list", secret_golden("list.request")).await,
        json!({"secrets": []})
    );
}

#[tokio::test]
async fn phone_list_refused_as_elsewhere_does_not_write_an_observation() {
    let flow = SecretFlow::new(213).await;
    flow.store
        .set_secret_home_audited(
            Some("fed-computer:44444444444444444444444444444444"),
            AuditCtx::admin(AuditOp::SecretHomeSet),
        )
        .unwrap();
    let conn = rusqlite::Connection::open(flow._root.join("store.db")).unwrap();
    conn.execute("UPDATE secret_phone_observations SET observed_at_ms=1", [])
        .unwrap();
    let observations = || -> Vec<(String, String, i64)> {
        conn.prepare("SELECT fingerprint,pairing_id,observed_at_ms FROM secret_phone_observations ORDER BY fingerprint")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let before = observations();
    assert_eq!(before.len(), 1, "phone registration recorded a baseline");
    assert_eq!(
        flow.phone("secret.list", secret_golden("list.request")).await,
        secret_golden("home.refused.elsewhere")
    );
    assert_eq!(observations(), before);
}

/// The `federation.secret_use` goldens in §14: the request and aad field order, the sealed
/// reply shape, and a real seal opened over the golden aad bytes.
#[tokio::test]
async fn federation_secret_use_goldens_match_the_real_encoders() {
    assert_secret_golden_shape(
        "federation.secret_use.request",
        "aad sender call call.name call.coverage call.stamp call.stamp.owner \
         call.stamp.owner.kind call.stamp.owner.module_id call.stamp.ref call.stamp.scope_epoch \
         call.stamp.kind call.stamp.attributes call.stamp.attributes.agent_id \
         call.stamp.owner_authorized call.target call.target.scheme call.target.host \
         call.target.port call.target.path",
    );
    let request = secret_golden("federation.secret_use.request");
    // The wrapped call is the §15 agent call unchanged, and the sender names it.
    assert_eq!(request["call"], secret_golden("use.request.api_key"));
    assert_eq!(request["sender"], "aft");
    // The aad travels as one JSON string: the doc's string golden is the request's field.
    let aad = secret_golden_string("federation.secret_use.aad");
    assert_eq!(request["aad"], aad);
    // The real field order, re-serialized from the documented order, is those bytes.
    #[derive(serde::Serialize)]
    struct SecretAadDoc<'a> {
        secret_name: &'a str,
        requester: &'a str,
        home: &'a str,
        nonce: &'a str,
        recipient_key_id: &'a str,
        call_sha256: &'a str,
    }
    let aad_value: serde_json::Value = serde_json::from_str(&aad).unwrap();
    let field = |key: &str| aad_value[key].as_str().unwrap();
    assert_eq!(
        serde_json::to_string(&SecretAadDoc {
            secret_name: field("secret_name"),
            requester: field("requester"),
            home: field("home"),
            nonce: field("nonce"),
            recipient_key_id: field("recipient_key_id"),
            call_sha256: field("call_sha256"),
        })
        .unwrap(),
        aad,
        "the aad field order is the contract order"
    );
    // The bound digest is the real encoder's over the wrapped sender and call.
    assert_eq!(
        field("call_sha256"),
        federation::ingress::secret_call_sha256("aft", &request["call"]).unwrap()
    );
    assert_eq!(field("secret_name"), request["call"]["name"].as_str().unwrap());

    assert_secret_golden_shape(
        "federation.secret_use.result.sealed",
        "status enc ciphertext",
    );
    let sealed_golden = secret_golden("federation.secret_use.result.sealed");
    assert_eq!(sealed_golden["status"], "sealed");
    // The placeholder bytes are strict standard base64, as a real seal's are.
    use base64::Engine as _;
    let standard = base64::engine::general_purpose::STANDARD;
    standard.decode(sealed_golden["enc"].as_str().unwrap()).unwrap();
    standard
        .decode(sealed_golden["ciphertext"].as_str().unwrap())
        .unwrap();
    // A real seal over the golden aad bytes has the golden key set and opens, over those
    // bytes, to exactly the §15 released object. Other aad does not open.
    let home_pem = credentials_core::kem::generate_key().expect("home key");
    let (home_pub, _) = credentials_core::kem::public_half(&home_pem).expect("home pub");
    let asker_pem = credentials_core::kem::pem_from_scalar(&[9; 32]);
    let (asker_pub, _) = credentials_core::kem::public_half(&asker_pem).expect("asker pub");
    let plaintext = serde_json::to_vec(&secret_golden("use.result.released.api_key")).unwrap();
    let (enc, ciphertext) = credentials_core::kem::seal_auth(
        &home_pem,
        &asker_pub,
        &plaintext,
        federation::ingress::SECRET_RELEASE_INFO,
        aad.as_bytes(),
    )
    .expect("seal release");
    let reply = json!({
        "status": "sealed",
        "enc": standard.encode(&enc),
        "ciphertext": standard.encode(&ciphertext),
    });
    assert_secret_reply_matches("federation.secret_use.result.sealed", &reply);
    let opened = credentials_core::kem::open_auth(
        &asker_pem,
        &home_pub,
        &enc,
        &ciphertext,
        federation::ingress::SECRET_RELEASE_INFO,
        aad.as_bytes(),
    )
    .expect("open release");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&opened).unwrap(),
        secret_golden("use.result.released.api_key")
    );
    assert!(
        credentials_core::kem::open_auth(
            &asker_pem,
            &home_pub,
            &enc,
            &ciphertext,
            federation::ingress::SECRET_RELEASE_INFO,
            b"{}",
        )
        .is_err()
    );
}

/// The flow federation goldens in §14 are the §15 shapes unchanged, and the approval
/// result carries the v2 flow statement.
#[tokio::test]
async fn federation_flow_goldens_are_the_unchanged_secret_shapes() {
    let request = assert_secret_golden_shape(
        "federation.secret_request_flow_approval.request",
        "name flow flow.flow_id flow.version flow.code_hash flow.install_id target \
         target.scheme target.host target.port target.path methods",
    );
    assert_eq!(request, secret_golden("request_flow_approval.request.api_key"));
    assert_secret_golden_shape(
        "federation.secret_request_flow_approval.result",
        "status request_id statement_b64url expires_at_ms",
    );
    assert_secret_golden_shape(
        "federation.secret_revoke_flow_grants.request",
        "flow_install_id flow_version",
    );
    let revoke_request = secret_golden("federation.secret_revoke_flow_grants.request");
    assert_eq!(revoke_request, secret_golden("revoke_flow_grants.request"));
    assert_secret_golden_shape(
        "federation.secret_revoke_flow_grants.result",
        "status grants",
    );

    // The vault's forwarded flow path answers the golden shapes, with the asker named.
    const ASKER: &str = "fed-computer:11111111111111111111111111111111";
    let flow = SecretFlow::new(214).await;
    flow.deposit_both().await;
    flow.store
        .create_member_grant_audited(
            ASKER,
            credentials_core::federation::MemberGrantOperation::SecretUse,
            &credentials_core::federation::MemberGrantSelector::None,
            "pair-M",
        )
        .unwrap();
    let asked = sc_use_answer(crate::secret_use::serve_flow_approval_forwarded(
        &flow.store,
        ASKER,
        "pair-M",
        &request,
        sc_now_ms,
    ));
    assert_eq!(asked["status"], "approval_required", "{asked}");
    assert_secret_reply_matches("federation.secret_request_flow_approval.result", &asked);
    let statement: serde_json::Value =
        serde_json::from_slice(&sc_unb64(asked["statement_b64url"].as_str().unwrap())).unwrap();
    assert_eq!(statement["asking_member_id"], ASKER);
    assert_eq!(statement["v"], "ck-secret-flow-statement/v2");
    assert_secret_reply_matches("statement.flow.v2", &statement);
    assert_eq!(
        flow.approve(&asked, "version", false).await["results"][0]["outcome"],
        "granted"
    );
    let revoked = sc_use_answer(crate::secret_use::serve_revoke_flow_grants_forwarded(
        &flow.store,
        ASKER,
        "pair-M",
        &revoke_request,
    ));
    assert_eq!(revoked, secret_golden("federation.secret_revoke_flow_grants.result"));
}

/// Forwarded approvals are the v1 statements plus the asking computer under a v2 tag:
/// the goldens equal the real encoders' pinned vectors, and the live vault's forwarded
/// approvals carry them while local ones stay v1.
#[tokio::test]
async fn forwarded_statements_are_v2_and_match_the_pinned_vectors() {
    assert_secret_golden_shape(
        "statement.use.v2",
        "v request_id member_id asking_member_id scope scope.owner scope.kind scope.ref \
         scope.epoch agent_id coverage secret secret.name secret.kind secret.incarnation use \
         use.host use.path_prefix use.location durations request_expires_at_ms",
    );
    assert_secret_golden_shape(
        "statement.flow.v2",
        "v request_id member_id asking_member_id flow flow.flow_id flow.version \
         flow.code_hash flow.install_id secret secret.name secret.kind secret.incarnation use \
         use.host use.path_prefix use.location use.methods durations request_expires_at_ms",
    );
    let v2_case = |vectors: &str, case: &str| {
        let parsed: serde_json::Value = serde_json::from_str(vectors).expect("pinned vectors");
        parsed["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["case"] == case)
            .unwrap_or_else(|| panic!("vector case {case}"))
            .clone()
    };
    let use_v2 = v2_case(SECRET_USE_V2_CONTRACT_VECTORS, "forwarded-use-api-key");
    assert_eq!(
        secret_golden_text("statement.use.v2"),
        String::from_utf8(sc_unb64(use_v2["statement_b64url"].as_str().unwrap()))
            .expect("UTF-8")
    );
    let flow_v2 = v2_case(SECRET_FLOW_V2_CONTRACT_VECTORS, "forwarded-flow-api-key");
    assert_eq!(
        secret_golden_text("statement.flow.v2"),
        String::from_utf8(sc_unb64(flow_v2["statement_b64url"].as_str().unwrap()))
            .expect("UTF-8")
    );
    // The §14 approval replies carry those same pinned statements.
    assert_eq!(
        secret_golden("federation.secret_use.result.approval_required")["statement_b64url"],
        use_v2["statement_b64url"]
    );
    assert_secret_reply_matches(
        "use.result.approval_required",
        &secret_golden("federation.secret_use.result.approval_required"),
    );
    assert_eq!(
        secret_golden("federation.secret_request_flow_approval.result")["statement_b64url"],
        flow_v2["statement_b64url"]
    );
    assert_secret_reply_matches(
        "request_flow_approval.result",
        &secret_golden("federation.secret_request_flow_approval.result"),
    );

    // The live vault agrees: a forwarded agent approval names the asker under v2, while
    // the local one stays v1 with no asker.
    const ASKER: &str = "fed-computer:11111111111111111111111111111111";
    let flow = SecretFlow::new(215).await;
    flow.deposit_both().await;
    flow.store
        .create_member_grant_audited(
            ASKER,
            credentials_core::federation::MemberGrantOperation::SecretUse,
            &credentials_core::federation::MemberGrantSelector::None,
            HOME_ASKER_PAIRING,
        )
        .unwrap();
    let api = secret_golden("use.request.api_key");
    let aad = secret_golden_string("federation.secret_use.aad");
    let aad_value: serde_json::Value = serde_json::from_str(&aad).unwrap();
    assert_eq!(aad_value["secret_name"], api["name"]);
    assert_eq!(aad_value["home"], SC_MEMBER);
    let forwarded = crate::secret_use::serve_forwarded(
        &flow.store,
        credentials_core::agent_secret::SecretSender::Aft,
        &api,
        &credentials_core::store::ReleaseRequest {
            requester: ASKER,
            pairing_id: HOME_ASKER_PAIRING,
            nonce: "0123456789abcdef0123456789abcdef",
            aad: aad.as_bytes(),
        },
        |_: &serde_json::Value| -> Result<credentials_core::store::SealedRelease, String> {
            panic!("no release without a grant")
        },
        sc_now_ms,
    );
    let crate::secret_use::ForwardedUseAnswer::Reply(asked) = forwarded else {
        panic!("a grantless forwarded use asks for approval")
    };
    assert_eq!(asked["status"], "approval_required", "{asked}");
    assert_secret_reply_matches("federation.secret_use.result.approval_required", &asked);
    let statement: serde_json::Value =
        serde_json::from_slice(&sc_unb64(asked["statement_b64url"].as_str().unwrap())).unwrap();
    assert_secret_reply_matches("statement.use.v2", &statement);
    assert_eq!(statement["asking_member_id"], ASKER);
    let local = flow.use_secret("aft", &api);
    let local_statement: serde_json::Value =
        serde_json::from_slice(&sc_unb64(local["statement_b64url"].as_str().unwrap())).unwrap();
    assert_eq!(local_statement["v"], "ck-secret-use-statement/v1");
    assert!(local_statement.get("asking_member_id").is_none());
}

fn secret_worker_call(attributes: serde_json::Value) -> serde_json::Value {
    let mut call = secret_golden("use.request.api_key");
    call["stamp"]["kind"] = json!("worker");
    call["stamp"]["ref"] = json!("W");
    call["stamp"]["attributes"] = attributes;
    call["stamp"]["parent"] = json!({
        "owner": call["stamp"]["owner"], "ref": "H", "scope_epoch": 7,
    });
    call["stamp"]["parent_state"] = json!("linked");
    call
}

fn secret_asking_statement(reply: &serde_json::Value) -> serde_json::Value {
    assert_eq!(reply["status"], "approval_required", "{reply}");
    serde_json::from_slice(&sc_unb64(reply["statement_b64url"].as_str().unwrap())).unwrap()
}

#[tokio::test]
async fn secret_worker_agent_attribution_survives_approval_and_both_listings() {
    let flow = SecretFlow::new(230).await;
    flow.deposit_both().await;
    let call = secret_worker_call(json!({"on_behalf_of_agent":"agent_x"}));
    let asked = flow.use_secret("aft", &call);
    let statement = secret_asking_statement(&asked);
    assert_eq!(statement["v"], "ck-secret-use-statement/v1");
    assert_eq!(statement["agent_id"], "agent_x");
    assert_eq!(statement["scope"]["kind"], "worker");
    assert_eq!(statement["scope"]["ref"], "W");
    assert_eq!(statement["coverage"], "scope");
    let approved = flow.approve(&asked, "permanent", false).await;
    assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
    let listed = flow.phone("secret.list", json!({})).await;
    let key = listed["secrets"].as_array().unwrap().iter()
        .find(|s| s["name"] == "key").unwrap();
    assert_eq!(key["grants"][0]["agent_id"], "agent_x");
    assert_eq!(key["grants"][0]["scope"]["kind"], "worker");
    let permissions = flow.store.secret_permissions_list(Some("agent_x"), sc_now_ms()).unwrap();
    assert_eq!(permissions["grants"].as_array().unwrap().len(), 1, "{permissions}");
    assert_eq!(permissions["grants"][0]["agent_id"], "agent_x");
    assert_eq!(permissions["grants"][0]["holder"]["agent_id"], "agent_x");
    assert_eq!(flow.use_secret("aft", &call)["status"], "released");
    // Naming the head on the card must not let a worker-only grant serve the head.
    let mut head = secret_golden("use.request.api_key");
    head["stamp"]["attributes"]["agent_id"] = json!("agent_x");
    assert_eq!(flow.use_secret("aft", &head)["status"],
        "approval_required");
}

#[tokio::test]
async fn secret_worker_without_attribution_names_no_agent_despite_linked_parent() {
    let flow = SecretFlow::new(231).await;
    flow.deposit_both().await;
    let statement = secret_asking_statement(&flow.use_secret("aft", &secret_worker_call(json!({}))));
    assert_eq!(statement.get("agent_id"), Some(&serde_json::Value::Null));
    assert_eq!(statement["scope"]["kind"], "worker");
}

#[tokio::test]
async fn secret_worker_ignores_head_style_agent_id() {
    let flow = SecretFlow::new(232).await;
    flow.deposit_both().await;
    for (index, (attributes, expected)) in [
        (json!({"agent_id":"must-not-name-worker"}), json!(null)),
        (json!({"agent_id":"must-not-name-worker", "on_behalf_of_agent":"agent_x"}), json!("agent_x")),
    ].into_iter().enumerate() {
        let mut call = secret_worker_call(attributes);
        call["stamp"]["ref"] = json!(format!("W{index}"));
        let statement = secret_asking_statement(&flow.use_secret("aft", &call));
        assert_eq!(statement.get("agent_id"), Some(&expected));
    }
}

#[tokio::test]
async fn secret_head_and_ephemeral_are_named_and_the_workers_choice_takes_no_other_away() {
    let flow = SecretFlow::new(233).await;
    flow.deposit_both().await;
    let mut head = secret_golden("use.request.api_key");
    let statement = secret_asking_statement(&flow.use_secret("aft", &head));
    assert_eq!(statement["agent_id"], "agent-A");
    assert_eq!(statement["scope"]["kind"], "head");
    let mut ephemeral = secret_worker_call(json!({"agent_id":"ephemeral-agent"}));
    ephemeral["stamp"]["kind"] = json!("ephemeral");
    ephemeral["stamp"]["parent"]["ref"] = json!("ephemeral-H");
    // The golden call's owner is the module's id before its rename, which an Ephemeral
    // parent may no longer name.
    ephemeral["stamp"]["parent"]["owner"] = json!({"kind":"reserved","module_id":"prefrontal"});
    let statement = secret_asking_statement(&flow.use_secret("aft", &ephemeral));
    assert_eq!(statement["agent_id"], "ephemeral-agent");
    assert_eq!(statement["scope"]["kind"], "head");
    head["coverage"] = json!("agent_and_workers");
    // This vault hasn't switched to fleet permissions, so the card is the one for the head
    // alone, with every choice on it, and its worker still asks for itself.
    let asked = flow.use_secret("aft", &head);
    let statement = secret_asking_statement(&asked);
    assert_eq!(statement["coverage"], "scope");
    assert_eq!(
        statement["durations"],
        json!(["once", "hour", "session", "permanent"])
    );
    let approved = flow.approve(&asked, "permanent", false).await;
    assert_eq!(approved["results"][0]["outcome"], "granted", "{approved}");
    let worker = secret_worker_call(json!({"on_behalf_of_agent":"agent_x"}));
    assert_eq!(
        flow.use_secret("aft", &worker)["status"],
        "approval_required"
    );
}

#[test]
fn every_secret_golden_example_in_the_wire_contract_is_checked() {
    let marker = "<!-- golden:";
    let in_doc: std::collections::BTreeSet<&str> = SECRET_CONTRACT_DOC
        .match_indices(marker)
        .map(|(at, _)| {
            let rest = &SECRET_CONTRACT_DOC[at + marker.len()..];
            &rest[..rest.find(" -->").expect("golden marker end")]
        })
        // Manifest and policy goldens have their own producer-driven checks
        // (manifest_tests.rs and policy_reads_tests.rs).
        .filter(|id| !id.starts_with("manifest.") && !id.starts_with("policy."))
        .collect();
    let checked: std::collections::BTreeSet<&str> = SECRET_GOLDEN_IDS.iter().copied().collect();
    assert_eq!(
        in_doc, checked,
        "§15 goldens and the checked list must agree"
    );
    assert!(
        in_doc.len() >= 20,
        "control: the marker scan found too few goldens"
    );
    for id in SECRET_GOLDEN_IDS {
        if SECRET_GOLDEN_STRING_IDS.contains(id) {
            assert!(
                !secret_golden_string(id).is_empty(),
                "golden `{id}` is empty"
            );
        } else {
            secret_golden(id);
        }
    }
}

/// One row per `SecretError` variant: its wire code, class and refusal form. Written
/// once and expanded into an exhaustive `match`, so a new variant does not compile
/// until it has a row here.
macro_rules! secret_error_golden {
    ($($variant:ident $(($pattern:pat => $sample:expr))? => $code:literal, $class:literal, $form:literal;)*) => {
        const SECRET_ERROR_GOLDEN: &[(credentials_core::agent_secret::SecretError, &str, &str, &str)] =
            &[$((credentials_core::agent_secret::SecretError::$variant $(($sample))?, $code, $class, $form)),*];
        #[allow(dead_code)]
        fn every_secret_error_has_a_golden_row(error: credentials_core::agent_secret::SecretError) {
            match error {
                $(credentials_core::agent_secret::SecretError::$variant $(($pattern))? => {})*
            }
        }
    };
}

secret_error_golden! {
    InvalidParams => "invalid_params", "none", "transport Error";
    LimitExceeded => "limit_exceeded", "context_overflow", "result error";
    UnusableKey(_ => credentials_core::agent_secret::UnusableKeyReason::TooShort) => "secret_key_unusable", "permanent", "result error";
    NotFound => "not_found", "permanent", "result error";
    SyncUpdateNeeded => "sync_update_needed", "permanent", "result error";
    SyncConflictUnresolved => "sync_conflict_unresolved", "permanent", "result error";
    StatementOutdated => "statement_outdated", "permanent", "result error";
    Ambiguous => "ambiguous", "permanent", "result error";
    PairingUnavailable => "pairing_unavailable", "transient", "result error";
    PhoneNotAttested => "phone_not_attested", "permanent", "result error";
    ApprovalKeyUnproven => "approval_key_unproven", "permanent", "result error";
    PhoneNotRegistered => "phone_not_registered", "permanent", "result error";
    PhoneKeyConflict => "phone_key_conflict", "permanent", "result error";
    DepositConflict => "deposit_conflict", "permanent", "result error";
    NameExists => "name_exists", "permanent", "result error";
    SecretSetupIncomplete => "secret_setup_incomplete", "permanent", "result error";
    SecretMultiHostDisabled => "secret_multi_host_disabled", "permanent", "result error";
    SecretPortUnsupported => "secret_port_unsupported", "permanent", "result error";
    SecretBasicAuthDisabled => "secret_basic_auth_disabled", "permanent", "result error";
    SecretLocalProgramsDisabled => "secret_local_programs_disabled", "permanent", "result error or refused `secret.approve` item";
    ApprovalInvalid => "approval_invalid", "permanent", "result error, or the `code` of a refused `results` item";
    Expired => "expired", "permanent", "result error";
    AlreadyDecided => "already_decided", "permanent", "result error";
    PendingLimit => "pending_limit", "transient", "result error";
    GrantRevocationsPending => "grant_revocations_pending", "transient", "result error";
    StoreError => "store_error", "transient", "result error";
}

/// The one secret-surface code that is not a `SecretError`: the provider refusal, which
/// `permissions/v1` defines as an Error body with no class.
const SECRET_PERMISSIONS_CODE: (&str, &str, &str) =
    ("permissions_operator_required", "none", "transport Error");

/// `(code, class, form)` for each row of §15's "Secret codes" table. Panics if the table
/// cannot be found, so a reorganised doc fails instead of checking nothing.
fn secret_doc_code_table() -> Vec<(String, String, String)> {
    let section = SECRET_CONTRACT_DOC
        .split("### Secret codes")
        .nth(1)
        .expect("wire contract lost its 'Secret codes' section");
    let rows: Vec<(String, String, String)> = section
        .lines()
        .skip_while(|line| !line.starts_with("| Code"))
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .filter_map(|line| {
            let cells: Vec<&str> = line
                .split(" | ")
                .map(|c| c.trim_matches(['|', ' ']))
                .collect();
            let code = cells.first()?.strip_prefix('`')?.strip_suffix('`')?;
            let class = cells.get(1)?.trim_matches('`');
            Some((code.to_owned(), class.to_owned(), cells.get(2)?.to_string()))
        })
        .collect();
    assert!(
        rows.len() >= 10,
        "the secret code table parsed to {} rows; the parser no longer matches the doc",
        rows.len()
    );
    rows
}

/// Every `SecretError` is pinned to its wire code, class and body, and §15's code table
/// lists exactly those codes plus the provider refusal, with the same class and form.
/// Removing a row from the doc, changing a class on either side, or adding a code only
/// one side knows fails here.
#[tokio::test]
async fn secret_error_codes_are_golden_and_match_the_doc_table() {
    for &(error, code, class, form) in SECRET_ERROR_GOLDEN {
        assert_eq!(error.code(), code, "{error:?} changed its wire code");
        if form == "transport Error" {
            continue;
        }
        assert_eq!(error.class(), class, "{error:?} changed its class");
        let expected = if error == credentials_core::agent_secret::SecretError::StatementOutdated {
            json!({"error":{"code":code,"class":class,
                "message":"This change predates reviewed sync sets and cannot change a synced name. Nothing changed; update the app and review the name again."}})
        } else if error == credentials_core::agent_secret::SecretError::SyncUpdateNeeded {
            json!({"error":{"code":code,"class":class,
                "message":"This key was changed by a newer CortexKit on another of your computers. Update CortexKit here first."}})
        } else if matches!(error, credentials_core::agent_secret::SecretError::UnusableKey(_)) {
            json!({"error":{"code":code,"class":class,"reason":"too_short","min_length":16}})
        } else {
            json!({"error":{"code":code,"class":class}})
        };
        assert_eq!(error.body(), expected, "{error:?} changed its body");
    }
    assert_eq!(
        credentials_core::agent_secret::SecretError::ApprovalInvalid.body(),
        secret_golden("error.result")
    );
    assert_eq!(
        credentials_core::agent_secret::SecretError::PhoneNotAttested.body(),
        secret_golden("error.phone_not_attested")
    );
    // The transport rows really leave the vault as transport errors: grammar on the
    // phone channel, and the provider refusal on a non-Cingulate route.
    let (_root, store) = {
        let (_surface, store, _db, root) = tmp_surface_with_store(211);
        (root, store)
    };
    assert!(matches!(
        crate::secret_phone::serve_with_lookup(
            store,
            SC_FP,
            None,
            "secret.list",
            &json!({"unexpected":true}),
            tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE,
            async { None },
        )
        .await,
        crate::secret_phone::PhoneAnswer::InvalidParams(_)
    ));

    let table = secret_doc_code_table();
    let expected: Vec<(&str, &str, &str)> = SECRET_ERROR_GOLDEN
        .iter()
        .map(|&(_, code, class, form)| (code, class, form))
        .chain([SECRET_PERMISSIONS_CODE])
        .collect();
    for (code, class, form) in &expected {
        let rows: Vec<_> = table.iter().filter(|(c, _, _)| c == code).collect();
        assert_eq!(rows.len(), 1, "§15 must list `{code}` exactly once");
        assert_eq!(rows[0].1, *class, "§15 gives `{code}` another class");
        assert_eq!(rows[0].2, *form, "§15 gives `{code}` another refusal form");
    }
    for (code, _, _) in &table {
        assert!(
            expected.iter().any(|(c, _, _)| c == code),
            "§15 lists `{code}`, which the secret surface never produces"
        );
    }
}

/// What one cell of the §15 caller matrix answers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum SecretCell {
    Served,
    NotFound,
    InvalidParams,
    OperatorRequired,
}

/// One caller row of the §15 matrix: the route principal and, for callosum, the
/// opener harness.
#[derive(Clone, Copy)]
struct SecretMatrixRow {
    principal: &'static str,
    harness: &'static str,
}

/// The `manage.*` column of the caller table in the wire contract's section 15: served only
/// for a valid `fed-phone:` or `fed-app:` carrier with the member gate and the phone setting
/// both On. Every other cell is the uniform `not_found`.
fn manage_matrix_expected(
    phone_carrier: bool,
    member: federation::MappingGate,
    phone: federation::MappingGate,
) -> SecretCell {
    use federation::MappingGate::On;
    if phone_carrier && matches!((member, phone), (On, On)) {
        SecretCell::Served
    } else {
        SecretCell::NotFound
    }
}

fn secret_matrix_expected(
    row: SecretMatrixRow,
    member: federation::MappingGate,
    phone: federation::MappingGate,
) -> [SecretCell; 5] {
    use federation::MappingGate::{Off, On};
    use SecretCell::*;
    // Columns: phone ops, secret.use, permissions.*, credential get, scoped get.
    let refused = [NotFound, NotFound, OperatorRequired, NotFound, NotFound];
    let no_principal = [NotFound, NotFound, OperatorRequired, Served, NotFound];
    match (row.principal, row.harness) {
        ("callosum", "callosum-self") => [NotFound, NotFound, OperatorRequired, Served, Served],
        ("callosum", "fed-phone:11111111111111111111111111111111") => match (member, phone) {
            (On, On) => [Served, NotFound, OperatorRequired, InvalidParams, NotFound],
            (Off, _) => no_principal,
            _ => refused,
        },
        // A `fed-computer:` member channel (member On) refuses every op outside its
        // three federation ops as not_found before it looks at bearer params (§14), so
        // it answers like a refused channel here.
        ("callosum", _) => match member {
            Off => no_principal,
            _ => refused,
        },
        ("aft" | "cerebellum", _) => [NotFound, Served, OperatorRequired, Served, Served],
        ("cingulate", _) => [NotFound, NotFound, Served, Served, Served],
        ("direct", _) => [NotFound, NotFound, OperatorRequired, Served, NotFound],
        other => panic!("no expectation for {other:?}"),
    }
}

/// Every caller, gate combination and column of the §15 matrix through the real route
/// dispatcher, with the refusal bodies compared byte for byte against the doc's legend.
#[tokio::test]
async fn secret_caller_gate_and_op_matrix_matches_the_wire_contract() {
    use federation::MappingGate;
    let seed = 212;
    let (surface, store, db_path, _root) = tmp_surface_with_store(seed);
    let http = Arc::new(crate::test_support::NoHttp);
    let engine = Arc::new(RefreshEngine::new(Arc::clone(&store), Vec::new(), http));
    let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
    let mac = credentials_core::admin_auth::AdminMacKey::derive(&key);
    let vault_id = credentials_core::vault_id_for(db_path.parent().unwrap()).unwrap();
    let admin = Arc::new(admin_surface::AdminSurface::new(
        engine,
        credentials_core::admin_auth::AdminMacKey::derive(&key),
        vault_id,
        key.key_id(),
    ));
    store
        .create(
            FORWARDED_TEST_ID,
            &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"key".to_vec(), None),
        )
        .unwrap();
    for module in ["callosum", "aft", "cerebellum", "cingulate"] {
        store
            .create_read_grant_audited(
                "reserved",
                module,
                SelectorKind::Exact,
                FORWARDED_TEST_ID,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    let mut permission_rows: Vec<_> = store.list_read_grants().unwrap().into_iter().map(|grant| {
        json!({
            "id":cp_id(&grant.principal_kind, &grant.principal_id, grant.selector_kind, &grant.selector, grant.operation),
            "holder":{"kind":"module","module_id":grant.principal_id},
            "module":"claustrum","subject_label":FORWARDED_TEST_ID,
            "scope":"read","scope_label":"can read the secret of this credential",
            "granted_at_ms":grant.created_at_ms,
        })
    }).collect();
    permission_rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let handle = mint_test_handle(&store, FORWARDED_TEST_ID);
    set_member_mapping(&store, true);
    store
        .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
        .unwrap();

    // The refusal bodies are the ones the legend writes out.
    let legend = |label: &str| -> serde_json::Value {
        let line = SECRET_CONTRACT_DOC
            .lines()
            .find(|line| line.starts_with(&format!("* **{label}**")))
            .unwrap_or_else(|| panic!("§15 legend lost {label}"));
        let mut text = line.to_owned();
        let mut lines = SECRET_CONTRACT_DOC
            .lines()
            .skip_while(|l| *l != line)
            .skip(1);
        while !text.contains("}`") {
            text.push_str(lines.next().expect("legend continues").trim_start());
        }
        let json = text
            .split('`')
            .find(|part| part.starts_with('{'))
            .expect("legend JSON");
        serde_json::from_str(json).expect("legend JSON parses")
    };
    let not_found = (
        FrameType::Response,
        serde_json::to_vec(&legend("NF")).unwrap(),
    );
    assert_eq!(
        not_found.1,
        serde_json::to_vec(&uniform_not_found()).unwrap()
    );
    let operator_required = legend("POR");

    let rows = [
        ("callosum", "callosum-self"),
        ("callosum", "fed-phone:11111111111111111111111111111111"),
        ("callosum", "fed-phone:1111111111111111111111111111111A"),
        ("callosum", "fed-computer:22222222222222222222222222222222"),
        ("callosum", "fed-sim:abc"),
        ("aft", ""),
        ("cerebellum", ""),
        ("cingulate", ""),
        ("direct", ""),
    ];
    let gates = [MappingGate::On, MappingGate::Off, MappingGate::Unreadable];
    let mut cells = 0;
    for (principal_name, harness) in rows {
        let principal = if principal_name == "direct" {
            subc_protocol::Principal::Direct
        } else {
            reserved(principal_name)
        };
        admin.record_bind_at(1, 1, principal.clone(), harness);
        let phone_carrier = principal_name == "callosum"
            && harness == "fed-phone:11111111111111111111111111111111";
        for member in gates {
            for phone in gates {
                let caller = federation::ingress::map_route_caller_with_phone(
                    &principal, harness, member, phone,
                );
                let expected = secret_matrix_expected(
                    SecretMatrixRow {
                        principal: principal_name,
                        harness,
                    },
                    member,
                    phone,
                );
                let at = format!("{principal_name} {harness} member={member:?} phone={phone:?}");
                let call = |method: &'static str, params: serde_json::Value| {
                    let (surface, admin, caller) =
                        (Arc::clone(&surface), Arc::clone(&admin), caller.clone());
                    async move { sc_dispatch(&surface, &admin, caller, method, params).await }
                };
                let check_refusal = |cell: SecretCell,
                                     answer: &(FrameType, Vec<u8>),
                                     column: &str| match cell {
                    SecretCell::NotFound => assert_eq!(answer, &not_found, "{at} {column}"),
                    SecretCell::OperatorRequired => {
                        assert_eq!(answer.0, FrameType::Error, "{at} {column}");
                        let body: serde_json::Value = serde_json::from_slice(&answer.1).unwrap();
                        assert_eq!(body, operator_required, "{at} {column}");
                    }
                    SecretCell::InvalidParams => {
                        assert_eq!(answer.0, FrameType::Error, "{at} {column}");
                        let body: serde_json::Value = serde_json::from_slice(&answer.1).unwrap();
                        assert_eq!(body["code"], "invalid_params", "{at} {column}");
                        assert!(body.get("class").is_none(), "{at} {column}");
                    }
                    SecretCell::Served => unreachable!(),
                };

                for op in crate::secret_phone::PHONE_OPS.into_iter().chain([secret_phone::HOME_OP]) {
                    let params = if op == crate::key_take_back::OP {
                        json!({"id":"apikey:telegram-bot","incarnation":"00000000000000000000000000000000"})
                    } else {
                        json!({})
                    };
                    let answer = call(op, params).await;
                    if !phone_carrier
                        && matches!(
                            op,
                            "secret.approve"
                                | crate::key_take_back::OP
                                | secret_phone::OP_ACCESS_APPROVE
                                | secret_phone::OP_PASSKEY_SEAL_PHONE
                                | secret_phone::LIST_OP
                                | crate::secret_copies::CHECK_OP
                                | crate::secret_copies::COPIES_OP
                                | secret_phone::DELETE_OP
                                | secret_phone::HOME_OP
                                | connect_describe::OP
                        )
                    {
                        assert_operator_carrier_required(answer.0, &answer.1, op);
                    } else if expected[0] == SecretCell::Served {
                        assert_ne!(
                            answer, not_found,
                            "{at} {op} must reach the phone preflight"
                        );
                        if op == "secret.deposit_keys" {
                            let body: serde_json::Value =
                                serde_json::from_slice(&answer.1).unwrap();
                            assert_eq!(
                                body["result"]["error"]["code"], "secret_setup_incomplete",
                                "{at} {op}"
                            );
                        }
                    } else {
                        check_refusal(expected[0], &answer, op);
                    }
                }
                // secret.use: a sender reaches grammar, so empty params are invalid_params.
                let answer = call("secret.use", json!({})).await;
                if expected[1] == SecretCell::Served {
                    check_refusal(SecretCell::InvalidParams, &answer, "secret.use grammar");
                } else {
                    check_refusal(expected[1], &answer, "secret.use");
                }
                // secret.targets: only `reserved:aft` reaches the grammar.
                let answer = call("secret.targets", json!({})).await;
                if principal_name == "aft" {
                    check_refusal(SecretCell::InvalidParams, &answer, "secret.targets grammar");
                } else {
                    check_refusal(SecretCell::NotFound, &answer, "secret.targets");
                }
                // permissions.list and permissions.revoke.
                for (method, params, served) in [
                    (
                        "permissions.list",
                        json!({}),
                        json!({"grants":permission_rows}),
                    ),
                    (
                        "permissions.revoke",
                        json!({"id":"unknown"}),
                        json!({"outcome":"not_found"}),
                    ),
                ] {
                    let answer = call(method, params).await;
                    if expected[2] == SecretCell::Served {
                        assert_eq!(answer.0, FrameType::Response, "{at} {method}");
                        let body: serde_json::Value = serde_json::from_slice(&answer.1).unwrap();
                        assert_eq!(body, wrap_result(served), "{at} {method}");
                    } else {
                        check_refusal(expected[2], &answer, method);
                    }
                }
                // credential.get by handle and credential.get_scoped.
                for (column, method, params) in [
                    (3, OP_GET, json!({"handle": handle.clone()})),
                    (
                        4,
                        OP_GET_SCOPED,
                        json!({"credential_id": FORWARDED_TEST_ID}),
                    ),
                ] {
                    let answer = call(method, params).await;
                    if expected[column] == SecretCell::Served {
                        assert_eq!(answer.0, FrameType::Response, "{at} {method}");
                        let body: serde_json::Value = serde_json::from_slice(&answer.1).unwrap();
                        assert!(
                            body["result"].get("error").is_none(),
                            "{at} {method}: {body}"
                        );
                    } else {
                        check_refusal(expected[column], &answer, method);
                    }
                }
                // manage.*: only a valid approver carrier with both gates On reaches the
                // paired-device layer, whose pairing lookup has no Callosum client here.
                for op in crate::manage_phone::OPS {
                    let answer = call(op, json!({})).await;
                    if manage_matrix_expected(phone_carrier, member, phone) == SecretCell::Served {
                        assert_eq!(answer.0, FrameType::Response, "{at} {op}");
                        let body: serde_json::Value = serde_json::from_slice(&answer.1).unwrap();
                        assert_eq!(
                            body,
                            wrap_result(json!({"error":{"code":"pairing_unavailable","class":"transient"}})),
                            "{at} {op}"
                        );
                    } else {
                        check_refusal(SecretCell::NotFound, &answer, op);
                    }
                }
                cells += 1;
            }
        }
    }
    assert_eq!(
        cells,
        rows.len() * 9,
        "every row under every gate combination"
    );

    // A paired desktop app reaches the shared manage operations under the same two gates as
    // a phone, and none of the operations that stay with the phone.
    let looked_up = (
        FrameType::Response,
        serde_json::to_vec(&wrap_result(
            json!({"error":{"code":"pairing_unavailable","class":"transient"}}),
        ))
        .unwrap(),
    );
    for member in gates {
        for phone in gates {
            let app = federation::ingress::map_route_caller_with_phone(
                &reserved("callosum"),
                "fed-app:11111111111111111111111111111111",
                member,
                phone,
            );
            for op in crate::manage_phone::OPS {
                let answer = sc_dispatch(&surface, &admin, app.clone(), op, json!({})).await;
                let expected = match manage_matrix_expected(true, member, phone) {
                    _ if matches!(op, crate::manage_phone::SECRET_PROGRAM_CONFIRM | crate::manage_phone::SECRET_PROGRAM_REMOVE) => &not_found,
                    SecretCell::Served => &looked_up,
                    _ => &not_found,
                };
                assert_eq!(&answer, expected, "fed-app {op} {member:?}/{phone:?}");
            }
            for op in ["push.secrets_read", "key.deposit", "secret.deposit"] {
                let answer = sc_dispatch(&surface, &admin, app.clone(), op, json!({})).await;
                assert_eq!(answer, not_found, "fed-app {op} {member:?}/{phone:?}");
            }
            // Served to phones on this route. Elsewhere it's the desktop's own operation.
            if matches!(
                manage_matrix_expected(true, member, phone),
                SecretCell::Served
            ) {
            let op = crate::key_take_back::OP;
            let params = json!({"id":"apikey:telegram-bot","incarnation":"0".repeat(32)});
            let answer = sc_dispatch(&surface, &admin, app, op, params).await;
            assert_eq!(answer, not_found, "fed-app {op} {member:?}/{phone:?}");
            }
        }
    }

    // Direct with the admin MAC reaches the permissions operations only through the
    // authenticated admin.op wrapper; without a valid MAC the wrapper refuses.
    admin.record_bind(77, subc_protocol::Principal::Direct);
    let signed_tag = |body: &str| {
        let admin_surface::AdminOutcome::Challenge { nonce_hex, .. } = admin.challenge(77) else {
            panic!("challenge refused");
        };
        let nonce: [u8; credentials_core::admin_auth::ADMIN_NONCE_LEN] =
            sc_unhex(&nonce_hex).try_into().expect("nonce length");
        sc_hex(&mac.sign(&credentials_core::admin_auth::TranscriptParts {
            vault_id: &vault_id,
            key_id: key.key_id(),
            nonce: &nonce,
            op_body: body.as_bytes(),
        }))
    };
    for body in [
        r#"{"op":"permissions.list","v":1}"#,
        r#"{"op":"permissions.revoke","v":1,"id":"unknown"}"#,
    ] {
        signed_tag(body);
        assert!(matches!(
            admin.execute(77, body.as_bytes(), &"00".repeat(32)).await,
            admin_surface::AdminOutcome::Refused(_)
        ));
        let tag = signed_tag(body);
        assert!(
            matches!(
                admin.execute(77, body.as_bytes(), &tag).await,
                admin_surface::AdminOutcome::Ok(_)
            ),
            "the MAC-authenticated operator is served {body}"
        );
    }
}

/// One request through `dispatch_route_request` for an explicit caller.
async fn sc_dispatch(
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    caller: federation::RouteCaller,
    method: &str,
    params: serde_json::Value,
) -> (FrameType, Vec<u8>) {
    let (writer, mut responses) = mpsc::channel(1);
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        1,
        1,
        1,
        serde_json::to_vec(&json!({ "method": method, "params": params })).expect("request"),
    )
    .expect("build request");
    dispatch_route_request(frame, &writer, surface, admin, caller)
        .await
        .expect("serve request");
    let reply = responses.recv().await.expect("route response");
    (reply.header.ty, reply.body)
}

const SC_LOCAL_GOLDENS: &[&str] = &[
    "use.request.local_program",
    "use.result.released.local_program",
    "ssh_sign.request",
    "ssh_sign.result.signed",
    "federation.secret_ssh_sign.request",
    "federation.secret_ssh_sign.result.sealed",
];

// These new blocks extend the contract without changing the existing golden bytes.
const SC_BASIC_AUTH_GOLDENS: &[&str] = &[
    "basic_auth.disabled",
    "basic_auth.not_found",
    "basic_auth.ambiguous",
    "use.request.basic_auth_by_target",
];
const SC_SSH_KEY: &str = "signing:agent:ssh";

fn sc_programs(store: &EncryptedStore, enabled: bool) {
    store
        .set_secret_local_programs_audited(
            enabled,
            AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
        )
        .unwrap();
}

fn sc_ssh_seed(store: &EncryptedStore) -> Vec<u8> {
    let vectors = catalog_vectors::fixture();
    let pem = catalog_vectors::trusted_key_pem(&vectors);
    let public = credentials_core::signing::public_key_ed25519(&pem).unwrap();
    store
        .create_audited(
            SC_SSH_KEY,
            &VaultRecord::new_static(CredentialKind::SigningKey, "test", pem.into_bytes(), None),
            AuditCtx::admin(AuditOp::Put),
        )
        .unwrap();
    let call = secret_golden("ssh_sign.request");
    store
        .set_agent_ssh_audited(
            SC_SSH_KEY,
            Some(credentials_core::record::AgentSsh {
                targets: vec![credentials_core::record::AgentSshTarget {
                    user: Some("alice".into()),
                    host: call["target"]["host"].as_str().unwrap().into(),
                    port: Some(22),
                }],
            }),
            "operator",
        )
        .unwrap();
    sc_unhex(&public.public_key_hex)
}

fn sc_ssh_data(public: &[u8], user: &str) -> Vec<u8> {
    fn string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let mut blob = Vec::new();
    string(&mut blob, b"ssh-ed25519");
    string(&mut blob, public);
    let mut data = Vec::new();
    string(&mut data, &[7; 32]);
    data.push(50);
    string(&mut data, user.as_bytes());
    string(&mut data, b"ssh-connection");
    string(&mut data, b"publickey");
    data.push(1);
    string(&mut data, b"ssh-ed25519");
    string(&mut data, &blob);
    data
}

fn sc_ssh_call(public: &[u8]) -> serde_json::Value {
    let mut call = secret_golden("ssh_sign.request");
    call["data"] = json!(sc_b64(&sc_ssh_data(public, "alice")));
    call
}

fn sc_ssh_local(flow: &SecretFlow, call: &serde_json::Value) -> serde_json::Value {
    sc_use_answer(crate::secret_use::serve_ssh_sign(
        &flow.store,
        Some(&subc_protocol::Principal::Reserved {
            module_id: "aft".into(),
        }),
        call,
        sc_now_ms,
    ))
}

async fn sc_approve_once(flow: &SecretFlow, asked: &serde_json::Value) -> serde_json::Value {
    assert_eq!(asked["status"], "approval_required", "{asked}");
    let now = sc_now_ms();
    let request = flow.signed("approve.request", json!([{
        "request_id": asked["request_id"], "statement_sha256": sc_sha256_hex(&sc_unb64(asked["statement_b64url"].as_str().unwrap()))
    }]), "once", now + 600_000, now);
    flow.phone("secret.approve", request).await
}

fn sc_local_counts(flow: &SecretFlow) -> (i64, i64, i64, usize) {
    let conn = rusqlite::Connection::open(flow._root.join("store.db")).unwrap();
    let count = |table: &str| {
        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    (
        count("secret_pending_requests"),
        count("secret_grants"),
        count("secret_release_receipts"),
        flow.store.read_audit(None).unwrap().len(),
    )
}

fn secret_route_admin(flow: &SecretFlow, seed: u8, module: &str) -> Arc<admin_surface::AdminSurface> {
    let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
    let admin = Arc::new(admin_surface::AdminSurface::new(
        Arc::new(RefreshEngine::new(Arc::clone(&flow.store), Vec::new(), Arc::new(crate::test_support::NoHttp))),
        credentials_core::admin_auth::AdminMacKey::derive(&key),
        credentials_core::vault_id_for(&flow._root).unwrap(), key.key_id(),
    ));
    admin.record_bind_at(92, 1, reserved(module), "");
    admin
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_local_sudo_once_is_exempt_even_when_created_by_a_card() {
    let flow = SecretFlow::new(203).await;
    sc_programs(&flow.store, true);
    sc_sudo_seed(&flow.store);
    let admin = secret_route_admin(&flow, 203, "aft");
    let call = secret_golden("use.request.local_program");
    let run = || scoped_route_request(&flow.surface, &admin, 92, "secret.use", call.clone());
    let asked = run().await;
    assert_eq!(SecretHome::statement(&asked["result"])["durations"], json!(["once"]));
    let approved = sc_approve_once(&flow, &asked["result"]).await;
    assert_eq!(approved["results"][0]["outcome"], "granted");
    let barrier = flow.store.grant_revoke_barrier();
    barrier.arm();
    barrier.bind("box_sudo_once").unwrap();
    let before = sc_local_counts(&flow);
    let started = tokio::time::Instant::now();
    assert_eq!(run().await["result"], secret_golden("use.result.released.local_program"));
    assert_eq!(tokio::time::Instant::now(), started);
    assert_eq!(sc_local_counts(&flow).1, before.1 - 1);
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_interactive_secret_and_ssh_routes_file_one_fresh_card() {
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
    use credentials_core::secret::Secret;
    use tokio::time::{Duration, Instant};

    for (forwarded, route) in [(false, "named"), (true, "named"), (false, "target"),
        (true, "target"), (false, "ssh"), (true, "ssh")] {
        let mut home = SecretHome::new(207, Some("self")).await;
        // The forwarded half measures what is left of the real limit.
        home.home = home.home.with_op_deadline(federation::HOME_OP_DEADLINE);
        let home = Arc::new(home);
        let flow = &home.flow;
        let ssh = route == "ssh";
        let (name, method, call, duration, ok) = match route {
            "ssh" => {
                sc_programs(&flow.store, true);
                let public = sc_ssh_seed(&flow.store);
                (SC_SSH_KEY, "secret.ssh_sign", sc_ssh_call(&public), "hour", "signed")
            }
            "target" => {
                flow.store.set_secret_basic_auth_audited(true, AuditCtx::admin(AuditOp::SecretBasicAuthSet)).unwrap();
                flow.store.secret_put_audited(&SecretPut { port: None,
                    name: "basic-gate".into(), kind: "agent_api_key".into(), host: Some("x.test".into()),
                    path_prefix: Some("/repos/a".into()), location: Some("authorization_basic:git".into()),
                    origin: None, rules: None, origins: None, program: None, r#use: None, targets: None,
                    material_b64url: sc_b64(deposit_plaintext(&SecretMaterial::ApiKey(Secret::new(b"fixture".to_vec()))).expose()),
                }, "operator").unwrap();
                ("basic-gate", "secret.use", secret_golden("use.request.basic_auth_by_target"), "permanent", "released")
            }
            _ => {
                flow.deposit_both().await;
                ("key", "secret.use", secret_golden("use.request.api_key"), "permanent", "released")
            }
        };
        let asker = AskingVault::new(208, true);
        if ssh { sc_programs(&asker.store, true); }
        let local = secret_route_admin(flow, 207, "aft");
        let _line = forwarded.then(|| asker.attach(&home));
        let run = || async {
            if forwarded { asker.call(92, method, &call).await }
            else { scoped_route_request(&flow.surface, &local, 92, method, call.clone()).await["result"].clone() }
        };
        let old = run().await;
        assert_eq!(old["status"], "approval_required", "{forwarded}/{route}: {old}");
        let now = sc_now_ms();
        let approval = flow.signed("approve.request", json!([{
            "request_id":old["request_id"],
            "statement_sha256":sc_sha256_hex(&sc_unb64(old["statement_b64url"].as_str().unwrap()))
        }]), duration, if ssh { now + 3_600_000 } else { 0 }, now);
        assert_eq!(flow.phone("secret.approve", approval).await["results"][0]["outcome"], "granted");
        let conn = rusqlite::Connection::open(flow._root.join("store.db")).unwrap();
        let first = || conn.query_row("SELECT first_released FROM secret_grants WHERE secret_name=?1", [name], |r| r.get::<_, bool>(0)).unwrap();
        assert!(!first());
        let barrier = flow.store.grant_revoke_barrier();
        barrier.arm();
        let binding = barrier.bind("box_secret").unwrap();
        let before = sc_local_counts(flow);
        let start = Instant::now();
        let fresh = run().await;
        assert_eq!(fresh["status"], "approval_required", "{forwarded}/{route}: {fresh}");
        assert_ne!(fresh["request_id"], old["request_id"]);
        assert_eq!(Instant::now() - start, if forwarded { Duration::from_millis(1400) } else { Duration::from_secs(2) });
        let after = sc_local_counts(flow);
        assert_eq!((after.0, after.1, after.2, after.3), (1, before.1, before.2, before.3), "{forwarded}/{route}");
        let pending_id: String = conn.query_row("SELECT request_id FROM secret_pending_requests", [], |r| r.get(0)).unwrap();
        assert_eq!(fresh["request_id"], pending_id);
        assert!(!first());

        barrier.drained(&binding);
        assert_eq!(run().await["status"], ok);
        assert!(first());
        barrier.bind("box_secret_next").unwrap();
        assert_eq!(conn.execute("UPDATE secret_grants SET provenance='operator' WHERE secret_name=?1", [name]).unwrap(), 1);
        let start = Instant::now();
        assert_eq!(run().await["status"], ok);
        assert_eq!(Instant::now(), start);
        assert_eq!(sc_local_counts(flow).0, after.0);
    }
}

/// The sender of permission cards has no timer while no card is open, so a request that
/// files the first card must wake it, whichever method made the request.
#[tokio::test(start_paused = true)]
async fn every_method_that_needs_an_approval_wakes_the_card_sender() {
    use tokio::time::{timeout, Duration};

    for method in ["secret.use", "secret.ssh_sign"] {
        let flow = SecretFlow::new(209).await;
        sc_programs(&flow.store, true);
        let call = if method == "secret.ssh_sign" {
            sc_ssh_call(&sc_ssh_seed(&flow.store))
        } else {
            sc_sudo_seed(&flow.store);
            secret_golden("use.request.local_program")
        };
        let admin = secret_route_admin(&flow, 209, "aft");
        let routes = Arc::new(RouteEpochs::default());
        let (writer, mut replies) = mpsc::channel(1);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            92,
            1,
            1,
            serde_json::to_vec(&json!({"method": method, "params": call})).unwrap(),
        )
        .unwrap();
        let request = RouteRequest::decode(frame);
        let caller = admin.route_caller(92);
        let carrier = secret_carrier(&request, &admin, &caller);
        dispatch_request(request, &writer, &flow.surface, &admin, caller, carrier, &routes)
            .await
            .unwrap();
        let reply: serde_json::Value =
            serde_json::from_slice(&replies.recv().await.unwrap().body).unwrap();
        assert_eq!(reply["result"]["status"], "approval_required", "{method}: {reply}");
        assert!(
            timeout(Duration::from_secs(1), routes.access_card_wake().notified()).await.is_ok(),
            "{method} left the card sender asleep"
        );
    }
}

#[test]
fn local_ops_preserve_every_legacy_golden_byte() {
    let mut pinned = String::new();
    let mut count = 0;
    for part in SECRET_CONTRACT_DOC.split("<!-- golden:").skip(1) {
        let (id, rest) = part.split_once(" -->\n```json\n").expect("golden fence");
        // The attestation refusal was added after the legacy byte pin; its own
        // golden is checked by secret_error_codes_are_golden_and_match_the_doc_table.
        if SC_LOCAL_GOLDENS.contains(&id)
            || SC_BASIC_AUTH_GOLDENS.contains(&id)
            || id == "error.phone_not_attested"
            || id == "use.result.not_found.other_destination"
        {
            continue;
        }
        let (text, _) = rest.split_once("\n```").unwrap();
        pinned.push_str(id);
        pinned.push('\n');
        pinned.push_str(text);
        pinned.push('\n');
        count += 1;
    }
    assert_eq!(count, 59);
    assert_eq!(
        sc_sha256_hex(pinned.as_bytes()),
        "ffc15cbc4ef53a175a2fe846ac653172df10f5787051059513d58b00d19d92fc"
    );
}

#[tokio::test]
async fn local_ops_goldens_match_closed_requests_and_real_replies() {
    let flow = SecretFlow::new(201).await;
    sc_programs(&flow.store, true);
    let sudo = assert_secret_golden_shape("use.request.local_program", "name stamp stamp.owner stamp.owner.kind stamp.owner.module_id stamp.ref stamp.scope_epoch stamp.kind stamp.attributes stamp.attributes.agent_id stamp.owner_authorized target target.program target.use target.target target.target.user target.command target.workdir target.purpose target.expects target.undoable");
    let ssh = assert_secret_golden_shape("ssh_sign.request", "key stamp stamp.owner stamp.owner.kind stamp.owner.module_id stamp.ref stamp.scope_epoch stamp.kind stamp.attributes stamp.attributes.agent_id stamp.owner_authorized target target.user target.host target.port command workdir data");
    for (call, is_ssh) in [(&sudo, false), (&ssh, true)] {
        let run = |p: &serde_json::Value| {
            if is_ssh {
                sc_ssh_local(&flow, p)
            } else {
                flow.use_secret("aft", p)
            }
        };
        let absent = if is_ssh {
            sh_not_found()
        } else {
            json!({"error":{"code":"not_found","class":"permanent","reason":"unknown_name"}})
        };
        assert_eq!(run(call), absent, "valid golden reaches lookup");
        for key in call.as_object().unwrap().keys() {
            let mut p = call.clone();
            p.as_object_mut().unwrap().remove(key);
            assert_eq!(
                run(&p),
                json!({"transport":"invalid_params"}),
                "missing {key}"
            );
        }
        let mut p = call.clone();
        p["extra"] = json!(1);
        assert_eq!(run(&p), json!({"transport":"invalid_params"}));
    }
    let public = sc_ssh_seed(&flow.store);
    let call = sc_ssh_call(&public);
    let asked = sc_ssh_local(&flow, &call);
    assert_secret_reply_matches("use.result.approval_required", &asked);
    let statement = SecretHome::statement(&asked);
    assert_eq!(statement["v"], "ck-secret-local-use-statement/v1");
    assert!(statement.get("secret").is_none());
    assert_eq!(statement["key"]["credential_id"], SC_SSH_KEY);
    assert_eq!(statement["durations"], json!(["once", "hour", "session"]));
    assert_eq!(
        sc_approve_once(&flow, &asked).await["results"][0]["outcome"],
        "granted"
    );
    let signed = sc_ssh_local(&flow, &call);
    assert_secret_golden_shape("ssh_sign.result.signed", "status signature_b64url");
    assert_secret_reply_matches("ssh_sign.result.signed", &signed);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public)
        .verify(
            &sc_unb64(call["data"].as_str().unwrap()),
            &sc_unb64(signed["signature_b64url"].as_str().unwrap()),
        )
        .unwrap();
    assert_eq!(
        sc_ssh_local(&flow, &call)["status"],
        "approval_required",
        "once consumed"
    );
}

#[tokio::test]
async fn ssh_sign_refuses_purpose_before_writing_pending_request() {
    let flow = SecretFlow::new(212).await;
    sc_programs(&flow.store, true);
    let public = sc_ssh_seed(&flow.store);
    let mut call = sc_ssh_call(&public);
    let before = sc_local_counts(&flow);
    for purpose in ["administer server", ""] {
        call["purpose"] = json!(purpose);
        assert_eq!(sc_ssh_local(&flow, &call), json!({"transport":"invalid_params"}));
        assert_eq!(sc_local_counts(&flow), before);
    }
    call.as_object_mut().unwrap().remove("purpose");
    assert_eq!(sc_ssh_local(&flow, &call)["status"], "approval_required");
}

#[tokio::test]
async fn local_ops_ssh_invisibility_and_userauth_refusals_write_no_authority() {
    let flow = SecretFlow::new(202).await;
    sc_programs(&flow.store, true);
    let public = sc_ssh_seed(&flow.store);
    let base = sc_ssh_call(&public);
    let before = sc_local_counts(&flow);
    let mut absent = base.clone();
    absent["key"] = json!("signing:absent");
    let mut uncovered = base.clone();
    uncovered["target"]["port"] = json!(23);
    let mut wrong_public = base.clone();
    wrong_public["data"] = json!(sc_b64(&sc_ssh_data(&[0x11; 32], "alice")));
    let expected = serde_json::to_vec(&sh_not_found()).unwrap();
    for call in [&absent, &uncovered, &wrong_public] {
        assert_eq!(
            serde_json::to_vec(&sc_ssh_local(&flow, call)).unwrap(),
            expected
        );
        assert_eq!(sc_local_counts(&flow), before);
    }
    flow.store
        .set_agent_ssh_audited(SC_SSH_KEY, None, "operator")
        .unwrap();
    let before = sc_local_counts(&flow);
    assert_eq!(
        serde_json::to_vec(&sc_ssh_local(&flow, &base)).unwrap(),
        expected
    );
    assert_eq!(sc_local_counts(&flow), before);
    for (data, target_user, expected) in [
        (
            sc_b64(b"SSHSIG arbitrary bytes"),
            "alice",
            json!({"transport":"invalid_params"}),
        ),
        (
            sc_b64(&sc_ssh_data(&public, "bob")),
            "alice",
            json!({"transport":"invalid_params"}),
        ),
        (
            format!("{}=", base["data"].as_str().unwrap()),
            "alice",
            json!({"transport":"invalid_params"}),
        ),
        (
            sc_b64(&vec![
                0;
                credentials_core::agent_secret::MAX_SSH_USERAUTH_BYTES
                    + 1
            ]),
            "alice",
            json!({"error":{"code":"limit_exceeded","class":"permanent"}}),
        ),
    ] {
        let mut call = base.clone();
        call["data"] = json!(data);
        call["target"]["user"] = json!(target_user);
        assert_eq!(sc_ssh_local(&flow, &call), expected);
        assert_eq!(sc_local_counts(&flow), before);
    }
    assert!(flow
        .store
        .recent_auth_events(100)
        .unwrap()
        .iter()
        .filter(|e| e.kind == "secret_use_refusal")
        .all(|e| e.credential_id.starts_with("signing:")));
}

fn sc_sudo_seed(store: &EncryptedStore) {
    use credentials_core::agent_secret::{SecretMaterial, SecretPut};
    let material = SecretMaterial::LocalProgram(credentials_core::secret::Secret::new(
        "example password".into(),
    ));
    store
        .secret_put_audited(
            &SecretPut { port: None,
                kind: "local_program".into(),
                name: "sudo".into(),
                host: None,
                path_prefix: None,
                location: None,
                origin: None,
                rules: None,
                origins: None,
                program: Some("sudo".into()),
                r#use: Some("sudo_password".into()),
                targets: Some(json!([{"user":"root"}])),
                material_b64url: sc_b64(
                    credentials_core::agent_secret::deposit_plaintext(&material).expose(),
                ),
            },
            "operator",
        )
        .unwrap();
}

#[tokio::test]
async fn local_ops_sudo_release_golden_and_cross_kind_invisibility() {
    let flow = SecretFlow::new(203).await;
    sc_programs(&flow.store, true);
    sc_sudo_seed(&flow.store);
    flow.deposit_both().await;
    let local = secret_golden("use.request.local_program");
    let mut https = secret_golden("use.request.api_key");
    https["name"] = json!("sudo");
    let mut reverse = local.clone();
    reverse["name"] = json!("key");
    let before = sc_local_counts(&flow);
    let other_destination = secret_golden("use.result.not_found.other_destination");
    assert_eq!(flow.use_secret("aft", &https), other_destination);
    assert_eq!(flow.use_secret("aft", &reverse), other_destination);
    assert_eq!(sc_local_counts(&flow), before);
    let asked = flow.use_secret("aft", &local);
    assert_eq!(SecretHome::statement(&asked)["durations"], json!(["once"]));
    assert_eq!(
        sc_approve_once(&flow, &asked).await["results"][0]["outcome"],
        "granted"
    );
    assert_secret_golden_shape("use.result.released.local_program", "status kind use value");
    assert_eq!(
        flow.use_secret("aft", &local),
        secret_golden("use.result.released.local_program")
    );
    assert_eq!(
        flow.use_secret("aft", &local)["status"],
        "approval_required"
    );
}

#[tokio::test]
async fn local_ops_ssh_approval_after_deny_is_refused_without_grant() {
    let flow = SecretFlow::new(204).await;
    sc_programs(&flow.store, true);
    let public = sc_ssh_seed(&flow.store);
    let call = sc_ssh_call(&public);
    let asked = sc_ssh_local(&flow, &call);
    flow.store
        .set_agent_ssh_audited(SC_SSH_KEY, None, "operator")
        .unwrap();
    let before = sc_local_counts(&flow);
    assert_eq!(
        sc_approve_once(&flow, &asked).await["results"],
        json!([{"request_id":asked["request_id"],"outcome":"refused","code":"approval_invalid"}])
    );
    let after = sc_local_counts(&flow);
    assert_eq!((after.0, after.1, after.2), (before.0, before.1, before.2));
    assert_eq!(sc_ssh_local(&flow, &call), sh_not_found());
}

#[tokio::test(start_paused = true)]
async fn local_ops_forwarding_requires_both_settings_for_sudo_and_ssh() {
    let home = Arc::new(SecretHome::new(205, Some("self")).await);
    sc_programs(&home.flow.store, true);
    let public = sc_ssh_seed(&home.flow.store);
    sc_sudo_seed(&home.flow.store);
    let asker = AskingVault::new(206, true);
    let line = asker.attach(&home);
    let calls = [
        ("secret.use", secret_golden("use.request.local_program")),
        ("secret.ssh_sign", sc_ssh_call(&public)),
    ];
    for (asking_on, home_on) in [(false, false), (false, true), (true, false), (true, true)] {
        sc_programs(&asker.store, asking_on);
        sc_programs(&home.flow.store, home_on);
        for (method, call) in &calls {
            let before = sc_local_counts(&home.flow);
            let home_events = home.flow.store.recent_auth_events(1000).unwrap().len();
            let ask_events = asker.store.recent_auth_events(1000).unwrap().len();
            let sent = line.lock().unwrap().sent.len();
            let reply = asker.call(92, method, call).await;
            if asking_on && home_on {
                assert_eq!(reply["status"], "approval_required", "{method}");
                let statement = SecretHome::statement(&reply);
                assert_eq!(statement["asking_member_id"], HOME_ASKER);
                assert_eq!(
                    sc_approve_once(&home.flow, &reply).await["results"][0]["outcome"],
                    "granted"
                );
                let released = asker.call(92, method, call).await;
                if *method == "secret.use" {
                    assert_eq!(released, secret_golden("use.result.released.local_program"));
                } else {
                    assert_secret_reply_matches("ssh_sign.result.signed", &released);
                }
            } else {
                assert_eq!(
                    reply,
                    json!({"error":{"code":"secret_local_programs_disabled","class":"permanent"}}),
                    "{method}: asking={asking_on} home={home_on}"
                );
                assert_eq!(sc_local_counts(&home.flow), before);
                assert_eq!(
                    home.flow.store.recent_auth_events(1000).unwrap().len(),
                    home_events
                );
                assert_eq!(
                    asker.store.recent_auth_events(1000).unwrap().len(),
                    ask_events
                );
                let mut unmapped = call.clone();
                unmapped["stamp"] = json!({});
                assert_eq!(
                    asker.call(92, method, &unmapped).await,
                    reply,
                    "either off switch precedes stamp mapping"
                );
            }
            assert_eq!(
                line.lock().unwrap().sent.len() - sent,
                usize::from(asking_on) * 2
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn local_ops_forwarded_ssh_once_lost_reply_replays_one_signature_without_card() {
    use base64::Engine as _;
    let home = Arc::new(SecretHome::new(207, Some("self")).await);
    sc_programs(&home.flow.store, true);
    let public = sc_ssh_seed(&home.flow.store);
    let call = sc_ssh_call(&public);
    let asker = AskingVault::new(208, true);
    sc_programs(&asker.store, true);
    let line = asker.attach(&home);
    let asked = asker.call(92, "secret.ssh_sign", &call).await;
    assert_eq!(
        sc_approve_once(&home.flow, &asked).await["results"][0]["outcome"],
        "granted"
    );
    let before = sc_local_counts(&home.flow);
    line.lock().unwrap().drop_replies = 1;
    let signed = asker.call(92, "secret.ssh_sign", &call).await;
    assert_secret_reply_matches("ssh_sign.result.signed", &signed);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public)
        .verify(
            &sc_unb64(call["data"].as_str().unwrap()),
            &sc_unb64(signed["signature_b64url"].as_str().unwrap()),
        )
        .unwrap();
    let (params, sealed) = {
        let line = line.lock().unwrap();
        assert_eq!(line.sent.len(), 3, "approval request, lost release, retry");
        assert_eq!(line.sent[1], line.sent[2], "exact retry bytes");
        assert_eq!(line.replies[1], line.replies[2], "same sealed receipt");
        (line.sent[1].clone(), line.replies[1].clone())
    };
    assert_secret_reply_matches("federation.secret_ssh_sign.result.sealed", &sealed);
    let after = sc_local_counts(&home.flow);
    assert_eq!(
        (after.0, after.1, after.2),
        (before.0, before.1 - 1, before.2 + 1)
    );
    assert_eq!(after.3, before.3 + 1, "one signature audit");
    assert_eq!(
        home.flow
            .store
            .read_audit(None)
            .unwrap()
            .iter()
            .filter(|r| r.op == "secret_ssh_sign")
            .count(),
        1
    );
    let aad = params["aad"].as_str().unwrap();
    assert!(
        home.open(&sealed, aad).is_err(),
        "SSH seal cannot open as a secret release"
    );
    let b64 = base64::engine::general_purpose::STANDARD;
    let plaintext = credentials_core::kem::open_auth(
        &home.asker_pem,
        &home.home_pub,
        &b64.decode(sealed["enc"].as_str().unwrap()).unwrap(),
        &b64.decode(sealed["ciphertext"].as_str().unwrap()).unwrap(),
        federation::ingress::SSH_SIGN_RELEASE_INFO,
        aad.as_bytes(),
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&plaintext).unwrap(),
        signed
    );
    let mut changed = params.clone();
    let changed_aad: serde_json::Value = serde_json::from_str(aad).unwrap();
    changed["aad"] = json!(changed_aad.to_string());
    assert_ne!(changed["aad"], params["aad"], "same fields in another order");
    assert_eq!(
        home.serve(federation::ingress::OP_SECRET_SSH_SIGN, changed)
            .await,
        sh_not_found()
    );
    assert_eq!(sc_local_counts(&home.flow), after);
    assert_eq!(
        asker.call(92, "secret.ssh_sign", &call).await["status"],
        "approval_required",
        "new nonce needs a new card"
    );
}

async fn assert_late_member_revoke_blocks_release(sender: &str, ssh: bool) {
    use credentials_core::federation::{MemberGrantOperation, MemberGrantSelector};
    use federation::ingress::{OP_SECRET_REQUEST_FLOW_APPROVAL, OP_SECRET_SSH_SIGN, OP_SECRET_USE};
    use std::sync::atomic::{AtomicBool, Ordering};

    let home = SecretHome::new(230, Some("self")).await;
    let flow = sender == "basal";
    let (op, name_field, call) = if ssh {
        sc_programs(&home.flow.store, true);
        let call = sc_ssh_call(&sc_ssh_seed(&home.flow.store));
        (OP_SECRET_SSH_SIGN, "key", call)
    } else {
        home.flow.deposit_both().await;
        let call = if flow {
            sf_run(false)
        } else {
            secret_golden("use.request.api_key")
        };
        (OP_SECRET_USE, "name", call)
    };
    let aad = home.aad_with(
        call[name_field].as_str().unwrap(),
        HOME_ASKER,
        SC_MEMBER,
        "0123456789abcdef0123456789abcdef",
        &home.asker_key_id,
        &federation::ingress::secret_call_sha256(sender, &call).unwrap(),
    );
    let params = json!({"aad":aad,"sender":sender,"call":call});
    let asked = if flow {
        home.serve(OP_SECRET_REQUEST_FLOW_APPROVAL, sf_install(false))
            .await
    } else {
        home.serve(op, params.clone()).await
    };
    let approved = if flow {
        home.flow.approve(&asked, "version", false).await
    } else {
        sc_approve_once(&home.flow, &asked).await
    };
    assert_eq!(approved["results"][0]["outcome"], "granted");

    let store = &home.flow.store;
    let operation = MemberGrantOperation::SecretUse;
    let answers = Arc::clone(&home.callosum);
    let revoking = Arc::clone(store);
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(store),
        Vec::new(),
        Arc::new(crate::test_support::NoHttp),
    ));
    let replaying = AtomicBool::new(false);
    let late_revoke = federation::HomeVault::new(engine)
        .with_secret_clock(Arc::new(sc_now_ms))
        .with_callosum_stub(Arc::new(move |method| {
            if method == "callosum.peer_keys_read" {
                // The early member check has already passed when the home asks for the key.
                if replaying.swap(true, Ordering::Relaxed) {
                    revoking
                        .create_member_grant_audited(
                            HOME_ASKER, operation, &MemberGrantSelector::None, "replacement-pairing",
                        )
                        .unwrap();
                } else {
                    revoking
                        .revoke_member_grant_audited(HOME_ASKER, operation, &MemberGrantSelector::None)
                        .unwrap();
                }
            }
            answers.lock().unwrap().get(method).cloned()
        }));
    let counts = || {
        let (pending, grants, receipts, audit) = sc_local_counts(&home.flow);
        let conn = rusqlite::Connection::open(home.flow._root.join("store.db")).unwrap();
        let flow_grants: i64 = conn
            .query_row("SELECT count(*) FROM secret_flow_grants WHERE first_released=0", [], |row| row.get(0))
            .unwrap();
        (pending, grants, receipts, audit, flow_grants)
    };
    let mut first = None;
    for replaying in [false, true] {
        let (pending, grants, receipts, audit, flow_grants) = counts();
        let answer = late_revoke.serve(HOME_ASKER, op, &params).await;
        let federation::HomeAnswer::Reply(reply) = answer else {
            panic!("expected a uniform refusal");
        };
        assert_eq!(reply, sh_not_found(), "replaying={replaying}");
        assert_eq!(
            counts(), (pending, grants, receipts, audit + 1, flow_grants),
            "only the member grant change should be audited"
        );

        // Both an absent grant and a grant under another pairing fail the recheck.
        // Restore the authorized pairing to prove the same release is otherwise valid.
        store
            .create_member_grant_audited(HOME_ASKER, operation, &MemberGrantSelector::None, HOME_ASKER_PAIRING)
            .unwrap();
        let sealed = home.serve(op, params.clone()).await;
        assert_eq!(sealed["status"], "sealed");
        assert_eq!(counts().2, if replaying { receipts } else { receipts + 1 });
        if let Some(first) = &first {
            assert_eq!(&sealed, first, "restoring the pairing allows the same receipt to replay");
        } else {
            first = Some(sealed);
        }
    }
}

#[tokio::test]
async fn late_member_revoke_fences_forwarded_agent_release_and_replay() {
    assert_late_member_revoke_blocks_release("aft", false).await;
}

#[tokio::test]
async fn late_member_revoke_fences_forwarded_flow_release_and_replay() {
    assert_late_member_revoke_blocks_release("basal", false).await;
}

#[tokio::test]
async fn late_member_revoke_fences_forwarded_ssh_sign_and_replay() {
    assert_late_member_revoke_blocks_release("aft", true).await;
}

#[tokio::test]
async fn local_ops_federation_ssh_golden_binding_closed_params_and_member_gate() {
    let golden = assert_secret_golden_shape("federation.secret_ssh_sign.request", "aad sender call call.key call.stamp call.stamp.owner call.stamp.owner.kind call.stamp.owner.module_id call.stamp.ref call.stamp.scope_epoch call.stamp.kind call.stamp.attributes call.stamp.attributes.agent_id call.stamp.owner_authorized call.target call.target.user call.target.host call.target.port call.command call.workdir call.data");
    assert_eq!(golden["call"], secret_golden("ssh_sign.request"));
    let aad: serde_json::Value = serde_json::from_str(golden["aad"].as_str().unwrap()).unwrap();
    assert_eq!(aad["secret_name"], SC_SSH_KEY);
    assert_eq!(
        aad["call_sha256"],
        federation::ingress::secret_call_sha256("aft", &golden["call"]).unwrap()
    );
    assert!(federation::ingress::FEDERATION_OPS.contains(&federation::ingress::OP_SECRET_SSH_SIGN));
    let home = SecretHome::new(209, Some("self")).await;
    sc_programs(&home.flow.store, true);
    let public = sc_ssh_seed(&home.flow.store);
    let call = sc_ssh_call(&public);
    let aad = home.aad_with(
        SC_SSH_KEY,
        HOME_ASKER,
        SC_MEMBER,
        "0123456789abcdef0123456789abcdef",
        &home.asker_key_id,
        &federation::ingress::secret_call_sha256("aft", &call).unwrap(),
    );
    let params = json!({"aad":aad,"sender":"aft","call":call});
    for field in ["aad", "sender", "call"] {
        let mut p = params.clone();
        p.as_object_mut().unwrap().remove(field);
        assert_eq!(
            home.serve(federation::ingress::OP_SECRET_SSH_SIGN, p).await,
            json!({"transport":"invalid_params"})
        );
    }
    let mut p = params.clone();
    p["extra"] = json!(true);
    assert_eq!(
        home.serve(federation::ingress::OP_SECRET_SSH_SIGN, p).await,
        json!({"transport":"invalid_params"})
    );
    let before = sc_local_counts(&home.flow);
    let events = home.flow.store.recent_auth_events(1000).unwrap().len();
    let mut p = params.clone();
    p["sender"] = json!("cerebellum");
    assert_eq!(
        home.serve(federation::ingress::OP_SECRET_SSH_SIGN, p).await,
        sh_not_found()
    );
    assert_eq!(
        home.flow.store.recent_auth_events(1000).unwrap().len(),
        events
    );
    assert_eq!(sc_local_counts(&home.flow), before);
    home.set_callosum("callosum.paired_devices_read", Some(json!({"devices":[]})));
    assert_eq!(
        home.serve(
            federation::ingress::OP_SECRET_SSH_SIGN,
            json!({"bad":"params"})
        )
        .await,
        sh_not_found(),
        "pairing gate precedes parsing"
    );
}

#[tokio::test]
async fn local_ops_ssh_decoded_size_boundary_and_trailing_packet_bytes() {
    use credentials_core::agent_secret::MAX_SSH_USERAUTH_BYTES;
    let flow = SecretFlow::new(210).await;
    sc_programs(&flow.store, true);
    let public = sc_ssh_seed(&flow.store);
    let mut call = sc_ssh_call(&public);
    let original = sc_unb64(call["data"].as_str().unwrap());
    let session_len = 32 + MAX_SSH_USERAUTH_BYTES - original.len();
    let mut data = (session_len as u32).to_be_bytes().to_vec();
    data.extend(vec![7; session_len]);
    data.extend_from_slice(&original[36..]);
    assert_eq!(data.len(), MAX_SSH_USERAUTH_BYTES);
    call["data"] = json!(sc_b64(&data));
    assert_eq!(
        sc_ssh_local(&flow, &call)["status"],
        "approval_required",
        "last accepted decoded size"
    );
    let before = sc_local_counts(&flow);
    data.push(0);
    call["data"] = json!(sc_b64(&data));
    assert_eq!(
        sc_ssh_local(&flow, &call),
        json!({"error":{"code":"limit_exceeded","class":"permanent"}}),
        "first refused decoded size"
    );
    let mut trailing = original;
    trailing.push(0);
    call["data"] = json!(sc_b64(&trailing));
    assert_eq!(
        sc_ssh_local(&flow, &call),
        json!({"transport":"invalid_params"})
    );
    assert_eq!(sc_local_counts(&flow), before);
}

#[tokio::test]
async fn basic_auth_goldens_pin_target_only_request_and_permanent_refusals() {
    use credentials_core::agent_secret::SecretError;
    let request = secret_golden("use.request.basic_auth_by_target");
    assert!(request.get("name").is_none());
    let flow = SecretFlow::new(234).await;
    let missed = flow.use_secret("aft", &request);
    assert_eq!(missed["error"]["reason"], "unknown_name");
    assert_eq!(missed, secret_golden("basic_auth.not_found"));
    for (id, error) in [("basic_auth.disabled", SecretError::SecretBasicAuthDisabled), ("basic_auth.ambiguous", SecretError::Ambiguous)] {
        assert_eq!(secret_golden(id), error.body());
    }
}

#[tokio::test]
async fn permissions_local_grants_dispatcher_pins_real_approval_samples() {
    use sha2::{Digest, Sha256};
    let seed = 217;
    let flow = SecretFlow::new(seed).await;
    sc_programs(&flow.store, true);
    sc_sudo_seed(&flow.store);
    let public = sc_ssh_seed(&flow.store);
    let sudo = secret_golden("use.request.local_program");
    let mut ssh = sc_ssh_call(&public);
    ssh["stamp"] = secret_worker_call(json!({"on_behalf_of_agent":"agent-A"}))["stamp"].clone();
    let mut fingerprint = String::new();
    for (call, is_ssh, duration) in [(&sudo, false, "once"), (&ssh, true, "session")] {
        let pending = if is_ssh { sc_ssh_local(&flow, call) } else { flow.use_secret("aft", call) };
        assert_eq!(pending["status"], "approval_required");
        if is_ssh {
            fingerprint = SecretHome::statement(&pending)["key"]["fingerprint"].as_str().unwrap().into();
        }
        let now = sc_now_ms();
        let mut approval = flow.signed("approve.request", json!([{
            "request_id":pending["request_id"],
            "statement_sha256":sc_sha256_hex(&sc_unb64(pending["statement_b64url"].as_str().unwrap()))
        }]), duration, now + if is_ssh { 86_400_000 } else { 600_000 }, now);
        approval["card_ref"] = json!("local-permissions-card");
        assert_eq!(flow.phone("secret.approve", approval).await["results"][0]["outcome"], "granted");
    }
    // Approval creates the grants. Only random ids and wall-clock metadata are
    // fixed afterwards so repeated real dispatcher replies have identical bytes.
    let conn = rusqlite::Connection::open(flow._root.join("store.db")).unwrap();
    for (name, id, lifetime) in [("sudo", "local-sudo-sample", 600_000), (SC_SSH_KEY, "local-ssh-sample", 86_400_000)] {
        assert_eq!(conn.execute("UPDATE secret_grants SET grant_id=?1,granted_at_ms=?2,expires_at_ms=?3 WHERE secret_name=?4",
            rusqlite::params![id,CP_NOW,CP_NOW+lifetime,name]).unwrap(), 1);
    }
    let engine = Arc::new(RefreshEngine::new(Arc::clone(&flow.store), Vec::new(), Arc::new(crate::test_support::NoHttp)));
    let surface = Arc::new(ReadSurface::new(Arc::clone(&engine), FetchLimiter::new(Caps::default())));
    let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
    let admin = Arc::new(admin_surface::AdminSurface::new(
        engine, credentials_core::admin_auth::AdminMacKey::derive(&key),
        credentials_core::vault_id_for(&flow._root).unwrap(), key.key_id(),
    ));
    admin.record_bind_at(101, 1, reserved("cingulate"), "");
    let tip = flow.store.audit_tip().unwrap();
    let list = cp_reply(&surface, &admin, "permissions.list", json!({})).await;
    assert_eq!(flow.store.audit_tip().unwrap(), tip);
    let body: serde_json::Value = serde_json::from_slice(&list).unwrap();
    assert_eq!(body, json!({"result":{"grants":[
        {"id":"local-ssh-sample","agent_id":"agent-A","holder":{"kind":"worker","scope_ref":"W","agent_id":"agent-A"},"module":"claustrum","subject_label":SC_SSH_KEY,"scope":"local_ssh_sign","scope_label":format!("sign SSH logins to alice@x.test, port 22, with key {fingerprint}, for this session"),"granted_at_ms":CP_NOW,"expires_at_ms":CP_NOW+86_400_000,"card_ref":"local-permissions-card"},
        {"id":"local-sudo-sample","agent_id":"agent-A","holder":{"kind":"agent","scope_ref":"H","agent_id":"agent-A"},"module":"claustrum","subject_label":"sudo","scope":"local_sudo","scope_label":"run sudo as root on this computer, once","granted_at_ms":CP_NOW,"expires_at_ms":CP_NOW+600_000,"card_ref":"local-permissions-card"}
    ]}}));
    let emitted = serde_json::to_vec_pretty(&json!({
        "v":"ck-permissions-local-grants-vectors/v1",
        "cases":[{"case":"local_grants_list","request":{"method":"permissions.list","params":{}},
            "reply_b64url":sc_b64(&list),"reply_sha256":format!("{:x}",Sha256::digest(&list)),"reply":body}]
    })).unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-core/tests/vectors/permissions-local-grants-v1.json");
    let sums_path = path.with_file_name("permissions-local-grants-v1.SHA256SUMS");
    let sums = format!("{:x}  permissions-local-grants-v1.json\n", Sha256::digest(&emitted));
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &emitted).unwrap();
        std::fs::write(&sums_path, &sums).unwrap();
        println!("emitted a sudo once and worker SSH session pair through permissions.list after real phone approvals");
    }
    assert_eq!(std::fs::read(&path).expect("generate the pinned local permissions samples"), emitted);
    assert_eq!(std::fs::read(&sums_path).unwrap(), sums.as_bytes());
    let checked = std::process::Command::new("sha256sum").args(["-c", "permissions-local-grants-v1.SHA256SUMS"])
        .current_dir(path.parent().unwrap()).output().unwrap();
    assert!(checked.status.success(), "{checked:?}");
    for (id, is_ssh) in [("local-sudo-sample", false), ("local-ssh-sample", true)] {
        assert_eq!(cp_reply(&surface, &admin, "permissions.revoke", json!({"id":id})).await,
            br#"{"result":{"outcome":"revoked"}}"#);
        let next = if is_ssh { sc_ssh_local(&flow, &ssh) } else { flow.use_secret("aft", &sudo) };
        assert_eq!(next["status"], "approval_required");
    }
    assert_eq!(cp_reply(&surface, &admin, "permissions.list", json!({})).await, br#"{"result":{"grants":[]}}"#);
}

fn desktop_route_admin(flow: &SecretFlow, seed: u8) -> Arc<admin_surface::AdminSurface> {
    let engine = Arc::new(RefreshEngine::new(Arc::clone(&flow.store), Vec::new(), Arc::new(crate::test_support::NoHttp)));
    let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
    Arc::new(admin_surface::AdminSurface::new(engine, credentials_core::admin_auth::AdminMacKey::derive(&key), [0; 32], key.key_id()))
}

fn desktop_route_snapshot(flow: &SecretFlow) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
    let conn = rusqlite::Connection::open(flow._root.join("store.db")).unwrap();
    ["audit_log", "secret_pending_requests", "secret_grants", "secret_flow_grants", "secret_approval_replies", "secret_phone_observations", "gh_manifests", "gh_manifest_proposals"].iter().map(|table| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
            let columns = stmt.column_count();
            let rows = stmt.query_map([], |r| (0..columns).map(|i| r.get(i)).collect::<rusqlite::Result<Vec<_>>>())?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
    }).collect::<rusqlite::Result<Vec<_>>>().unwrap()
}

#[tokio::test]
async fn confirmed_desktop_route_approval_creates_grant_and_audit() {
    let seed = 214;
    let flow = SecretFlow::new(seed).await;
    flow.deposit_both().await;
    let request = flow.use_secret("aft", &secret_golden("use.request.api_key"));
    let statement: serde_json::Value = serde_json::from_slice(&sc_unb64(request["statement_b64url"].as_str().unwrap())).unwrap();
    let computer = statement["member_id"].as_str().unwrap();
    let now = sc_now_ms();
    let envelope = json!({"v":"ck-secret-use-envelope/v1","items":[{"request_id":request["request_id"],"statement_sha256":sc_sha256_hex(&sc_unb64(request["statement_b64url"].as_str().unwrap()))}],"decision":"allow","duration":"hour","grant_expires_at_ms":now+3_600_000,"device_fingerprint":computer.strip_prefix("fed-computer:").unwrap(),"issued_at_ms":now});
    let admin = desktop_route_admin(&flow, seed);
    admin.record_connector_bind(77, 1, subc_protocol::Principal::Direct, "", Some("alfonso-desktop".into()), None, None, None);
    flow.store.set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet)).unwrap();
    let stand = crate::operator_confirmation::StandIn::attach(&admin, Ok(crate::operator_confirmation::confirmed()), None);
    let reply = routed_json(&flow.surface, &admin, 77, "secret.approve", json!({"envelope_b64url":sc_b64(&serde_json::to_vec(&envelope).unwrap()),"card_ref":"desktop-card"})).await;
    assert_eq!(reply["result"]["results"], json!([{"request_id":request["request_id"],"outcome":"granted"}]));
    assert_eq!(stand.requests.lock().unwrap().len(), 1);
    {
        let conn = rusqlite::Connection::open(flow._root.join("store.db")).unwrap();
        let (actor, card): (String, String) = conn.query_row("SELECT a.actor,g.card_ref FROM audit_log a JOIN secret_grants g ON a.op='secret_grant_create'", [], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!((actor, card), (format!("desktop_confirmed:{computer}"), "desktop-card".into()));
    }
    assert_eq!(flow.use_secret("aft", &secret_golden("use.request.api_key"))["status"], "released");
}

/// Replays the refusals of `desktop-dev-approval-vectors-v2` that the vault still gives: an
/// approval without a device key from the trusted desktop, and from every route the service
/// does not stamp. The set's `signature-present` and `wrong-fingerprint` cases show a route
/// that no longer exists; those requests now get the same refusal as any other. The core
/// test `published_unsigned_desktop_samples_keep_their_bytes` pins the files themselves.
#[tokio::test]
async fn unsigned_desktop_approvals_get_the_published_refusals_and_write_nothing() {
    let seed = 215;
    let flow = SecretFlow::new(seed).await;
    let admin = desktop_route_admin(&flow, seed);
    let scope = subc_protocol::scope::ScopeStamp::new(subc_protocol::Principal::Direct, "tool", 1, subc_protocol::scope::ScopeKind::Head);
    let published: Vec<serde_json::Value> = serde_json::from_slice(include_bytes!("../../credentials-core/tests/vectors/desktop-dev-approval-vectors-v2/refusals.json")).unwrap();
    assert_eq!(published.len(), 13);
    for case in published {
        let label = case["case"].as_str().unwrap();
        let method = case["request"]["method"].as_str().unwrap();
        if method == "manifest.approve" {
            continue;
        }
        if label != "switch-off" {
            rusqlite::Connection::open(flow._root.join("store.db")).unwrap().execute(
                "INSERT OR REPLACE INTO settings (name, value, updated_at_ms) VALUES ('secret.dev_desktop_approvals', 'true', 0)", [],
            ).unwrap();
        }
        let principal = if label == "reserved-route" { subc_protocol::Principal::Reserved { module_id:"cingulate".into() } } else { subc_protocol::Principal::Direct };
        let stamped = matches!(label, "switch-off" | "signature-present" | "wrong-fingerprint");
        admin.record_connector_bind(77, 1, principal, if label == "federated-harness" { "fed-computer:22222222222222222222222222222222" } else { "" }, stamped.then(|| "alfonso-desktop".into()), (label == "scoped-route").then_some(&scope), None, None);
        let before = desktop_route_snapshot(&flow);
        let (kind, bytes) = routed_reply(&flow.surface, &admin, 77, method, case["request"]["params"].clone()).await;
        let reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if matches!(label, "signature-present" | "wrong-fingerprint") {
            assert_eq!((kind, reply), (FrameType::Response, uniform_not_found()), "{method}: {label}");
        } else {
            assert_eq!(json!(format!("{kind:?}")), case["frame_type"], "{method}: {label}");
            assert_eq!(reply, case["reply"], "{method}: {label}");
        }
        if !stamped {
            assert_operator_carrier_required(kind, &bytes, method);
            let malformed = routed_reply(&flow.surface, &admin, 77, method, json!(false)).await;
            assert_eq!(malformed, (kind, bytes), "{method}: {label}");
        }
        assert_eq!(desktop_route_snapshot(&flow), before, "{method}: {label}");
    }
}
