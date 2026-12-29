//! Records the published `vault-access-approval-vectors-v1` samples from the real
//! access handlers and pins them byte for byte.
//!
//! Every recorded case goes through the route the desktop or the phone uses
//! (`operator.request`, `operator.request_status`, `access.approve`,
//! `enrollment.list`, `login.providers`, `login.start`), against a vault whose
//! Cingulate is the federation stand-in. Two test-only seams make the bytes
//! repeatable: the access clock (`secret_phone::approval_clock`) is fixed for
//! the whole run, and each sample's request key is registered for a fixed request id
//! (`EncryptedStore::fix_access_request_id_for_test`). Fixture rows that the handlers
//! only read (pending enrollments, enrolled plugins, existing grants) are seeded with
//! fixed ids and times before the handlers run.
//!
//! The Cingulate replies the stand-in serves are written from Cingulate's requester
//! contract and published as labelled contract fixtures, not as recordings.
//!
//! The published set also holds approvals an older vault took from the trusted desktop
//! without a device key (route `alfonso-desktop (development approvals on)`). No route
//! serves them now, so [`Samples::retired`] copies those entries from the published file in
//! their place, and [`RETIRED_SHA256`] keeps their content as published.
//!
//! Regenerate with `CK_EMIT_SECRET_VECTORS=1`.

use super::*;
use crate::{
    access_cingulate,
    federation::OutboundClient,
    operator_op_tests::Rig,
    secret_phone,
    tests::federation_fixture_support::{
        self as support, wait_for_signal, Ledger, Reply, Responder, SharedCallosumStandIn,
    },
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    admin_ops::ADMIN_OP_SCHEMA_V2,
    audit::{AuditCtx, AuditOp},
    enrollment::{enrollment_secret_hash, RequestedGrant, RequestedGrantSelector},
    record::{CredentialKind, VaultRecord},
    store::{DeclaredGrantSet, EncryptedStore, GrantOperation, SelectorKind},
    test_support::TestTempDir,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, path::PathBuf, sync::Mutex};

/// The vault's clock for every recorded case unless a case moves it:
/// 2096-10-02T07:06:40Z. It must stay later than the real clock, because the store's
/// enrollment proposals and sign-ups sweep expired pending enrollments by the wall
/// clock, and the seeded pending rows expire relative to this time.
const NOW: i64 = 4_000_000_000_000;
const MINUTE: i64 = 60 * 1000;
const HOUR: i64 = 60 * MINUTE;
const ENROLLMENT_HOLD: i64 = 15 * MINUTE;
const PHONE: &str = "11111111111111111111111111111111";
const MEMBER: &str = "fed-computer:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const HOME: &str = "fed-computer:22222222222222222222222222222222";
const SIGNER_SEED: [u8; 32] = [7; 32];
const REQUEST: &str = "operator.request";
const STATUS: &str = "operator.request_status";
const APPROVE: &str = "access.approve";
const FILINGS: &str = "consent.request";
const ANSWERS: &str = "consent.answers";
const ACK: &str = "consent.ack";
const WITHDRAW: &str = "consent.withdraw";
const DESKTOP_ROUTE: &str = "alfonso-desktop";
/// The digest of every entry [`Samples::retired`] copies, in the order they are copied.
const RETIRED_SHA256: &str = "a119fdfd30c6cb5bc7bc22094154b3e43454709c96724956748f69c4cb49707b";

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// A fixed 64-hex id, so recorded ids look like the vault's minted ones.
fn sample_id(label: &str) -> String {
    sha256_hex(format!("vault-access-approval-vectors-v1:{label}").as_bytes())
}

/// The request key for `label`, registered for that label's fixed request id.
fn key(label: &str) -> String {
    let key = format!("vault-sample-{label}");
    EncryptedStore::fix_access_request_id_for_test(&key, &sample_id(label));
    key
}

fn grant_op(kind: &str, id: &str, selector_kind: &str, selector: &str, operation: &str) -> Value {
    json!({"op":"admin.grant_create_v2","v":ADMIN_OP_SCHEMA_V2,
        "principal_kind":kind,"principal_id":id,
        "selector_kind":selector_kind,"selector":selector,"operation":operation})
}

fn enroll_op(request_id: &str, final_name: &str) -> Value {
    json!({"op":"admin.enroll_approve","v":ADMIN_OP_SCHEMA_V2,
        "request_id":request_id,"final_name":final_name})
}

fn requested(selector: RequestedGrantSelector, operation: GrantOperation) -> RequestedGrant {
    RequestedGrant {
        selector,
        operation,
    }
}

/// Seed a pending enrollment with a fixed request id and times.
fn pending(
    rig: &Rig,
    label: &str,
    proposed_name: &str,
    display_name: Option<&str>,
    grants: Option<&[RequestedGrant]>,
    created_at_ms: i64,
) -> String {
    let secret = sha256_hex(format!("enrollment-secret:{label}").as_bytes());
    let proposal = rig
        .store
        .propose_enrollment_with_requested_grants_by(
            None,
            proposed_name,
            &enrollment_secret_hash(&secret).unwrap(),
            display_name,
            grants,
        )
        .unwrap();
    let id = sample_id(&format!("enrollment-{label}"));
    rig.db()
        .execute(
            "UPDATE pending_enrollments SET request_id = ?1, created_at_ms = ?2, expires_at_ms = ?3
             WHERE request_id = ?4",
            rusqlite::params![
                id,
                created_at_ms,
                created_at_ms + ENROLLMENT_HOLD,
                proposal.request_id
            ],
        )
        .unwrap();
    id
}

/// Enroll a live plugin and fix the times the plugins list shows.
fn enrolled(rig: &Rig, name: &str, approved_at_ms: i64, last_used_ms: Option<i64>) {
    rig.enroll(name);
    rig.db()
        .execute(
            "UPDATE enrolled_consumers SET approved_at_ms = ?1, last_used_ms = ?2 WHERE name = ?3",
            rusqlite::params![approved_at_ms, last_used_ms, name],
        )
        .unwrap();
}

/// Let the trusted desktop approve after "Verify it's you", so the vault has an approver.
fn enable_desktop_confirm(rig: &Rig) {
    rig.store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
}

fn set_member(rig: &Rig, member: &str) {
    rig.store
        .set_federation_self_member_audited(member, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
}

fn register_phone(rig: &Rig) {
    let key = signer().verifying_key().to_encoded_point(false);
    rig.db()
        .execute(
            "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
             VALUES (?1, 'pair-A', zeroblob(32), ?2, 0)",
            rusqlite::params![PHONE, key.as_bytes()],
        )
        .unwrap();
}

fn signer() -> SigningKey {
    SigningKey::from_slice(&SIGNER_SEED).unwrap()
}

fn paired() -> Value {
    json!({"devices":[{"class":"phone","fingerprint":PHONE,"pairing_id":"pair-A"}]})
}

fn canonical(mut value: Value) -> Vec<u8> {
    value.sort_all_objects();
    serde_json::to_vec(&value).unwrap()
}

/// The envelope an Alfonso app signs over an `approval_required` reply.
fn envelope(required: &Value, fingerprint: &str, issued_at_ms: i64) -> Value {
    let statement = URL_SAFE_NO_PAD
        .decode(required["statement_b64url"].as_str().unwrap())
        .unwrap();
    json!({"decision":"allow","device_fingerprint":fingerprint,"issued_at_ms":issued_at_ms,
        "request_id":required["request_id"],"statement_sha256":sha256_hex(&statement),
        "v":"ck-vault-access-envelope/v1"})
}

fn changed(mut value: Value, member: &str, replacement: Value) -> Value {
    value[member] = replacement;
    value
}

fn phone_params(envelope: Value, key: &SigningKey) -> Value {
    let bytes = canonical(envelope);
    let signature: Signature = key.sign(&bytes);
    json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(&bytes),
        "signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
}

/// A Cingulate requester record for a `vault_access` card, as `consent.answers`,
/// `consent.get` and `consent.withdraw` return it.
fn requester_record(
    elicitation_id: &str,
    statement_b64url: &str,
    state: &str,
    choice: Option<&str>,
) -> Value {
    let mut record = json!({"elicitation_id":elicitation_id,"kind":"vault_access","state":state,
        "created_at_ms":NOW,"expires_at_ms":NOW + HOUR,"default":"decline",
        "vault_access":{"statement_b64url":statement_b64url}});
    if let Some(choice) = choice {
        record["answered_choice_id"] = json!(choice);
        record["answered_at_ms"] = json!(NOW + MINUTE);
    }
    record
}

/// A vault with the federation stand-in as its Cingulate, a desktop route bound with
/// the `alfonso-desktop` stamp, and filings answered with one card id per distinct
/// statement, as Cingulate dedupes a pending card.
struct Vault {
    rig: Arc<Rig>,
    stand: SharedCallosumStandIn,
    /// Card id by filed statement.
    cards: Arc<Mutex<HashMap<String, String>>>,
    _root: TestTempDir,
}

impl Vault {
    async fn new(label: &'static str) -> Self {
        let rig = Arc::new(Rig::new(vec![]));
        let root = support::temp_root("access-samples");
        let stand = SharedCallosumStandIn::start(&root).await;
        let vault = Self {
            rig,
            stand,
            cards: Arc::default(),
            _root: root,
        };
        vault.rig.admin.home().attach_outbound(vault.client());
        vault.rig.bind_desktop().await;
        let cards = Arc::clone(&vault.cards);
        vault.answer(
            FILINGS,
            Reply::Handler(Responder(Arc::new(move |params: Value| {
                let cards = Arc::clone(&cards);
                Box::pin(async move {
                    let statement = params["vault_access"]["statement_b64url"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    let mut cards = cards.lock().unwrap();
                    let next = format!("el-{label}-{}", cards.len() + 1);
                    let id = cards.entry(statement).or_insert(next).clone();
                    Reply::Ok(json!({"elicitation_id":id}))
                })
            }))),
        );
        vault.answer(ACK, Reply::Ok(json!({"ok":true})));
        vault
    }

    fn client(&self) -> OutboundClient {
        OutboundClient::for_daemon(
            self.stand.connection_file(),
            "claustrum",
            Some("access-samples"),
        )
    }

    fn answer(&self, method: &str, reply: Reply) {
        self.stand.answer(support::TARGET_MODULE, method, reply);
    }

    /// The params of every call the vault sent to Cingulate's `method`, in order.
    fn sent(&self, method: &str) -> Vec<Value> {
        self.stand
            .ledger()
            .into_iter()
            .filter_map(|event| match event {
                Ledger::Request {
                    target,
                    method: got,
                    params,
                } if got == method => {
                    assert_eq!(target, "cingulate");
                    Some(params)
                }
                _ => None,
            })
            .collect()
    }

    fn state(&self, request_id: &str) -> (String, String) {
        self.rig
            .db()
            .query_row(
                "SELECT state, card_state FROM access_requests WHERE request_id = ?1",
                [request_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }
}

/// What a recorded case must answer: success, a `Response` refusal with this code,
/// or the transport's `invalid_params` `Error` frame.
#[derive(Clone, Copy)]
enum Expect {
    Ok,
    Refused(&'static str, &'static str),
    InvalidParams,
    Unstamped,
}

#[derive(Default)]
struct Samples {
    now: i64,
    cases: Vec<Value>,
    statements: Vec<Value>,
    outgoing: Vec<Value>,
    fixtures: Vec<Value>,
    retired: Vec<Value>,
}

impl Samples {
    fn at(&mut self, now: i64) {
        self.now = now;
        secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(now));
    }

    fn record(
        &mut self,
        name: &str,
        method: &str,
        route: &str,
        params: Value,
        frame: Frame,
        expect: Expect,
    ) -> Value {
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        let kind = match expect {
            Expect::Unstamped => {
                assert_operator_carrier_required(frame.header.ty, &frame.body, method);
                "error"
            }
            Expect::InvalidParams => {
                assert_eq!(frame.header.ty, FrameType::Error, "{name}");
                assert_eq!(body["code"], "invalid_params", "{name}");
                "error"
            }
            Expect::Refused(code, class) => {
                assert_eq!(frame.header.ty, FrameType::Response, "{name}");
                assert_eq!(body["result"]["error"]["code"], code, "{name}: {body}");
                assert_eq!(body["result"]["error"]["class"], class, "{name}: {body}");
                "response"
            }
            Expect::Ok => {
                assert_eq!(frame.header.ty, FrameType::Response, "{name}");
                assert!(body["result"].get("error").is_none(), "{name}: {body}");
                "response"
            }
        };
        self.cases.push(
            json!({"name":name,"method":method,"route":route,"at_ms":self.now,
            "params":params,"frame":kind,"body":body}),
        );
        body["result"].clone()
    }

    async fn desktop(
        &mut self,
        vault: &Rig,
        name: &str,
        method: &str,
        params: Value,
        expect: Expect,
    ) -> Value {
        let frame = wait_for_signal(vault.request(method, params.clone())).await;
        self.record(name, method, DESKTOP_ROUTE, params, frame, expect)
    }

    async fn phone(
        &mut self,
        rig: &Rig,
        name: &str,
        params: Value,
        build: Option<&str>,
        lookup: Option<Value>,
        expect: Expect,
    ) -> Value {
        let answer = secret_phone::serve_with_lookup(
            Arc::clone(&rig.store),
            PHONE,
            build,
            APPROVE,
            &params,
            tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE,
            std::future::ready(lookup),
        )
        .await;
        let header = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            12,
            1,
            1,
            vec![],
        )
        .unwrap()
        .header;
        let (writer, mut frames) = mpsc::channel(1);
        send_phone_answer(&writer, header, answer).await.unwrap();
        let frame = frames.recv().await.unwrap();
        let route = format!("fed-phone:{PHONE} ({})", build.unwrap_or("no build"));
        self.record(name, APPROVE, &route, params, frame, expect)
    }

    /// An approval from the paired production phone.
    async fn approve(&mut self, rig: &Rig, name: &str, params: Value, expect: Expect) -> Value {
        self.phone(
            rig,
            name,
            params,
            Some("production"),
            Some(paired()),
            expect,
        )
        .await
    }

    /// An approval that later cases depend on, but that the published set does not hold.
    async fn approve_unrecorded(&mut self, rig: &Rig, required: &Value) {
        let params = phone_params(envelope(required, PHONE, NOW), &signer());
        let reply = self.approve(rig, "unrecorded", params, Expect::Ok).await;
        assert_eq!(reply["state"], "approved");
        self.cases.pop();
    }

    /// Copy a published entry of `list` ("cases" or "statements") that no route can produce.
    fn retired(&mut self, list: &str, name: &str) -> Value {
        let published: Value = serde_json::from_slice(include_bytes!(
            "../../credentials-module/tests/vectors/vault-access-approval-vectors-v1/cases.json"
        ))
        .unwrap();
        let entry = published[list]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not published"))
            .clone();
        self.retired.push(entry.clone());
        entry
    }

    fn retired_case(&mut self, name: &str) {
        let case = self.retired("cases", name);
        self.cases.push(case);
    }

    /// A statement the vault still mints, published with an envelope it no longer accepts.
    fn statement_with_retired_envelope(&mut self, name: &str, required: &Value) {
        self.statement(name, required, None);
        let minted = self.statements.pop().unwrap();
        let published = self.retired("statements", name);
        for (member, value) in minted.as_object().unwrap() {
            assert_eq!(&published[member], value, "{name}: {member}");
        }
        self.statements.push(published);
    }

    /// Record a statement and, when given, the envelope approving it.
    fn statement(&mut self, name: &str, required: &Value, approval: Option<&Value>) {
        let encoded = required["statement_b64url"].as_str().unwrap();
        let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        // The vault's statement is already canonical: re-serializing it changes nothing.
        assert_eq!(
            canonical(serde_json::from_slice(&bytes).unwrap()),
            bytes,
            "{name}"
        );
        let mut entry = json!({"name":name,"statement_utf8":std::str::from_utf8(&bytes).unwrap(),
            "statement_b64url":encoded,"statement_sha256":sha256_hex(&bytes)});
        if let Some(params) = approval {
            let envelope = URL_SAFE_NO_PAD
                .decode(params["envelope_b64url"].as_str().unwrap())
                .unwrap();
            entry["envelope_utf8"] = json!(std::str::from_utf8(&envelope).unwrap());
            entry["envelope_b64url"] = params["envelope_b64url"].clone();
            entry["envelope_sha256"] = json!(sha256_hex(&envelope));
            if let Some(signature) = params.get("signature_b64url") {
                entry["signature_der_b64url"] = signature.clone();
            }
        }
        self.statements.push(entry);
    }

    fn outgoing(&mut self, name: &str, method: &str, params: Value) {
        self.outgoing
            .push(json!({"name":name,"method":method,"params":params}));
    }

    fn fixture(&mut self, name: &str, method: &str, description: &str, reply: Value) {
        self.fixtures.push(json!({"name":name,"method":method,
            "description":description,"reply":reply}));
    }
}

fn request(label: &str, op: &Value) -> Value {
    json!({"request_key":key(label),"op":op})
}

/// `operator.request` replies on a vault that can approve, recording the cards they file.
async fn request_cases(s: &mut Samples, v: &Vault) -> HashMap<&'static str, Value> {
    let rig = &v.rig;
    let mut cards = HashMap::new();
    let refused = |code| Expect::Refused(code, "permanent");

    let grant = grant_op(
        "reserved",
        "sample-module",
        "exact",
        "apikey:openai",
        "read",
    );
    let params = request("grant-read", &grant);
    let reply = s
        .desktop(
            rig,
            "request_grant_approval_required",
            REQUEST,
            params.clone(),
            Expect::Ok,
        )
        .await;
    let required = reply["approval_required"].clone();
    let filed = v.sent(FILINGS);
    s.outgoing("consent_request_grant", FILINGS, filed[0].clone());
    let resend = s
        .desktop(rig, "request_identical_resend", REQUEST, params, Expect::Ok)
        .await;
    assert_eq!(resend, reply);
    cards.insert("grant", required);
    let other = grant_op(
        "reserved",
        "sample-module",
        "exact",
        "apikey:google",
        "read",
    );
    s.desktop(
        rig,
        "request_key_reused",
        REQUEST,
        json!({"request_key":key("grant-read"),"op":other}),
        refused("request_key_reused"),
    )
    .await;
    s.desktop(
        rig,
        "request_access_request_pending",
        REQUEST,
        request("grant-read-again", &grant),
        refused("access_request_pending"),
    )
    .await;
    let mut sign = grant.clone();
    sign["operation"] = json!("sign");
    s.desktop(
        rig,
        "request_op_not_requestable_sign_grant",
        REQUEST,
        request("sign-grant", &sign),
        refused("op_not_requestable"),
    )
    .await;
    let keep = pending(rig, "keep", "sample-keep", None, None, NOW - MINUTE);
    let mut keep_grants = enroll_op(&keep, "sample-keep");
    keep_grants["keep_grants"] = json!(true);
    s.desktop(
        rig,
        "request_op_not_requestable_keep_grants",
        REQUEST,
        request("keep-grants", &keep_grants),
        refused("op_not_requestable"),
    )
    .await;
    s.desktop(
        rig,
        "request_principal_not_enrolled",
        REQUEST,
        request(
            "not-enrolled",
            &grant_op(
                "enrolled",
                "sample-not-enrolled",
                "exact",
                "apikey:openai",
                "read",
            ),
        ),
        refused("principal_not_enrolled"),
    )
    .await;
    enrolled(rig, "sample-taken", NOW - HOUR, None);
    let taken = pending(
        rig,
        "taken",
        "sample-taken-proposal",
        None,
        None,
        NOW - MINUTE,
    );
    s.desktop(
        rig,
        "request_enrollment_name_in_use",
        REQUEST,
        request("name-in-use", &enroll_op(&taken, "sample-taken")),
        refused("enrollment_name_in_use"),
    )
    .await;

    // A zero-grant enrollment card: the op does not ask for the proposed grants.
    let zero = pending(
        rig,
        "zero",
        "sample-zero",
        None,
        Some(&[requested(
            RequestedGrantSelector::Exact("apikey:openai".into()),
            GrantOperation::Read,
        )]),
        NOW - MINUTE,
    );
    let reply = s
        .desktop(
            rig,
            "request_enroll_zero_grants",
            REQUEST,
            request("enroll-zero", &enroll_op(&zero, "sample-zero")),
            Expect::Ok,
        )
        .await;
    cards.insert("zero", reply["approval_required"].clone());

    // A card at the 4-grant limit, with a display name the vault trims.
    let four = [
        requested(
            RequestedGrantSelector::Exact("apikey:openai".into()),
            GrantOperation::Read,
        ),
        requested(
            RequestedGrantSelector::Exact("apikey:anthropic".into()),
            GrantOperation::List,
        ),
        requested(
            RequestedGrantSelector::Category("llm-provider".into()),
            GrantOperation::Read,
        ),
        requested(
            RequestedGrantSelector::Category("web-search".into()),
            GrantOperation::List,
        ),
    ];
    let four_id = pending(
        rig,
        "four",
        "sample-four",
        Some("Proposed Label"),
        Some(&four),
        NOW - MINUTE,
    );
    let mut four_op = enroll_op(&four_id, "sample-four-grants");
    four_op["grant_requested"] = json!(true);
    four_op["display_name"] = json!("  Four Grants Plugin  ");
    let reply = s
        .desktop(
            rig,
            "request_enroll_four_grants",
            REQUEST,
            request("enroll-four", &four_op),
            Expect::Ok,
        )
        .await;
    cards.insert("four", reply["approval_required"].clone());

    // Store-valid strings the desktop must draw as they are.
    let unusual = grant_op(
        "reserved",
        "módulo.ñ/β:1 (test)",
        "exact",
        "apikey:café-☕/über.prod",
        "list",
    );
    let reply = s
        .desktop(
            rig,
            "request_grant_unusual_strings",
            REQUEST,
            request("unusual-strings", &unusual),
            Expect::Ok,
        )
        .await;
    cards.insert("unusual", reply["approval_required"].clone());

    // Already-live grants answer at once, with no card.
    rig.store
        .create_read_grant_audited(
            "reserved",
            "sample-module",
            SelectorKind::Exact,
            "apikey:existing",
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    s.desktop(
        rig,
        "request_already_granted",
        REQUEST,
        request(
            "already-granted",
            &grant_op(
                "reserved",
                "sample-module",
                "exact",
                "apikey:existing",
                "read",
            ),
        ),
        Expect::Ok,
    )
    .await;
    rig.store
        .create_read_grant_audited(
            "reserved",
            "agent",
            SelectorKind::Category,
            "llm-provider",
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let declared = DeclaredGrantSet::from_grants_json(
        "agent",
        r#"[{"selector_kind":"category","selector":"llm-provider","operation":"read"}]"#,
    )
    .unwrap();
    rig.store
        .record_declared_grants_seen("agent", Some("digest"), None, None, &declared, 0)
        .unwrap();
    let reply = s
        .desktop(
            rig,
            "request_already_granted_declared",
            REQUEST,
            request(
                "already-declared",
                &grant_op("reserved", "agent", "category", "llm-provider", "read"),
            ),
            Expect::Ok,
        )
        .await;
    assert_eq!(reply["declared_covers"], true);

    let id = cards["grant"]["request_id"].clone();
    s.desktop(
        rig,
        "status_pending",
        STATUS,
        json!({"request_id":id}),
        Expect::Ok,
    )
    .await;
    s.desktop(
        rig,
        "status_unknown",
        STATUS,
        json!({"request_id":sample_id("unknown")}),
        refused("not_found"),
    )
    .await;
    cards
}

/// `access.approve` on the phone route.
async fn approval_cases(s: &mut Samples, v: &Vault, cards: &HashMap<&'static str, Value>) {
    let rig = &v.rig;
    let invalid = Expect::Refused("approval_invalid", "permanent");
    let key = signer();
    let required = &cards["grant"];
    let allow = envelope(required, PHONE, NOW);
    let valid = phone_params(allow.clone(), &key);

    for (name, build) in [
        ("approve_phone_simulator_build", Some("simulator")),
        ("approve_phone_development_build", Some("development")),
    ] {
        s.phone(
            rig,
            name,
            valid.clone(),
            build,
            Some(paired()),
            Expect::Refused("phone_not_attested", "permanent"),
        )
        .await;
    }
    s.phone(
        rig,
        "approve_phone_missing_signature",
        json!({"envelope_b64url":valid["envelope_b64url"]}),
        Some("production"),
        Some(paired()),
        Expect::InvalidParams,
    )
    .await;
    s.phone(
        rig,
        "approve_phone_pairing_unavailable",
        valid.clone(),
        Some("production"),
        None,
        Expect::Refused("pairing_unavailable", "transient"),
    )
    .await;
    s.phone(
        rig,
        "approve_phone_not_registered",
        valid.clone(),
        Some("production"),
        Some(json!({"devices":[]})),
        Expect::Refused("phone_not_registered", "permanent"),
    )
    .await;
    let other_key = SigningKey::from_slice(&[8; 32]).unwrap();
    s.approve(
        rig,
        "approve_wrong_signature",
        phone_params(allow.clone(), &other_key),
        invalid,
    )
    .await;
    let request_id = required["request_id"].as_str().unwrap();
    for (name, member, value) in [
        (
            "approve_wrong_tag",
            "v",
            json!("ck-broker-action-envelope/v1"),
        ),
        ("approve_decision_not_allow", "decision", json!("decline")),
        (
            "approve_statement_mismatch",
            "statement_sha256",
            json!(sha256_hex(b"another statement")),
        ),
        (
            "approve_stale_issue_time",
            "issued_at_ms",
            json!(NOW - 120_001),
        ),
        (
            "approve_future_issue_time",
            "issued_at_ms",
            json!(NOW + 120_001),
        ),
        (
            "approve_wrong_fingerprint",
            "device_fingerprint",
            json!("22222222222222222222222222222222"),
        ),
        (
            "approve_ulid_request_id",
            "request_id",
            json!("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
        ),
        (
            "approve_uppercase_request_id",
            "request_id",
            json!(request_id.to_ascii_uppercase()),
        ),
        (
            "approve_unknown_request",
            "request_id",
            json!(sample_id("unknown")),
        ),
    ] {
        s.approve(
            rig,
            name,
            phone_params(changed(allow.clone(), member, value), &key),
            invalid,
        )
        .await;
    }

    let approved = s
        .approve(rig, "approve_phone_allow", valid.clone(), Expect::Ok)
        .await;
    assert_eq!(approved["state"], "approved");
    assert_eq!(approved["result"], json!({"grant_created":true}));
    s.statement("grant_with_computer", required, Some(&valid));
    let resend = s
        .approve(
            rig,
            "approve_phone_identical_resend",
            valid.clone(),
            Expect::Ok,
        )
        .await;
    assert_eq!(resend, approved);
    s.approve(
        rig,
        "approve_already_decided",
        phone_params(changed(allow, "issued_at_ms", json!(NOW + 1)), &key),
        Expect::Refused("already_decided", "permanent"),
    )
    .await;
    s.desktop(
        rig,
        "status_approved",
        STATUS,
        json!({"request_id":request_id}),
        Expect::Ok,
    )
    .await;

    for (card, name) in [
        ("zero", "approve_enroll_zero_grants"),
        ("four", "approve_enroll_four_grants"),
    ] {
        let params = phone_params(envelope(&cards[card], PHONE, NOW), &key);
        let approved = s.approve(rig, name, params.clone(), Expect::Ok).await;
        // The new consumer's enrollment id is random and in no signed byte: only that
        // value is replaced in the sample.
        let enrollment_id = approved["result"]["enrollment_id"].as_str().unwrap();
        assert!(
            enrollment_id.len() == 64
                && enrollment_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        s.cases.last_mut().unwrap()["body"]["result"]["result"]["enrollment_id"] =
            json!("0".repeat(64));
        s.statement(
            &format!("enroll_{card}_grants"),
            &cards[card],
            Some(&params),
        );
    }

    let unusual = &cards["unusual"];
    for name in [
        "approve_development_card_ref",
        "approve_development_phone_fingerprint",
        "approve_development_route",
    ] {
        s.retired_case(name);
    }
    s.approve_unrecorded(rig, unusual).await;
    s.statement_with_retired_envelope("grant_unusual_strings", unusual);

    s.at(NOW + 10 * MINUTE);
    let resend = s
        .approve(
            rig,
            "approve_phone_identical_resend_after_window",
            valid,
            Expect::Ok,
        )
        .await;
    assert_eq!(resend, approved);
    s.retired_case("approve_development_identical_resend_after_window");
    s.at(NOW);
}

/// Decisions that fail because the vault changed between request and approval.
async fn failed_decision_cases(s: &mut Samples, v: &Vault) {
    let rig = &v.rig;
    let key = signer();
    let one = [requested(
        RequestedGrantSelector::Exact("apikey:openai".into()),
        GrantOperation::Read,
    )];

    let changed_id = pending(
        rig,
        "changed",
        "sample-changed",
        None,
        Some(&one),
        NOW - MINUTE,
    );
    let mut op = enroll_op(&changed_id, "sample-changed");
    op["grant_requested"] = json!(true);
    let required = s
        .desktop(
            rig,
            "request_enroll_requested_grant",
            REQUEST,
            request("statement-changed", &op),
            Expect::Ok,
        )
        .await["approval_required"]
        .clone();
    let other = serde_json::to_string(&[requested(
        RequestedGrantSelector::Exact("apikey:anthropic".into()),
        GrantOperation::Read,
    )])
    .unwrap();
    rig.db()
        .execute(
            "UPDATE pending_enrollments SET requested_grants_json = ?1 WHERE request_id = ?2",
            rusqlite::params![other, changed_id],
        )
        .unwrap();
    s.approve(
        rig,
        "approve_failed_statement_changed",
        phone_params(envelope(&required, PHONE, NOW), &key),
        Expect::Refused("statement_changed", "permanent"),
    )
    .await;
    s.desktop(
        rig,
        "status_failed",
        STATUS,
        json!({"request_id":required["request_id"]}),
        Expect::Ok,
    )
    .await;

    let late = pending(
        rig,
        "late-taken",
        "sample-late-proposal",
        None,
        None,
        NOW - MINUTE,
    );
    let required = s
        .desktop(
            rig,
            "request_enroll_name_taken_later",
            REQUEST,
            request("late-taken", &enroll_op(&late, "sample-late")),
            Expect::Ok,
        )
        .await["approval_required"]
        .clone();
    enrolled(rig, "sample-late", NOW - HOUR, None);
    let params = phone_params(envelope(&required, PHONE, NOW), &key);
    let taken = Expect::Refused("enrollment_name_in_use", "permanent");
    s.approve(rig, "approve_failed_name_in_use", params.clone(), taken)
        .await;
    s.approve(rig, "approve_failed_identical_resend", params, taken)
        .await;

    let has_grants = pending(
        rig,
        "has-grants",
        "sample-has-grants",
        None,
        None,
        NOW - MINUTE,
    );
    let required = s
        .desktop(
            rig,
            "request_enroll_name_given_grants_later",
            REQUEST,
            request("has-grants", &enroll_op(&has_grants, "sample-has-grants")),
            Expect::Ok,
        )
        .await["approval_required"]
        .clone();
    rig.store
        .create_read_grant_audited(
            "enrolled",
            "sample-has-grants",
            SelectorKind::Exact,
            "apikey:openai",
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    s.approve(
        rig,
        "approve_failed_name_has_grants",
        phone_params(envelope(&required, PHONE, NOW), &key),
        Expect::Refused("enrollment_name_has_grants", "permanent"),
    )
    .await;

    enrolled(rig, "sample-revoked", NOW - HOUR, None);
    let required = s
        .desktop(
            rig,
            "request_grant_to_enrolled_plugin",
            REQUEST,
            request(
                "revoked",
                &grant_op(
                    "enrolled",
                    "sample-revoked",
                    "exact",
                    "apikey:openai",
                    "read",
                ),
            ),
            Expect::Ok,
        )
        .await["approval_required"]
        .clone();
    rig.store
        .revoke_enrollment("sample-revoked", "fixture")
        .unwrap();
    s.approve(
        rig,
        "approve_failed_principal_not_enrolled",
        phone_params(envelope(&required, PHONE, NOW), &key),
        Expect::Refused("principal_not_enrolled", "permanent"),
    )
    .await;

    // The apply itself refuses after the request was marked approved: the savepoint
    // rolls back and the request ends failed.
    let apply = pending(rig, "apply", "sample-apply", None, None, NOW - MINUTE);
    let required = s
        .desktop(
            rig,
            "request_enroll_refused_at_apply",
            REQUEST,
            request("refused-at-apply", &enroll_op(&apply, "sample-apply")),
            Expect::Ok,
        )
        .await["approval_required"]
        .clone();
    rig.db()
        .execute_batch(&format!(
            "CREATE TRIGGER sample_refuse_apply AFTER UPDATE OF state ON access_requests
             WHEN NEW.state = 'approved' AND NEW.enrollment_request_id = '{apply}' BEGIN
                UPDATE pending_enrollments SET state = 'denied' WHERE request_id = NEW.enrollment_request_id;
             END;"
        ))
        .unwrap();
    s.approve(
        rig,
        "approve_failed_at_apply",
        phone_params(envelope(&required, PHONE, NOW), &key),
        Expect::Refused("not_found", "permanent"),
    )
    .await;
    rig.db()
        .execute_batch("DROP TRIGGER sample_refuse_apply")
        .unwrap();
}

fn withdraw_owed(rig: &Rig) -> i64 {
    rig.db()
        .query_row(
            "SELECT count(*) FROM access_requests WHERE card_state = 'withdraw_owed'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// A decline read from a two-page `consent.answers` feed, the withdrawals of ended
/// requests' cards, and the Cingulate replies the stand-in serves for them.
async fn feed_cases(s: &mut Samples, v: &Vault, cards: &HashMap<&'static str, Value>) {
    let rig = &v.rig;
    let declined = grant_op(
        "reserved",
        "sample-module",
        "category",
        "web-search",
        "list",
    );
    let required = s
        .desktop(
            rig,
            "request_grant_declined_later",
            REQUEST,
            request("declined", &declined),
            Expect::Ok,
        )
        .await["approval_required"]
        .clone();
    let decline_id = required["request_id"].as_str().unwrap().to_owned();
    let allow_statement = cards["grant"]["statement_b64url"].as_str().unwrap();
    let decline_statement = required["statement_b64url"].as_str().unwrap();
    let (allow_card, decline_card) = {
        let filed = v.cards.lock().unwrap();
        (
            filed[allow_statement].clone(),
            filed[decline_statement].clone(),
        )
    };
    let allow_record = requester_record(&allow_card, allow_statement, "answered", Some("allow"));
    let decline_record = requester_record(
        &decline_card,
        decline_statement,
        "answered",
        Some("decline"),
    );
    let tombstone =
        json!({"elicitation_id":"el-retired-1","state":"expired","settled_at":NOW - 25 * HOUR});
    let partial = json!({"records":[allow_record],"cursor":3,"continuation":3});
    let last = json!({"records":[decline_record, tombstone],"cursor":7});
    let pages = [
        partial.clone(),
        last.clone(),
        json!({"records":[],"cursor":7}),
    ];
    v.answer(
        ANSWERS,
        Reply::Handler(Responder(Arc::new(move |params: Value| {
            let page = match params["since"].as_i64() {
                Some(0) => pages[0].clone(),
                Some(3) => pages[1].clone(),
                _ => pages[2].clone(),
            };
            Box::pin(async move { Reply::Ok(page) })
        }))),
    );
    let filed = Arc::clone(&v.cards);
    v.answer(
        WITHDRAW,
        Reply::Handler(Responder(Arc::new(move |params: Value| {
            let id = params["elicitation_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let statement = filed
                .lock()
                .unwrap()
                .iter()
                .find(|(_, card)| **card == id)
                .map(|(statement, _)| statement.clone())
                .unwrap_or_default();
            let record = requester_record(&id, &statement, "withdrawn", None);
            Box::pin(async move { Reply::Ok(record) })
        }))),
    );
    // Record a single pass. Waiting for the pass lets its SQLite calls and socket
    // replies finish without a concurrent loop opening database connections to probe progress.
    let client = v.client();
    access_cingulate::run_pass(
        &access_cingulate::Cingulate::new(&client),
        &rig.store,
        rig.routes.phone_requests(),
        &mut Some(0),
    )
    .await;
    assert_eq!(v.state(&decline_id), ("refused".into(), "closed".into()));
    assert_eq!(withdraw_owed(rig), 0);

    let answers = v.sent(ANSWERS);
    assert_eq!(answers[..2], [json!({"since":0}), json!({"since":3})]);
    s.outgoing("consent_answers_first_poll", ANSWERS, answers[0].clone());
    s.outgoing("consent_answers_continuation", ANSWERS, answers[1].clone());
    let acks = v.sent(ACK);
    let last_ack = acks
        .iter()
        .position(|ack| ack == &json!({"cursor":7}))
        .expect("feed did not acknowledge cursor 7");
    for (index, ack) in acks[..=last_ack].iter().enumerate() {
        s.outgoing(&format!("consent_ack_{}", index + 1), ACK, ack.clone());
    }
    // The allow record closed its own card, so the other ended requests' cards are
    // the ones withdrawn.
    let withdrawals = v.sent(WITHDRAW);
    assert!(!withdrawals.contains(&json!({"elicitation_id":allow_card})));
    let withdrawn = withdrawals[0]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let withdrawn_statement = v
        .cards
        .lock()
        .unwrap()
        .iter()
        .find(|(_, card)| **card == withdrawn)
        .map(|(statement, _)| statement.clone())
        .unwrap();
    s.outgoing("consent_withdraw", WITHDRAW, withdrawals[0].clone());

    s.fixture(
        "filing_reply",
        FILINGS,
        "consent.request success: the card id, the same for byte-identical statement bytes while that card is pending",
        json!({"elicitation_id":allow_card}),
    );
    s.fixture(
        "allow_record",
        ANSWERS,
        "An answered allow record. The vault changes nothing for it; only access.approve approves.",
        partial["records"][0].clone(),
    );
    s.fixture(
        "decline_record",
        ANSWERS,
        "An answered decline record: answered_choice_id is the decline value the vault reads",
        last["records"][0].clone(),
    );
    s.fixture(
        "tombstone",
        ANSWERS,
        "An unacknowledged row 24 hours after settlement: no body, matched by elicitation_id or skipped",
        last["records"][1].clone(),
    );
    s.fixture(
        "withdraw_result",
        WITHDRAW,
        "consent.withdraw success for a pending card: the card's record, now withdrawn",
        requester_record(&withdrawn, &withdrawn_statement, "withdrawn", None),
    );
    s.fixture(
        "answers_partial_page",
        ANSWERS,
        "The first page of a two-page feed: continuation equals cursor, the last returned row's position",
        partial,
    );
    s.fixture(
        "answers_final_page",
        ANSWERS,
        "The second and final page: no continuation, cursor is the global high-water position",
        last,
    );
    s.fixture(
        "ack_result",
        ACK,
        "consent.ack success, cumulative for this owner through the cursor",
        json!({"ok":true}),
    );

    s.desktop(
        rig,
        "status_refused",
        STATUS,
        json!({"request_id":decline_id}),
        Expect::Ok,
    )
    .await;
    s.approve(
        rig,
        "approve_after_decline",
        phone_params(envelope(&required, PHONE, NOW), &signer()),
        Expect::Refused("already_decided", "permanent"),
    )
    .await;
}

/// The enrollment hold window and the request's one-hour lifetime.
async fn timing_cases(s: &mut Samples, v: &Vault) {
    let rig = &v.rig;
    // Earlier cards have kept the plugin's request open until its last minute.
    let asked = NOW + MINUTE - credentials_core::enrollment::ENROLLMENT_CARD_LIMIT_MS;
    let held = pending(rig, "held", "sample-held", None, None, asked);
    rig.db()
        .execute(
            "UPDATE pending_enrollments SET expires_at_ms = ?1 WHERE request_id = ?2",
            rusqlite::params![NOW + HOUR, held],
        )
        .unwrap();
    let op = enroll_op(&held, "sample-held");
    s.desktop(
        rig,
        "request_enroll_holds_enrollment_open",
        REQUEST,
        request("held-first", &op),
        Expect::Ok,
    )
    .await;
    s.at(NOW + 2 * MINUTE);
    s.desktop(
        rig,
        "request_enrollment_hold_exhausted",
        REQUEST,
        request("held-second", &op),
        Expect::Refused("enrollment_hold_exhausted", "permanent"),
    )
    .await;

    s.at(NOW);
    let required = s
        .desktop(
            rig,
            "request_grant_left_unanswered",
            REQUEST,
            request(
                "unanswered",
                &grant_op(
                    "reserved",
                    "sample-module",
                    "exact",
                    "apikey:expiring",
                    "read",
                ),
            ),
            Expect::Ok,
        )
        .await["approval_required"]
        .clone();
    s.at(NOW + 59 * MINUTE);
    s.approve(
        rig,
        "approve_issued_at_expiry",
        phone_params(envelope(&required, PHONE, NOW + HOUR), &signer()),
        Expect::Refused("approval_invalid", "permanent"),
    )
    .await;
    s.at(NOW + 61 * MINUTE);
    s.approve(
        rig,
        "approve_expired",
        phone_params(envelope(&required, PHONE, NOW + 61 * MINUTE), &signer()),
        Expect::Refused("expired", "permanent"),
    )
    .await;
    s.desktop(
        rig,
        "status_expired",
        STATUS,
        json!({"request_id":required["request_id"]}),
        Expect::Ok,
    )
    .await;
    s.at(NOW);
}

async fn grant_created_before_approval(s: &mut Samples, v: &Vault) {
    let rig = &v.rig;
    let op = grant_op(
        "reserved",
        "sample-module",
        "exact",
        "apikey:late-grant",
        "read",
    );
    let filed = s
        .desktop(
            rig,
            "request_grant_created_before_approval",
            REQUEST,
            request("grant-created-before-approval", &op),
            Expect::Ok,
        )
        .await;
    let required = &filed["approval_required"];

    let params = wait_for_signal(rig.signed_admin_params(&op)).await;
    let created = wait_for_signal(rig.request(OP_ADMIN_OP, params)).await;
    assert_eq!(created.header.ty, FrameType::Response);
    let created: Value = serde_json::from_slice(&created.body).unwrap();
    assert_eq!(created["result"], json!({"grant_created":true}));

    let approved = s
        .approve(
            rig,
            "approve_grant_already_granted_at_apply",
            phone_params(envelope(required, PHONE, NOW), &signer()),
            Expect::Ok,
        )
        .await;
    assert_eq!(
        approved,
        json!({"state":"approved","request_id":required["request_id"],
            "result":{"grant_created":false,"already_granted":true}})
    );
}

/// A vault with no recorded member id: the statement carries no `computer`.
async fn no_computer_cases(s: &mut Samples) {
    let v = Vault::new("nomember").await;
    enable_desktop_confirm(&v.rig);
    let required = s
        .desktop(
            &v.rig,
            "request_grant_without_computer",
            REQUEST,
            request(
                "no-computer",
                &grant_op(
                    "reserved",
                    "sample-module",
                    "exact",
                    "apikey:openai",
                    "read",
                ),
            ),
            Expect::Ok,
        )
        .await["approval_required"]
        .clone();
    s.retired_case("approve_development_without_computer");
    register_phone(&v.rig);
    s.approve_unrecorded(&v.rig, &required).await;
    assert_eq!(v.rig.store.terminal_history_end().unwrap(), 0);
    s.statement_with_retired_envelope("grant_without_computer", &required);
}

async fn desktop_rig() -> Rig {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    rig
}

/// Requests and approvals on a vault that is not the secrets home.
async fn role_cases(s: &mut Samples) {
    let rig = desktop_rig().await;
    enable_desktop_confirm(&rig);
    register_phone(&rig);
    set_member(&rig, "fed-computer:33333333333333333333333333333333");
    rig.store
        .set_secret_home_audited(Some(HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    let op = grant_op(
        "reserved",
        "sample-module",
        "exact",
        "apikey:openai",
        "read",
    );
    // The role refusal precedes every envelope check, so any well-formed envelope shows it.
    let required = json!({"request_id":sample_id("elsewhere"),
        "statement_b64url":URL_SAFE_NO_PAD.encode(b"{}"),"expires_at_ms":NOW + HOUR});
    for (code, label) in [
        ("secret_home_elsewhere", "secret-home-elsewhere"),
        ("remote_setup_incomplete", "remote-setup-incomplete"),
    ] {
        if code == "remote_setup_incomplete" {
            // This computer records the home's member id as its own: the remote
            // setup is unfinished.
            set_member(&rig, HOME);
        }
        let refused = Expect::Refused(code, "permanent");
        s.desktop(
            &rig,
            &format!("request_{code}"),
            REQUEST,
            request(label, &op),
            refused,
        )
        .await;
        s.approve(
            &rig,
            &format!("approve_{code}"),
            phone_params(envelope(&required, PHONE, NOW), &signer()),
            refused,
        )
        .await;
        s.retired_case(&format!("approve_development_{code}"));
    }
}

/// No approver, no reachable Cingulate, and the live-request cap.
async fn limit_cases(s: &mut Samples) {
    let rig = desktop_rig().await;
    let op = |n: usize| {
        grant_op(
            "reserved",
            "sample-module",
            "exact",
            &format!("apikey:limit-{n:02}"),
            "read",
        )
    };
    s.desktop(
        &rig,
        "request_no_approver",
        REQUEST,
        request("no-approver", &op(1)),
        Expect::Refused("no_approver", "transient"),
    )
    .await;
    enable_desktop_confirm(&rig);
    // This vault has no outbound client, so every card filing fails; the request
    // stays stored.
    s.desktop(
        &rig,
        "request_card_unavailable",
        REQUEST,
        request("limit-01", &op(1)),
        Expect::Refused("card_unavailable", "transient"),
    )
    .await;
    for n in 2..=16 {
        let reply = rig
            .request(REQUEST, request(&format!("limit-{n:02}"), &op(n)))
            .await;
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["result"]["error"]["code"], "card_unavailable", "{n}");
    }
    s.desktop(
        &rig,
        "request_too_many_pending",
        REQUEST,
        request("limit-17", &op(17)),
        Expect::Refused("too_many_pending", "transient"),
    )
    .await;
}

/// The plugins list: pending enrollments, one with a live request whose card is
/// open, and enrolled plugins with and without a last use.
async fn plugins_cases(s: &mut Samples) {
    let v = Vault::new("plugins").await;
    let rig = &v.rig;
    enable_desktop_confirm(rig);
    let grants = [
        requested(
            RequestedGrantSelector::Exact("apikey:openweathermap".into()),
            GrantOperation::Read,
        ),
        requested(
            RequestedGrantSelector::Category("web-search".into()),
            GrantOperation::List,
        ),
    ];
    let weather = pending(
        rig,
        "weather",
        "sample-weather",
        Some("Weather Notes"),
        Some(&grants),
        NOW - 2 * MINUTE,
    );
    let mut op = enroll_op(&weather, "sample-weather");
    op["grant_requested"] = json!(true);
    s.desktop(
        rig,
        "request_enroll_listed_plugin",
        REQUEST,
        request("plugins-weather", &op),
        Expect::Ok,
    )
    .await;
    pending(rig, "calendar", "sample-calendar", None, None, NOW - MINUTE);
    enrolled(rig, "sample-mail", NOW - 2 * HOUR, Some(NOW - 5 * MINUTE));
    enrolled(rig, "sample-notes", NOW - HOUR, None);
    s.desktop(
        rig,
        "plugins_list",
        "enrollment.list",
        json!({}),
        Expect::Ok,
    )
    .await;
}

/// The sign-in catalog and starting a sign-in again by login id alone.
async fn login_cases(s: &mut Samples) -> Value {
    let rig = desktop_rig().await;
    s.desktop(
        &rig,
        "login_providers",
        "login.providers",
        json!({}),
        Expect::Ok,
    )
    .await;
    let historical = &mut s.cases.last_mut().unwrap()["body"]["result"];
    // Both published catalog samples predate hosted Model Context Protocol (MCP)
    // sign-in, the App Store Connect token key, Voyage AI, and later provider catalog
    // additions including PagerDuty and GitHub. Live catalog and login tests pin newer rows.
    historical["providers"]
        .as_array_mut()
        .unwrap()
        .retain(|row| {
            !matches!(
                row["id"].as_str(),
                Some(
                    "apikey:voyage"
                        | "apikey:pagerduty"
                        | "apikey:github"
                        | "apikey:abliteratedllm"
                        | "apikey:adaption"
                        | "apikey:adzuki"
                        | "apikey:aigrow"
                        | "apikey:aipg"
                        | "apikey:aistupidlevel"
                        | "apikey:anonrouter"
                        | "apikey:apiko"
                        | "apikey:augure"
                        | "apikey:autarcho"
                        | "apikey:bumo"
                        | "apikey:cheapaimodel"
                        | "apikey:cheapest-token"
                        | "apikey:cheapllm"
                        | "apikey:cloudcode"
                        | "apikey:concentrate"
                        | "apikey:confidential-ai"
                        | "apikey:decisionmodels"
                        | "apikey:dothoosh"
                        | "apikey:doubleword"
                        | "apikey:entrim"
                        | "apikey:ezkielyna"
                        | "apikey:fiftyx"
                        | "apikey:fortytwo"
                        | "apikey:frequency"
                        | "apikey:gisoo"
                        | "apikey:graphn"
                        | "apikey:hostinger-router"
                        | "apikey:huawei-maas"
                        | "apikey:hubris"
                        | "apikey:inferall"
                        | "apikey:inference-coop"
                        | "apikey:inferenceapis"
                        | "apikey:inferris"
                        | "apikey:infersia"
                        | "apikey:isoquant"
                        | "apikey:joingonka"
                        | "apikey:jzstoken"
                        | "apikey:keln"
                        | "apikey:kitani"
                        | "apikey:klavo"
                        | "apikey:klingai"
                        | "apikey:korouter"
                        | "apikey:kunavo"
                        | "apikey:lithosai"
                        | "apikey:logits"
                        | "apikey:lyceum"
                        | "apikey:mallard"
                        | "apikey:meragpt"
                        | "apikey:moneo"
                        | "apikey:nodecode"
                        | "apikey:nokeep"
                        | "apikey:oathbreaker"
                        | "apikey:obscurify"
                        | "apikey:outerlabs"
                        | "apikey:paraloncloud"
                        | "apikey:phala"
                        | "apikey:phase"
                        | "apikey:powerspring"
                        | "apikey:primalabs"
                        | "apikey:proxystacks"
                        | "apikey:rayline"
                        | "apikey:refuseless"
                        | "apikey:ruapi"
                        | "apikey:runcrate"
                        | "apikey:sagg"
                        | "apikey:sandbase"
                        | "apikey:sokkan"
                        | "apikey:sparrowcodes"
                        | "apikey:steadyrouter"
                        | "apikey:stepping-stone"
                        | "apikey:superbot-gg"
                        | "apikey:synthorai"
                        | "apikey:teamorouter"
                        | "apikey:therouter"
                        | "apikey:toapis"
                        | "apikey:tokenify"
                        | "apikey:tokenlab"
                        | "apikey:tokenwatt"
                        | "apikey:trustedtokens"
                        | "apikey:turion"
                        | "apikey:uncensuredai"
                        | "apikey:unrestricted"
                        | "apikey:uplinkswitch"
                        | "apikey:verda"
                        | "apikey:watt"
                        | "apikey:xxapi"
                        | "apikey:zerogpu"
                        | "apikey:zro"
                        | "oauth:notion"
                        | "oauth:linear"
                        | "oauth:atlassian"
                        | "oauth:canva"
                        | "oauth:stripe"
                        | "oauth:vercel"
                        | "oauth:figma"
                        | "oauth:supabase"
                        | "tokenkey:appstoreconnect"
                )
            )
        });
    // The published samples also predate the `client` member that marks sign-ins
    // needing the person's own OAuth app; live login tests pin it.
    for row in historical["providers"].as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("client");
    }
    crate::login_daemon::as_published_before_plan_warnings(
        historical["providers"].as_array_mut().unwrap(),
    );
    let catalog_with_gateway = s.cases.last().unwrap().clone();
    let historical = &mut s.cases.last_mut().unwrap()["body"]["result"];
    historical
        .as_object_mut()
        .unwrap()
        .remove("gateway")
        .unwrap();
    historical["providers"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["provider"] != "mcp");
    for id in ["apikey:google", "oauth:fixture-unlisted", "oauth:snowflake"] {
        rig.store
            .create(
                id,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "fixture",
                    b"inert".to_vec(),
                    None,
                ),
            )
            .unwrap();
    }
    let started = s
        .desktop(
            &rig,
            "login_start_by_id",
            "login.start",
            json!({"id":"apikey:google","replace":true}),
            Expect::Ok,
        )
        .await;
    assert_eq!(started["mode"], "key");
    // The session id is random entropy: only that value is replaced in the sample.
    let session = started["session"].as_str().unwrap();
    assert!(session.len() == 32 && session.bytes().all(|b| b.is_ascii_hexdigit()));
    s.cases.last_mut().unwrap()["body"]["result"]["session"] = json!("0".repeat(32));
    wait_for_signal(rig.request("login.cancel", json!({"session":session}))).await;
    for (name, id) in [
        // No catalog entry names this id, so the vault cannot tell its provider.
        (
            "login_start_by_id_provider_required",
            "oauth:fixture-unlisted",
        ),
        ("login_start_by_id_unsupported_provider", "oauth:snowflake"),
    ] {
        s.desktop(
            &rig,
            name,
            "login.start",
            json!({"id":id,"replace":true}),
            Expect::Refused("provider_required", "permanent"),
        )
        .await;
    }
    s.desktop(
        &rig,
        "login_start_by_id_no_record",
        "login.start",
        json!({"id":"oauth:anthropic","replace":true}),
        Expect::Refused("not_found", "permanent"),
    )
    .await;
    s.desktop(
        &rig,
        "login_start_by_id_without_replace",
        "login.start",
        json!({"id":"apikey:google","replace":false}),
        Expect::Refused("invalid_params", "permanent"),
    )
    .await;
    catalog_with_gateway
}

/// A statement no vault mints: one grant has a selector kind the contract does not
/// define. Apps must refuse to draw the card.
fn decoder_only(four: &Value) -> Value {
    let bytes = URL_SAFE_NO_PAD
        .decode(four["statement_b64url"].as_str().unwrap())
        .unwrap();
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    statement["grants"][0]["selector_kind"] = json!("prefix");
    let bytes = canonical(statement);
    json!({"label":"synthetic, decoder-only: not produced by any vault",
        "expected":"refuse to draw: grants[0].selector_kind is not exact or category",
        "statement_utf8":std::str::from_utf8(&bytes).unwrap(),
        "statement_b64url":URL_SAFE_NO_PAD.encode(&bytes),
        "statement_sha256":sha256_hex(&bytes)})
}

async fn generate() -> (Samples, Value, Value) {
    let mut s = Samples::default();
    s.at(NOW);
    let main = Vault::new("main").await;
    set_member(&main.rig, MEMBER);
    enable_desktop_confirm(&main.rig);
    register_phone(&main.rig);
    let cards = request_cases(&mut s, &main).await;
    for card in cards.values() {
        let statement = URL_SAFE_NO_PAD
            .decode(card["statement_b64url"].as_str().unwrap())
            .unwrap();
        assert!(String::from_utf8(statement)
            .unwrap()
            .contains(&format!("\"computer\":\"{MEMBER}\"")));
    }
    approval_cases(&mut s, &main, &cards).await;
    failed_decision_cases(&mut s, &main).await;
    feed_cases(&mut s, &main, &cards).await;
    timing_cases(&mut s, &main).await;
    grant_created_before_approval(&mut s, &main).await;
    no_computer_cases(&mut s).await;
    role_cases(&mut s).await;
    limit_cases(&mut s).await;
    plugins_cases(&mut s).await;
    let catalog_with_gateway = login_cases(&mut s).await;
    main.rig
        .bind(1, subc_protocol::Principal::Direct, None, None)
        .await;
    for (name, method, params) in [
        (
            "request_unstamped",
            REQUEST,
            json!({"request_key":"0".repeat(64),"op":{"op":"admin.grant_add_v2","v":2}}),
        ),
        (
            "status_unstamped",
            STATUS,
            json!({"request_id":"0".repeat(64)}),
        ),
        (
            "approve_unstamped",
            APPROVE,
            json!({"envelope_b64url":"AA"}),
        ),
    ] {
        let frame = wait_for_signal(main.rig.request(method, params.clone())).await;
        s.record(
            name,
            method,
            "unstamped direct",
            params,
            frame,
            Expect::Unstamped,
        );
    }
    secret_phone::APPROVAL_TEST_CLOCK_MS.set(None);
    let without = &s.statements.last().unwrap()["statement_utf8"];
    assert!(!without.as_str().unwrap().contains("\"computer\""));
    let synthetic = decoder_only(&cards["four"]);
    (s, synthetic, catalog_with_gateway)
}

fn pretty(value: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(value).unwrap();
    bytes.push(b'\n');
    bytes
}

#[test]
fn vault_access_approval_samples_regenerate_byte_for_byte() {
    crate::test_support::run_recording(record_vault_access_approval_samples);
}

async fn record_vault_access_approval_samples() {
    let (samples, synthetic, catalog_with_gateway) = generate().await;
    assert_eq!(
        sha256_hex(&canonical(json!(samples.retired))),
        RETIRED_SHA256,
        "a published approval without a device key changed"
    );
    let public_key = signer()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let cases = pretty(&json!({
        "samples": "vault-access-approval-vectors-v1",
        "recorded": "from the vault's real handlers; see README.md",
        "now_ms": NOW,
        "phone_fingerprint": PHONE,
        "phone_approval_pub_sec1_hex": public_key,
        "statements": samples.statements,
        "cases": samples.cases,
        "outgoing": samples.outgoing,
    }));
    let fixtures = pretty(&json!({
        "label": "contract fixtures, not recordings: the Cingulate replies the vault's stand-in serves, written from Cingulate's requester contract",
        "fixtures": samples.fixtures,
    }));
    let synthetic = pretty(&synthetic);
    let files = [
        ("cases.json", cases),
        ("contract-fixtures.json", fixtures),
        ("decoder-only.json", synthetic),
        (
            "login-providers.gateway.json",
            pretty(&catalog_with_gateway),
        ),
    ];
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", sha256_hex(bytes)))
        .collect();
    let dir = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/vectors/vault-access-approval-vectors-v1");
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    if emit {
        std::fs::create_dir_all(&dir).unwrap();
    }
    for (name, bytes) in files
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .chain([("SHA256SUMS", sums.as_bytes())])
    {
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
