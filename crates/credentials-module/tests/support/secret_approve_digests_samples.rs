//! `secret.approve` with `digests`, recorded from the daemon's real routes: a paired phone, a
//! paired desktop and the trusted desktop app on this computer. One signature covers the
//! envelope and the grant records of the same card.
//!
//! `tests/fixtures/secret-approve-digests-v1/README.md` describes the cases.

use super::*;
use crate::{
    operator_confirmation::{confirmed, StandIn},
    tests::phone_build_bind,
};
use credentials_core::{
    agent_secret::{SecretSender, SecretUse, UseTarget},
    test_support::{fleet_records as grants, secret_page as seed},
};
use subc_protocol::Principal;

const APPROVE: &str = "secret.approve";
const AT: i64 = 1_700_000_000_000;
const CARD_EXPIRY: i64 = AT + agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS;
/// The last moment at which the vault still repeats a reply that granted something.
const LAST_KEPT: i64 = CARD_EXPIRY + 86_400_000 - 1;
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MACHINE: &str = "22222222222222222222222222222222";
const SECRET: &str = "deploy-key";
const INCARNATION: &str = "0123456789abcdef0123456789abcdef";

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

enum Key {
    P256(SigningKey),
    Rsa(Box<ring::signature::RsaKeyPair>),
}

impl Key {
    fn p256(seed: u8) -> Self {
        Self::P256(SigningKey::from_slice(&[seed; 32]).unwrap())
    }

    fn rsa() -> Self {
        let key = ring::signature::RsaKeyPair::from_pkcs8(RSA_PKCS8).unwrap();
        Self::Rsa(Box::new(key))
    }

    fn public(&self) -> Vec<u8> {
        match self {
            Self::P256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                point.as_bytes().to_vec()
            }
            Self::Rsa(_) => RSA_SPKI.to_vec(),
        }
    }

    fn fingerprint(&self) -> String {
        digest(&self.public())
    }

    fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::P256(key) => {
                let signature: Signature = key.sign(bytes);
                signature.to_der().as_bytes().to_vec()
            }
            Self::Rsa(key) => {
                let mut signature = vec![0; key.public().modulus_len()];
                key.sign(
                    &ring::signature::RSA_PKCS1_SHA256,
                    &ring::rand::SystemRandom::new(),
                    bytes,
                    &mut signature,
                )
                .unwrap();
                signature
            }
        }
    }

    /// The signed text for `digests` as they are, also when no reader accepts them. Written
    /// out here so that the samples don't take it from the library that reads it.
    fn list_text(&self, digests: &[String]) -> String {
        format!(
            r#"{{"digests":["{}"],"kind":"signature-list/v1","signer":{{"fingerprint":"{}","key":"device"}}}}"#,
            digests.join(r#"",""#),
            self.fingerprint()
        )
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Route {
    Phone,
    PairedDesktop,
    ThisComputer,
}

impl Route {
    fn name(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::PairedDesktop => "paired_desktop",
            Self::ThisComputer => "this_computer",
        }
    }
}

/// One way to sign an envelope: the digests that go with it and the text that is signed.
struct Answer {
    digests: Option<Vec<String>>,
    signed_text: String,
}

/// A card's `ck-secret-use-envelope/v1` for `once`, and the statement it answers.
struct Card {
    statement: Vec<u8>,
    envelope: Vec<u8>,
}

impl Card {
    fn digest(&self) -> String {
        digest(&self.envelope)
    }

    /// Sign the envelope's digest together with `records`.
    fn with(&self, key: &Key, records: &[String]) -> Answer {
        let mut digests = records.to_vec();
        digests.push(self.digest());
        digests.sort();
        Answer {
            signed_text: key.list_text(&digests),
            digests: Some(digests),
        }
    }
}

/// A vault that uses fleet permissions and knows the approval keys of a phone, a paired
/// desktop and the desktop app on this computer.
struct Vault {
    f: Fixture,
    phone: Key,
    paired_desktop: Key,
    this_computer: Key,
    questions: std::sync::Arc<StandIn>,
}

impl Vault {
    async fn new() -> Self {
        let f = Fixture::new().await;
        seed::agent_secret(&f.rig.store, SECRET, INCARNATION, &scope());
        f.rig
            .store
            .set_secret_desktop_confirm_audited(
                true,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
        let questions = StandIn::attach(&f.rig.admin, Ok(confirmed()), None);
        let vault = Self {
            f,
            phone: Key::p256(0x51),
            paired_desktop: Key::rsa(),
            this_computer: Key::p256(0x52),
            questions,
        };
        for (key, is_local) in [
            (&vault.phone, false),
            (&vault.paired_desktop, false),
            (&vault.this_computer, true),
        ] {
            vault
                .f
                .rig
                .db()
                .execute(
                    "INSERT INTO fleet_counted_device_keys (fingerprint, public_key, fleet_since_ms, is_local, state, answer_since_ms)
                     VALUES (?1, ?2, 1, ?3, 'counting', 1)",
                    rusqlite::params![key.fingerprint(), key.public(), is_local],
                )
                .unwrap();
        }
        vault
    }

    async fn switched() -> Self {
        let vault = Self::new().await;
        seed::switched(&vault.f.rig.store, FLEET, true);
        vault
    }

    fn key(&self, route: Route) -> &Key {
        match route {
            Route::Phone => &self.phone,
            Route::PairedDesktop => &self.paired_desktop,
            Route::ThisComputer => &self.this_computer,
        }
    }

    async fn bind(&self, route: Route) {
        let class = match route {
            Route::Phone => "phone",
            Route::PairedDesktop => "app",
            Route::ThisComputer => return self.f.rig.bind_desktop().await,
        };
        self.f.answer_roster(
            json!({"devices":[{"class":class, "fingerprint":FP, "pairing_id":PAIRING}]}),
        );
        if route == Route::PairedDesktop {
            return self.f.bind(ROUTE).await;
        }
        phone_build_bind(
            &self.f.rig.surface,
            &self.f.rig.admin,
            &self.f.rig.routes,
            (7, 1),
            format!("fed-phone:{FP}"),
            Some(json!("production")),
        )
        .await;
    }

    /// File a Fonso's card as the vault stores it, with a fixed request id, and answer it
    /// `once` in the name of `key`.
    fn card(&self, n: u8, key: &Key) -> Card {
        let request_id = format!("01HF7YAT00{n:016}");
        let call = SecretUse {
            name: SECRET.into(),
            sender: SecretSender::Aft,
            scope: AskingScope {
                owner: "reserved:prefrontal".into(),
                kind: "worker".into(),
                scope_ref: format!("worker-{n}"),
                epoch: 1,
            },
            worker_parent: None,
            coverage: "scope".into(),
            agent_id: Some("agent_4444444444444444".into()),
            target: UseTarget::ApiKey {
                scheme: "https".into(),
                query: None,
                host: "api.example.test".into(),
                port: 443,
                path: "/v1/deploy".into(),
            },
        };
        let statement = agent_secret::fleet_approval_statement(
            &request_id,
            MEMBER,
            INCARNATION,
            &call,
            &scope(),
            CARD_EXPIRY,
        )
        .unwrap();
        let statement = serde_json::to_vec(&statement).unwrap();
        let db = self.f.rig.db();
        let covered = credentials_core::test_support::secret_fixtures::website_review(
            &db,
            SECRET,
            INCARNATION,
            Some(&scope()),
        )
        .unwrap();
        db.execute(
            "INSERT INTO secret_filed_requests (request_id, statement_bytes, statement_sha256,
                 request_expires_at_ms, mode, filing_destination)
             VALUES (?1, ?2, ?3, ?4, 'fleet', ?5)",
            rusqlite::params![
                request_id,
                statement,
                digest(&statement),
                CARD_EXPIRY,
                scope().use_fields().to_string()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO secret_agent_cards (request_id, fleet_id, computer_id, secret_name, incarnation,
                 asking_owner, asking_kind, asking_ref, asking_epoch, coverage, request_body,
                  expires_at_ms, local_program, card_id, attempts, covered)
              VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, 'scope', x'7b7d', ?9, 0, ?1, 1, ?10)",
            rusqlite::params![
                request_id,
                FLEET,
                MACHINE,
                SECRET,
                INCARNATION,
                call.scope.owner,
                call.scope.kind,
                call.scope.scope_ref,
                CARD_EXPIRY,
                covered,
            ],
        )
        .unwrap();
        let mut card = Card {
            statement,
            envelope: vec![],
        };
        card.envelope = envelope(&card, &key.fingerprint());
        card
    }

    async fn send(&self, params: &Value, at: i64, frame: FrameType) -> Value {
        self.f.send(APPROVE, params, at, frame).await
    }

    fn questions(&self) -> usize {
        self.questions.requests.lock().unwrap().len()
    }

    fn grants(&self) -> i64 {
        self.f.count("SELECT count(*) FROM secret_grants")
    }

    /// Connected Devices no longer lists this computer's approval key.
    fn remove_this_computers_key(&self) {
        self.f
            .rig
            .db()
            .execute_batch(&format!(
                "INSERT INTO fleet_approver_key_removals (fingerprint, public_key, fleet_since_ms, removed_at_ms)
                   SELECT fingerprint, public_key, fleet_since_ms, 2 FROM fleet_counted_device_keys
                    WHERE fingerprint = '{0}';
                 UPDATE fleet_counted_device_keys SET state = 'not_counting' WHERE fingerprint = '{0}';",
                self.this_computer.fingerprint()
            ))
            .unwrap();
    }
}

fn scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "api.example.test".into(),
        path_prefix: Some("/v1".into()),
        location: "authorization_bearer".into(),
    }
}

fn envelope(card: &Card, fingerprint: &str) -> Vec<u8> {
    let statement: Value = serde_json::from_slice(&card.statement).unwrap();
    let issued = u64::try_from(AT).unwrap();
    ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![agent_secret::ApprovalItem {
            request_id: statement["request_id"].as_str().unwrap().into(),
            statement_sha256: digest(&card.statement),
        }],
        decision: "allow".into(),
        duration: "once".into(),
        grant_expires_at_ms: issued + 600_000,
        device_fingerprint: fingerprint.into(),
        issued_at_ms: issued,
    }
    .canonical_bytes()
    .unwrap()
}

/// The canonical bytes of the grant records on the same card.
fn records() -> Vec<Vec<u8>> {
    (1..=31)
        .map(|n| {
            let input = grants::grant_input(format!("{n:032x}"), MACHINE);
            let issued = u64::try_from(AT).unwrap();
            let (record, _) = grants::grant(input, FLEET, issued, issued + 86_400_000);
            record.canonical_bytes().unwrap()
        })
        .collect()
}

fn params(card: &Card, digests: Option<&[String]>, signature: &[u8]) -> Value {
    let mut params =
        json!({"envelope_b64url":b64(&card.envelope), "signature_b64url":b64(signature)});
    if let Some(digests) = digests {
        params["digests"] = json!(digests);
    }
    params
}

fn granted(card: &Card) -> Value {
    let statement: Value = serde_json::from_slice(&card.statement).unwrap();
    json!({"result":{"results":[{"request_id":statement["request_id"], "outcome":"granted"}]}})
}

fn refused(card: &Card, code: &str) -> Value {
    let statement: Value = serde_json::from_slice(&card.statement).unwrap();
    json!({"result":{"results":[
        {"request_id":statement["request_id"], "outcome":"refused", "code":code}]}})
}

struct Recorder {
    vault: Vault,
    cases: Vec<Value>,
}

impl Recorder {
    /// Send one call on `route`, compare its reply and keep both.
    async fn record(
        &mut self,
        name: &str,
        route: Route,
        card: &Card,
        (params, signed_text): (Value, Option<String>),
        at: i64,
        expected: Value,
    ) {
        let frame = if expected.get("result").is_some() {
            FrameType::Response
        } else {
            FrameType::Error
        };
        let reply = self.vault.send(&params, at, frame).await;
        if frame == FrameType::Response {
            assert_eq!(reply, expected, "{name}");
        } else {
            assert_eq!(reply["code"], expected["code"], "{name}");
        }
        assert_eq!(self.vault.questions(), 0, "{name}");
        self.cases.push(json!({
            "case": name, "route": route.name(), "at_ms": at,
            "statement_b64url": b64(&card.statement),
            "signed_text": signed_text,
            "request": {"method": APPROVE, "params": params},
            "reply_frame_type": if frame == FrameType::Response { "response" } else { "error" },
            "reply": reply,
        }));
    }
}

fn answered(card: &Card, key: &Key, answer: &Answer) -> (Value, Option<String>) {
    let signature = key.sign(answer.signed_text.as_bytes());
    (
        params(card, answer.digests.as_deref(), &signature),
        Some(answer.signed_text.clone()),
    )
}

#[tokio::test]
async fn secret_approve_digests_samples_are_recorded_from_the_real_routes() {
    let records = records();
    let digests: Vec<String> = records.iter().map(|record| digest(record)).collect();
    let invalid = refusal("approval_invalid");
    let invalid_params = json!({"code":"invalid_params"});

    let mut recorder = Recorder {
        vault: Vault::switched().await,
        cases: vec![],
    };
    let mut next_card = 0;
    let mut card_for = |vault: &Vault, key: &Key| {
        next_card += 1;
        vault.card(next_card, key)
    };
    for route in [Route::Phone, Route::PairedDesktop, Route::ThisComputer] {
        let r = &mut recorder;
        r.vault.bind(route).await;
        let name = |case: &str| format!("{}.{case}", route.name());

        let two = card_for(&r.vault, r.vault.key(route));
        let call = answered(
            &two,
            r.vault.key(route),
            &two.with(r.vault.key(route), &digests[..1]),
        );
        r.record(
            &name("list_of_2"),
            route,
            &two,
            call.clone(),
            AT,
            granted(&two),
        )
        .await;
        // The first reply was lost. The request has expired and nobody signs again.
        r.record(
            &name("list_of_2_sent_again"),
            route,
            &two,
            call,
            LAST_KEPT,
            granted(&two),
        )
        .await;

        let full = card_for(&r.vault, r.vault.key(route));
        let call = answered(
            &full,
            r.vault.key(route),
            &full.with(r.vault.key(route), &digests),
        );
        assert_eq!(call.0["digests"].as_array().unwrap().len(), 32);
        r.record(&name("list_of_32"), route, &full, call, AT, granted(&full))
            .await;

        let card = card_for(&r.vault, r.vault.key(route));
        let list = card.with(r.vault.key(route), &digests[..1]);
        let mut others = digests[..2].to_vec();
        others.sort();
        let mut reversed = list.digests.clone().unwrap();
        reversed.reverse();
        for (case, wrong) in [
            ("envelope_digest_missing", others),
            ("list_of_1", vec![card.digest()]),
            ("not_ascending", reversed),
            ("digest_twice", vec![card.digest(), card.digest()]),
        ] {
            let key = r.vault.key(route);
            let answer = Answer {
                signed_text: key.list_text(&wrong),
                digests: Some(wrong),
            };
            let call = answered(&card, key, &answer);
            r.record(&name(case), route, &card, call, AT, invalid.clone())
                .await;
        }
        // A signature over the envelope alone, sent with a list.
        let key = r.vault.key(route);
        let single = key.sign(&card.envelope);
        let text = String::from_utf8(card.envelope.clone()).unwrap();
        let call = (params(&card, list.digests.as_deref(), &single), Some(text));
        r.record(
            &name("single_signature_with_digests"),
            route,
            &card,
            call,
            AT,
            invalid.clone(),
        )
        .await;
        // A signature over the list, sent without it. The trusted desktop app's unsigned
        // form has no signature at all, so there the member itself is refused.
        let key = r.vault.key(route);
        let answer = Answer {
            digests: None,
            signed_text: list.signed_text.clone(),
        };
        let call = answered(&card, key, &answer);
        let expected = if route == Route::ThisComputer {
            invalid_params.clone()
        } else {
            invalid.clone()
        };
        r.record(
            &name("list_signature_without_digests"),
            route,
            &card,
            call,
            AT,
            expected,
        )
        .await;
        let key = r.vault.key(route);
        let mut call = answered(&card, key, &list);
        call.0.as_object_mut().unwrap().remove("signature_b64url");
        r.record(
            &name("digests_without_signature"),
            route,
            &card,
            call,
            AT,
            invalid_params.clone(),
        )
        .await;
        let key = r.vault.key(route);
        let mut call = answered(&card, key, &list);
        call.0["digests"] = Value::Null;
        r.record(
            &name("digests_null"),
            route,
            &card,
            call,
            AT,
            invalid_params.clone(),
        )
        .await;
    }

    // Only the approval key of this computer answers on its own desktop route.
    let r = &mut recorder;
    let route = Route::ThisComputer;
    let card = card_for(&r.vault, &r.vault.paired_desktop);
    let key = &r.vault.paired_desktop;
    let call = answered(&card, key, &card.with(key, &digests[..1]));
    r.record(
        "this_computer.key_of_another_device",
        route,
        &card,
        call,
        AT,
        invalid.clone(),
    )
    .await;
    r.vault.remove_this_computers_key();
    let card = card_for(&r.vault, &r.vault.this_computer);
    let key = &r.vault.this_computer;
    let call = answered(&card, key, &card.with(key, &digests[..1]));
    r.record(
        "this_computer.removed_key",
        route,
        &card,
        call,
        AT,
        refused(&card, "pairing_revoked"),
    )
    .await;
    assert_eq!(r.vault.grants(), 6);

    let keys = json!({
        "phone": {"algorithm":"P-256", "public_key_b64url":b64(&r.vault.phone.public()),
            "fingerprint":r.vault.phone.fingerprint(), "route":format!("fed-phone:{FP}")},
        "paired_desktop": {"algorithm":"RSA-2048", "public_key_b64url":b64(RSA_SPKI),
            "fingerprint":r.vault.paired_desktop.fingerprint(), "route":ROUTE},
        "this_computer": {"algorithm":"P-256",
            "public_key_b64url":b64(&r.vault.this_computer.public()),
            "fingerprint":r.vault.this_computer.fingerprint(),
            "route":"direct, operator_app alfonso-desktop"},
    });
    let records: Vec<String> = records.iter().map(|record| b64(record)).collect();
    crate::phone_sample_pin::pin(
        "secret-approve-digests-v1",
        "CK_EMIT_SECRET_VECTORS",
        &json!({"format":"secret-approve-digests-v1", "vault_member_id":MEMBER, "fleet_id":FLEET,
            "devices":keys, "record_b64url":records, "cases":r.cases}),
    );
}

/// The app has already asked the person about the whole card, so whatever the vault answers
/// to a list, it asks no second question. Without a list it still asks.
#[tokio::test]
async fn a_list_from_this_computers_app_is_decided_without_a_question() {
    let vault = Vault::switched().await;
    vault.bind(Route::ThisComputer).await;
    let key = &vault.this_computer;
    let record = [digest(b"a grant record")];

    let card = vault.card(1, key);
    let (good, _) = answered(&card, key, &card.with(key, &record));
    let mut forged = good.clone();
    forged["signature_b64url"] = json!(b64(&key.sign(b"something else")));
    let mut garbage = good.clone();
    garbage["signature_b64url"] = json!("AA");
    for params in [forged, garbage] {
        let reply = vault.send(&params, AT, FrameType::Response).await;
        assert_eq!(reply, refusal("approval_invalid"));
    }
    let other = vault.card(2, &vault.phone);
    let (params, _) = answered(&other, &vault.phone, &other.with(&vault.phone, &record));
    let reply = vault.send(&params, AT, FrameType::Response).await;
    assert_eq!(reply, refusal("approval_invalid"));
    assert_eq!((vault.questions(), vault.grants()), (0, 0));

    // No other local caller gets this path: not an unstamped one, not another app, and not
    // a module that carries the stamp.
    let module = Principal::Reserved {
        module_id: "basal".into(),
    };
    for (principal, app) in [
        (Principal::Direct, None),
        (Principal::Direct, Some("another-app")),
        (module, Some("alfonso-desktop")),
    ] {
        vault.f.rig.bind(1, principal, app, None).await;
        let frame = vault.f.rig.request(APPROVE, good.clone()).await;
        let reply: Value = serde_json::from_slice(&frame.body).unwrap();
        assert!(
            reply.to_string().contains("operator_carrier_required"),
            "{reply}"
        );
    }
    assert_eq!((vault.questions(), vault.grants()), (0, 0));
    vault.bind(Route::ThisComputer).await;

    // While desktop approvals are off, a list is refused like every other desktop answer.
    let desktop_confirm = |on| {
        vault
            .f
            .rig
            .store
            .set_secret_desktop_confirm_audited(
                on,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap()
    };
    desktop_confirm(false);
    let reply = vault.send(&good, AT, FrameType::Response).await;
    assert_eq!(reply, refusal("not_found"));
    desktop_confirm(true);

    for at in [AT, LAST_KEPT] {
        let reply = vault.send(&good, at, FrameType::Response).await;
        assert_eq!(reply, granted(&card));
        assert_eq!((vault.questions(), vault.grants()), (0, 1));
    }

    vault.remove_this_computers_key();
    let card = vault.card(3, key);
    let (params, _) = answered(&card, key, &card.with(key, &record));
    let reply = vault.send(&params, AT, FrameType::Response).await;
    assert_eq!(reply, refused(&card, "pairing_revoked"));
    assert_eq!((vault.questions(), vault.grants()), (0, 1));

    // The unsigned form names the computer, not a key, and the vault asks as before.
    let card = vault.card(4, key);
    let unsigned = json!({"envelope_b64url":b64(&envelope(&card, MACHINE))});
    let reply = vault.send(&unsigned, AT, FrameType::Response).await;
    assert_eq!(reply, granted(&card));
    assert_eq!((vault.questions(), vault.grants()), (1, 2));
}

/// Before the switch to fleet permissions no route takes a list, however good it is.
#[tokio::test]
async fn no_route_takes_a_list_before_the_switch_to_fleet_permissions() {
    let vault = Vault::new().await;
    for (n, route) in [Route::Phone, Route::PairedDesktop, Route::ThisComputer]
        .into_iter()
        .enumerate()
    {
        let key = vault.key(route);
        if route != Route::ThisComputer {
            vault.f.answer_roster(json!({"devices":[{
                "class": if route == Route::Phone { "phone" } else { "app" },
                "fingerprint":FP, "pairing_id":PAIRING,
                "approval_key_fingerprint":key.fingerprint()}]}));
            vault
                .f
                .rig
                .db()
                .execute(
                    "INSERT OR REPLACE INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
                     VALUES (?1, ?2, zeroblob(32), ?3, 1)",
                    rusqlite::params![FP, PAIRING, key.public()],
                )
                .unwrap();
        }
        if route == Route::Phone {
            phone_build_bind(
                &vault.f.rig.surface,
                &vault.f.rig.admin,
                &vault.f.rig.routes,
                (7, 1),
                format!("fed-phone:{FP}"),
                Some(json!("production")),
            )
            .await;
        } else if route == Route::PairedDesktop {
            vault.f.bind(ROUTE).await;
        } else {
            vault.bind(route).await;
        }
        let card = vault.card(n as u8 + 1, key);
        let (params, _) = answered(&card, key, &card.with(key, &[digest(b"a grant record")]));
        let reply = vault.send(&params, AT, FrameType::Response).await;
        assert_eq!(reply, refusal("approval_invalid"), "{}", route.name());
    }
    assert_eq!((vault.questions(), vault.grants()), (0, 0));
}
