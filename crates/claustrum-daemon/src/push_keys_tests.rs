// The operations around the sender keys for phone alerts, through the daemon's own route
// dispatch, with a stand-in for Connected Devices that answers which devices are paired.

use super::federation_fixture_support::{temp_root, SharedCallosumStandIn};
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use crate::push_keys::{SECRETS_READ, SENDER_KEYS_READ, SENDER_KEY_NEXT, SENDER_KEY_RETIRE};
use credentials_core::push_key::{derive_phone_secret, ROOT_LEN};
use credentials_core::secret::SecretBytes;
use serde_json::Value;

const FIRST: &str = "kem:mac-push:1";
const SECOND: &str = "kem:mac-push:2";
/// The recorded samples' keys were made a year apart.
const FIRST_MADE_MS: i64 = 1_755_000_000_000;
const SECOND_MADE_MS: i64 = 1_786_536_000_000;
const PHONE_FP: &str = "11111111111111111111111111111111";
const OTHER_FP: &str = "00112233445566778899aabbccddeeff";
const UNPAIRED_FP: &str = "33333333333333333333333333333333";

/// Every kind of caller, bound to its own route.
const CALLERS: [(u16, &str, &str); 11] = [
    (1, "callosum", "fed-phone:11111111111111111111111111111111"),
    (2, "callosum", "fed-phone:00112233445566778899aabbccddeeff"),
    (3, "callosum", "fed-phone:33333333333333333333333333333333"),
    (4, "callosum", "fed-app:11111111111111111111111111111111"),
    (5, "callosum", "fed-sim:11111111111111111111111111111111"),
    (6, "callosum", "fed-computer:11111111111111111111111111111111"),
    (7, "callosum", "callosum-self"),
    (8, "prefrontal", ""),
    (9, "aft", ""),
    // Only Connected Devices can say that a route belongs to a phone.
    (10, "aft", "fed-phone:11111111111111111111111111111111"),
    (11, "prefrontal-core", ""),
];
const PHONE: u16 = 1;
const OTHER_PHONE: u16 = 2;
const UNPAIRED: u16 = 3;
const APP: u16 = 4;
const SIMULATOR: u16 = 5;
const SENDER: u16 = 8;
const MODULE: u16 = 9;

/// A sender key from fixed bytes, for samples and for finding its parts in other output.
fn fixed_key(scalar: u8, root: Option<u8>) -> VaultRecord {
    let pem = credentials_core::kem::pem_from_scalar(&[scalar; 32]);
    let mut record = VaultRecord::new_static(CredentialKind::KemKey, "test", pem.into(), None);
    record.push_root = root.map(|byte| SecretBytes::new(vec![byte; ROOT_LEN]));
    record
}

struct Rig {
    surface: Arc<ReadSurface>,
    admin: Arc<admin_surface::AdminSurface>,
    store: Arc<EncryptedStore>,
    stand: SharedCallosumStandIn,
    db: std::path::PathBuf,
    _root: TestTempDir,
}

impl Rig {
    async fn new(seed: u8) -> Self {
        let (surface, admin, store, db, vault_root) = scoped_rig_with_db(seed);
        store.retain_fixture_root(vault_root);
        let root = temp_root(&format!("push-keys-{seed}"));
        let stand = SharedCallosumStandIn::start(&root).await;
        let client = federation::OutboundClient::for_daemon(
            stand.connection_file(),
            "claustrum",
            Some("push-keys"),
        );
        assert!(admin.home().attach_outbound(client));
        set_member_mapping(&store, true);
        store
            .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        let routes = Arc::new(RouteEpochs::default());
        for (channel, module, harness) in CALLERS {
            bind_reserved_route(&surface, &admin, &routes, channel, 1, module, harness).await;
        }
        // Everything but one phone is paired, so no refusal below comes from the pairing.
        for device in [
            format!("fed-phone:{PHONE_FP}"),
            format!("fed-phone:{OTHER_FP}"),
            format!("fed-app:{PHONE_FP}"),
            format!("fed-computer:{PHONE_FP}"),
        ] {
            stand.set_pairing(&device, Some("pair-1"));
        }
        Self {
            surface,
            admin,
            store,
            stand,
            db,
            _root: root,
        }
    }

    async fn call(&self, channel: u16, method: &str, params: Value) -> (FrameType, Value) {
        let (kind, bytes) = routed_reply(&self.surface, &self.admin, channel, method, params).await;
        (kind, serde_json::from_slice(&bytes).unwrap())
    }

    fn grant_seal(&self, id: &str) {
        self.store
            .create_read_grant_audited(
                "reserved",
                "prefrontal",
                SelectorKind::Exact,
                id,
                GrantOperation::Seal,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    /// Give the keys their fixed creation times.
    fn fix_creation_times(&self) {
        let conn = rusqlite::Connection::open(&self.db).unwrap();
        for (id, made) in [(FIRST, FIRST_MADE_MS), (SECOND, SECOND_MADE_MS)] {
            let rows = conn
                .execute(
                    "UPDATE credentials SET created_at_ms = ?1 WHERE credential_id = ?2",
                    rusqlite::params![made, id],
                )
                .unwrap();
            assert_eq!(rows, 1, "{id}");
        }
    }

    async fn result(&self, channel: u16, method: &str, params: Value) -> Value {
        let (kind, mut body) = self.call(channel, method, params).await;
        assert_eq!(kind, FrameType::Response, "{method}: {body}");
        body["result"].take()
    }

    /// Ask, and record the exchange as a sample.
    async fn sample(&self, name: &str, channel: u16, method: &str, params: Value) -> Value {
        let (kind, reply) = self.call(channel, method, params.clone()).await;
        let (_, module, harness) = CALLERS.into_iter().find(|c| c.0 == channel).unwrap();
        let frame = match kind {
            FrameType::Response => "response",
            FrameType::Error => "error",
            other => panic!("{name}: {other:?}"),
        };
        json!({
            "case": name,
            "caller": {"principal": format!("reserved:{module}"), "harness": harness},
            "request": {"method": method, "params": params},
            "frame": frame,
            "reply": reply,
        })
    }
}

const V2_INFO: &str = "cortexkit-push-seal/v2/auth";
const V3_INFO: &str = "cortexkit-push-seal/v3/auth-psk";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn recipient() -> Vec<u8> {
    let pem = credentials_core::kem::pem_from_scalar(&[0x55; 32]);
    credentials_core::kem::public_half(&pem).unwrap().0
}

/// The parameters with which the alert sender seals a text with the key of `secret`.
fn alert(id: &str, secret: &Value, info: &str, phone: Option<Value>, text: &[u8]) -> Value {
    let aad = credentials_core::push_key::alert_aad(secret["key_id"].as_str().unwrap()).unwrap();
    let mut params = json!({
        "credential_id": id,
        "recipient_public_key_b64": b64(&recipient()),
        "info_b64": b64(info.as_bytes()),
        "aad_b64": b64(&aad),
        "plaintext_b64": b64(text),
    });
    if let Some(phone) = phone {
        params["phone"] = phone;
    }
    params
}

fn derivation(root: u8, scalar: u8, fingerprint: &str) -> Value {
    let raw: [u8; 16] = std::array::from_fn(|i| {
        u8::from_str_radix(&fingerprint[2 * i..2 * i + 2], 16).unwrap()
    });
    let secret = derive_phone_secret(&SecretBytes::new(vec![root; ROOT_LEN]), &raw).unwrap();
    let pem = credentials_core::kem::pem_from_scalar(&[scalar; 32]);
    let (public, key_id) = credentials_core::kem::public_half(&pem).unwrap();
    json!({
        "root_hex": sc_hex(&[root; ROOT_LEN]),
        "fingerprint": fingerprint,
        "psk_hex": sc_hex(secret.psk.expose()),
        "psk_b64url": URL_SAFE_NO_PAD.encode(secret.psk.expose()),
        "psk_id": sc_hex(&secret.psk_id),
        "sender_private_key_hex": sc_hex(&[scalar; 32]),
        "sender_public_key": sc_hex(&public),
        "key_id": key_id,
    })
}

#[tokio::test]
async fn push_secret_samples_are_the_vaults_own_replies() {
    let mut cases = Vec::new();

    // A computer that had its key before roots existed.
    let old = Rig::new(221).await;
    cases.push(old.sample("secrets_no_key", PHONE, SECRETS_READ, json!({})).await);
    cases.push(old.sample("sender_keys_none", SENDER, SENDER_KEYS_READ, json!({})).await);
    old.store.create(FIRST, &fixed_key(0x21, None)).unwrap();
    cases.push(old.sample("secrets_key_without_root", PHONE, SECRETS_READ, json!({})).await);
    old.store.fix_next_push_record_for_test(fixed_key(0x22, Some(0xb2)));
    cases.push(old.sample("next_makes_a_key", SENDER, SENDER_KEY_NEXT, json!({})).await);
    cases.push(old.sample("next_again_returns_the_same_key", SENDER, SENDER_KEY_NEXT, json!({})).await);
    old.fix_creation_times();
    cases.push(old.sample("sender_keys_old_one_without_root", SENDER, SENDER_KEYS_READ, json!({})).await);
    cases.push(old.sample("secrets_old_key_without_root", PHONE, SECRETS_READ, json!({})).await);

    // A computer whose first key has a root.
    let new = Rig::new(222).await;
    new.store.create(FIRST, &fixed_key(0x31, Some(0xc1))).unwrap();
    cases.push(new.sample("secrets_one_key", PHONE, SECRETS_READ, json!({})).await);
    new.store.create(SECOND, &fixed_key(0x32, Some(0xc2))).unwrap();
    new.fix_creation_times();
    cases.push(new.sample("secrets_two_keys_newest_first", PHONE, SECRETS_READ, json!({})).await);
    cases.push(new.sample("secrets_another_phone", OTHER_PHONE, SECRETS_READ, json!({})).await);
    for (name, channel, params) in [
        ("secrets_refused_paired_app", APP, json!({})),
        ("secrets_refused_simulator", SIMULATOR, json!({})),
        ("secrets_refused_module", MODULE, json!({})),
        ("secrets_refused_unpaired_phone", UNPAIRED, json!({})),
        ("secrets_refused_named_phone", PHONE, json!({"fingerprint": OTHER_FP})),
    ] {
        cases.push(new.sample(name, channel, SECRETS_READ, params).await);
    }
    let newest = derivation(0xc2, 0x32, PHONE_FP);
    let wrong = derivation(0xc1, 0x31, PHONE_FP);
    let phone = |secret: &Value| json!({"fingerprint": PHONE_FP, "psk_id": secret["psk_id"]});
    new.grant_seal(SECOND);
    for (name, info, phone) in [
        ("seal_unknown_secret", V3_INFO, Some(phone(&wrong))),
        ("seal_v3_info_without_phone", V3_INFO, None),
        ("seal_phone_with_v2_info", V2_INFO, Some(phone(&newest))),
    ] {
        let params = alert(SECOND, &newest, info, phone, b"text");
        cases.push(new.sample(name, SENDER, OP_SEAL, params).await);
    }
    cases.push(new.sample("sender_keys_refused_module", MODULE, SENDER_KEYS_READ, json!({})).await);
    cases.push(new.sample("next_refused_module", MODULE, SENDER_KEY_NEXT, json!({})).await);
    for (name, channel, id) in [
        ("retire_newest_in_use", SENDER, SECOND),
        ("retire_refused_module", MODULE, FIRST),
        ("retire_older", SENDER, FIRST),
        ("retire_again_absent", SENDER, FIRST),
        ("retire_unknown_absent", SENDER, "kem:mac-push:7"),
        ("retire_not_a_sender_key", SENDER, "kem:recipient:1"),
    ] {
        let params = json!({"credential_id": id});
        cases.push(new.sample(name, channel, SENDER_KEY_RETIRE, params).await);
    }
    cases.push(new.sample("sender_keys_after_retirement", SENDER, SENDER_KEYS_READ, json!({})).await);

    crate::phone_sample_pin::pin(
        "push-secret-v1",
        "CK_EMIT_SECRET_VECTORS",
        &json!({
            "derivation": [
                derivation(0xc1, 0x31, PHONE_FP),
                derivation(0xc2, 0x32, PHONE_FP),
                derivation(0xc1, 0x31, OTHER_FP),
                derivation(0xc2, 0x32, OTHER_FP),
                derivation(0xb2, 0x22, PHONE_FP),
            ],
            "cases": cases,
        }),
    );
}

#[tokio::test]
async fn push_secrets_are_served_to_a_paired_phone_on_its_own_route_only() {
    let rig = Rig::new(223).await;
    rig.store.create(FIRST, &fixed_key(0x31, Some(0xc1))).unwrap();
    let hidden = uniform_not_found()["result"].clone();
    for (channel, module, harness) in CALLERS {
        let reply = rig.result(channel, SECRETS_READ, json!({})).await;
        let fingerprint = match channel {
            PHONE => PHONE_FP,
            OTHER_PHONE => OTHER_FP,
            UNPAIRED => {
                assert_eq!(reply["error"]["code"], "phone_not_registered");
                continue;
            }
            _ => {
                assert_eq!(reply, hidden, "{module} {harness}");
                continue;
            }
        };
        let expected = derivation(0xc1, 0x31, fingerprint);
        assert_eq!(
            reply,
            json!({"secrets": [{"key_id": expected["key_id"], "psk": expected["psk_b64url"]}]})
        );
    }
    admin_direct_is_refused(&rig, &hidden).await;

    // The phone is taken from the route. A request can't name one.
    for params in [json!({"fingerprint": OTHER_FP}), json!([]), json!(null)] {
        let (kind, body) = rig.call(PHONE, SECRETS_READ, params).await;
        assert_eq!(kind, FrameType::Error);
        assert_eq!(body["code"], "invalid_params");
    }

    // A phone that isn't paired any more gets nothing.
    rig.stand.set_pairing(&format!("fed-phone:{PHONE_FP}"), None);
    let reply = rig.result(PHONE, SECRETS_READ, json!({})).await;
    assert_eq!(reply["error"]["code"], "phone_not_registered");

    let events = rig.store.recent_auth_events(100).unwrap();
    let first_uses = events.iter().filter(|e| e.kind == "scoped_first_use").count();
    assert_eq!(first_uses, 2, "one row for each phone that was served");
}

/// A program of this user without a module's identity.
async fn admin_direct_is_refused(rig: &Rig, hidden: &Value) {
    rig.admin
        .record_bind_at(12, 1, subc_protocol::Principal::Direct, "fed-phone:x");
    for method in [SECRETS_READ, SENDER_KEYS_READ, SENDER_KEY_NEXT] {
        assert_eq!(&rig.result(12, method, json!({})).await, hidden, "{method}");
    }
}

#[tokio::test]
async fn push_sender_operations_answer_the_alert_sender_only() {
    let rig = Rig::new(224).await;
    let hidden = uniform_not_found()["result"].clone();
    let calls = [
        (SENDER_KEYS_READ, json!({})),
        (SENDER_KEY_NEXT, json!({})),
        (SENDER_KEY_RETIRE, json!({"credential_id": FIRST})),
    ];
    for (channel, module, harness) in CALLERS {
        if channel == SENDER {
            continue;
        }
        for (method, params) in &calls {
            let reply = rig.result(channel, method, params.clone()).await;
            assert_eq!(reply, hidden, "{module} {harness} {method}");
        }
    }
    assert_eq!(
        rig.result(SENDER, SENDER_KEYS_READ, json!({})).await,
        json!({"keys": []}),
        "no refused call made a key"
    );
    for (method, params) in [
        (SENDER_KEYS_READ, json!({"x": 1})),
        (SENDER_KEY_NEXT, json!({"credential_id": FIRST})),
        (SENDER_KEY_NEXT, json!(null)),
        (SENDER_KEY_RETIRE, json!({})),
        (SENDER_KEY_RETIRE, json!({"credential_id": 1})),
        (SENDER_KEY_RETIRE, json!({"credential_id": FIRST, "force": true})),
        (SENDER_KEY_RETIRE, json!({"credential_id": "kem:mac-push:01"})),
    ] {
        let (kind, body) = rig.call(SENDER, method, params.clone()).await;
        assert_eq!(kind, FrameType::Error, "{method} {params}");
        assert_eq!(body["code"], "invalid_params");
    }
}

/// The grants that come with a new key are the ones the sender needs: it can read the
/// public key and seal at once.
#[tokio::test]
async fn the_push_sender_can_use_a_new_key_at_once() {
    let rig = Rig::new(225).await;
    let next = rig.result(SENDER, SENDER_KEY_NEXT, json!({})).await;
    assert_eq!(next["created"], true);
    let id = json!({"credential_id": next["credential_id"]});
    let public = rig.result(SENDER, OP_PUBLIC_KEY, id.clone()).await;
    assert_eq!(public["public_key_hex"], next["public_key"]);
    assert_eq!(public["key_id"], next["key_id"]);
    let sealed = rig
        .result(
            SENDER,
            OP_SEAL,
            json!({
                "credential_id": next["credential_id"],
                "recipient_public_key_b64": b64(&recipient()),
                "info_b64": b64(b"info"),
                "aad_b64": b64(b"aad"),
                "plaintext_b64": b64(b"text"),
            }),
        )
        .await;
    assert_eq!(sealed["key_id"], next["key_id"], "{sealed}");
}

/// The phone opens the alert with its secret, the sender's public key and the header that
/// the sender puts in front. Nothing else opens it.
#[tokio::test]
async fn a_seal_with_a_phones_secret_opens_with_that_secret_only() {
    use credentials_core::push_key::open_for_phone;
    let rig = Rig::new(228).await;
    rig.store.create(FIRST, &fixed_key(0x31, Some(0xc1))).unwrap();
    rig.store.create(SECOND, &fixed_key(0x32, Some(0xc2))).unwrap();
    rig.grant_seal(SECOND);
    let shared = |root: u8, fingerprint: u8| {
        let root = SecretBytes::new(vec![root; ROOT_LEN]);
        derive_phone_secret(&root, &[fingerprint; 16]).unwrap()
    };
    let secret = derivation(0xc2, 0x32, PHONE_FP);
    let phone = json!({"fingerprint": PHONE_FP, "psk_id": secret["psk_id"]});
    let own = shared(0xc2, 0x11);
    let pem = |scalar: u8| credentials_core::kem::pem_from_scalar(&[scalar; 32]);
    let public = |scalar: u8| credentials_core::kem::public_half(&pem(scalar)).unwrap().0;
    let header =
        credentials_core::push_key::alert_aad(secret["key_id"].as_str().unwrap()).unwrap();
    let decode = |reply: &Value, member: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(reply[member].as_str().unwrap())
            .unwrap()
    };
    let longest = [b'x'; 2048];
    for text in [&b"A decision needs you"[..], b"", &longest] {
        let params = alert(SECOND, &secret, V3_INFO, Some(phone.clone()), text);
        let reply = rig.result(SENDER, OP_SEAL, params).await;
        assert_eq!(reply["key_id"], secret["key_id"], "{reply}");
        let (enc, ct) = (decode(&reply, "enc_b64"), decode(&reply, "ciphertext_b64"));
        assert_eq!(header.len() + enc.len() + ct.len(), text.len() + 57);
        assert_eq!(
            open_for_phone(&pem(0x55), &public(0x32), &own, &header, &enc, &ct).unwrap(),
            text
        );
        for (why, recipient, sender, secret) in [
            ("another phone's secret", 0x55, 0x32, &shared(0xc2, 0x22)),
            ("the secret of another key", 0x55, 0x32, &shared(0xc1, 0x11)),
            ("another sender", 0x55, 0x31, &own),
            ("another recipient", 0x56, 0x32, &own),
        ] {
            let opened =
                open_for_phone(&pem(recipient), &public(sender), secret, &header, &enc, &ct);
            assert!(opened.is_err(), "{why}");
        }
        // The two keys alone, which are enough for an alert of version 2, don't open it.
        let info = V3_INFO.as_bytes();
        let version_2 =
            credentials_core::kem::open_auth(&pem(0x55), &public(0x32), &enc, &ct, info, &header);
        assert!(version_2.is_err());
    }
    assert_eq!(
        rig.store
            .read_audit(None)
            .unwrap()
            .iter()
            .filter(|row| row.op == "seal" && row.actor == "reserved:prefrontal")
            .count(),
        3
    );
    // A recipient key whose shared secret would be all zeros.
    let mut params = alert(SECOND, &secret, V3_INFO, Some(phone), b"text");
    params["recipient_public_key_b64"] = json!(b64(&[0; 32]));
    let reply = rig.result(SENDER, OP_SEAL, params).await;
    assert_eq!(reply["error"]["code"], "invalid_recipient_key");
}

/// Every wrong way to ask for a seal with a phone's secret, on a key where the right way
/// works. Nothing is sealed and no audit row is written.
#[tokio::test]
async fn a_seal_with_a_phones_secret_is_refused_unless_everything_fits() {
    let rig = Rig::new(227).await;
    rig.store.create(FIRST, &fixed_key(0x31, None)).unwrap();
    rig.store.create(SECOND, &fixed_key(0x32, Some(0xc2))).unwrap();
    rig.store.create("kem:recipient:1", &fixed_key(0x32, None)).unwrap();
    for id in [FIRST, SECOND, "kem:recipient:1"] {
        rig.grant_seal(id);
    }
    let secret = derivation(0xc2, 0x32, PHONE_FP);
    let old = derivation(0xc1, 0x31, PHONE_FP);
    let others = derivation(0xc2, 0x32, OTHER_FP);
    let named = |fingerprint: &str, psk_id: &Value| {
        Some(json!({"fingerprint": fingerprint, "psk_id": psk_id}))
    };
    let right = named(PHONE_FP, &secret["psk_id"]);
    let good = alert(SECOND, &secret, V3_INFO, right.clone(), b"text");
    let audit = || rig.store.read_audit(None).unwrap().len();
    let before = audit();

    // Wrong parameters: an error frame without a class.
    let with = |member: &str, value: Value| {
        let mut params = good.clone();
        params[member] = value;
        params
    };
    let mut without_phone = alert("kem:recipient:1", &secret, V2_INFO, None, b"text");
    without_phone["phone"] = Value::Null;
    let mut wrong_key_id = [3u8; 9];
    wrong_key_id[1] ^= 1;
    for (why, params) in [
        ("v3 info without phone", alert(SECOND, &secret, V3_INFO, None, b"text")),
        ("v3 info on another key", alert("kem:recipient:1", &secret, V3_INFO, None, b"text")),
        ("phone with v2 info", alert(SECOND, &secret, V2_INFO, right.clone(), b"text")),
        ("phone with a longer info", with("info_b64", json!(b64(format!("{V3_INFO}/x").as_bytes())))),
        ("phone with an empty info", with("info_b64", json!(""))),
        ("phone for another key", alert("kem:recipient:1", &secret, V3_INFO, right.clone(), b"text")),
        ("null", with("phone", Value::Null)),
        ("null beside an ordinary seal", without_phone),
        ("no psk_id", with("phone", json!({"fingerprint": PHONE_FP}))),
        ("unknown member", with("phone", json!({"fingerprint": PHONE_FP, "psk_id": secret["psk_id"], "psk": "x"}))),
        ("uppercase", with("phone", json!({"fingerprint": OTHER_FP.to_uppercase(), "psk_id": secret["psk_id"]}))),
        ("short fingerprint", with("phone", json!({"fingerprint": &PHONE_FP[2..], "psk_id": secret["psk_id"]}))),
        ("long psk_id", with("phone", json!({"fingerprint": PHONE_FP, "psk_id": "00".repeat(9)}))),
        ("no aad", with("aad_b64", json!(""))),
        ("version 2 in the aad", with("aad_b64", json!(b64(&[2; 9])))),
        ("another key in the aad", with("aad_b64", json!(b64(&wrong_key_id)))),
    ] {
        let (kind, body) = rig.call(SENDER, OP_SEAL, params).await;
        assert_eq!(kind, FrameType::Error, "{why}: {body}");
        assert_eq!(body["code"], "invalid_params", "{why}");
        assert!(body.get("class").is_none(), "{why}");
    }

    let refusal = |code: &str, class: &str| json!({"error": {"code": code, "class": class}});
    for (why, params, expected) in [
        (
            "another secret id",
            with("phone", named(PHONE_FP, &old["psk_id"]).unwrap()),
            refusal("push_secret_unknown", "permanent"),
        ),
        (
            "another phone's secret id",
            with("phone", named(PHONE_FP, &others["psk_id"]).unwrap()),
            refusal("push_secret_unknown", "permanent"),
        ),
        (
            "a key without a root",
            alert(FIRST, &old, V3_INFO, named(PHONE_FP, &old["psk_id"]), b"text"),
            refusal("push_secret_unknown", "permanent"),
        ),
        (
            "a text over the limit",
            alert(SECOND, &secret, V3_INFO, right, &[b'x'; 2049]),
            refusal("seal_input_too_large", "context_overflow"),
        ),
    ] {
        assert_eq!(rig.result(SENDER, OP_SEAL, params).await, expected, "{why}");
    }
    // Without the grant the secret's state doesn't show.
    assert_eq!(
        rig.result(MODULE, OP_SEAL, good.clone()).await,
        uniform_not_found()["result"]
    );
    assert_eq!(audit(), before);
}

#[derive(Clone, Default)]
struct Capture(Arc<std::sync::Mutex<String>>);

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        self.0.lock().unwrap().push_str(&format!("{attrs:?}"));
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        self.0.lock().unwrap().push_str(&format!("{values:?}"));
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        self.0.lock().unwrap().push_str(&format!("{event:?}"));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Marked secrets are followed through every reply, log line and stored text. Only the
/// phone's own reply holds one, and never the root.
#[tokio::test]
async fn a_push_root_or_secret_is_in_no_other_reply_log_or_row() {
    let capture = Capture::default();
    // With only one subscriber alive, a log line that another test's thread reaches first
    // is switched off for all threads.
    let _second = tracing::Dispatch::new(Capture::default());
    let _capture = tracing::subscriber::set_default(capture.clone());
    let rig = Rig::new(226).await;
    rig.store.create(FIRST, &fixed_key(0x31, Some(0xc1))).unwrap();
    rig.store.fix_next_push_record_for_test(fixed_key(0x32, Some(0xc2)));

    // The log line comes once per phone and process, so use a phone that no other test serves.
    rig.stand
        .set_pairing(&format!("fed-phone:{UNPAIRED_FP}"), Some("pair-1"));

    let mut others = String::new();
    let mut phones = String::new();
    let id = json!({"credential_id": SECOND});
    for (channel, method, params) in [
        (SENDER, SENDER_KEY_NEXT, json!({})),
        (SENDER, SENDER_KEY_NEXT, json!({})),
        (SENDER, SENDER_KEYS_READ, json!({})),
        (SENDER, OP_PUBLIC_KEY, id.clone()),
        (SENDER, OP_STATUS, id.clone()),
        (SENDER, OP_LIST_SCOPED, json!({})),
        (SENDER, OP_GET_SCOPED, id.clone()),
        (APP, SECRETS_READ, json!({})),
        (UNPAIRED, SECRETS_READ, json!({})),
        (UNPAIRED, SECRETS_READ, json!({"x": 1})),
        (SENDER, SENDER_KEY_RETIRE, id),
        (SENDER, SENDER_KEY_RETIRE, json!({"credential_id": FIRST})),
    ] {
        let text = rig.call(channel, method, params.clone()).await.1.to_string();
        if (channel, params) == (UNPAIRED, json!({})) {
            phones.push_str(&text);
        } else {
            others.push_str(&text);
        }
    }
    let logged = capture.0.lock().unwrap().clone();
    assert!(logged.contains("a phone read its alert secrets"), "{logged}");
    let stored = format!(
        "{:?}{:?}",
        rig.store.read_audit(None).unwrap(),
        rig.store.recent_auth_events(100).unwrap()
    );
    let forms = |bytes: &[u8]| {
        let list: Vec<String> = bytes.iter().map(u8::to_string).collect();
        [
            sc_hex(bytes),
            URL_SAFE_NO_PAD.encode(bytes),
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes),
            list.join(", "),
            list.join(","),
        ]
    };
    for (root, scalar) in [(0xc1, 0x31), (0xc2, 0x32)] {
        let secret = derivation(root, scalar, UNPAIRED_FP);
        let psk = secret["psk_b64url"].as_str().unwrap();
        assert!(phones.contains(psk), "the phone gets its secret");
        for form in forms(&[root; ROOT_LEN]) {
            assert!(!phones.contains(&form), "a root left the vault");
        }
        let raw = URL_SAFE_NO_PAD.decode(psk).unwrap();
        for form in forms(&raw).iter().chain(&forms(&[root; ROOT_LEN])) {
            for (place, text) in [("reply", &others), ("log", &logged), ("row", &stored)] {
                assert!(!text.contains(form.as_str()), "found in a {place}");
            }
        }
    }
}
