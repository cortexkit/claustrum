//! Phone-route samples for the phone's Secrets page, recorded from the daemon's real
//! handlers: every reply comes from `AdminSurface::serve_phone`, the call the daemon's
//! phone-route dispatch makes, with a Connected Devices stand-in answering the pairing.
//!
//! - `phone-fleet-mixed-v1`: a fleet where the computer holding the secrets has switched
//!   to fleet permissions and another computer has not, the switch refusing the other
//!   order, a switch whose catch-up is pending, and a computer unpaired between the two
//!   switches.
//! - `phone-synced-change-v1`: the phone's deletes of a synced secret name, granted and
//!   refused.
//!
//! Each folder's README describes its cases. The tests regenerate `cases.json` and
//! `SHA256SUMS` when their environment variable is `1` and compare them byte for byte
//! otherwise.

use super::*;
use crate::federation::ingress::PhoneCaller;
use crate::secret_phone::{PhoneAnswer, BROKER_ACTION_TEST_CLOCK_MS, DELETE_OP, HOME_OP, LIST_OP};
use crate::OP_ADMIN_OP;
use credentials_core::agent_secret::SecretScope;
use credentials_core::federation::ApproverClass;
use credentials_core::test_support::secret_page as seed;
use serde_json::Map;
use subc_protocol::FrameType;

/// The fixed clock for every phone op.
const NOW: i64 = 1_766_000_000_000;
const FLEET: &str = "f1ee7000000000000000000000000001";
/// The computer whose vault holds the secrets before the switch.
const DESK: &str = "de5c0000000000000000000000000001";
/// A computer whose secrets home is the desk.
const LAPTOP: &str = "1a970000000000000000000000000002";
/// A third paired computer, unpaired between the two switches. Only its grants appear.
const STUDIO: &str = "57d10000000000000000000000000003";
/// The phone, paired to every computer.
const PHONE: &str = "9407e000000000000000000000000004";
const SECRET: &str = "deploy-key";
const INCARNATION: &str = "0123456789abcdef0123456789abcdef";
const PAIRED_DEVICES: &str = "callosum.paired_devices_read";
/// The members under which the vault writes values it draws at random.
const RANDOM_KEYS: [&str; 3] = ["request_id", "incarnation", "item_id"];

fn member(machine: &str) -> String {
    format!("fed-computer:{machine}")
}

fn scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "api.example.test".into(),
        path_prefix: Some("/v1".into()),
        location: "authorization_bearer".into(),
    }
}

/// The phone's key for one vault, registered with `secret.phone_keys_register`. It signs
/// the phone's deletes.
fn phone_signing_key() -> SigningKey {
    device_key(31)
}

fn b64(bytes: &[u8]) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

/// The JSON inside a `*_b64url` member, or `None` when it holds something else.
fn decoded_json(text: &str) -> Option<(Vec<u8>, Value)> {
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(text).ok()?;
    let value = serde_json::from_slice(&bytes).ok()?;
    Some((bytes, value))
}

/// One computer's vault, served through the daemon's admin surface, with its own
/// Connected Devices stand-in.
struct Vault {
    label: &'static str,
    pairing: String,
    f: Fixture,
}

impl Vault {
    /// A vault with this computer's member id and its secrets home: `None` for this vault
    /// itself, or the member id of the computer that holds them. `computers` are the other
    /// computers Connected Devices lists besides the phone.
    async fn new(
        label: &'static str,
        machine: &str,
        home: Option<&str>,
        computers: &[&str],
    ) -> Self {
        let f = Fixture::on_machine(machine).await;
        let store = &f.rig.store;
        store
            .set_federation_self_member_audited(
                &member(machine),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .set_secret_home_audited(
                Some(home.unwrap_or("self")),
                AuditCtx::admin(AuditOp::SecretHomeSet),
            )
            .unwrap();
        let vault = Self {
            label,
            pairing: format!("pair-{label}"),
            f,
        };
        vault.paired(computers);
        vault
    }

    /// Connected Devices lists the phone and `computers`.
    fn paired(&self, computers: &[&str]) {
        let mut devices =
            vec![json!({"class":"phone","fingerprint":PHONE,"pairing_id":self.pairing})];
        devices.extend(computers.iter().map(|computer| {
            json!({"class":"computer","fingerprint":computer,"pairing_id":format!("pair-{computer}")})
        }));
        self.f
            .answer(PAIRED_DEVICES, Reply::Ok(json!({ "devices": devices })));
    }

    fn store(&self) -> &Arc<EncryptedStore> {
        &self.f.rig.store
    }

    /// `method` on the phone's route; the reply as the route writes it, inside `result`.
    async fn phone(&self, method: &str, params: &Value) -> Value {
        let caller = PhoneCaller {
            class: ApproverClass::Phone,
            fingerprint: PHONE.into(),
            peer_build: Some("production".into()),
        };
        let PhoneAnswer::Reply(body) = self.f.rig.admin.serve_phone(&caller, method, params).await
        else {
            panic!("{method}: the phone route answers with a reply body");
        };
        crate::wrap_result(body)
    }

    /// One recorded phone call and its reply.
    async fn step(&self, method: &str, params: Value) -> Value {
        let reply = self.phone(method, &params).await;
        json!({"vault":self.label, "route":"phone",
            "request":{"method":method, "params":params}, "reply":reply})
    }

    async fn register_phone(&self) {
        let point = phone_signing_key().verifying_key().to_encoded_point(false);
        let approval_pub: String = point
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let params = json!({"deposit_pub":"10".repeat(32), "approval_pub":approval_pub});
        assert_eq!(
            self.phone("secret.phone_keys_register", &params).await,
            json!({"result":{"status":"stored"}}),
            "{}",
            self.label
        );
    }

    /// What the phone reads to decide where a change goes: `secret.home`, `secret.list`,
    /// and the statement request of a delete, which is served only where the change may
    /// be made.
    async fn reads(&self) -> Vec<Value> {
        vec![
            self.step(HOME_OP, json!({})).await,
            self.step(LIST_OP, json!({})).await,
            self.step(DELETE_OP, json!({"name": SECRET})).await,
        ]
    }

    /// The secrets switch's start, as `ck auth secret switch` sends it on the local
    /// operator's signed admin route, every installed reader confirmed. The sample records
    /// the op body, not its one-time MAC.
    async fn switch_start(&self) -> Value {
        let readers: Vec<&str> = crate::secret_switch_preflight::READERS
            .iter()
            .map(|(id, _)| *id)
            .collect();
        let op = json!({"op":"admin.secret_switch_start","v":2,"confirmed_readers":readers});
        let params = self.f.rig.signed_admin_params(&op).await;
        let frame = self.f.rig.request(OP_ADMIN_OP, params).await;
        let frame_type = if frame.header.ty == FrameType::Response {
            "response"
        } else {
            "error"
        };
        let reply: Value = serde_json::from_slice(&frame.body).unwrap();
        json!({"vault":self.label, "route":"admin",
            "request":{"method":OP_ADMIN_OP, "op_body":op}, "frame":frame_type, "reply":reply})
    }
}

/// A copy, kept by `vault`, of a grant on `computer` for an agent there.
fn copy(vault: &Vault, n: u8, computer: &str) {
    let input = seed::agent_grant_input(
        &format!("{n:02x}").repeat(16),
        computer,
        SECRET,
        &scope(),
        "agent_build",
        false,
        None,
    );
    seed::keep_inert_copy(vault.store(), FLEET, input, 1_765_000_000_000);
}

/// The reply of `step`, the `index`th recorded call of a case.
fn reply_of(steps: &[Value], index: usize) -> &Value {
    &steps[index]["reply"]["result"]
}

/// Values the vault draws at random (request ids, incarnations and sync item ids) are
/// replaced by fixed placeholders so the samples stay byte-stable. A statement inside a
/// `*_b64url` member is decoded, rewritten and encoded again, so each envelope's
/// `statement_sha256` is recomputed over the rewritten statement and each envelope is
/// signed again with the phone's key. Every other byte is as the vault wrote it.
#[derive(Default)]
struct Placeholders {
    /// Each random value and its placeholder, in order of first appearance.
    values: Vec<(String, String)>,
    /// Each statement's digest before and after the rewrite.
    digests: Vec<(String, String)>,
}

impl Placeholders {
    fn new(cases: &Value, fixed: &[&str]) -> Self {
        let mut placeholders = Self::default();
        placeholders.collect(cases, fixed);
        placeholders.collect_digests(cases);
        placeholders
    }

    fn collect(&mut self, value: &Value, fixed: &[&str]) {
        match value {
            Value::Object(members) => {
                for (key, member) in members {
                    match member.as_str() {
                        Some(text) if RANDOM_KEYS.contains(&key.as_str()) => {
                            if !fixed.contains(&text)
                                && !self.values.iter().any(|(seen, _)| seen == text)
                            {
                                let n = self.values.len() + 1;
                                let placeholder = if key == "request_id" {
                                    // Keep the ULID's time part, which the fixed clock sets.
                                    format!("{}{n:016}", &text[..10])
                                } else {
                                    format!("{n:032x}")
                                };
                                self.values.push((text.to_owned(), placeholder));
                            }
                        }
                        Some(text) if key.ends_with("_b64url") => {
                            if let Some((_, inner)) = decoded_json(text) {
                                self.collect(&inner, fixed);
                            }
                        }
                        _ => self.collect(member, fixed),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| self.collect(item, fixed)),
            _ => {}
        }
    }

    fn collect_digests(&mut self, value: &Value) {
        match value {
            Value::Object(members) => {
                for (key, member) in members {
                    match member.as_str().and_then(decoded_json) {
                        Some((bytes, statement)) if key == "statement_b64url" => {
                            let rewritten = serde_json::to_vec(&self.rewrite(&statement)).unwrap();
                            self.digests
                                .push((sha256_hex(&bytes), sha256_hex(&rewritten)));
                        }
                        _ => self.collect_digests(member),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| self.collect_digests(item)),
            _ => {}
        }
    }

    fn replace(&self, text: &str) -> Option<&str> {
        self.values
            .iter()
            .chain(&self.digests)
            .find(|(seen, _)| seen == text)
            .map(|(_, placeholder)| placeholder.as_str())
    }

    fn rewrite(&self, value: &Value) -> Value {
        match value {
            Value::Object(members) => {
                let mut rewritten = Map::new();
                for (key, member) in members {
                    let member = match member.as_str() {
                        Some(text) if key.ends_with("_b64url") && key != "signature_b64url" => {
                            match decoded_json(text) {
                                Some((bytes, inner)) => {
                                    // The vault encodes each blob as serde_json writes the
                                    // value, so encoding the rewrite the same way is faithful.
                                    assert_eq!(serde_json::to_vec(&inner).unwrap(), bytes);
                                    json!(b64(&serde_json::to_vec(&self.rewrite(&inner)).unwrap()))
                                }
                                None => member.clone(),
                            }
                        }
                        _ => self.rewrite(member),
                    };
                    rewritten.insert(key.clone(), member);
                }
                if let (Some(envelope), Some(_)) = (
                    rewritten.get("envelope_b64url").and_then(Value::as_str),
                    rewritten.get("signature_b64url"),
                ) {
                    let bytes = BASE64_URL_SAFE_NO_PAD.decode(envelope).unwrap();
                    let signature: Signature = phone_signing_key().sign(&bytes);
                    rewritten.insert(
                        "signature_b64url".into(),
                        json!(b64(signature.to_der().as_bytes())),
                    );
                }
                Value::Object(rewritten)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.rewrite(item)).collect())
            }
            Value::String(text) => json!(self.replace(text).unwrap_or(text)),
            other => other.clone(),
        }
    }

    /// Every string in `value`, including those inside decoded `*_b64url` members.
    fn strings(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Object(members) => members
                .values()
                .for_each(|member| Self::strings(member, found)),
            Value::Array(items) => items.iter().for_each(|item| Self::strings(item, found)),
            Value::String(text) => {
                if let Some((_, inner)) = decoded_json(text) {
                    Self::strings(&inner, found);
                }
                found.push(text.clone());
            }
            _ => {}
        }
    }

    /// Rewrite `cases`, then check that no random value is left and no secret value
    /// appears anywhere.
    fn apply(cases: &Value, fixed: &[&str]) -> Value {
        let placeholders = Self::new(cases, fixed);
        let rewritten = placeholders.rewrite(cases);
        let mut strings = Vec::new();
        Self::strings(&rewritten, &mut strings);
        for text in &strings {
            assert!(
                placeholders.values.iter().all(|(seen, _)| seen != text),
                "a random value is left in the samples: {text}"
            );
            for forbidden in ["canary", "material", "payload"] {
                assert!(
                    !text.contains(forbidden),
                    "the samples carry {forbidden}: {text}"
                );
            }
        }
        rewritten
    }
}

/// Write `cases.json` and `SHA256SUMS` under `folder` when `emit` is `1`; otherwise
/// compare both files byte for byte.
fn pin(folder: &str, emit: &str, cases: &Value) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(folder);
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    let sums = format!("{}  cases.json\n", sha256_hex(bytes.as_bytes()));
    for (name, expected) in [("cases.json", bytes), ("SHA256SUMS", sums)] {
        let path = dir.join(name);
        if std::env::var(emit).as_deref() == Ok("1") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, expected).unwrap();
        } else {
            let actual = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            assert!(
                actual == expected.as_bytes(),
                "{} differs from the phone sample producer's output",
                path.display()
            );
        }
    }
}

/// One case: the calls the phone (or the operator) made, in order.
fn case(steps: Vec<Value>) -> Value {
    json!({ "steps": steps })
}

/// The members and secrets homes behind `phone-fleet-mixed-v1`.
fn mixed_rig() -> Value {
    json!({
        "fleet_id": FLEET,
        "phone": {"fingerprint": PHONE, "build": "production"},
        "vaults": {
            "desk": {"member_id": member(DESK), "secrets_home": "self",
                "connected_devices": ["phone", member(LAPTOP), member(STUDIO)]},
            "laptop": {"member_id": member(LAPTOP), "secrets_home": member(DESK),
                "connected_devices": ["phone", member(DESK), member(STUDIO)]},
        },
        "secret": {"name": SECRET, "incarnation": INCARNATION},
    })
}

/// The desk holds the secrets and switches first; the laptop's secrets home is the desk.
/// The phone is paired to both. The studio is a third paired computer that only holds
/// grants, unpaired after the desk's switch and before the laptop's.
#[tokio::test]
async fn phone_fleet_mixed_samples_are_pinned() {
    BROKER_ACTION_TEST_CLOCK_MS.set(Some(NOW));
    let desk = Vault::new("desk", DESK, None, &[LAPTOP, STUDIO]).await;
    let laptop = Vault::new("laptop", LAPTOP, Some(&member(DESK)), &[DESK, STUDIO]).await;
    seed::agent_secret(desk.store(), SECRET, INCARNATION, &scope());
    // Before the switch only the secrets home takes the phone's keys.
    desk.register_phone().await;
    let mut cases = Map::new();

    // The laptop switches first: refused until its sync status reports the desk as `fleet`.
    let mut steps = vec![laptop.switch_start().await];
    assert_eq!(steps[0]["frame"], "error", "{}", steps[0]);
    assert!(
        steps[0]["reply"]["message"]
            .as_str()
            .unwrap()
            .starts_with("home_not_switched/permanent"),
        "{}",
        steps[0]
    );
    steps.extend(desk.reads().await);
    steps.extend(laptop.reads().await);
    assert!(reply_of(&steps, 1).get("mode").is_none());
    assert_eq!(reply_of(&steps, 4)["home"], false);
    assert_eq!(
        reply_of(&steps, 5)["error"]["code"],
        "secret_home_elsewhere"
    );
    assert_eq!(
        reply_of(&steps, 6)["error"]["code"],
        "secret_home_elsewhere"
    );
    cases.insert("1_laptop_first_refused".into(), case(steps));

    // The desk switches. Until a catch-up receipt arrives, its page lists no grant or copy.
    seed::switched(desk.store(), FLEET, false);
    copy(&desk, 0x10, LAPTOP);
    copy(&desk, 0x11, STUDIO);
    let mut steps = desk.reads().await;
    steps.extend(laptop.reads().await);
    assert_eq!(reply_of(&steps, 0)["mode"], "fleet");
    assert_eq!(reply_of(&steps, 1)["catch_up"], json!({"complete": false}));
    assert!(reply_of(&steps, 1).get("other_computers").is_none());
    assert_eq!(reply_of(&steps, 2)["status"], "approval_required");
    assert_eq!(reply_of(&steps, 3)["home"], false);
    cases.insert("2_desk_switched_catch_up_pending".into(), case(steps));

    // The catch-up completes on the desk; the laptop has not switched.
    desk.store().fleet_records_caught_up(FLEET, 1).unwrap();
    let mut steps = desk.reads().await;
    steps.extend(laptop.reads().await);
    steps.push(laptop.switch_start().await);
    assert_eq!(reply_of(&steps, 1)["catch_up"], json!({"complete": true}));
    assert_eq!(
        reply_of(&steps, 1)["other_computers"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        reply_of(&steps, 4)["error"]["code"],
        "secret_home_elsewhere"
    );
    assert_eq!(steps[6]["frame"], "error");
    cases.insert("3_desk_switched_laptop_forwarded".into(), case(steps));

    // The studio is unpaired: Connected Devices no longer lists it on either vault.
    desk.paired(&[LAPTOP]);
    laptop.paired(&[DESK]);
    let mut steps = desk.reads().await;
    steps.extend(laptop.reads().await);
    // Nothing on either vault reacts to the unpairing: the desk still lists the copy of the
    // studio's grant it keeps, unconfirmed as before.
    assert_eq!(
        reply_of(&steps, 1)["other_computers"][1]["computer"],
        member(STUDIO)
    );
    assert_eq!(
        steps[..3],
        cases["3_desk_switched_laptop_forwarded"]["steps"]
            .as_array()
            .unwrap()[..3]
    );
    cases.insert("4_studio_unpaired".into(), case(steps));

    // The laptop switches after the unpairing. The secret sync has copied the secret to it,
    // and the phone registers its keys there now that the laptop serves its own page.
    seed::switched(laptop.store(), FLEET, true);
    seed::agent_secret(laptop.store(), SECRET, INCARNATION, &scope());
    laptop.register_phone().await;
    let mut steps = laptop.reads().await;
    steps.extend(desk.reads().await);
    assert_eq!(reply_of(&steps, 0)["mode"], "fleet");
    assert_eq!(reply_of(&steps, 2)["status"], "approval_required");
    cases.insert("5_laptop_switched_after_unpair".into(), case(steps));

    let cases = json!({"rig": mixed_rig(), "cases": cases});
    let cases = Placeholders::apply(&cases, &[INCARNATION]);
    pin(
        "phone-fleet-mixed-v1",
        "CK_EMIT_PHONE_FLEET_MIXED_VECTORS",
        &cases,
    );
}

/// The synced name the phone deletes in `phone-synced-change-v1`.
const SYNCED: &str = "team-key";
/// This vault's Computer Box ID; the desk learns it from the first sync list it applies.
const DESK_BOX: &str = "de5c00000000000000000000000000bb";
/// The sync items the laptop and the studio publish for [`SYNCED`].
const LAPTOP_ITEM: &str = "1a970000000000000000000000000011";
const STUDIO_ITEM: &str = "57d10000000000000000000000000011";

/// A version of [`SYNCED`] that `owner` publishes. The value is a test-only placeholder
/// that differs for each owner and version.
fn synced_item(item_id: &str, owner: &str, version: u64) -> Value {
    synced_value(
        item_id,
        owner,
        version,
        &format!("{owner}-v{version}-canary"),
    )
}

/// A version of [`SYNCED`] that `owner` publishes with the given test-only value, so two
/// computers can publish the same value.
fn synced_value(item_id: &str, owner: &str, version: u64, value: &str) -> Value {
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    let value = value.to_owned();
    let frame = deposit_plaintext(&SecretMaterial::ApiKey(value.into_bytes().into()));
    json!({"item_id":item_id, "owner":owner, "created_at_ms":NOW - 60_000,
        "name":{"domain":"secret","id":SYNCED}, "version":version,
        "value":{"kind":"agent_api_key",
            "scope":{"host":"api.example.test","path_prefix":"/v1","location":"authorization_bearer"},
            "material":base64::engine::general_purpose::STANDARD.encode(frame.expose())}})
}

/// Apply `owner`'s verified sync list at `generation`, as the sync reader would.
fn publish(vault: &Vault, owner: &str, generation: u64, items: Vec<Value>) {
    use credentials_core::store::{SyncApplyOutcome, SyncReadContext};
    let list = json!({"kind":"list", "generation":generation.to_string(), "items":items,
        "notes":[], "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
    let context = SyncReadContext {
        fingerprint: owner,
        stream_key: "fixture",
        writer_box: owner,
        own_box: DESK_BOX,
        generation,
    };
    assert_eq!(
        vault
            .store()
            .apply_verified_sync_list(&context, &serde_json::to_vec(&list).unwrap())
            .unwrap(),
        SyncApplyOutcome::Applied
    );
}

/// The phone's signed answer to a delete statement: the envelope over the statement the
/// vault issued, signed with the phone's key for this vault.
fn signed_delete(request: &Value) -> Value {
    let statement = decoded(&request["statement_b64url"]);
    let bytes = ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![ApprovalItem {
            request_id: request["request_id"].as_str().unwrap().into(),
            statement_sha256: sha256_hex(&statement),
        }],
        decision: "delete".into(),
        duration: "none".into(),
        grant_expires_at_ms: request["expires_at_ms"].as_u64().unwrap(),
        device_fingerprint: PHONE.into(),
        issued_at_ms: u64::try_from(NOW).unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let signature: Signature = phone_signing_key().sign(&bytes);
    json!({"envelope_b64url":b64(&bytes), "signature_b64url":b64(signature.to_der().as_bytes())})
}

/// The statement inside a delete request's reply.
fn statement_of(step: &Value) -> Value {
    serde_json::from_slice(&decoded(&step["reply"]["result"]["statement_b64url"])).unwrap()
}

/// The desk after its switch, the phone's keys registered: each case starts from its own.
async fn synced_vault() -> Vault {
    let desk = Vault::new("desk", DESK, None, &[LAPTOP, STUDIO]).await;
    seed::switched(desk.store(), FLEET, true);
    desk.register_phone().await;
    desk
}

/// The phone's statement request for [`SYNCED`], then its signed answer to the statement.
async fn delete_request(vault: &Vault) -> Value {
    let step = vault.step(DELETE_OP, json!({ "name": SYNCED })).await;
    assert_eq!(
        step["reply"]["result"]["status"], "approval_required",
        "{step}"
    );
    step
}

/// How many statements the vault holds for answers still to come.
fn pending_requests(vault: &Vault) -> i64 {
    vault
        .f
        .rig
        .db()
        .query_row("SELECT COUNT(*) FROM secret_pending_requests", [], |r| {
            r.get(0)
        })
        .unwrap()
}

async fn delete_commit(vault: &Vault, request: &Value) -> Value {
    vault
        .step(DELETE_OP, signed_delete(&request["reply"]["result"]))
        .await
}

/// The members and secrets homes behind `phone-synced-change-v1`.
fn synced_rig() -> Value {
    json!({
        "fleet_id": FLEET,
        "phone": {"fingerprint": PHONE, "build": "production"},
        "vaults": {
            "desk": {"member_id": member(DESK), "secrets_home": "self", "mode": "fleet",
                "computer_box_id": DESK_BOX,
                "connected_devices": ["phone", member(LAPTOP), member(STUDIO)]},
        },
        "publishers": {"laptop": {"box": LAPTOP, "item_id": LAPTOP_ITEM},
            "studio": {"box": STUDIO, "item_id": STUDIO_ITEM}},
        "secret": {"name": SYNCED},
    })
}

/// The phone's deletes of a synced secret on a vault that uses fleet permissions. The phone
/// route has no operation that replaces a secret's value: `secret.deposit` and `key.deposit`
/// refuse a name that already exists, so a delete is the only change the phone makes to a
/// synced name.
#[tokio::test]
async fn phone_synced_change_samples_are_pinned() {
    BROKER_ACTION_TEST_CLOCK_MS.set(Some(NOW));
    let mut cases = Map::new();

    // One synced version, reviewed and deleted.
    let desk = synced_vault().await;
    publish(&desk, LAPTOP, 1, vec![synced_item(LAPTOP_ITEM, LAPTOP, 1)]);
    let list = desk.step(LIST_OP, json!({})).await;
    let request = delete_request(&desk).await;
    let statement = statement_of(&request);
    assert_eq!(statement["v"], "ck-secret-delete-statement/v2");
    assert_eq!(statement["all_computers"], true);
    assert_eq!(
        statement["items"],
        json!([{"item_id":LAPTOP_ITEM,"version":1}])
    );
    let commit = delete_commit(&desk, &request).await;
    assert_eq!(
        commit["reply"]["result"]["results"][0]["outcome"], "granted",
        "{commit}"
    );
    let after = desk.step(LIST_OP, json!({})).await;
    cases.insert(
        "delete_granted".into(),
        case(vec![list, request, commit, after]),
    );

    // The laptop publishes a new version between the statement and the answer.
    let desk = synced_vault().await;
    publish(&desk, LAPTOP, 1, vec![synced_item(LAPTOP_ITEM, LAPTOP, 1)]);
    let list = desk.step(LIST_OP, json!({})).await;
    let request = delete_request(&desk).await;
    publish(&desk, LAPTOP, 2, vec![synced_item(LAPTOP_ITEM, LAPTOP, 2)]);
    let commit = delete_commit(&desk, &request).await;
    assert_eq!(
        commit["reply"]["result"]["error"]["code"], "not_found",
        "{commit}"
    );
    let again = delete_request(&desk).await;
    assert_eq!(
        statement_of(&again)["items"],
        json!([{"item_id":LAPTOP_ITEM,"version":2}])
    );
    cases.insert(
        "delete_refused_stale_set".into(),
        case(vec![list, request, commit, again]),
    );

    // A statement issued while the name was not synced yet carries no reviewed set. Once
    // the vault learns its Computer Box ID the name is synced, and that answer is outdated.
    let desk = synced_vault().await;
    {
        use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
        let material = deposit_plaintext(&SecretMaterial::ApiKey(b"local-canary".to_vec().into()));
        desk.store()
            .secret_put_audited(
                &SecretPut {
                    name: SYNCED.into(),
                    kind: "agent_api_key".into(),
                    host: Some("api.example.test".into()),
                    path_prefix: Some("/v1".into()),
                    location: Some("authorization_bearer".into()),
                    origin: None,
                    rules: None,
                    origins: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: b64(material.expose()),
                },
                "fixture",
            )
            .unwrap();
    }
    let list = desk.step(LIST_OP, json!({})).await;
    let request = delete_request(&desk).await;
    assert_eq!(statement_of(&request)["v"], "ck-secret-delete-statement/v1");
    publish(&desk, LAPTOP, 1, vec![]);
    let commit = delete_commit(&desk, &request).await;
    assert_eq!(
        commit["reply"]["result"]["error"]["code"], "statement_outdated",
        "{commit}"
    );
    let again = delete_request(&desk).await;
    assert_eq!(statement_of(&again)["v"], "ck-secret-delete-statement/v2");
    cases.insert(
        "delete_refused_statement_outdated".into(),
        case(vec![list, request, commit, again]),
    );

    // Two computers published different versions and nobody has chosen one yet. A delete
    // waits until one is chosen, so the vault issues no statement at all.
    let desk = synced_vault().await;
    publish(&desk, LAPTOP, 1, vec![synced_item(LAPTOP_ITEM, LAPTOP, 1)]);
    publish(&desk, STUDIO, 1, vec![synced_item(STUDIO_ITEM, STUDIO, 1)]);
    let list = desk.step(LIST_OP, json!({})).await;
    let pending = pending_requests(&desk);
    let request = desk.step(DELETE_OP, json!({ "name": SYNCED })).await;
    assert_eq!(
        request["reply"]["result"]["error"],
        json!({"code":"sync_conflict_unresolved","class":"permanent"}),
        "{request}"
    );
    assert_eq!(pending_requests(&desk), pending, "no statement is stored");
    cases.insert(
        "delete_refused_two_versions".into(),
        case(vec![list, request]),
    );

    // Two computers published the same value: the statement names both versions, and the
    // signed answer deletes the name.
    let desk = synced_vault().await;
    publish(
        &desk,
        LAPTOP,
        1,
        vec![synced_value(LAPTOP_ITEM, LAPTOP, 1, "shared-canary")],
    );
    publish(
        &desk,
        STUDIO,
        1,
        vec![synced_value(STUDIO_ITEM, STUDIO, 1, "shared-canary")],
    );
    let list = desk.step(LIST_OP, json!({})).await;
    let request = delete_request(&desk).await;
    assert_eq!(
        statement_of(&request)["items"],
        json!([{"item_id":LAPTOP_ITEM,"version":1}, {"item_id":STUDIO_ITEM,"version":1}])
    );
    let commit = delete_commit(&desk, &request).await;
    assert_eq!(
        commit["reply"]["result"]["results"][0]["outcome"], "granted",
        "{commit}"
    );
    let after = desk.step(LIST_OP, json!({})).await;
    cases.insert(
        "delete_granted_identical_copies".into(),
        case(vec![list, request, commit, after]),
    );

    let cases = json!({"rig": synced_rig(), "cases": cases});
    let cases = Placeholders::apply(&cases, &[LAPTOP_ITEM, STUDIO_ITEM]);
    pin(
        "phone-synced-change-v1",
        "CK_EMIT_PHONE_SYNCED_CHANGE_VECTORS",
        &cases,
    );
}

/// A statement issued before the computers' values diverged is still answered with
/// `sync_conflict_unresolved`. A peer cannot change a value without a new version, and a
/// new version makes the reviewed set stale, so the statement here is the one a build that
/// issued statements over differing values would have stored: the laptop's statement,
/// rewritten to name the studio's version as well.
#[tokio::test]
async fn phone_delete_answer_still_refuses_a_conflict_the_statement_did_not_see() {
    BROKER_ACTION_TEST_CLOCK_MS.set(Some(NOW));
    let desk = synced_vault().await;
    publish(&desk, LAPTOP, 1, vec![synced_item(LAPTOP_ITEM, LAPTOP, 1)]);
    let mut request = delete_request(&desk).await;
    publish(&desk, STUDIO, 1, vec![synced_item(STUDIO_ITEM, STUDIO, 1)]);
    let mut statement = statement_of(&request);
    statement["items"] =
        json!([{"item_id":LAPTOP_ITEM,"version":1}, {"item_id":STUDIO_ITEM,"version":1}]);
    let bytes = serde_json::to_vec(&statement).unwrap();
    let rewritten = desk
        .f
        .rig
        .db()
        .execute(
            "UPDATE secret_pending_requests SET statement_bytes=?1, statement_sha256=?2
             WHERE request_id=?3",
            rusqlite::params![
                bytes,
                sha256_hex(&bytes),
                request["reply"]["result"]["request_id"].as_str().unwrap()
            ],
        )
        .unwrap();
    assert_eq!(rewritten, 1);
    request["reply"]["result"]["statement_b64url"] = json!(b64(&bytes));
    let commit = delete_commit(&desk, &request).await;
    assert_eq!(
        commit["reply"]["result"]["error"]["code"], "sync_conflict_unresolved",
        "{commit}"
    );
    assert_eq!(
        desk.step(LIST_OP, json!({})).await["reply"]["result"]["secrets"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "nothing is deleted"
    );
}
