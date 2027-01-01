//! Fleet `secret.ssh_sign`: the local-only card a fleet vault files when it holds no grant,
//! its settlement through the local answer paths, and Approvals' recorded fleet statement
//! samples replayed byte for byte.

use super::{
    prepare, sql_i64, ssh_destination, CardSubject, FleetCardMode, FleetRecordTransaction,
};
use crate::agent_secret::{
    self, ApprovalEnvelope, ApprovalItem, AskingScope, LocalUse, SecretSender, SecretSshSign,
    SecretUse, SshUserauth, UseTarget,
};
use crate::audit::{AuditCtx, AuditOp};
use crate::fleet_record_guard::{FleetKeyBook, FleetRecordGuard, KeyBookSnapshot};
use crate::record::{AgentSsh, AgentSshTarget, CredentialKind, VaultRecord};
use crate::store::fleet_records::{DeviceObservation, DeviceSnapshot};
use crate::store::store_agent_secrets::{DesktopApprovalCheck, DesktopApprovalOp};
use crate::store::{grant_provenance, sha256_hex_of_bytes, taxonomy_tests::rig, EncryptedStore};
use crate::test_support::TestTempDir;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};

#[path = "store_fleet_agent_card_held_tests.rs"]
mod held_card_tests;
#[path = "store_fleet_agent_hour_answer_only_tests.rs"]
mod hour_answer_only_tests;
#[path = "store_fleet_agent_hour_creation_tests.rs"]
mod hour_creation_tests;
#[path = "store_fleet_agent_hour_identity_tests.rs"]
mod hour_identity_tests;
#[path = "store_fleet_agent_hour_sending_tests.rs"]
mod hour_sending_tests;
#[path = "store_fleet_agent_hour_settlement_tests.rs"]
mod hour_settlement_tests;
#[path = "store_fleet_agent_card_sign_in_tests.rs"]
mod sign_in_card_tests;

const NOW: i64 = 1_700_000_000_000;
/// The computer Approvals' SSH and sudo samples name as the issuing vault.
const SSH_MACHINE: &str = "22222222222222222222222222222222";
const SAMPLE_MEMBER: &str = "fed-computer:11111111111111111111111111111111";
const DISTINCT_MEMBER: &str = "fed-computer:44444444444444444444444444444444";
const SUDO_MACHINE: &str = SSH_MACHINE;
const FLEET: &str = "0000000000000000000000000000000f";
const KEY: &str = "signing:local-use-vector";
const KEY_INCARNATION: &str = "000000000000000000000000000000cd";
const SUDO_INCARNATION: &str = "000000000000000000000000000000ab";
const SAMPLES: &str = "tests/fixtures/secret-use-fleet-statements-v1.9";
/// The sha256 of the samples' `SHA256SUMS`, as Approvals (Cingulate) published it with
/// the `secret-use-fleet-statements-v1.9` tag (commit `cd974d8`).
const SUMS_SHA256: &str = "6aedebca41f6bc7d327cd52a10a0a9479ff4be599e7b2a1456a78d5f014a0e78";

fn recorded(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(SAMPLES)
            .join(name),
    )
    .unwrap()
}

/// A sample, checked against the digest the pinned `SHA256SUMS` records for it. A test that
/// compares only the parsed JSON would miss a changed byte of whitespace; this check fails
/// on any changed byte.
fn pinned_json(name: &str) -> Value {
    let sums = recorded("SHA256SUMS");
    assert_eq!(sha256_hex_of_bytes(&sums), SUMS_SHA256);
    let digest = String::from_utf8(sums)
        .unwrap()
        .lines()
        .find_map(|line| {
            let (digest, file) = line.split_once("  ")?;
            (file == name).then(|| digest.to_owned())
        })
        .unwrap_or_else(|| panic!("SHA256SUMS lists {name}"));
    let bytes = recorded(name);
    assert_eq!(sha256_hex_of_bytes(&bytes), digest, "{name}");
    serde_json::from_slice(&bytes).unwrap()
}

fn recorded_json(name: &str) -> Value {
    serde_json::from_slice(&recorded(name)).unwrap()
}

fn decoded(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap()
}

/// The seed of the samples' signing key.
const KEY_SEED: u8 = 11;

fn signing_pem(seed: u8) -> String {
    // RFC 8410 PKCS#8 v1 with a fixed test-only Ed25519 seed.
    let mut der = vec![
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ];
    der.extend_from_slice(&[seed; 32]);
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der)
    )
}

/// SSH userauth bytes for `alice`, signed with the key from `seed`.
fn userauth(seed: u8) -> Vec<u8> {
    fn string(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }
    let public = crate::signing::public_key_ed25519(&signing_pem(seed)).unwrap();
    let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    for pair in public.public_key_hex.as_bytes().as_chunks::<2>().0 {
        blob.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    let mut data = vec![];
    string(&mut data, &[0x42; 32]);
    data.push(50);
    for field in [b"alice".as_slice(), b"ssh-connection", b"publickey"] {
        string(&mut data, field);
    }
    data.push(1);
    string(&mut data, b"ssh-ed25519");
    string(&mut data, &blob);
    data
}

/// The approving device's consent key. Its fingerprint is the one Approvals' samples sign with.
fn approver() -> SigningKey {
    SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}

/// Another paired device, which only the tests about a changing key book list.
fn second_device() -> SigningKey {
    SigningKey::from_bytes((&[12u8; 32]).into()).unwrap()
}

fn approver_public() -> Vec<u8> {
    approver()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn approver_fingerprint() -> String {
    cortexkit_fleet_records::fingerprint(&approver_public())
}

fn asking() -> AskingScope {
    AskingScope {
        owner: "reserved:prefrontal-core".into(),
        kind: "head".into(),
        scope_ref: "H".into(),
        epoch: 7,
    }
}

fn ssh_call() -> SecretSshSign {
    ssh_call_to(22, KEY_SEED)
}

/// A request to sign as `alice` on 127.0.0.1 at `port`, with the key from `seed`.
fn ssh_call_to(port: u16, seed: u8) -> SecretSshSign {
    SecretSshSign {
        key: KEY.into(),
        sender: SecretSender::Aft,
        scope: asking(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some("agent-A".into()),
        local_use: LocalUse::from_value(&json!({"program":"ssh","use":"ssh_sign",
            "target":{"user":"alice","host":"127.0.0.1","port":port},
            "command":"ssh alice@127.0.0.1","workdir":"/home/alice"}))
        .unwrap(),
        data: SshUserauth::parse(userauth(seed)).unwrap(),
    }
}

fn execute(store: &EncryptedStore, sql: &str) {
    store.fenced_write(|tx| tx.execute_batch(sql)).unwrap();
}

fn count(store: &EncryptedStore, sql: &str) -> i64 {
    store
        .store
        .with_conn(|c| c.query_row(sql, [], |r| r.get(0)))
        .unwrap()
}

/// A fleet vault on `machine` with the samples' enrolled SSH key and one paired approver.
fn setup(tag: &str, machine: &str) -> (TestTempDir, EncryptedStore) {
    let (root, store) = rig(tag, 71);
    store
        .set_federation_self_member_audited(
            SAMPLE_MEMBER,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    store
        .create(
            KEY,
            &VaultRecord::new_static(
                CredentialKind::SigningKey,
                "test",
                signing_pem(KEY_SEED).into_bytes(),
                None,
            ),
        )
        .unwrap();
    store.force_credential_incarnation_for_test(KEY, KEY_INCARNATION);
    store
        .set_agent_ssh_audited(KEY, Some(enrollment()), "admin")
        .unwrap();
    execute(
        &store,
        &format!(
            "UPDATE secret_permission_state SET mode='fleet';
             INSERT INTO settings (name,value,updated_at_ms) VALUES ('fleet.current','{FLEET}',0);
             INSERT OR IGNORE INTO settings (name,value,updated_at_ms)
                 VALUES ('access.answers_cursor','0',0);"
        ),
    );
    // Count the approver before any card records the registration generations it accepts.
    keys(&store, machine);
    store.fleet_records_caught_up(FLEET, 0).unwrap();
    (root, store)
}

fn reopen_caught_up(root: &TestTempDir, store: EncryptedStore, fleet: &str) -> EncryptedStore {
    drop(store);
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = crate::test_support::open_ready_sqlite(&descriptor).unwrap();
    let store = EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([71; 32])).unwrap();
    // Restart clears in-process admission. These tests stand in for Connected Devices
    // delivering the same fleet key book before the next credential request.
    store.fleet_records_caught_up(fleet, 0).unwrap();
    store
}

fn keys(store: &EncryptedStore, machine: &str) -> FleetKeyBook {
    keys_with_second(store, machine, None, 20)
}

/// The key book after a read listing the approver, and [`second_device`] if it joined the
/// fleet at `second_since`.
fn keys_with_second(
    store: &EncryptedStore,
    machine: &str,
    second_since: Option<u64>,
    observed_at_ms: u64,
) -> FleetKeyBook {
    device_snapshot(second_since, observed_at_ms)
        .reconcile(store, &FleetRecordGuard::new(machine.into()))
        .unwrap()
}

fn device_snapshot(second_since: Option<u64>, observed_at_ms: u64) -> KeyBookSnapshot {
    let device = |fingerprint: &str, key: &SigningKey, fleet_since_ms| {
        let public = key.verifying_key().to_encoded_point(false);
        DeviceObservation {
            device_fingerprint: fingerprint.into(),
            pairing_id: "fixture-pairing".into(),
            approval_key_fingerprint: cortexkit_fleet_records::fingerprint(public.as_bytes()),
            approval_public_key: Some(public.as_bytes().to_vec()),
            fleet_records: true,
            fleet_since_ms,
        }
    };
    let mut devices = vec![device("00000000000000000000000000000009", &approver(), 1)];
    devices.extend(
        second_since
            .map(|since| device("0000000000000000000000000000000b", &second_device(), since)),
    );
    KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices,
            own_apps: Vec::new(),
            self_app: None,
            removed_from_account: false,
            left_out: Default::default(),
        },
        paired_boxes: Default::default(),
        peer_versions: vec![],
        observed_at_ms,
    }
}

fn sign(store: &EncryptedStore) -> Value {
    sign_with(store, &ssh_call())
}

fn sign_with(store: &EncryptedStore, call: &SecretSshSign) -> Value {
    sign_at(store, call, NOW).unwrap()
}

/// The reply to `call`. For `approval_required`, only the status is returned, after a check
/// that the other members name the open card that asks for exactly this call.
fn sign_at(
    store: &EncryptedStore,
    call: &SecretSshSign,
    now: i64,
) -> Result<Value, agent_secret::SecretUseRefusal> {
    let reply = store
        .secret_ssh_sign_on_machine(call, SSH_MACHINE, &call.scope, || now)?
        .reply;
    if reply["status"] != "approval_required" {
        return Ok(reply);
    }
    let (active, scope, ends, statement): (bool, String, i64, Vec<u8>) = store
        .store
        .with_conn(|c| {
            c.query_row(
                "SELECT c.active, c.asking_ref, COALESCE(c.answer_until_ms, c.expires_at_ms),
                        f.statement_bytes
                   FROM secret_agent_cards c JOIN secret_filed_requests f USING(request_id)
                  WHERE c.request_id = ?1",
                [reply["request_id"].as_str().unwrap()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
        })
        .unwrap();
    let statement: Value = serde_json::from_slice(&statement).unwrap();
    assert!(active);
    assert_eq!(scope, call.scope.scope_ref);
    assert_eq!(statement["agent_id"].as_str(), call.agent_id.as_deref());
    for (member, value) in call.local_use.members().as_object().unwrap() {
        assert_eq!(&statement[member], value, "{member}");
    }
    assert_eq!(
        reply,
        json!({"status":"approval_required", "request_id":statement["request_id"],
            "expires_at_ms":ends})
    );
    Ok(approval_required())
}

/// The key may sign as `alice` on 127.0.0.1 at ports 22 and 2222.
fn enrollment() -> AgentSsh {
    AgentSsh {
        targets: [22, 2222]
            .map(|port| AgentSshTarget {
                user: Some("alice".into()),
                host: "127.0.0.1".into(),
                port: Some(port),
            })
            .into(),
    }
}

fn assert_signed(reply: &Value) {
    assert_eq!(reply["status"], "signed", "{reply}");
    assert_eq!(decoded(&reply["signature_b64url"]).len(), 64);
}

fn approval_required() -> Value {
    json!({"status":"approval_required"})
}

/// The request id and statement bytes of the vault's only open card.
fn open_card(store: &EncryptedStore) -> (String, Vec<u8>) {
    store
        .store
        .with_conn(|c| {
            c.query_row(
                "SELECT c.request_id, f.statement_bytes FROM secret_agent_cards c
                   JOIN secret_filed_requests f USING(request_id) WHERE c.active = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap()
}

/// Give the vault's only open card the request id Approvals recorded, so the recorded
/// answer names it, and return the statement bytes the vault filed under that id. The
/// request id is the only random member of a filed statement. The recorded cards wait for ten
/// minutes, as every card did then, so the card gets that end too. An update of the vault
/// finds such cards open in its store and still has to take their answers.
fn adopt_request_id(store: &EncryptedStore, id: &str) -> Vec<u8> {
    let (filed, bytes) = open_card(store);
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    statement["request_id"] = json!(id);
    let ends = NOW + agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS;
    statement["request_expires_at_ms"] = json!(ends);
    let bytes = serde_json::to_vec(&statement).unwrap();
    store
        .fenced_write(|tx| {
            tx.execute_batch("PRAGMA defer_foreign_keys = ON")?;
            tx.execute(
                "UPDATE secret_filed_requests SET request_id=?1, statement_bytes=?2, statement_sha256=?3,
                        request_expires_at_ms=?5
                  WHERE request_id=?4",
                rusqlite::params![id, bytes, sha256_hex_of_bytes(&bytes), filed, ends],
            )?;
            tx.execute(
                "UPDATE secret_agent_cards SET request_id=?1, expires_at_ms=?3 WHERE request_id=?2",
                rusqlite::params![id, filed, ends],
            )
        })
        .unwrap();
    bytes
}

/// Send the card to Approvals as the filing pass does, which records the approver's
/// registration generation, and return the body sent.
fn file_with_approvals(store: &EncryptedStore, id: &str, card_id: &str) -> Value {
    let attempt = store
        .claim_agent_card_filing(id, NOW, false, false)
        .unwrap()
        .unwrap();
    store
        .record_agent_card_filing(id, Some(card_id), false, false)
        .unwrap();
    attempt.body
}

/// Check the generated ID in the filing, then replace it with Approvals' recorded ID so
/// the recorded answers can be replayed against the vault's own statement bytes.
fn file_under_recorded_ids(store: &EncryptedStore, id: &str, card_id: &str) -> (Value, Vec<u8>) {
    let (generated, statement) = open_card(store);
    let adopted = adopt_request_id(store, id);
    let mut body = file_with_approvals(store, id, card_id);
    assert_eq!(body["dedup_key"], generated);
    body["dedup_key"] = json!(id);
    let items = body["secret_use"]["items"].as_array_mut().unwrap();
    assert_eq!(items.len(), 1);
    let item = &mut items[0];
    assert_eq!(item["request_id"], generated);
    assert_eq!(decoded(&item["statement_b64url"]), statement);
    assert_eq!(
        serde_json::from_slice::<Value>(&statement).unwrap()["request_id"],
        generated
    );
    item["request_id"] = json!(id);
    item["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(&adopted));
    (body, adopted)
}

fn file_sample(store: &EncryptedStore, name: &str) -> Value {
    let filing = pinned_json(&format!("{name}-filing.json"));
    let expected = &filing["params"];
    let (body, statement) = file_under_recorded_ids(
        store,
        expected["dedup_key"].as_str().unwrap(),
        filing["reply"]["result"]["elicitation_id"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(
        std::str::from_utf8(&statement).unwrap(),
        std::str::from_utf8(&decoded(
            &expected["secret_use"]["items"][0]["statement_b64url"]
        ))
        .unwrap(),
        "{name} statement bytes"
    );
    assert_eq!(&body, expected, "{name}");
    body
}

fn assert_operator_card(card: &Value, body: &Value) {
    assert_eq!(card["requesterLabel"], "reserved:claustrum");
    assert_eq!(card["kind"], body["kind"]);
    assert_eq!(card["dedupKey"], body["dedup_key"]);
    assert_eq!(card["secretUse"]["items"], body["secret_use"]["items"]);
}

fn assert_requester_card(card: &Value, body: &Value) {
    assert_eq!(card["requester_label"], "reserved:claustrum");
    assert_eq!(card["kind"], body["kind"]);
    assert_eq!(card["dedup_key"], body["dedup_key"]);
    assert_eq!(card["secret_use"], body["secret_use"]);
}

/// The approver and the requester see the same card and (when signed) answer bytes.
fn recorded_allow(name: &str, suffix: &str, body: &Value) -> Value {
    let get = pinned_json(&format!("{name}-get.json"));
    assert_operator_card(&get["reply"]["result"], body);
    let answer = pinned_json(&format!("{name}-{suffix}.json"));
    let card = &answer["reply"]["result"]["elicitation"];
    assert_operator_card(card, body);
    let read = pinned_json(&format!("{name}-requester-get.json"))["reply"]["result"].clone();
    assert_requester_card(&read, body);
    assert_eq!(read["elicitation_id"], card["elicitationId"]);
    assert_eq!(read["answered_choice_id"], "allow");
    assert_eq!(card["answeredChoiceId"], "allow");
    assert_eq!(read["answered_device"], card["answeredDevice"]);
    let mut operator_summary = card["secretUseAnswer"].clone();
    if let Some(summary) = operator_summary.as_object_mut() {
        // The requester read carries the signed bytes outside the answer summary.
        for (operator, requester) in [
            ("envelope_b64url", "secret_use_envelope_b64url"),
            ("signature_b64url", "secret_use_signature_b64url"),
        ] {
            assert_eq!(summary.remove(operator).as_ref(), read.get(requester));
        }
    }
    assert_eq!(read["secret_use_answer"], operator_summary);
    assert_eq!(
        read["secret_use_envelope_b64url"],
        answer["params"]["envelope_b64url"]
    );
    assert_eq!(
        read["secret_use_signature_b64url"],
        answer["params"]["signature_b64url"]
    );
    read
}

/// Translate an operator answer when the corpus has no corresponding requester read.
fn operator_answer(card: &Value) -> Value {
    let mut read = json!({"state":card["state"], "kind":card["kind"],
        "elicitation_id":card["elicitationId"], "answered_choice_id":card["answeredChoiceId"]});
    let answer = &card["secretUseAnswer"];
    for (operator, requester) in [
        ("envelope_b64url", "secret_use_envelope_b64url"),
        ("signature_b64url", "secret_use_signature_b64url"),
    ] {
        if let Some(value) = answer.get(operator) {
            read[requester] = value.clone();
        }
    }
    read
}

/// Apply one consent feed page holding `record`, then verify waiting local answers.
fn feed_and_settle(store: &EncryptedStore, machine: &str, record: Value) {
    feed(store, record);
    store
        .settle_fleet_card_answers(&keys(store, machine), NOW)
        .unwrap();
}

/// Apply one consent feed page holding `record` without verifying any answer. Answer intake
/// checks an answer's sizes and its match with the card; the signature waits for the key book.
fn feed(store: &EncryptedStore, record: Value) {
    let since = store.access_answers_cursor().unwrap();
    store
        .apply_consent_answers_page_with_agent_cards(
            since,
            since + 1,
            true,
            (&[], &[]),
            &[record],
            || NOW,
        )
        .unwrap();
}

/// The approver's envelope choosing `duration` for one filed statement.
fn envelope(id: &str, statement: &[u8], duration: &str, fingerprint: &str) -> Vec<u8> {
    envelope_issued(id, statement, duration, fingerprint, NOW)
}

/// [`envelope`] signed when the device's own clock reads `issued`.
fn envelope_issued(
    id: &str,
    statement: &[u8],
    duration: &str,
    fingerprint: &str,
    issued: i64,
) -> Vec<u8> {
    let length = if duration == "once" {
        600_000
    } else {
        86_400_000
    };
    ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![ApprovalItem {
            request_id: id.into(),
            statement_sha256: sha256_hex_of_bytes(statement),
        }],
        decision: "allow".into(),
        duration: duration.into(),
        grant_expires_at_ms: (issued + length) as u64,
        device_fingerprint: fingerprint.into(),
        issued_at_ms: issued as u64,
    }
    .canonical_bytes()
    .unwrap()
}

/// A feed record answering a local-only card `allow` with a signed envelope.
fn allow_record(card_id: &str, envelope: &[u8]) -> Value {
    allow_record_by(&approver(), card_id, envelope)
}

fn allow_record_by(key: &SigningKey, card_id: &str, envelope: &[u8]) -> Value {
    let signature: Signature = key.sign(envelope);
    json!({"state":"answered","kind":"secret_use","elicitation_id":card_id,
        "answered_choice_id":"allow",
        "secret_use_envelope_b64url":URL_SAFE_NO_PAD.encode(envelope),
        "secret_use_signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
}

#[test]
fn a_once_answer_signs_one_ssh_request_and_the_next_needs_a_new_card() {
    let (root, store) = setup("fleet-ssh-once", SSH_MACHINE);
    store
        .set_federation_self_member_audited(
            DISTINCT_MEMBER,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    assert_eq!(sign(&store), approval_required());
    let (first, statement) = open_card(&store);
    let filed: Value = serde_json::from_slice(&statement).unwrap();
    assert_eq!(filed["member_id"], DISTINCT_MEMBER);
    let machine: String = store
        .store
        .with_conn(|c| {
            c.query_row(
                "SELECT computer_id FROM secret_agent_cards WHERE request_id=?1",
                [&first],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(machine, SSH_MACHINE);

    // The approving phone answers through the feed with a fleet envelope.
    file_with_approvals(&store, &first, "card-1");
    let answer = envelope(&first, &statement, "once", &approver_fingerprint());
    let installed_at = NOW + 2;
    feed(&store, allow_record("card-1", &answer));
    store
        .settle_fleet_card_answers_with_clock(
            &keys(&store, SSH_MACHINE),
            NOW,
            grant_provenance::writer_clock(&root.join("store.db"), installed_at),
        )
        .unwrap();
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM secret_grants WHERE duration='once'"
        ),
        1
    );
    let installed = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT granted_at_ms, provenance FROM secret_grants WHERE duration = 'once'",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
        })
        .unwrap();
    assert_eq!(installed, (installed_at, "card".into()));
    assert_signed(&sign(&store));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
    assert_eq!(sign(&store), approval_required());
    let (second, statement) = open_card(&store);
    assert_ne!(first, second);

    // The trusted Desktop claims the next card unsigned.
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let fingerprint = DISTINCT_MEMBER.strip_prefix("fed-computer:").unwrap();
    let claim = envelope(&second, &statement, "once", fingerprint);
    let DesktopApprovalCheck::Confirm(plan) = store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            claim,
            Some("desktop-card".into()),
            NOW,
        )
        .unwrap()
    else {
        panic!("the trusted Desktop answers an SSH card unsigned");
    };
    assert_eq!(
        store.commit_desktop_approval(plan, || NOW).unwrap(),
        json!({"results":[{"request_id":second,"outcome":"granted"}]})
    );
    assert_signed(&sign(&store));
    assert_eq!(sign(&store), approval_required());
    let (third, _) = open_card(&store);
    assert_ne!(third, second);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_agent_cards"), 3);
}

/// The whole way of a saved-secret answer signed by the key this vault keeps: the card's
/// own statement is read, the envelope is signed, and the answer passes the same check of
/// the fleet key book as a phone's.
#[test]
fn the_approver_key_kept_in_the_vault_settles_a_saved_secret_card() {
    use crate::store::{
        approver_key::{ApprovalText, NewApproverKey, Reader},
        fleet_records::{DesktopKeyChange, LocalDeviceObservation},
    };
    let (_root, store) = setup("fleet-ssh-vault-key", SSH_MACHINE);
    let held = store
        .keep_approver_key(
            SSH_MACHINE,
            NewApproverKey::from_scalar_for_test(&[0x21; 32]),
        )
        .unwrap();
    let snapshot = || KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: vec![],
            own_apps: Vec::new(),
            self_app: Some(LocalDeviceObservation {
                approval_key_fingerprint: held.fingerprint.clone(),
                fleet_since_ms: 1,
            }),
            removed_from_account: false,
            left_out: Default::default(),
        },
        paired_boxes: Default::default(),
        peer_versions: vec![],
        observed_at_ms: 20,
    };
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let (proved, keys) = snapshot()
        .change_desktop_key(
            &store,
            Some(&guard),
            DesktopKeyChange::Register(&held.public_key),
            || 20,
        )
        .unwrap();
    assert!(proved);

    assert_eq!(sign(&store), approval_required());
    let (request, statement) = open_card(&store);
    file_with_approvals(&store, &request, "card-1");
    let answer = envelope(&request, &statement, "once", &held.fingerprint);
    let text = store
        .read_approver_text(
            &Reader {
                machine: SSH_MACHINE,
                fingerprint: &held.fingerprint,
                now_ms: NOW as u64,
                local_time: &crate::test_support::approver_texts::local_time,
                fonso_name: &|_| None,
            },
            &ApprovalText {
                input: answer.clone(),
                statements: vec![statement],
                ..ApprovalText::default()
            },
        )
        .unwrap()
        .unwrap();
    assert!(
        text.question()
            .contains(" to sign in to alice@127.0.0.1 port 22 with the SSH key "),
        "{}",
        text.question()
    );
    let signature = store
        .sign_approver_text(SSH_MACHINE, text)
        .unwrap()
        .unwrap()
        .input;
    feed(&store, signed_record("card-1", &answer, &signature));
    store.settle_fleet_card_answers(&keys, NOW).unwrap();
    assert_eq!(once_grants(&store), 1);
    assert_signed(&sign(&store));
}

#[test]
fn fleet_ssh_without_a_member_refuses_to_file() {
    let (_root, store) = setup("fleet-ssh-no-member", SSH_MACHINE);
    execute(
        &store,
        "DELETE FROM settings WHERE name='federation.self_member'",
    );
    let result = store.secret_ssh_sign_on_machine(&ssh_call(), SSH_MACHINE, &asking(), || NOW);
    assert_eq!(
        result.err(),
        Some(agent_secret::SecretError::SecretSetupIncomplete.into())
    );
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_agent_cards"), 0);
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_filed_requests"),
        0
    );
}

/// Settle the vault's only open card with the approver's signed `once`, read from the
/// consent answers feed.
fn settle_open_card_once(store: &EncryptedStore, card_id: &str) {
    let (id, statement) = open_card(store);
    file_with_approvals(store, &id, card_id);
    let answer = envelope(&id, &statement, "once", &approver_fingerprint());
    feed_and_settle(store, SSH_MACHINE, allow_record(card_id, &answer));
    assert_eq!(once_grants(store), 1);
}

/// File a card while only the approver counts, then settle the second device's signed `once`
/// for it against a read in which that device joined the fleet at `joined`.
fn settle_by_second_device(store: &EncryptedStore, joined: u64, observed_at_ms: u64) {
    assert_eq!(sign(store), approval_required());
    let (id, statement) = open_card(store);
    file_with_approvals(store, &id, "card-1");
    let book = keys_with_second(store, SSH_MACHINE, Some(joined), observed_at_ms);
    let second = second_device();
    let public = second.verifying_key().to_encoded_point(false);
    let fingerprint = cortexkit_fleet_records::fingerprint(public.as_bytes());
    let answer = envelope(&id, &statement, "once", &fingerprint);
    feed(store, allow_record_by(&second, "card-1", &answer));
    store.settle_fleet_card_answers(&book, NOW).unwrap();
}

#[test]
fn an_answer_from_the_feed_by_a_first_time_key_settles_a_card_filed_before_it() {
    let (_root, store) = setup("fleet-ssh-first-time", SSH_MACHINE);
    settle_by_second_device(&store, 30, 40);
    assert_eq!(once_grants(&store), 1);
}

#[test]
fn watched_card_waits_for_first_counting_but_rejects_a_newer_registration() {
    use crate::fleet_record_guard::WatchedKeyRows;
    for reregistered in [false, true] {
        let (_root, store) = setup("fleet-ssh-watch-counting", SSH_MACHINE);
        assert_eq!(sign(&store), approval_required());
        let (id, statement) = open_card(&store);
        file_with_approvals(&store, &id, "card-1");
        let second = second_device();
        let public = second.verifying_key().to_encoded_point(false);
        let fingerprint = cortexkit_fleet_records::fingerprint(public.as_bytes());
        let answer = envelope(&id, &statement, "once", &fingerprint);
        feed(&store, allow_record_by(&second, "card-1", &answer));
        let watched = |since: u64| {
            WatchedKeyRows::decode(
                &json!({"computers":[], "devices":[{
            "fingerprint":fingerprint,"public_key_b64url":URL_SAFE_NO_PAD.encode(public.as_bytes()),
            "registered_at_ms":since}]}),
                SSH_MACHINE,
            )
            .unwrap()
            .verification_keys(&store)
            .unwrap()
        };

        assert!(store
            .settle_watched_card_answers_with_clock(&watched(21), NOW, || NOW)
            .unwrap());
        assert_eq!(once_grants(&store), 0);
        assert_eq!(open_cards(&store), 1);
        assert!(store.fleet_card_answers_unverified(NOW).unwrap());

        keys_with_second(&store, SSH_MACHINE, Some(21), 22);
        let since = if reregistered {
            keys_with_second(&store, SSH_MACHINE, None, 23);
            keys_with_second(&store, SSH_MACHINE, Some(30), 31);
            30
        } else {
            21
        };
        assert!(!store
            .settle_watched_card_answers_with_clock(&watched(since), NOW, || NOW)
            .unwrap());
        assert_eq!(once_grants(&store), usize::from(!reregistered) as i64);
        assert_eq!(open_cards(&store), 0);
    }
}

#[test]
fn own_apps_key_neither_settles_nor_waits_on_the_approvals_wake() {
    use crate::fleet_record_guard::WatchedKeyRows;
    use crate::store::fleet_records::OwnAppObservation;

    for roster_caught_up in [false, true] {
        let (_root, store) = setup("fleet-ssh-records-only", SSH_MACHINE);
        assert_eq!(sign(&store), approval_required());
        let (id, statement) = open_card(&store);
        file_with_approvals(&store, &id, "card-1");
        let app = second_device();
        let point = app.verifying_key().to_encoded_point(false);
        let fingerprint = cortexkit_fleet_records::fingerprint(point.as_bytes());
        let mut snapshot = device_snapshot(None, 130);
        snapshot.devices.own_apps.push(OwnAppObservation {
            approval_key_fingerprint: fingerprint.clone(),
            approval_public_key: point.as_bytes().to_vec(),
            fleet_since_ms: 120,
        });
        if roster_caught_up {
            snapshot.reconcile_bookkeeping(&store).unwrap();
        }
        let answer = envelope(&id, &statement, "once", &fingerprint);
        feed(&store, allow_record_by(&app, "card-1", &answer));
        assert_eq!(
            store.fleet_card_answers_unverified(NOW).unwrap(),
            !roster_caught_up
        );
        if !roster_caught_up {
            snapshot.reconcile_bookkeeping(&store).unwrap();
        }
        let rows = WatchedKeyRows::decode(
            &json!({"computers":[], "devices":[{
            "fingerprint":fingerprint, "public_key_b64url":URL_SAFE_NO_PAD.encode(point.as_bytes()),
            "registered_at_ms":120, "box_id":SSH_MACHINE}]}),
            SSH_MACHINE,
        )
        .unwrap();
        let keys = rows.verification_keys(&store).unwrap();
        assert!(!store
            .settle_watched_card_answers_with_clock(&keys, NOW, || NOW)
            .unwrap());
        assert!(!store.fleet_card_answers_unverified(NOW).unwrap());
        assert_eq!(once_grants(&store), 0);
        assert_eq!(open_cards(&store), 1);
    }
}

#[test]
fn an_answer_from_the_feed_by_a_returned_key_is_void_for_a_card_filed_while_it_was_gone() {
    let (_root, store) = setup("fleet-ssh-returned", SSH_MACHINE);
    keys_with_second(&store, SSH_MACHINE, Some(21), 22);
    keys_with_second(&store, SSH_MACHINE, None, 23);
    settle_by_second_device(&store, 30, 40);
    assert_eq!(once_grants(&store), 0);
    assert_eq!(open_cards(&store), 0);
}

/// The key book's own word on a removal is enough to void an answer. The vault's table still
/// counts the key here, which is what it holds while a removal has reached only the key book.
#[test]
fn an_answer_by_a_device_that_the_key_book_lists_as_removed_is_void() {
    use cortexkit_fleet_records::{DeviceKey, KeyBook};
    struct Book {
        registered_at_ms: u64,
        removed_after: Option<u64>,
    }
    impl KeyBook for Book {
        fn device(&self, fingerprint: &str) -> Option<DeviceKey> {
            (fingerprint == approver_fingerprint()).then(|| DeviceKey {
                public_key: approver_public(),
                registered_at_ms: self.registered_at_ms,
                removed_after: self.removed_after,
            })
        }
        fn computer(&self, _: &str) -> Vec<[u8; 32]> {
            Vec::new()
        }
    }
    for (label, registered_at_ms, removed_after, granted) in [
        ("never-removed", 10, None, 1),
        ("removed", 10, Some(20), 0),
        ("removed-when-registered", 10, Some(10), 0),
        ("registered-again", 11, Some(10), 1),
    ] {
        let (_root, store, id, statement) = filed_card(&format!("fleet-ssh-book-{label}"));
        let answer = envelope(&id, &statement, "once", &approver_fingerprint());
        feed(&store, allow_record("card-1", &answer));
        assert!(store.fleet_card_answers_unverified(NOW).unwrap(), "{label}");
        assert_eq!(
            count(
                &store,
                "SELECT COUNT(*) FROM fleet_counted_device_keys WHERE state='counting'"
            ),
            1,
            "{label}"
        );
        let book = Book {
            registered_at_ms,
            removed_after,
        };
        store.settle_fleet_card_answers(&book, NOW).unwrap();
        assert_eq!(once_grants(&store), granted, "{label}");
        assert_eq!(open_cards(&store), 0, "{label}");
    }
}

fn once_grants(store: &EncryptedStore) -> i64 {
    count(
        store,
        "SELECT COUNT(*) FROM secret_grants WHERE duration='once'",
    )
}

fn open_cards(store: &EncryptedStore) -> i64 {
    count(
        store,
        "SELECT COUNT(*) FROM secret_agent_cards WHERE active=1",
    )
}

#[test]
fn a_once_answer_does_not_sign_a_request_for_another_target() {
    let (_root, store) = setup("fleet-ssh-target", SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    settle_open_card_once(&store, "card-1");
    // The same key, scope, command and workdir, but another enrolled port: the answer
    // reviewed port 22, so this request needs its own card.
    assert_eq!(
        sign_with(&store, &ssh_call_to(2222, KEY_SEED)),
        approval_required()
    );
    assert_eq!(open_cards(&store), 1);
    assert_eq!(once_grants(&store), 1);
    assert_signed(&sign(&store));
}

#[test]
fn a_once_answer_does_not_sign_with_another_key_under_the_same_name() {
    let (_root, store) = setup("fleet-ssh-rekeyed", SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    settle_open_card_once(&store, "card-1");
    // Another enrolled key under the same credential id and incarnation: only the
    // fingerprint the answer reviewed differs.
    let mut record = VaultRecord::new_static(
        CredentialKind::SigningKey,
        "test",
        signing_pem(KEY_SEED + 1).into_bytes(),
        None,
    );
    record.agent_ssh = Some(enrollment());
    store.replace_envelope_for_test(KEY, record);
    assert_eq!(
        sign_with(&store, &ssh_call_to(22, KEY_SEED + 1)),
        approval_required()
    );
    assert_eq!(open_cards(&store), 1);
    assert_eq!(once_grants(&store), 1);
}

#[test]
fn an_allow_whose_envelope_says_session_on_a_once_only_ssh_card_is_void() {
    let (_root, store) = setup("fleet-ssh-session", SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    let (id, statement) = open_card(&store);
    file_with_approvals(&store, &id, "card-1");
    let answer = envelope(&id, &statement, "session", &approver_fingerprint());
    feed_and_settle(&store, SSH_MACHINE, allow_record("card-1", &answer));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM secret_agent_cards WHERE active=1"
        ),
        0
    );
    assert_eq!(sign(&store), approval_required());
    assert_ne!(open_card(&store).0, id);
}

#[test]
fn recorded_fleet_samples_are_the_pinned_approvals_corpus() {
    let sums = recorded("SHA256SUMS");
    assert_eq!(sha256_hex_of_bytes(&sums), SUMS_SHA256);
    let sums = String::from_utf8(sums).unwrap();
    for line in sums.lines() {
        let (digest, name) = line.split_once("  ").unwrap();
        assert_eq!(sha256_hex_of_bytes(&recorded(name)), digest, "{name}");
    }
}

#[test]
fn fleet_card_preparation_refuses_an_agentless_call_without_writing() {
    let (_root, store) = setup("fleet-ssh-agentless-preparation", SSH_MACHINE);
    let mut call = ssh_call().as_secret_use();
    call.agent_id = None;
    let guard = FleetRecordGuard::new(SSH_MACHINE.into());
    let filing = recorded_json("local-v2-ssh-filing.json");
    let bytes = decoded(&filing["params"]["secret_use"]["items"][0]["statement_b64url"]);
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    let before = count(&store, "SELECT count(*) FROM audit_log");
    let outcome = store
        .fenced_write(|tx| {
            prepare(
                tx,
                &FleetRecordTransaction::for_read(tx, &store),
                &guard,
                None,
                &call.scope,
                &call,
                CardSubject::SshKey {
                    incarnation: KEY_INCARNATION,
                    fingerprint: statement["key"]["fingerprint"].as_str().unwrap(),
                },
                NOW,
                FleetCardMode::Old,
                None,
            )
        })
        .unwrap();
    assert_eq!(outcome, Err(agent_secret::SecretError::NotFound.into()));
    assert_eq!(count(&store, "SELECT count(*) FROM secret_agent_cards"), 0);
    assert_eq!(
        count(&store, "SELECT count(*) FROM secret_filed_requests"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM secret_prepared_records"),
        0
    );
    assert_eq!(count(&store, "SELECT count(*) FROM audit_log"), before);
}

/// Install an already-filed transport fixture so the real answer intake and verifier can
/// use its statement bytes. No request goes through preparation or filing.
fn load_agentless_card(store: &EncryptedStore, body: &Value, read: &Value) {
    let item = &body["secret_use"]["items"][0];
    let id = item["request_id"].as_str().unwrap();
    let bytes = decoded(&item["statement_b64url"]);
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement.get("agent_id"), Some(&Value::Null));
    assert_eq!(statement["request_id"], id);
    assert_eq!(body["dedup_key"], id);
    assert_eq!(
        agent_secret::use_statement_mode(&statement),
        Some(agent_secret::UseStatementMode::Fleet)
    );
    let expiry = statement["request_expires_at_ms"].as_i64().unwrap();
    let local_program = statement["v"] == agent_secret::LOCAL_USE_STATEMENT_FLEET;
    if local_program {
        assert_eq!(statement["durations"], json!(["once"]));
    }
    let (name, incarnation, destination) = if statement["program"] == "ssh" {
        let fingerprint = statement["key"]["fingerprint"].as_str().unwrap();
        (
            KEY,
            KEY_INCARNATION,
            ssh_destination(KEY, KEY_INCARNATION, fingerprint),
        )
    } else {
        let secret = &statement["secret"];
        let destination = if local_program {
            json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]})
        } else {
            statement["use"].clone()
        };
        (
            secret["name"].as_str().unwrap(),
            secret["incarnation"].as_str().unwrap(),
            destination.to_string(),
        )
    };
    let scope = asking();
    store.fenced_write(|tx| {
        let covered = if local_program {
            None
        } else {
            let (live_incarnation, live) = crate::store::fleet_records::secrets::secret_scope(tx, name)?.unwrap();
            assert_eq!(live_incarnation, incarnation);
            let reviewed = crate::store::secret_coverage::parse_local_destination(live.kind(), &destination).unwrap();
            crate::store::secret_coverage::snapshot(tx, incarnation, &live, Some(&reviewed))?
        };
        tx.execute(
            "INSERT INTO secret_filed_requests (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode,filing_destination)
             VALUES (?1,?2,?3,?4,'fleet',?5)",
            rusqlite::params![id, bytes, sha256_hex_of_bytes(&bytes), expiry, destination],
        )?;
        tx.execute(
            "INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,secret_name,incarnation,
                 asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,local_program,card_id,attempts,covered)
              VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'scope',?10,?11,?12,?13,1,?14)",
            rusqlite::params![id, FLEET, SSH_MACHINE, name, incarnation, scope.owner, scope.kind,
                scope.scope_ref, sql_i64(scope.epoch)?, serde_json::to_vec(body).unwrap(), expiry,
                 local_program, read["elicitation_id"].as_str().unwrap(), covered],
        )?;
        tx.execute(
            "INSERT INTO secret_filed_request_generations (request_id,fingerprint,registration_generation)
               SELECT ?1,fingerprint,registration_generation FROM fleet_counted_device_keys WHERE state='counting'",
            [id],
        )?;
        Ok(())
    }).unwrap();
    assert_eq!(open_card(store), (id.into(), bytes));
}

#[test]
fn recorded_agentless_cards_are_transport_only() {
    for (name, suffix, once) in [
        ("null-agent-local-v2-ssh", "allow", true),
        ("null-agent-v4", "allow", true),
        ("null-agent-local-v2-sudo", "allow", false),
    ] {
        let filing = pinned_json(&format!("{name}-filing.json"));
        let body = &filing["params"];
        let read = recorded_allow(name, suffix, body);
        assert_eq!(
            read["elicitation_id"],
            filing["reply"]["result"]["elicitation_id"]
        );
        if !once {
            assert_eq!(read["answered_surface"], "operator_app");
            assert!(read.get("secret_use_envelope_b64url").is_none());
            assert!(read.get("secret_use_signature_b64url").is_none());
        }
        let (_root, store) = if name == "null-agent-v4" {
            LocalDesktop::AgentSecret.vault(name)
        } else if name == "null-agent-local-v2-sudo" {
            LocalDesktop::Sudo.vault(name)
        } else {
            setup(name, SSH_MACHINE)
        };
        load_agentless_card(&store, body, &read);
        assert_settlement(&store, SSH_MACHINE, read, once.then_some("once"));
        if name.ends_with("ssh") {
            assert_signed(&sign(&store));
            assert_eq!(sign(&store), approval_required());
        }
    }

    // The local Desktop declined a separate v4 card. The sample only records the
    // Desktop's read, so translate its choice and card ID to the vault's feed fields.
    let answer = pinned_json("null-agent-v4-decline.json");
    let card = &answer["reply"]["result"]["elicitation"];
    assert_eq!(card["requesterLabel"], "reserved:claustrum");
    assert_eq!(card["kind"], "secret_use");
    let body = json!({"dedup_key":card["dedupKey"], "kind":card["kind"],
        "secret_use":{"items":card["secretUse"]["items"]}});
    assert_eq!(card["answeredSurface"], "operator_app");
    assert_eq!(card["answeredChoiceId"], "decline");
    assert_eq!(answer["params"]["choiceId"], card["answeredChoiceId"]);
    let read = operator_answer(card);
    let (_root, store) = LocalDesktop::AgentSecret.vault("null-agent-v4-decline");
    load_agentless_card(&store, &body, &read);
    assert_settlement(&store, SSH_MACHINE, read, None);
}

#[test]
fn recorded_ssh_filing_and_phone_answer_replay_byte_for_byte() {
    let (_root, store) = setup("fleet-ssh-recorded", SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    let (_, bytes) = open_card(&store);
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement["agent_id"], "agent-A");
    assert_eq!(statement["member_id"], SAMPLE_MEMBER);
    let get = pinned_json("local-v2-ssh-get.json");
    let computer = &get["reply"]["result"]["secretUse"]["computer"];
    assert_eq!(computer["member_id"], statement["member_id"]);
    assert_eq!(computer["machine_id"], SSH_MACHINE);
    assert_eq!(computer["short_id"], "11111111");
    assert_eq!(computer["name_source"], "paired");
    assert_ne!(
        SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap(),
        SSH_MACHINE
    );
    let body = file_sample(&store, "local-v2-ssh");
    let answer = recorded_allow("local-v2-ssh", "answer", &body);
    let filing = pinned_json("local-v2-ssh-filing.json");
    assert_eq!(
        answer["elicitation_id"],
        filing["reply"]["result"]["elicitation_id"]
    );
    assert_settlement(&store, SSH_MACHINE, answer, Some("once"));
    assert_signed(&sign(&store));
    assert_eq!(sign(&store), approval_required());
}

#[test]
fn recorded_unmatched_member_card_retains_statement_identity() {
    let get = pinned_json("unmatched-member-get.json");
    let secret_use = &get["reply"]["result"]["secretUse"];
    let computer = &secret_use["computer"];
    let statement: Value =
        serde_json::from_slice(&decoded(&secret_use["items"][0]["statement_b64url"])).unwrap();
    assert_eq!(
        statement["member_id"],
        "fed-computer:33333333333333333333333333333333"
    );
    assert_eq!(computer["member_id"], statement["member_id"]);
    assert_eq!(computer["name_source"], "unknown");
    assert_eq!(computer["short_id"], "33333333");
    assert!(computer.get("machine_id").is_none());
}

#[test]
fn recorded_sudo_filing_and_phone_answer_replay_byte_for_byte() {
    let (_root, store) = setup("fleet-sudo-recorded", SUDO_MACHINE);
    seed_sudo(&store);
    assert_eq!(use_sudo(&store), None);
    let body = file_sample(&store, "local-v2");
    let answer = recorded_allow("local-v2", "answer", &body);
    assert_settlement(&store, SUDO_MACHINE, answer, Some("once"));
    assert_eq!(use_sudo(&store).unwrap()["status"], "released");
}

#[test]
fn paused_fleet_still_files_and_releases_local_ssh_and_sudo() {
    let (_ssh_root, ssh) = setup("paused-fleet-ssh", SSH_MACHINE);
    ssh.fleet_guard_watch_ended(true);
    assert_eq!(sign(&ssh), approval_required());
    let body = file_sample(&ssh, "local-v2-ssh");
    let answer = recorded_allow("local-v2-ssh", "answer", &body);
    assert_settlement(&ssh, SSH_MACHINE, answer, Some("once"));
    assert_signed(&sign(&ssh));

    let (_sudo_root, sudo) = setup("paused-fleet-sudo", SUDO_MACHINE);
    seed_sudo(&sudo);
    sudo.fleet_guard_watch_ended(true);
    assert_eq!(use_sudo(&sudo), None);
    let body = file_sample(&sudo, "local-v2");
    let answer = recorded_allow("local-v2", "answer", &body);
    assert_settlement(&sudo, SUDO_MACHINE, answer, Some("once"));
    assert_eq!(use_sudo(&sudo).unwrap()["status"], "released");
}

#[test]
fn a_fleet_ssh_statement_offering_more_than_once_is_refused() {
    let refusals = recorded_json("local-v2-ssh-filing-refusals.json");
    let hour = refusals["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == "hour-duration")
        .unwrap();
    assert_eq!(hour["statement"]["durations"], json!(["once", "hour"]));
    assert_eq!(
        agent_secret::check_fleet_ssh_durations(&hour["statement"]),
        Err(agent_secret::SecretError::InvalidParams)
    );
    let refusals = pinned_json("local-v2-ssh-fleet-durations-refusal.json");
    let cases = refusals["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for (case, expected) in cases
        .iter()
        .zip([json!(["once", "session"]), json!(["session"])])
    {
        let item = &case["request"]["params"]["secret_use"]["items"][0];
        let statement: Value = serde_json::from_slice(&decoded(&item["statement_b64url"])).unwrap();
        assert_eq!(statement, case["statement"]);
        assert_eq!(statement["durations"], expected);
        assert_eq!(
            case["request"]["reply"]["error"]["code"],
            "elicitation_invalid_request"
        );
        assert_eq!(
            agent_secret::check_fleet_ssh_durations(&statement),
            Err(agent_secret::SecretError::InvalidParams)
        );
    }
    let filing = recorded_json("local-v2-ssh-filing.json");
    let accepted: Value = serde_json::from_slice(&decoded(
        &filing["params"]["secret_use"]["items"][0]["statement_b64url"],
    ))
    .unwrap();
    assert_eq!(agent_secret::check_fleet_ssh_durations(&accepted), Ok(()));
}

fn sudo_call() -> SecretUse {
    SecretUse {
        name: "sudo".into(),
        sender: SecretSender::Aft,
        scope: asking(),
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some("agent-A".into()),
        target: UseTarget::LocalProgram(
            LocalUse::from_value(&json!({"program":"sudo","use":"sudo_password",
                "target":{"user":"root"},"command":"apt upgrade","workdir":"/home/alice",
                "purpose":"update packages","expects":"password prompt","undoable":"no"}))
            .unwrap(),
        ),
    }
}

/// Store the samples' sudo secret at the incarnation Approvals recorded.
fn seed_sudo(store: &EncryptedStore) {
    seed_secret(
        store,
        ("sudo", SUDO_INCARNATION),
        (
            "local_program",
            &json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
            None,
        ),
        agent_secret::SecretMaterial::LocalProgram(crate::secret::Secret::new("pw".into())),
    );
}

/// Store the secret `name` at `incarnation`, with the scope `fields` of `kind` (and the
/// `location` an API key needs), so the vault files statements naming the incarnation
/// Approvals recorded.
fn seed_secret(
    store: &EncryptedStore,
    (name, incarnation): (&str, &str),
    (kind, fields, location): (&str, &Value, Option<&str>),
    material: agent_secret::SecretMaterial,
) {
    let text = |key: &str| fields.get(key).and_then(Value::as_str).map(str::to_owned);
    store
        .secret_put_audited(
            &agent_secret::SecretPut {
                port: None,
                name: name.into(),
                kind: kind.into(),
                host: text("host"),
                path_prefix: text("path_prefix"),
                location: location.map(str::to_owned),
                origin: text("origin"),
                rules: fields.get("rules").cloned(),
                origins: None,
                program: text("program"),
                r#use: text("use"),
                targets: fields.get("targets").cloned(),
                material_b64url: URL_SAFE_NO_PAD
                    .encode(agent_secret::deposit_plaintext(&material).expose()),
            },
            "fixture",
        )
        .unwrap();
    let scope = agent_secret::SecretScope::from_input(kind, fields, location)
        .unwrap()
        .canonicalized()
        .unwrap();
    let blob = agent_secret::seal(&store.key, incarnation, name, &scope, &material).unwrap();
    store
        .fenced_write(|tx| {
            tx.execute("DELETE FROM agent_secret_rules WHERE incarnation = (SELECT incarnation FROM agent_secrets WHERE name = ?1)", [name])?;
            tx.execute(
                "UPDATE agent_secrets SET incarnation=?1, envelope=?2 WHERE name=?3",
                rusqlite::params![incarnation, blob, name],
            )?;
            crate::store::secret_coverage::seed_rules(tx, incarnation, &scope)
        })
        .unwrap();
}

/// The released reply, or `None` while the use needs approval.
fn use_sudo(store: &EncryptedStore) -> Option<Value> {
    use_sudo_as(store, &sudo_call())
}

fn use_sudo_as(store: &EncryptedStore, call: &SecretUse) -> Option<Value> {
    let scope = asking();
    let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    match store
        .fleet_agent_use_for_card(SUDO_MACHINE, stamp, &scope, call, || NOW)
        .unwrap()
    {
        crate::store::FleetAgentUse::Released(outcome) => Some(outcome.reply),
        crate::store::FleetAgentUse::ApprovalRequired { .. } => None,
        crate::store::FleetAgentUse::ForwardedMode => panic!("the vault is in fleet mode"),
    }
}

fn sudo_start_call(id: &str) -> SecretUse {
    let mut call = sudo_call();
    let UseTarget::LocalProgram(local) = call.target else {
        unreachable!()
    };
    call.target = UseTarget::LocalProgram(
        local
            .with_sudo_start_id(agent_secret::SudoStartId::parse(id).unwrap())
            .unwrap(),
    );
    call
}

fn sudo_start_fleet_use(
    store: &EncryptedStore,
    call: &SecretUse,
    now: i64,
) -> Result<Value, agent_secret::SecretUseRefusal> {
    let scope = asking();
    let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    match store.fleet_agent_use_for_card(SUDO_MACHINE, stamp, &scope, call, || now)? {
        crate::store::FleetAgentUse::Released(outcome) => Ok(outcome.reply),
        crate::store::FleetAgentUse::ApprovalRequired { card, .. } => {
            Ok(crate::store::OpenCard::approval_required(card.as_ref()))
        }
        crate::store::FleetAgentUse::ForwardedMode => panic!("the vault is in fleet mode"),
    }
}

#[test]
fn sudo_start_fleet_keeps_unused_and_reverse_order_approvals_separate_after_restart() {
    let (root, store) = setup("sudo-start-fleet", SUDO_MACHINE);
    seed_sudo(&store);
    let first = sudo_start_call("11111111111111111111111111111111");
    let second = sudo_start_call("22222222222222222222222222222222");
    let third = sudo_start_call("33333333333333333333333333333333");
    let legacy = sudo_call();
    let request = |store: &EncryptedStore, call| sudo_start_fleet_use(store, call, NOW).unwrap();
    let approve = |reply: &Value, card_id, desktop_claim| {
        let id = reply["request_id"].as_str().unwrap();
        let filing = file_with_approvals(&store, id, card_id);
        let bytes = decoded(&filing["secret_use"]["items"][0]["statement_b64url"]);
        let statement: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(statement.get("start_id").is_none());
        assert!(statement["target"].get("start_id").is_none());
        assert_eq!(filing["dedup_key"], id);
        if desktop_claim {
            store
                .set_secret_desktop_confirm_audited(
                    true,
                    AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
                )
                .unwrap();
            let fingerprint = SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap();
            let claim = envelope(id, &bytes, "once", fingerprint);
            let DesktopApprovalCheck::Confirm(plan) = store
                .check_desktop_approval(DesktopApprovalOp::Secret, claim, None, NOW)
                .unwrap()
            else {
                panic!("the trusted Desktop can claim a sudo card");
            };
            assert_eq!(
                store.commit_desktop_approval(plan, || NOW).unwrap()["results"][0]["outcome"],
                "granted"
            );
        }
        let answer = envelope(id, &bytes, "once", &approver_fingerprint());
        feed_and_settle(&store, SUDO_MACHINE, allow_record(card_id, &answer));
    };

    let a = request(&store, &first);
    assert_eq!(request(&store, &first), a);
    let b = request(&store, &second);
    assert_ne!(a["request_id"], b["request_id"]);
    approve(&b, "card-b", false);
    approve(&a, "card-a", true);
    let c = request(&store, &third);
    let unbound = request(&store, &legacy);
    for pending in [&c, &unbound] {
        assert_eq!(pending["status"], "approval_required");
    }
    assert_ne!(c["request_id"], unbound["request_id"]);
    approve(&unbound, "card-unbound", false);
    assert_eq!(request(&store, &third), c);
    assert_eq!(once_grants(&store), 3);

    drop(store);
    let store = crate::store::taxonomy_tests::reopen(&root, 71);
    assert_eq!(request(&store, &third), c);
    assert_eq!(request(&store, &first)["status"], "released");
    let repeats = std::thread::scope(|s| {
        let a = s.spawn(|| request(&store, &first));
        let b = s.spawn(|| request(&store, &first));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(repeats[0], repeats[1]);
    assert_eq!(repeats[0]["status"], "approval_required");
    assert_ne!(repeats[0]["request_id"], a["request_id"]);
    assert_eq!(request(&store, &second)["status"], "released");
    assert_eq!(request(&store, &legacy)["status"], "released");
    assert_eq!(request(&store, &third), c);
}

#[test]
fn sudo_start_fleet_counts_open_starts_and_keeps_decline_withdrawal_and_expiry() {
    let (_root, store) = setup("sudo-start-fleet-lifecycle", SUDO_MACHINE);
    seed_sudo(&store);
    let quota = agent_secret::MAX_SECRET_PENDING_PER_SCOPE;
    let calls: Vec<_> = (0..=quota)
        .map(|id| sudo_start_call(&format!("{id:032x}")))
        .collect();
    let ask = |i: usize, now| sudo_start_fleet_use(&store, &calls[i], now);
    let pending: Vec<_> = (0..quota).map(|i| ask(i, NOW).unwrap()).collect();
    let first = &pending[0];
    let second = &pending[1];
    assert_ne!(first["request_id"], second["request_id"]);
    assert_eq!(ask(0, NOW).unwrap(), *first);
    assert_eq!(
        ask(quota, NOW),
        Err(agent_secret::SecretError::PendingLimit.into())
    );

    file_with_approvals(
        &store,
        first["request_id"].as_str().unwrap(),
        "declined-sudo",
    );
    file_with_approvals(
        &store,
        second["request_id"].as_str().unwrap(),
        "withdrawn-sudo",
    );
    feed(
        &store,
        json!({"state":"answered","kind":"secret_use","elicitation_id":"declined-sudo","answered_choice_id":"decline"}),
    );
    feed(
        &store,
        json!({"state":"withdrawn","kind":"secret_use","elicitation_id":"withdrawn-sudo"}),
    );
    assert_eq!(ask(0, NOW), Err(agent_secret::SecretUseRefusal::declined()));
    assert_eq!(ask(1, NOW), Err(agent_secret::SecretUseRefusal::declined()));
    assert_eq!(ask(2, NOW).unwrap(), pending[2]);

    let expiry = pending[2]["expires_at_ms"].as_i64().unwrap();
    assert_eq!(ask(2, expiry - 1).unwrap(), pending[2]);
    assert_ne!(
        ask(2, expiry).unwrap()["request_id"],
        pending[2]["request_id"]
    );
    assert_eq!(open_cards(&store), 1);
}

/// The incarnation of the secret `key` that Approvals' agent-secret samples name.
const AGENT_SECRET_INCARNATION: &str = "00000000000000000000000000000149";

/// A request to `https://api.example.test` at `path`.
fn api_target(path: &str) -> UseTarget {
    UseTarget::ApiKey {
        scheme: "https".into(),
        host: "api.example.test".into(),
        port: 443,
        path: path.into(),
        query: None,
    }
}

/// Agent `agent-A`'s request from `scope` to use the secret `key` at `target`. A login is
/// used through Cerebellum and an API key through AFT.
fn agent_call(scope: AskingScope, target: UseTarget) -> SecretUse {
    let sender = match target {
        UseTarget::SiteLogin { .. } => SecretSender::Cerebellum,
        _ => SecretSender::Aft,
    };
    SecretUse {
        name: "key".into(),
        sender,
        scope,
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some("agent-A".into()),
        target,
    }
}

/// Ask the vault for `call`, which holds no grant, so the vault files one card for it.
fn file_agent_card(
    store: &EncryptedStore,
    stamp: crate::fleet_record_guard::VerifiedAgentStamp<'_>,
    asking: &AskingScope,
    call: &SecretUse,
) {
    let answer = store
        .fleet_agent_use_for_card(SSH_MACHINE, stamp, asking, call, || NOW)
        .unwrap();
    assert!(matches!(
        answer,
        crate::store::FleetAgentUse::ApprovalRequired { .. }
    ));
    assert_eq!(open_cards(store), 1);
}

#[test]
fn a_pending_fleet_card_keeps_its_statement_until_expiry() {
    let (_root, store) = setup("fleet-issuer-after-expiry", SSH_MACHINE);
    seed_secret(
        &store,
        ("key", AGENT_SECRET_INCARNATION),
        (
            "agent_api_key",
            &json!({"host":"api.example.test"}),
            Some("authorization_bearer"),
        ),
        agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
            b"fixture-service-key".to_vec(),
        )),
    );
    let scope = asking();
    let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: None,
    };
    let call = agent_call(asking(), api_target("/v1/models"));
    let request = |now| {
        let reply = store
            .fleet_agent_use_for_card(SSH_MACHINE, stamp, &scope, &call, || now)
            .unwrap();
        assert!(matches!(
            reply,
            crate::store::FleetAgentUse::ApprovalRequired { .. }
        ));
        open_card(&store)
    };
    let (first, original) = request(NOW);
    // A card without prepared permissions, so it waits a day whatever Approvals can do.
    let expiry = NOW + agent_secret::USE_SECRET_PENDING_LIFETIME_LIMIT_MS;
    store
        .set_federation_self_member_audited(
            DISTINCT_MEMBER,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    assert_eq!(request(expiry - 1), (first.clone(), original));
    let (replacement, bytes) = request(expiry);
    assert_ne!(replacement, first);
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement["member_id"], DISTINCT_MEMBER);
}

#[test]
fn recorded_v4_flat_filings_are_the_statements_the_vault_files() {
    let api_key = "agent_api_key";
    let cases = [
        (
            "v4-flat-host",
            (
                api_key,
                json!({"host":"api.example.test"}),
                Some("authorization_bearer"),
            ),
            api_target("/v1/models"),
            "session",
        ),
        (
            "v4-flat-prefix",
            (
                api_key,
                json!({"host":"api.example.test","path_prefix":"/repos/a"}),
                Some("header:X-Api-Key"),
            ),
            api_target("/repos/a/issues"),
            "once",
        ),
        (
            "v4-flat-login",
            (
                "site_login",
                json!({"origin":"https://login.example.test"}),
                None,
            ),
            UseTarget::SiteLogin {
                origin: "https://login.example.test".into(),
            },
            "once",
        ),
    ];
    for (sample, (kind, fields, location), target, duration) in cases {
        let (_root, store) = setup(sample, SSH_MACHINE);
        let material = if kind == api_key {
            agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
                b"fixture-service-key".to_vec(),
            ))
        } else {
            agent_secret::SecretMaterial::SiteLogin {
                username: crate::secret::Secret::new("alice".into()),
                password: crate::secret::Secret::new("pw".into()),
                otpauth: None,
            }
        };
        seed_secret(
            &store,
            ("key", AGENT_SECRET_INCARNATION),
            (kind, &fields, location),
            material,
        );
        // The recordings are local-only cards, not the combined cards with fleet grants.
        // The statement still names the agent from the call.
        let scope = asking();
        let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
            scope: &scope,
            agent_id: None,
        };
        file_agent_card(&store, stamp, &scope, &agent_call(asking(), target));
        let body = file_sample(&store, sample);
        let answer = recorded_allow(sample, "answer", &body);
        assert_settlement(&store, SSH_MACHINE, answer, Some(duration));
    }
}

#[test]
fn recorded_vault_worker_filing_is_the_card_the_vault_files() {
    let (_root, store) = setup("fleet-vault-worker", SSH_MACHINE);
    seed_secret(
        &store,
        ("key", AGENT_SECRET_INCARNATION),
        (
            "agent_api_key",
            &json!({"host":"api.example.test"}),
            Some("authorization_bearer"),
        ),
        agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
            b"fixture-service-key".to_vec(),
        )),
    );
    let worker = AskingScope {
        kind: "worker".into(),
        scope_ref: "W1".into(),
        ..asking()
    };
    let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Worker {
        scope: &worker,
        linked_parent: None,
        on_behalf_of_agent: None,
    };
    let call = agent_call(worker.clone(), api_target("/v1/models"));
    file_agent_card(&store, stamp, &worker, &call);
    let body = file_sample(&store, "vault-worker");
    let get = pinned_json("vault-worker-get.json");
    assert_operator_card(&get["reply"]["result"], &body);
    let resend = pinned_json("vault-worker-resend.json");
    assert_eq!(body, resend["params"]);
}

/// One of Approvals' `local-desktop-*` sample sets: fleet cards this computer's vault filed
/// and this computer's trusted Desktop answered with a bare choice, through Approvals'
/// `consent.answer`, after the vault's own operator route authorized the `allow`.
#[derive(Clone, Copy, Debug)]
enum LocalDesktop {
    /// A v4 agent-secret statement for the API key `key` under extended `rules`.
    AgentSecret,
    /// A local v2 `sudo` statement offering only `once`.
    Sudo,
}

impl LocalDesktop {
    const ALL: [Self; 2] = [Self::AgentSecret, Self::Sudo];

    /// The sample `local-desktop-<set>-<suffix>.json`, checked against `SHA256SUMS`.
    fn sample(self, suffix: &str) -> Value {
        let set = match self {
            Self::AgentSecret => "v4",
            Self::Sudo => "local-v2",
        };
        pinned_json(&format!("local-desktop-{set}-{suffix}.json"))
    }

    /// The vault's recorded `consent.get` of an answered card: `allow` reads card `el_1`
    /// and `decline` reads card `el_2`.
    fn vault_read(self, choice: &str) -> Value {
        self.sample(&format!("{choice}-requester-get"))["reply"]["result"].clone()
    }

    fn call(self) -> SecretUse {
        match self {
            Self::AgentSecret => agent_call(asking(), api_target("/repos/a/issues")),
            Self::Sudo => sudo_call(),
        }
    }

    /// A fleet vault on the computer the samples name (both sets name `SSH_MACHINE`), holding
    /// the secret at the incarnation and scope the samples' statements carry.
    fn vault(self, tag: &str) -> (TestTempDir, EncryptedStore) {
        let (root, store) = setup(tag, SSH_MACHINE);
        match self {
            Self::AgentSecret => {
                // Extended `rules` need the multi-host feature.
                store
                    .set_secret_multi_host_audited(
                        true,
                        AuditCtx::admin(AuditOp::SecretMultiHostSet),
                    )
                    .unwrap();
                seed_secret(
                    &store,
                    ("key", AGENT_SECRET_INCARNATION),
                    (
                        "agent_api_key",
                        &json!({"rules":[{"host":"*.example.test","path_prefix":"/repos/a"}]}),
                        Some("header:X-Api-Key"),
                    ),
                    agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
                        b"fixture-service-key".to_vec(),
                    )),
                )
            }
            Self::Sudo => seed_sudo(&store),
        }
        (root, store)
    }

    /// Ask the vault for the samples' use: the released reply, or `None` while it needs
    /// approval. The head's stamp names no agent, so the vault prepares no fleet grant and
    /// files the statement alone as a `secret_use` card, which is the card these samples
    /// record. (A `sudo` card is filed that way whatever the stamp names.)
    fn use_secret(self, store: &EncryptedStore) -> Option<Value> {
        self.use_secret_at(store, NOW).unwrap()
    }

    /// [`Self::use_secret`] at `now`, or the refusal.
    fn use_secret_at(
        self,
        store: &EncryptedStore,
        now: i64,
    ) -> Result<Option<Value>, agent_secret::SecretUseRefusal> {
        let scope = asking();
        let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
            scope: &scope,
            agent_id: None,
        };
        store
            .fleet_agent_use_for_card(SSH_MACHINE, stamp, &scope, &self.call(), || now)
            .map(|answer| match answer {
                crate::store::FleetAgentUse::Released(outcome) => Some(outcome.reply),
                crate::store::FleetAgentUse::ApprovalRequired { .. } => None,
                crate::store::FleetAgentUse::ForwardedMode => {
                    panic!("the vault is in fleet mode")
                }
            })
    }

    /// File the card the vault's recorded `read` names: ask for the use, give the card the
    /// recorded request id, and send it to Approvals under the recorded card id. Returns the
    /// body the vault sent, with the request id it was filed under replaced by the recorded
    /// one, and the statement bytes the card now holds.
    fn file(self, store: &EncryptedStore, read: &Value) -> (Value, Vec<u8>) {
        assert_eq!(self.use_secret(store), None, "{self:?}");
        assert_eq!(open_cards(store), 1);
        file_under_recorded_ids(
            store,
            read["dedup_key"].as_str().unwrap(),
            read["elicitation_id"].as_str().unwrap(),
        )
    }
}

fn grants(store: &EncryptedStore) -> i64 {
    count(store, "SELECT COUNT(*) FROM secret_grants")
}

fn assert_settlement(store: &EncryptedStore, machine: &str, read: Value, duration: Option<&str>) {
    feed_and_settle(store, machine, read);
    assert_eq!(open_cards(store), 0);
    assert!(!store.fleet_card_answers_unverified(NOW).unwrap());
    assert_eq!(grants(store), i64::from(duration.is_some()));
    assert_eq!(once_grants(store), i64::from(duration == Some("once")));
    assert_eq!(
        count(
            store,
            "SELECT COUNT(*) FROM secret_grants WHERE duration='session'"
        ),
        i64::from(duration == Some("session"))
    );
}

#[test]
fn recorded_v4_filing_and_paired_allows_replay_byte_for_byte() {
    let set = LocalDesktop::AgentSecret;
    let (_root, store) = set.vault("v4-phone-allow");
    assert_eq!(set.use_secret(&store), None);
    let body = file_sample(&store, "v4");
    let read = recorded_allow("v4", "answer", &body);
    assert_settlement(&store, SSH_MACHINE, read, Some("session"));

    let (_root, store) = set.vault("v4-paired-desktop-allow");
    assert_eq!(set.use_secret(&store), None);
    let body = file_sample(&store, "v4");
    let answer = pinned_json("paired-desktop-v4-allow.json");
    let card = &answer["reply"]["result"]["elicitation"];
    assert_operator_card(card, &body);
    assert_eq!(card["answeredDevice"], "55555555555555555555555555555555");
    assert_eq!(card["answeredChoiceId"], "allow");
    let read = operator_answer(card);
    assert_eq!(
        read["secret_use_envelope_b64url"],
        answer["params"]["envelope_b64url"]
    );
    assert_eq!(
        read["secret_use_signature_b64url"],
        answer["params"]["signature_b64url"]
    );
    assert_settlement(&store, SSH_MACHINE, read, Some("session"));
}

#[test]
fn recorded_paired_v4_declines_close_the_card_without_a_grant() {
    for (sample, device) in [
        (
            "paired-phone-v4-decline",
            "11111111111111111111111111111111",
        ),
        (
            "paired-desktop-v4-decline",
            "55555555555555555555555555555555",
        ),
    ] {
        let set = LocalDesktop::AgentSecret;
        let (_root, store) = set.vault(sample);
        assert_eq!(set.use_secret(&store), None);
        let body = file_sample(&store, "v4");
        let sample = pinned_json(&format!("{sample}.json"));
        let card = &sample["answer"]["reply"]["result"]["elicitation"];
        let read = sample["requester_get"]["reply"]["result"].clone();
        assert_operator_card(card, &body);
        assert_requester_card(&read, &body);
        assert_eq!(read["elicitation_id"], card["elicitationId"]);
        assert_eq!(read["answered_device"], device);
        assert_eq!(card["answeredDevice"], device);
        assert_eq!(card["answeredChoiceId"], "decline");
        assert_eq!(read["answered_choice_id"], "decline");
        assert_eq!(read["secret_use_answer"], card["secretUseAnswer"]);
        assert!(read.get("secret_use_envelope_b64url").is_none());
        assert!(read.get("secret_use_signature_b64url").is_none());
        assert_settlement(&store, SSH_MACHINE, read, None);
        assert_eq!(set.use_secret_at(&store, NOW + 60_000), Ok(None));
        assert_ne!(open_card(&store).0, body["dedup_key"].as_str().unwrap());
    }
}

#[test]
fn recorded_unsigned_paired_answer_cannot_grant() {
    let set = LocalDesktop::AgentSecret;
    let (_root, store) = set.vault("v4-unsigned");
    assert_eq!(set.use_secret(&store), None);
    let body = file_sample(&store, "v4");
    let get = pinned_json("v4-unsigned-get.json");
    let card = &get["reply"]["result"];
    assert_operator_card(card, &body);
    assert_eq!(card["state"], "pending");
    let answer = pinned_json("v4-unsigned-answer.json");
    let params = &answer["params"];
    assert_eq!(
        answer["reply"]["error"]["code"],
        "elicitation_invalid_answer"
    );
    assert_eq!(params["elicitationId"], card["elicitationId"]);
    assert!(params.get("signature_b64url").is_none());
    // Approvals left the card pending. Even if an answer with that unsigned envelope
    // arrived in the feed, the vault would grant nothing.
    assert_settlement(
        &store,
        SSH_MACHINE,
        json!({"state":"answered", "kind":card["kind"],
        "elicitation_id":card["elicitationId"], "answered_choice_id":params["choiceId"],
        "secret_use_envelope_b64url":params["envelope_b64url"]}),
        None,
    );
}

#[test]
fn recorded_local_desktop_cards_are_the_cards_the_vault_files() {
    for set in LocalDesktop::ALL {
        for choice in ["allow", "decline"] {
            let read = set.vault_read(choice);
            let (_root, store) = set.vault(&format!("local-desktop-{set:?}-{choice}"));
            let (body, _) = set.file(&store, &read);
            // Approvals' read returns the vault's filing as sent: its kind, its dedup key
            // (the request id) and the statement bytes.
            assert_eq!(
                body,
                json!({"kind":read["kind"],"dedup_key":read["dedup_key"],
                    "secret_use":read["secret_use"]}),
                "{set:?} {choice}"
            );
            assert_eq!(read["requester_label"], "reserved:claustrum");
        }
        // The Desktop reviewed and answered those same statement bytes.
        let items = |choice: &str| set.vault_read(choice)["secret_use"]["items"].clone();
        let list = set.sample("list")["reply"]["result"]["records"].clone();
        let desktop_reads = [
            ("allow", list[0].clone()),
            ("decline", list[1].clone()),
            ("allow", set.sample("get")["reply"]["result"].clone()),
            (
                "allow",
                set.sample("allow")["reply"]["result"]["elicitation"].clone(),
            ),
            (
                "decline",
                set.sample("decline")["reply"]["result"]["elicitation"].clone(),
            ),
        ];
        for (choice, card) in desktop_reads {
            assert_eq!(
                card["secretUse"]["items"],
                items(choice),
                "{set:?} {choice}"
            );
        }
    }
}

#[test]
fn recorded_local_desktop_allow_settles_the_operator_route_grant() {
    for set in LocalDesktop::ALL {
        let read = set.vault_read("allow");
        assert_eq!(read["answered_choice_id"], "allow");
        assert_eq!(read["answered_surface"], "operator_app");
        for unsigned in [
            "secret_use_answer",
            "secret_use_envelope_b64url",
            "secret_use_signature_b64url",
        ] {
            assert!(read.get(unsigned).is_none(), "{set:?} {unsigned}");
        }

        // The trusted Desktop first authorizes the `allow` through the vault's operator
        // route: an unsigned `secret.approve` claim naming this computer, committed after
        // the Desktop confirmed it.
        let (_root, store) = set.vault(&format!("local-desktop-{set:?}-operator-allow"));
        let (_, statement) = set.file(&store, &read);
        let id = read["dedup_key"].as_str().unwrap();
        store
            .set_secret_desktop_confirm_audited(
                true,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
        let fingerprint = SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap();
        let claim = envelope(id, &statement, "once", fingerprint);
        let DesktopApprovalCheck::Confirm(plan) = store
            .check_desktop_approval(
                DesktopApprovalOp::Secret,
                claim,
                Some(read["elicitation_id"].as_str().unwrap().into()),
                NOW,
            )
            .unwrap()
        else {
            panic!("the trusted Desktop answers a {set:?} card unsigned");
        };
        assert_eq!(
            store.commit_desktop_approval(plan, || NOW).unwrap(),
            json!({"results":[{"request_id":id,"outcome":"granted"}]})
        );
        assert_eq!(once_grants(&store), 1, "{set:?}");

        // The vault then reads Approvals' record of the choice-only `allow`. It holds no
        // envelope, so it adds nothing to the operator route's grant and takes nothing away.
        feed_and_settle(&store, SSH_MACHINE, read.clone());
        assert_eq!(grants(&store), 1, "{set:?}");
        assert_eq!(once_grants(&store), 1, "{set:?}");
        assert_eq!(open_cards(&store), 0, "{set:?}");
        assert!(!store.fleet_card_answers_unverified(NOW).unwrap());
        assert!(set.use_secret(&store).is_some(), "{set:?}");
        assert_eq!(grants(&store), 0, "{set:?}");
        assert_eq!(set.use_secret(&store), None, "{set:?}");

        // Without the operator route the same recorded `allow` grants nothing: it closes the
        // card, and the next use files a new one.
        let (_root, store) = set.vault(&format!("local-desktop-{set:?}-choice-only"));
        set.file(&store, &read);
        feed_and_settle(&store, SSH_MACHINE, read.clone());
        assert_eq!(grants(&store), 0, "{set:?}");
        assert_eq!(open_cards(&store), 0, "{set:?}");
        assert_eq!(set.use_secret(&store), None, "{set:?}");
        assert_ne!(open_card(&store).0, id, "{set:?}");
    }
}

#[test]
fn recorded_local_desktop_decline_closes_the_card_without_a_grant() {
    for set in LocalDesktop::ALL {
        let read = set.vault_read("decline");
        assert_eq!(read["answered_choice_id"], "decline");
        assert_eq!(read["answered_surface"], "operator_app");
        let (_root, store) = set.vault(&format!("local-desktop-{set:?}-decline"));
        set.file(&store, &read);
        feed_and_settle(&store, SSH_MACHINE, read.clone());
        assert_eq!(grants(&store), 0, "{set:?}");
        assert_eq!(open_cards(&store), 0, "{set:?}");
        // The decline holds back the next card for 60 seconds, and no longer.
        assert_eq!(
            set.use_secret_at(&store, NOW + 59_999),
            Err(agent_secret::SecretUseRefusal::declined()),
            "{set:?}"
        );
        assert_eq!(open_cards(&store), 0, "{set:?}");
        assert_eq!(set.use_secret_at(&store, NOW + 60_000), Ok(None), "{set:?}");
        assert_eq!(open_cards(&store), 1, "{set:?}");
        assert_ne!(
            open_card(&store).0,
            read["dedup_key"].as_str().unwrap(),
            "{set:?}"
        );
    }
}

/// A fresh fleet vault whose only open card has been sent to Approvals as `card-1`, with
/// the card's request id and filed statement.
fn filed_card(tag: &str) -> (TestTempDir, EncryptedStore, String, Vec<u8>) {
    let (root, store) = setup(tag, SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    let (id, statement) = open_card(&store);
    file_with_approvals(&store, &id, "card-1");
    (root, store, id, statement)
}

/// A `once` envelope for the card that is exactly `size` bytes long. The device fingerprint
/// is padded to reach that size; intake compares it only with the envelope's own field, so
/// the padding first matters when the key book is asked for that device.
fn envelope_of_size(id: &str, statement: &[u8], size: usize) -> Vec<u8> {
    let unpadded = envelope(id, statement, "once", "").len();
    let bytes = envelope(id, statement, "once", &"f".repeat(size - unpadded));
    assert_eq!(bytes.len(), size);
    bytes
}

/// A feed record answering a local-only card `allow` with `envelope` and `signature` as sent.
fn signed_record(card_id: &str, envelope: &[u8], signature: &[u8]) -> Value {
    json!({"state":"answered","kind":"secret_use","elicitation_id":card_id,
        "answered_choice_id":"allow",
        "secret_use_envelope_b64url":URL_SAFE_NO_PAD.encode(envelope),
        "secret_use_signature_b64url":URL_SAFE_NO_PAD.encode(signature)})
}

/// A `once` envelope for the card and the approver's DER signature over it, chosen so the
/// signature is 72 bytes long: the longest DER encoding of a P-256 ECDSA signature. ECDSA
/// signing here is deterministic, so the search moves the issue time until both signature
/// integers need a leading zero byte.
fn longest_signed_envelope(id: &str, statement: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (0..64)
        .find_map(|offset| {
            let issued = (NOW + offset) as u64;
            let bytes = ApprovalEnvelope {
                v: "ck-secret-use-envelope/v1".into(),
                items: vec![ApprovalItem {
                    request_id: id.into(),
                    statement_sha256: sha256_hex_of_bytes(statement),
                }],
                decision: "allow".into(),
                duration: "once".into(),
                grant_expires_at_ms: issued + 600_000,
                device_fingerprint: approver_fingerprint(),
                issued_at_ms: issued,
            }
            .canonical_bytes()
            .unwrap();
            let signature: Signature = approver().sign(&bytes);
            let der = signature.to_der().as_bytes().to_vec();
            (der.len() == 72).then_some((bytes, der))
        })
        .expect("one of 64 issue times gives a longest DER signature")
}

// The boundary tests below write their sizes out rather than reading the limit constants,
// so a changed limit fails them instead of moving the boundary along with it.

#[test]
fn answer_envelope_accepts_16384_decoded_bytes_and_refuses_16385() {
    // At the limit, intake keeps the answer for the key book to verify.
    let (_root, store, id, statement) = filed_card("fleet-answer-envelope-at-limit");
    let answer = envelope_of_size(&id, &statement, 16_384);
    feed(&store, allow_record("card-1", &answer));
    assert!(store.fleet_card_answers_unverified(NOW).unwrap());
    assert_eq!(open_cards(&store), 1);

    // One byte more voids the answer at intake: the card closes and nothing waits or grants.
    let (_root, store, id, statement) = filed_card("fleet-answer-envelope-over-limit");
    let answer = envelope_of_size(&id, &statement, 16_385);
    feed(&store, allow_record("card-1", &answer));
    assert!(!store.fleet_card_answers_unverified(NOW).unwrap());
    assert_eq!(open_cards(&store), 0);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
}

/// A paired computer's RSA-2048 approval key, which signs 256 bytes.
fn rsa_device() -> (Vec<u8>, ring::signature::RsaKeyPair) {
    let public =
        include_bytes!("../../credentials-module/tests/fixtures/app-approval-rsa/public-key.spki");
    let key = ring::signature::RsaKeyPair::from_pkcs8(include_bytes!(
        "../../credentials-module/tests/fixtures/app-approval-rsa/synthetic-signing-key.pkcs8"
    ))
    .unwrap();
    (public.to_vec(), key)
}

/// The RSA device's signed `once` for the card, with the key book that lists the device.
fn rsa_answer(
    store: &EncryptedStore,
    id: &str,
    statement: &[u8],
) -> (FleetKeyBook, Vec<u8>, Vec<u8>) {
    let (public, key) = rsa_device();
    let fingerprint = cortexkit_fleet_records::fingerprint(&public);
    let book = KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: vec![DeviceObservation {
                device_fingerprint: "0000000000000000000000000000000c".into(),
                pairing_id: "fixture-pairing".into(),
                approval_key_fingerprint: fingerprint.clone(),
                approval_public_key: Some(public),
                fleet_records: true,
                fleet_since_ms: 30,
            }],
            own_apps: Vec::new(),
            self_app: None,
            removed_from_account: false,
            left_out: Default::default(),
        },
        paired_boxes: Default::default(),
        peer_versions: vec![],
        observed_at_ms: 40,
    }
    .reconcile(store, &FleetRecordGuard::new(SSH_MACHINE.into()))
    .unwrap();
    let answer = envelope(id, statement, "once", &fingerprint);
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        &answer,
        &mut signature,
    )
    .unwrap();
    (book, answer, signature)
}

#[test]
fn answer_signature_accepts_256_decoded_bytes_and_refuses_257() {
    // A signature at the limit, from a paired computer's RSA key, passes intake, verifies
    // and grants.
    let (_root, store, id, statement) = filed_card("fleet-answer-signature-at-limit");
    let (book, answer, signature) = rsa_answer(&store, &id, &statement);
    assert_eq!(signature.len(), 256);
    feed(&store, signed_record("card-1", &answer, &signature));
    assert!(store.fleet_card_answers_unverified(NOW).unwrap());
    store.settle_fleet_card_answers(&book, NOW).unwrap();
    assert_eq!(once_grants(&store), 1);

    // One byte more voids the answer at intake, before any signature check runs.
    let (_root, store, id, statement) = filed_card("fleet-answer-signature-over-limit");
    let (_, answer, mut signature) = rsa_answer(&store, &id, &statement);
    signature.push(0);
    feed(&store, signed_record("card-1", &answer, &signature));
    assert!(!store.fleet_card_answers_unverified(NOW).unwrap());
    assert_eq!(open_cards(&store), 0);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
}

#[test]
fn the_longest_p256_signature_still_grants() {
    let (_root, store, id, statement) = filed_card("fleet-answer-signature-p256");
    let (answer, signature) = longest_signed_envelope(&id, &statement);
    feed(&store, signed_record("card-1", &answer, &signature));
    store
        .settle_fleet_card_answers(&keys(&store, SSH_MACHINE), NOW)
        .unwrap();
    assert_eq!(once_grants(&store), 1);
}

#[test]
fn a_card_answer_from_a_device_120_seconds_behind_counts_and_121_seconds_does_not() {
    for (behind_ms, counts) in [
        (1_000, true),
        (120_000, true),
        (120_001, false),
        (121_000, false),
    ] {
        // The answer the vault reads from Approvals.
        let (_root, store, id, statement) = filed_card(&format!("fleet-behind-{behind_ms}"));
        let answer = envelope_issued(
            &id,
            &statement,
            "once",
            &approver_fingerprint(),
            NOW - behind_ms,
        );
        feed_and_settle(&store, SSH_MACHINE, allow_record("card-1", &answer));
        assert_eq!(
            once_grants(&store),
            i64::from(counts),
            "feed, {behind_ms} ms"
        );

        // The same card named directly in `secret.approve`.
        let (_root, store, id, statement) = filed_card(&format!("fleet-claim-behind-{behind_ms}"));
        store
            .set_secret_desktop_confirm_audited(
                true,
                AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
            )
            .unwrap();
        let fingerprint = SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap();
        let claim = envelope_issued(&id, &statement, "once", fingerprint, NOW - behind_ms);
        let checked = store
            .check_desktop_approval(DesktopApprovalOp::Secret, claim, None, NOW)
            .unwrap();
        assert_eq!(
            matches!(checked, DesktopApprovalCheck::Confirm(_)),
            counts,
            "secret.approve, {behind_ms} ms"
        );
    }
}

#[test]
fn repeated_ssh_and_sudo_requests_share_one_card_and_another_use_gets_its_own() {
    let (_root, store) = setup("fleet-ssh-repeat", SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    let first = open_card(&store);
    for _ in 0..9 {
        assert_eq!(sign(&store), approval_required());
    }
    assert_eq!(open_card(&store), first);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_agent_cards"), 1);
    // Another port, and then another command, is another review.
    assert_eq!(
        sign_with(&store, &ssh_call_to(2222, KEY_SEED)),
        approval_required()
    );
    assert_eq!(open_cards(&store), 2);
    let mut other = ssh_call();
    other.local_use = LocalUse::from_value(&json!({"program":"ssh","use":"ssh_sign",
        "target":{"user":"alice","host":"127.0.0.1","port":22},
        "command":"ssh alice@127.0.0.1 reboot","workdir":"/home/alice"}))
    .unwrap();
    for _ in 0..2 {
        assert_eq!(sign_with(&store, &other), approval_required());
    }
    assert_eq!(open_cards(&store), 3);
    // The same request from another Fonso's scope is its own review too.
    let mut elsewhere = ssh_call();
    elsewhere.scope.scope_ref = "H2".into();
    elsewhere.agent_id = Some("agent-B".into());
    assert_eq!(sign_with(&store, &elsewhere), approval_required());
    assert_eq!(open_cards(&store), 4);

    let (_root, store) = setup("fleet-sudo-repeat", SUDO_MACHINE);
    seed_sudo(&store);
    for _ in 0..10 {
        assert_eq!(use_sudo(&store), None);
    }
    assert_eq!(open_cards(&store), 1);
    let mut other = sudo_call();
    other.target = UseTarget::LocalProgram(
        LocalUse::from_value(&json!({"program":"sudo","use":"sudo_password",
            "target":{"user":"root"},"command":"reboot","workdir":"/home/alice",
            "purpose":"update packages","expects":"password prompt","undoable":"no"}))
        .unwrap(),
    );
    assert_eq!(use_sudo_as(&store, &other), None);
    assert_eq!(open_cards(&store), 2);
}

#[test]
fn a_decline_pauses_the_same_agent_and_secret_for_60_seconds() {
    let (_root, store, id, _) = filed_card("fleet-decline-pause");
    feed(
        &store,
        json!({"state":"answered","kind":"secret_use","elicitation_id":"card-1",
            "answered_choice_id":"decline"}),
    );
    assert_eq!(open_cards(&store), 0);
    let refused = Err(agent_secret::SecretUseRefusal::declined());
    // Whatever the key would be used for, the person isn't asked again before the pause ends.
    for call in [ssh_call(), ssh_call_to(2222, KEY_SEED)] {
        for now in [NOW, NOW + 59_999] {
            assert_eq!(sign_at(&store, &call, now), refused);
        }
    }
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_agent_cards"), 1);
    // Another Fonso may ask for the same key at once.
    let mut other = ssh_call();
    other.scope.scope_ref = "H2".into();
    other.agent_id = Some("agent-B".into());
    assert_eq!(sign_at(&store, &other, NOW), Ok(approval_required()));
    assert_eq!(open_cards(&store), 1);

    assert_eq!(
        sign_at(&store, &ssh_call(), NOW + 60_000),
        Ok(approval_required())
    );
    assert_eq!(open_cards(&store), 2);
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT COUNT(*) FROM secret_agent_cards WHERE active=1 AND request_id='{id}'"
            )
        ),
        0
    );
}

#[test]
fn a_day_long_pause_from_an_earlier_version_no_longer_holds_back_a_card() {
    let (_root, store) = setup("fleet-decline-old-pause", SSH_MACHINE);
    execute(
        &store,
        &format!(
            "INSERT INTO secret_decline_cooldowns
                 (computer_id, agent_id, secret_name, incarnation, until_ms)
             VALUES ('{SSH_MACHINE}', 'agent-A', '{KEY}', '{KEY_INCARNATION}', {})",
            NOW + 86_400_000
        ),
    );
    assert_eq!(sign(&store), approval_required());
    assert_eq!(open_cards(&store), 1);
}

/// Requests of agents `H0`, `H1`, …, each asking for the ports of its key in turn, so that
/// every one of them needs its own card.
fn request_from(scope: usize, use_index: usize) -> SecretSshSign {
    let mut call = ssh_call();
    call.scope.scope_ref = format!("H{scope}");
    call.local_use = LocalUse::from_value(&json!({"program":"ssh","use":"ssh_sign",
        "target":{"user":"alice","host":"127.0.0.1","port":22},
        "command":format!("ssh alice@127.0.0.1 step-{use_index}"),"workdir":"/home/alice"}))
    .unwrap();
    call
}

#[tokio::test(start_paused = true)]
async fn past_8_open_cards_per_scope_or_256_in_total_the_answer_is_pending_limit() {
    // Too many open cards is not a decline, so no reason is given.
    let refused = Err(agent_secret::SecretError::PendingLimit.into());
    let (_root, store) = setup("fleet-card-limits", SSH_MACHINE);
    // The vault has been running for a while.
    tokio::time::advance(std::time::Duration::from_secs(120)).await;
    for scope in 0..32 {
        for use_index in 0..8 {
            assert_eq!(
                sign_at(&store, &request_from(scope, use_index), NOW + scope as i64),
                Ok(approval_required())
            );
        }
        // The ninth request of a scope, long before the vault's own limit.
        assert_eq!(sign_at(&store, &request_from(scope, 8), NOW), refused);
        assert_eq!(open_cards(&store), 8 * (scope as i64 + 1));
    }
    // 256 cards are open; a new scope gets none, and an open request still answers as before.
    assert_eq!(sign_at(&store, &request_from(32, 0), NOW), refused);
    assert_eq!(
        sign_at(&store, &request_from(3, 3), NOW),
        Ok(approval_required())
    );
    assert_eq!(open_cards(&store), 256);
    // When nobody waits any more, one of the oldest gives way to the new scope.
    tokio::time::advance(std::time::Duration::from_secs(30)).await;
    assert_eq!(
        sign_at(&store, &request_from(32, 0), NOW + 100),
        Ok(approval_required())
    );
    assert_eq!(open_cards(&store), 256);
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM secret_agent_cards WHERE active = 0 AND asking_ref = 'H0'"
        ),
        1
    );
}

/// A vault holding the agent secret `key`, whose card for a head offers two signed records.
fn agent_vault(tag: &str) -> (TestTempDir, EncryptedStore) {
    let (root, store) = setup(tag, SSH_MACHINE);
    seed_secret(
        &store,
        ("key", AGENT_SECRET_INCARNATION),
        (
            "agent_api_key",
            &json!({"host":"api.example.test"}),
            Some("authorization_bearer"),
        ),
        agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(
            b"fixture-service-key".to_vec(),
        )),
    );
    (root, store)
}

/// File agent `agent-A`'s card at `now` and return its request id. A card that expired
/// before `now` is closed first.
fn file_agent_card_at(store: &EncryptedStore, now: i64) -> String {
    let scope = asking();
    let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    let call = agent_call(asking(), api_target("/v1/models"));
    store
        .fleet_agent_use_for_card(SSH_MACHINE, stamp, &scope, &call, || now)
        .unwrap();
    open_card(store).0
}

fn rows(store: &EncryptedStore, table: &str) -> i64 {
    count(store, &format!("SELECT COUNT(*) FROM {table}"))
}

const CARD_TABLES: [&str; 3] = [
    "secret_agent_cards",
    "secret_filed_requests",
    "secret_prepared_records",
];
const KEEP_MS: i64 = 30 * 86_400_000;
const LIFETIME_MS: i64 = agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS;

#[test]
fn a_closed_card_is_deleted_30_days_after_its_deadline_and_not_before() {
    let (_root, store) = agent_vault("card-clean-up-age");
    file_agent_card_at(&store, NOW);
    let deadline = NOW + LIFETIME_MS;
    // The signed records of the card have a deadline of their own, a day after the filing.
    let records = NOW + 86_400_000;
    store
        .sweep_agent_card_filings(deadline + KEEP_MS - 1, false)
        .unwrap();
    assert_eq!(CARD_TABLES.map(|table| rows(&store, table)), [1, 1, 2]);
    // The next daily step comes a day later. A restart runs one at once.
    store
        .sweep_agent_card_filings(deadline + KEEP_MS, false)
        .unwrap();
    assert_eq!(rows(&store, "secret_agent_cards"), 1);
    store.closed_card_step_done(NOW);
    store
        .sweep_agent_card_filings(deadline + KEEP_MS, false)
        .unwrap();
    assert_eq!(CARD_TABLES.map(|table| rows(&store, table)), [0, 0, 2]);
    store
        .sweep_agent_card_filings(records + KEEP_MS + 86_400_000, false)
        .unwrap();
    assert_eq!(CARD_TABLES.map(|table| rows(&store, table)), [0, 0, 0]);
    // The next card must not reuse the key of the deleted one.
    assert_eq!(
        count(
            &store,
            "SELECT generation FROM secret_agent_card_generations"
        ),
        1
    );
    file_agent_card_at(&store, NOW);
    assert_eq!(
        count(
            &store,
            "SELECT generation FROM secret_agent_card_generations"
        ),
        2
    );
}

#[test]
fn many_closed_requests_are_deleted_in_steps_and_what_recovery_needs_stays() {
    // Two full steps of 200 cards and a last one of 10.
    const REQUESTS: i64 = 410;
    let (_root, store) = agent_vault("card-clean-up-many");
    let mut ids = Vec::new();
    for n in 0..REQUESTS {
        ids.push(file_agent_card_at(&store, NOW + n * LIFETIME_MS));
    }
    let end = NOW + REQUESTS * LIFETIME_MS;
    assert_eq!(rows(&store, "secret_agent_cards"), REQUESTS);
    assert_eq!(rows(&store, "secret_prepared_records"), 2 * REQUESTS);
    let record_of = |id: &str| -> (String, String) {
        store
            .store
            .with_conn(|c| {
                c.query_row(
                    "SELECT record_id, record_digest FROM secret_prepared_records
                      WHERE request_id = ?1 ORDER BY record_id LIMIT 1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap()
    };
    let [accepted, recovered, waiting] = [&ids[0], &ids[1], &ids[2]].map(|id| record_of(id));
    execute(
        &store,
        &format!(
            "INSERT INTO fleet_accepted_grants (grant_id, record_digest, issuer, fleet_id, computers,
                 issued_at_ms, deliver_until_ms, replaces, accepted_at_ms)
               VALUES ('{}', '{}', 'claustrum', '{FLEET}', '[]', 1, 1, '[]', 1);
             INSERT INTO settings (name, value, updated_at_ms)
               VALUES ('fleet.recovered_grants', json_object('{}', '{}'), 0);
             INSERT INTO fleet_held_records (record_id, record_digest, kind, fleet_id, phase, answer)
               VALUES ('{}', '{}', '\"fleet-grant/v1\"', '{FLEET}', 'held',
                       '{{\"state\":\"waiting\",\"reason\":\"signer_unknown\",\"superseded_by\":null}}');
             INSERT INTO secret_decline_cooldowns
                 (computer_id, agent_id, secret_name, incarnation, until_ms)
               VALUES ('{SSH_MACHINE}', 'agent-A', 'key', '{AGENT_SECRET_INCARNATION}', {NOW});",
            accepted.0, accepted.1, recovered.0, recovered.1, waiting.0, waiting.1
        ),
    );

    let later = end + 86_400_000 + KEEP_MS;
    let mut left = REQUESTS;
    while left > 0 {
        store.sweep_agent_card_filings(later, false).unwrap();
        // No single write deletes more than 200 of them.
        let now_left = rows(&store, "secret_agent_cards");
        assert_eq!(now_left, (left - 200).max(0));
        left = now_left;
    }
    // Two records for each request, 400 a step: three more steps, then one that finds nothing.
    for _ in 0..4 {
        store.sweep_agent_card_filings(later, false).unwrap();
    }
    assert_eq!(CARD_TABLES.map(|table| rows(&store, table)), [0, 0, 3]);
    assert_eq!(rows(&store, "secret_decline_cooldowns"), 0);
    for (id, _) in [accepted, recovered, waiting] {
        assert_eq!(
            count(
                &store,
                &format!("SELECT COUNT(*) FROM secret_prepared_records WHERE record_id = '{id}'")
            ),
            1
        );
    }
    // A late answer to a deleted card changes nothing.
    feed(
        &store,
        json!({"state":"answered","kind":"grant","elicitation_id":"card-1",
            "answered_choice_id":"decline"}),
    );
    assert_eq!(rows(&store, "secret_decline_cooldowns"), 0);
}

/// The callers of SSH signing never get a reason beside `not_found`.
#[test]
fn a_removed_computer_files_no_ssh_card_and_refuses_without_a_reason() {
    let (_root, store) = setup("ssh-computer-removed", SSH_MACHINE);
    let call = ssh_call();
    let cards = || count(&store, "SELECT count(*) FROM secret_agent_cards");
    store.record_removal_from_account(true).unwrap();
    assert_eq!(
        sign_at(&store, &call, NOW),
        Err(agent_secret::SecretError::NotFound.into())
    );
    assert_eq!(cards(), 0);
    store.record_removal_from_account(false).unwrap();
    assert_eq!(sign_at(&store, &call, NOW), Ok(approval_required()));
    assert_eq!(cards(), 1);
}

#[test]
fn a_removed_computer_signs_with_no_ssh_permission_for_one_use_until_it_returns() {
    let (_root, store) = setup("ssh-removed-once", SSH_MACHINE);
    execute(
        &store,
        "INSERT INTO secret_switch_runs (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
             VALUES ('fixture-run', 'single', x'00', 1, 1);",
    );
    assert_eq!(sign(&store), approval_required());
    settle_open_card_once(&store, "card-1");
    store.record_removal_from_account(true).unwrap();
    assert_eq!(
        sign_at(&store, &ssh_call(), NOW),
        Err(agent_secret::SecretError::NotFound.into())
    );
    assert_eq!(once_grants(&store), 1, "nothing is deleted or used up");
    let list = store.secret_desktop_list(|| NOW).unwrap();
    assert_eq!(list["ssh_keys"][0]["fleet_grants"][0]["state"], "held");
    let permissions = store.secret_permissions_list(None, NOW).unwrap();
    assert!(permissions["grants"].as_array().unwrap().iter().any(|row| {
        row["subject_label"] == KEY && row["problem"]["reason"] == "computer_removed"
    }));
    store.record_removal_from_account(false).unwrap();
    assert_signed(&sign(&store));
    assert_eq!(once_grants(&store), 0);
}
