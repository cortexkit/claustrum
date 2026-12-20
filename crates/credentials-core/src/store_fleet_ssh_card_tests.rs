//! Fleet `secret.ssh_sign`: the local-only card a fleet vault files when it holds no grant,
//! its settlement through the local answer paths, and Approvals' recorded fleet statement
//! samples replayed byte for byte.

use super::{prepare, sql_i64, ssh_destination, CardSubject, FleetRecordTransaction};
use crate::agent_secret::{
    self, ApprovalEnvelope, ApprovalItem, AskingScope, LocalUse, SecretSender, SecretSshSign,
    SecretUse, SshUserauth, UseTarget,
};
use crate::audit::{AuditCtx, AuditOp};
use crate::fleet_record_guard::{FleetKeyBook, FleetRecordGuard, KeyBookSnapshot};
use crate::record::{AgentSsh, AgentSshTarget, CredentialKind, VaultRecord};
use crate::store::fleet_records::{DeviceObservation, DeviceSnapshot};
use crate::store::store_agent_secrets::{DesktopApprovalCheck, DesktopApprovalOp};
use crate::store::{sha256_hex_of_bytes, taxonomy_tests::rig, EncryptedStore};
use crate::test_support::TestTempDir;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};

const NOW: i64 = 1_700_000_000_000;
/// The computer Approvals' SSH and sudo samples name as the issuing vault.
const SSH_MACHINE: &str = "22222222222222222222222222222222";
const SUDO_MACHINE: &str = "33333333333333333333333333333333";
const FLEET: &str = "0000000000000000000000000000000f";
const KEY: &str = "signing:local-use-vector";
const KEY_INCARNATION: &str = "000000000000000000000000000000cd";
const SUDO_INCARNATION: &str = "000000000000000000000000000000ab";
const SAMPLES: &str = "tests/fixtures/secret-use-fleet-statements-v1.4";
/// The sha256 of the samples' `SHA256SUMS`, as Approvals (Cingulate) published it with
/// the `secret-use-fleet-statements-v1.4` tag of its repository.
const SUMS_SHA256: &str = "9baaf98f9990ddc21c341c24915e00df908307ca755d5c6d82c3ef83a4aba1e4";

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
            &format!("fed-computer:{machine}"),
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
    (root, store)
}

fn keys(store: &EncryptedStore, machine: &str) -> FleetKeyBook {
    KeyBookSnapshot {
        devices: DeviceSnapshot {
            devices: vec![DeviceObservation {
                device_fingerprint: "00000000000000000000000000000009".into(),
                pairing_id: "fixture-pairing".into(),
                approval_key_fingerprint: approver_fingerprint(),
                approval_public_key: Some(approver_public()),
                fleet_records: true,
                fleet_since_ms: 1,
            }],
            self_app: None,
        },
        paired_boxes: Default::default(),
        peer_versions: vec![],
        observed_at_ms: 20,
    }
    .reconcile(store, &FleetRecordGuard::new(machine.into()))
    .unwrap()
}

fn sign(store: &EncryptedStore) -> Value {
    sign_with(store, &ssh_call())
}

fn sign_with(store: &EncryptedStore, call: &SecretSshSign) -> Value {
    store
        .secret_ssh_sign_on_machine(call, SSH_MACHINE, &asking(), || NOW)
        .unwrap()
        .reply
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
/// request id is the only random member of a filed statement.
fn adopt_request_id(store: &EncryptedStore, id: &str) -> Vec<u8> {
    let (filed, bytes) = open_card(store);
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    statement["request_id"] = json!(id);
    let bytes = serde_json::to_vec(&statement).unwrap();
    store
        .fenced_write(|tx| {
            tx.execute_batch("PRAGMA defer_foreign_keys = ON")?;
            tx.execute(
                "UPDATE secret_filed_requests SET request_id=?1, statement_bytes=?2, statement_sha256=?3
                  WHERE request_id=?4",
                rusqlite::params![id, bytes, sha256_hex_of_bytes(&bytes), filed],
            )?;
            tx.execute(
                "UPDATE secret_agent_cards SET request_id=?1 WHERE request_id=?2",
                [id, filed.as_str()],
            )
        })
        .unwrap();
    bytes
}

/// Send the card to Approvals as the filing pass does, which records the approver's
/// registration generation, and return the body sent.
fn file_with_approvals(store: &EncryptedStore, id: &str, card_id: &str) -> Value {
    let attempt = store
        .claim_agent_card_filing(id, NOW, false)
        .unwrap()
        .unwrap();
    store
        .record_agent_card_filing(id, Some(card_id), false, false)
        .unwrap();
    attempt.body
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
        grant_expires_at_ms: (NOW + length) as u64,
        device_fingerprint: fingerprint.into(),
        issued_at_ms: NOW as u64,
    }
    .canonical_bytes()
    .unwrap()
}

/// A feed record answering a local-only card `allow` with a signed envelope.
fn allow_record(card_id: &str, envelope: &[u8]) -> Value {
    let signature: Signature = approver().sign(envelope);
    json!({"state":"answered","kind":"secret_use","elicitation_id":card_id,
        "answered_choice_id":"allow",
        "secret_use_envelope_b64url":URL_SAFE_NO_PAD.encode(envelope),
        "secret_use_signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
}

#[test]
fn a_once_answer_signs_one_ssh_request_and_the_next_needs_a_new_card() {
    let (_root, store) = setup("fleet-ssh-once", SSH_MACHINE);
    assert_eq!(sign(&store), approval_required());
    let (first, statement) = open_card(&store);

    // The approving phone answers through the feed with a fleet envelope.
    file_with_approvals(&store, &first, "card-1");
    let answer = envelope(&first, &statement, "once", &approver_fingerprint());
    feed_and_settle(&store, SSH_MACHINE, allow_record("card-1", &answer));
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM secret_grants WHERE duration='once'"
        ),
        1
    );
    assert_signed(&sign(&store));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
    assert_eq!(sign(&store), approval_required());
    let (second, statement) = open_card(&store);
    assert_ne!(first, second);

    // The trusted Desktop claims the next card unsigned.
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let claim = envelope(&second, &statement, "once", SSH_MACHINE);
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

/// Settle the vault's only open card with the approver's signed `once`, read from the
/// consent answers feed.
fn settle_open_card_once(store: &EncryptedStore, card_id: &str) {
    let (id, statement) = open_card(store);
    file_with_approvals(store, &id, card_id);
    let answer = envelope(&id, &statement, "once", &approver_fingerprint());
    feed_and_settle(store, SSH_MACHINE, allow_record(card_id, &answer));
    assert_eq!(once_grants(store), 1);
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
            )
        })
        .unwrap();
    assert_eq!(outcome, Err(agent_secret::SecretError::NotFound));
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

#[test]
fn recorded_agentless_ssh_filing_and_phone_answer_replay_byte_for_byte() {
    let (_root, store) = setup("fleet-ssh-recorded", SSH_MACHINE);
    // Load the historical card as already prepared; current callers cannot produce it.
    let body = pinned_json("local-v2-ssh-filing.json")["params"].clone();
    let item = &body["secret_use"]["items"][0];
    let id = item["request_id"].as_str().unwrap();
    let bytes = decoded(&item["statement_b64url"]);
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement.get("agent_id"), Some(&Value::Null));
    let expiry = statement["request_expires_at_ms"].as_i64().unwrap();
    let fingerprint = statement["key"]["fingerprint"].as_str().unwrap();
    let scope = asking();
    store.fenced_write(|tx| {
        tx.execute(
            "INSERT INTO secret_filed_requests (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode,filing_destination)
             VALUES (?1,?2,?3,?4,'fleet',?5)",
            rusqlite::params![id, bytes, sha256_hex_of_bytes(&bytes), expiry, ssh_destination(KEY, KEY_INCARNATION, fingerprint)],
        )?;
        tx.execute(
            "INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,secret_name,incarnation,
                 asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,local_program)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'scope',?10,?11,1)",
            rusqlite::params![id, FLEET, SSH_MACHINE, KEY, KEY_INCARNATION, scope.owner, scope.kind,
                scope.scope_ref, sql_i64(scope.epoch)?, serde_json::to_vec(&body).unwrap(), expiry],
        )?;
        Ok(())
    }).unwrap();
    assert_eq!(open_card(&store), (id.into(), bytes));
    assert_eq!(file_with_approvals(&store, id, "el_1"), body);
    let answer = recorded_json("local-v2-ssh-requester-get.json")["reply"]["result"].clone();
    assert_eq!(answer["answered_choice_id"], "allow");
    feed_and_settle(&store, SSH_MACHINE, answer);
    assert_signed(&sign(&store));
    assert_eq!(sign(&store), approval_required());
}

#[test]
fn recorded_sudo_filing_and_phone_answer_replay_byte_for_byte() {
    let (_root, store) = setup("fleet-sudo-recorded", SUDO_MACHINE);
    seed_sudo(&store);
    assert_eq!(use_sudo(&store), None);
    let filing = recorded_json("local-v2-filing.json");
    let item = &filing["params"]["secret_use"]["items"][0];
    let bytes = adopt_request_id(&store, item["request_id"].as_str().unwrap());
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        String::from_utf8(decoded(&item["statement_b64url"])).unwrap()
    );
    file_with_approvals(&store, item["request_id"].as_str().unwrap(), "el_1");
    let answer = recorded_json("local-v2-requester-get.json")["reply"]["result"].clone();
    assert_eq!(answer["answered_choice_id"], "allow");
    feed_and_settle(&store, SUDO_MACHINE, answer);
    assert_eq!(use_sudo(&store).unwrap()["status"], "released");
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
            tx.execute(
                "UPDATE agent_secrets SET incarnation=?1, envelope=?2 WHERE name=?3",
                rusqlite::params![incarnation, blob, name],
            )
        })
        .unwrap();
}

/// The released reply, or `None` while the use needs approval.
fn use_sudo(store: &EncryptedStore) -> Option<Value> {
    let scope = asking();
    let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
        scope: &scope,
        agent_id: Some("agent-A"),
    };
    match store
        .fleet_agent_use_for_card(SUDO_MACHINE, stamp, &scope, &sudo_call(), || NOW)
        .unwrap()
    {
        crate::store::FleetAgentUse::Released(outcome) => Some(outcome.reply),
        crate::store::FleetAgentUse::ApprovalRequired { .. } => None,
        crate::store::FleetAgentUse::ForwardedMode => panic!("the vault is in fleet mode"),
    }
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
fn recorded_v4_flat_filings_are_the_statements_the_vault_files() {
    let api_key = "agent_api_key";
    let cases = [
        (
            "v4-flat-host-filing.json",
            (
                api_key,
                json!({"host":"api.example.test"}),
                Some("authorization_bearer"),
            ),
            api_target("/v1/models"),
        ),
        (
            "v4-flat-prefix-filing.json",
            (
                api_key,
                json!({"host":"api.example.test","path_prefix":"/repos/a"}),
                Some("header:X-Api-Key"),
            ),
            api_target("/repos/a/issues"),
        ),
        (
            "v4-flat-login-filing.json",
            (
                "site_login",
                json!({"origin":"https://login.example.test"}),
                None,
            ),
            UseTarget::SiteLogin {
                origin: "https://login.example.test".into(),
            },
        ),
    ];
    for (sample, (kind, fields, location), target) in cases {
        let (_root, store) = setup(sample.trim_end_matches(".json"), SSH_MACHINE);
        let material = if kind == api_key {
            agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(b"k".to_vec()))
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
        // An identified head's card: the vault files this statement as the card's local
        // choice, beside the fleet grants it prepares for the same head.
        let scope = asking();
        let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
            scope: &scope,
            agent_id: Some("agent-A"),
        };
        file_agent_card(&store, stamp, &scope, &agent_call(asking(), target));
        let filing = pinned_json(sample);
        let item = &filing["params"]["secret_use"]["items"][0];
        let bytes = adopt_request_id(&store, item["request_id"].as_str().unwrap());
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            String::from_utf8(decoded(&item["statement_b64url"])).unwrap(),
            "{sample}"
        );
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
        agent_secret::SecretMaterial::ApiKey(crate::secret::SecretBytes::new(b"k".to_vec())),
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
    let (filed, statement) = open_card(&store);

    // The request id is the only random member of the card. It is the dedup key, the
    // item's id and the statement's `request_id`; give all three the recorded id. The
    // card's stored body keeps the id it was filed under, so the body is rewritten here.
    let recorded = pinned_json("vault-worker-filing.json");
    let id = recorded["params"]["dedup_key"].as_str().unwrap();
    let adopted = adopt_request_id(&store, id);
    let mut params = file_with_approvals(&store, id, "el_1");
    assert_eq!(params["dedup_key"], json!(filed));
    params["dedup_key"] = json!(id);
    let item = &mut params["secret_use"]["items"][0];
    assert_eq!(item["request_id"], json!(filed));
    assert_eq!(decoded(&item["statement_b64url"]), statement);
    item["request_id"] = json!(id);
    item["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(adopted));
    assert_eq!(params, recorded["params"]);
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
                        b"k".to_vec(),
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
        let scope = asking();
        let stamp = crate::fleet_record_guard::VerifiedAgentStamp::Head {
            scope: &scope,
            agent_id: None,
        };
        match store
            .fleet_agent_use_for_card(SSH_MACHINE, stamp, &scope, &self.call(), || NOW)
            .unwrap()
        {
            crate::store::FleetAgentUse::Released(outcome) => Some(outcome.reply),
            crate::store::FleetAgentUse::ApprovalRequired { .. } => None,
            crate::store::FleetAgentUse::ForwardedMode => panic!("the vault is in fleet mode"),
        }
    }

    /// File the card the vault's recorded `read` names: ask for the use, give the card the
    /// recorded request id, and send it to Approvals under the recorded card id. Returns the
    /// body the vault sent, with the request id it was filed under replaced by the recorded
    /// one, and the statement bytes the card now holds.
    fn file(self, store: &EncryptedStore, read: &Value) -> (Value, Vec<u8>) {
        assert_eq!(self.use_secret(store), None, "{self:?}");
        assert_eq!(open_cards(store), 1);
        let (filed, statement) = open_card(store);
        let id = read["dedup_key"].as_str().unwrap();
        let adopted = adopt_request_id(store, id);
        let card_id = read["elicitation_id"].as_str().unwrap();
        // The stored body keeps the random id the card was filed under, in the dedup key,
        // the item's id and the statement; check each, then give all three the recorded id.
        let mut body = file_with_approvals(store, id, card_id);
        assert_eq!(body["dedup_key"], json!(filed));
        body["dedup_key"] = json!(id);
        let item = &mut body["secret_use"]["items"][0];
        assert_eq!(item["request_id"], json!(filed));
        assert_eq!(decoded(&item["statement_b64url"]), statement);
        item["request_id"] = json!(id);
        item["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(&adopted));
        (body, adopted)
    }
}

fn grants(store: &EncryptedStore) -> i64 {
    count(store, "SELECT COUNT(*) FROM secret_grants")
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
        let claim = envelope(id, &statement, "once", SSH_MACHINE);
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
        // A card filed without a head's fleet grant leaves no cooldown: the next use files a
        // new card at once.
        assert_eq!(set.use_secret(&store), None, "{set:?}");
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
/// signature is 72 bytes long: the longest DER encoding of a P-256 ECDSA signature, and the
/// answer's signature limit. ECDSA signing here is deterministic, so the search moves the
/// issue time until both signature integers need a leading zero byte.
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

#[test]
fn answer_signature_accepts_72_decoded_bytes_and_refuses_73() {
    // A signature at the limit passes intake, verifies and grants.
    let (_root, store, id, statement) = filed_card("fleet-answer-signature-at-limit");
    let (answer, signature) = longest_signed_envelope(&id, &statement);
    feed(&store, signed_record("card-1", &answer, &signature));
    assert!(store.fleet_card_answers_unverified(NOW).unwrap());
    store
        .settle_fleet_card_answers(&keys(&store, SSH_MACHINE), NOW)
        .unwrap();
    assert_eq!(once_grants(&store), 1);

    // One byte more voids the answer at intake, before any signature check runs.
    let (_root, store, id, statement) = filed_card("fleet-answer-signature-over-limit");
    let (answer, mut signature) = longest_signed_envelope(&id, &statement);
    signature.push(0);
    assert_eq!(signature.len(), 73);
    feed(&store, signed_record("card-1", &answer, &signature));
    assert!(!store.fleet_card_answers_unverified(NOW).unwrap());
    assert_eq!(open_cards(&store), 0);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
}
