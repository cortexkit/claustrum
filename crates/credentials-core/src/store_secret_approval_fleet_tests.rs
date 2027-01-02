//! `secret.approve` on a vault in `"fleet"` mode: fleet cards answered with the consent key
//! from the fleet key book, the envelope-wide refusals in their order, and the local trusted
//! Desktop's unsigned claim.

use super::super::*;
use crate::audit::{AuditCtx, AuditOp};
use crate::recovery::RecoveryAudit;
use crate::store::fleet_records::{
    DeviceObservation, DeviceSnapshot, LocalDeviceObservation, OwnAppObservation,
};
use crate::store::store_agent_secrets::{DesktopApprovalCheck, DesktopApprovalOp, PhoneOperation};
use crate::store::{sha256_hex_of_bytes, taxonomy_tests::rig};
use crate::test_support::TestTempDir;
use p256::ecdsa::{signature::Signer, SigningKey};

const MACHINE: &str = "44444444444444444444444444444444";
const OTHER_MACHINE: &str = "55555555555555555555555555555555";
/// The authenticated route's device fingerprint, which is not the consent key's.
const ROUTE_FP: &str = "11111111111111111111111111111111";
const NOW: i64 = 1_700_000_000_000;

fn consent() -> SigningKey {
    SigningKey::from_bytes((&[9u8; 32]).into()).unwrap()
}

/// Another paired device's consent key, unknown to the key book until a test observes it.
fn second_device() -> SigningKey {
    SigningKey::from_bytes((&[11u8; 32]).into()).unwrap()
}

fn phone_key() -> SigningKey {
    SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}

fn public(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn key_fp(key: &SigningKey) -> String {
    cortexkit_fleet_records::fingerprint(&public(key))
}

fn scope() -> agent_secret::SecretScope {
    agent_secret::SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: "header:X-Api-Key".into(),
    }
}

fn incarnation() -> String {
    format!("{:032x}", 7)
}

fn call(kind: &str) -> agent_secret::SecretUse {
    agent_secret::SecretUse {
        name: "key".into(),
        sender: agent_secret::SecretSender::Aft,
        scope: agent_secret::AskingScope {
            owner: "reserved:prefrontal-core".into(),
            kind: kind.into(),
            scope_ref: "H".into(),
            epoch: 7,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some("agent-A".into()),
        target: agent_secret::UseTarget::ApiKey {
            scheme: "https".into(),
            query: None,
            host: "x.test".into(),
            port: 443,
            path: "/repos/a/canary-token".into(),
        },
    }
}

fn sudo_call() -> agent_secret::SecretUse {
    let mut call = call("worker");
    call.target = agent_secret::UseTarget::LocalProgram(
        agent_secret::LocalUse::from_value(&json!({"program":"sudo","use":"sudo_password",
            "target":{"user":"root"},"command":"apt upgrade","workdir":"/home/u",
            "purpose":"update","expects":"password prompt","undoable":"no"}))
        .unwrap(),
    );
    call
}

/// A vault whose own member is `MACHINE`, holding the secret `key`, still in `"forwarded"`.
fn setup(tag: &str) -> (TestTempDir, EncryptedStore) {
    let (root, store) = rig(tag, 68);
    store
        .set_federation_self_member_audited(
            &format!("fed-computer:{MACHINE}"),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let scope = scope();
    let blob = agent_secret::seal(
        &store.key,
        &incarnation(),
        "key",
        &scope,
        &agent_secret::SecretMaterial::ApiKey(crate::secret::Secret::new(
            b"material-canary".to_vec(),
        )),
    )
    .unwrap();
    let (host, prefix, location, origin) = phone::columns(&scope);
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,record_version,key_id,envelope,created_at_ms) VALUES ('key',?1,?2,'active',?3,?4,?5,?6,1,?7,?8,?9)",
                rusqlite::params![scope.kind(), incarnation(), host, prefix, location, origin,
                    store.key_id.to_hex(), blob, NOW],
            )?;
            crate::store::secret_coverage::seed_rules(tx, &incarnation(), &scope)?;
            tx.execute(
                "INSERT INTO fleet_counted_device_keys (fingerprint,public_key,fleet_since_ms,is_local,state, answer_since_ms)
                 VALUES (?1,?2,100,0,'counting', 100)",
                rusqlite::params![key_fp(&consent()), public(&consent())],
            )?;
            Ok(())
        })
        .unwrap();
    (root, store)
}

fn switch_to_fleet(store: &EncryptedStore) {
    execute(store, "UPDATE secret_permission_state SET mode='fleet'");
}

fn fleet_setup(tag: &str) -> (TestTempDir, EncryptedStore) {
    let (root, store) = setup(tag);
    switch_to_fleet(&store);
    (root, store)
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

/// File a fleet card as the card filing path does: the statement, the card and the
/// registration generation of every device counting now.
fn file_card(
    store: &EncryptedStore,
    issuer: &str,
    head: Option<&str>,
    call: &agent_secret::SecretUse,
) -> Value {
    file_card_at(store, NOW, issuer, head, call)
}

fn file_card_at(
    store: &EncryptedStore,
    now: i64,
    issuer: &str,
    head: Option<&str>,
    call: &agent_secret::SecretUse,
) -> Value {
    let id = agent_secret::request_id(now).unwrap();
    let expiry = now + agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS;
    let statement = agent_secret::fleet_approval_statement(
        &id,
        &format!("fed-computer:{issuer}"),
        &incarnation(),
        call,
        &scope(),
        expiry,
    )
    .unwrap();
    let bytes = serde_json::to_vec(&statement).unwrap();
    let local = matches!(call.target, agent_secret::UseTarget::LocalProgram(_));
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO secret_filed_requests (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode,filing_destination)
                 VALUES (?1,?2,?3,?4,'fleet',?5)",
                rusqlite::params![id, bytes, sha256_hex_of_bytes(&bytes), expiry,
                    scope().use_fields().to_string()],
            )?;
            tx.execute(
                "INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,head_agent_id,secret_name,incarnation,
                     asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,local_program,
                     card_id,attempts,covered)
                 VALUES (?1,'fleet-A',?2,?3,'key',?4,?5,?6,?7,7,'scope',x'7b7d',?8,?9,'card-' || ?1,1,
                         CASE WHEN NOT ?9 THEN (SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=?4) END)",
                rusqlite::params![id, issuer, head, incarnation(), call.scope.owner, call.scope.kind,
                    call.scope.scope_ref, expiry, local],
            )?;
            fleet::record_counting_keys(tx, &id)
        })
        .unwrap();
    json!({"request_id": id, "statement_b64url": URL_SAFE_NO_PAD.encode(&bytes)})
}

fn item(request: &Value) -> Value {
    let bytes = URL_SAFE_NO_PAD
        .decode(request["statement_b64url"].as_str().unwrap())
        .unwrap();
    json!({"request_id":request["request_id"],"statement_sha256":sha256_hex_of_bytes(&bytes)})
}

fn envelope(items: Vec<Value>, duration: &str, fingerprint: &str) -> Vec<u8> {
    let expiry = match duration {
        "once" => NOW + 600_000,
        "hour" => NOW + 3_600_000,
        "session" => NOW + 86_400_000,
        _ => 0,
    };
    serde_json::to_vec(
        &json!({"v":"ck-secret-use-envelope/v1","items":items,"decision":"allow",
        "duration":duration,"grant_expires_at_ms":expiry,"device_fingerprint":fingerprint,
        "issued_at_ms":NOW}),
    )
    .unwrap()
}

fn submit(
    store: &EncryptedStore,
    bytes: Vec<u8>,
    signer: &SigningKey,
) -> Result<Value, SecretError> {
    submit_at(store, bytes, signer, NOW)
}

fn submit_at(
    store: &EncryptedStore,
    bytes: Vec<u8>,
    signer: &SigningKey,
    now: i64,
) -> Result<Value, SecretError> {
    let signature: p256::ecdsa::Signature = signer.sign(&bytes);
    store.secret_phone_operation(
        ROUTE_FP,
        Some("pair-A"),
        now,
        &PhoneOperation::Approve {
            envelope: bytes,
            signature: signature.to_der().as_bytes().to_vec(),
            digests: None,
            card_ref: Some("card-1".into()),
        },
        || true,
        || now,
    )
}

/// Answer with the consent key from the fleet key book.
fn approve(store: &EncryptedStore, requests: &[&Value], duration: &str) -> Value {
    approve_as(store, &consent(), requests, duration)
}

fn approve_as(
    store: &EncryptedStore,
    key: &SigningKey,
    requests: &[&Value],
    duration: &str,
) -> Value {
    let items = requests.iter().map(|request| item(request)).collect();
    submit(store, envelope(items, duration, &key_fp(key)), key).unwrap()
}

/// An answer that names `key`'s fingerprint but is signed by another key.
fn forge_as(
    store: &EncryptedStore,
    key: &SigningKey,
    request: &Value,
) -> Result<Value, SecretError> {
    let bytes = envelope(vec![item(request)], "once", &key_fp(key));
    submit(store, bytes, &phone_key())
}

/// Reconcile a Connected Devices read listing exactly `devices`, each a consent key and the
/// time it joined the fleet, as the vault does on every successful read.
fn observe(store: &EncryptedStore, devices: &[(&SigningKey, u64)], at: u64) {
    observe_with_own_apps(store, devices, &[], at);
}

fn observe_with_own_apps(
    store: &EncryptedStore,
    devices: &[(&SigningKey, u64)],
    apps: &[(&SigningKey, u64)],
    at: u64,
) -> std::collections::BTreeMap<String, cortexkit_fleet_records::DeviceKey> {
    observe_all(store, devices, apps, None, at)
}

/// `here` is the app on this computer itself.
fn observe_all(
    store: &EncryptedStore,
    devices: &[(&SigningKey, u64)],
    apps: &[(&SigningKey, u64)],
    here: Option<(&SigningKey, u64)>,
    at: u64,
) -> std::collections::BTreeMap<String, cortexkit_fleet_records::DeviceKey> {
    let devices = devices
        .iter()
        .map(|(key, since)| DeviceObservation {
            device_fingerprint: format!("device-{}", key_fp(key)),
            pairing_id: "pair".into(),
            approval_key_fingerprint: key_fp(key),
            approval_public_key: Some(public(key)),
            fleet_records: true,
            fleet_since_ms: *since,
        })
        .collect();
    let snapshot = DeviceSnapshot {
        devices,
        own_apps: apps
            .iter()
            .map(|(key, since)| OwnAppObservation {
                approval_key_fingerprint: key_fp(key),
                approval_public_key: public(key),
                fleet_since_ms: *since,
            })
            .collect(),
        self_app: here.map(|(key, since)| LocalDeviceObservation {
            approval_key_fingerprint: key_fp(key),
            fleet_since_ms: since,
        }),
        removed_from_account: false,
        left_out: Default::default(),
    };
    store
        .reconcile_fleet_devices(Some(&snapshot), at)
        .unwrap()
        .unwrap()
}

/// The writes `ck auth recover` commits to a restored vault, with the recovery dated `at`,
/// after the vault has learned its own member id again from Connected Devices.
fn recover(store: &EncryptedStore, at: i64) {
    store
        .with_recovery_transaction(|tx| {
            tx.append_audit(RecoveryAudit::Used)?;
            tx.reset_fleet_records(at)
        })
        .unwrap();
    execute(
        store,
        &format!("UPDATE audit_log SET ts_ms={at} WHERE op='recovery_used'"),
    );
    store
        .learn_federation_self_member(&format!("fed-computer:{MACHINE}"))
        .unwrap();
}

fn refused(requests: &[&Value], code: &str) -> Value {
    let results: Vec<Value> = requests
        .iter()
        .map(|request| json!({"request_id":request["request_id"],"outcome":"refused","code":code}))
        .collect();
    json!({ "results": results })
}

fn granted(requests: &[&Value]) -> Value {
    let results: Vec<Value> = requests
        .iter()
        .map(|request| json!({"request_id":request["request_id"],"outcome":"granted"}))
        .collect();
    json!({ "results": results })
}

fn card_active(store: &EncryptedStore, request: &Value) -> bool {
    store
        .store
        .with_conn(|c| {
            c.query_row(
                "SELECT active FROM secret_agent_cards WHERE request_id=?1",
                [request["request_id"].as_str().unwrap()],
                |r| r.get(0),
            )
        })
        .unwrap()
}

fn grants(store: &EncryptedStore) -> i64 {
    count(store, "SELECT COUNT(*) FROM secret_grants")
}

fn register_phone(store: &EncryptedStore) {
    store
        .secret_phone_operation(
            ROUTE_FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::Register {
                deposit_pub: vec![2; 32],
                approval_pub: public(&phone_key()),
            },
            || true,
            || NOW,
        )
        .unwrap();
}

#[test]
fn own_apps_key_is_unknown_to_secret_approve_until_first_device_setup() {
    let (_root, store) = fleet_setup("fleet-approve-own-app");
    let app = second_device();
    let book = observe_with_own_apps(&store, &[(&consent(), 100)], &[(&app, 120)], 130);
    assert_eq!(book[&key_fp(&app)].registered_at_ms, 120);
    let request = file_card(&store, MACHINE, None, &call("worker"));
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secret_filed_request_generations"
        ),
        1
    );
    assert_eq!(
        approve_as(&store, &app, &[&request], "once"),
        refused(&[&request], "approval_key_unknown")
    );
    assert!(card_active(&store, &request));
    assert_eq!(grants(&store), 0);
    let may_answer = || {
        let id = request["request_id"].as_str().unwrap();
        store
            .with_fleet_record_transaction(|tx| tx.key_may_answer(id, &key_fp(&app)))
            .unwrap()
    };
    assert!(!may_answer());

    // The computer lists its app anew. That isn't a removal of an answering device, so the
    // app can still be set up for this card.
    observe_with_own_apps(&store, &[(&consent(), 100)], &[(&app, 125)], 135);
    assert!(!may_answer());
    let book = observe_with_own_apps(
        &store,
        &[(&consent(), 100), (&app, 140)],
        &[(&app, 125)],
        145,
    );
    assert_eq!(book[&key_fp(&app)].registered_at_ms, 125);
    assert!(may_answer());
    assert_eq!(
        approve_as(&store, &app, &[&request], "once"),
        granted(&[&request])
    );
}

#[test]
fn own_apps_demotion_starts_no_removal_and_never_lets_the_device_answer_an_old_card() {
    let (_root, store) = fleet_setup("fleet-approve-own-app-demotion");
    let app = consent();
    let fingerprint = key_fp(&app);
    let book = observe_with_own_apps(&store, &[(&app, 100)], &[(&app, 120)], 130);
    assert_eq!(book[&fingerprint].registered_at_ms, 100);
    let old = file_card(&store, MACHINE, None, &call("worker"));

    let book = observe_with_own_apps(&store, &[], &[(&app, 151)], 150);
    assert_eq!(
        (
            book[&fingerprint].registered_at_ms,
            book[&fingerprint].removed_after
        ),
        (151, None)
    );
    assert_eq!(
        count(
            &store,
            "SELECT registration_generation FROM fleet_counted_device_keys"
        ),
        1
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM fleet_approver_key_removals"),
        0
    );
    assert_eq!(
        approve_as(&store, &app, &[&old], "once"),
        refused(&[&old], "approval_key_unknown")
    );
    assert!(card_active(&store, &old));
    let while_gone = file_card(&store, MACHINE, None, &call("worker"));

    let book = observe_with_own_apps(&store, &[(&app, 300)], &[(&app, 151)], 310);
    assert_eq!(book[&fingerprint].registered_at_ms, 151);
    assert_eq!(
        count(
            &store,
            "SELECT answer_since_ms FROM fleet_counted_device_keys"
        ),
        300
    );
    assert_eq!(
        count(
            &store,
            "SELECT registration_generation FROM fleet_counted_device_keys"
        ),
        1
    );
    for request in [&old, &while_gone] {
        assert_eq!(
            approve_as(&store, &app, &[request], "once"),
            refused(&[request], "pairing_revoked")
        );
    }
    let newer = file_card(&store, MACHINE, None, &call("worker"));
    assert_eq!(
        approve_as(&store, &app, &[&newer], "once"),
        granted(&[&newer])
    );
}

#[test]
fn consent_key_answer_settles_worker_and_head_cards_without_a_phone_registration() {
    let (_root, store) = fleet_setup("fleet-approve-consent");
    let worker = file_card(&store, MACHINE, None, &call("worker"));
    let head = file_card(&store, MACHINE, Some("agent-A"), &call("head"));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_phone_keys"), 0);

    assert_eq!(approve(&store, &[&worker], "once"), granted(&[&worker]));
    assert_eq!(approve(&store, &[&head], "session"), granted(&[&head]));
    assert!(!card_active(&store, &worker) && !card_active(&store, &head));
    // Each settles through the local grant path, scope-bound with the settlement destination,
    // and the session grant remembers the asking epoch.
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM secret_grants WHERE coverage='scope' AND settlement_destination IS NOT NULL
               AND ((duration='once' AND session_epoch IS NULL) OR (duration='session' AND session_epoch=7))"
        ),
        2
    );
    // The closed cards are withdrawn from Approvals.
    let mut withdrawn = store.agent_card_withdrawals(NOW).unwrap();
    withdrawn.sort();
    let mut filed =
        [&worker, &head].map(|card| format!("card-{}", card["request_id"].as_str().unwrap()));
    filed.sort();
    assert_eq!(withdrawn, filed);
}

#[test]
fn a_registered_phone_key_cannot_answer_a_fleet_card() {
    let (_root, store) = setup("fleet-approve-phone-key");
    register_phone(&store);
    switch_to_fleet(&store);
    let card = file_card(&store, MACHINE, None, &call("worker"));
    // Named by the phone's own fingerprint, the key is not in the fleet key book.
    let by_route = envelope(vec![item(&card)], "once", ROUTE_FP);
    assert_eq!(
        submit(&store, by_route, &phone_key()).unwrap(),
        refused(&[&card], "approval_key_unknown")
    );
    // Named by the consent key's fingerprint, the registered key's signature does not verify.
    let by_consent = envelope(vec![item(&card)], "once", &key_fp(&consent()));
    assert_eq!(
        submit(&store, by_consent, &phone_key()),
        Err(SecretError::ApprovalInvalid)
    );
    assert_eq!(grants(&store), 0);
    assert!(card_active(&store, &card));
}

#[test]
fn an_item_this_vault_did_not_file_or_issued_by_another_computer_is_wrong_computer() {
    let (_root, store) = fleet_setup("fleet-approve-wrong-computer");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    let foreign = file_card(&store, OTHER_MACHINE, None, &call("worker"));
    let unknown = json!({"request_id": agent_secret::request_id(NOW).unwrap(),
        "statement_b64url": URL_SAFE_NO_PAD.encode(b"{}")});
    for other in [&foreign, &unknown] {
        assert_eq!(
            approve(&store, &[&card, other], "once"),
            refused(&[&card, other], "wrong_computer")
        );
    }
    assert_eq!(grants(&store), 0);
    assert!(card_active(&store, &card));
}

#[test]
fn a_forwarded_answer_after_the_switch_is_mode_changed_and_a_lost_reply_stays_readable() {
    let (_root, store) = setup("fleet-approve-mode-changed");
    register_phone(&store);
    let answered = store.secret_use(&call("head"), || NOW).unwrap().reply;
    let pending = store.secret_use(&call("worker"), || NOW).unwrap().reply;
    assert_eq!(pending["status"], "approval_required");
    let first = envelope(vec![item(&answered)], "hour", ROUTE_FP);
    let reply = submit(&store, first.clone(), &phone_key()).unwrap();
    assert_eq!(reply, granted(&[&answered]));

    switch_to_fleet(&store);
    // The reply committed before the switch reads back unchanged.
    assert_eq!(submit(&store, first, &phone_key()).unwrap(), reply);
    // A forwarded card answered now is refused before any key check, whatever key signed it.
    let unknown = SigningKey::from_bytes((&[13u8; 32]).into()).unwrap();
    for (fingerprint, signer) in [
        (key_fp(&unknown), &unknown),
        (ROUTE_FP.to_owned(), &phone_key()),
        (key_fp(&consent()), &consent()),
    ] {
        let late = envelope(vec![item(&pending)], "once", &fingerprint);
        assert_eq!(
            submit(&store, late, signer).unwrap(),
            refused(&[&pending], "mode_changed")
        );
    }
    assert_eq!(grants(&store), 1);
}

#[test]
fn a_flow_statement_filed_before_the_switch_is_refused_as_invalid_params() {
    let (_root, store) = setup("fleet-approve-old-flow-statement");
    let flow = agent_secret::SecretFlowApproval {
        name: "key".into(),
        flow: agent_secret::FlowIdentity {
            flow_id: "watcher".into(),
            version: 1,
            code_hash: "0a".repeat(32),
            install_id: "install-one".into(),
        },
        target: agent_secret::UseTarget::ApiKey {
            scheme: "https".into(),
            query: None,
            host: "x.test".into(),
            port: 443,
            path: "/repos/a".into(),
        },
        methods: Some(vec!["GET".into()]),
    };
    let filed = store
        .secret_request_flow_approval(&flow, || NOW)
        .unwrap()
        .reply;
    assert_eq!(filed["status"], "approval_required");
    switch_to_fleet(&store);
    // In fleet mode an agent secret reaches a flow only as a signed record in Automations'
    // install card, so today's flow statement is no longer an answer.
    assert_eq!(
        submit(
            &store,
            envelope(vec![item(&filed)], "version", &key_fp(&consent())),
            &consent()
        ),
        Err(SecretError::InvalidParams)
    );
    assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_flow_grants"), 0);
}

#[test]
fn forwarded_and_fleet_statements_in_one_envelope_are_mixed_mode() {
    let (_root, store) = setup("fleet-approve-mixed");
    let forwarded = store.secret_use(&call("worker"), || NOW).unwrap().reply;
    switch_to_fleet(&store);
    let card = file_card(&store, MACHINE, None, &call("worker"));
    assert_eq!(
        approve(&store, &[&card, &forwarded], "once"),
        refused(&[&card, &forwarded], "mixed_mode")
    );
    assert_eq!(grants(&store), 0);
    assert!(card_active(&store, &card));
}

fn remove_consent_key(store: &EncryptedStore) {
    execute(
        store,
        &format!(
            "INSERT INTO fleet_approver_key_removals (fingerprint,public_key,fleet_since_ms,removed_at_ms)
               SELECT fingerprint,public_key,fleet_since_ms,200 FROM fleet_counted_device_keys;
             UPDATE fleet_counted_device_keys SET state='not_counting' WHERE fingerprint='{}';",
            key_fp(&consent())
        ),
    );
}

#[test]
fn a_kept_reply_outlives_the_issue_window_unless_the_consent_key_was_removed() {
    let (_root, store) = fleet_setup("fleet-approve-late-resend");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    let bytes = envelope(vec![item(&card)], "once", &key_fp(&consent()));
    let resend = |now| submit_at(&store, bytes.clone(), &consent(), now).unwrap();
    let first = resend(NOW);
    assert_eq!(first, granted(&[&card]));
    let end = NOW + agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS + 86_400_000;
    for now in [NOW + 121_000, end - 1] {
        assert_eq!(resend(now), first);
    }
    assert_eq!(grants(&store), 1);

    // A removed device loses the kept reply as soon as the issue window has passed.
    remove_consent_key(&store);
    assert_eq!(resend(NOW + 119_000), first);
    assert_eq!(resend(NOW + 121_000), refused(&[&card], "pairing_revoked"));
    assert_eq!(grants(&store), 1);
}

#[test]
fn a_removed_device_is_pairing_revoked_and_only_its_own_signature_ends_the_request() {
    let (_root, store) = fleet_setup("fleet-approve-removed");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    remove_consent_key(&store);
    // Anyone can name the fingerprint, so a bad signature leaves the request open.
    let forged = envelope(vec![item(&card)], "once", &key_fp(&consent()));
    assert_eq!(
        submit(&store, forged, &phone_key()).unwrap(),
        refused(&[&card], "pairing_revoked")
    );
    assert!(card_active(&store, &card));
    assert_eq!(
        approve(&store, &[&card], "once"),
        refused(&[&card], "pairing_revoked")
    );
    assert!(!card_active(&store, &card));
    assert_eq!(grants(&store), 0);
}

#[test]
fn a_first_time_key_answers_a_card_filed_before_its_registration() {
    let (_root, store) = fleet_setup("fleet-approve-first-time");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    let second = second_device();
    let consent = consent();
    observe(&store, &[(&consent, 100), (&second, 150)], 160);
    // Later reads of the same registration leave the key as new as it was.
    observe(&store, &[(&consent, 100), (&second, 150)], 170);
    assert_eq!(
        approve_as(&store, &second, &[&card], "once"),
        granted(&[&card])
    );
    assert_eq!(grants(&store), 1);
}

#[test]
fn a_forged_signature_naming_a_first_time_key_neither_releases_nor_ends_the_request() {
    let (_root, store) = fleet_setup("fleet-approve-first-time-forged");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    let second = second_device();
    observe(&store, &[(&consent(), 100), (&second, 150)], 160);
    assert_eq!(
        forge_as(&store, &second, &card),
        Err(SecretError::ApprovalInvalid)
    );
    assert_eq!(grants(&store), 0);
    assert!(card_active(&store, &card));
    assert_eq!(
        approve_as(&store, &second, &[&card], "once"),
        granted(&[&card])
    );
}

#[test]
fn a_key_removed_and_registered_again_answers_only_requests_filed_after_its_return() {
    let (_root, store) = fleet_setup("fleet-approve-returned");
    let second = second_device();
    let consent = consent();
    observe(&store, &[(&consent, 100), (&second, 150)], 160);
    let before = file_card(&store, MACHINE, None, &call("worker"));
    observe(&store, &[(&consent, 100)], 200);
    let between = file_card(&store, MACHINE, None, &call("worker"));
    observe(&store, &[(&consent, 100), (&second, 300)], 310);
    for card in [&before, &between] {
        assert_eq!(
            forge_as(&store, &second, card).unwrap(),
            refused(&[card], "pairing_revoked")
        );
        assert!(card_active(&store, card));
        assert_eq!(
            approve_as(&store, &second, &[card], "once"),
            refused(&[card], "pairing_revoked")
        );
        assert!(!card_active(&store, card));
    }
    assert_eq!(grants(&store), 0);
    let after = file_card(&store, MACHINE, None, &call("worker"));
    assert_eq!(
        approve_as(&store, &second, &[&after], "once"),
        granted(&[&after])
    );
}

/// A computer came from another account, so its app's key was removed. A Fonso asks, and the
/// person opens Alfonso there because of the card, which registers the key again.
#[test]
fn the_app_on_this_computer_answers_a_card_that_waited_for_it() {
    for removed_meanwhile in [false, true] {
        let (_root, store) = fleet_setup("fleet-approve-own-app-returned");
        let (consent, app) = (consent(), second_device());
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO fleet_desktop_key (singleton, public_key) VALUES (1, ?1)",
                    [public(&app)],
                )
            })
            .unwrap();
        observe_all(&store, &[(&consent, 100)], &[], Some((&app, 150)), 160);
        let while_listed = file_card(&store, MACHINE, None, &call("worker"));
        observe(&store, &[(&consent, 100)], 200);
        let card = file_card(&store, MACHINE, None, &call("worker"));
        if removed_meanwhile {
            // Somebody else could have had this computer until it came back.
            store.record_removal_from_account(true).unwrap();
            store.record_removal_from_account(false).unwrap();
            execute(
                &store,
                &format!("UPDATE audit_log SET ts_ms={NOW} WHERE op='fleet_computer_removed'"),
            );
        }
        observe_all(&store, &[(&consent, 100)], &[], Some((&app, 300)), 310);
        assert_eq!(
            forge_as(&store, &app, &while_listed).unwrap(),
            refused(&[&while_listed], "pairing_revoked")
        );
        if removed_meanwhile {
            assert_eq!(
                approve_as(&store, &app, &[&card], "once"),
                refused(&[&card], "pairing_revoked")
            );
            assert_eq!(grants(&store), 0);
            continue;
        }
        assert_eq!(
            forge_as(&store, &app, &card),
            Err(SecretError::ApprovalInvalid)
        );
        assert!(card_active(&store, &card));
        assert_eq!(
            approve_as(&store, &app, &[&card], "once"),
            granted(&[&card])
        );
        assert_eq!(grants(&store), 1);
    }
}

#[test]
fn a_removal_on_record_outweighs_a_generation_of_zero() {
    let (_root, store) = fleet_setup("fleet-approve-removal-on-record");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    let second = second_device();
    // The removal finds no counted row whose generation it could raise.
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO fleet_approver_key_removals (fingerprint,public_key,fleet_since_ms,removed_at_ms)
                 VALUES (?1,?2,10,20)",
                rusqlite::params![key_fp(&second), public(&second)],
            )
        })
        .unwrap();
    observe(&store, &[(&consent(), 100), (&second, 150)], 160);
    assert_eq!(
        count(
            &store,
            "SELECT MAX(registration_generation) FROM fleet_counted_device_keys"
        ),
        0
    );
    assert_eq!(
        approve_as(&store, &second, &[&card], "once"),
        refused(&[&card], "pairing_revoked")
    );
    assert!(!card_active(&store, &card));
}

#[test]
fn a_card_never_sent_to_approvals_has_no_first_time_answer() {
    let (_root, store) = fleet_setup("fleet-approve-unsent");
    let card = file_card(&store, MACHINE, None, &call("worker"));
    // Keys are recorded when a card is first sent, so an unsent card has none on file.
    execute(
        &store,
        "UPDATE secret_agent_cards SET attempts=0; DELETE FROM secret_filed_request_generations;",
    );
    assert_eq!(
        approve(&store, &[&card], "once"),
        refused(&[&card], "pairing_revoked")
    );
    assert_eq!(grants(&store), 0);
}

#[test]
fn after_a_recovery_a_key_connected_devices_has_not_confirmed_does_not_answer() {
    let (_root, store) = fleet_setup("fleet-approve-unconfirmed");
    recover(&store, NOW - 1);
    let card = file_card(&store, MACHINE, None, &call("worker"));
    assert_eq!(
        approve(&store, &[&card], "once"),
        refused(&[&card], "pairing_revoked")
    );
    // The refusal lasts only until the next read confirms the key.
    assert!(card_active(&store, &card));
    assert_eq!(grants(&store), 0);
    observe(&store, &[(&consent(), 100)], 210);
    assert_eq!(approve(&store, &[&card], "once"), granted(&[&card]));
}

#[test]
fn a_first_time_key_answers_only_requests_filed_after_the_last_recovery() {
    let (_root, store) = fleet_setup("fleet-approve-recovered");
    let at_recovery = file_card_at(&store, NOW - 1, MACHINE, None, &call("worker"));
    recover(&store, NOW - 1);
    let after = file_card(&store, MACHINE, None, &call("worker"));
    let second = second_device();
    observe(&store, &[(&consent(), 100), (&second, 150)], 160);
    assert_eq!(
        forge_as(&store, &second, &at_recovery).unwrap(),
        refused(&[&at_recovery], "pairing_revoked")
    );
    assert!(card_active(&store, &at_recovery));
    assert_eq!(
        approve_as(&store, &second, &[&at_recovery], "once"),
        refused(&[&at_recovery], "pairing_revoked")
    );
    assert!(!card_active(&store, &at_recovery));
    assert_eq!(
        approve_as(&store, &second, &[&after], "once"),
        granted(&[&after])
    );
}

#[test]
fn a_request_id_gives_back_the_time_it_was_made() {
    for time in [0, 1, NOW, (1 << 48) - 1] {
        let id = agent_secret::request_id(time).unwrap();
        assert_eq!(fleet::request_time_ms(&id), Some(time));
    }
    assert_eq!(fleet::request_time_ms("request"), None);
}

#[test]
fn a_device_repaired_after_filing_is_pairing_revoked_for_good() {
    let (_root, store) = fleet_setup("fleet-approve-repaired");
    // A newer pairing period under the same fingerprint, whatever `issued_at_ms` says.
    let second = file_card(&store, MACHINE, None, &call("worker"));
    execute(
        &store,
        "UPDATE fleet_counted_device_keys SET fleet_since_ms=300, answer_since_ms=300 WHERE fleet_since_ms=100",
    );
    assert_eq!(
        approve(&store, &[&second], "once"),
        refused(&[&second], "pairing_revoked")
    );
    assert!(!card_active(&store, &second));
    // The request is not settled by any later answer, even the trusted Desktop's.
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let answer = store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            envelope(vec![item(&second)], "once", MACHINE),
            Some("desktop-card".into()),
            NOW,
        )
        .unwrap();
    let DesktopApprovalCheck::Reply(reply) = answer else {
        panic!("a settled request must not ask for confirmation");
    };
    assert_eq!(reply, refused(&[&second], "approval_invalid"));
    assert_eq!(grants(&store), 0);
}

#[test]
fn durations_only_a_signed_record_grants_are_mode_unsupported() {
    let (_root, store) = fleet_setup("fleet-approve-unsupported");
    let worker = file_card(&store, MACHINE, None, &call("worker"));
    for duration in ["hour", "permanent"] {
        assert_eq!(
            approve(&store, &[&worker], duration),
            refused(&[&worker], "mode_unsupported")
        );
    }
    let program = file_card(&store, MACHINE, None, &sudo_call());
    assert_eq!(
        approve(&store, &[&program], "session"),
        refused(&[&program], "mode_unsupported")
    );
    assert_eq!(grants(&store), 0);
    assert!(card_active(&store, &worker) && card_active(&store, &program));
}

#[test]
fn an_envelope_commits_all_its_items_or_none() {
    let (_root, store) = fleet_setup("fleet-approve-all-or-none");
    let first = file_card(&store, MACHINE, None, &call("worker"));
    let second = file_card(&store, MACHINE, None, &call("worker"));
    execute(
        &store,
        &format!(
            "UPDATE secret_agent_cards SET active=0 WHERE request_id='{}'",
            second["request_id"].as_str().unwrap()
        ),
    );
    assert_eq!(
        approve(&store, &[&first, &second], "once"),
        refused(&[&first, &second], "approval_invalid")
    );
    assert_eq!(grants(&store), 0);
    assert!(card_active(&store, &first));
    assert_eq!(approve(&store, &[&first], "once"), granted(&[&first]));
}

#[test]
fn signed_deletes_keep_the_per_vault_key_in_fleet_mode() {
    let (_root, store) = fleet_setup("fleet-delete-registered-key");
    let delete_request = || {
        store.secret_phone_operation(
            ROUTE_FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::DeleteRequest { name: "key".into() },
            || true,
            || NOW,
        )
    };
    assert_eq!(delete_request(), Err(SecretError::PhoneNotRegistered));
    register_phone(&store);
    let request = delete_request().unwrap();
    let bytes = serde_json::to_vec(
        &json!({"v":"ck-secret-use-envelope/v1","items":[item(&request)],
        "decision":"delete","duration":"none","grant_expires_at_ms":request["expires_at_ms"],
        "device_fingerprint":ROUTE_FP,"issued_at_ms":NOW}),
    )
    .unwrap();
    let signature: p256::ecdsa::Signature = phone_key().sign(&bytes);
    let reply = store
        .secret_phone_operation(
            ROUTE_FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::DeleteCommit {
                envelope: bytes,
                signature: signature.to_der().as_bytes().to_vec(),
            },
            || true,
            || NOW,
        )
        .unwrap();
    assert_eq!(reply, granted(&[&request]));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM agent_secrets"), 0);
}

#[test]
fn secret_deletes_and_grant_removals_run_on_a_non_home_vault_only_after_the_switch() {
    let (_root, store) = setup("delete-non-home");
    register_phone(&store);
    // The home setting is written directly: `set_secret_home_audited` refuses a vault that
    // still holds secrets, and the secret sync leaves a copy of every secret on every computer.
    execute(
        &store,
        &format!(
            "INSERT OR REPLACE INTO settings (name,value,updated_at_ms)
             VALUES ('secrets.home_member','fed-computer:{OTHER_MACHINE}',0)"
        ),
    );
    let delete_request = || {
        store.secret_phone_operation(
            ROUTE_FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::DeleteRequest { name: "key".into() },
            || true,
            || NOW,
        )
    };
    let revoke = || {
        store.secret_phone_operation(
            ROUTE_FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::Revoke {
                grant_id: "0123456789abcdef0123456789abcdef".into(),
            },
            || true,
            || NOW,
        )
    };
    assert_eq!(
        delete_request().unwrap()["error"]["code"],
        "secret_home_elsewhere"
    );
    assert_eq!(revoke().unwrap()["error"]["code"], "secret_home_elsewhere");
    assert_eq!(
        store.secret_desktop_delete_request("key", || NOW).unwrap()["error"]["code"],
        "secret_home_elsewhere"
    );

    switch_to_fleet(&store);
    assert_eq!(revoke().unwrap(), json!({"outcome":"not_found"}));
    let request = delete_request().unwrap();
    assert!(request.get("error").is_none(), "{request}");
    let bytes = serde_json::to_vec(
        &json!({"v":"ck-secret-use-envelope/v1","items":[item(&request)],
        "decision":"delete","duration":"none","grant_expires_at_ms":request["expires_at_ms"],
        "device_fingerprint":ROUTE_FP,"issued_at_ms":NOW}),
    )
    .unwrap();
    let signature: p256::ecdsa::Signature = phone_key().sign(&bytes);
    let reply = store
        .secret_phone_operation(
            ROUTE_FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::DeleteCommit {
                envelope: bytes,
                signature: signature.to_der().as_bytes().to_vec(),
            },
            || true,
            || NOW,
        )
        .unwrap();
    assert_eq!(reply, granted(&[&request]));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM agent_secrets"), 0);
    // The Desktop's delete is no longer refused by the home either; the name is gone.
    assert_eq!(
        store.secret_desktop_delete_request("key", || NOW),
        Err(SecretError::NotFound)
    );
}

#[test]
fn the_trusted_desktop_claims_the_current_generation_unsigned_once() {
    let (_root, store) = fleet_setup("fleet-desktop-claim");
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let head = file_card(&store, MACHINE, Some("agent-A"), &call("head"));
    let answered = file_card(&store, MACHINE, None, &call("worker"));
    // A card Approvals already reported an answer for has been claimed by that answer.
    execute(
        &store,
        &format!(
            "UPDATE secret_agent_cards SET settled_card_id=card_id WHERE request_id='{}'",
            answered["request_id"].as_str().unwrap()
        ),
    );
    let check = |requests: &[&Value], duration: &str| {
        let items = requests.iter().map(|request| item(request)).collect();
        store
            .check_desktop_approval(
                DesktopApprovalOp::Secret,
                envelope(items, duration, MACHINE),
                Some("desktop-card".into()),
                NOW,
            )
            .unwrap()
    };
    match check(&[&answered], "once") {
        DesktopApprovalCheck::Reply(reply) => {
            assert_eq!(reply, refused(&[&answered], "approval_invalid"))
        }
        DesktopApprovalCheck::Confirm(_) => panic!("an answered card cannot be claimed"),
    }
    match check(&[&head], "hour") {
        DesktopApprovalCheck::Reply(reply) => {
            assert_eq!(reply, refused(&[&head], "mode_unsupported"))
        }
        DesktopApprovalCheck::Confirm(_) => panic!("hour needs a signed record"),
    }
    let DesktopApprovalCheck::Confirm(plan) = check(&[&head], "session") else {
        panic!("the trusted Desktop answers a head's local choice unsigned");
    };
    assert_eq!(
        plan.summary(),
        "Allow agent-A to use the secret key for a day."
    );
    assert_eq!(
        store.commit_desktop_approval(plan, || NOW).unwrap(),
        granted(&[&head])
    );
    assert!(!card_active(&store, &head));
    // One winner: a signed answer for the same request arriving later mints nothing.
    assert_eq!(
        approve(&store, &[&head], "once"),
        refused(&[&head], "approval_invalid")
    );
    assert_eq!(grants(&store), 1);
}

/// The sentence takes the name that belongs to the id in the filed card, and only the
/// person sees it.
#[test]
fn the_trusted_desktop_names_the_fonso_of_a_fleet_card() {
    const BALCONY: &str = "agent_000000000000d01e";
    let (_root, store) = fleet_setup("fleet-desktop-name");
    store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let mut asked = call("head");
    asked.agent_id = Some(BALCONY.into());
    let card = file_card(&store, MACHINE, Some(BALCONY), &asked);
    let check = store
        .check_desktop_approval(
            DesktopApprovalOp::Secret,
            envelope(vec![item(&card)], "once", MACHINE),
            None,
            NOW,
        )
        .unwrap();
    let DesktopApprovalCheck::Confirm(plan) = check else {
        panic!("the trusted Desktop answers a head's local choice unsigned");
    };
    assert_eq!(plan.fonso(), Some(BALCONY));
    assert_eq!(
        plan.question(&|id| (id == BALCONY).then(|| "Balcony".into())),
        "Allow Balcony (agent …d01e) to use the secret key once."
    );
    assert_eq!(
        plan.summary(),
        format!("Allow {BALCONY} to use the secret key once.")
    );
    assert_eq!(
        store.commit_desktop_approval(plan, || NOW).unwrap(),
        granted(&[&card])
    );
}

#[path = "store_secret_switch_commit_tests.rs"]
mod switch_commit;

#[path = "store_secret_approval_list_tests.rs"]
mod list;
