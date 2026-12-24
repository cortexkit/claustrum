//! The vault moves its secret permissions to `fleet` by itself when it has none to lose:
//! the daemon's task, against stand-ins for Approvals and Connected Devices.

use super::{
    card_answers::{
        alternative, card_id, container, device_key, grant_answer, public_key, sha256_hex,
    },
    *,
};
use crate::{
    automatic_secret_switch as automatic, secret_switch_preflight::REQUIRED_APPROVALS_CAPABILITIES,
};
use credentials_core::{
    store::fleet_records::{AutomaticSwitchHold, AutomaticSwitchState, SecretCatchUpStatus},
    sync_seal::SecretsMode,
};

const DEVICES: &str = "callosum.paired_devices_read";
const PEER: &str = "44444444444444444444444444444444";
const PHONE: &str = "00000000000000000000000000000009";
/// Route channels of the two modules that tell the vault about the person's computers.
const ENTORHINAL: u16 = 82;
const CALLOSUM: u16 = 83;

/// A new vault with one saved secret and bot permissions on cards. Approvals and Connected
/// Devices answer; the person's group of computers has no name here yet.
async fn new_vault() -> Fixture {
    let f = Fixture::on_machine(MIGRATION_MACHINE).await;
    seed_review_key(&f);
    f.rig
        .store
        .set_authorization_mode_for_test("grants")
        .unwrap();
    f.stand
        .set_catalog_modules(fleet_agent_catalog(&REQUIRED_APPROVALS_CAPABILITIES));
    f.answer(DEVICES, devices(vec![]));
    f
}

/// [`new_vault`] after the group got its name and its records arrived: nothing is left to
/// wait for.
async fn ready_vault() -> Fixture {
    let f = new_vault().await;
    f.rig.store.fleet_name_current(MIGRATION_FLEET).unwrap();
    f.rig
        .store
        .fleet_records_caught_up(MIGRATION_FLEET, 1)
        .unwrap();
    f
}

fn devices(rows: Vec<Value>) -> Reply {
    Reply::Ok(json!({
        "devices": rows,
        "self": {"static_public_key_hex": "ab".repeat(32)},
    }))
}

fn moved(f: &Fixture) -> bool {
    f.rig.store.secrets_mode().unwrap() == SecretsMode::Fleet
}

async fn attempt(f: &Fixture) -> bool {
    wait_for_signal(automatic::attempt(&f.rig.surface, &f.rig.admin)).await
}

async fn start(f: &Fixture) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(
        automatic::start(&f.rig.surface, &f.rig.admin)
            .await
            .expect("this computer has a machine id"),
    ))
}

fn held(f: &Fixture, hold: AutomaticSwitchHold) -> bool {
    f.rig.store.automatic_switch_state(wall_now_ms()).unwrap() == AutomaticSwitchState::Held(hold)
}

fn count(f: &Fixture, sql: &str) -> i64 {
    f.rig.db().query_row(sql, [], |row| row.get(0)).unwrap()
}

/// One request on the route of a module of this computer.
async fn routed(f: &Fixture, channel: u16, method: &str, params: Value) -> Value {
    let (ty, body) = wait_for_signal(crate::tests::routed_reply(
        &f.rig.surface,
        &f.rig.admin,
        channel,
        method,
        params,
    ))
    .await;
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ty, subc_protocol::FrameType::Response, "{body}");
    assert!(body["result"].get("error").is_none(), "{body}");
    body["result"].clone()
}

/// A permission as the old mode stores it, given to an agent on this computer.
fn approve_old_permission(f: &Fixture) {
    let written = f
        .rig
        .db()
        .execute(
            "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                 scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                 envelope_sha256, agent_id)
             SELECT 'old', name, incarnation, 'reserved:prefrontal', 'head', 'H', 'scope',
                    'permanent', 0, 1, 'hash', 'review-agent'
               FROM agent_secrets WHERE name = 'review-key'",
            [],
        )
        .unwrap();
    assert_eq!(written, 1);
}

#[tokio::test]
async fn a_new_vault_moves_by_itself_and_approves_its_first_secret_with_a_fleet_record() {
    let f = new_vault().await;
    // The daemon learns this from Connected Devices; a request names it as the asking computer.
    f.rig
        .store
        .set_federation_self_member_audited(
            MIGRATION_MEMBER,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let phone = device_key(9);
    let phone_key = public_key(&phone);
    f.rig
        .db()
        .execute(
            "INSERT INTO secret_phone_keys
                 (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
             VALUES (?1, 'fixture-pairing', zeroblob(32), ?2, 1)",
            rusqlite::params![PHONE, phone_key],
        )
        .unwrap();
    f.answer(
        DEVICES,
        devices(vec![json!({
            "fingerprint": PHONE, "pairing_id": "fixture-pairing", "class": "phone",
            "approval_key_source": "self", "approval_key_fingerprint": sha256_hex(&phone_key),
            "fleet_records": true, "fleet_since_ms": 1,
        })]),
    );
    f.answer("callosum.peer_keys_read", Reply::Ok(json!({"peers": []})));
    f.answer(
        "callosum.fleet_result_report",
        Reply::Ok(json!({"queued": true})),
    );
    f.answer("callosum.fleet_resync", Reply::Ok(json!({})));
    f.answer(ANSWERS, page(0, vec![]));
    f.answer(
        FILINGS,
        Reply::Handler(Responder(Arc::new(|params| {
            let id = params["dedup_key"].as_str().unwrap().to_owned();
            Box::pin(async move { card_reply(&id) })
        }))),
    );
    for (channel, module_id) in [(ENTORHINAL, "entorhinal"), (CALLOSUM, "callosum")] {
        f.rig.admin.record_bind_at(
            channel,
            1,
            subc_protocol::Principal::Reserved {
                module_id: module_id.into(),
            },
            "",
        );
    }

    // The daemon's own tasks, started as at a real start.
    let _carrier = AbortOnDrop(tokio::spawn(
        crate::callosum_fleet::Carrier::start(
            &f.rig.surface,
            Some(f.client()),
            crate::callosum_fleet::RETRY_INTERVAL,
        )
        .await
        .unwrap(),
    ));
    let _automatic = start(&f).await;

    // Each condition holds the vault until the module it waits for has spoken.
    assert!(held(&f, AutomaticSwitchHold::FleetUnnamed));
    assert!(!attempt(&f).await && !moved(&f));
    routed(
        &f,
        ENTORHINAL,
        "fleet.name_current",
        json!({"fleet": MIGRATION_FLEET}),
    )
    .await;
    assert!(held(&f, AutomaticSwitchHold::NothingDelivered));
    assert!(!attempt(&f).await && !moved(&f));
    assert!(!f.stand.saw_method("callosum.fleet_resync"));
    let caught_up = |through: u64| json!({"through": through, "fleet_id": MIGRATION_FLEET});
    routed(&f, CALLOSUM, "fleet.records_caught_up", caught_up(1)).await;

    // The receipt wakes the task; nobody asks for anything.
    wait_until(|| moved(&f)).await;
    assert_eq!(
        f.rig.store.secret_home_reply().unwrap(),
        json!({"home": true, "home_member_id": null, "mode": "fleet"})
    );
    assert!(
        f.requests(FILINGS).is_empty(),
        "there is nothing to re-approve"
    );
    // As after a switch by hand, the vault asks at once for a receipt newer than the move.
    wait_until(|| f.stand.saw_method("callosum.fleet_resync")).await;
    assert_eq!(
        f.rig.store.secret_catch_up_status().unwrap(),
        SecretCatchUpStatus::Pending
    );
    routed(&f, CALLOSUM, "fleet.records_caught_up", caught_up(1)).await;
    assert_eq!(
        f.rig.store.secret_catch_up_status().unwrap(),
        SecretCatchUpStatus::Complete
    );

    // The first secret request asks for a record that a device signs, not for the old form.
    let agent = fleet_agent_card_head("H", 1);
    let now = wall_now_ms();
    fleet_agent_card_use(&f, &agent, "scope", now);
    assert_eq!(count(&f, "SELECT count(*) FROM secret_pending_requests"), 0);
    assert_eq!(
        count(
            &f,
            "SELECT count(*) FROM secret_filed_requests WHERE mode = 'fleet'"
        ),
        1
    );
    let mut ack = Some(0);
    fleet_agent_card_pass(&f, &mut ack).await;
    let filed = f.requests(FILINGS);
    let [body] = filed.as_slice() else {
        panic!("one card, not {}", filed.len());
    };
    assert_eq!(
        decoded_card_field(&body["grant"]["local_statement_b64url"])["mode"],
        "fleet"
    );
    let (record_id, _, _) = alternative(body, 1);
    let signed = container(body, 1, &phone);
    let answer = grant_answer(&card_id(body), &record_id, &signed);
    f.answer(ANSWERS, page(1, vec![answer]));
    fleet_agent_card_pass(&f, &mut ack).await;
    // The carrier task gives the answered record to the guard, which gives the permission.
    wait_until(|| count(&f, "SELECT count(*) FROM fleet_secret_grant_use") == 1).await;
    assert_eq!(count(&f, "SELECT count(*) FROM secret_grants"), 0);
    assert_eq!(
        review_key_use(&f, &agent, "scope", wall_now_ms())["status"],
        "released"
    );
}

#[tokio::test]
async fn a_permission_approved_while_the_other_modules_answer_is_kept() {
    let f = ready_vault().await;
    let asked = Held::new();
    f.answer(DEVICES, Reply::Hold(asked.clone()));
    let (surface, admin) = (Arc::clone(&f.rig.surface), Arc::clone(&f.rig.admin));
    let mut attempt = tokio::spawn(async move { automatic::attempt(&surface, &admin).await });
    // The vault's own state has been read and found ready by now.
    asked.arrived_before(&mut attempt).await;
    approve_old_permission(&f);
    asked.release(devices(vec![]));
    assert!(!wait_for_signal(attempt).await.unwrap());
    assert!(!moved(&f));
    assert_eq!(count(&f, "SELECT count(*) FROM secret_grants"), 1);
    assert_eq!(count(&f, "SELECT count(*) FROM secret_switch_runs"), 0);
}

#[tokio::test]
async fn the_vault_waits_for_approvals_connected_devices_and_paired_computers() {
    let f = ready_vault().await;
    let stays = async |why: &str| {
        assert!(!attempt(&f).await, "{why}");
        assert!(!moved(&f), "{why}");
        assert_eq!(count(&f, "SELECT count(*) FROM secret_switch_runs"), 0);
    };

    f.stand
        .set_catalog_modules(fleet_agent_catalog(&REQUIRED_APPROVALS_CAPABILITIES[1..]));
    stays("Approvals does not know every card").await;
    f.stand
        .set_catalog_modules(fleet_agent_catalog(&REQUIRED_APPROVALS_CAPABILITIES));

    f.answer(DEVICES, Reply::RouteRefusal("unavailable".into()));
    stays("Connected Devices does not answer").await;

    let computer = json!({"fingerprint": PEER, "class": "computer", "pairing_id": "p"});
    f.answer(DEVICES, devices(vec![computer]));
    stays("a paired computer has not applied what this vault sent").await;

    f.answer(DEVICES, devices(vec![]));
    assert!(attempt(&f).await && moved(&f));
}

#[tokio::test]
async fn a_vault_whose_secrets_live_elsewhere_follows_the_home_and_never_goes_first() {
    let f = ready_vault().await;
    // A vault that keeps secrets of its own cannot name another one as their home.
    f.rig.db().execute("DELETE FROM agent_secrets", []).unwrap();
    remote(&f, true);
    let home = HOME.strip_prefix("fed-computer:").unwrap();
    let stream = "5".repeat(64);
    // What the sync worker records when it has verified the home's signed key entry.
    let home_states = |mode: Option<&str>| {
        let modes = mode.map(|mode| json!([home, stream, mode]));
        for (name, value) in [
            ("sync.status_bindings", json!([[home, stream, home]])),
            (
                "sync.status_secrets_modes",
                modes.into_iter().collect::<Value>(),
            ),
        ] {
            f.rig
                .db()
                .execute(
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)
                     ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                    rusqlite::params![name, value.to_string()],
                )
                .unwrap();
        }
    };
    for mode in [None, Some("forwarded")] {
        home_states(mode);
        assert!(!attempt(&f).await && !moved(&f), "{mode:?}");
    }
    home_states(Some("fleet"));
    assert!(attempt(&f).await && moved(&f));
}

#[tokio::test]
async fn the_task_waits_for_an_open_request_to_end_and_clears_what_a_crash_left() {
    // The command prepared its run and the daemon stopped before the commit.
    let f = ready_vault().await;
    f.rig
        .surface
        .fleet_record_guard()
        .unwrap()
        .prepare_secret_switch(&f.rig.store, wall_now_ms(), &[])
        .unwrap()
        .unwrap();
    // The test writes past the store, so no write wakes the task: only the request's end can.
    let ends_at_ms = wall_now_ms() + 1_500;
    f.rig
        .db()
        .execute(
            "INSERT INTO secret_pending_requests (request_id, request_kind, secret_name,
                 incarnation, member_id, statement_bytes, statement_sha256, request_expires_at_ms)
             SELECT 'open', 'approve', name, incarnation, 'member', x'7b7d', 'hash', ?1
               FROM agent_secrets WHERE name = 'review-key'",
            [ends_at_ms],
        )
        .unwrap();
    assert!(held(&f, AutomaticSwitchHold::RunInProgress));
    let _task = start(&f).await;
    assert_eq!(count(&f, "SELECT count(*) FROM secret_switch_runs"), 0);
    assert!(!attempt(&f).await && !moved(&f));
    wait_until(|| moved(&f)).await;
    assert!(wall_now_ms() >= ends_at_ms);

    // Without a machine id no permission record could name this computer.
    let unidentified = Fixture::new().await;
    assert!(
        automatic::start(&unidentified.rig.surface, &unidentified.rig.admin)
            .await
            .is_none()
    );
}
