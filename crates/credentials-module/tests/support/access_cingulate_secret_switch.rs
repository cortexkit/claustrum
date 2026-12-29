//! The secrets switch's admin ops (`admin.secret_switch_dry_run`, `_status` and `_start`)
//! through the master-key admin route, against stand-ins for Approvals, Connected Devices
//! and Agents and Projects.

use super::*;
use crate::secret_switch_preflight::{READERS, REQUIRED_APPROVALS_CAPABILITIES};
use credentials_core::sync_seal::SecretsMode;

const PAIRED_DEVICES: &str = "callosum.paired_devices_read";
const FLEET_IDENTITY: &str = "agent.fleet_identity";
const HEADS: [(&str, &str); 2] = [("agent_switch_0", "Head 0"), ("agent_switch_1", "Head 1")];
/// A grant held by an agent Agents and Projects does not list, so it cannot map.
const GONE_AGENT: &str = "agent_switch_gone";

pub(super) fn all_readers() -> Vec<&'static str> {
    READERS.iter().map(|(id, _)| *id).collect()
}

fn grant_rows(f: &Fixture) -> i64 {
    f.rig
        .db()
        .query_row("SELECT count(*) FROM secret_grants", [], |r| r.get(0))
        .unwrap()
}

/// Nothing prepared: no switch run and no prepared record.
fn nothing_prepared(f: &Fixture) -> bool {
    let db = f.rig.db();
    let count = |table: &str| -> i64 {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    count("secret_switch_runs") == 0 && count("secret_prepared_records") == 0
}

/// Every row of every table, so a test can show an op changed nothing.
pub(super) fn dump(f: &Fixture) -> Vec<(String, Vec<String>)> {
    let db = f.rig.db();
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables
        .into_iter()
        .map(|table| {
            let mut statement = db.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let columns = statement.column_count();
            let mut rows: Vec<String> = statement
                .query_map([], |row| {
                    (0..columns)
                        .map(|index| row.get::<_, rusqlite::types::Value>(index))
                        .collect::<Result<Vec<_>, _>>()
                        .map(|values| format!("{values:?}"))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            rows.sort();
            (table, rows)
        })
        .collect()
}

/// A single forwarding vault on which every readiness check passes: bot permissions
/// switched, secrets sync on, Approvals declaring every capability, Connected Devices
/// delivering here with no other computer paired, and two live heads. It holds
/// a permanent permission for each head and one for an agent that no longer exists.
pub(super) async fn ready() -> Fixture {
    let f = before_catch_up().await;
    f.rig
        .store
        .fleet_records_caught_up(MIGRATION_FLEET, 1)
        .unwrap();
    f
}

async fn before_catch_up() -> Fixture {
    let f = Fixture::on_machine(MIGRATION_MACHINE).await;
    seed_review_key(&f);
    let db = f.rig.db();
    db.execute(
        "INSERT INTO settings (name,value,updated_at_ms) VALUES ('fleet.current',?1,0)",
        [MIGRATION_FLEET],
    )
    .unwrap();
    for agent in HEADS.iter().map(|(id, _)| *id).chain([GONE_AGENT]) {
        db.execute(
            "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                 scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                 envelope_sha256, agent_id)
             SELECT ?1, name, incarnation, 'reserved:prefrontal', 'head', 'H', 'scope',
                    'permanent', 0, 1, 'hash', ?1 FROM agent_secrets WHERE name = 'review-key'",
            [agent],
        )
        .unwrap();
    }
    f.rig
        .store
        .set_authorization_mode_for_test("grants")
        .unwrap();
    f.stand.set_catalog_modules(switch_catalog(
        &REQUIRED_APPROVALS_CAPABILITIES,
        &[waiting_sender("aft")],
    ));
    f.answer(PAIRED_DEVICES, paired_devices());
    f.answer(APP_FEATURES, apps(&[("desktop", &[])]));
    f.answer(FLEET_IDENTITY, listed_heads());
    f
}

fn listed_heads() -> Reply {
    Reply::Ok(json!({"agents": HEADS
        .iter()
        .map(|(id, name)| json!({"agentId": id, "displayName": name}))
        .collect::<Vec<_>>()}))
}

/// Connected Devices with no other computer paired.
fn paired_devices() -> Reply {
    Reply::Ok(json!({
        "devices": [],
        "self": {"static_public_key_hex": "ab".repeat(32)},
    }))
}

async fn admin_op(f: &Fixture, op: Value) -> Result<Value, String> {
    rig_op(&f.rig, op).await
}

async fn rig_op(rig: &Rig, op: Value) -> Result<Value, String> {
    let params = rig.signed_admin_params(&op).await;
    let response = rig.request("admin.op", params).await;
    let body = serde_json::from_slice::<Value>(&response.body).unwrap();
    if response.header.ty == subc_protocol::FrameType::Response {
        return Ok(body["result"].clone());
    }
    assert_eq!(body["code"], "admin_refused", "{body}");
    Err(body["message"].as_str().unwrap().to_owned())
}

async fn dry_run(f: &Fixture, readers: &[&str]) -> Result<Value, String> {
    admin_op(
        f,
        json!({"op":"admin.secret_switch_dry_run","v":2,"confirmed_readers":readers}),
    )
    .await
}

pub(super) async fn start(f: &Fixture, readers: &[&str]) -> Result<Value, String> {
    admin_op(
        f,
        json!({"op":"admin.secret_switch_start","v":2,"confirmed_readers":readers}),
    )
    .await
}

async fn status(f: &Fixture) -> Value {
    admin_op(f, json!({"op":"admin.secret_switch_status","v":2}))
        .await
        .unwrap()
}

#[tokio::test]
async fn dry_run_reports_the_plan_and_each_refusal_by_code_and_writes_nothing() {
    let f = ready().await;
    let before = dump(&f);

    let plan = dry_run(&f, &all_readers()).await.unwrap();
    assert_eq!(plan["ready"], true, "{plan}");
    assert_eq!(plan["refusal"], Value::Null);
    assert_eq!(plan["holder"], true);
    assert_eq!(plan["role"], "single");
    let permissions = plan["permissions"].as_array().unwrap();
    let mapped: Vec<_> = permissions
        .iter()
        .map(|row| {
            (
                row["grant_id"].as_str().unwrap(),
                row["mapped"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        mapped,
        [
            ("agent_switch_0", true),
            ("agent_switch_1", true),
            (GONE_AGENT, false)
        ]
    );
    assert_eq!(permissions[0]["display_name"], "Head 0");
    assert!(permissions[2]["reason"].is_string());
    assert_eq!(plan["card"]["kind"], "batch");
    assert_eq!(plan["card"]["records"], 2);
    assert_eq!(
        plan["card"]["rows"],
        json!(["agent_switch_0", "agent_switch_1"])
    );
    assert!(plan["readers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|reader| reader["confirmed"] == true));

    // A readiness refusal is reported by its code, with the plan still shown.
    let unconfirmed = dry_run(&f, &[]).await.unwrap();
    assert_eq!(unconfirmed["ready"], false);
    assert_eq!(unconfirmed["refusal"]["code"], "readers_unconfirmed");
    assert_eq!(unconfirmed["refusal"]["readers"], json!(all_readers()));
    // The deadline follows the clock; the card's kind and rows do not change.
    for field in ["kind", "records", "rows"] {
        assert_eq!(unconfirmed["card"][field], plan["card"][field]);
    }
    let first = &unconfirmed["readers"][0];
    assert_eq!(first["id"], "cingulate-grant-0.4.0");
    assert_eq!(
        first["sentence"],
        "Approvals and the apps read cingulate-grant 0.4.0 records"
    );
    assert_eq!(first["confirmed"], false);

    f.stand.forget_answers();
    f.answer(APP_FEATURES, apps(&[("desktop", &[])]));
    f.answer(PAIRED_DEVICES, Reply::RetrySafe("unavailable".into()));
    let unread = dry_run(&f, &all_readers()).await.unwrap();
    assert_eq!(unread["refusal"]["code"], "fleet_delivery_not_ready");
    f.answer(PAIRED_DEVICES, paired_devices());
    let headless = dry_run(&f, &all_readers()).await.unwrap();
    assert_eq!(headless["refusal"]["code"], "agent_heads_unavailable");
    assert_eq!(headless["permissions"], Value::Null);

    // An id the vault does not list is refused before any check runs.
    let unknown = dry_run(&f, &["cingulate-grant-0.3.0"]).await.unwrap_err();
    assert!(unknown.starts_with("invalid_params/permanent"), "{unknown}");

    assert_eq!(dump(&f), before, "a dry run writes nothing");
}

#[tokio::test]
async fn start_refuses_each_failed_check_and_leaves_nothing_prepared() {
    let f = before_catch_up().await;
    let refused = |result: Result<Value, String>| result.unwrap_err();
    let delivery_refusal = "fleet_delivery_not_ready/permanent: remedy_member=fed-computer:";

    assert!(f.rig.store.fleet_guard_book_epoch().is_none());
    let message = refused(start(&f, &all_readers()).await);
    assert!(message.starts_with(delivery_refusal), "{message}");
    assert!(nothing_prepared(&f));
    f.rig
        .store
        .fleet_records_caught_up(MIGRATION_FLEET, 1)
        .unwrap();

    let message = refused(start(&f, &all_readers()[1..]).await);
    assert_eq!(
        message,
        "readers_unconfirmed/permanent: readers=cingulate-grant-0.4.0"
    );
    assert!(nothing_prepared(&f));

    f.rig.store.record_secrets_sync(false).unwrap();
    assert!(refused(start(&f, &all_readers()).await).starts_with("secrets_sync_disabled/"));
    f.rig.store.record_secrets_sync(true).unwrap();

    f.stand.set_catalog_modules(switch_catalog(
        &REQUIRED_APPROVALS_CAPABILITIES[1..],
        &[waiting_sender("aft")],
    ));
    assert_eq!(
        refused(start(&f, &all_readers()).await),
        "approvals_capability_missing/permanent: capability=flow-install-grants/v1"
    );
    f.stand.set_catalog_modules(switch_catalog(
        &REQUIRED_APPROVALS_CAPABILITIES,
        &[waiting_sender("aft")],
    ));

    let senders = |modules: &[Value]| {
        f.stand
            .set_catalog_modules(switch_catalog(&REQUIRED_APPROVALS_CAPABILITIES, modules));
    };
    let before = dump(&f);
    let old_browser = json!({"module_id":"cerebellum", "capabilities":{"provides":["x/v1"]}});
    for (modules, missing) in [
        (vec![], "aft"),
        (vec![waiting_sender("aft"), old_browser], "cerebellum"),
    ] {
        senders(&modules);
        assert_eq!(
            refused(start(&f, &all_readers()).await),
            format!(
                "sender_capability_missing/permanent: module={missing} \
                 capability=secret-use-fleet/v1"
            )
        );
        let plan = dry_run(&f, &all_readers()).await.unwrap();
        assert_eq!(plan["ready"], false);
        assert_eq!(
            plan["refusal"],
            json!({
                "code": "sender_capability_missing", "module": missing,
                "capability": "secret-use-fleet/v1",
            })
        );
    }
    senders(&[waiting_sender("aft"), waiting_sender("cerebellum")]);
    let lacking: &[&str] = &["grant-card-alternatives"];
    for (answer, message, refusal) in [
        (
            apps(&[("desktop", &[]), ("phone", lacking)]),
            "apps_feature_missing/permanent: kind=phone feature=grant-card-alternatives",
            json!({
                "code": "apps_feature_missing", "kind": "phone",
                "feature": "grant-card-alternatives",
            }),
        ),
        (
            apps(&[]),
            "apps_not_seen/transient",
            json!({"code": "apps_not_seen"}),
        ),
        (
            Reply::RouteRefusal("unavailable".into()),
            "apps_unreadable/transient",
            json!({"code": "apps_unreadable"}),
        ),
    ] {
        f.answer(APP_FEATURES, answer);
        assert_eq!(refused(start(&f, &all_readers()).await), message);
        let plan = dry_run(&f, &all_readers()).await.unwrap();
        assert_eq!(plan["refusal"], refusal);
    }
    f.answer(APP_FEATURES, apps(&[("desktop", &[]), ("phone", &[])]));
    assert_eq!(dump(&f), before);

    f.answer(PAIRED_DEVICES, Reply::RouteRefusal("unavailable".into()));
    assert_eq!(
        refused(start(&f, &all_readers()).await),
        "fleet_delivery_not_ready/permanent"
    );
    assert!(nothing_prepared(&f));
    f.answer(PAIRED_DEVICES, paired_devices());

    // A receipt for an earlier membership in the same fleet does not qualify.
    let mut book = crate::callosum_fleet::fixture_watch_book(
        &f.rig.surface,
        &json!({"devices": []}),
        &json!({"peers": []}),
    );
    book["membership"] = json!("changed-membership");
    f.rig
        .surface
        .fleet_carrier
        .set_test_book(&f.rig.surface, &book);
    let message = refused(start(&f, &all_readers()).await);
    assert!(message.starts_with(delivery_refusal), "{message}");
    assert!(nothing_prepared(&f));
    f.rig
        .store
        .fleet_records_caught_up(MIGRATION_FLEET, 2)
        .unwrap();

    f.answer(FLEET_IDENTITY, Reply::RouteRefusal("unavailable".into()));
    assert_eq!(
        refused(start(&f, &all_readers()).await),
        "agent_heads_unavailable/transient"
    );

    // Preparation's own refusal: mapped permissions but no fleet to address them in.
    f.rig
        .db()
        .execute("DELETE FROM settings WHERE name = 'fleet.current'", [])
        .unwrap();
    f.answer(
        FLEET_IDENTITY,
        Reply::Ok(json!({"agents": [{"agentId": HEADS[0].0, "displayName": HEADS[0].1}]})),
    );
    assert_eq!(
        refused(start(&f, &all_readers()).await),
        "no_current_fleet/permanent"
    );

    assert!(nothing_prepared(&f));
    assert_eq!(grant_rows(&f), 3, "no grant was retired");
    assert_eq!(f.rig.store.secrets_mode().unwrap(), SecretsMode::Forwarded);
    assert_eq!(status(&f).await["mode"], "forwarded");

    // A computer whose fleet machine id is not known yet cannot prepare anything.
    let unidentified = Fixture::new().await;
    unidentified
        .rig
        .store
        .set_authorization_mode_for_test("grants")
        .unwrap();
    unidentified.stand.set_catalog_modules(switch_catalog(
        &REQUIRED_APPROVALS_CAPABILITIES,
        &[waiting_sender("aft")],
    ));
    unidentified.answer(PAIRED_DEVICES, paired_devices());
    unidentified.answer(APP_FEATURES, apps(&[("desktop", &[])]));
    assert_eq!(
        refused(start(&unidentified, &all_readers()).await),
        "machine_id_unavailable/permanent"
    );
    assert!(nothing_prepared(&unidentified));
}

#[tokio::test]
async fn start_commits_flips_the_mode_and_leaves_a_pending_card_and_a_second_start_refuses() {
    let f = ready().await;
    let reply = start(&f, &all_readers()).await.unwrap();
    assert_eq!(reply["switched"], true, "{reply}");
    assert_eq!(reply["card_filing"], "approvals_feed");
    assert_eq!(reply["card"]["kind"], "batch");
    assert_eq!(reply["card"]["records"], 2);
    let mut retired: Vec<_> = reply["retired"]["secret_grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    retired.sort_unstable();
    assert_eq!(retired, ["agent_switch_0", "agent_switch_1", GONE_AGENT]);
    assert_eq!(grant_rows(&f), 0);

    assert_eq!(f.rig.store.secrets_mode().unwrap(), SecretsMode::Fleet);
    let card = f.rig.store.secret_switch_card_status().unwrap().unwrap();
    assert_eq!(card.run_id, reply["run_id"].as_str().unwrap());
    assert_eq!(card.state, "unfiled");
    assert!(card.batch);
    let reported = status(&f).await;
    assert_eq!(reported["mode"], "fleet");
    assert_eq!(reported["catch_up"], "pending");
    assert_eq!(reported["card"]["state"], "unfiled");
    assert_eq!(reported["card"]["run_id"], reply["run_id"]);

    let before = dump(&f);
    assert_eq!(
        start(&f, &all_readers()).await.unwrap_err(),
        "already_switched/permanent"
    );
    let again = dry_run(&f, &all_readers()).await.unwrap();
    assert_eq!(again["switched"], true);
    assert_eq!(again["catch_up"], "pending");
    assert_eq!(again["refusal"]["code"], "already_switched");
    assert_eq!(dump(&f), before, "a refused second start writes nothing");
}

/// The `ck auth` command line waits 15 s for the reply to either op. The modules that an op
/// asks one after the other share 10 s, so three slow answers can't push the outcome, or a
/// start, past that wait.
#[tokio::test]
async fn both_commands_ask_every_module_under_one_deadline_and_never_start_late() {
    for op in ["admin.secret_switch_dry_run", "admin.secret_switch_start"] {
        for slow_devices in [false, true] {
            let f = ready().await;
            let before = dump(&f);
            let (seen, devices, heads) = (Held::new(), Held::new(), Held::new());
            f.answer(APP_FEATURES, Reply::Hold(seen.clone()));
            f.answer(PAIRED_DEVICES, Reply::Hold(devices.clone()));
            f.answer(FLEET_IDENTITY, Reply::Hold(heads.clone()));
            let rig = Arc::clone(&f.rig);
            let body = json!({"op":op,"v":2,"confirmed_readers":all_readers()});
            tokio::time::pause();
            let mut command = tokio::spawn(async move { rig_op(&rig, body).await });

            let refusal = |outcome: Result<Value, String>| match outcome {
                Ok(report) => {
                    assert_eq!(report["ready"], false);
                    report["refusal"]["code"].as_str().unwrap().to_owned()
                }
                Err(message) => message.split('/').next().unwrap().to_owned(),
            };
            seen.arrived_before(&mut command).await;
            if slow_devices {
                tokio::time::advance(Duration::from_secs(6)).await;
                seen.release(apps(&[("desktop", &[])]));
                devices.arrived_before(&mut command).await;
                let late = support::resolved_after_advance(command, Duration::from_millis(4_001));
                assert_eq!(refusal(late.await), "fleet_delivery_not_ready", "{op}");
                // No time was left to ask the last module.
                assert!(!f.stand.saw_method(FLEET_IDENTITY), "{op}");
            } else {
                tokio::time::advance(Duration::from_secs(4)).await;
                seen.release(apps(&[("desktop", &[])]));
                devices.arrived_before(&mut command).await;
                tokio::time::advance(Duration::from_secs(4)).await;
                devices.release(paired_devices());
                heads.arrived_before(&mut command).await;
                let late = support::resolved_after_advance(command, Duration::from_millis(2_001));
                assert_eq!(refusal(late.await), "agent_heads_unavailable", "{op}");
            }
            assert_eq!(dump(&f), before, "{op} writes nothing");
            tokio::time::resume();
        }
    }
}

/// All modules answered in time, but another write holds the store until the time is over.
/// The command has stopped waiting by then, so nothing may start.
#[tokio::test]
async fn a_start_that_waits_for_the_store_until_the_deadline_changes_nothing() {
    let f = ready().await;
    let before = dump(&f);
    let heads = Held::new();
    f.answer(FLEET_IDENTITY, Reply::Hold(heads.clone()));
    let rig = Arc::clone(&f.rig);
    let body = json!({
        "op":"admin.secret_switch_start","v":2,"confirmed_readers":all_readers(),
    });
    tokio::time::pause();
    let mut command = tokio::spawn(async move { rig_op(&rig, body).await });
    heads.arrived_before(&mut command).await;

    let other_write = f.rig.db();
    other_write.execute_batch("BEGIN IMMEDIATE").unwrap();
    heads.release(listed_heads());
    // Time for the start to get to the store. If it hasn't, it is late all the same.
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(10_001)).await;
    other_write.execute_batch("ROLLBACK").unwrap();
    assert_eq!(
        command.await.unwrap().unwrap_err(),
        "agent_heads_unavailable/transient"
    );
    assert_eq!(dump(&f), before);
    tokio::time::resume();
}

#[tokio::test]
async fn status_reports_each_paired_vaults_mode_from_sync_status() {
    let f = Fixture::new().await;
    let fp = |n: u8| format!("{n}").repeat(32);
    let stream = |n: u8| format!("{n}").repeat(64);
    let bindings = json!([
        [fp(1), stream(1), fp(1)],
        [fp(2), stream(2), fp(2)],
        [fp(3), stream(3), fp(3)],
        [fp(4), stream(4), fp(4)],
        [fp(4), stream(5), fp(4)],
    ]);
    let modes = json!([
        [fp(1), stream(1), "fleet"],
        [fp(2), stream(2), "forwarded"],
        [fp(4), stream(4), "fleet"],
    ]);
    let db = f.rig.db();
    for (name, value) in [
        ("sync.status_bindings", bindings),
        ("sync.status_secrets_modes", modes),
    ] {
        db.execute(
            "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)",
            rusqlite::params![name, value.to_string()],
        )
        .unwrap();
    }
    let reported = status(&f).await;
    assert_eq!(reported["mode"], "forwarded");
    assert_eq!(reported["catch_up"], "forwarded");
    assert_eq!(reported["card"], Value::Null);
    let member = |n: u8| format!("fed-computer:{}", fp(n));
    assert_eq!(
        reported["peers"],
        json!([
            {"member_id": member(1), "mode": "fleet"},
            {"member_id": member(2), "mode": "forwarded"},
            // Bound with no stated mode, or on two streams at once: unknown.
            {"member_id": member(3), "mode": "unknown"},
            {"member_id": member(4), "mode": "unknown"},
        ])
    );
}
