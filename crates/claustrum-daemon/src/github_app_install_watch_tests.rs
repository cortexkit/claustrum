//! The vault finds the installation of an App after the command stopped waiting.

use super::super::install_watch::*;
use super::*;
use crate::tests::federation_fixture_support::{self as support, Ledger, Reply};

const APP: &str = "github_app:created-app";
const INSTALLED: &str = "github_app.installed";
const MINUTE: Duration = Duration::from_secs(60);
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn not_installed() -> Step {
    reply(200, json!([]))
}

/// A vault that has just created an App, before anybody installed it.
async fn created_app(looks: Vec<Step>) -> (Rig, i64) {
    let mut steps = vec![reply(201, conversion("created-app"))];
    steps.extend(looks);
    let rig = Rig::new(steps, false);
    assert_result(
        rig.call(&create_body(CODE, AGENT, None)).await,
        created("created-app"),
    );
    let waiting = rig.store.github_apps_waiting_for_install().unwrap();
    assert_eq!(waiting.len(), 1);
    (rig, waiting[0].created_at_ms)
}

async fn round(rig: &Rig, watch: &mut InstallWatch, now: Instant, now_ms: i64) -> Option<Instant> {
    rig.admin
        .github_apps
        .look_for_installations(&rig.engine, rig.admin.home().outbound(), watch, now, now_ms)
        .await
}

fn requests(rig: &Rig) -> usize {
    rig.http.requests.lock().unwrap().len()
}

fn waits(rig: &Rig) -> bool {
    !rig.store
        .github_apps_waiting_for_install()
        .unwrap()
        .is_empty()
}

fn identity_write() -> Reply {
    let mut reply = entorhinal_records(ENTORHINAL_VAULT_WRITES)[2]["reply"].clone();
    reply["result"]["github_identity"] = json!({"kind":"app", "app_id":LARGE_APP_ID,
        "app_slug":"created-app", "installation_id":42, "client_id":"fixture-client-id",
        "credential_ref":APP,
        "coauthor_line":"created-app[bot] <99+created-app[bot]@users.noreply.github.com>"});
    entorhinal_reply(&reply)
}

fn identity_writes(peer: &support::SharedCallosumStandIn) -> usize {
    peer.ledger()
        .iter()
        .filter(|row| {
            matches!(row, Ledger::Request { method, .. } if method == "agent.set_github_identity")
        })
        .count()
}

#[test]
fn a_waiting_app_is_looked_at_often_at_first_then_rarely_and_not_after_seven_days() {
    let second = Duration::from_secs(1);
    for (age, expected) in [
        (Duration::ZERO, Some(MINUTE)),
        (EVERY_MINUTE_LIMIT - second, Some(MINUTE)),
        (EVERY_MINUTE_LIMIT, Some(10 * MINUTE)),
        (TEN_MINUTES_LIMIT - second, Some(10 * MINUTE)),
        (TEN_MINUTES_LIMIT, Some(60 * MINUTE)),
        (HOURLY_LIMIT - second, Some(60 * MINUTE)),
        (HOURLY_LIMIT, None),
    ] {
        assert_eq!(pause(age), expected, "{age:?}");
    }
}

#[tokio::test]
async fn a_late_installation_is_found_and_recorded_once() {
    let (rig, created_ms) = created_app(vec![
        not_installed(),
        app_installation(),
        reply(200, json!({"id":99})),
    ])
    .await;
    let (peer, _root) = attach_agents_without_identity(&rig).await;
    peer.answer(
        support::TARGET_MODULE,
        "agent.set_github_identity",
        identity_write(),
    );
    let before = requests(&rig);
    let start = Instant::now();
    let mut watch = InstallWatch::default();

    assert_eq!(
        round(&rig, &mut watch, start, created_ms).await,
        Some(start + MINUTE)
    );
    assert_eq!(requests(&rig), before + 1);
    // Something else woke the watch: the App isn't due yet.
    let early = start + MINUTE / 2;
    assert_eq!(
        round(&rig, &mut watch, early, created_ms + 30_000).await,
        Some(start + MINUTE)
    );
    assert_eq!(requests(&rig), before + 1);
    assert!(waits(&rig));

    let due = start + MINUTE;
    assert_eq!(
        round(&rig, &mut watch, due, created_ms + 60_000).await,
        None
    );
    assert!(!waits(&rig));
    assert_eq!(audit_count(&rig, INSTALLED), 1);
    assert_eq!(identity_writes(&peer), 1);

    // Nothing waits any more, so nothing is asked again, also after a restart.
    let after = requests(&rig);
    let later = due + 60 * MINUTE;
    let later_ms = created_ms + 3_660_000;
    assert_eq!(round(&rig, &mut watch, later, later_ms).await, None);
    let mut restarted = InstallWatch::default();
    assert_eq!(round(&rig, &mut restarted, later, later_ms).await, None);
    assert_eq!(requests(&rig), after);
    assert_eq!(audit_count(&rig, INSTALLED), 1);
    assert_eq!(identity_writes(&peer), 1);
}

#[tokio::test]
async fn each_start_looks_once_and_the_age_of_the_app_decides_about_the_rest() {
    let (rig, created_ms) = created_app(vec![
        not_installed(),
        not_installed(),
        Step::TransportError,
        not_installed(),
    ])
    .await;
    let now = Instant::now();
    let before = requests(&rig);

    let mut third_day = InstallWatch::default();
    assert_eq!(
        round(&rig, &mut third_day, now, created_ms + 3 * DAY_MS).await,
        Some(now + 60 * MINUTE)
    );
    assert_eq!(requests(&rig), before + 1);

    let mut old = InstallWatch::default();
    let old_ms = created_ms + 7 * DAY_MS;
    assert_eq!(round(&rig, &mut old, now, old_ms).await, None);
    assert_eq!(requests(&rig), before + 2);
    assert_eq!(round(&rig, &mut old, now, old_ms).await, None);
    assert_eq!(requests(&rig), before + 2);

    // GitHub couldn't be reached at this start, so the look is still owed.
    let mut offline = InstallWatch::default();
    let again = round(&rig, &mut offline, now, old_ms).await.unwrap();
    assert_eq!(again, now + 60 * MINUTE);
    assert_eq!(round(&rig, &mut offline, again, old_ms).await, None);
    assert_eq!(requests(&rig), before + 4);
    assert!(waits(&rig));
}

#[tokio::test]
async fn a_look_never_waits_for_an_app_that_another_operation_uses() {
    let (rig, created_ms) = created_app(vec![
        app_installation(),
        app_installation(),
        reply(200, json!({"id":99})),
    ])
    .await;
    let start = Instant::now();
    let mut watch = InstallWatch::default();
    let held = rig.engine.acquire_admin_lock(APP).await;
    // This would never return if it waited for the lock held above.
    let next = round(&rig, &mut watch, start, created_ms).await;
    assert_eq!(next, Some(start + MINUTE));
    assert!(waits(&rig));
    assert_eq!(audit_count(&rig, INSTALLED), 0);
    drop(held);
    round(&rig, &mut watch, start + MINUTE, created_ms + 60_000).await;
    assert!(!waits(&rig));
    assert_eq!(audit_count(&rig, INSTALLED), 1);
}

#[tokio::test]
async fn an_identity_that_could_not_be_recorded_is_tried_again() {
    let (rig, created_ms) = created_app(vec![
        app_installation(),
        reply(200, json!({"id":99})),
        app_installation(),
        reply(200, json!({"id":99})),
    ])
    .await;
    let (peer, _root) = attach_agents_without_identity(&rig).await;
    peer.answer(
        support::TARGET_MODULE,
        "agent.set_github_identity",
        Reply::Drop,
    );
    let start = Instant::now();
    let mut watch = InstallWatch::default();
    let next = round(&rig, &mut watch, start, created_ms).await;
    assert_eq!(next, Some(start + MINUTE));
    assert!(!waits(&rig), "the bot can be used meanwhile");

    peer.answer(
        support::TARGET_MODULE,
        "agent.set_github_identity",
        identity_write(),
    );
    let due = start + MINUTE;
    assert_eq!(
        round(&rig, &mut watch, due, created_ms + 60_000).await,
        None
    );
    assert_eq!(identity_writes(&peer), 2);
    assert_eq!(audit_count(&rig, INSTALLED), 1);
}

#[tokio::test]
async fn a_new_app_wakes_the_watch_and_without_one_nothing_is_asked() {
    let rig = Rig::new(vec![reply(201, conversion("created-app"))], false);
    let mut watch = InstallWatch::default();
    let start = Instant::now();
    assert_eq!(round(&rig, &mut watch, start, 0).await, None);
    assert_eq!(requests(&rig), 0);

    assert_result(
        rig.call(&create_body(CODE, AGENT, None)).await,
        created("created-app"),
    );
    // The announcement is already there, so this must not have to wait.
    tokio::select! {
        biased;
        () = rig.admin.github_apps.agent_app_writes.changed() => {}
        () = std::future::ready(()) => panic!("the new App was not announced"),
    }
    let created_ms = rig.store.github_apps_waiting_for_install().unwrap()[0].created_at_ms;
    // The command looks by itself during the first minute.
    assert_eq!(
        round(&rig, &mut watch, start, created_ms).await,
        Some(start + MINUTE)
    );
    assert_eq!(requests(&rig), 1, "only the conversion");
}
