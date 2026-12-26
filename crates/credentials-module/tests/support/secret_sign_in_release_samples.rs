//! Replies to `secret.use` for a saved login whose permission also covers pressing the
//! website's sign-in button, beside one that doesn't, and how `secret.list` shows both.
//! Recorded for the browser module, which asks the person again unless the reply says that it
//! needn't, and for the apps that list permissions.

use super::*;
use credentials_core::store::FleetPageInputs;

const SAMPLES: &str = "tests/fixtures/secret-sign-in-release-v1";
const CAPABILITY: &str = "secret-sign-in/v1";
const FEATURE: &str = "secret-sign-in";
/// What the browser module declares when it reads `sign_in` in the reply.
const BROWSER_CAPABILITY: &str = "saved-login-sign-in/v1";
/// The saved login that `seed_site_login` stores.
const LOGIN: &str = "review-login";

fn login_params() -> Value {
    json!({"name":LOGIN, "stamp":fleet_agent_card_head("H", 1),
        "target":{"origin":"https://x.test"}})
}

/// Install an Approvals and a browser module that declare signing in or don't.
fn install(t: &Answers, approvals: bool, browser: bool) {
    let mut capabilities = FLEET_AGENT_CARD_CAPABILITIES.to_vec();
    capabilities.extend(approvals.then_some(CAPABILITY));
    let mut provides = vec!["secret-use-fleet/v1"];
    provides.extend(browser.then_some(BROWSER_CAPABILITY));
    let browser = json!({"module_id":"cerebellum", "capabilities":{"provides":provides}});
    t.f.stand
        .set_catalog_modules(switch_catalog(&capabilities, &[browser]));
}

/// From now on Approvals takes cards that cover signing in, the browser module reads it in a
/// reply, and the person's one app shows it.
fn everyone_shows_sign_in(t: &Answers) {
    install(t, true, true);
    t.f.answer(APP_FEATURES, apps(&[("phone", &[])]));
}

async fn login_story() -> Story {
    Story::new("cerebellum", "secret.use", login_params()).await
}

/// Record the permissions that `secret.list` and `permissions.list` show for the login. The ids
/// and digests of permissions are random, so a fixed text stands in their place.
fn list(story: &mut Story, at: i64) {
    let page = FleetPageInputs {
        machine: Some(MIGRATION_MACHINE),
        ..FleetPageInputs::default()
    };
    let store = &story.t.f.rig.store;
    let reply = store.secret_desktop_list_with(page, || at).unwrap();
    let secrets = reply["secrets"].as_array().unwrap();
    let login = secrets.iter().find(|secret| secret["name"] == LOGIN);
    let mut rows = login.unwrap()["fleet_grants"].clone();
    for (n, row) in rows.as_array_mut().unwrap().iter_mut().enumerate() {
        row["grant_id"] = json!(format!("{:032x}", n + 1));
        if row.get("record_digest").is_some() {
            row["record_digest"] = json!(format!("{:064x}", n + 1));
        }
    }
    let permissions = store.secret_permissions_list(None, at).unwrap();
    let mut page_rows = permissions["grants"].as_array().unwrap().clone();
    page_rows.retain(|row| row["subject_label"] == LOGIN);
    for (n, row) in page_rows.iter_mut().enumerate() {
        if row.get("fleet").is_some() {
            row["fleet"]["grant_id"] = json!(format!("{:032x}", n + 1));
            row["fleet"]["record_digest"] = json!(format!("{:064x}", n + 1));
        } else {
            row["id"] = json!(format!("{:032x}", n + 1));
            // The vault notes the time of its own clock here.
            row["granted_at_ms"] = json!(NOW);
            row["card_ref"] = json!(format!("{:064x}", n + 1));
        }
    }
    story.steps.push(json!({
        "step": "listed", "at_ms": at,
        "request": {"method": "secret.list", "params": {}},
        "rows_of_the_login": rows,
        "rows_of_permissions_list": page_rows,
    }));
}

fn listed_sign_in(story: &Story) -> Vec<Option<&Value>> {
    let rows = &story.steps.last().unwrap()["rows_of_the_login"];
    let rows = rows.as_array().unwrap();
    rows.iter().map(|row| row.get("sign_in")).collect()
}

fn permissions_label(story: &Story) -> &str {
    let rows = &story.steps.last().unwrap()["rows_of_permissions_list"];
    assert_eq!(rows.as_array().unwrap().len(), 1);
    rows[0]["scope_label"].as_str().unwrap()
}

async fn allow_until_removed(story: &mut Story, card: &Value) {
    let (id, _, _) = alternative(card, 1);
    let signed = container(card, 1, &story.t.device);
    let answer = grant_answer(&card_id(card), &id, &signed);
    story.t.feed(vec![answer]).await;
    assert_eq!(story.t.deliver(&signed).await, (ResultState::Applied, None));
}

/// A yes that also covers signing in: "once", "for a day" or until it is removed.
async fn covers_signing_in(choice: &str, case: &str) -> Value {
    let mut story = login_story().await;
    everyone_shows_sign_in(&story.t);
    let (_, card) = story.asked().await;
    if choice == "permanent" {
        allow_until_removed(&mut story, &card).await;
    } else {
        settle_local(&mut story.t, &card, choice).await;
    }
    list(&mut story, NOW + 1);
    assert_eq!(listed_sign_in(&story), [Some(&json!(true))]);
    assert_eq!(
        permissions_label(&story),
        "sign in to https://x.test with review-login"
    );
    let released = story.call("released", NOW + REPEAT_MS);
    assert_eq!(released["sign_in"], true);
    let next = story.call("next_use", NOW + 2 * REPEAT_MS);
    if choice == "once" {
        assert_eq!(next["status"], "approval_required");
    } else {
        assert_eq!(next, released);
    }
    story.finish(case)
}

/// A permission from a card that spoke only of using the secret. It stays that when Approvals
/// and the app are newer, and no other card comes.
async fn older_permission() -> Value {
    let mut story = login_story().await;
    let (_, card) = story.asked().await;
    allow_until_removed(&mut story, &card).await;
    everyone_shows_sign_in(&story.t);
    list(&mut story, NOW + 1);
    assert_eq!(listed_sign_in(&story), [None]);
    assert_eq!(
        permissions_label(&story),
        "fill review-login on https://x.test"
    );
    for (step, at) in [
        ("released", NOW + REPEAT_MS),
        ("next_use", NOW + 2 * REPEAT_MS),
    ] {
        let reply = story.call(step, at);
        assert_eq!(reply["status"], "released");
        assert!(reply.get("sign_in").is_none());
    }
    assert_eq!(story.cards(), 1);
    story.finish("older_permission_for_the_use_alone")
}

#[tokio::test]
async fn secret_sign_in_release_samples_are_the_replies_of_the_vault() {
    let _clock = FixedClock::new();
    let samples = [
        covers_signing_in("once", "signs_in_once").await,
        covers_signing_in("session", "signs_in_for_a_day").await,
        covers_signing_in("permanent", "signs_in_until_removed").await,
        older_permission().await,
    ];
    pin(SAMPLES, &with_fixed_request_ids(&samples));
}

/// What the sent card asks for: whether each lasting choice and the statement cover signing
/// in. They always agree.
fn card_signs_in(card: &Value) -> bool {
    let signs_in = serde_json::from_slice::<Value>(&statement(card)).unwrap()["sign_in"] == true;
    for index in 0..2 {
        let (_, _, payload) = alternative(card, index);
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        let expected = if signs_in { "sign_in" } else { "use" };
        assert_eq!(payload["rows"][0]["actions"][0]["id"], expected);
    }
    signs_in
}

/// One card for a login asks once about the apps, in the same pass that reads the catalog. It
/// covers signing in only if Approvals takes that, the browser module reads it and every app
/// seen can show it.
#[tokio::test]
async fn a_login_card_covers_signing_in_only_if_every_module_and_app_can() {
    let _clock = FixedClock::new();
    let refused = || Reply::Ok(json!({"error":{"code":"unknown_method","class":"permanent"}}));
    let lacks: &[&str] = &[FEATURE];
    let both = (true, true);
    for ((approvals, browser), reply, expected) in [
        (both, apps(&[("phone", &[]), ("desktop", &[])]), true),
        ((false, true), apps(&[("phone", &[])]), false),
        ((true, false), apps(&[("phone", &[])]), false),
        (both, apps(&[("phone", &[]), ("desktop", lacks)]), false),
        (both, apps(&[]), false),
        (both, refused(), false),
    ] {
        let mut story = login_story().await;
        install(&story.t, approvals, browser);
        story.t.f.answer(APP_FEATURES, reply);
        let (_, card) = story.asked().await;
        assert_eq!(card_signs_in(&card), expected);
        assert_eq!(
            story.t.f.requests(APP_FEATURES),
            [
                json!({"features":["grant-card", "grant-card-secrets", "grant-card-alternatives",
                "secret-use-envelope", FEATURE]})
            ]
        );
        // A later pass, and a use that finds the open card, ask nothing more.
        story.call("repeat", NOW + REPEAT_MS);
        story.t.pass().await;
        assert_eq!(story.t.f.requests(APP_FEATURES).len(), 1);
        assert_eq!(story.t.filings(), 1);
    }
}

/// A browser module from before the member refuses the whole reply that has it. The permission
/// may be older than that module, so what is installed at the time of the use decides.
#[tokio::test]
async fn an_installed_browser_module_that_cannot_read_sign_in_does_not_get_it() {
    let _clock = FixedClock::new();
    let fixture = Fixture::on_machine(MIGRATION_MACHINE).await;
    let t = Answers::with_fixture(fixture, MIGRATION_MACHINE).await;
    let mut story = Story::on(t, "cerebellum", "secret.use", login_params());
    everyone_shows_sign_in(&story.t);
    let (_, card) = story.asked().await;
    allow_until_removed(&mut story, &card).await;
    let browser = Principal::Reserved {
        module_id: "cerebellum".into(),
    };
    let rig = &story.t.f.rig;
    let params = login_params();
    let released = || async {
        let answer = crate::secret_call_route::serve_secret_call(
            &rig.surface,
            &rig.admin,
            Some(&browser),
            "secret.use",
            &params,
        )
        .await;
        let Ok(crate::secret_use::UseAnswer::Reply(reply)) = answer else {
            panic!("expected a secret.use reply");
        };
        assert_eq!(reply["status"], "released", "{reply}");
        assert!(reply["password"].is_string());
        reply.get("sign_in").cloned()
    };
    assert_eq!(released().await, Some(json!(true)));
    // The module is put back to an earlier version, and later updated again.
    install(&story.t, true, false);
    assert_eq!(released().await, None);
    install(&story.t, true, true);
    assert_eq!(released().await, Some(json!(true)));
    // The supervisor's list says nothing about the module.
    story.t.f.stand.set_catalog_modules(vec![]);
    assert_eq!(released().await, None);
}

#[tokio::test]
async fn no_other_card_asks_about_the_apps() {
    let _clock = FixedClock::new();
    let mut story = Story::key_use().await;
    everyone_shows_sign_in(&story.t);
    let (_, card) = story.asked().await;
    assert!(!card_signs_in(&card));
    let sudo = sudo_params(fleet_agent_card_head("H", 1), "printf fixture");
    serve(&story.t.f, "aft", "secret.use", &sudo, NOW);
    story.t.pass().await;
    assert_eq!(story.t.filings(), 2);
    assert!(story.t.f.requests(APP_FEATURES).is_empty());
}
