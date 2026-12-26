//! Signing in again with another account under the same id: the `login-account-change-v1`
//! samples, from the real login handlers against a recorded Google transport.

use credentials_core::google_login::GoogleLoginProvider;
use credentials_core::refresh_adapters::fixture::FixtureTransport;

use super::google_login_samples::{
    code_query, google_rig, reply, sign_in, tokens, userinfo, work_userinfo, EMAIL, FORBIDDEN,
    WORK_EMAIL,
};
use super::*;
use crate::operator_op_tests::desktop_samples::sample;

const ID: &str = "oauth:google";
const README: &[u8] = include_bytes!("../fixtures/login-account-change-v1/README.md");
const SIGNED_IN_AT_MS: i64 = 1_755_000_000_000;

type Reply = Result<HttpResponse, RefreshError>;

/// Google answers the sign-in, but not the question whose account it is.
fn no_userinfo() -> Reply {
    reply(503, json!({"error": "backend_error"}))
}

fn again(replace_account: bool) -> Value {
    let mut params = json!({"provider": "google", "id": ID, "replace": true});
    if replace_account {
        params["replace_account"] = json!(true);
    }
    params
}

fn done(email: Option<&str>) -> Value {
    let identity = email.map_or(
        json!({}),
        |email| json!({"account_id": email, "email": email}),
    );
    // The catalog has no provider id for a Gemini CLI sign-in, and says so each time.
    json!({"event": "done", "id": ID, "identity": identity, "notes": ["no_provider_ids"]})
}

/// Sign in as the first account, then again as the second one, and record the second.
async fn sign_in_twice(first: Reply, second: Reply, replace_account: bool, end: Value) -> Value {
    let http = Arc::new(FixtureTransport::new(vec![
        tokens(),
        first,
        tokens(),
        second,
    ]));
    let rig = google_rig(http, TestHooks::default());
    bind_desktop(&rig).await;
    for seed in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(seed, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    let gemini = GoogleLoginProvider::Gemini;
    let create = json!({"provider": "google", "id": ID, "replace": false});
    let (_, event) = sign_in(&rig, create, gemini, code_query, false).await;
    assert_eq!(event["event"], "done", "{event}");
    let handle = credentials_core::store::mint_handle().unwrap();
    rig.store
        .put_handle_hash(&handle.hash, ID, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    rig.store
        .set_plan_audited(ID, Some("pro"), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    let before = listed(&rig).await;
    let saved = rig.store.get(ID).unwrap();
    let audit = rig.store.read_audit(None).unwrap();

    let params = again(replace_account);
    let (wire, event) = sign_in(&rig, params.clone(), gemini, code_query, false).await;
    assert_eq!(event, end);
    if event["event"] == "failed" {
        assert_eq!(rig.store.get(ID).unwrap(), saved, "nothing may be saved");
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    } else {
        assert_eq!(rig.store.get(ID).unwrap().record_version, 2);
    }
    assert_eq!(
        rig.store.resolve_handle(&handle.raw).unwrap(),
        ID,
        "programs keep their handle"
    );
    let after = listed(&rig).await;
    json!({
        "params": params,
        "wire": wire,
        "connectors_before": before,
        "connectors_after": after,
    })
}

async fn listed(rig: &Rig) -> Value {
    rig.store
        .force_credential_incarnation_for_test(ID, &"a".repeat(32));
    rig.db()
        .execute(
            "UPDATE credentials SET created_at_ms = ?1, signed_in_at_ms = ?1",
            [SIGNED_IN_AT_MS],
        )
        .unwrap();
    sample(&raw_reply(rig, "connectors.list", json!({})).await)["body"]["result"]["rows"].clone()
}

#[tokio::test]
async fn account_change_samples_are_producer_generated_and_pinned() {
    let refused = sign_in_twice(
        userinfo(),
        work_userinfo(),
        false,
        account_changed_end(
            &format!("'{ID}' belongs to {EMAIL}, but you signed in as {WORK_EMAIL}."),
            json!({"difference": "account", "saved_name": EMAIL, "new_name": WORK_EMAIL}),
        ),
    )
    .await;
    assert_eq!(refused["connectors_before"], refused["connectors_after"]);
    let replaced = sign_in_twice(userinfo(), work_userinfo(), true, done(Some(WORK_EMAIL))).await;
    assert_ne!(replaced["connectors_before"], replaced["connectors_after"]);
    let same = sign_in_twice(userinfo(), userinfo(), false, done(Some(EMAIL))).await;
    // The new sign-in keeps the saved account when Google doesn't say whose it is.
    let new_unknown = sign_in_twice(userinfo(), no_userinfo(), false, done(Some(EMAIL))).await;
    let saved_unknown = sign_in_twice(
        no_userinfo(),
        work_userinfo(),
        false,
        account_changed_end(
            &format!(
                "The saved login doesn't say which account it belongs to. You signed in as \
                 {WORK_EMAIL}."
            ),
            json!({"difference": "saved_unknown", "new_name": WORK_EMAIL}),
        ),
    )
    .await;
    let saved_unknown_allowed =
        sign_in_twice(no_userinfo(), work_userinfo(), true, done(Some(WORK_EMAIL))).await;
    // Nothing to compare on either side, so nobody is asked.
    let both_unknown = sign_in_twice(no_userinfo(), no_userinfo(), false, done(None)).await;

    let rig = google_rig(
        Arc::new(FixtureTransport::new(vec![])),
        TestHooks::default(),
    );
    bind_desktop(&rig).await;
    let mut invalid = serde_json::Map::new();
    for (name, params) in [
        (
            "without_replace",
            json!({"provider": "google", "replace": false, "replace_account": true}),
        ),
        (
            "key",
            json!({"provider": "openai", "id": "apikey:openai", "replace": true, "replace_account": true}),
        ),
        (
            "null",
            json!({"provider": "google", "replace": true, "replace_account": null}),
        ),
    ] {
        let frame = raw_reply(&rig, "login.start", params.clone()).await;
        error(&frame_result(frame.clone()), "invalid_params", "permanent");
        invalid.insert(
            name.into(),
            json!({"params": params, "reply": sample(&frame)}),
        );
    }
    assert_no_session(&rig);

    let cases = json!({
        "other_account": refused,
        "other_account_allowed": replaced,
        "same_account": same,
        "new_account_unknown": new_unknown,
        "saved_account_unknown": saved_unknown,
        "saved_account_unknown_allowed": saved_unknown_allowed,
        "both_accounts_unknown": both_unknown,
        "refusals": invalid,
    });
    let bytes = serde_json::to_string_pretty(&cases).unwrap() + "\n";
    for forbidden in FORBIDDEN {
        assert!(!bytes.contains(forbidden));
    }
    super::desktop_samples::pin_samples(
        "login-account-change-v1",
        &[("README.md", README), ("cases.json", bytes.as_bytes())],
    );
}
