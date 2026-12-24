//! Desktop sign-in for Gemini CLI (`oauth:google`) and Antigravity
//! (`antigravity:google`), driven through the real login handlers against a
//! recorded Google transport, and the `login-google-v1` samples they produce.

use std::collections::BTreeMap;

use credentials_core::google_login::{self, GoogleLoginProvider};
use credentials_core::refresh_adapters::fixture::FixtureTransport;

use super::*;
use crate::operator_op_tests::desktop_samples::sample;

const CODE: &str = "fixture-google-authorization-code";
const ACCESS: &str = "fixture-google-access-token";
const REFRESH: &str = "fixture-google-refresh-token";
pub(super) const EMAIL: &str = "fixture-person@example.com";
pub(super) const WORK_EMAIL: &str = "fixture-work@example.com";
const WORK_ID: &str = "antigravity:google:work";
const INCARNATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ADDED_AT_MS: i64 = 1_755_000_000_000;
/// Private inputs that no sample may contain.
pub(super) const FORBIDDEN: [&str; 3] = [CODE, ACCESS, REFRESH];
const README: &[u8] = include_bytes!("../fixtures/login-google-v1/README.md");
const USER_PROJECT: &str = "fixture-user-project";
const MANAGED_PROJECT: &str = "fixture-managed-project";
const PINNED_STATE: &str = "00000000000000000000000000000000";

pub(super) fn reply(status: u16, body: Value) -> Result<HttpResponse, RefreshError> {
    Ok(HttpResponse {
        status,
        body: body.to_string().into_bytes(),
    })
}

pub(super) fn tokens() -> Result<HttpResponse, RefreshError> {
    reply(
        200,
        json!({"access_token":ACCESS, "refresh_token":REFRESH, "expires_in":3599,
               "token_type":"Bearer", "scope":google_login::SCOPES.join(" ")}),
    )
}

pub(super) fn userinfo() -> Result<HttpResponse, RefreshError> {
    reply(
        200,
        json!({"id":"100000000000000000001", "email":EMAIL, "verified_email":true}),
    )
}

pub(super) fn work_userinfo() -> Result<HttpResponse, RefreshError> {
    reply(
        200,
        json!({"id":"100000000000000000002", "email":WORK_EMAIL, "verified_email":true}),
    )
}

fn project() -> Result<HttpResponse, RefreshError> {
    reply(
        200,
        json!({"cloudaicompanionProject":MANAGED_PROJECT, "projectId":USER_PROJECT,
               "currentTier":{"id":"free-tier"}}),
    )
}

fn params(provider: &str, replace: bool) -> Value {
    json!({"provider":provider, "replace":replace})
}

/// One sign-in from `login.start` to the terminal watch event. Returns the recorded
/// start, watch and complete frames, with the random `state` pinned. The callback
/// reaches the vault through the loopback listener when `via_listener`, otherwise
/// pasted into `login.complete`.
pub(super) async fn sign_in(
    rig: &Rig,
    params: Value,
    provider: GoogleLoginProvider,
    callback_query: impl Fn(&str) -> String,
    via_listener: bool,
) -> (Value, Value) {
    let mut start = sample(&raw_reply(rig, "login.start", params).await);
    let result = &start["body"]["result"];
    assert_eq!(result["mode"], "loopback", "{start}");
    let session = id(result).to_owned();
    let mut authorize = reqwest::Url::parse(result["url"].as_str().unwrap()).unwrap();
    assert_eq!(
        (authorize.scheme(), authorize.host_str(), authorize.path()),
        ("https", Some("accounts.google.com"), "/o/oauth2/v2/auth")
    );
    let fields = authorize
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    let state = fields["state"].clone();
    assert!(!state.is_empty());
    // Exactly the terminal flow's authorize request: the registered loopback
    // redirect, offline consent and no PKCE challenge.
    assert_eq!(
        fields,
        BTreeMap::from([
            ("access_type".to_owned(), "offline".to_owned()),
            ("client_id".to_owned(), provider.client_id()),
            ("prompt".to_owned(), "consent".to_owned()),
            (
                "redirect_uri".to_owned(),
                provider.redirect_uri().to_owned()
            ),
            ("response_type".to_owned(), "code".to_owned()),
            ("scope".to_owned(), google_login::SCOPES.join(" ")),
            ("state".to_owned(), state.clone()),
        ])
    );
    let query: Vec<_> = authorize
        .query_pairs()
        .into_owned()
        .map(|(key, value)| {
            let value = if key == "state" {
                PINNED_STATE.to_owned()
            } else {
                value
            };
            (key, value)
        })
        .collect();
    authorize.query_pairs_mut().clear().extend_pairs(query);
    start["body"]["result"]["url"] = json!(authorize.as_str());

    let mut replies = request(rig, 41, "login.watch", json!({"session":session})).await;
    let waiting = sample(&next_reply(&mut replies, "Google waiting").await);
    assert_eq!(
        waiting,
        json!({"frame":"StreamData", "body":{"event":"waiting"}})
    );
    let query = callback_query(&state);
    let complete = if via_listener {
        let path = login_shared::redirect_path(provider.redirect_uri());
        let page = browser_callback(browser_port(rig, &session), path, &query).await;
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        None
    } else {
        let callback = format!("{}?{query}", provider.redirect_uri());
        let complete = raw_reply(
            rig,
            "login.complete",
            json!({"session":session, "callback":callback}),
        )
        .await;
        assert_eq!(frame_result(complete.clone()), json!({}));
        Some(sample(&complete))
    };
    let terminal = sample(&next_reply(&mut replies, "Google terminal").await);
    let end = sample(&next_reply(&mut replies, "Google stream end").await);
    assert_eq!(end["frame"], "StreamEnd");
    expect_closed(&mut replies, "Google watch closes").await;
    let event = terminal["body"].clone();
    let mut wire = json!({"start":start, "watch":[waiting, terminal, end]});
    if let Some(complete) = complete {
        wire["complete"] = complete;
    }
    (wire, event)
}

pub(super) fn code_query(state: &str) -> String {
    format!("code={CODE}&state={state}&scope=email")
}

fn assert_exchange(http: &FixtureTransport, index: usize, provider: GoogleLoginProvider) {
    let request = &http.requests()[index];
    assert_eq!(
        (request.method.as_str(), request.url.as_str()),
        ("POST", google_login::TOKEN_URL)
    );
    assert!(request.headers.is_empty());
    let mut form_url = reqwest::Url::parse("https://form.invalid/").unwrap();
    form_url.set_query(Some(std::str::from_utf8(&request.body).unwrap()));
    let form = form_url
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        form,
        BTreeMap::from([
            ("client_id".to_owned(), provider.client_id()),
            ("client_secret".to_owned(), provider.client_secret()),
            ("code".to_owned(), CODE.to_owned()),
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            (
                "redirect_uri".to_owned(),
                provider.redirect_uri().to_owned()
            ),
        ])
    );
}

/// The stored record matches what `ck auth login --provider google|antigravity`
/// stores: the Google token URL and public client, the adapter that refreshes it,
/// and the email as both account id and display email.
fn assert_record(rig: &Rig, id: &str, provider: GoogleLoginProvider, refresh: &str, email: &str) {
    let stored = rig.store.get(id).unwrap();
    assert_eq!(stored.kind, CredentialKind::Oauth);
    assert_eq!(stored.source, "login");
    assert_eq!(
        stored.refresh_adapter.as_deref(),
        Some(provider.adapter_name())
    );
    assert_eq!(stored.expires_at_ms, Some(1_755_000_000_000 + 3_599_000));
    assert!(stored.payload.expose() == ACCESS.as_bytes());
    let oauth = stored.oauth.as_ref().unwrap();
    assert!(oauth.access_token.expose() == ACCESS);
    assert!(oauth.refresh_token.expose() == refresh);
    assert_eq!(oauth.token_url, google_login::TOKEN_URL);
    assert_eq!(
        oauth.client_id.as_deref(),
        Some(provider.client_id().as_str())
    );
    assert!(oauth.client_secret.is_none());
    assert_eq!(oauth.scopes, google_login::SCOPES);
    assert_eq!(stored.identity.account_id.as_deref(), Some(email));
    assert_eq!(stored.identity.email.as_deref(), Some(email));
}

pub(super) fn google_rig(http: Arc<FixtureTransport>, hooks: TestHooks) -> Rig {
    let (clock, _) = Clock::new();
    let entropy = AtomicUsize::new(0);
    rig(TestHooks {
        transport: Some(http),
        clock: Some(clock),
        entropy: Some(Arc::new(move || {
            Some([entropy.fetch_add(1, Ordering::SeqCst) as u8; 16])
        })),
        ..hooks
    })
}

/// Antigravity: first sign-in with project discovery, a refused second create, and
/// signing in again by id through the loopback listener.
async fn antigravity_flow() -> Value {
    let antigravity = GoogleLoginProvider::Antigravity;
    let id = antigravity.default_id();
    let http = Arc::new(FixtureTransport::new(vec![
        // First sign-in: exchange, Code Assist project, email.
        tokens(),
        project(),
        userinfo(),
        // Signing in again by id: the same three calls.
        tokens(),
        project(),
        userinfo(),
    ]));
    let rig = google_rig(http.clone(), TestHooks::default());
    bind_desktop(&rig).await;

    let (first, done) = sign_in(
        &rig,
        params("antigravity", false),
        antigravity,
        code_query,
        false,
    )
    .await;
    assert_eq!(done["event"], "done", "{done}");
    assert_eq!(done["id"], id);
    let packed = format!("{REFRESH}|{USER_PROJECT}|{MANAGED_PROJECT}");
    assert_record(&rig, id, antigravity, &packed, EMAIL);
    assert_exchange(&http, 0, antigravity);
    let requests = http.requests();
    assert_eq!(requests[1].url, google_login::LOAD_CODE_ASSIST_URL);
    assert!(requests[1]
        .headers
        .contains(&("Authorization".into(), format!("Bearer {ACCESS}"))));
    assert_eq!(requests[2].url, google_login::USERINFO_URL);
    let meta = rig.store.meta(id).unwrap();
    assert_eq!(meta.provider_ids, ["google"]);
    assert!(meta.categories.iter().any(|group| group == "llm-provider"));

    // A second create of the same id is refused before any provider call.
    let exists = raw_reply(&rig, "login.start", params("antigravity", false)).await;
    error(&frame_result(exists.clone()), "exists", "permanent");
    // Desktop's "sign in again" names only the id; the vault derives the provider.
    let version = meta.record_version;
    let (again, done) = sign_in(
        &rig,
        json!({"id":id, "replace":true}),
        antigravity,
        code_query,
        true,
    )
    .await;
    assert_eq!(done["event"], "done", "{done}");
    assert_exchange(&http, 3, antigravity);
    assert_record(&rig, id, antigravity, &packed, EMAIL);
    assert!(rig.store.meta(id).unwrap().record_version > version);
    assert_eq!(http.requests().len(), 6);
    json!({"first_sign_in":first, "start_exists":sample(&exists), "sign_in_again_by_id":again})
}

/// Gemini CLI: first sign-in without project discovery.
async fn gemini_flow() -> Value {
    let gemini = GoogleLoginProvider::Gemini;
    let id = gemini.default_id();
    let http = Arc::new(FixtureTransport::new(vec![tokens(), userinfo()]));
    let rig = google_rig(http.clone(), TestHooks::default());
    bind_desktop(&rig).await;
    let (first, done) = sign_in(&rig, params("google", false), gemini, code_query, false).await;
    assert_eq!(done["event"], "done", "{done}");
    assert_eq!(done["id"], id);
    assert_exchange(&http, 0, gemini);
    let requests = http.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].url, google_login::USERINFO_URL);
    // Gemini CLI keeps the bare Google refresh token: no project is packed into it.
    assert_record(&rig, id, gemini, REFRESH, EMAIL);
    json!({"first_sign_in":first})
}

/// A second Antigravity account under a labelled id, on a vault that already holds
/// the default one; then the same labelled id again, and a label with a space. The
/// two refusals make no provider call and leave no session or audit row.
async fn second_account_flow() -> Value {
    let antigravity = GoogleLoginProvider::Antigravity;
    let default = antigravity.default_id();
    let http = Arc::new(FixtureTransport::new(vec![
        // The default account: exchange, Code Assist project, email.
        tokens(),
        project(),
        userinfo(),
        // The labelled account: the same calls, a different Google account.
        tokens(),
        project(),
        work_userinfo(),
    ]));
    let rig = google_rig(http.clone(), TestHooks::default());
    bind_desktop(&rig).await;
    // The test vault starts with two unrelated seed records; drop them so the
    // listing holds only the two Antigravity accounts.
    for seed in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(seed, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    let (_, done) = sign_in(
        &rig,
        params("antigravity", false),
        antigravity,
        code_query,
        false,
    )
    .await;
    assert_eq!(done["id"], default, "{done}");

    let start = json!({"provider":"antigravity", "id":WORK_ID, "replace":false});
    let (labelled, done) = sign_in(&rig, start.clone(), antigravity, code_query, false).await;
    assert_eq!(done["event"], "done", "{done}");
    assert_eq!(done["id"], WORK_ID);
    assert_exchange(&http, 3, antigravity);
    let packed = format!("{REFRESH}|{USER_PROJECT}|{MANAGED_PROJECT}");
    assert_record(&rig, WORK_ID, antigravity, &packed, WORK_EMAIL);
    // Adding the second account leaves the first one as it was.
    assert_record(&rig, default, antigravity, &packed, EMAIL);
    let default_meta = rig.store.meta(default).unwrap();
    let labelled_meta = rig.store.meta(WORK_ID).unwrap();
    assert_eq!(labelled_meta.provider_ids, default_meta.provider_ids);
    assert_eq!(labelled_meta.categories, default_meta.categories);

    // Pin the per-record random and time fields so the listing is reproducible.
    for id in [default, WORK_ID] {
        rig.store
            .force_credential_incarnation_for_test(id, INCARNATION);
        rig.db()
            .execute(
                "UPDATE credentials SET created_at_ms = ?1 WHERE credential_id = ?2",
                rusqlite::params![ADDED_AT_MS, id],
            )
            .unwrap();
    }
    rig.forget_sign_in_times();
    let listing = sample(&raw_reply(&rig, "connectors.list", json!({})).await);
    let rows = listing["body"]["result"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{listing}");
    for (row, id) in rows.iter().zip([default, WORK_ID]) {
        assert_eq!(row["id"], id);
    }
    assert_eq!(rows[1]["label"], "work");

    let audit = rig.store.read_audit(None).unwrap();
    let sessions = rig.routes.3.registry().entries.len();
    let exists = sample(&raw_reply(&rig, "login.start", start.clone()).await);
    error(&exists["body"]["result"], "exists", "permanent");
    let invalid_start =
        json!({"provider":"antigravity", "id":"antigravity:google:two words", "replace":false});
    let invalid = sample(&raw_reply(&rig, "login.start", invalid_start.clone()).await);
    error(&invalid["body"]["result"], "invalid_params", "permanent");
    assert!(matches!(
        rig.store.meta("antigravity:google:two words"),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(http.requests().len(), 6);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    // The two finished sign-ins stay listed until they expire; the refusals add none.
    let registry = rig.routes.3.registry();
    assert_eq!((registry.active, registry.entries.len()), (0, sessions));
    json!({
        "labelled_sign_in": {"params":start, "wire":labelled},
        "connectors_list": listing,
        "start_exists": {"params":start, "reply":exists},
        "start_invalid_label": {"params":invalid_start, "reply":invalid},
    })
}

/// Every refusal leaves the vault without a record and its audit unchanged.
async fn refusal_flow() -> Value {
    // The token endpoint rejects the code; then it fails; then Code Assist refuses
    // the Antigravity project.
    let http = Arc::new(FixtureTransport::new(vec![
        reply(
            400,
            json!({"error":"invalid_grant", "error_description":"Bad Request"}),
        ),
        reply(503, json!({"error":"backend_error"})),
        tokens(),
        reply(
            403,
            json!({"error":{"code":403, "status":"PERMISSION_DENIED", "message":"denied"}}),
        ),
    ]));
    let rig = google_rig(http.clone(), TestHooks::default());
    bind_desktop(&rig).await;
    let audit = rig.store.read_audit(None).unwrap();
    let mut refusals = serde_json::Map::new();
    let denied = |state: &str| format!("error=access_denied&state={state}");
    for (name, provider, wire, reason) in [
        (
            "code_rejected",
            "google",
            GoogleLoginProvider::Gemini,
            "callback_invalid",
        ),
        (
            "token_endpoint_failed",
            "google",
            GoogleLoginProvider::Gemini,
            "provider_error",
        ),
        (
            "project_discovery_failed",
            "antigravity",
            GoogleLoginProvider::Antigravity,
            "provider_error",
        ),
    ] {
        let (captured, event) =
            sign_in(&rig, params(provider, false), wire, code_query, false).await;
        assert_eq!(event, failure(reason), "{name}");
        assert!(matches!(
            rig.store.meta(wire.default_id()),
            Err(StoreOpError::NotFound)
        ));
        refusals.insert(name.into(), captured);
    }
    let (captured, event) = sign_in(
        &rig,
        params("antigravity", false),
        GoogleLoginProvider::Antigravity,
        denied,
        false,
    )
    .await;
    assert_eq!(event, failure("provider_denied"));
    refusals.insert("browser_denied".into(), captured);
    assert_eq!(http.requests().len(), 4);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);

    // A callback carrying another sign-in's state is refused at `login.complete`.
    let started = call(&rig, "login.start", params("google", false)).await;
    let other = raw_reply(
        &rig,
        "login.complete",
        json!({"session":id(&started),
               "callback":format!("{}?{}", google_login::GEMINI_REDIRECT_URI, code_query("other-state"))}),
    )
    .await;
    error(
        &frame_result(other.clone()),
        "callback_invalid",
        "permanent",
    );
    refusals.insert("complete_state_mismatch".into(), sample(&other));
    call(&rig, "login.cancel", json!({"session":id(&started)})).await;
    for (name, params) in [
        (
            "start_device",
            json!({"provider":"antigravity", "replace":false, "device":true}),
        ),
        (
            "start_other_providers_id",
            json!({"provider":"google", "id":"antigravity:google", "replace":false}),
        ),
        (
            "start_own_client_fields",
            json!({"provider":"antigravity", "replace":false, "client_id":"x", "client_secret":"y"}),
        ),
    ] {
        let reply = raw_reply(&rig, "login.start", params).await;
        error(&frame_result(reply.clone()), "invalid_params", "permanent");
        refusals.insert(name.into(), sample(&reply));
    }
    assert_eq!(http.requests().len(), 4);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);

    // Google's clients accept only their registered port, so a busy port refuses.
    let busy = google_rig(
        Arc::new(FixtureTransport::new(vec![])),
        TestHooks {
            fail_listener: true,
            ..TestHooks::default()
        },
    );
    bind_desktop(&busy).await;
    for provider in ["google", "antigravity"] {
        let reply = raw_reply(&busy, "login.start", params(provider, false)).await;
        error(&frame_result(reply.clone()), "login_port_busy", "transient");
        refusals.insert(format!("start_port_busy_{provider}"), sample(&reply));
    }
    assert_no_session(&busy);
    Value::Object(refusals)
}

#[tokio::test]
async fn antigravity_desktop_sign_in_discovers_the_project_and_signs_in_again_by_id() {
    antigravity_flow().await;
}

#[tokio::test]
async fn gemini_desktop_sign_in_stores_the_cli_record_without_project_discovery() {
    gemini_flow().await;
}

#[tokio::test]
async fn antigravity_desktop_sign_in_adds_a_second_account_under_a_labelled_id() {
    second_account_flow().await;
}

#[tokio::test]
async fn google_desktop_sign_in_refusals_store_nothing() {
    refusal_flow().await;
}

/// Writes or checks `tests/fixtures/login-google-v1/desktop.json` and its
/// `SHA256SUMS`, recorded from the real handlers with synthetic values.
#[tokio::test]
async fn google_desktop_wire_samples() {
    let rig = google_rig(
        Arc::new(FixtureTransport::new(vec![])),
        TestHooks::default(),
    );
    bind_desktop(&rig).await;
    let providers = call(&rig, "login.providers", json!({})).await;
    let mut rows: Vec<Value> = providers["providers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| matches!(row["provider"].as_str(), Some("google" | "antigravity")))
        .filter(|row| row["mode"] == "browser")
        .cloned()
        .collect();
    crate::login_daemon::as_published_before_plan_warnings(&mut rows);
    assert_eq!(rows.len(), 2);
    let cases = json!({
        "login_providers_rows": rows,
        "antigravity": antigravity_flow().await,
        "antigravity_second_account": second_account_flow().await,
        "gemini": gemini_flow().await,
        "refusals": refusal_flow().await,
    });
    let bytes = serde_json::to_string_pretty(&cases).unwrap() + "\n";
    for forbidden in [
        CODE,
        ACCESS,
        REFRESH,
        &GoogleLoginProvider::Gemini.client_secret(),
        &GoogleLoginProvider::Antigravity.client_secret(),
    ] {
        assert!(!bytes.contains(forbidden));
    }
    super::desktop_samples::pin_samples(
        "login-google-v1",
        &[("README.md", README), ("desktop.json", bytes.as_bytes())],
    );
}
