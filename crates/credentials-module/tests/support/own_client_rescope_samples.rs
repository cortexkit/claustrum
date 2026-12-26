//! Producer for the `own-client-rescope-v1` sample set: signing in again to an
//! existing Google Workspace or Slack account to add scopes, through the real
//! trusted-desktop login handlers with in-process provider stand-ins.

use std::collections::BTreeMap;

use credentials_core::refresh_adapters::fixture::FixtureTransport;
use credentials_core::refresh_adapters::{HttpResponse, RefreshError};

use super::*;
use crate::operator_op_tests::desktop_samples::sample;

const CODE: &str = "synthetic-rescope-authorization-code";

const WORKSPACE_ID: &str = "oauth:google-workspace:own-client-rescope";
const WORKSPACE_REMOVED_ID: &str = "oauth:google-workspace:removed";
const WORKSPACE_CLIENT: &str = "synthetic-rescope-workspace-client";
const WORKSPACE_SECRET: &str = "synthetic-rescope-workspace-private-client";
const WORKSPACE_ACCESS: &str = "synthetic-rescope-workspace-private-access";
const WORKSPACE_REFRESH: &str = "synthetic-rescope-workspace-private-refresh";
const WORKSPACE_SUBJECT: &str = "synthetic-rescope-google-subject";
const WORKSPACE_OTHER_SUBJECT: &str = "synthetic-rescope-other-google-subject";
const WORKSPACE_EMAIL: &str = "rescope@example.test";
const GMAIL: &str = "https://www.googleapis.com/auth/gmail.send";
const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.events";
const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";
const TASKS: &str = "https://www.googleapis.com/auth/tasks";
const SHEETS: &str = "https://www.googleapis.com/auth/spreadsheets";
const CHAT: &str = "https://www.googleapis.com/auth/chat.messages";
const DOCS: &str = "https://www.googleapis.com/auth/documents";

const SLACK_ID: &str = "oauth:slack:own-client-rescope";
const SLACK_REMOVED_ID: &str = "oauth:slack:removed";
const SLACK_CLIENT: &str = "synthetic-rescope-slack-client";
const SLACK_SECRET: &str = "synthetic-rescope-slack-private-client";
const SLACK_ACCESS: &str = "synthetic-rescope-slack-private-access";

/// The scopes each provider's case list uses. `granted` is the set the account
/// holds before the recorded cases; `added` is what the successful sign-in adds;
/// `missing` is requested but withheld by the provider; `changed` is requested on
/// the sign-in that comes back as a different account.
struct ProviderSpec {
    provider: &'static str,
    id: &'static str,
    removed_id: &'static str,
    client: &'static str,
    secret: &'static str,
    granted: Vec<&'static str>,
    added: Vec<&'static str>,
    missing: Vec<&'static str>,
    changed: &'static str,
    malformed: &'static str,
    /// The authorize URL field that carries the requested scopes.
    scope_field: &'static str,
    /// Separator between scopes in that field.
    separator: &'static str,
    /// Scopes the provider adds to every request (Google's `openid` and `email`).
    identity_scopes: &'static [&'static str],
    /// What a person calls the account. The changed account has the same name.
    account_name: &'static str,
}

fn response(body: Value) -> Result<HttpResponse, RefreshError> {
    Ok(HttpResponse {
        status: 200,
        body: body.to_string().into_bytes(),
    })
}

fn workspace_token(scopes: &[&str], refresh: bool) -> Result<HttpResponse, RefreshError> {
    let mut body = json!({
        "access_token": WORKSPACE_ACCESS,
        "scope": scopes.join(" "),
        "expires_in": 3600,
    });
    if refresh {
        body["refresh_token"] = json!(WORKSPACE_REFRESH);
    }
    response(body)
}

fn workspace_identity(subject: &str) -> Result<HttpResponse, RefreshError> {
    response(json!({
        "sub": subject,
        "email": WORKSPACE_EMAIL,
        "email_verified": true,
    }))
}

fn slack_token(team: &str, scopes: &[&str]) -> Result<HttpResponse, RefreshError> {
    response(json!({
        "ok": true,
        "access_token": SLACK_ACCESS,
        "token_type": "Bearer",
        "scope": scopes.join(","),
        "user_id": "synthetic-user",
        "app_id": "SYNTHETICAPP",
        "team": {"id": team, "name": "Synthetic Workspace"},
        "enterprise": null,
        "is_enterprise_install": false,
    }))
}

fn workspace_spec() -> ProviderSpec {
    ProviderSpec {
        provider: "google-workspace",
        id: WORKSPACE_ID,
        removed_id: WORKSPACE_REMOVED_ID,
        client: WORKSPACE_CLIENT,
        secret: WORKSPACE_SECRET,
        granted: vec!["openid", "email", GMAIL, CALENDAR],
        added: vec![TASKS, DRIVE],
        missing: vec![SHEETS, CHAT],
        changed: DOCS,
        malformed: "gmail.send",
        scope_field: "scope",
        separator: " ",
        identity_scopes: &["openid", "email"],
        account_name: WORKSPACE_EMAIL,
    }
}

fn slack_spec() -> ProviderSpec {
    ProviderSpec {
        provider: "slack",
        id: SLACK_ID,
        removed_id: SLACK_REMOVED_ID,
        client: SLACK_CLIENT,
        secret: SLACK_SECRET,
        granted: vec!["search:read", "channels:read"],
        added: vec!["users:read", "files:read"],
        missing: vec!["usergroups:read", "emoji:read"],
        changed: "reactions:read",
        malformed: "channels read",
        scope_field: "user_scope",
        separator: ",",
        identity_scopes: &[],
        account_name: "Synthetic Workspace",
    }
}

impl ProviderSpec {
    /// The provider reply to one token exchange that grants `scopes`, followed by
    /// Google's userinfo reply when the provider is Workspace. `first` adds the
    /// refresh token a first Google sign-in returns. `same_account` picks the
    /// account the provider signs in as: the bound one, or a different one.
    fn grant(&self, scopes: &[&str], first: bool, same_account: bool, out: &mut Vec<Reply>) {
        match self.provider {
            "google-workspace" => {
                out.push(workspace_token(scopes, first));
                out.push(workspace_identity(if same_account {
                    WORKSPACE_SUBJECT
                } else {
                    WORKSPACE_OTHER_SUBJECT
                }));
            }
            "slack" => out.push(slack_token(
                if same_account {
                    "synthetic-team"
                } else {
                    "synthetic-other-team"
                },
                scopes,
            )),
            _ => unreachable!(),
        }
    }

    /// A grant that omits some requested scopes: the exchange stops at the scope
    /// check, so Workspace never reaches userinfo.
    fn partial_grant(&self, scopes: &[&str], out: &mut Vec<Reply>) {
        match self.provider {
            "google-workspace" => out.push(workspace_token(scopes, false)),
            "slack" => out.push(slack_token("synthetic-team", scopes)),
            _ => unreachable!(),
        }
    }

    fn after_added(&self) -> Vec<&'static str> {
        self.granted.iter().chain(&self.added).copied().collect()
    }

    /// Provider replies in the order the recorded cases consume them.
    fn replies(&self) -> Vec<Reply> {
        let mut out = Vec::new();
        self.grant(&self.granted, true, true, &mut out);
        let after = self.after_added();
        self.grant(&after, false, true, &mut out);
        self.partial_grant(&after, &mut out);
        let mut changed = after.clone();
        changed.push(self.changed);
        self.grant(&changed, false, false, &mut out);
        out
    }

    /// The scope field the vault should put in the authorize URL: the sorted union
    /// of the identity scopes, the caller's scopes and every granted scope.
    fn union(&self, granted: &[&str], caller: &[&str]) -> String {
        let union: std::collections::BTreeSet<&str> = self
            .identity_scopes
            .iter()
            .chain(granted)
            .chain(caller)
            .copied()
            .collect();
        union.into_iter().collect::<Vec<_>>().join(self.separator)
    }

    fn done(&self) -> Value {
        match self.provider {
            "google-workspace" => json!({
                "event": "done",
                "id": self.id,
                "identity": {"account_id": WORKSPACE_SUBJECT, "email": WORKSPACE_EMAIL},
                "notes": [],
            }),
            "slack" => json!({
                "event": "done",
                "id": self.id,
                "identity": {
                    "account_id": "synthetic-team:synthetic-user",
                    "org_name": "Synthetic Workspace",
                },
                "notes": [],
            }),
            _ => unreachable!(),
        }
    }

    fn rescope(&self, scopes: &[&str]) -> Value {
        json!({
            "provider": self.provider,
            "id": self.id,
            "replace": true,
            "scopes": scopes,
        })
    }

    /// `count` well-formed scopes the account has never been granted.
    fn fresh_scopes(&self, count: usize) -> Vec<String> {
        (1..=count)
            .map(|n| match self.provider {
                "google-workspace" => {
                    format!("https://www.googleapis.com/auth/fixture.scope-{n:02}")
                }
                "slack" => format!("fixture:scope-{n:02}"),
                _ => unreachable!(),
            })
            .collect()
    }
}

type Reply = Result<HttpResponse, RefreshError>;

fn insert_case(cases: &mut serde_json::Map<String, Value>, name: String, case: Value) {
    assert!(cases.insert(name, case).is_none(), "duplicate sample case");
}

fn recording(params: &Value, reply: Value) -> Value {
    json!({"request": {"method": "login.start", "params": params}, "reply": reply})
}

async fn connector_row(rig: &Rig, id: &str) -> Value {
    rig.forget_sign_in_times();
    call(rig, "connectors.list", json!({})).await["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()
        .clone()
}

/// The row with its random incarnation and wall-clock creation time replaced by
/// fixed values, so the recording does not change between runs.
fn public_row(row: &Value) -> Value {
    let mut row = row.clone();
    row["incarnation"] = json!("00000000000000000000000000000000");
    row["added_at_ms"] = json!(1_755_000_000_000_i64);
    row
}

fn sorted(scopes: &[&str]) -> Value {
    let mut scopes = scopes.to_vec();
    scopes.sort_unstable();
    scopes.dedup();
    json!(scopes)
}

/// Starts a browser sign-in, checks the authorize URL asks for `wanted_scope`,
/// completes it with a synthetic code and returns the recording with the terminal
/// watch event.
async fn capture_sign_in(
    rig: &Rig,
    spec: &ProviderSpec,
    params: Value,
    wanted_scope: &str,
    expected_terminal: Value,
) -> Value {
    let frame = raw_reply(rig, "login.start", params.clone()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let mut reply = sample(&frame);
    let result = reply["body"]["result"].clone();
    assert_eq!(result["mode"], "loopback");
    let session = id(&result).to_owned();

    let mut authorize = reqwest::Url::parse(result["url"].as_str().unwrap()).unwrap();
    let (host, path) = match spec.provider {
        "google-workspace" => ("accounts.google.com", "/o/oauth2/v2/auth"),
        "slack" => ("slack.com", "/oauth/v2_user/authorize"),
        _ => unreachable!(),
    };
    assert_eq!(authorize.scheme(), "https");
    assert_eq!(authorize.host_str(), Some(host));
    assert_eq!(authorize.path(), path);
    let fields = authorize
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(fields["client_id"], spec.client);
    assert_eq!(fields[spec.scope_field], wanted_scope);
    assert!(!fields.contains_key("client_secret"));
    assert_eq!(
        fields["redirect_uri"],
        format!(
            "http://127.0.0.1:{}/oauth2callback",
            browser_port(rig, &session)
        )
    );

    let mut query: Vec<_> = authorize.query_pairs().into_owned().collect();
    for (key, value) in &mut query {
        *value = match key.as_str() {
            "state" => "fixed-fixture-state".into(),
            "code_challenge" => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            "redirect_uri" => "http://127.0.0.1:49152/oauth2callback".into(),
            _ => continue,
        };
    }
    authorize.query_pairs_mut().clear().extend_pairs(query);
    reply["body"]["result"]["url"] = json!(authorize.as_str());

    let mut watch = request(rig, 41, "login.watch", json!({"session": session})).await;
    let waiting = sample(&next_reply(&mut watch, "rescope waiting").await);
    assert_eq!(
        waiting,
        json!({"frame":"StreamData", "body":{"event":"waiting"}})
    );
    let complete = raw_reply(
        rig,
        "login.complete",
        json!({"session":session, "callback":format!("{CODE}#{}", fields["state"])}),
    )
    .await;
    assert_eq!(frame_result(complete), json!({}));
    let terminal = sample(&next_reply(&mut watch, "rescope terminal").await);
    assert_eq!(
        terminal,
        json!({"frame":"StreamData", "body":expected_terminal})
    );
    let end = sample(&next_reply(&mut watch, "rescope stream end").await);
    assert_eq!(end["frame"], "StreamEnd");
    expect_closed(&mut watch, "rescope watch closes").await;

    let mut case = recording(&params, reply);
    case["authorize_url_scopes"] = json!({"parameter": spec.scope_field, "value": wanted_scope});
    case["terminal"] = terminal;
    case
}

/// Records a `login.start` refused before any session or provider I/O.
async fn capture_start_refusal(rig: &Rig, params: Value, code: &str, class: &str) -> Value {
    let frame = raw_reply(rig, "login.start", params.clone()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    if code == "not_found" {
        assert_eq!(
            frame.body,
            serde_json::to_vec(&uniform_not_found()).unwrap()
        );
    } else {
        error(&frame_result(frame.clone()), code, class);
    }
    assert_eq!(rig.routes.3.registry().active, 0);
    recording(&params, sample(&frame))
}

fn first_sign_in(spec: &ProviderSpec) -> Value {
    json!({
        "provider": spec.provider,
        "id": spec.id,
        "replace": false,
        "client_id": spec.client,
        "client_secret": spec.secret,
        "scopes": spec.granted,
    })
}

fn entropy_hook() -> Arc<dyn Fn() -> Option<[u8; 16]> + Send + Sync> {
    let draws = AtomicUsize::new(0);
    Arc::new(move || Some([draws.fetch_add(1, Ordering::SeqCst) as u8; 16]))
}

async fn record_provider(spec: ProviderSpec, cases: &mut serde_json::Map<String, Value>) {
    let replies = spec.replies();
    let expected_requests = replies.len();
    let http = Arc::new(FixtureTransport::new(replies));
    let (clock, _) = Clock::new();
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        clock: Some(clock),
        entropy: Some(entropy_hook()),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    let provider = spec.provider;

    // The account the recorded cases sign in to again, created with the person's
    // own client. This sign-in is setup, not a recorded case.
    capture_sign_in(
        &rig,
        &spec,
        first_sign_in(&spec),
        &spec.union(&[], &spec.granted),
        spec.done(),
    )
    .await;
    let before = connector_row(&rig, spec.id).await;
    assert_eq!(before["scopes"], sorted(&spec.granted));

    // Success: only the new scopes are sent; the vault asks for the union and the
    // listing then shows it.
    let added = spec.after_added();
    let mut case = capture_sign_in(
        &rig,
        &spec,
        spec.rescope(&spec.added),
        &spec.union(&spec.granted, &spec.added),
        spec.done(),
    )
    .await;
    let after = connector_row(&rig, spec.id).await;
    assert_eq!(after["scopes"], sorted(&added));
    case["connectors.list_row_before"] = public_row(&before);
    case["connectors.list_row_after"] = public_row(&after);
    insert_case(cases, format!("{provider}_added_scopes"), case);

    let stored = rig.store.get(spec.id).unwrap();
    let audit = rig.store.read_audit(None).unwrap();
    for (name, caller, granted_now, terminal) in [
        (
            "scope_not_granted",
            spec.missing.clone(),
            spec.union(&added, &spec.missing),
            json!({
                "event": "failed",
                "reason": "scope_not_granted",
                "missing_scopes": sorted(&spec.missing),
            }),
        ),
        (
            "account_changed",
            vec![spec.changed],
            spec.union(&added, &[spec.changed]),
            account_changed_under_one_name(spec.id, spec.account_name),
        ),
    ] {
        let mut case =
            capture_sign_in(&rig, &spec, spec.rescope(&caller), &granted_now, terminal).await;
        let unchanged = connector_row(&rig, spec.id).await;
        assert_eq!(unchanged, after);
        assert_eq!(rig.store.get(spec.id).unwrap(), stored);
        assert_eq!(rig.store.read_audit(None).unwrap(), audit);
        case["connectors.list_row_before"] = public_row(&after);
        case["connectors.list_row_after"] = public_row(&unchanged);
        insert_case(cases, format!("{provider}_{name}"), case);
    }
    assert_eq!(http.requests().len(), expected_requests);

    // Start refusals: none reaches the provider or changes the account.
    let granted_count = spec.union(&added, &[]).split(spec.separator).count();
    let fresh = spec.fresh_scopes(64 + 1 - granted_count);
    let fresh: Vec<&str> = fresh.iter().map(String::as_str).collect();
    // The new scopes alone are within the limit; only the union exceeds it.
    assert!(spec.union(&[], &fresh).split(spec.separator).count() <= 64);
    assert_eq!(spec.union(&added, &fresh).split(spec.separator).count(), 65);
    let refusals = [
        (
            "scope_not_allowed_malformed",
            spec.rescope(&[spec.malformed]),
            "scope_not_allowed",
            "permanent",
        ),
        (
            "scope_not_allowed_over_64",
            spec.rescope(&fresh),
            "scope_not_allowed",
            "permanent",
        ),
        (
            "not_found",
            json!({
                "provider": provider,
                "id": spec.removed_id,
                "replace": true,
                "scopes": spec.added,
            }),
            "not_found",
            "permanent",
        ),
        (
            "not_found_by_id",
            json!({"id": spec.removed_id, "replace": true, "scopes": spec.added}),
            "not_found",
            "permanent",
        ),
    ];
    for (name, params, code, class) in refusals {
        let case = capture_start_refusal(&rig, params, code, class).await;
        insert_case(cases, format!("{provider}_{name}"), case);
    }
    assert_eq!(http.requests().len(), expected_requests);
    assert_eq!(rig.store.get(spec.id).unwrap(), stored);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    assert_eq!(connector_row(&rig, spec.id).await, after);

    insert_case(
        cases,
        format!("{provider}_login_port_busy"),
        record_port_busy(&spec).await,
    );
}

/// `login_port_busy` needs the loopback port held by someone else, so it runs on a
/// vault whose listener uses one fixed port: the account is created there first,
/// then an outside listener takes the port before the rescope starts.
async fn record_port_busy(spec: &ProviderSpec) -> Value {
    let port = outside(0).local_addr().unwrap().port();
    let mut replies = Vec::new();
    spec.grant(&spec.granted, true, true, &mut replies);
    let http = Arc::new(FixtureTransport::new(replies));
    let (clock, _) = Clock::new();
    let rig = rig(TestHooks {
        transport: Some(http.clone()),
        clock: Some(clock),
        entropy: Some(entropy_hook()),
        listener_port: Some(port),
        ..Default::default()
    });
    bind_desktop(&rig).await;
    capture_sign_in(
        &rig,
        spec,
        first_sign_in(spec),
        &spec.union(&[], &spec.granted),
        spec.done(),
    )
    .await;
    let before = connector_row(&rig, spec.id).await;
    let held = outside(port);
    let case = capture_start_refusal(
        &rig,
        spec.rescope(&spec.added),
        "login_port_busy",
        "transient",
    )
    .await;
    drop(held);
    assert_eq!(connector_row(&rig, spec.id).await, before);
    assert_eq!(
        http.requests().len(),
        2 - usize::from(spec.provider == "slack")
    );
    case
}

#[tokio::test]
async fn own_client_rescope_samples_are_producer_generated_and_pinned() {
    let mut cases = serde_json::Map::new();
    record_provider(workspace_spec(), &mut cases).await;
    record_provider(slack_spec(), &mut cases).await;
    let corpus = json!({"v": "ck-own-client-rescope-samples/v1", "cases": cases});
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    for private in [
        WORKSPACE_SECRET,
        WORKSPACE_ACCESS,
        WORKSPACE_REFRESH,
        SLACK_SECRET,
        SLACK_ACCESS,
        CODE,
    ] {
        assert!(!bytes.contains(private), "sample contains private input");
    }
    super::desktop_samples::pin_samples(
        "own-client-rescope-v1",
        &[
            (
                "README.md",
                include_bytes!("../fixtures/own-client-rescope-v1/README.md"),
            ),
            ("cases.json", bytes.as_bytes()),
        ],
    );
}

/// A replacement that names the provider but no client, on an id with no record,
/// must answer the uniform `not_found` (the account was removed), like signing in
/// again by id. A new id without `replace` still needs the client, and a
/// replacement that brings its own client may still create the id.
#[tokio::test]
async fn own_client_replace_of_a_missing_id_is_not_found_before_provider_io() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let audit = rig.store.read_audit(None).unwrap();
    let not_found = serde_json::to_vec(&uniform_not_found()).unwrap();
    for spec in [workspace_spec(), slack_spec()] {
        for params in [
            json!({"provider":spec.provider, "id":spec.removed_id, "replace":true, "scopes":spec.added}),
            json!({"provider":spec.provider, "id":spec.removed_id, "replace":true}),
            json!({"id":spec.removed_id, "replace":true, "scopes":spec.added}),
        ] {
            let frame = raw_reply(&rig, "login.start", params).await;
            assert_eq!(
                (frame.header.ty, frame.body.as_slice()),
                (FrameType::Response, not_found.as_slice())
            );
            assert_no_session(&rig);
        }
        error(
            &call(
                &rig,
                "login.start",
                json!({"provider":spec.provider, "id":spec.removed_id, "replace":false, "scopes":spec.added}),
            )
            .await,
            "invalid_params",
            "permanent",
        );
        assert_no_session(&rig);
    }
    for spec in [workspace_spec(), slack_spec()] {
        let started = call(
            &rig,
            "login.start",
            json!({"provider":spec.provider, "id":spec.removed_id, "replace":true,
                   "client_id":spec.client, "client_secret":spec.secret, "scopes":spec.added}),
        )
        .await;
        assert_eq!(started["mode"], "loopback");
        assert_eq!(
            call(&rig, "login.cancel", json!({"session": id(&started)})).await,
            json!({})
        );
    }
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
}
