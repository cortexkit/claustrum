//! MCP sign-ins that record what the server granted and that ask for more, through the
//! real trusted-desktop and reader handlers with a stand-in authorization server. The
//! recorded cases are the producer of the `mcp-more-access-v1` sample set.

use credentials_core::engine::RefreshEngine;
use credentials_core::refresh_adapters::{fixture::FixtureTransport, registered_refresh_adapters};
use credentials_core::store::{GrantOperation, SelectorKind};
use subc_protocol::peer::RouteBindPeer;

use super::mcp_tests::{
    client_document_reply, document_discovery_replies, provider_reply, sign_in_replies,
};
use super::*;
use crate::operator_op_tests::desktop_samples::sample;
use credentials_core::test_support::log_capture::{log_a_failed_refresh, CapturedLogs};

const RESOURCE: &str = "https://mcp.example.test/team/mcp";
const ISSUER: &str = "https://issuer.example.test";
const ID: &str = "oauth:mcp:mcp.example.test";
const CODE: &str = "synthetic-more-access-code";
const ACCESS: &str = "synthetic-more-access-token";
const REFRESH: &str = "synthetic-more-access-refresh";
const READER: &str = "more-access-reader";
const READER_ROUTE: Route = (CHANNEL + 1, EPOCH);
/// The stand-in advertises this one scope, which an ordinary sign-in then requests.
const DISCOVERED: &str = "read";
const SIGNED_IN: i64 = 1_755_000_000_000;

type Reply = Result<HttpResponse, RefreshError>;

/// What the token endpoint says about the grant: `None` leaves `scope` out.
type TokenScope<'a> = Option<&'a str>;

fn token_reply(scope: TokenScope<'_>) -> HttpResponse {
    let mut body = json!({"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3600});
    if let Some(scope) = scope {
        body["scope"] = json!(scope);
    }
    provider_reply(200, body)
}

/// The replies to one sign-in: discovery, the public client document, then the token.
fn sign_in_with(discovered: &[&str], token: HttpResponse) -> Vec<Reply> {
    let [challenge, _, metadata] = document_discovery_replies(RESOURCE, ISSUER, false);
    let resource = provider_reply(
        200,
        json!({"resource": RESOURCE, "authorization_servers": [ISSUER], "scopes_supported": discovered}),
    );
    [
        challenge,
        resource,
        metadata,
        client_document_reply(),
        token,
    ]
    .map(Ok)
    .into()
}

fn sign_in(scope: TokenScope<'_>) -> Vec<Reply> {
    sign_in_with(&[DISCOVERED], token_reply(scope))
}

struct Case {
    rig: Rig,
    http: Arc<FixtureTransport>,
}

impl Case {
    async fn new(replies: Vec<Vec<Reply>>) -> Self {
        let http = Arc::new(FixtureTransport::new(
            replies.into_iter().flatten().collect(),
        ));
        let (clock, _) = Clock::new();
        let rig = rig(TestHooks {
            transport: Some(http.clone()),
            clock: Some(clock),
            deposited: Some(log_from_the_commit()),
            ..Default::default()
        });
        // The rig comes with two API keys; the recorded listings hold only the sign-in.
        for id in ["apikey:active", "apikey:dead"] {
            rig.store
                .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
        }
        rig.store
            .create_read_grant_audited(
                "reserved",
                READER,
                SelectorKind::Category,
                "connector",
                GrantOperation::List,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        bind_desktop(&rig).await;
        rig.bind_on(READER_ROUTE, reserved(READER), RouteBindPeer::new(), None)
            .await;
        Self { rig, http }
    }

    /// Store a sign-in as a vault without recorded grants did.
    fn put_old_record(&self) {
        let mut record = VaultRecord::new_oauth(
            "login",
            "mcp",
            credentials_core::oauth::OAuthCredential {
                access_token: ACCESS.to_owned().into(),
                refresh_token: REFRESH.to_owned().into(),
                expires_at_ms: None,
                token_url: format!("{ISSUER}/discovered-token"),
                client_id: Some("public-client".into()),
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: vec![DISCOVERED.into()],
            },
            ACCESS.as_bytes().to_vec(),
        );
        record.resource = Some(RESOURCE.into());
        self.rig
            .store
            .create_audited(ID, &record, AuditCtx::admin(AuditOp::Import))
            .unwrap();
        self.pin_row();
    }

    fn pin_row(&self) {
        self.rig
            .store
            .force_credential_incarnation_for_test(ID, &"0".repeat(32));
        self.rig
            .db()
            .execute("UPDATE credentials SET created_at_ms = ?1", [SIGNED_IN])
            .unwrap();
    }

    fn signed_in_at(&self) -> Option<i64> {
        self.rig
            .db()
            .query_row(
                "SELECT signed_in_at_ms FROM credentials WHERE credential_id = ?1",
                [ID],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// Replace the wall-clock time of the last sign-in with a fixed one, after checking
    /// that this sign-in set it. `nth` keeps the sign-ins of one record apart.
    fn pin_signed_in(&self, nth: i64) {
        let fixed = |nth: i64| SIGNED_IN + nth * 60_000;
        let saved = self.signed_in_at().expect("a sign-in records its time");
        assert!(
            (0..nth).all(|earlier| saved != fixed(earlier)),
            "a replaced sign-in kept the old time"
        );
        self.rig
            .db()
            .execute("UPDATE credentials SET signed_in_at_ms = ?1", [fixed(nth)])
            .unwrap();
    }

    /// Everything stored for the sign-in: the opened record, its row and the audit.
    fn stored(&self) -> (VaultRecord, String, Vec<credentials_core::AuditEntry>) {
        let row = self
            .rig
            .db()
            .query_row(
                "SELECT record_version, state, hex(envelope), updated_at_ms, resource, \
                        mcp_granted_scopes, signed_in_at_ms \
                   FROM credentials WHERE credential_id = ?1",
                [ID],
                |row| {
                    Ok(format!(
                        "{:?}",
                        (0..7)
                            .map(|index| row.get::<_, rusqlite::types::Value>(index).unwrap())
                            .collect::<Vec<_>>()
                    ))
                },
            )
            .unwrap();
        (
            self.rig.store.get(ID).unwrap(),
            row,
            self.rig.store.read_audit(None).unwrap(),
        )
    }

    async fn listings(&self) -> Value {
        let connectors = raw_reply(&self.rig, "connectors.list", json!({})).await;
        let mut scoped = request_on(
            &self.rig,
            READER_ROUTE,
            9,
            "credential.list_scoped",
            json!({}),
        )
        .await;
        json!({
            "connectors.list": sample(&connectors)["body"]["result"],
            "credential.list_scoped":
                sample(&next_reply(&mut scoped, "scoped listing").await)["body"]["result"],
        })
    }

    /// Run a sign-in to its terminal event, and record it.
    async fn capture(&self, params: Value, wanted_scope: Option<&str>, terminal: Value) -> Value {
        let frame = raw_reply(&self.rig, "login.start", params.clone()).await;
        let mut reply = sample(&frame);
        let result = reply["body"]["result"].clone();
        assert_eq!(result["mode"], "loopback", "{result}");
        let session = id(&result).to_owned();
        let state = browser_state(&result);
        let mut url = reqwest::Url::parse(result["url"].as_str().unwrap()).unwrap();
        let mut query: Vec<_> = url.query_pairs().into_owned().collect();
        assert_eq!(
            query
                .iter()
                .find(|(key, _)| key == "scope")
                .map(|(_, value)| value.as_str()),
            wanted_scope
        );
        for (key, value) in &mut query {
            *value = match key.as_str() {
                "state" => "0".repeat(32),
                "code_challenge" => "A".repeat(43),
                "redirect_uri" => "http://127.0.0.1:49152/callback".into(),
                _ => continue,
            };
        }
        url.query_pairs_mut().clear().extend_pairs(query);
        reply["body"]["result"]["url"] = json!(url.as_str());
        reply["body"]["result"]["session"] = json!("<session>");

        let mut watch = request(&self.rig, 41, "login.watch", json!({"session": session})).await;
        watch_event(&mut watch, 41, json!({"event": "waiting"})).await;
        let complete = json!({"session": session, "callback": format!("{CODE}#{state}")});
        assert_eq!(call(&self.rig, "login.complete", complete).await, json!({}));
        watch_event(&mut watch, 41, terminal.clone()).await;
        watch_end(&mut watch, 41).await;
        json!({
            "request": {"method": "login.start", "params": params},
            "reply": reply,
            "requested_scope": wanted_scope,
            "terminal": terminal,
        })
    }

    async fn refresh(&self, scope: TokenScope<'_>) {
        let http = Arc::new(FixtureTransport::new(vec![Ok(token_reply(scope))]));
        RefreshEngine::new(
            self.rig.store.clone(),
            registered_refresh_adapters(Default::default()),
            http,
        )
        .get_with_refresh_status(ID, None, true)
        .await
        .unwrap();
    }

    async fn refuse(&self, params: Value, code: &str) -> Value {
        let requests = self.http.requests().len();
        let frame = raw_reply(&self.rig, "login.start", params.clone()).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        if code == "not_found" {
            assert_eq!(
                frame.body,
                serde_json::to_vec(&uniform_not_found()).unwrap()
            );
        } else {
            error(&frame_result(frame.clone()), code, "permanent");
        }
        assert_no_session(&self.rig);
        assert_eq!(self.http.requests().len(), requests, "refused before I/O");
        json!({
            "request": {"method": "login.start", "params": params},
            "reply": sample(&frame),
        })
    }
}

fn first() -> Value {
    json!({"provider": "mcp", "resource": RESOURCE, "replace": false})
}

fn again() -> Value {
    json!({"provider": "mcp", "id": ID, "resource": RESOURCE, "replace": true})
}

fn more(scopes: &[&str]) -> Value {
    let mut params = again();
    params["scopes"] = json!(scopes);
    params
}

fn done() -> Value {
    json!({"event": "done", "id": ID, "identity": {}, "notes": []})
}

fn lost(scopes: &[&str]) -> Value {
    json!({"event": "failed", "reason": "scope_not_granted", "missing_scopes": scopes})
}

/// Check both listings against the same expectation and return the connectors row.
fn assert_row(listings: &Value, scopes: Option<&[&str]>, signed_in: bool) -> Value {
    let connector = &listings["connectors.list"]["rows"][0];
    let scoped = &listings["credential.list_scoped"]["credentials"][0];
    for row in [connector, scoped] {
        assert_eq!(row["id"], ID);
        assert_eq!(
            row.get("scopes"),
            scopes.map(|s| json!(s)).as_ref(),
            "{row}"
        );
        assert_eq!(row.get("signed_in_at_ms").is_some(), signed_in, "{row}");
    }
    connector.clone()
}

/// Watchers wake when these digests change.
fn assert_digests(before: &Value, after: &Value, what: &str, changed: bool) {
    for (listing, digest) in [
        ("connectors.list", "version"),
        ("credential.list_scoped", "view"),
    ] {
        assert!(before[listing][digest].is_string());
        assert_eq!(
            before[listing][digest] != after[listing][digest],
            changed,
            "{listing} after {what}"
        );
    }
}

async fn record_grants(cases: &mut serde_json::Map<String, Value>) {
    // The server names less, and something else, than was requested.
    let case = Case::new(vec![
        sign_in(Some("user:read account:read user:read")),
        sign_in(Some("workers:write user:read account:read")),
        sign_in(Some("account:read user:read workers:write")),
        sign_in(Some("user:read workers:write zones:read")),
        sign_in(Some("user:read")),
    ])
    .await;
    let mut sample = case.capture(first(), Some(DISCOVERED), done()).await;
    case.pin_row();
    case.pin_signed_in(0);
    let named = case.listings().await;
    assert_row(&named, Some(&["account:read", "user:read"]), true);
    sample["token_reply_scope"] = json!("user:read account:read user:read");
    sample["listings_after"] = named.clone();
    cases.insert("first_sign_in_scope_named".into(), sample);

    let mut sample = case
        .capture(
            more(&["workers:write", "user:read"]),
            Some("account:read user:read workers:write"),
            done(),
        )
        .await;
    case.pin_signed_in(1);
    let added = case.listings().await;
    let all = ["account:read", "user:read", "workers:write"];
    assert_row(&added, Some(&all), true);
    sample["token_reply_scope"] = json!("workers:write user:read account:read");
    sample["listings_before"] = named;
    sample["listings_after"] = added.clone();
    cases.insert("more_access_added".into(), sample);

    let mut sample = case
        .capture(
            more(&["zones:read"]),
            Some("account:read user:read workers:write zones:read"),
            done(),
        )
        .await;
    case.pin_signed_in(2);
    let without_new = case.listings().await;
    assert_row(&without_new, Some(&all), true);
    assert_digests(
        &added,
        &without_new,
        "a new sign-in with the same scopes",
        true,
    );
    sample["token_reply_scope"] = json!("account:read user:read workers:write");
    sample["listings_before"] = added;
    sample["listings_after"] = without_new.clone();
    cases.insert("more_access_saved_without_the_new_scope".into(), sample);

    let stored = case.stored();
    let mut sample = case
        .capture(
            more(&["zones:read"]),
            Some("account:read user:read workers:write zones:read"),
            lost(&["account:read"]),
        )
        .await;
    assert_eq!(case.stored(), stored, "a failed attempt changed the record");
    let unchanged = case.listings().await;
    assert_eq!(unchanged, without_new);
    sample["token_reply_scope"] = json!("user:read workers:write zones:read");
    sample["listings_before"] = without_new.clone();
    sample["listings_after"] = unchanged;
    cases.insert("more_access_lost_an_old_scope".into(), sample);

    // Renewals: the version rises, the time of the sign-in doesn't.
    case.refresh(None).await;
    let renewed = case.listings().await;
    assert_row(&renewed, Some(&all), true);
    assert_digests(&without_new, &renewed, "a renewal", false);
    cases.insert(
        "refresh_without_scope".into(),
        json!({"listings_before": without_new, "listings_after": renewed}),
    );
    case.refresh(Some("user:read account:read")).await;
    let narrowed = case.listings().await;
    assert_row(&narrowed, Some(&["account:read", "user:read"]), true);
    cases.insert(
        "refresh_naming_scope".into(),
        json!({
            "token_reply_scope": "user:read account:read",
            "listings_before": renewed,
            "listings_after": narrowed,
        }),
    );

    // Without `scopes` a repeated sign-in may end with less, as before.
    let mut sample = case.capture(again(), Some(DISCOVERED), done()).await;
    case.pin_signed_in(3);
    let fewer = case.listings().await;
    assert_row(&fewer, Some(&["user:read"]), true);
    sample["token_reply_scope"] = json!("user:read");
    sample["listings_before"] = narrowed;
    sample["listings_after"] = fewer;
    cases.insert("repeated_sign_in_with_fewer_scopes".into(), sample);
}

async fn record_unnamed_grants(cases: &mut serde_json::Map<String, Value>) {
    let case = Case::new(vec![sign_in(None)]).await;
    let mut sample = case.capture(first(), Some(DISCOVERED), done()).await;
    case.pin_row();
    case.pin_signed_in(0);
    let listings = case.listings().await;
    assert_row(&listings, Some(&[DISCOVERED]), true);
    sample["token_reply_scope"] = Value::Null;
    sample["listings_after"] = listings;
    cases.insert("first_sign_in_scope_left_out".into(), sample);

    let case = Case::new(vec![sign_in_with(&[], token_reply(None))]).await;
    let mut sample = case.capture(first(), None, done()).await;
    case.pin_row();
    case.pin_signed_in(0);
    let listings = case.listings().await;
    assert_row(&listings, None, true);
    sample["token_reply_scope"] = Value::Null;
    sample["listings_after"] = listings;
    cases.insert("first_sign_in_scope_unknown".into(), sample);
}

async fn record_old_record(cases: &mut serde_json::Map<String, Value>) {
    let case = Case::new(vec![sign_in(Some("read workers:write"))]).await;
    case.put_old_record();
    let old = case.listings().await;
    assert_row(&old, None, false);
    cases.insert("old_record".into(), json!({"listings_after": old}));

    let mut sample = case
        .capture(more(&["workers:write"]), Some("read workers:write"), done())
        .await;
    case.pin_signed_in(0);
    let after = case.listings().await;
    assert_row(&after, Some(&["read", "workers:write"]), true);
    sample["token_reply_scope"] = json!("read workers:write");
    sample["listings_before"] = old;
    sample["listings_after"] = after;
    cases.insert("more_access_on_an_old_record".into(), sample);
}

async fn record_refusals(cases: &mut serde_json::Map<String, Value>) {
    let case = Case::new(vec![]).await;
    case.put_old_record();
    let stored = case.stored();
    let mut create = more(&["workers:write"]);
    create["replace"] = json!(false);
    let mut other_server = more(&["workers:write"]);
    other_server["resource"] = json!("https://mcp.example.test/personal/mcp");
    let mut removed = more(&["workers:write"]);
    removed["id"] = json!("oauth:mcp:removed");
    let mut null = again();
    null["scopes"] = Value::Null;
    for (name, params, code) in [
        ("without_replace", create, "invalid_params"),
        (
            "hosted_profile",
            json!({"provider": "notion", "replace": true, "scopes": ["workers:write"]}),
            "invalid_params",
        ),
        ("no_names", more(&[]), "invalid_params"),
        ("null", null, "invalid_params"),
        (
            "same_name_twice",
            more(&["workers:write", "workers:write"]),
            "invalid_params",
        ),
        ("empty_name", more(&[""]), "invalid_params"),
        (
            "two_names_in_one",
            more(&["user:read workers:write"]),
            "invalid_params",
        ),
        (
            "quote_in_a_name",
            more(&["workers\"write"]),
            "invalid_params",
        ),
        ("other_server", other_server, "id_in_use"),
        ("no_such_sign_in", removed, "not_found"),
    ] {
        let sample = case.refuse(params, code).await;
        assert!(cases.insert(format!("refuse_{name}"), sample).is_none());
    }
    assert_eq!(case.stored(), stored);
}

#[tokio::test]
async fn mcp_more_access_samples_are_producer_generated_and_pinned() {
    let mut cases = serde_json::Map::new();
    record_grants(&mut cases).await;
    record_unnamed_grants(&mut cases).await;
    record_old_record(&mut cases).await;
    record_refusals(&mut cases).await;
    let corpus = json!({"v": "ck-mcp-more-access-samples/v1", "cases": cases});
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    for private in [CODE, ACCESS, REFRESH] {
        assert!(!bytes.contains(private), "sample contains private input");
    }
    super::desktop_samples::pin_samples(
        "mcp-more-access-v1",
        &[
            (
                "README.md",
                include_bytes!("../fixtures/mcp-more-access-v1/README.md"),
            ),
            ("cases.json", bytes.as_bytes()),
        ],
    );
}

/// The comparison uses the grant stored when the sign-in is saved, not the one from
/// which the request was built.
#[tokio::test]
async fn mcp_more_access_keeps_a_scope_granted_while_the_browser_was_open() {
    let case = Case::new(vec![
        sign_in(Some("read")),
        sign_in(Some("read workers:write")),
    ])
    .await;
    case.capture(first(), Some(DISCOVERED), done()).await;
    let started = call(&case.rig, "login.start", more(&["workers:write"])).await;
    case.refresh(Some("read zones:read")).await;
    let stored = case.stored();

    let session = id(&started);
    let mut watch = request(&case.rig, 41, "login.watch", json!({"session": session})).await;
    watch_event(&mut watch, 41, json!({"event": "waiting"})).await;
    let callback = format!("{CODE}#{}", browser_state(&started));
    call(
        &case.rig,
        "login.complete",
        json!({"session": session, "callback": callback}),
    )
    .await;
    watch_event(&mut watch, 41, lost(&["zones:read"])).await;
    watch_end(&mut watch, 41).await;
    assert_eq!(case.stored(), stored);
}

#[tokio::test]
async fn hosted_mcp_sign_in_serves_the_grant_and_not_the_request() {
    const LINEAR: &str = "https://mcp.linear.app";
    for (scope, served) in [
        (Some("read"), json!(["read"])),
        (None, json!(["read", "write"])),
    ] {
        let [metadata, registration, _] = sign_in_replies(LINEAR, "public-linear", REFRESH);
        let http =
            FixtureTransport::new(vec![Ok(metadata), Ok(registration), Ok(token_reply(scope))]);
        let rig = rig(TestHooks {
            transport: Some(Arc::new(http)),
            ..Default::default()
        });
        bind_desktop(&rig).await;
        let started = call(
            &rig,
            "login.start",
            json!({"provider": "linear", "replace": false}),
        )
        .await;
        assert!(started["url"]
            .as_str()
            .unwrap()
            .contains("scope=read+write"));
        let session = id(&started);
        let mut watch = request(&rig, 41, "login.watch", json!({"session": session})).await;
        watch_event(&mut watch, 41, json!({"event": "waiting"})).await;
        let callback = format!("{CODE}#{}", browser_state(&started));
        call(
            &rig,
            "login.complete",
            json!({"session": session, "callback": callback}),
        )
        .await;
        let done = json!({"event": "done", "id": "oauth:linear", "identity": {}, "notes": []});
        watch_event(&mut watch, 41, done).await;
        let listed = call(&rig, "connectors.list", json!({})).await;
        let row = listed["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oauth:linear")
            .unwrap();
        assert_eq!(row["scopes"], served);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn mcp_scopes_reach_no_log_line_and_no_error_text() {
    const ASKED: &str = "needle:asked";
    const GRANTED: &str = "needle:granted";
    let logs = CapturedLogs::new();
    let _capture = logs.on_this_thread();

    let case = Case::new(vec![
        sign_in(Some(GRANTED)),
        sign_in(Some(ASKED)),
        // A malformed member beside usable tokens.
        sign_in(Some("needle:granted\n")),
    ])
    .await;
    let mut create = more(&[ASKED]);
    create["replace"] = json!(false);
    for params in [more(&[ASKED, ASKED]), more(&["needle:\"quoted"]), create] {
        let refusal = case.refuse(params, "invalid_params").await;
        assert!(!refusal["reply"].to_string().contains("needle"));
    }
    case.capture(first(), Some(DISCOVERED), done()).await;
    case.capture(
        more(&[ASKED]),
        Some("needle:asked needle:granted"),
        lost(&[GRANTED]),
    )
    .await;
    case.capture(
        more(&[ASKED]),
        Some("needle:asked needle:granted"),
        lost(&[GRANTED]),
    )
    .await;
    case.refresh(Some("needle:granted needle:asked")).await;
    let error = StoreOpError::McpScopeNotGranted(vec![GRANTED.into()]);
    let request = ReadRequest {
        method: "login.start".into(),
        params: more(&[ASKED]),
    };
    let audit = case.rig.store.read_audit(None).unwrap();
    log_a_failed_refresh(&case.rig.store, ID).await;
    logs.assert_never_logged(COMMITTED, ["needle"]);
    logs.assert_never_logged(ID, ["needle"]);
    for text in [
        error.to_string(),
        format!("{request:?}"),
        format!("{audit:?}"),
    ] {
        assert!(!text.contains("needle"), "{text}");
    }
}
