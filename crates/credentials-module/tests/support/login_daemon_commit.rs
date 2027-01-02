use std::sync::{atomic::AtomicBool, OnceLock};

use credentials_core::admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2};
use credentials_core::record::RecordIdentity;
use credentials_core::refresh_adapters::fixture::FixtureTransport;
use credentials_core::store::SetProvidersMode;
use tokio::sync::Barrier;

use super::*;

#[path = "login_oracle_fixture.rs"]
mod oracle;

const BROWSER_ID: &str = "chatgpt:openai";
const KEY_PROVIDER: &str = "cline-pass";
const KEY_ID: &str = "apikey:cline-pass";
const REGISTERED_SERVICE: &str = "fixture-login-provider";
const REGISTERED_ID: &str = "apikey:fixture-login-provider";
const ACCESS: &str = "inert-login-access-sentinel";
const REFRESH: &str = "inert-login-refresh-sentinel";
const CODE: &str = "inert-login-code-sentinel";
const KEY: &str = "inert-login-key-sentinel";

async fn start_unchecked(rig: &Rig, replace: bool) -> Value {
    call(
        rig,
        "login.start",
        json!({"provider": KEY_PROVIDER, "replace":replace}),
    )
    .await
}

async fn complete_key(rig: &Rig, started: &Value) -> Value {
    call(
        rig,
        "login.complete",
        json!({"session": id(started), "key":KEY}),
    )
    .await
}

#[tokio::test]
async fn sync_change_sets_login_checks_versions_again_when_completing() {
    use base64::Engine as _;
    use credentials_core::store::{SyncApplyOutcome, SyncReadContext};
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let owner = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let item = "11111111111111111111111111111111";
    let apply = |generation, payload| {
        let value = json!({"kind":"list","generation":format!("{generation}"),"items":[
            {"item_id":item,"owner":owner,"name":{"domain":"credential","id":KEY_ID},
             "version":generation,"created_at_ms":1700000000000i64,
             "value":{"kind":"api_key","payload":base64::engine::general_purpose::STANDARD.encode(payload),"provider_ids":[]}}
        ],"notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
        assert_eq!(
            rig.store
                .apply_verified_sync_list(
                    &SyncReadContext {
                        fingerprint: owner,
                        stream_key: "fixture",
                        writer_box: owner,
                        own_box: "cccccccccccccccccccccccccccccccc",
                        generation,
                    },
                    &serde_json::to_vec(&value).unwrap()
                )
                .unwrap(),
            SyncApplyOutcome::Applied
        );
    };
    apply(1, b"fixture-v1");
    let params =
        json!({"provider":KEY_PROVIDER,"replace":true,"items":[{"item_id":item,"version":1}]});
    let started = call(&rig, "login.start", params.clone()).await;
    assert_eq!(started["mode"], "key");
    let mut watch = watch_waiting(&rig, id(&started), 45).await;
    apply(2, b"fixture-v2");
    let audit = rig.store.audit_tip().unwrap();
    assert_eq!(complete_key(&rig, &started).await, json!({}));
    let terminal = json!({"event":"failed","reason":"not_found"});
    watch_event(&mut watch, 45, terminal.clone()).await;
    watch_end(&mut watch, 45).await;
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    assert_eq!(
        rig.store.get(KEY_ID).unwrap().payload.expose(),
        b"fixture-v2"
    );

    let case = json!({"start":{"method":"login.start","params":params},"terminal":terminal});
    let path = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/sync-change-sets-v1/login.json");
    let bytes = format!("{}\n", serde_json::to_string_pretty(&case).unwrap());
    if std::env::var_os("CK_EMIT_SYNC_CHANGE_SET_FIXTURES").is_some() {
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }
}

/// Give the vault a Computer Box ID with an empty peer list. Every eligible local
/// row then has a live item of its own, so the name is synced.
pub(super) fn start_sync(store: &EncryptedStore) {
    use credentials_core::store::{SyncApplyOutcome, SyncReadContext};
    let sender = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let list = json!({"kind":"list","generation":"1","items":[],"notes":[],
        "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
    assert_eq!(
        store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: sender,
                    stream_key: "fixture",
                    writer_box: sender,
                    own_box: "cccccccccccccccccccccccccccccccc",
                    generation: 1,
                },
                &serde_json::to_vec(&list).unwrap()
            )
            .unwrap(),
        SyncApplyOutcome::Applied
    );
}

#[tokio::test]
async fn sync_change_sets_login_without_items_asks_for_an_update() {
    use credentials_core::agent_secret::STATEMENT_OUTDATED_MESSAGE;
    let outdated = json!({"error":{"code":"statement_outdated","class":"permanent",
        "message":STATEMENT_OUTDATED_MESSAGE}});
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"old".to_vec(), None);
    rig.store
        .create_audited(
            KEY_ID,
            &record,
            AuditCtx::route_admin(AuditOp::Put, "fixture"),
        )
        .unwrap();

    // A session started while the name was local finds it synced at commit.
    let late = start_unchecked(&rig, true).await;
    assert_eq!(late["mode"], "key");
    let mut watch = watch_waiting(&rig, id(&late), 58).await;
    start_sync(&rig.store);
    let items = rig.store.sync_items_for("credential", KEY_ID).unwrap();
    assert_eq!(items.as_ref().map(Vec::len), Some(1));
    let audit = rig.store.audit_tip().unwrap();
    assert_eq!(complete_key(&rig, &late).await, json!({}));
    watch_event(
        &mut watch,
        58,
        json!({"event":"failed","reason":"statement_outdated"}),
    )
    .await;
    watch_end(&mut watch, 58).await;
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    assert_eq!(rig.store.get(KEY_ID).unwrap().payload.expose(), b"old");

    // A new start without a set is refused before a session exists.
    assert_eq!(start_unchecked(&rig, true).await, outdated);
    assert_eq!(rig.store.audit_tip().unwrap(), audit);

    // A route without the desktop stamp keeps its carrier refusal for a synced name.
    rig.bind(EPOCH, Principal::Direct, None, None).await;
    let frame = raw_reply(
        &rig,
        "login.start",
        json!({"provider": KEY_PROVIDER, "replace":true}),
    )
    .await;
    assert_operator_carrier_required(frame.header.ty, &frame.body, "login.start");
    bind_desktop(&rig).await;

    // With the reviewed set the same replacement starts.
    let reviewed = call(
        &rig,
        "login.start",
        json!({"provider":KEY_PROVIDER,"replace":true,"items":items}),
    )
    .await;
    assert_eq!(reviewed["mode"], "key", "{reviewed}");
}

#[tokio::test]
async fn login_sync_update_terminal_distinguishes_key_save_from_provider_sign_in() {
    use credentials_core::store::{SyncApplyOutcome, SyncReadContext};

    let mut device = DeviceRig::new().await;
    let rig = &device.rig;
    let original =
        VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"old".to_vec(), None);
    // OAuth records do not sync. Put a syncable key under the browser provider's id:
    // replacement checks whether the name needs an update before checking its kind.
    for name in [KEY_ID, BROWSER_ID] {
        rig.store
            .create_audited(
                name,
                &original,
                AuditCtx::route_admin(AuditOp::Put, "fixture"),
            )
            .unwrap();
    }
    let key = start_unchecked(rig, true).await;
    assert_eq!(key["mode"], "key");
    let browser = call(
        rig,
        "login.start",
        json!({"provider":"openai","replace":true}),
    )
    .await;
    let mut key_watch = watch_waiting(rig, id(&key), 45).await;
    let mut browser_watch = watch_waiting(rig, id(&browser), 46).await;
    let callback = format!("{CODE}#{}", browser_state(&browser));
    assert_eq!(
        call(
            rig,
            "login.complete",
            json!({"session":id(&browser),"callback":callback})
        )
        .await,
        json!({})
    );
    let exchange = device
        .next_outbound("token exchange before the sync refusal")
        .await;

    // Both names get a newer vault's unreadable item after the sessions start.
    let rig = &device.rig;
    let owner = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let item = |name, item_id| {
        json!({"item_id":item_id,"owner":owner,
        "name":{"domain":"credential","id":name},"version":1,"created_at_ms":1700000000000i64,
        "value":{"kind":"future_credential"}})
    };
    let list = json!({"kind":"list","generation":"1","items":[
        item(KEY_ID, "11111111111111111111111111111111"),
        item(BROWSER_ID, "22222222222222222222222222222222")
    ],"notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
    assert_eq!(
        rig.store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: owner,
                    stream_key: "fixture",
                    writer_box: owner,
                    own_box: "cccccccccccccccccccccccccccccccc",
                    generation: 1,
                },
                &serde_json::to_vec(&list).unwrap()
            )
            .unwrap(),
        SyncApplyOutcome::Applied
    );

    let audit = rig.store.audit_tip().unwrap();
    assert_eq!(complete_key(rig, &key).await, json!({}));
    respond(exchange, 200, browser_tokens());
    for (watch, corr, started) in [(&mut key_watch, 45, "no"), (&mut browser_watch, 46, "yes")] {
        watch_event(
            watch,
            corr,
            json!({"event":"failed","reason":"sync_update_needed","causes":[
                {"code":"sync_update_needed","group":"update","started":started}
            ]}),
        )
        .await;
        watch_end(watch, corr).await;
    }
    assert_eq!(rig.store.audit_tip().unwrap(), audit);
    for name in [KEY_ID, BROWSER_ID] {
        assert_eq!(rig.store.get(name).unwrap().payload.expose(), b"old");
    }
    assert_eq!(
        start_unchecked(rig, true).await,
        json!({"error":{
            "code":"sync_update_needed","class":"permanent",
            "message":credentials_core::agent_secret::SYNC_UPDATE_NEEDED_MESSAGE
        }})
    );
}

fn browser_tokens() -> Value {
    json!({"access_token": ACCESS, "refresh_token": REFRESH})
}

fn audit_count(rig: &Rig) -> usize {
    rig.store.read_audit(None).unwrap().len()
}

const ANTHROPIC_ID: &str = "oauth:anthropic";

struct AnthropicReplay {
    transport: FixtureTransport,
    clock: Arc<Clock>,
}

#[async_trait::async_trait]
impl HttpTransport for AnthropicReplay {
    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        // The only GET in this sign-in is the Claude profile read that detects the
        // subscription plan. It runs after the token exchange and before the record
        // is saved, so moving the clock here proves the token's end date is taken
        // from the exchange time, not the save time.
        self.clock.wall_ms.fetch_add(60_000, Ordering::SeqCst);
        self.transport.get(url, headers).await
    }

    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        self.transport.post(url, headers, content_type, body).await
    }
}

fn anthropic_reply(body: Value) -> Result<HttpResponse, RefreshError> {
    Ok(HttpResponse {
        status: 200,
        body: serde_json::to_vec(&body).unwrap(),
    })
}

fn anthropic_rig(
    paste: bool,
    replies: Vec<Result<HttpResponse, RefreshError>>,
) -> (Rig, Arc<AnthropicReplay>) {
    let (clock, _) = Clock::at(chrono::Utc::now().timestamp_millis());
    let replay = Arc::new(AnthropicReplay {
        transport: FixtureTransport::new(replies),
        clock,
    });
    let rig = rig(TestHooks {
        fail_listener: paste,
        transport: Some(replay.clone()),
        clock: Some(replay.clock.clone()),
        ..TestHooks::default()
    });
    (rig, replay)
}

async fn anthropic_sign_in(rig: &Rig, paste: bool, replace: bool) -> (Value, String) {
    let params = if replace {
        json!({"provider":"anthropic","id":ANTHROPIC_ID,"replace":true})
    } else {
        json!({"provider":"anthropic","replace":false})
    };
    anthropic_sign_in_with(rig, paste, params).await
}

async fn anthropic_sign_in_with(rig: &Rig, paste: bool, params: Value) -> (Value, String) {
    let started = call(rig, "login.start", params).await;
    assert_eq!(started["mode"], if paste { "paste" } else { "loopback" });
    let url = reqwest::Url::parse(started["url"].as_str().unwrap()).unwrap();
    let params: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["scope"], "user:profile user:inference");
    let redirect = params["redirect_uri"].clone();
    let session = id(&started);
    let mut watch = watch_waiting(rig, session, 53).await;
    if paste {
        assert_eq!(
            call(
                rig,
                "login.complete",
                json!({"session":session,"callback":format!("{CODE}#{}",params["state"])})
            )
            .await,
            json!({})
        );
    } else {
        let port = browser_port(rig, session);
        let query = format!("code={CODE}&state={}", params["state"]);
        assert!(
            browser_callback(port, login_shared::redirect_path(&redirect), &query)
                .await
                .starts_with("HTTP/1.1 200")
        );
    }
    let frame = next_reply(&mut watch, "Anthropic terminal event").await;
    assert_eq!(
        (frame.header.ty, frame.header.corr),
        (FrameType::StreamData, 53)
    );
    let event = serde_json::from_slice(&frame.body).unwrap();
    watch_end(&mut watch, 53).await;
    (event, redirect)
}

#[tokio::test]
async fn claude_token_fallback_sample_is_recorded_through_login_watch() {
    let (rig, _) = anthropic_rig(
        true,
        vec![
            anthropic_reply(oracle::anthropic_tokens(28_800)),
            anthropic_reply(oracle::anthropic_profile()),
        ],
    );
    bind_desktop(&rig).await;
    let (event, _) = anthropic_sign_in(&rig, true, false).await;
    assert_eq!(event["event"], "done");
    assert_eq!(event["notes"], json!(["long_lived_not_granted"]));
    let sample = serde_json::to_string_pretty(&event).unwrap() + "\n";
    crate::claude_token_samples::pin_sample("login-done-fallback.json", sample.as_bytes());
}

#[tokio::test]
async fn claude_sign_in_stamps_organization_and_another_one_needs_a_yes() {
    const PERSON: &str = "aaaaaaaa-2222-4333-8444-555555555555";
    const FIRST_ORG: &str = "bbbbbbbb-7777-4888-9999-000000000000";
    const NEXT_ORG: &str = "cccccccc-7777-4888-9999-000000000000";
    let tokens = |lifetime, org: &str| {
        let mut tokens = oracle::anthropic_tokens(lifetime);
        tokens["account"]["uuid"] = json!(PERSON.to_ascii_uppercase());
        tokens["organization"]["uuid"] = json!(org.to_ascii_uppercase());
        anthropic_reply(tokens)
    };
    let (rig, _) = anthropic_rig(
        true,
        vec![
            tokens(31_536_000, FIRST_ORG),
            anthropic_reply(oracle::anthropic_profile()),
            tokens(31_536_000, FIRST_ORG),
            anthropic_reply(oracle::anthropic_profile()),
            tokens(28_800, NEXT_ORG),
            anthropic_reply(oracle::anthropic_profile()),
            tokens(28_800, NEXT_ORG),
            anthropic_reply(oracle::anthropic_profile()),
        ],
    );
    bind_desktop(&rig).await;
    let again = json!({"provider":"anthropic","id":ANTHROPIC_ID,"replace":true});
    let mut allowed = again.clone();
    allowed["replace_account"] = json!(true);
    for (params, org, long_lived) in [
        (
            json!({"provider":"anthropic","replace":false}),
            FIRST_ORG,
            true,
        ),
        // A year is over: the same organization is renewed without a question.
        (again.clone(), FIRST_ORG, true),
        (allowed, NEXT_ORG, false),
    ] {
        if org == NEXT_ORG {
            let saved = rig.store.get(ANTHROPIC_ID).unwrap();
            let (event, _) = anthropic_sign_in(&rig, true, true).await;
            assert_eq!(event["reason"], "account_changed", "{event}");
            assert_eq!(event["detail"]["difference"], "organization", "{event}");
            assert_eq!(rig.store.get(ANTHROPIC_ID).unwrap(), saved);
        }
        let (event, _) = anthropic_sign_in_with(&rig, true, params).await;
        assert_eq!(event["event"], "done");
        assert_eq!(event["identity"]["account_id"], format!("{PERSON}:{org}"));
        assert_eq!(event["identity"]["person_id"], PERSON);
        assert_eq!(event["identity"]["org_id"], org);
        let stored = rig.store.get(ANTHROPIC_ID).unwrap();
        assert_eq!(json!(stored.identity), event["identity"]);
        assert_eq!(stored.is_long_lived(), long_lived);
    }
}

#[tokio::test]
async fn anthropic_daemon_sign_in_persists_the_grant_and_serves_only_the_access_token() {
    use crate::read_surface::{GetOutcome, GetParams};
    use credentials_core::store::mint_handle;

    for (paste, fallback_seconds) in [(false, 28_800), (true, i64::MAX)] {
        let (rig, replay) = anthropic_rig(
            paste,
            vec![
                anthropic_reply(oracle::anthropic_tokens(31_536_000)),
                anthropic_reply(oracle::anthropic_profile()),
                anthropic_reply(oracle::anthropic_tokens(fallback_seconds)),
                anthropic_reply(oracle::anthropic_profile()),
            ],
        );
        bind_desktop(&rig).await;
        let clock_at_exchange = replay.clock.now_ms();
        let (event, first_redirect) = anthropic_sign_in(&rig, paste, false).await;
        assert_eq!(event["event"], "done");
        assert_eq!(
            event["identity"],
            json!({"account_id": "fixture-account", "email": "fixture@example.test", "org_name": "Fixture Organization"})
        );
        assert_eq!(event["notes"], json!([]));
        let deadline = clock_at_exchange + 31_536_000_000;
        assert_eq!(replay.clock.now_ms(), clock_at_exchange + 60_000);

        let record = rig.store.get(ANTHROPIC_ID).unwrap();
        let oauth = record.oauth.as_ref().unwrap();
        assert!(oauth.refresh_token.expose().is_empty());
        assert_eq!(oauth.expires_at_ms, Some(deadline));
        assert_eq!(record.expires_at_ms, Some(deadline));
        assert_eq!(
            record
                .detected_plan
                .as_ref()
                .and_then(|plan| plan.tier.as_deref()),
            Some("pro")
        );
        let (incarnation, version, _) = oracle::stored_envelope(&rig.db(), ANTHROPIC_ID);
        assert_eq!(
            oracle::end_row(&rig.db(), ANTHROPIC_ID),
            Some((incarnation, version, deadline))
        );

        let handle = mint_handle().unwrap();
        rig.store
            .put_handle_hash(
                &handle.hash,
                ANTHROPIC_ID,
                AuditCtx::route_admin(AuditOp::MintHandle, "fixture"),
            )
            .unwrap();
        let GetOutcome::Ok(read) = rig
            .surface
            .get(
                7,
                &GetParams {
                    handle: handle.raw,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await
        else {
            panic!("the deposited token must be readable");
        };
        assert!(read.payload == oracle::ANTHROPIC_ACCESS.as_bytes());

        let fallback_clock = replay.clock.now_ms();
        let (event, replacement_redirect) = anthropic_sign_in(&rig, paste, true).await;
        assert_eq!(event["event"], "done");
        assert_eq!(event["notes"], json!(["long_lived_not_granted"]));
        let record = rig.store.get(ANTHROPIC_ID).unwrap();
        let oauth = record.oauth.unwrap();
        assert!(oauth.refresh_token.expose() == oracle::ANTHROPIC_REFRESH);
        let expected = if fallback_seconds == i64::MAX {
            i64::MAX
        } else {
            fallback_clock + 28_800_000
        };
        assert_eq!(oauth.expires_at_ms, Some(expected));
        assert_eq!(oracle::end_row(&rig.db(), ANTHROPIC_ID), None);

        let requests = replay.transport.requests();
        assert_eq!(requests.len(), 4);
        for (request, redirect) in [
            (&requests[0], first_redirect),
            (&requests[2], replacement_redirect),
        ] {
            assert_eq!(request.method, "POST");
            assert_eq!(request.content_type, "application/json");
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["redirect_uri"], redirect);
            assert_eq!(body["expires_in"], 31_536_000);
        }
    }
}

#[tokio::test]
async fn anthropic_daemon_refuses_invalid_grants_without_creating_or_replacing() {
    let invalid = oracle::invalid_anthropic_grants();
    let replies = invalid
        .iter()
        .map(|(_, body)| anthropic_reply(body.clone()))
        .chain([
            anthropic_reply(oracle::anthropic_tokens(31_536_000)),
            anthropic_reply(oracle::anthropic_profile()),
        ])
        .chain(
            invalid
                .iter()
                .map(|(_, body)| anthropic_reply(body.clone())),
        )
        .collect();
    let (rig, replay) = anthropic_rig(true, replies);
    bind_desktop(&rig).await;
    let audit_before = audit_count(&rig);
    for (label, _) in &invalid {
        assert_eq!(
            anthropic_sign_in(&rig, true, false).await.0,
            failure("provider_error"),
            "{label}"
        );
        assert!(
            matches!(rig.store.get(ANTHROPIC_ID), Err(StoreOpError::NotFound)),
            "{label}"
        );
        assert_eq!(oracle::end_row(&rig.db(), ANTHROPIC_ID), None, "{label}");
    }
    assert_eq!(audit_count(&rig), audit_before);
    assert_eq!(
        anthropic_sign_in(&rig, true, false).await.0["event"],
        "done"
    );
    let original = oracle::stored_envelope(&rig.db(), ANTHROPIC_ID);
    let end = oracle::end_row(&rig.db(), ANTHROPIC_ID);
    assert!(end.is_some());
    let audit_before = audit_count(&rig);
    for (label, _) in &invalid {
        assert_eq!(
            anthropic_sign_in(&rig, true, true).await.0,
            failure("provider_error"),
            "{label}"
        );
        assert!(
            oracle::stored_envelope(&rig.db(), ANTHROPIC_ID) == original,
            "{label} rewrote the sealed credential"
        );
        assert_eq!(oracle::end_row(&rig.db(), ANTHROPIC_ID), end, "{label}");
    }
    assert_eq!(replay.transport.requests().len(), invalid.len() * 2 + 2);
    assert_eq!(audit_count(&rig), audit_before);
}

#[tokio::test]
async fn concurrent_completes_exchange_at_most_once() {
    let mut device = DeviceRig::new().await;
    let before = audit_count(&device.rig);
    let started = start_browser(&device.rig).await;
    let session = id(&started);
    let mut watched = watch_waiting(&device.rig, session, 41).await;
    let callback = format!("{CODE}#{}", browser_state(&started));
    let gate = Barrier::new(2);
    let complete = || async {
        gate.wait().await;
        call(
            &device.rig,
            "login.complete",
            json!({"session":session,"callback":callback}),
        )
        .await
    };
    let (a, b) = tokio::join!(complete(), complete());
    let refused = if a == json!({}) {
        b
    } else {
        assert_eq!(b, json!({}));
        a
    };
    error(&refused, "login_session_closed", "permanent");
    respond(
        device.next_outbound("only code exchange").await,
        200,
        browser_tokens(),
    );
    watch_event(&mut watched, 41, done()).await;
    watch_end(&mut watched, 41).await;
    assert_eq!(device.count.load(Ordering::SeqCst), 1);
    assert_eq!(device.rig.store.meta(BROWSER_ID).unwrap().record_version, 1);
    assert_eq!(audit_count(&device.rig), before + 2);
}

#[tokio::test]
async fn listener_denial_and_a_paste_share_one_winner() {
    let mut device = DeviceRig::new().await;
    let before = audit_count(&device.rig);
    let started = start_browser(&device.rig).await;
    let session = id(&started);
    let state = browser_state(&started);
    let port = browser_port(&device.rig, session);
    let path = login_shared::redirect_path(login_provider("openai").unwrap().redirect_uri);
    let mut watched = watch_waiting(&device.rig, session, 42).await;
    let gate = Barrier::new(2);
    let denial = async {
        gate.wait().await;
        browser_callback(port, path, &format!("error=access_denied&state={state}")).await
    };
    let paste = async {
        gate.wait().await;
        call(
            &device.rig,
            "login.complete",
            json!({"session":session,"callback":format!("{CODE}#{state}")}),
        )
        .await
    };
    let (reply, result) = tokio::join!(denial, paste);
    if result == json!({}) {
        assert!(reply.starts_with("HTTP/1.1 400"));
        respond(
            device.next_outbound("paste exchange").await,
            200,
            browser_tokens(),
        );
        watch_event(&mut watched, 42, done()).await;
        assert_eq!(device.count.load(Ordering::SeqCst), 1);
    } else {
        error(&result, "login_session_closed", "permanent");
        assert!(reply.starts_with("HTTP/1.1 403"));
        watch_event(&mut watched, 42, failure("provider_denied")).await;
        assert_eq!(device.count.load(Ordering::SeqCst), 0);
        assert_eq!(audit_count(&device.rig), before);
    }
    watch_end(&mut watched, 42).await;
}

#[tokio::test]
async fn a_matching_listener_denial_ends_without_an_exchange() {
    let device = DeviceRig::new().await;
    let started = start_browser(&device.rig).await;
    let session = id(&started);
    let port = browser_port(&device.rig, session);
    let state = browser_state(&started);
    let path = login_shared::redirect_path(login_provider("openai").unwrap().redirect_uri);
    let mut watch = watch_waiting(&device.rig, session, 54).await;
    let page = browser_callback(port, path, &format!("error=access_denied&state={state}")).await;
    assert!(page.starts_with("HTTP/1.1 403"));
    assert!(
        page.contains("You didn't allow it, so CortexKit saved nothing. You can close this tab.")
    );
    watch_event(&mut watch, 54, failure("provider_denied")).await;
    watch_end(&mut watch, 54).await;
    assert_eq!(device.count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn abandoned_before_claim_never_deposits_even_with_a_token_request_in_flight() {
    for reason in ["cancelled", "expired", "closed"] {
        let mut device = DeviceRig::new().await;
        let before = audit_count(&device.rig);
        let started = start_browser(&device.rig).await;
        let session = id(&started);
        let port = browser_port(&device.rig, session);
        let mut watched = watch_waiting(&device.rig, session, 43).await;
        let callback = format!("{CODE}#{}", browser_state(&started));
        assert_eq!(
            call(
                &device.rig,
                "login.complete",
                json!({"session":session,"callback":callback})
            )
            .await,
            json!({})
        );
        let mut exchange = device.next_outbound("held browser token request").await;
        match reason {
            "expired" => device.clock.step(Duration::from_secs(300)),
            "closed" => goodbye(&device.rig).await,
            _ => assert_eq!(
                call(&device.rig, "login.cancel", json!({"session":session})).await,
                json!({})
            ),
        }
        if reason == "closed" {
            expect_closed(&mut watched, "old route's watcher to close").await;
        } else {
            watch_event(&mut watched, 43, failure(reason)).await;
            watch_end(&mut watched, 43).await;
        }
        wait_for_event("held provider request to be dropped", exchange.closed()).await;
        assert!(exchange
            .send(HttpResponse {
                status: 200,
                body: serde_json::to_vec(&browser_tokens()).unwrap()
            })
            .is_err());
        assert!(matches!(
            device.rig.store.meta(BROWSER_ID),
            Err(StoreOpError::NotFound)
        ));
        assert_eq!(audit_count(&device.rig), before);
        drop(outside(port));
    }
}

/// Starts an OpenAI device sign-in whose code ends after six seconds and approves it after
/// five. Returns the request that redeems the approval, still without an answer.
async fn approved_a_second_before_the_end(
    device: &mut DeviceRig,
) -> (Value, oneshot::Sender<HttpResponse>) {
    let started = device
        .start(
            "openai",
            json!({"device_auth_id":"inert-private", "user_code":"TEST-LOGIN", "expires_in": 6}),
        )
        .await;
    let poll = device.poll(Duration::from_secs(5)).await;
    respond(
        poll,
        200,
        json!({"authorization_code":"inert-code", "code_verifier":"inert-verifier"}),
    );
    let exchange = device.next_outbound("redeeming the approval").await;
    (started, exchange)
}

#[tokio::test]
async fn a_timely_device_approval_is_saved_after_the_code_has_ended() {
    let mut device = DeviceRig::new().await;
    let (started, exchange) = approved_a_second_before_the_end(&mut device).await;
    let session = id(&started);
    let mut early = watch_waiting(&device.rig, session, 61).await;
    device.clock.step(Duration::from_secs(3));

    // The session is still open: a new watch waits, and a call that brings it nothing
    // doesn't end it.
    let mut late = watch_waiting(&device.rig, session, 62).await;
    watch_end(&mut early, 61).await;
    error(
        &call(
            &device.rig,
            "login.complete",
            json!({"session":session,"callback":"inert"}),
        )
        .await,
        "invalid_params",
        "permanent",
    );
    respond(exchange, 200, browser_tokens());
    watch_event(&mut late, 62, done()).await;
    watch_end(&mut late, 62).await;
    assert_eq!(device.rig.store.meta(BROWSER_ID).unwrap().record_version, 1);
    assert_eq!(device.count.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn redeeming_a_device_approval_can_be_cancelled_and_has_its_own_limit() {
    for (end, reason) in [
        ("cancel", Some("cancelled")),
        ("thirty seconds", Some("provider_error")),
        ("close", None),
    ] {
        let mut device = DeviceRig::new().await;
        let before = audit_count(&device.rig);
        let (started, mut exchange) = approved_a_second_before_the_end(&mut device).await;
        let session = id(&started);
        device.clock.step(Duration::from_millis(29_999));
        // The code ended long ago, but the request that redeems the approval still runs.
        let mut watched = watch_waiting(&device.rig, session, 64).await;
        assert!(!exchange.is_closed(), "{end}");
        match end {
            "cancel" => assert_eq!(
                call(&device.rig, "login.cancel", json!({"session":session})).await,
                json!({})
            ),
            "close" => goodbye(&device.rig).await,
            _ => device.clock.step(Duration::from_millis(1)),
        }
        match reason {
            Some(reason) => {
                watch_event(&mut watched, 64, failure(reason)).await;
                watch_end(&mut watched, 64).await;
            }
            None => expect_closed(&mut watched, "old route's watcher to close").await,
        }
        wait_for_event("redeeming request to be dropped", exchange.closed()).await;
        assert!(matches!(
            device.rig.store.meta(BROWSER_ID),
            Err(StoreOpError::NotFound)
        ));
        assert_eq!(audit_count(&device.rig), before, "{end}");
        assert_eq!(device.rig.routes.3.registry().active, 0);
    }
}

/// GitHub Copilot needs one more request after the approval. The person was in time, so a
/// provider that never answers it is the reason, not the end of the code.
#[tokio::test]
async fn a_slow_request_after_a_timely_device_approval_is_the_providers_fault() {
    for cancelled_late in [false, true] {
        let mut device = DeviceRig::new().await;
        let started = device.start("github-copilot", auth(6)).await;
        let session = id(&started);
        let poll = device.poll(Duration::from_secs(5)).await;
        respond(
            poll,
            200,
            json!({"access_token":"inert-github", "token_type":"bearer", "scope":"read:user"}),
        );
        let mut exchange = device.next_outbound("the Copilot token request").await;
        device.clock.step(Duration::from_millis(29_999));
        let mut watched = watch_waiting(&device.rig, session, 66).await;
        assert!(!exchange.is_closed());
        device.clock.step(Duration::from_millis(1));
        if cancelled_late {
            let cancel = call(&device.rig, "login.cancel", json!({"session":session})).await;
            assert_eq!(cancel, json!({}));
        }
        watch_event(&mut watched, 66, failure("provider_error")).await;
        watch_end(&mut watched, 66).await;
        wait_for_event("the Copilot request to be dropped", exchange.closed()).await;
        assert_eq!(device.count.load(Ordering::SeqCst), 3);
        assert_eq!(device.rig.routes.3.registry().active, 0);
    }
}

#[tokio::test]
async fn an_openai_device_code_without_an_approval_expires_at_its_end() {
    let mut device = DeviceRig::new().await;
    let started = device
        .start(
            "openai",
            json!({"device_auth_id":"inert-private", "user_code":"TEST-LOGIN", "expires_in": 6}),
        )
        .await;
    let mut watched = watch_waiting(&device.rig, id(&started), 65).await;
    let mut poll = device.poll(Duration::from_secs(5)).await;
    device.clock.step(Duration::from_secs(1));
    watch_event(&mut watched, 65, failure("expired")).await;
    watch_end(&mut watched, 65).await;
    wait_for_event("device poll to be dropped", poll.closed()).await;
    assert_eq!(device.count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn login_commit_holds_the_id_lock_and_saves_provider_ids_with_the_record() {
    let reached = Arc::new(Notify::new());
    let (release, proceed) = oneshot::channel();
    let proceed = Mutex::new(Some(proceed));
    let rig = rig(TestHooks {
        transport: Some(Arc::new(BrowserReply)),
        deposited: Some(Arc::new({
            let reached = reached.clone();
            move |store| {
                assert_eq!(store.meta(BROWSER_ID).unwrap().provider_ids, ["openai"]);
                reached.notify_one();
                proceed
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .blocking_recv()
                    .unwrap();
            }
        })),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let before = audit_count(&rig);
    let started = start_browser(&rig).await;
    let session = id(&started);
    let mut watched = watch_waiting(&rig, session, 44).await;
    let callback = format!("{CODE}#{}", browser_state(&started));
    assert_eq!(
        call(
            &rig,
            "login.complete",
            json!({"session":session,"callback":callback})
        )
        .await,
        json!({})
    );
    wait_for_event("the completed deposit", reached.notified()).await;

    let inspect = rig.admin.login_engine().acquire_admin_lock(BROWSER_ID);
    let mut inspect = std::pin::pin!(inspect);
    // Queue a reader ahead of Remove so we can inspect the committed metadata before
    // it disappears. A lock request must park while the deposit worker is held.
    std::future::poll_fn(|cx| {
        assert!(inspect.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let remove = rig.admin.dispatch(
        AdminOpBody::Remove {
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: BROWSER_ID.into(),
        },
        "remove-fixture",
        crate::admin_surface::AdminAdmission::Exempt(None),
    );
    let mut remove = std::pin::pin!(remove);
    // Poll once while the deposit worker is held: the real admin dispatch must park
    // on the id lock instead of removing the record before the login finishes.
    std::future::poll_fn(|cx| {
        assert!(remove.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    release.send(()).unwrap();
    let inspect = wait_for_event("id lock after login and before Remove", inspect).await;
    assert_eq!(rig.store.meta(BROWSER_ID).unwrap().provider_ids, ["openai"]);
    drop(inspect);
    watch_event(&mut watched, 44, done()).await;
    watch_end(&mut watched, 44).await;
    assert!(matches!(
        wait_for_event("Remove after the login commit", remove).await,
        crate::admin_surface::AdminDispatch::Local(Ok(_))
    ));
    assert!(matches!(
        rig.store.meta(BROWSER_ID),
        Err(StoreOpError::NotFound)
    ));
    let audit = rig.store.read_audit(None).unwrap();
    let audit = &audit[before..];
    assert_eq!(audit.len(), 3);
    assert_eq!(
        (
            audit[0].op.clone(),
            audit[1].op.clone(),
            audit[2].op.clone()
        ),
        ("login".into(), "set_providers".into(), "remove".into())
    );
}

fn set_registered_default(rig: &Rig, provider_id: &str) {
    rig.db().execute(
        "INSERT INTO registered_providers (service, categories_json, provider_ids_json, created_at_ms)
         VALUES (?1, '[\"llm-provider\"]', ?2, 0)",
        rusqlite::params![REGISTERED_SERVICE, json!([provider_id]).to_string()],
    ).unwrap();
}

fn registered_key_fixture() -> &'static ApiKeyProvider {
    // Built-in catalog ids intentionally ignore registrations. Give the fixture
    // login row an uncatalogued id so it exercises registered default resolution.
    static ROW: OnceLock<ApiKeyProvider> = OnceLock::new();
    ROW.get_or_init(|| {
        let mut row = *api_key_provider(KEY_PROVIDER).unwrap();
        row.default_id = REGISTERED_ID;
        row
    })
}

#[tokio::test]
async fn provider_ids_failure_rolls_back_the_login_deposit() {
    let rig = rig(TestHooks {
        key_row: Some(registered_key_fixture()),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let before = audit_count(&rig);
    set_registered_default(&rig, "fixture-provider");
    rig.db()
        .execute_batch(
            "CREATE TRIGGER refuse_provider_id BEFORE INSERT ON credential_provider_ids
        BEGIN SELECT RAISE(FAIL, 'inert-login-store-sentinel'); END;",
        )
        .unwrap();
    let start = start_unchecked(&rig, false).await;
    let mut watch = watch_waiting(&rig, id(&start), 45).await;
    assert_eq!(complete_key(&rig, &start).await, json!({}));
    watch_event(&mut watch, 45, failure("store_error")).await;
    watch_end(&mut watch, 45).await;
    assert!(matches!(
        rig.store.meta(REGISTERED_ID),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(audit_count(&rig), before);
}

#[tokio::test]
async fn login_key_session_binds_before_the_provider_ids_write() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(FixtureTransport::new(vec![Ok(HttpResponse {
            status: 200,
            body: b"{}".to_vec(),
        })]))),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    approve_connect(&rig, "openai", "card");
    rig.db()
        .execute_batch(
            "CREATE TRIGGER refuse_provider_id BEFORE INSERT ON credential_provider_ids \
         BEGIN SELECT RAISE(FAIL, 'injected provider id failure'); END;",
        )
        .unwrap();
    let credential_id = "apikey:openai";
    let started = call(
        &rig,
        "login.start",
        json!({
            "provider":"openai", "id":credential_id, "replace":false, "connect_ref":"card"
        }),
    )
    .await;
    let mut watch = watch_waiting(&rig, id(&started), 45).await;
    assert_eq!(complete_key(&rig, &started).await, json!({}));
    watch_event(
        &mut watch,
        45,
        json!({
            "event":"done", "id": credential_id, "identity":{}, "notes":["provider_ids_failed"]
        }),
    )
    .await;
    watch_end(&mut watch, 45).await;

    let pin = rig
        .db()
        .query_row(
            "SELECT credential_id, incarnation FROM flow_entry_grants",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .unwrap();
    assert_eq!(
        pin,
        (
            credential_id.into(),
            rig.store.credential_incarnation(credential_id).unwrap()
        )
    );
    let rows = rig.store.read_audit(None).unwrap();
    let created = &rows[rows.len() - 2..];
    assert_eq!(created[0].op, "put");
    assert_eq!(created[1].op, "flow_grant_bind");
    for row in created {
        assert_eq!(row.actor, "operator_app:alfonso-desktop");
        assert_eq!(row.credential_id.as_deref(), Some(credential_id));
    }
}

#[tokio::test]
async fn desktop_key_sessions_with_and_without_connect_ref_commit_at_approve() {
    use credentials_core::settings::{SafetySettings, TerminalWidening};
    use credentials_core::store::{GrantOperation, SelectorKind};
    for connect in [false, true] {
        let rig = rig(TestHooks {
            transport: Some(Arc::new(FixtureTransport::new(vec![Ok(HttpResponse {
                status: 200,
                body: b"{}".to_vec(),
            })]))),
            ..TestHooks::default()
        });
        let credential_id = "apikey:openai";
        rig.store
            .record_safety_raises(SafetySettings {
                terminal_widening: TerminalWidening::Approve,
                ..Default::default()
            })
            .unwrap();
        rig.store
            .create_read_grant_audited(
                "reserved",
                "model-runner",
                SelectorKind::Exact,
                credential_id,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        bind_desktop(&rig).await;
        let mut params = json!({"provider":"openai", "id":credential_id, "replace":false});
        if connect {
            approve_connect(&rig, "openai", "card");
            params["connect_ref"] = json!("card");
        }
        let started = call(&rig, "login.start", params).await;
        let mut watch = watch_waiting(&rig, id(&started), 45).await;
        assert_eq!(complete_key(&rig, &started).await, json!({}));
        watch_event(
            &mut watch,
            45,
            json!({"event":"done", "id":credential_id, "identity":{}, "notes":[]}),
        )
        .await;
        watch_end(&mut watch, 45).await;
        assert!(rig.store.meta(credential_id).is_ok());
        let bound: i64 = rig
            .db()
            .query_row("SELECT count(*) FROM flow_entry_grants", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(bound, i64::from(connect));
    }
}

#[tokio::test]
async fn login_key_session_accepts_connect_ref_without_auth_but_does_not_bind() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let started = call(
        &rig,
        "login.start",
        json!({
            "provider":"kagi", "replace":false, "connect_ref":"card"
        }),
    )
    .await;
    let mut watch = watch_waiting(&rig, id(&started), 45).await;
    assert_eq!(complete_key(&rig, &started).await, json!({}));
    watch_event(
        &mut watch,
        45,
        json!({
            "event":"done", "id":"apikey:kagi", "identity":{}, "notes":["key_unvalidated"]
        }),
    )
    .await;
    watch_end(&mut watch, 45).await;
    assert!(rig.store.meta("apikey:kagi").is_ok());
    assert_eq!(
        rig.db()
            .query_row("SELECT count(*) FROM flow_connect_bindings", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let rows = rig.store.read_audit(None).unwrap();
    assert_eq!(rows.last().unwrap().op, "put");
    assert!(rows.iter().all(|row| row.op != "flow_grant_bind"));
}

#[tokio::test]
async fn failing_post_deposit_metadata_read_keeps_the_receipt() {
    let mut rig = rig(TestHooks::default());
    let before = audit_count(&rig);
    let db = rig.db().path().unwrap().to_string();
    let missing = Arc::new(AtomicBool::new(false));
    Arc::get_mut(&mut rig.routes).unwrap().3.hooks.deposited = Some(Arc::new({
        let db = db.clone();
        let missing = missing.clone();
        move |store| {
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute_batch(
                    "ALTER TABLE credential_provider_ids RENAME TO unavailable_provider_ids",
                )
                .unwrap();
            missing.store(store.meta(KEY_ID).is_err(), Ordering::SeqCst);
        }
    }));
    bind_desktop(&rig).await;
    let identity = RecordIdentity {
        account_id: Some("fixture-retained-account".into()),
        ..RecordIdentity::default()
    };
    let seed = VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"old".to_vec(), None)
        .with_identity(identity.clone());
    rig.store
        .create_audited(
            KEY_ID,
            &seed,
            AuditCtx::route_admin(AuditOp::Put, "fixture"),
        )
        .unwrap();
    let start = start_unchecked(&rig, true).await;
    let mut watch = watch_waiting(&rig, id(&start), 46).await;
    assert_eq!(complete_key(&rig, &start).await, json!({}));
    watch_event(
        &mut watch,
        46,
        json!({"event":"done", "id":KEY_ID, "identity":identity, "notes":["key_unvalidated"]}),
    )
    .await;
    watch_end(&mut watch, 46).await;
    assert!(missing.load(Ordering::SeqCst));
    rig.db()
        .execute_batch("ALTER TABLE unavailable_provider_ids RENAME TO credential_provider_ids")
        .unwrap();
    let record = rig.store.get(KEY_ID).unwrap();
    assert_eq!(record.identity, identity);
    assert_eq!(record.record_version, 2);
    // The seed, its replacement, and the provider that the seed didn't have.
    assert_eq!(audit_count(&rig), before + 3);
}

#[tokio::test]
async fn replacing_a_key_keeps_explicit_provider_ids_without_a_missing_note() {
    let rig = rig(TestHooks::default());
    bind_desktop(&rig).await;
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"old".to_vec(), None);
    rig.store
        .create_audited(
            KEY_ID,
            &record,
            AuditCtx::route_admin(AuditOp::Put, "fixture"),
        )
        .unwrap();
    let provider_ids = vec!["fixture-provider".to_owned()];
    credentials_core::admin_ops::apply(
        &rig.store,
        AdminOpBody::SetProviders {
            items: None,
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: KEY_ID.into(),
            mode: SetProvidersMode::Add,
            provider_ids: provider_ids.clone(),
        },
        "fixture",
        credentials_core::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    let start = start_unchecked(&rig, true).await;
    let mut watch = watch_waiting(&rig, id(&start), 55).await;
    assert_eq!(complete_key(&rig, &start).await, json!({}));
    watch_event(
        &mut watch,
        55,
        json!({"event":"done", "id":KEY_ID, "identity":{}, "notes":["key_unvalidated"]}),
    )
    .await;
    watch_end(&mut watch, 55).await;
    assert_eq!(rig.store.meta(KEY_ID).unwrap().provider_ids, provider_ids);
}

#[tokio::test]
async fn provider_resolution_and_deposit_failures_write_nothing() {
    for reserved in [false, true] {
        let rig = rig(TestHooks {
            key_row: Some(registered_key_fixture()),
            ..TestHooks::default()
        });
        bind_desktop(&rig).await;
        let before = audit_count(&rig);
        let start = start_unchecked(&rig, false).await;
        if reserved {
            set_registered_default(&rig, "fixture-gw-default");
        } else {
            rig.db()
                .execute_batch(
                    "CREATE TRIGGER refuse_deposit BEFORE INSERT ON credentials
                BEGIN SELECT RAISE(FAIL, 'inert-login-store-sentinel'); END;",
                )
                .unwrap();
        }
        let mut watch = watch_waiting(&rig, id(&start), 47).await;
        assert_eq!(complete_key(&rig, &start).await, json!({}));
        watch_event(&mut watch, 47, failure("store_error")).await;
        watch_end(&mut watch, 47).await;
        assert!(matches!(
            rig.store.meta(REGISTERED_ID),
            Err(StoreOpError::NotFound)
        ));
        assert_eq!(audit_count(&rig), before);
    }
}

#[tokio::test]
async fn create_race_and_replacement_kind_refusals_leave_the_existing_record() {
    for replace in [false, true] {
        let device = DeviceRig::new().await;
        let before = audit_count(&device.rig);
        let seed = VaultRecord::new_static(
            CredentialKind::ApiKey,
            "fixture",
            b"original".to_vec(),
            None,
        );
        let deposit_original = || {
            device
                .rig
                .store
                .create_audited(
                    BROWSER_ID,
                    &seed,
                    AuditCtx::route_admin(AuditOp::Put, "fixture"),
                )
                .unwrap()
        };
        if replace {
            deposit_original();
        }
        let start = call(
            &device.rig,
            "login.start",
            json!({"provider":"openai", "replace":replace}),
        )
        .await;
        if !replace {
            deposit_original();
        }
        let session = id(&start);
        let mut watch = watch_waiting(&device.rig, session, 48).await;
        let callback = format!("{CODE}#{}", browser_state(&start));
        assert_eq!(
            call(
                &device.rig,
                "login.complete",
                json!({"session":session,"callback":callback})
            )
            .await,
            json!({})
        );
        let mut device = device;
        respond(
            device
                .next_outbound("token exchange before the store refusal")
                .await,
            200,
            browser_tokens(),
        );
        watch_event(
            &mut watch,
            48,
            failure(if replace { "kind_mismatch" } else { "exists" }),
        )
        .await;
        watch_end(&mut watch, 48).await;
        let record = device.rig.store.get(BROWSER_ID).unwrap();
        assert_eq!(record.kind, CredentialKind::ApiKey);
        assert!(record.payload.expose() == b"original");
        assert_eq!(record.record_version, 1);
        assert_eq!(audit_count(&device.rig), before + 1);
    }
}

#[tokio::test]
async fn browser_exchange_refusals_use_only_the_scrubbed_classifier() {
    for (status, error, reason) in [
        (401, "invalid_grant", "callback_invalid"),
        (400, CODE, "callback_invalid"),
        (400, "invalid_client", "provider_error"),
        (503, CODE, "provider_error"),
    ] {
        let mut device = DeviceRig::new().await;
        let before = audit_count(&device.rig);
        let start = start_browser(&device.rig).await;
        let session = id(&start);
        let port = browser_port(&device.rig, session);
        let mut watch = watch_waiting(&device.rig, session, 49).await;
        let callback = format!("{CODE}#{}", browser_state(&start));
        assert_eq!(
            call(
                &device.rig,
                "login.complete",
                json!({"session":session,"callback":callback})
            )
            .await,
            json!({})
        );
        respond(
            device.next_outbound("failed token exchange").await,
            status,
            json!({"error":error, "error_description":ACCESS}),
        );
        watch_event(&mut watch, 49, failure(reason)).await;
        watch_end(&mut watch, 49).await;
        assert_eq!(audit_count(&device.rig), before);
        drop(outside(port));
    }
}

struct Warning(String);

#[async_trait::async_trait]
impl HttpTransport for Warning {
    async fn get(&self, _: &str, _: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        Err(RefreshError::Transport(self.0.clone()))
    }

    async fn post(
        &self,
        _: &str,
        _: &[(&str, &str)],
        _: &str,
        _: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        panic!("the fixture key uses a GET probe")
    }
}

#[tokio::test]
async fn d_id_login_encodes_dashboard_pair_once_for_probe_and_storage() {
    let transport = Arc::new(FixtureTransport::ok(200, "{}"));
    let rig = rig(TestHooks {
        transport: Some(transport.clone()),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    for (input, finished) in [
        ("Zm9vOmJhcg==", failure("key_rejected")),
        (
            "foo:bar",
            json!({"event":"done", "id":"apikey:d-id", "identity":{}, "notes":[]}),
        ),
    ] {
        let start = call(
            &rig,
            "login.start",
            json!({"provider":"d-id", "replace":false}),
        )
        .await;
        assert_eq!(start["mode"], "key", "login.start reply: {start}");
        let mut watch = watch_waiting(&rig, id(&start), 52).await;
        assert_eq!(
            call(
                &rig,
                "login.complete",
                json!({"session":id(&start), "key":input}),
            )
            .await,
            json!({})
        );
        watch_event(&mut watch, 52, finished).await;
        watch_end(&mut watch, 52).await;
    }
    let requests = transport.requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].headers == [("authorization".to_owned(), "Basic Zm9vOmJhcg==".to_owned())]);
    assert!(rig.store.get("apikey:d-id").unwrap().payload.expose() == b"Zm9vOmJhcg==");
}

#[tokio::test]
async fn pagerduty_login_trims_keys_and_refuses_empty_input_without_network() {
    let rig = rig(TestHooks {
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    for (input, finished) in [
        ("   ", failure("key_rejected")),
        (
            "  example-key \n",
            json!({"event":"done", "id":"apikey:pagerduty", "identity":{}, "notes":["key_unvalidated"]}),
        ),
    ] {
        let started = call(
            &rig,
            "login.start",
            json!({"provider":"pagerduty", "replace":false}),
        )
        .await;
        assert_eq!(started["mode"], "key");
        let mut watch = watch_waiting(&rig, id(&started), 53).await;
        assert_eq!(
            call(
                &rig,
                "login.complete",
                json!({"session": id(&started), "key":input})
            )
            .await,
            json!({})
        );
        watch_event(&mut watch, 53, finished).await;
        watch_end(&mut watch, 53).await;
    }
    assert_eq!(
        rig.store.get("apikey:pagerduty").unwrap().payload.expose(),
        b"example-key"
    );
}

#[tokio::test]
async fn github_login_keeps_labelled_keys_unless_github_answers_401_and_never_echoes_them() {
    let done =
        |id: &str, notes: &[&str]| json!({"event":"done", "id":id, "identity":{}, "notes":notes});
    let reply = |status| {
        Ok(HttpResponse {
            status,
            body: KEY.as_bytes().to_vec(),
        })
    };
    for (id, answer, finished, stored) in [
        (
            "apikey:github",
            reply(200),
            done("apikey:github", &[]),
            true,
        ),
        (
            "apikey:github:work",
            reply(200),
            done("apikey:github:work", &[]),
            true,
        ),
        (
            "apikey:github:refused",
            reply(401),
            failure("key_rejected"),
            false,
        ),
        (
            "apikey:github:limited",
            reply(403),
            done("apikey:github:limited", &["key_check_incomplete"]),
            true,
        ),
        (
            "apikey:github:broken",
            reply(500),
            done("apikey:github:broken", &["key_check_incomplete"]),
            true,
        ),
        (
            "apikey:github:timeout",
            Err(RefreshError::Transport("operation timed out".into())),
            done("apikey:github:timeout", &["key_check_incomplete"]),
            true,
        ),
    ] {
        let transport = Arc::new(FixtureTransport::new(vec![answer]));
        let rig = rig(TestHooks {
            transport: Some(transport.clone()),
            ..TestHooks::default()
        });
        bind_desktop(&rig).await;
        let started = call(
            &rig,
            "login.start",
            json!({"provider":"github", "id":id, "replace":false}),
        )
        .await;
        assert_eq!(started["mode"], "key", "login.start reply: {started}");
        let session = started["session"].as_str().unwrap();
        let mut watch = watch_waiting(&rig, session, 53).await;
        assert_eq!(complete_key(&rig, &started).await, json!({}));
        // The whole event is compared, so an event that repeated the key would fail here.
        watch_event(&mut watch, 53, finished).await;
        watch_end(&mut watch, 53).await;

        let requests = transport.requests();
        assert_eq!(requests.len(), 1, "{id}");
        assert_eq!(requests[0].url, "https://api.github.com/user");
        if stored {
            assert!(rig.store.get(id).unwrap().payload.expose() == KEY.as_bytes());
            assert_eq!(rig.store.categories(id).unwrap(), ["connector"], "{id}");
        } else {
            assert!(matches!(rig.store.meta(id), Err(StoreOpError::NotFound)));
        }
        assert!(!format!("{:?}", rig.store.read_audit(None).unwrap()).contains(KEY));
    }
}

#[tokio::test]
async fn a_github_key_stored_without_a_category_stays_as_it_is_and_can_be_replaced() {
    let id = "apikey:github";
    let transport = Arc::new(FixtureTransport::ok(200, "{}"));
    let rig = rig(TestHooks {
        transport: Some(transport.clone()),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"old".to_vec(), None);
    rig.store
        .create_audited(id, &record, AuditCtx::route_admin(AuditOp::Put, "fixture"))
        .unwrap();
    // Clearing the category leaves the record as it was stored before the vault knew GitHub.
    rig.store
        .set_categories_audited(
            id,
            credentials_core::store::SetCategoryMode::Set,
            &[],
            AuditCtx::route_admin(AuditOp::SetCategory, "fixture"),
        )
        .unwrap();
    let before = rig.store.meta(id).unwrap();

    let refused = call(
        &rig,
        "login.start",
        json!({"provider":"github", "replace":false}),
    )
    .await;
    assert_eq!(refused["error"]["code"], "exists", "{refused}");
    assert_eq!(rig.store.meta(id).unwrap(), before);
    assert!(rig.store.categories(id).unwrap().is_empty());
    assert!(rig.store.get(id).unwrap().payload.expose() == b"old");
    assert!(transport.requests().is_empty());

    let started = call(
        &rig,
        "login.start",
        json!({"provider":"github", "replace":true}),
    )
    .await;
    let mut watch = watch_waiting(&rig, started["session"].as_str().unwrap(), 54).await;
    assert_eq!(complete_key(&rig, &started).await, json!({}));
    watch_event(
        &mut watch,
        54,
        json!({"event":"done", "id":id, "identity":{}, "notes":[]}),
    )
    .await;
    watch_end(&mut watch, 54).await;
    assert!(rig.store.get(id).unwrap().payload.expose() == KEY.as_bytes());
    assert!(
        rig.store.categories(id).unwrap().is_empty(),
        "replacing the key must not widen who can read it"
    );
}

#[tokio::test]
async fn an_empty_key_is_refused_before_the_provider_probe() {
    for key in ["", "   "] {
        let rig = rig(TestHooks {
            // Panics on any provider I/O, so reaching the terminal event below
            // proves no request carrying the key was made.
            transport: Some(Arc::new(NoOutbound)),
            ..TestHooks::default()
        });
        bind_desktop(&rig).await;
        // The Google API-key row keeps a real probe; an unvalidated row would reach
        // the store instead of the network and prove nothing about the probe.
        let started = start_key(&rig).await;
        assert_eq!(started["mode"], "key");
        let mut watch = watch_waiting(&rig, id(&started), 53).await;
        assert_eq!(
            call(
                &rig,
                "login.complete",
                json!({"session": id(&started), "key": key})
            )
            .await,
            json!({})
        );
        watch_event(&mut watch, 53, failure("key_rejected")).await;
        watch_end(&mut watch, 53).await;
    }
}

#[tokio::test]
async fn key_check_failures_and_warnings_are_closed_and_never_echo_diagnostics() {
    let mut device = DeviceRig::new().await;
    let before = audit_count(&device.rig);
    let refused_account = "inert-login-invalid-account-sentinel";
    let refused = call(
        &device.rig,
        "login.start",
        json!({"provider":"cloudflare-workers-ai","replace":false,"account_id":refused_account}),
    )
    .await;
    error(&refused, "invalid_params", "permanent");
    assert!(!refused.to_string().contains(refused_account));
    assert_eq!(device.count.load(Ordering::SeqCst), 0);
    let params = json!({"provider":"openai", "id":"apikey:openai", "replace":false});
    let start = call(&device.rig, "login.start", params.clone()).await;
    let session = id(&start);
    let mut watch = watch_waiting(&device.rig, session, 50).await;
    error(
        &call(
            &device.rig,
            "login.complete",
            json!({"session":session,"callback": CODE,"key":KEY}),
        )
        .await,
        "invalid_params",
        "permanent",
    );
    assert_eq!(complete_key(&device.rig, &start).await, json!({}));
    respond(
        device
            .next_outbound("key probe rejects an invalid key")
            .await,
        401,
        json!({"error": {"code": "invalid_api_key", "message": KEY}}),
    );
    watch_event(&mut watch, 50, failure("key_rejected")).await;
    watch_end(&mut watch, 50).await;
    assert_eq!(audit_count(&device.rig), before);
    assert!(matches!(
        device.rig.store.meta("apikey:openai"),
        Err(StoreOpError::NotFound)
    ));

    // OpenAI answers this for a good key that may not list models.
    let limited = json!({"provider":"openai", "id":"apikey:openai:limited", "replace":false});
    let start = call(&device.rig, "login.start", limited).await;
    let mut watch = watch_waiting(&device.rig, id(&start), 52).await;
    assert_eq!(complete_key(&device.rig, &start).await, json!({}));
    respond(
        device.next_outbound("key probe lacks a permission").await,
        403,
        json!({"error": {"code": null, "message": "Missing scopes: api.model.read"}}),
    );
    watch_event(
        &mut watch,
        52,
        json!({
            "event": "done", "id": "apikey:openai:limited", "identity": {},
            "notes": ["key_check_incomplete"],
        }),
    )
    .await;
    watch_end(&mut watch, 52).await;

    let diagnostic = "inert-login-warning-sentinel";
    let rig = rig(TestHooks {
        transport: Some(Arc::new(Warning(diagnostic.into()))),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let start = call(&rig, "login.start", params).await;
    let mut watch = watch_waiting(&rig, id(&start), 51).await;
    assert_eq!(complete_key(&rig, &start).await, json!({}));
    let frame = next_reply(&mut watch, "key warning result").await;
    assert_eq!(frame.header.ty, FrameType::StreamData);
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(value["event"], "done");
    assert_eq!(value["notes"][0], "key_check_incomplete");
    assert!(!value.to_string().contains(diagnostic));
    assert!(!value.to_string().contains(KEY));
    watch_end(&mut watch, 51).await;
    let record = rig.store.get("apikey:openai").unwrap();
    assert!(record.payload.expose() == KEY.as_bytes());
    assert!(!format!("{record:?}").contains(KEY));
    assert!(!format!("{:?}", ValidationOutcome::Warning(diagnostic.into())).contains(diagnostic));
    assert!(!format!("{:?}", ValidationOutcome::Invalid(KEY.into())).contains(KEY));
}

#[tokio::test]
async fn browser_plan_failure_produces_a_fixed_note_without_echoing_secrets() {
    let (send, mut requests) = mpsc::unbounded_channel();
    let rig = rig(TestHooks {
        fail_listener: true,
        transport: Some(Arc::new(Provider {
            count: Arc::new(AtomicUsize::new(0)),
            requests: send,
        })),
        ..TestHooks::default()
    });
    bind_desktop(&rig).await;
    let start = call(
        &rig,
        "login.start",
        json!({"provider":"anthropic","replace":false}),
    )
    .await;
    assert_eq!(start["mode"], "paste");
    let session = id(&start);
    let verifier = {
        let registry = rig.routes.3.registry();
        let Phase::Live(live) = &registry.entries[session].phase else {
            panic!("expected a live browser session")
        };
        let Some(InputMode::Browser(browser)) = &live.input else {
            panic!("expected browser input")
        };
        browser.verifier.clone()
    };
    assert!(!start.to_string().contains(verifier.expose()));
    assert!(!format!("{verifier:?}").contains(verifier.expose()));
    let mut watch = watch_waiting(&rig, session, 53).await;
    let result = call(
        &rig,
        "login.complete",
        json!({"session":session,"callback":format!("{CODE}#{}",browser_state(&start))}),
    )
    .await;
    assert_eq!(result, json!({}));
    let exchange = wait_for_event("Anthropic code exchange", requests.recv())
        .await
        .unwrap();
    let mut tokens = browser_tokens();
    tokens["expires_in"] = json!(17);
    respond(exchange, 200, tokens);
    let probe = wait_for_event("Anthropic plan lookup", requests.recv())
        .await
        .unwrap();
    respond(probe, 503, json!({"error":ACCESS}));
    let terminal = next_reply(&mut watch, "Anthropic terminal event").await;
    let json: Value = serde_json::from_slice(&terminal.body).unwrap();
    assert_eq!(terminal.header.ty, FrameType::StreamData);
    assert_eq!(json["event"], "done");
    // The catalog can supply routing ids independently of plan detection.
    assert_eq!(json["notes"][0], "plan_unavailable");
    for secret in [ACCESS, REFRESH, CODE, verifier.expose()] {
        assert!(!json.to_string().contains(secret));
    }
    watch_end(&mut watch, 53).await;
    let record = rig.store.get("oauth:anthropic").unwrap();
    for secret in [ACCESS, REFRESH] {
        assert!(!format!("{record:?}").contains(secret));
    }
}

struct Replay(Mutex<VecDeque<Value>>);

impl Replay {
    fn reply(&self, method: &str, url: &str) -> HttpResponse {
        let next = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected fixture request");
        assert!(
            next["method"] == method && next["url"] == url,
            "unexpected fixture endpoint"
        );
        HttpResponse {
            status: next["status"].as_u64().unwrap().try_into().unwrap(),
            body: serde_json::to_vec(&next["body"]).unwrap(),
        }
    }
}

#[async_trait::async_trait]
impl HttpTransport for Replay {
    async fn get(&self, url: &str, _: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        Ok(self.reply("GET", url))
    }

    async fn post(
        &self,
        url: &str,
        _: &[(&str, &str)],
        _: &str,
        _: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        Ok(self.reply("POST", url))
    }
}

async fn replay_login(inputs: &oracle::Inputs, case: &oracle::Case, mode: &str) -> Value {
    let vault = oracle::Vault::new(&format!("daemon-{}-{mode}", case.name), inputs);
    let db = vault.data_dir().join("store.db");
    let store = Arc::new(EncryptedStore::open(vault.sqlite(), vault.master_key).unwrap());
    let transport = Arc::new(Replay(Mutex::new(case.replies.clone().into())));
    let (clock, mut sleeps) = Clock::at(inputs.wall_ms);
    let browser_wire = case.browser.as_ref().map(|browser| {
        let mut wire = *login_provider(&case.provider).unwrap();
        // Replay the same login via a code-display wire without changing its provider,
        // tokens, or record inputs. The oracle's CLI wire is a loopback fixture.
        if mode == "paste" {
            wire.code_redirect_uri = Some(wire.redirect_uri);
            wire.code_paste_prompt = Some("Paste the displayed fixture code");
        }
        assert!(browser.wire.is_object());
        wire
    });
    let rig = with_hooks(
        Rig::from_store(store, db, vault.root, vec![]),
        TestHooks {
            clock: Some(clock.clone()),
            transport: Some(transport.clone()),
            fail_listener: mode == "paste",
            browser_wire,
            ..TestHooks::default()
        },
    );
    bind_desktop(&rig).await;
    let started = call(&rig, "login.start", json!({
        "provider":case.provider,"id":case.id,"replace":false,"device":case.device,"account_id":case.account_id,
    })).await;
    assert_eq!(started["mode"], mode, "invalid start for {}", case.name);
    let session = id(&started);
    let mut watch = watch_waiting(&rig, session, 52).await;
    match (mode, &case.browser, &case.key) {
        ("loopback", Some(browser), _) => {
            let port = browser_port(&rig, session);
            let wire = browser_wire.unwrap();
            let path = login_shared::redirect_path(wire.redirect_uri);
            let query = format!("code={}&state={}", browser.code, browser_state(&started));
            assert!(browser_callback(port, path, &query)
                .await
                .starts_with("HTTP/1.1 200"));
        }
        ("paste", Some(browser), _) => {
            let callback = format!("{}#{}", browser.code, browser_state(&started));
            assert_eq!(
                call(
                    &rig,
                    "login.complete",
                    json!({"session":session,"callback":callback})
                )
                .await,
                json!({})
            );
        }
        ("key", _, Some(key)) => {
            assert_eq!(
                call(&rig, "login.complete", json!({"session":session,"key":key})).await,
                json!({})
            );
        }
        ("device", None, None) => {
            let delay = wait_for_event("fixture device poll sleep", sleeps.recv())
                .await
                .unwrap();
            clock.step(delay);
        }
        _ => panic!("the login fixture does not match its mode"),
    }
    let terminal = next_reply(&mut watch, "oracle terminal login event").await;
    let event: Value = serde_json::from_slice(&terminal.body).unwrap();
    assert_eq!(
        (terminal.header.ty, terminal.header.corr),
        (FrameType::StreamData, 52)
    );
    assert_eq!(
        event["event"], "done",
        "the {} {mode} fixture failed",
        case.name
    );
    assert_eq!(event["id"], case.id);
    assert!(event["notes"].is_array());
    let record = rig.store.get(&case.id).unwrap();
    assert_eq!(event["identity"], json!(record.identity));
    let notes = event["notes"].as_array().unwrap();
    if case.provider == KEY_PROVIDER {
        assert_eq!(notes, &[json!("key_unvalidated")]);
    }
    assert_eq!(
        notes.contains(&json!("no_provider_ids")),
        rig.store.provider_ids(&case.id).unwrap().is_empty(),
        "{}",
        case.name
    );
    watch_end(&mut watch, 52).await;
    assert!(transport.0.lock().unwrap().is_empty());
    oracle::snapshot(&rig.store, &case.id)
}

#[tokio::test]
async fn daemon_login_modes_reproduce_the_legacy_cli_oracle() {
    let inputs: oracle::Inputs = serde_json::from_str(oracle::INPUTS).unwrap();
    let mut expected: Value = serde_json::from_str(oracle::EXPECTED).unwrap();
    for case in &inputs.cases {
        let modes: &[&str] = if case.browser.is_some() {
            &["loopback", "paste"]
        } else if case.key.is_some() {
            &["key"]
        } else {
            &["device"]
        };
        let projection = &mut expected[&case.name];
        for row in projection["audit"].as_array_mut().unwrap() {
            assert_eq!(row["actor"], "offline-cli");
            row["actor"] = json!("operator_app:alfonso-desktop");
        }
        for mode in modes {
            let actual = replay_login(&inputs, case, mode).await;
            for field in ["record", "metadata", "audit"] {
                assert!(
                    actual[field] == projection[field],
                    "{} {mode}: {field} differs from the legacy CLI",
                    case.name
                );
            }
        }
    }
}

#[tokio::test]
async fn daemon_and_cli_relative_device_expiry_use_the_fixture_wall_clock() {
    let inputs: oracle::Inputs = serde_json::from_str(oracle::INPUTS).unwrap();
    let mut case = inputs
        .cases
        .iter()
        .find(|case| case.name == "device_oauth")
        .unwrap()
        .clone();
    case.replies.last_mut().unwrap()["body"]["expires_in"] = json!(17);
    let projection = replay_login(&inputs, &case, "device").await;
    let expiry = json!(inputs.wall_ms + 17_000);
    // The isolated CLI replay pins these same two fields on the same input and clock.
    assert_eq!(projection["record"]["expires_at_ms"], expiry);
    assert_eq!(projection["record"]["oauth"]["expires_at_ms"], expiry);
}
