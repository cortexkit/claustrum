use std::fs;
use std::path::Path;

use serde_json::Map;

use super::*;
use crate::operator_op_tests::desktop_samples::{
    capture_operator, capture_operator_remove, sample,
};

#[path = "vault_safety_samples.rs"]
mod vault_safety_samples;

#[path = "connect_media_samples.rs"]
mod connect_media_samples;

#[path = "labelled_key_samples.rs"]
mod labelled_key_samples;

#[path = "connect_label_samples.rs"]
mod connect_label_samples;

#[path = "desktop_mcp_signin_samples.rs"]
mod mcp_signin_samples;

const KEY: &str = "fixture-private-api-key";
const CODE: &str = "fixture-private-oauth-code";
const KEY_ID: &str = "apikey:openai";
const BROWSER_ID: &str = "chatgpt:openai";
const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

fn sample_hooks() -> TestHooks {
    let counter = AtomicUsize::new(0);
    TestHooks {
        entropy: Some(Arc::new(move || {
            let draw = counter.fetch_add(1, Ordering::Relaxed);
            Some([u8::try_from(draw).unwrap(); 16])
        })),
        transport: Some(Arc::new(NoOutbound)),
        ..TestHooks::default()
    }
}

fn browser_wire(with_paste: bool) -> LoginProvider {
    LoginProvider {
        authorize_url: "urn:fixture:oauth-authorize",
        token_url: "urn:fixture:oauth-token",
        client_id: "fixture-public-client",
        scopes: &["fixture.profile"],
        extra_authorize_params: &[],
        code_redirect_uri: with_paste.then_some("urn:fixture:show-code"),
        code_paste_prompt: with_paste.then_some("Paste the fixture code."),
        ..*login_provider("openai").unwrap()
    }
}

fn pin_browser_url(captured: &mut Value) {
    let value = &mut captured["body"]["result"]["url"];
    let mut url = reqwest::Url::parse(value.as_str().unwrap()).unwrap();
    assert_eq!(url.scheme(), "urn");
    let mut pairs: Vec<_> = url.query_pairs().into_owned().collect();
    // The test hooks control session ids, not browser OAuth randomness. Keep the
    // emitted query keys and replace only their volatile public values.
    for (name, replacement) in [
        ("state", "00000000000000000000000000000000"),
        (
            "code_challenge",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
    ] {
        let (_, value) = pairs.iter_mut().find(|(key, _)| key == name).unwrap();
        assert!(!value.is_empty());
        *value = replacement.into();
    }
    if let Some((_, nonce)) = pairs.iter_mut().find(|(key, _)| key == "nonce") {
        assert!(!nonce.is_empty());
        *nonce = "11111111111111111111111111111111".into();
    }
    url.query_pairs_mut().clear().extend_pairs(pairs);
    *value = json!(url.as_str());
}

fn record_refusal(refusals: &mut Map<String, Value>, code: &str, frame: Frame) {
    assert_eq!(frame.header.ty, FrameType::Response);
    let captured = sample(&frame);
    assert_eq!(captured["body"]["result"]["error"]["code"], code);
    assert!(refusals.insert(code.into(), captured).is_none());
}

fn start_key_params() -> Value {
    json!({"provider":"openai", "id":KEY_ID, "replace":false})
}

fn start_browser_params(replace: bool) -> Value {
    json!({"provider":"openai", "replace":replace})
}

fn start_device_params() -> Value {
    json!({"provider":"xai", "device":true, "replace":false})
}

async fn capture_starts() -> Map<String, Value> {
    let mut starts = Map::new();
    for (mode, fail_listener) in [("loopback", false), ("paste", true)] {
        let rig = rig(TestHooks {
            fail_listener,
            browser_wire: Some(browser_wire(fail_listener)),
            ..sample_hooks()
        });
        bind_desktop(&rig).await;
        let frame = raw_reply(&rig, "login.start", start_browser_params(false)).await;
        let mut captured = sample(&frame);
        assert_eq!(captured["body"]["result"]["mode"], mode);
        pin_browser_url(&mut captured);
        starts.insert(mode.into(), captured);
        goodbye(&rig).await;
    }

    let mut device = DeviceRig::with_hooks(sample_hooks()).await;
    let captured = sample(&raw_reply(&device.rig, "login.start", start_key_params()).await);
    assert_eq!(captured["body"]["result"]["mode"], "key");
    starts.insert("key".into(), captured);
    for (name, complete) in [
        ("device", None),
        (
            "device_with_url_complete",
            Some("urn:fixture:verification:TEST-LOGIN"),
        ),
    ] {
        let mut authorization = auth(900);
        if let Some(url) = complete {
            authorization["verification_uri_complete"] = json!(url);
        }
        let mut replies = request(&device.rig, 1, "login.start", start_device_params()).await;
        respond(
            device.next_outbound("device authorization").await,
            200,
            authorization,
        );
        let captured = sample(&next_reply(&mut replies, "device start reply").await);
        let result = &captured["body"]["result"];
        assert_eq!(result["mode"], "device");
        assert_eq!(
            result.get("url_complete").map(|v| v.as_str().unwrap()),
            complete
        );
        starts.insert(name.into(), captured);
    }
    goodbye(&device.rig).await;
    starts
}

fn seed_record(rig: &Rig, credential_id: &str) {
    rig.store
        .create(
            credential_id,
            &VaultRecord::new_static(
                CredentialKind::ApiKey,
                "fixture",
                b"fixture-original".to_vec(),
                None,
            ),
        )
        .unwrap();
}

async fn capture_login_refusals() -> Map<String, Value> {
    let mut refusals = Map::new();
    let unstamped = rig(sample_hooks());
    unstamped.bind(EPOCH, Principal::Direct, None, None).await;
    for (method, params) in [
        ("login.start", start_key_params()),
        ("login.complete", json!({"session":"inert","key":"inert"})),
        ("login.cancel", json!({"session":"inert"})),
        ("login.watch", json!({"session":"inert"})),
    ] {
        let frame = raw_reply(&unstamped, method, params).await;
        assert_operator_carrier_required(frame.header.ty, &frame.body, method);
        assert!(refusals
            .insert(format!("{method}.unstamped"), sample(&frame))
            .is_none());
    }
    let rig = rig(TestHooks {
        fail_listener: true,
        ..sample_hooks()
    });
    bind_desktop(&rig).await;
    seed_record(&rig, KEY_ID);
    for (code, params) in [
        ("invalid_params", json!({"provider":"openai"})),
        (
            "login_provider_unknown",
            json!({"provider":"fixture-unknown", "replace":false}),
        ),
        (
            "login_provider_unsupported",
            json!({"provider":"cursor", "replace":false}),
        ),
        ("exists", start_key_params()),
        ("login_port_busy", start_browser_params(false)),
    ] {
        record_refusal(
            &mut refusals,
            code,
            raw_reply(&rig, "login.start", params).await,
        );
    }
    record_refusal(
        &mut refusals,
        "login_session_unknown",
        raw_reply(
            &rig,
            "login.watch",
            json!({"session":"ffffffffffffffffffffffffffffffff"}),
        )
        .await,
    );
    let mut key_params = start_key_params();
    key_params["replace"] = json!(true);
    for _ in 0..4 {
        assert_eq!(
            call(&rig, "login.start", key_params.clone()).await["mode"],
            "key"
        );
    }
    record_refusal(
        &mut refusals,
        "login_session_limit",
        raw_reply(&rig, "login.start", key_params).await,
    );
    goodbye(&rig).await;

    let mut device = DeviceRig::with_hooks(sample_hooks()).await;
    let mut start = request(&device.rig, 1, "login.start", start_device_params()).await;
    respond(
        device.next_outbound("device authorization").await,
        503,
        json!({"error":KEY}),
    );
    record_refusal(
        &mut refusals,
        "provider_error",
        next_reply(&mut start, "device refusal").await,
    );

    let no_entropy = with_hooks(
        Rig::new(vec![]),
        TestHooks {
            entropy: Some(Arc::new(|| None)),
            ..sample_hooks()
        },
    );
    bind_desktop(&no_entropy).await;
    record_refusal(
        &mut refusals,
        "login_start_failed",
        raw_reply(&no_entropy, "login.start", start_key_params()).await,
    );
    refusals
}

struct CapturedWatch {
    receiver: mpsc::Receiver<Frame>,
    frames: Vec<Value>,
}

impl CapturedWatch {
    const CORR: u64 = 2;

    async fn start(rig: &Rig, session: &str) -> Self {
        let mut receiver =
            request(rig, Self::CORR, "login.watch", json!({"session":session})).await;
        let waiting = Self::read(&mut receiver, FrameType::StreamData).await;
        assert_eq!(waiting["body"], json!({"event":"waiting"}));
        Self {
            receiver,
            frames: vec![waiting],
        }
    }

    async fn read(receiver: &mut mpsc::Receiver<Frame>, kind: FrameType) -> Value {
        let frame = next_reply(receiver, "login watch sample frame").await;
        assert_eq!(
            (frame.header.ty, frame.header.corr, frame.header.epoch),
            (kind, Self::CORR, EPOCH)
        );
        sample(&frame)
    }

    async fn finish(mut self, event: Value) -> Value {
        let terminal = Self::read(&mut self.receiver, FrameType::StreamData).await;
        assert_eq!(terminal["body"], event);
        self.frames.push(terminal);
        self.frames
            .push(Self::read(&mut self.receiver, FrameType::StreamEnd).await);
        expect_closed(&mut self.receiver, "watch sender to close after StreamEnd").await;
        json!(self.frames)
    }
}

async fn capture_key_watches(watches: &mut Map<String, Value>) -> Value {
    let mut device = DeviceRig::with_hooks(sample_hooks()).await;
    let start = call(&device.rig, "login.start", start_key_params()).await;
    let session = id(&start);
    let watch = CapturedWatch::start(&device.rig, session).await;
    let cancel = raw_reply(&device.rig, "login.cancel", json!({"session":session})).await;
    let cancel = sample(&cancel);
    assert_eq!(cancel, json!({"frame":"Response", "body":{"result":{}}}));
    watches.insert("cancelled".into(), watch.finish(failure("cancelled")).await);

    let start = call(&device.rig, "login.start", start_key_params()).await;
    let watch = CapturedWatch::start(&device.rig, id(&start)).await;
    device.clock.step(Duration::from_secs(301));
    watches.insert("expired".into(), watch.finish(failure("expired")).await);

    let start = call(&device.rig, "login.start", start_key_params()).await;
    let watch = CapturedWatch::start(&device.rig, id(&start)).await;
    let complete = raw_reply(
        &device.rig,
        "login.complete",
        json!({"session":id(&start),"key":KEY}),
    )
    .await;
    assert_eq!(frame_result(complete), json!({}));
    respond(
        device
            .next_outbound("key probe rejects the fixture key")
            .await,
        401,
        json!({"error":{"code":"invalid_api_key"}}),
    );
    watches.insert(
        "key_rejected".into(),
        watch.finish(failure("key_rejected")).await,
    );

    let start = call(
        &device.rig,
        "login.start",
        json!({"provider":"cloudflare-workers-ai","replace":false,"account_id":ACCOUNT}),
    )
    .await;
    let watch = CapturedWatch::start(&device.rig, id(&start)).await;
    assert_eq!(
        call(
            &device.rig,
            "login.complete",
            json!({"session":id(&start),"key":KEY})
        )
        .await,
        json!({})
    );
    respond(
        device.next_outbound("key probe produces a warning").await,
        503,
        json!({"error":KEY}),
    );
    watches.insert(
        "done_with_notes".into(),
        watch
            .finish(json!({
                "event":"done", "id":"apikey:cloudflare-workers-ai",
                "identity":{"account_id":ACCOUNT}, "notes":["key_check_incomplete"],
            }))
            .await,
    );
    cancel
}

async fn capture_browser_watches(
    watches: &mut Map<String, Value>,
    refusals: &mut Map<String, Value>,
) -> Value {
    let mut complete_sample = None;
    for (name, terminal) in [
        ("done_without_notes", done()),
        ("provider_denied", failure("provider_denied")),
        ("callback_invalid", failure("callback_invalid")),
        ("provider_error", failure("provider_error")),
        ("exists", failure("exists")),
        ("kind_mismatch", failure("kind_mismatch")),
        ("store_error", failure("store_error")),
    ] {
        let mut device = DeviceRig::with_hooks(TestHooks {
            browser_wire: Some(browser_wire(false)),
            ..sample_hooks()
        })
        .await;
        if name == "kind_mismatch" {
            seed_record(&device.rig, BROWSER_ID);
        }
        let start = call(
            &device.rig,
            "login.start",
            start_browser_params(name == "kind_mismatch"),
        )
        .await;
        let session = id(&start);
        let watch = CapturedWatch::start(&device.rig, session).await;
        if name == "done_without_notes" {
            record_refusal(
                refusals,
                "callback_invalid",
                raw_reply(
                    &device.rig,
                    "login.complete",
                    json!({"session":session,"callback":"not-a-callback"}),
                )
                .await,
            );
        }
        if name == "exists" {
            seed_record(&device.rig, BROWSER_ID);
        }
        if name == "store_error" {
            device.rig.db().execute_batch(
                "CREATE TRIGGER refuse_deposit BEFORE INSERT ON credentials BEGIN SELECT RAISE(FAIL, 'fixture-store-diagnostic'); END;",
            ).unwrap();
        }
        let state = browser_state(&start);
        let callback = if name == "provider_denied" {
            format!("error=access_denied&state={state}")
        } else {
            format!("{CODE}#{state}")
        };
        let complete = sample(
            &raw_reply(
                &device.rig,
                "login.complete",
                json!({"session":session,"callback":callback}),
            )
            .await,
        );
        assert_eq!(complete, json!({"frame":"Response", "body":{"result":{}}}));
        if name != "provider_denied" {
            let outbound = device.next_outbound("OAuth token exchange").await;
            if name == "done_without_notes" {
                record_refusal(
                    refusals,
                    "login_session_closed",
                    raw_reply(
                        &device.rig,
                        "login.complete",
                        json!({"session":session,"callback":callback}),
                    )
                    .await,
                );
                complete_sample = Some(complete);
            }
            let (status, body) = match name {
                "callback_invalid" => (
                    401,
                    json!({"error":"invalid_grant", "error_description":CODE}),
                ),
                "provider_error" => (503, json!({"error_description":CODE})),
                _ => (
                    200,
                    json!({"access_token":"fixture-private-access", "refresh_token":"fixture-private-refresh"}),
                ),
            };
            respond(outbound, status, body);
        }
        watches.insert(name.into(), watch.finish(terminal).await);
    }
    complete_sample.unwrap()
}

#[test]
fn desktop_vault_actions_samples_are_producer_generated_and_pinned() {
    crate::test_support::run_recording(record_desktop_vault_actions_samples);
}

async fn record_desktop_vault_actions_samples() {
    let operator = capture_operator().await;
    let starts = capture_starts().await;
    let mut refusals = capture_login_refusals().await;
    let mut watches = Map::new();
    let cancel = capture_key_watches(&mut watches).await;
    let complete = capture_browser_watches(&mut watches, &mut refusals).await;
    let corpus = json!({
        "v":"ck-desktop-vault-actions-samples/v1",
        "operator.op":operator,
        "login.start":starts,
        "login.complete":complete,
        "login.cancel":cancel,
        "login.watch":watches,
        "login_refusals":refusals,
    });
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    for unseen in [
        KEY,
        CODE,
        "inert-private",
        "fixture-private-access",
        "fixture-private-refresh",
        "fixture-store-diagnostic",
    ] {
        assert!(
            !bytes.contains(unseen),
            "sample unexpectedly contains private input or diagnostics"
        );
    }
    let mut keys = super::key_samples::capture().await;
    crate::connectors::project_historical_inventory(
        &mut keys["apikey.create"]["inventory"]["body"]["result"],
    );
    let keys = serde_json::to_string_pretty(&keys).unwrap() + "\n";
    pin_samples(
        "desktop-vault-actions-v1",
        &[
            ("desktop-vault-actions.json", bytes.as_bytes()),
            ("desktop-key-create.json", keys.as_bytes()),
        ],
    );
}

#[tokio::test]
async fn desktop_vault_removal_samples_are_producer_generated_and_pinned() {
    let corpus = json!({
        "v":"ck-desktop-vault-actions-samples/v2",
        "operator.op":{"admin.remove":capture_operator_remove().await},
    });
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    pin_samples(
        "desktop-vault-actions-v2",
        &[("desktop-vault-removal.json", bytes.as_bytes())],
    );
}

pub(super) fn pin_samples(version: &str, files: &[(&str, &[u8])]) {
    let relative = Path::new("tests/fixtures").join(version);
    pin_sample_directory(&relative, files);
}

fn pin_sample_directory(relative: &Path, files: &[(&str, &[u8])]) {
    let directory = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join(relative);
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    if emit {
        fs::create_dir_all(&directory).unwrap();
    }
    let mut sums = String::new();
    for (filename, bytes) in files {
        let digest: String = ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        sums.push_str(&format!("{digest}  {filename}\n"));
        let path = directory.join(filename);
        let current = fs::read(&path).unwrap_or_default();
        if emit && current != *bytes {
            fs::write(path, bytes).unwrap();
        } else {
            assert!(
                current == *bytes,
                "desktop sample {} changed",
                path.display()
            );
        }
    }
    if emit {
        fs::write(directory.join("SHA256SUMS"), &sums).unwrap();
    } else {
        assert_eq!(
            fs::read_to_string(directory.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
    print!("{sums}");
}
