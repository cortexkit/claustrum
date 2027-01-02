use super::*;
use crate::{
    operator_confirmation::{confirmed, refused, StandIn},
    Egress, RouteEpochs, OP_ACCOUNT_TOKEN,
};
use std::{collections::VecDeque, time::Duration};
use subc_protocol::{error_codes, Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
use tokio::sync::mpsc;

const ENABLE: &str = credentials_core::store::BACKUP_ENABLE_AUDIENCE;
const READ: &str = credentials_core::store::BACKUP_READ_AUDIENCE;
const BACKUP: &str = credentials_core::store::BACKUP_AUDIENCE;
const PROFILE: &str = "cortexkit-account";
const CHANNEL: u16 = 171;
const EPOCH: u32 = 1;
const ADDRESS: &str = "owner@example.com";
const WITH_NAME: &str = "Turn on backup of Test Mac for your CortexKit account owner@example.com.";
const WITHOUT_NAME: &str = "Turn on backup of Test Mac for your CortexKit account.";
const AUDIT: &str = "account.backup_enable_token";

fn sealed(audience: &str, nonce: u8) -> String {
    let payload = json!({"purpose":"worker_token","account":ACCOUNT,"key_id":KEY,"aud":audience,"nonce":nonce});
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode([7; 32])
    )
}

fn token(audience: &str, life: i64, nonce: u8) -> String {
    let iat = 1_800_000_000;
    let payload = json!({"iat":iat,"exp":iat+life,"account":ACCOUNT,"device":KEY,"aud":audience,"nonce":nonce});
    format!("e30.{}.test", URL_SAFE_NO_PAD.encode(payload.to_string()))
}

#[derive(Debug, PartialEq)]
enum Call {
    Challenge(&'static str),
    Redeem(&'static str, u8),
    Profile,
}

struct Step(Call, u16, Value);

fn ask(audience: &'static str, nonce: u8) -> Step {
    // The challenge's extra member must never supply the displayed name.
    Step(
        Call::Challenge(audience),
        200,
        json!({"challenge":sealed(audience, nonce),"account_name":"not-the-name@example.com"}),
    )
}

fn redeem(audience: &'static str, life: i64, nonce: u8) -> Step {
    Step(
        Call::Redeem(audience, nonce),
        200,
        json!({"jwt":token(audience, life, nonce)}),
    )
}

fn profile_reply(label: &str) -> Value {
    json!({"account_id":ACCOUNT,"created_at_ms":1,"methods":[{"kind":"github","label":label}]})
}

fn through_prompt(name: Option<&str>) -> Vec<Step> {
    let mut steps = vec![ask(ENABLE, 1), ask(PROFILE, 1), redeem(PROFILE, 900, 1)];
    steps.push(match name {
        Some(label) => Step(Call::Profile, 200, profile_reply(label)),
        None => Step(Call::Profile, 500, Value::Null),
    });
    steps
}

struct BackupHttp {
    steps: StdMutex<VecDeque<Step>>,
    challenge_delay: Duration,
    get_delay: Duration,
}

impl BackupHttp {
    fn new(steps: Vec<Step>) -> Self {
        Self {
            steps: StdMutex::new(steps.into()),
            challenge_delay: Duration::ZERO,
            get_delay: Duration::ZERO,
        }
    }
}

#[async_trait::async_trait]
impl HttpTransport for BackupHttp {
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        mime: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        assert!(headers.is_empty());
        assert_eq!(mime, "application/json");
        let body: Value = serde_json::from_slice(&body).unwrap();
        let Step(call, status, response) = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected POST");
        match call {
            Call::Challenge(audience) => {
                assert!(url.ends_with("/v1/machine/token/challenge"));
                assert_eq!(body, json!({"key_id":KEY,"aud":audience}));
                if audience == PROFILE && !self.challenge_delay.is_zero() {
                    tokio::time::sleep(self.challenge_delay).await;
                }
            }
            Call::Redeem(audience, nonce) => {
                assert!(url.ends_with("/v1/machine/token"));
                assert_eq!(body["key_id"], KEY);
                assert_eq!(body["aud"], audience);
                assert_eq!(body["challenge"], sealed(audience, nonce));
                assert_eq!(body["sig_hex"].as_str().unwrap().len(), 128);
            }
            Call::Profile => panic!("expected a GET, not a POST"),
        }
        tokio::task::yield_now().await;
        reply(status, response)
    }

    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        assert!(url.ends_with("/v1/machine/account"));
        assert_eq!(
            headers,
            &[(
                "Authorization",
                format!("Bearer {}", token(PROFILE, 900, 1)).as_str()
            )]
        );
        let Step(call, status, response) = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected GET");
        assert_eq!(call, Call::Profile);
        if !self.get_delay.is_zero() {
            tokio::time::sleep(self.get_delay).await;
        }
        reply(status, response)
    }
}

struct BackupRig {
    rig: Rig,
    http: Arc<BackupHttp>,
    routes: Arc<RouteEpochs>,
    egress: Egress,
    replies: mpsc::Receiver<Frame>,
    _control: mpsc::Receiver<Frame>,
}

/// The next prompt, or a failure instead of a test that waits forever.
async fn prompt<T>(open: &mut mpsc::UnboundedReceiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), open.recv())
        .await
        .expect("no prompt was shown")
        .unwrap()
}

fn request(audience: &str) -> Value {
    json!({"method":OP_ACCOUNT_TOKEN,"params":{"audience":audience}})
}

impl BackupRig {
    fn new(steps: Vec<Step>) -> Self {
        let mut rig = Rig::new(Vec::new());
        let http = Arc::new(BackupHttp::new(steps));
        Arc::get_mut(&mut rig.surface)
            .unwrap()
            .account_tokens
            .transport = Some(http.clone());
        let routes = Arc::new(RouteEpochs::default());
        routes.install(CHANNEL, EPOCH);
        let (control, _control) = mpsc::channel(8);
        let (route, replies) = mpsc::channel(8);
        let subject = Self {
            rig,
            http,
            routes,
            egress: Egress { control, route },
            replies,
            _control,
        };
        subject.bind("engram");
        subject
    }

    fn bind(&self, module_id: &str) {
        self.rig.admin.record_bind(
            CHANNEL,
            Principal::Reserved {
                module_id: module_id.into(),
            },
        );
    }

    fn grant(&self, audience: &str) {
        self.rig
            .store
            .create_read_grant_audited(
                "reserved",
                "engram",
                SelectorKind::Audience,
                audience,
                GrantOperation::AccountToken,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.rig.root.join("store.db")).unwrap()
    }

    fn plant_grant(&self, audience: &str) {
        self.db().execute(
            "INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms)
             VALUES ('reserved','ckbus','audience',?1,'account_token',1)", [audience],
        ).unwrap();
    }

    fn queued(&self) -> usize {
        self.http.steps.lock().unwrap().len()
    }

    fn audit_rows(&self) -> Vec<(String, String, Option<String>)> {
        self.db()
            .prepare(
                "SELECT actor,credential_id,payload_hash FROM audit_log WHERE op=?1 ORDER BY seq",
            )
            .unwrap()
            .query_map([AUDIT], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    async fn frame(&self, kind: FrameType, corr: u64, body: Vec<u8>) {
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            kind,
            Flags::new(false, Priority::Interactive, false),
            CHANNEL,
            EPOCH,
            corr,
            body,
        )
        .unwrap();
        assert!(crate::handle_frame(
            frame,
            &self.egress,
            &self.rig.surface,
            &self.rig.admin,
            &self.routes
        )
        .await
        .unwrap());
    }

    async fn send(&self, request: &Value, corr: u64) -> String {
        let bytes = serde_json::to_string(request).unwrap();
        self.frame(FrameType::Request, corr, bytes.as_bytes().to_vec())
            .await;
        bytes
    }

    async fn reply(&mut self, corr: u64) -> Frame {
        let response = tokio::time::timeout(Duration::from_secs(5), self.replies.recv())
            .await
            .expect("route reply")
            .unwrap();
        assert_eq!(response.header.corr, corr);
        response
    }

    async fn record(
        &mut self,
        stand: Option<&StandIn>,
        name: &str,
        audience: &str,
        code: Option<&str>,
        summary: Option<&str>,
    ) -> Value {
        let sent = stand.map_or(0, |stand| stand.requests.lock().unwrap().len());
        let request = self.send(&request(audience), 2).await;
        let response = self.reply(2).await;
        assert_eq!(response.header.ty, FrameType::Response);
        let body = String::from_utf8(response.body).unwrap();
        let parsed: Value = serde_json::from_str(&body).unwrap();
        if let Some(code) = code {
            assert_eq!(parsed["result"]["error"]["code"], code);
        } else {
            assert_eq!(parsed["result"]["audience"], audience);
        }
        let prompts = stand.map_or_else(Vec::new, |stand| {
            stand.requests.lock().unwrap()[sent..]
                .iter()
                .map(|request| request.summary.clone())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            prompts.iter().map(String::as_str).collect::<Vec<_>>(),
            summary.into_iter().collect::<Vec<_>>()
        );
        assert!(prompts
            .iter()
            .all(|prompt| !prompt.to_lowercase().contains("this computer")));
        assert_eq!(self.queued(), 0);
        json!({"name":name,"request_utf8":request,"reply_utf8":body,"prompt_count":prompts.len(),"prompts":prompts})
    }
}

/// Turning backup on needs the person's answer to a prompt. The ordinary token path shows
/// none, so it refuses that service even to the module that holds the grant for it.
#[tokio::test]
async fn the_ordinary_token_path_never_gives_the_token_that_needs_a_confirmation() {
    // No reply of the account service is prepared: a request to it would fail the test.
    let subject = BackupRig::new(Vec::new());
    subject.grant(ENABLE);
    let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(Principal::Reserved {
        module_id: "engram".into(),
    }));
    let wanted = AccountTokenParams {
        audience: ENABLE.into(),
        ..params()
    };
    let refusal = error(subject.rig.surface.account_token(&caller, &wanted).await);
    assert_eq!(
        (refusal.code, refusal.class),
        ("not_found", ErrorClass::Permanent)
    );
}

#[tokio::test]
async fn backup_enable_token_samples_regenerate_byte_for_byte() {
    let mut cases = Vec::new();
    for (name, label, sentence) in [
        ("success_with_name", Some(ADDRESS), WITH_NAME),
        ("success_without_name", None, WITHOUT_NAME),
    ] {
        let mut steps = through_prompt(label);
        steps.push(redeem(ENABLE, 300, 1));
        let mut rig = BackupRig::new(steps);
        rig.grant(ENABLE);
        let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
        cases.push(
            rig.record(Some(&stand), name, ENABLE, None, Some(sentence))
                .await,
        );
        assert_eq!(
            rig.audit_rows(),
            [("reserved:engram".into(), ENABLE.into(), None)]
        );
    }

    for (name, answer, expected) in [
        (
            "declined",
            refused(error_codes::OPERATOR_DECLINED, json!({"reason":"person"})),
            json!({"class":"permanent","code":"approval_declined","reason":"person"}),
        ),
        (
            "backoff",
            refused(
                error_codes::OPERATOR_DECLINED,
                json!({"reason":"backoff","retry_after_ms":4200}),
            ),
            json!({"class":"permanent","code":"approval_declined","reason":"backoff","retry_after_ms":4200}),
        ),
        (
            "timeout",
            refused(
                error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
                json!({"reason":"timeout"}),
            ),
            json!({"class":"transient","code":"approval_unavailable","reason":"timeout"}),
        ),
        (
            "no_presence",
            refused(
                error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
                json!({"reason":"no_presence"}),
            ),
            json!({"class":"transient","code":"approval_unavailable","reason":"no_presence"}),
        ),
    ] {
        let mut rig = BackupRig::new(through_prompt(Some(ADDRESS)));
        rig.grant(ENABLE);
        let stand = StandIn::attach(&rig.rig.admin, Ok(answer), None);
        let case = rig
            .record(
                Some(&stand),
                name,
                ENABLE,
                expected["code"].as_str(),
                Some(WITH_NAME),
            )
            .await;
        let body: Value = serde_json::from_str(case["reply_utf8"].as_str().unwrap()).unwrap();
        assert_eq!(body["result"]["error"], expected);
        assert!(rig.audit_rows().is_empty());
        cases.push(case);
    }

    let mut rig = BackupRig::new(through_prompt(None));
    rig.grant(ENABLE);
    let unsupported = rig
        .record(
            None,
            "unsupported_platform",
            ENABLE,
            Some("approval_unavailable"),
            None,
        )
        .await;
    let body: Value = serde_json::from_str(unsupported["reply_utf8"].as_str().unwrap()).unwrap();
    assert_eq!(body["result"]["error"]["reason"], "unsupported_platform");
    cases.push(unsupported);

    let mut rig = BackupRig::new(through_prompt(None));
    rig.grant(ENABLE);
    let (stand, mut open) = StandIn::hold(&rig.rig.admin);
    rig.send(&request(ENABLE), 1).await;
    let mut first_prompt = prompt(&mut open).await;
    cases.push(
        rig.record(
            Some(&stand),
            "confirmation_in_progress",
            ENABLE,
            Some("confirmation_in_progress"),
            None,
        )
        .await,
    );
    rig.frame(FrameType::Cancel, 1, vec![]).await;
    first_prompt.closed().await;

    let mut rig = BackupRig::new(vec![]);
    let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
    cases.push(
        rig.record(
            Some(&stand),
            "permission_missing",
            ENABLE,
            Some("not_found"),
            None,
        )
        .await,
    );
    rig.grant(ENABLE);
    std::fs::remove_file(rig.rig.root.join("machine.json")).unwrap();
    cases.push(
        rig.record(
            Some(&stand),
            "not_signed_in",
            ENABLE,
            Some("account_login_required"),
            None,
        )
        .await,
    );

    let mut rig = BackupRig::new(vec![]);
    let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
    rig.bind("ckbus");
    for (name, audience) in [
        ("other_module_with_grant", ENABLE),
        ("backup_read_other_module_with_grant", READ),
    ] {
        rig.plant_grant(audience);
        cases.push(
            rig.record(Some(&stand), name, audience, Some("not_found"), None)
                .await,
        );
    }

    let mut rig = BackupRig::new(vec![Step(
        Call::Challenge(ENABLE),
        401,
        json!({"error":"machine_revoked"}),
    )]);
    rig.grant(ENABLE);
    let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
    cases.push(
        rig.record(
            Some(&stand),
            "machine_revoked_at_challenge",
            ENABLE,
            Some("machine_revoked"),
            None,
        )
        .await,
    );

    let mut steps = through_prompt(Some(ADDRESS));
    steps.extend([
        Step(
            Call::Redeem(ENABLE, 1),
            409,
            json!({"error":"challenge_expired"}),
        ),
        ask(ENABLE, 2),
        redeem(ENABLE, 300, 2),
    ]);
    let mut rig = BackupRig::new(steps);
    rig.grant(ENABLE);
    let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
    cases.push(
        rig.record(
            Some(&stand),
            "expired_then_success",
            ENABLE,
            None,
            Some(WITH_NAME),
        )
        .await,
    );
    assert_eq!(rig.audit_rows().len(), 1);

    let mut rig = BackupRig::new(vec![ask(READ, 1), redeem(READ, 900, 1)]);
    rig.grant(READ);
    let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
    let first = rig
        .record(Some(&stand), "backup_read_success", READ, None, None)
        .await;
    let cached = rig
        .record(Some(&stand), "backup_read_cache_hit", READ, None, None)
        .await;
    assert_eq!(first["reply_utf8"], cached["reply_utf8"]);
    assert!(rig.audit_rows().is_empty());
    cases.extend([first, cached]);

    crate::phone_sample_pin::pin(
        "backup-enable-token-v1",
        "CK_EMIT_SECRET_VECTORS",
        &json!({"cases":cases}),
    );
}

#[tokio::test]
async fn the_running_backup_gets_its_token_without_a_question_and_no_other_module_does() {
    let mut rig = BackupRig::new(vec![ask(BACKUP, 1), redeem(BACKUP, 900, 1)]);
    rig.grant(BACKUP);
    let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
    let served = rig.record(Some(&stand), "served", BACKUP, None, None).await;
    let cached = rig.record(Some(&stand), "cached", BACKUP, None, None).await;
    assert_eq!(served["reply_utf8"], cached["reply_utf8"]);
    assert!(rig.audit_rows().is_empty());

    let mut rig = BackupRig::new(vec![]);
    let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
    rig.bind("ckbus");
    rig.plant_grant(BACKUP);
    rig.record(Some(&stand), "other", BACKUP, Some("not_found"), None)
        .await;
}

#[tokio::test]
async fn backup_enable_prompts_and_redeems_for_each_call_even_with_minimum_ttl() {
    let mut steps = through_prompt(Some(ADDRESS));
    steps.push(redeem(ENABLE, 300, 1));
    steps.extend(through_prompt(Some(ADDRESS)));
    steps.push(redeem(ENABLE, 300, 1));
    let mut rig = BackupRig::new(steps);
    rig.grant(ENABLE);
    let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
    for (corr, ttl) in [(1, 0), (2, u64::MAX)] {
        let mut body = request(ENABLE);
        body["params"]["min_ttl_ms"] = json!(ttl);
        rig.send(&body, corr).await;
        let reply: Value = serde_json::from_slice(&rig.reply(corr).await.body).unwrap();
        assert_eq!(reply["result"]["jwt"], token(ENABLE, 300, 1));
    }
    assert_eq!(rig.queued(), 0);
    assert_eq!(rig.audit_rows().len(), 2);
    let requests = stand.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.summary == WITH_NAME));
}

/// `ck backup` in a terminal calls Backup and Restore, which calls the vault.
#[tokio::test]
async fn the_route_of_the_program_that_asked_goes_to_the_service_and_a_bad_one_is_dropped() {
    let good = json!({"route_channel": 9, "route_epoch": 70_000});
    for (asked_over, passed) in [
        (good, Some((9, 70_000))),
        (json!({"route_channel": 9}), None),
        (json!({"route_channel": 65_536, "route_epoch": 1}), None),
        (json!("9"), None),
        (Value::Null, None),
    ] {
        let mut steps = through_prompt(Some(ADDRESS));
        steps.push(redeem(ENABLE, 300, 1));
        let mut rig = BackupRig::new(steps);
        rig.grant(ENABLE);
        let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
        let mut body = request(ENABLE);
        body["params"]["asked_over"] = asked_over;
        rig.send(&body, 1).await;
        let reply: Value = serde_json::from_slice(&rig.reply(1).await.body).unwrap();
        assert_eq!(reply["result"]["jwt"], token(ENABLE, 300, 1));
        let seen: Vec<_> = stand.asked_over.lock().unwrap().clone();
        let seen: Vec<_> = seen
            .iter()
            .map(|a| (a.route_channel, a.route_epoch))
            .collect();
        assert_eq!(seen, Vec::from_iter(passed));
        // The question stays one of the vault's own route.
        let requests = stand.requests.lock().unwrap();
        assert_eq!(
            requests
                .iter()
                .map(|r| (r.route_channel, r.route_epoch))
                .collect::<Vec<_>>(),
            [(CHANNEL, EPOCH)]
        );
    }
}

#[tokio::test]
async fn backup_enable_cancel_and_close_withdraw_without_redeeming_and_release_guard() {
    for kind in [FrameType::Cancel, FrameType::Goodbye] {
        let mut steps = through_prompt(None);
        steps.extend(through_prompt(None));
        steps.push(redeem(ENABLE, 300, 1));
        let mut rig = BackupRig::new(steps);
        rig.grant(ENABLE);
        let (stand, mut open) = StandIn::hold(&rig.rig.admin);
        rig.send(&request(ENABLE), 1).await;
        let mut first = prompt(&mut open).await;
        rig.frame(kind, 1, vec![]).await;
        first.closed().await;
        assert_eq!(rig.queued(), 5, "cancelled request did not redeem");
        assert!(rig.audit_rows().is_empty());
        if kind == FrameType::Cancel {
            crate::assert_cancelled_watch(&rig.reply(1).await, CHANNEL, EPOCH, 1);
        }
        assert!(matches!(
            rig.replies.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        if kind == FrameType::Goodbye {
            rig.routes.install(CHANNEL, EPOCH);
            rig.bind("engram");
        }
        let complete_second = async {
            prompt(&mut open).await.send(()).unwrap();
        };
        let (record, ()) = tokio::join!(
            rig.record(
                Some(&stand),
                "after_cancel",
                ENABLE,
                None,
                Some(WITHOUT_NAME)
            ),
            complete_second
        );
        assert_eq!(record["prompt_count"], 1);
    }
}

#[tokio::test]
async fn backup_enable_rechecks_grant_after_prompt_without_redeeming() {
    let mut rig = BackupRig::new(through_prompt(None));
    rig.grant(ENABLE);
    let (stand, mut open) = StandIn::hold(&rig.rig.admin);
    let store = rig.rig.store.clone();
    let remove_then_answer = async {
        let answer = prompt(&mut open).await;
        store
            .revoke_read_grant_audited(
                "reserved",
                "engram",
                SelectorKind::Audience,
                ENABLE,
                GrantOperation::AccountToken,
                AuditCtx::admin(AuditOp::GrantRevoke),
            )
            .unwrap();
        answer.send(()).unwrap();
    };
    let (_, ()) = tokio::join!(
        rig.record(
            Some(&stand),
            "grant_revoked",
            ENABLE,
            Some("not_found"),
            Some(WITHOUT_NAME)
        ),
        remove_then_answer
    );
    assert!(rig.audit_rows().is_empty());
}

#[tokio::test]
async fn backup_audiences_refuse_a_phone_route_even_with_an_enrollment_token() {
    let rig = Rig::new(vec![]);
    let (writer, mut replies) = mpsc::channel(1);
    for audience in [ENABLE, READ, BACKUP] {
        let mut body = request(audience);
        body["params"]["enrollment_token"] = json!("synthetic bearer");
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            CHANNEL,
            EPOCH,
            1,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        crate::dispatch_route_request(
            frame,
            &writer,
            &rig.surface,
            &rig.admin,
            crate::federation::RouteCaller::Phone("00".repeat(16).into()),
        )
        .await
        .unwrap();
        let reply = replies.recv().await.unwrap();
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap(),
            crate::uniform_not_found(),
        );
    }
    assert!(rig.http.requests().is_empty());
}

#[tokio::test]
async fn backup_enable_never_uses_request_or_challenge_text_and_cleans_the_profile_label() {
    let hostile = format!("owner@\n\u{202e}example.com {}", "é".repeat(500));
    let mut rig = BackupRig::new(through_prompt(Some(&hostile)));
    rig.grant(ENABLE);
    let stand = StandIn::attach(
        &rig.rig.admin,
        Ok(refused(
            error_codes::OPERATOR_DECLINED,
            json!({"reason":"person"}),
        )),
        None,
    );

    let mut invalid = request(ENABLE);
    invalid["params"]["summary"] = json!("A sentence written by the caller");
    rig.send(&invalid, 1).await;
    assert_eq!(rig.reply(1).await.header.ty, FrameType::Error);
    assert_eq!(rig.queued(), 4);
    assert!(stand.requests.lock().unwrap().is_empty());

    let mut enrolled = request(ENABLE);
    enrolled["params"]["enrollment_token"] = json!("a-token-cannot-borrow-engram");
    rig.send(&enrolled, 2).await;
    let body: Value = serde_json::from_slice(&rig.reply(2).await.body).unwrap();
    assert_eq!(
        body,
        json!({"result":{"error":{"code":"not_found","class":"permanent"}}})
    );
    assert_eq!(rig.queued(), 4);
    assert!(stand.requests.lock().unwrap().is_empty());

    rig.send(&request(ENABLE), 3).await;
    let body: Value = serde_json::from_slice(&rig.reply(3).await.body).unwrap();
    assert_eq!(body["result"]["error"]["reason"], "person");
    assert_eq!(rig.queued(), 0);
    let requests = stand.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let sentence = &requests[0].summary;
    assert!(crate::operator_admission::valid_remove_summary(sentence));
    assert!(sentence
        .starts_with("Turn on backup of Test Mac for your CortexKit account owner@ example.com "));
    assert!(sentence.ends_with("…."));
    assert!(!sentence.contains("not-the-name"));
}

#[tokio::test]
async fn backup_enable_refuses_wrong_lifetime_or_failed_audit_without_publishing_a_token() {
    for (life, code) in [
        (299, "account_exchange_invalid"),
        (301, "account_exchange_invalid"),
        (900, "account_exchange_invalid"),
        (300, "store_error"),
    ] {
        let mut steps = through_prompt(None);
        steps.push(redeem(ENABLE, life, 1));
        let mut rig = BackupRig::new(steps);
        rig.grant(ENABLE);
        let stand = StandIn::attach(&rig.rig.admin, Ok(confirmed()), None);
        if life == 300 {
            rig.db()
                .execute_batch(
                    "CREATE TRIGGER reject_backup_audit BEFORE INSERT ON audit_log
                WHEN NEW.op='account.backup_enable_token'
                BEGIN SELECT RAISE(ABORT,'test audit failure'); END",
                )
                .unwrap();
        }
        let case = rig
            .record(
                Some(&stand),
                "no_token",
                ENABLE,
                Some(code),
                Some(WITHOUT_NAME),
            )
            .await;
        let body: Value = serde_json::from_str(case["reply_utf8"].as_str().unwrap()).unwrap();
        assert!(body["result"].get("jwt").is_none());
        assert!(rig.audit_rows().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn backup_profile_lookup_accepts_before_five_seconds_and_omits_name_after() {
    let rig = Rig::new(vec![]);
    let engine = &rig.surface.engine;
    let key = candidate(engine, &rig.root.join("machine.json"))
        .ok()
        .unwrap();
    let signer = verify_machine_key(engine, key).ok().unwrap();
    for (delay, expected) in [(1999, WITH_NAME), (2001, WITHOUT_NAME)] {
        let mut http = BackupHttp::new(through_prompt(Some(ADDRESS)).into_iter().skip(1).collect());
        http.challenge_delay = Duration::from_secs(3);
        http.get_delay = Duration::from_millis(delay);
        let summary = confirmed::prompt_summary(
            &http,
            &signer,
            engine,
            AuthEventPrincipal::Reserved("engram"),
            rig.surface.account_tokens.clock,
            None,
        )
        .await;
        assert_eq!(summary, expected);
    }
}

#[tokio::test]
async fn backup_profile_uses_first_address_in_priority_order_only_for_the_local_account() {
    let rig = Rig::new(vec![]);
    let engine = &rig.surface.engine;
    let key = candidate(engine, &rig.root.join("machine.json"))
        .ok()
        .unwrap();
    let signer = verify_machine_key(engine, key).ok().unwrap();
    let preferred = json!({"account_id":ACCOUNT,"created_at_ms":1,"methods":[
        {"kind":"github","label":"github@example.com"},
        {"kind":"apple","label":"apple@example.com"},
        {"kind":"email","label":"not an address"},
        {"kind":"google","label":"google@example.com"},
        {"kind":"email","label":ADDRESS},
        {"kind":"email","label":"later@example.com"},
    ]});
    let mut wrong_account = preferred.clone();
    wrong_account["account_id"] = json!(KEY);
    let mut malformed = preferred.clone();
    malformed["created_at_ms"] = json!("yesterday");
    for (profile, expected) in [
        (preferred, WITH_NAME),
        (wrong_account, WITHOUT_NAME),
        (malformed, WITHOUT_NAME),
        (profile_reply("not an address"), WITHOUT_NAME),
    ] {
        let http = BackupHttp::new(vec![
            ask(PROFILE, 1),
            redeem(PROFILE, 900, 1),
            Step(Call::Profile, 200, profile),
        ]);
        assert_eq!(
            confirmed::prompt_summary(
                &http,
                &signer,
                engine,
                AuthEventPrincipal::Reserved("engram"),
                rig.surface.account_tokens.clock,
                None
            )
            .await,
            expected
        );
    }
}

#[tokio::test]
async fn backup_replays_vendored_account_exchanges_and_refuses_swapped_lifetimes() {
    use crate::account_token_mint::{redeem_challenge, request_challenge};
    use ring::signature::{UnparsedPublicKey, ED25519};

    let bytes = include_bytes!(
        "../../credentials-module/tests/fixtures/backup-enable-vectors-v1/samples.json"
    );
    assert_eq!(
        hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()),
        "b885a6f9c0027bcad6a41b7831514692d03460f024a348bfee9add5351662e57"
    );
    let sampled: Value = serde_json::from_slice(bytes).unwrap();
    let public = vectors()["machine_public_key_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let clock = sampled["clock_ms"].as_i64().unwrap();
    let sample_key = UnparsedPublicKey::new(
        &ED25519,
        unhex(sampled["computer_public_key_hex"].as_str().unwrap()),
    );
    let rig_key = UnparsedPublicKey::new(&ED25519, unhex(&public));
    let rig = Rig::new(vec![]);
    let engine = &rig.surface.engine;
    let account = "00000000000000000000000001";
    let key_id = "00000000000000000000000011";
    rig.write_machine(json!({"account":account,"key_id":key_id,"public_key_hex":public,"label":"Test Mac","vault_key_id":VAULT_KEY}));
    let key = candidate(engine, &rig.root.join("machine.json"))
        .ok()
        .unwrap();
    let signer = verify_machine_key(engine, key).ok().unwrap();

    for (name, audience, valid_life, wrong_life) in
        [("enable", ENABLE, 300, 900), ("read", READ, 900, 300)]
    {
        let exchange = &sampled["exchanges"][name];
        let transcript = exchange["transcript"].as_str().unwrap();
        let request_body = |step: &str| -> Value {
            serde_json::from_str(exchange[step]["request"]["body"].as_str().unwrap()).unwrap()
        };
        let recorded_reply = |step: &str| HttpResponse {
            status: exchange[step]["reply"]["status"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
            body: exchange[step]["reply"]["body"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
        };
        let redeem_body = request_body("token");
        let sealed = redeem_body["challenge"].as_str().unwrap();
        assert_eq!(
            worker_transcript(account, key_id, sealed, audience)
                .unwrap()
                .as_bytes(),
            transcript.as_bytes()
        );
        sample_key
            .verify(
                transcript.as_bytes(),
                &unhex(redeem_body["sig_hex"].as_str().unwrap()),
            )
            .unwrap();

        let accepted = recorded_reply("token");
        let accepted_json: Value = serde_json::from_slice(&accepted.body).unwrap();
        let jwt = accepted_json["jwt"].as_str().unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        let mut claims: Value = serde_json::from_slice(&decode(parts[1]).unwrap()).unwrap();
        let iat = claims["iat"].as_i64().unwrap();
        let http = Server::new(vec![Ok(recorded_reply("challenge")), Ok(accepted)]);
        let challenge = request_challenge(http.as_ref(), &signer, audience)
            .await
            .unwrap();
        let returned = redeem_challenge(http.as_ref(), &signer, audience, challenge, Some(clock))
            .await
            .unwrap();
        assert_eq!(returned.expires_at_ms, (iat + valid_life) * 1000);
        assert!(returned.jwt.expose() == jwt);
        assert_eq!(returned.account, account);
        assert_eq!(returned.audience, audience);

        let requests = http.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[0]
            .0
            .ends_with(exchange["challenge"]["request"]["path"].as_str().unwrap()));
        assert_eq!(requests[0].1, request_body("challenge"));
        assert!(requests[1]
            .0
            .ends_with(exchange["token"]["request"]["path"].as_str().unwrap()));
        let mut sent = requests[1].1.clone();
        // The vector has the public key only. Verify each signature with the key
        // that made it and compare the other members of the request as JSON.
        let signature = sent.as_object_mut().unwrap().remove("sig_hex").unwrap();
        rig_key
            .verify(transcript.as_bytes(), &unhex(signature.as_str().unwrap()))
            .unwrap();
        let mut expected = redeem_body;
        expected.as_object_mut().unwrap().remove("sig_hex").unwrap();
        assert_eq!(sent, expected);

        claims["exp"] = json!(iat + wrong_life);
        let wrong_jwt = format!(
            "{}.{}.test",
            parts[0],
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let http = Server::new(vec![
            Ok(recorded_reply("challenge")),
            reply(200, json!({"jwt":wrong_jwt})),
        ]);
        let challenge = request_challenge(http.as_ref(), &signer, audience)
            .await
            .unwrap();
        let outcome =
            redeem_challenge(http.as_ref(), &signer, audience, challenge, Some(clock)).await;
        assert!(
            matches!(outcome, Err((200, error)) if error.code == "account_exchange_invalid" && error.class == ErrorClass::Permanent)
        );
    }
}
