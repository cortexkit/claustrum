use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use credentials_core::{
    store::{GrantOperation, SelectorKind},
    test_support::{
        approver_texts::{self as texts, ApproverText, FLEET, MACHINE, MEMBER, NOW},
        TestTempDir,
    },
    AuditEntry, CredentialKind, EncryptedStore, VaultRecord,
};
use serde_json::{json, Value};
use subc_protocol::{error_codes, Principal};
use tokio::sync::{mpsc, oneshot};

use super::*;
use crate::{
    desktop_confirm::{ConfirmFailure, OperatorConfirmation},
    tests::scoped_rig_with_db,
    Egress, Flags, FrameType, Priority,
};

#[path = "approver_key_samples.rs"]
mod samples;

use crate::{
    recovery_transfer::approval_replay::Replay,
    tests::federation_fixture_support::{
        self as support, wait_for_signal, Reply, SharedCallosumStandIn,
    },
};

const TRANSFER_CARD: &str = "el-transfer-sign-test";
const TRANSFER_RECEIVER_NAME: &str = "Vault receiver ✈\u{fe0f}";
const TRANSFER_QUESTION: &str = "Give the recovery key to Vault receiver ✈ (33333333333333333333333322222222) from 22222222222222222222222222222222?";
const TRANSFER_SCALAR: [u8; 32] = [0x58; 32];

struct TransferRig {
    rig: Rig,
    stand: SharedCallosumStandIn,
    replay: Replay,
    public_key: Vec<u8>,
    text: ApproverText,
    pending: Value,
    _root: TestTempDir,
}

impl TransferRig {
    async fn new() -> Self {
        use credentials_core::recovery_transfer::{decode_card_statement, transfer_card};

        let rig = Rig::new(148);
        assert!(rig.store.approver_key(MACHINE).unwrap().is_none());
        let held = rig
            .surface
            .recovery_transfer_peers
            .set_test_transfer_key(&TRANSFER_SCALAR);
        let public_key = held.public_key.clone();
        let text = texts::recovery_transfer(&fingerprint(&public_key), TRANSFER_RECEIVER_NAME);
        let statement = URL_SAFE_NO_PAD.encode(&text.statements[0]);
        let parsed = decode_card_statement(&statement).unwrap();
        let card = transfer_card(&parsed).unwrap();
        assert_eq!(card.receiver.name, TRANSFER_RECEIVER_NAME);
        let replay = Replay::new(&statement, &json!({"devices":[]}), Some(held));
        replay.install_waiting_desktop(
            &rig.surface.recovery_transfer_peers,
            &rig.store,
            TRANSFER_CARD,
        );
        let pending = json!({
            "elicitation_id": TRANSFER_CARD, "dedup_key": card.request_id,
            "kind": "vault_recovery_transfer", "state": "pending",
            "created_at_ms": card.issued_at_ms, "expires_at_ms": card.expires_at_ms,
            "vault_recovery_transfer": {"statement_b64url": statement, "eligible_devices": [], "local_desktop": true},
        });
        let root = support::temp_root("transfer-desktop-sign");
        let stand = SharedCallosumStandIn::start(&root).await;
        assert!(rig.admin.home().attach_outbound(OutboundClient::for_daemon(
            stand.connection_file(),
            "claustrum",
            Some("transfer-desktop-sign"),
        )));
        let fixture = Self {
            rig,
            stand,
            replay,
            public_key,
            text,
            pending,
            _root: root,
        };
        fixture.answer(Reply::Ok(fixture.pending.clone()));
        fixture
    }

    fn answer(&self, reply: Reply) {
        self.stand
            .answer(support::TARGET_MODULE, "consent.get", reply);
    }

    fn reads(&self) -> Vec<Value> {
        self.stand
            .ledger()
            .into_iter()
            .filter_map(|row| match row {
                support::Ledger::Request {
                    target,
                    method,
                    params,
                } if method == "consent.get" => {
                    assert_eq!(target, "cingulate");
                    Some(params)
                }
                _ => None,
            })
            .collect()
    }

    fn assert_unsigned(&self) {
        assert!(self.rig.signatures().is_empty());
        assert!(!self.replay.has_desktop_proof());
    }

    fn allow_params(&self) -> Value {
        json!({"statement_b64url": self.pending["vault_recovery_transfer"]["statement_b64url"]})
    }

    fn verified_allow(&self, reply: &Value, issued_at_ms: u64) {
        use credentials_core::recovery_transfer::{
            decode_approval_envelope, verify_approval, ApprovalSigner,
        };

        assert_eq!(reply.as_object().unwrap().len(), 2);
        let params = self.allow_params();
        let statement =
            decode_card_statement(params["statement_b64url"].as_str().unwrap()).unwrap();
        let envelope = reply["envelope_b64url"].as_str().unwrap();
        let signature = reply["signature_b64url"].as_str().unwrap();
        let fingerprint = fingerprint(&self.public_key);
        assert_eq!(
            decode_approval_envelope(envelope, &statement)
                .unwrap()
                .issued_at_ms,
            issued_at_ms
        );
        let signer = || ApprovalSigner::LocalDesktop {
            public_key: &self.public_key,
        };
        assert_eq!(
            verify_approval(&statement, envelope, signature, signer(), issued_at_ms),
            Ok(fingerprint)
        );
        let der = URL_SAFE_NO_PAD.decode(signature).unwrap();
        let raw = p256::ecdsa::Signature::from_der(&der).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.encode(raw.to_der().as_bytes()), signature);
        assert!(verify_approval(
            &statement,
            envelope,
            &URL_SAFE_NO_PAD.encode(raw.to_bytes()),
            signer(),
            issued_at_ms
        )
        .is_err());
    }
}

#[tokio::test]
async fn recovery_transfer_allow_asks_the_exact_question_and_returns_der_without_a_held_key() {
    let mut f = TransferRig::new().await;
    assert_eq!(f.rig.sign(&f.text).await, not_signable(Value::Null));
    assert!(f.rig.asked().is_empty());
    assert!(f.reads().is_empty());
    f.assert_unsigned();

    let params = f.allow_params();
    let mut questions = f.rig.hold();
    f.rig.request(DESKTOP, 1, TRANSFER_ALLOW, &params).await;
    let question = wait_for_signal(questions.recv()).await.unwrap();
    assert_eq!(f.rig.asked()[0]["summary"], TRANSFER_QUESTION);
    assert!(f.reads().is_empty());
    f.assert_unsigned();
    f.replay.clock(NOW as u64 + 9);
    question.answer.send(()).unwrap();
    let (kind, body) = f.rig.reply().await;
    assert_eq!(kind, FrameType::Response);
    f.verified_allow(&body["result"], NOW as u64 + 9);
    assert_eq!(f.reads(), [json!({"elicitation_id": TRANSFER_CARD})]);
    assert!(f.replay.has_desktop_proof());
    assert_eq!(
        f.rig.call(TRANSFER_ALLOW, params).await,
        not_signable(Value::Null)
    );
    assert!(f.rig.asked().is_empty());
}

#[tokio::test]
async fn recovery_transfer_allow_refuses_duplicate_parameters_and_other_routes() {
    let mut f = TransferRig::new().await;
    let params = f.allow_params();
    for channel in [UNMARKED, PAIRED_APP, PHONE, SCOPED, MODULE, CALLOSUM] {
        assert_eq!(
            f.rig.call_on(channel, TRANSFER_ALLOW, params.clone()).await,
            (FrameType::Response, uniform_not_found())
        );
    }
    let statement = &params["statement_b64url"];
    let duplicate = format!(
        r#"{{"method":"{TRANSFER_ALLOW}","params":{{"statement_b64url":"AA","statement_b64url":{statement}}}}}"#
    );
    f.rig
        .send(FrameType::Request, DESKTOP, 1, duplicate.into_bytes())
        .await;
    let (kind, body) = f.rig.reply().await;
    assert_eq!(kind, FrameType::Error);
    assert_eq!(body["code"], "invalid_params");
    assert!(f.rig.asked().is_empty());
    f.assert_unsigned();
}

#[tokio::test]
async fn recovery_transfer_allow_does_not_parse_params_after_the_desktop_route_closes() {
    let mut rig = Rig::new(149);
    let frame = Frame::build_with_version(
        subc_protocol::PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        DESKTOP,
        1,
        1,
        serde_json::to_vec(&json!({"method":TRANSFER_ALLOW,"params":{}})).unwrap(),
    )
    .unwrap();
    let request = RouteRequest::decode(frame);
    let caller = rig.admin.route_caller(DESKTOP);
    let carrier = crate::secret_carrier(&request, &rig.admin, &caller);
    assert!(matches!(carrier, crate::SecretCarrier::Desktop(_)));

    // Ingress captures the desktop bind before spawning dispatch. If the route
    // closes in between, even a parameter error must not be sent on that route.
    rig.routes.remove(DESKTOP);
    crate::dispatch_request(
        request,
        &rig.egress.route,
        &rig.surface,
        &rig.admin,
        caller,
        carrier,
        &rig.routes,
    )
    .await
    .unwrap();
    assert!(matches!(
        rig.replies.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn recovery_transfer_allow_rereads_and_refuses_declined_ended_or_substituted_cards() {
    let mut f = TransferRig::new().await;
    let mut questions = f.rig.hold();
    let params = f.allow_params();
    for case in [
        "answered",
        "declined",
        "withdrawn",
        "replaced",
        "another-statement",
        "missing",
        "refused",
        "no-reply",
    ] {
        f.rig.request(DESKTOP, 1, TRANSFER_ALLOW, &params).await;
        let question = wait_for_signal(questions.recv()).await.unwrap();
        let mut record = f.pending.clone();
        let before = f.reads().len();
        let reply = match case {
            "answered" | "declined" => {
                record["state"] = json!("answered");
                record["answered_at_ms"] = json!(NOW + 1);
                record["answered_choice_id"] = json!(if case == "declined" {
                    "decline"
                } else {
                    "allow"
                });
                record["answered_route"] = json!({"kind":"phone", "device":"abcdabcdabcdabcdabcdabcdabcdabcd", "build":"production"});
                Reply::Ok(record)
            }
            "withdrawn" => {
                record["state"] = json!("withdrawn");
                Reply::Ok(record)
            }
            "replaced" => {
                record["elicitation_id"] = json!("el-replacement");
                Reply::Ok(record)
            }
            "another-statement" => {
                let other =
                    texts::recovery_transfer(&fingerprint(&f.public_key), "Another receiver");
                record["vault_recovery_transfer"]["statement_b64url"] =
                    json!(URL_SAFE_NO_PAD.encode(&other.statements[0]));
                Reply::Ok(record)
            }
            "missing" => Reply::RouteRefusal("elicitation_not_found".into()),
            "refused" => Reply::Ok(json!({"error":{"code":"elicitation_not_owner"}})),
            "no-reply" => Reply::Drop,
            _ => unreachable!(),
        };
        f.answer(reply);
        assert_eq!(f.reads().len(), before);
        question.answer.send(()).unwrap();
        let (kind, body) = f.rig.reply().await;
        assert_eq!(kind, FrameType::Response);
        let expected = if matches!(case, "refused" | "no-reply") {
            error("transfer_approvals_unavailable", "transient")
        } else {
            not_signable(Value::Null)
        };
        assert_eq!(body["result"], expected, "{case}");
        assert_eq!(f.reads().len(), before + 1);
        f.assert_unsigned();
    }
}

#[tokio::test]
async fn recovery_transfer_allow_checks_cancellation_and_time_after_the_job_is_queued() {
    for boundary in [
        "cancel-route",
        "close-route",
        "cancel-transfer",
        "changed-back",
        "sleep",
        "end",
    ] {
        let mut f = TransferRig::new().await;
        let (queued, waiting) = oneshot::channel();
        let (resume, gate) = oneshot::channel();
        let (done, finished) = oneshot::channel();
        *f.rig
            .surface
            .recovery_transfer_peers
            .desktop_sign_gate
            .lock()
            .unwrap() = Some(desktop_sign::TestGate {
            queued,
            resume: gate,
            done,
        });
        let params = f.allow_params();
        f.rig.request(DESKTOP, 7, TRANSFER_ALLOW, &params).await;
        wait_for_signal(waiting).await.unwrap();
        assert_eq!(f.reads(), [json!({"elicitation_id": TRANSFER_CARD})]);
        match boundary {
            "cancel-route" => f.rig.send(FrameType::Cancel, DESKTOP, 7, Vec::new()).await,
            "close-route" => f.rig.send(FrameType::Goodbye, DESKTOP, 7, Vec::new()).await,
            "cancel-transfer" => f.replay.cancel(),
            "changed-back" => {
                for member in [texts::OTHER_MEMBER, MEMBER] {
                    f.rig
                        .store
                        .set_federation_self_member_audited(
                            member,
                            credentials_core::audit::AuditCtx::admin(
                                credentials_core::AuditOp::FederationSelfSet,
                            ),
                        )
                        .unwrap();
                }
            }
            "sleep" => f.replay.clock(NOW as u64 + 1_500),
            "end" => f.replay.clock(f.pending["expires_at_ms"].as_u64().unwrap()),
            _ => unreachable!(),
        }
        resume.send(()).unwrap();
        wait_for_signal(finished).await.unwrap();
        match boundary {
            "close-route" => assert!(f.rig.replies.try_recv().is_err()),
            "cancel-route" => assert_eq!(f.rig.reply().await.0, FrameType::Error),
            "sleep" => assert_eq!(
                f.rig.reply().await.1["result"],
                error("transfer_approvals_unavailable", "transient")
            ),
            _ => assert_eq!(
                f.rig.reply().await.1["result"],
                not_signable(Value::Null),
                "{boundary}"
            ),
        }
        f.assert_unsigned();
    }
}

#[tokio::test]
async fn recovery_transfer_allow_logs_no_key_statement_envelope_or_signature() {
    let logs = credentials_core::test_support::log_capture::CapturedLogs::new();
    let _capture = logs.on_this_thread();
    let mut f = TransferRig::new().await;
    let params = f.allow_params();
    let request = crate::ReadRequest {
        method: TRANSFER_ALLOW.into(),
        params: params.clone(),
    };
    assert!(!format!("{request:?}").contains(params["statement_b64url"].as_str().unwrap()));
    let reply = f.rig.call(TRANSFER_ALLOW, params.clone()).await;
    f.verified_allow(&reply, NOW as u64);
    f.rig.call(TRANSFER_ALLOW, params.clone()).await;
    let envelope = reply["envelope_b64url"].as_str().unwrap();
    logs.assert_never_logged(
        TRANSFER_ALLOW,
        [
            URL_SAFE_NO_PAD.encode(TRANSFER_SCALAR),
            TRANSFER_SCALAR
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            format!("{TRANSFER_SCALAR:?}"),
            URL_SAFE_NO_PAD.encode(&f.public_key),
            fingerprint(&f.public_key),
            params["statement_b64url"].as_str().unwrap().to_owned(),
            envelope.to_owned(),
            String::from_utf8(URL_SAFE_NO_PAD.decode(envelope).unwrap()).unwrap(),
            reply["signature_b64url"].as_str().unwrap().to_owned(),
        ],
    );
}

pub(crate) const DESKTOP: u16 = 90;
const UNMARKED: u16 = 91;
const PAIRED_APP: u16 = 92;
const PHONE: u16 = 93;
const SCOPED: u16 = 94;
const MODULE: u16 = 95;
const CALLOSUM: u16 = 96;
/// Not a secret: the samples publish signatures by this key.
const SCALAR: [u8; 32] = [0x21; 32];
const TAP_SCALAR: [u8; 32] = [0x44; 32];

/// Connected Devices, as far as this key concerns it.
#[derive(Default)]
struct Devices {
    listed: Option<String>,
    down: bool,
    refuse: Option<(&'static str, Value)>,
    calls: Vec<Value>,
}

impl Devices {
    fn answer(&mut self, request: &Value) -> Result<Value, OutboundError> {
        let refused = |code: &str, detail: Value| {
            let mut body = json!({"code": code, "message": "test refusal"});
            if !detail.is_null() {
                body["detail"] = detail;
            }
            Err(OutboundError::ModuleRefused {
                code: code.into(),
                message: "test refusal".into(),
                refusal: Some(body),
            })
        };
        let method = request["method"].as_str().unwrap();
        let approval = matches!(method, REGISTER | REMOVE);
        if approval {
            self.calls.push(request.clone());
        }
        if self.down {
            return Err(OutboundError::Unavailable("no reply".into()));
        }
        if let Some((code, detail)) = self.refuse.clone().filter(|_| approval) {
            return refused(code, detail);
        }
        Ok(match method {
            REGISTER => {
                let key = request["params"]["public_key_b64url"].as_str().unwrap();
                let key = fingerprint(&URL_SAFE_NO_PAD.decode(key).unwrap());
                if let Some(other) = self.listed.as_ref().filter(|listed| **listed != key) {
                    return refused("fed_approval_key_exists", json!({"fingerprint": other}));
                }
                self.listed = Some(key.clone());
                json!({"registered": true, "fingerprint": key, "registered_at_ms": NOW})
            }
            REMOVE => {
                let removed = self.listed.as_deref() == request["params"]["fingerprint"].as_str();
                if removed {
                    self.listed = None;
                }
                json!({"removed": removed})
            }
            "callosum.paired_devices_read" => {
                let mut read = json!({"devices": []});
                if let Some(listed) = &self.listed {
                    read["self_app"] = json!({
                        "approval_key_fingerprint": listed, "approval_key_source": "self",
                        "fleet_records": true, "fleet_since_ms": 10,
                    });
                }
                read
            }
            "callosum.peer_keys_read" => json!({"peers": []}),
            "callosum.fleet_result_report" => json!({"queued": true}),
            other => panic!("unexpected call to Connected Devices: {other}"),
        })
    }
}

fn fingerprint(bytes: &[u8]) -> String {
    credentials_core::agent_policy::policy_sha256(bytes)
}

/// Agents and Projects' list of Fonsos.
struct Fonsos {
    reply: Result<Value, OutboundError>,
    after: Duration,
    calls: usize,
}

fn fonso_list(rows: &[(&str, &str)]) -> Value {
    let rows: Vec<_> = rows
        .iter()
        .map(|(id, name)| json!({"agentId":id, "displayName":name, "role":"head"}))
        .collect();
    json!({"agents": rows, "generation": 6, "unchanged": false})
}

/// The CortexKit service, which puts a question to the person.
struct Service {
    asked: Mutex<Vec<Value>>,
    reply: Mutex<Value>,
    /// With this, an answer waits until the test lets it through.
    held: Mutex<Option<mpsc::UnboundedSender<Held>>>,
}

pub(crate) struct Held {
    pub(crate) answer: oneshot::Sender<()>,
    /// Closes when the vault takes the question back.
    withdrawn: oneshot::Receiver<()>,
}

#[async_trait::async_trait]
impl OperatorConfirmation for Service {
    async fn confirm(
        &self,
        _: OperatorConfirmRequest,
    ) -> Result<subc_protocol::session::OperatorConfirmReply, ConfirmFailure> {
        panic!("the approval key needs an answer at this computer")
    }

    async fn confirm_here(&self, request: Value) -> Result<Value, ConfirmFailure> {
        self.asked.lock().unwrap().push(request);
        let held = self.held.lock().unwrap().clone();
        let mut _open = None;
        if let Some(held) = held {
            let (answer, wait) = oneshot::channel();
            let (open, withdrawn) = oneshot::channel();
            _open = Some(open);
            held.send(Held { answer, withdrawn }).unwrap();
            if wait.await.is_err() {
                return Err(ConfirmFailure::Unavailable("provider_error"));
            }
        }
        let reply = self.reply.lock().unwrap().clone();
        if reply.get("code").is_some() {
            return Err(ConfirmFailure::Refused(
                serde_json::from_value(reply).unwrap(),
            ));
        }
        Ok(reply)
    }
}

fn yes_here() -> Value {
    json!({"op":"operator.confirm", "outcome":"confirmed", "answered_at":"this_computer",
        "interactive":true})
}

fn no_answer(code: &str, reason: &str) -> Value {
    json!({"code":code, "message":"test refusal", "detail":{"reason":reason}})
}

pub(crate) struct Rig {
    surface: Arc<ReadSurface>,
    pub(crate) admin: Arc<AdminSurface>,
    pub(crate) store: Arc<EncryptedStore>,
    routes: Arc<RouteEpochs>,
    egress: Egress,
    replies: mpsc::Receiver<Frame>,
    devices: Arc<Mutex<Devices>>,
    fonsos: Arc<Mutex<Fonsos>>,
    service: Arc<Service>,
    db: std::path::PathBuf,
    _root: TestTempDir,
}

impl Rig {
    pub(crate) fn new(seed: u8) -> Self {
        let rig = Self::without_service(seed);
        rig.admin
            .attach_desktop_confirmation(Arc::clone(&rig.service) as Arc<dyn OperatorConfirmation>);
        rig
    }

    fn without_service(seed: u8) -> Self {
        let (surface, admin, store, db, _root) = scoped_rig_with_db(seed);
        let surface = Arc::new(
            Arc::try_unwrap(surface)
                .ok()
                .unwrap()
                .with_fleet_record_machine(Some(MACHINE)),
        );
        store
            .set_federation_self_member_audited(
                MEMBER,
                credentials_core::audit::AuditCtx::admin(
                    credentials_core::AuditOp::FederationSelfSet,
                ),
            )
            .unwrap();
        surface.approver_key.fixed_scalar.set(SCALAR).unwrap();
        let tap_scalar = &surface.approver_key.fixed_tap_scalar;
        tap_scalar.set(TAP_SCALAR).unwrap();
        let devices = Arc::new(Mutex::new(Devices::default()));
        let answers = Arc::clone(&devices);
        assert!(surface
            .fleet_carrier
            .stub
            .set(Arc::new(move |call| {
                let reply = answers.lock().unwrap().answer(&call.request);
                Box::pin(std::future::ready(reply))
            }))
            .is_ok());
        let fonsos = Arc::new(Mutex::new(Fonsos {
            reply: Ok(fonso_list(&[
                ("agent_0000000000000001", "Ada"),
                (texts::AGENT, "Cedar"),
                ("agent_5555555555555555", "Oak"),
            ])),
            after: Duration::ZERO,
            calls: 0,
        }));
        let names = Arc::clone(&fonsos);
        assert!(surface
            .fonsos
            .set(Arc::new(move |call| {
                let expected = json!({"method":"agent.fleet_identity", "params":{}});
                assert_eq!(call.request, expected);
                let mut names = names.lock().unwrap();
                names.calls += 1;
                let (reply, after) = (names.reply.clone(), names.after);
                Box::pin(async move {
                    tokio::time::sleep(after).await;
                    reply
                })
            }))
            .is_ok());
        let service = Arc::new(Service {
            asked: Mutex::default(),
            reply: Mutex::new(yes_here()),
            held: Mutex::default(),
        });
        let (control, _) = mpsc::channel(8);
        let (route, replies) = mpsc::channel(8);
        let rig = Self {
            surface,
            admin,
            store,
            routes: Arc::default(),
            egress: Egress { control, route },
            replies,
            devices,
            fonsos,
            service,
            db,
            _root,
        };
        rig.bind_all();
        rig
    }

    fn bind_all(&self) {
        let desktop = || Some(crate::operator_admission::DESKTOP_APP.to_owned());
        let reserved = |id: &str| Principal::Reserved {
            module_id: id.into(),
        };
        let paired = |kind: &str| format!("fed-{kind}:{}", "ab".repeat(16));
        let scope = subc_protocol::scope::ScopeStamp::new(
            reserved("prefrontal-core"),
            "session-1",
            1,
            subc_protocol::scope::ScopeKind::Head,
        );
        for (channel, principal, harness, app, scope) in [
            (DESKTOP, Principal::Direct, String::new(), desktop(), None),
            (
                UNMARKED,
                Principal::Direct,
                "alfonso-desktop".into(),
                None,
                None,
            ),
            (
                PAIRED_APP,
                reserved("callosum"),
                paired("app"),
                desktop(),
                None,
            ),
            (PHONE, reserved("callosum"), paired("phone"), None, None),
            (
                SCOPED,
                Principal::Direct,
                String::new(),
                desktop(),
                Some(&scope),
            ),
            (
                MODULE,
                reserved("prefrontal"),
                String::new(),
                desktop(),
                None,
            ),
            (CALLOSUM, reserved("callosum"), String::new(), None, None),
        ] {
            self.admin
                .record_connector_bind(channel, 1, principal, &harness, app, scope, None, None);
            self.routes.install(channel, 1);
        }
    }

    async fn send(&self, ty: FrameType, channel: u16, corr: u64, body: Vec<u8>) {
        let frame = Frame::build_with_version(
            subc_protocol::PROTOCOL_VERSION,
            ty,
            Flags::new(false, Priority::Interactive, false),
            channel,
            1,
            corr,
            body,
        )
        .unwrap();
        crate::handle_frame(
            frame,
            &self.egress,
            &self.surface,
            &self.admin,
            &self.routes,
        )
        .await
        .unwrap();
    }

    async fn request(&self, channel: u16, corr: u64, method: &str, params: &Value) {
        let body = serde_json::to_vec(&json!({"method":method, "params":params})).unwrap();
        self.send(FrameType::Request, channel, corr, body).await;
    }

    async fn reply(&mut self) -> (FrameType, Value) {
        let frame = tokio::time::timeout(Duration::from_secs(60), self.replies.recv())
            .await
            .expect("the call is answered")
            .unwrap();
        let body = serde_json::from_slice(&frame.body).unwrap_or(Value::Null);
        (frame.header.ty, body)
    }

    pub(crate) async fn call_on(
        &mut self,
        channel: u16,
        method: &str,
        params: Value,
    ) -> (FrameType, Value) {
        self.request(channel, 1, method, &params).await;
        self.reply().await
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        let (kind, body) = self.call_on(DESKTOP, method, params).await;
        assert_eq!(kind, FrameType::Response, "{body}");
        body["result"].clone()
    }

    pub(crate) async fn create(&mut self) -> Vec<u8> {
        let held = self.call(CREATE, json!({})).await;
        assert_eq!(held["state"], "held", "{held}");
        URL_SAFE_NO_PAD
            .decode(held["public_key_b64url"].as_str().unwrap())
            .unwrap()
    }

    async fn create_tap_key(&mut self) -> Vec<u8> {
        let held = self.call(TAP_CREATE, json!({})).await;
        assert_eq!(held["state"], "held", "{held}");
        URL_SAFE_NO_PAD
            .decode(held["public_key_b64url"].as_str().unwrap())
            .unwrap()
    }

    async fn sign(&mut self, text: &ApproverText) -> Value {
        self.call(SIGN, params(text)).await
    }

    pub(crate) fn asked(&self) -> Vec<Value> {
        std::mem::take(&mut self.service.asked.lock().unwrap())
    }

    fn answer_with(&self, reply: Value) {
        *self.service.reply.lock().unwrap() = reply;
    }

    /// The vault holds the App that the texts call 20418, by its name.
    fn add_bot(&self) {
        self.store
            .create(
                "github_app:cedar-alfonso",
                &VaultRecord::new_static(CredentialKind::SigningKey, "test", vec![8; 32], None),
            )
            .unwrap();
        rusqlite::Connection::open(&self.db)
            .unwrap()
            .execute(
                "UPDATE credentials SET github_app_id = '20418', github_app_agent = ?1,
                    github_app_slug = 'cedar-alfonso', github_app_created_at_ms = 0
                 WHERE credential_id = 'github_app:cedar-alfonso'",
                [texts::AGENT],
            )
            .unwrap();
    }

    pub(crate) fn hold(&self) -> mpsc::UnboundedReceiver<Held> {
        let (held, questions) = mpsc::unbounded_channel();
        *self.service.held.lock().unwrap() = Some(held);
        questions
    }

    pub(crate) fn signatures(&self) -> Vec<AuditEntry> {
        self.audited("approver_key_sign")
    }

    fn audited(&self, op: &str) -> Vec<AuditEntry> {
        let rows = self.store.read_audit(None).unwrap();
        rows.into_iter().filter(|row| row.op == op).collect()
    }
}

fn params(text: &ApproverText) -> Value {
    let encode = |parts: &[Vec<u8>]| -> Vec<String> {
        parts
            .iter()
            .map(|part| URL_SAFE_NO_PAD.encode(part))
            .collect()
    };
    let mut params = json!({
        "input_b64url": URL_SAFE_NO_PAD.encode(&text.input),
        "statements_b64url": encode(&text.statements),
    });
    if let Some(payloads) = &text.payloads {
        params["payloads_b64url"] = json!(encode(payloads));
    }
    if let Some(card) = &text.envelope {
        params["envelope"] = json!({
            "envelope_b64url": URL_SAFE_NO_PAD.encode(&card.envelope),
            "statements_b64url": encode(&card.statements),
        });
    }
    if let Some(statement) = &text.tap_statement {
        params["tap_statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(statement));
    }
    if let Some(denies) = &text.denies {
        let entry = |deny: &LiftedDocuments| {
            json!({
                "record_b64url": URL_SAFE_NO_PAD.encode(&deny.record),
                "payload_b64url": URL_SAFE_NO_PAD.encode(&deny.payload),
            })
        };
        params["denies"] = json!(denies.iter().map(entry).collect::<Vec<_>>());
    }
    params
}

fn not_signable(detail: Value) -> Value {
    let mut refused = error("text_not_signable", "permanent");
    if !detail.is_null() {
        refused["error"]["detail"] = detail;
    }
    refused
}

fn error(code: &str, class: &str) -> Value {
    json!({"error": {"code": code, "class": class}})
}

fn verified(reply: &Value, input: &[u8], public_key: &[u8]) -> Vec<u8> {
    let signature = reply["signature_b64url"]
        .as_str()
        .unwrap_or_else(|| panic!("no signature: {reply}"));
    let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    credentials_core::agent_secret::verify_approval_signature(input, &signature, public_key)
        .unwrap();
    signature
}

// ---- who may call -----------------------------------------------------------------------

#[tokio::test]
async fn approver_calls_answer_only_this_computers_marked_alfonso() {
    let mut rig = Rig::new(101);
    rig.create().await;
    let text = texts::permission(&"ab".repeat(32), texts::one_bot());
    for method in [
        STATUS,
        CREATE,
        SIGN,
        TRANSFER_ALLOW,
        DELETE,
        TAP_STATUS,
        TAP_CREATE,
        TAP_SIGN,
        TAP_DELETE,
    ] {
        for channel in [UNMARKED, PAIRED_APP, PHONE, SCOPED, MODULE, CALLOSUM] {
            // Malformed parameters get the same answer: nothing read them.
            for params in [json!({}), json!({"extra":true}), params(&text)] {
                let reply = rig.call_on(channel, method, params).await;
                assert_eq!(
                    reply,
                    (FrameType::Response, uniform_not_found()),
                    "{channel} {method}"
                );
            }
        }
    }
    assert!(rig.asked().is_empty());
    assert_eq!(rig.call(STATUS, json!({})).await["state"], "held");
    // Nobody else made a second key, and nobody else deletes the one that Alfonso makes.
    assert!(rig.audited("approver_tap_key_create").is_empty());
    rig.create_tap_key().await;
    for channel in [UNMARKED, PAIRED_APP, PHONE, SCOPED, MODULE, CALLOSUM] {
        rig.call_on(channel, TAP_DELETE, json!({})).await;
    }
    assert_eq!(rig.call(TAP_STATUS, json!({})).await["state"], "held");
}

#[tokio::test]
async fn approver_parameters_are_closed() {
    let mut rig = Rig::new(102);
    let key = fingerprint(&rig.create().await);
    let good = params(&texts::permission(&key, texts::one_bot()));
    let with = |member: &str, value: Value| {
        let mut changed = good.clone();
        changed[member] = value;
        changed
    };
    let mut without_statements = good.clone();
    without_statements
        .as_object_mut()
        .unwrap()
        .remove("statements_b64url");
    let one = good["statements_b64url"][0].clone();
    let with_envelope = |records: usize| {
        let mut params = with("statements_b64url", json!(vec![one.clone(); records]));
        params["envelope"] = json!({"envelope_b64url":"AA", "statements_b64url":vec!["AA"; 16]});
        params
    };
    for (method, params) in [
        (STATUS, json!({"extra":true})),
        (CREATE, json!({"extra":true})),
        (DELETE, json!({"extra":true})),
        (TAP_STATUS, json!({"extra":true})),
        (TAP_CREATE, json!({"extra":true})),
        (TAP_DELETE, json!({"extra":true})),
        (TAP_CREATE, json!([])),
        (TAP_SIGN, json!({})),
        (TRANSFER_ALLOW, json!({})),
        (
            TRANSFER_ALLOW,
            json!({"statement_b64url":"AA","extra":true}),
        ),
        (TAP_SIGN, json!(["AA", "AA", "AA"])),
        (
            TAP_SIGN,
            json!({"input_b64url":"AA", "statement_b64url":"AA"}),
        ),
        (
            TAP_SIGN,
            json!({"input_b64url":"AA", "statement_b64url":"AA", "payload_b64url":"!"}),
        ),
        (
            TAP_SIGN,
            json!({"input_b64url":"AA", "statement_b64url":"AA", "payload_b64url":"AA",
                "everyday":true}),
        ),
        (SIGN, with("tap_statement_b64url", Value::Null)),
        (SIGN, with("tap_statement_b64url", json!("not base64!"))),
        (SIGN, with("tap_statement_b64url", json!(["AA"]))),
        (SIGN, with("denies", Value::Null)),
        (SIGN, with("denies", json!(["AA"]))),
        (SIGN, with("denies", json!([{"record_b64url":"AA"}]))),
        (
            SIGN,
            with(
                "denies",
                json!([{"record_b64url":"AA", "payload_b64url":"not base64!"}]),
            ),
        ),
        (
            SIGN,
            with(
                "denies",
                json!([{"record_b64url":"AA", "payload_b64url":"AA", "id":"AA"}]),
            ),
        ),
        (
            TAP_SIGN,
            json!({"input_b64url":"AA", "statement_b64url":"AA", "payload_b64url":"AA",
                "denies":[]}),
        ),
        (STATUS, json!([])),
        (SIGN, json!({})),
        (SIGN, json!([])),
        (SIGN, without_statements),
        (SIGN, with("extra", json!(true))),
        (SIGN, with("payloads_b64url", Value::Null)),
        (SIGN, with("payloads_b64url", json!(["not base64!"]))),
        (
            SIGN,
            with("payload_b64url", good["payloads_b64url"][0].clone()),
        ),
        (SIGN, with("envelope", Value::Null)),
        (SIGN, with("envelope", json!({"envelope_b64url":"AA"}))),
        (
            SIGN,
            with(
                "envelope",
                json!({"envelope_b64url":"AA", "statements_b64url":[]}),
            ),
        ),
        (
            SIGN,
            with(
                "envelope",
                json!({"envelope_b64url":"AA", "statements_b64url":vec!["AA"; 17]}),
            ),
        ),
        (SIGN, with_envelope(64)),
        (SIGN, with("input_b64url", json!("not base64!"))),
        (SIGN, with("statements_b64url", json!([]))),
        (
            SIGN,
            with("statements_b64url", json!(vec![one.clone(); 65])),
        ),
    ] {
        let (kind, body) = rig.call_on(DESKTOP, method, params.clone()).await;
        assert_eq!(kind, FrameType::Error, "{method} {params}");
        assert_eq!(body["code"], "invalid_params");
    }
    // As many as a card can have are read, and refused for not belonging to this text.
    for params in [
        with("statements_b64url", json!(vec![&one; 64])),
        with_envelope(63),
    ] {
        assert_eq!(rig.call(SIGN, params).await, not_signable(Value::Null));
    }
    assert!(rig.asked().is_empty());
    assert!(rig.signatures().is_empty());
}

// ---- nobody signs without a person's answer here -----------------------------------------

#[tokio::test]
async fn approver_signs_only_what_a_person_confirmed_at_this_computer() {
    let mut rig = Rig::new(103);
    let public_key = rig.create().await;
    let text = texts::permission(&fingerprint(&public_key), texts::one_bot());

    let changed = |member: &str, value: Value| {
        let mut reply = yes_here();
        reply[member] = value;
        reply
    };
    let without = |member: &str| {
        let mut reply = yes_here();
        reply.as_object_mut().unwrap().remove(member);
        reply
    };
    let unavailable = || error("operator_presence_unavailable", "transient");
    let declined = || error("operator_declined", "permanent");
    let presence = error_codes::OPERATOR_PRESENCE_UNAVAILABLE;
    for (reply, expected) in [
        // Answered on a phone or on another computer.
        (
            changed("answered_at", json!("paired_device")),
            unavailable(),
        ),
        (changed("answered_at", json!("new_place")), unavailable()),
        (changed("answered_at", Value::Null), unavailable()),
        (without("answered_at"), unavailable()),
        // Confirmed without a person.
        (changed("interactive", json!(false)), unavailable()),
        (changed("interactive", json!("true")), unavailable()),
        (without("interactive"), unavailable()),
        // What services before these members send.
        (
            json!({"op":"operator.confirm", "outcome":"confirmed"}),
            unavailable(),
        ),
        (changed("outcome", json!("declined")), unavailable()),
        (changed("unknown", json!(true)), unavailable()),
        (json!({}), unavailable()),
        (
            no_answer(error_codes::OPERATOR_DECLINED, "person"),
            declined(),
        ),
        (
            no_answer(error_codes::OPERATOR_DECLINED, "backoff"),
            declined(),
        ),
        (no_answer(presence, "no_presence"), unavailable()),
        (no_answer(presence, "timeout"), unavailable()),
        (no_answer(presence, "a new reason"), unavailable()),
        (
            json!({"code":presence, "message":"no reason"}),
            unavailable(),
        ),
        (
            no_answer(presence, "account_without_password"),
            error("account_password_missing", "permanent"),
        ),
        (
            no_answer(error_codes::OPERATOR_SUMMARY_INVALID, "too long"),
            unavailable(),
        ),
    ] {
        rig.answer_with(reply.clone());
        assert_eq!(rig.sign(&text).await, expected, "{reply}");
        assert_eq!(rig.asked().len(), 1);
        assert!(rig.signatures().is_empty(), "{reply}");
    }

    rig.answer_with(yes_here());
    let reply = rig.sign(&text).await;
    verified(&reply, &text.input, &public_key);
    let question = "Allow Cedar (agent …4444) to use the bot github_app:20418 in \
        example-org/demo until you revoke it. Allowed: Change, Read, Send";
    assert_eq!(
        rig.asked(),
        [json!({
            "op":"operator.confirm", "summary":question, "route_channel":DESKTOP,
            "route_epoch":1, "answer_at":"this_computer",
        })]
    );
    let signed = rig.signatures();
    assert_eq!(signed.len(), 1);
    assert_eq!(
        signed[0].payload_hash.as_deref(),
        Some(fingerprint(&text.input).as_str())
    );
}

#[tokio::test]
async fn approver_asks_nobody_when_the_service_cannot_ask() {
    let (surface, admin, _, _, _root) = scoped_rig_with_db(104);
    let request = OperatorConfirmRequest::new("Allow it?", 1, 1);
    assert_eq!(
        confirm_here(admin.desktop_confirmation(), request.clone(), SIGN).await,
        Err(HereRefusal::Unavailable)
    );
    drop(surface);
    // A provider that knows only the ordinary question.
    struct Ordinary;
    #[async_trait::async_trait]
    impl OperatorConfirmation for Ordinary {
        async fn confirm(
            &self,
            _: OperatorConfirmRequest,
        ) -> Result<subc_protocol::session::OperatorConfirmReply, ConfirmFailure> {
            panic!("an ordinary question can be answered from a phone")
        }
    }
    assert_eq!(
        confirm_here(Some(&Ordinary), request, SIGN).await,
        Err(HereRefusal::Unavailable)
    );
}

/// An older service would ignore where the question belongs and ask the phones, too.
#[tokio::test]
async fn approver_asks_nobody_without_the_services_answer_at_capability() {
    let mut rig = Rig::without_service(118);
    let text = texts::permission(&fingerprint(&rig.create().await), texts::one_bot());
    let (writer, mut frames) = mpsc::channel(1);
    let control = crate::federation::outbound::RegistrationClaims::new(writer);
    control.note_capabilities(&[
        "operator-confirm-answer-at/v2".to_owned(),
        subc_protocol::config::CONFIG_GATE_CAPABILITY.to_owned(),
    ]);
    rig.admin
        .attach_desktop_confirmation(Arc::new(control.clone()));
    assert_eq!(
        rig.sign(&text).await,
        error("operator_presence_unavailable", "transient")
    );
    assert!(frames.try_recv().is_err());
    assert!(rig.signatures().is_empty());
}

/// The question goes out and comes back on the vault's own control connection unchanged.
#[tokio::test]
async fn approver_question_crosses_the_control_connection_with_its_place() {
    let (writer, mut frames) = mpsc::channel(1);
    let control = crate::federation::outbound::RegistrationClaims::new(writer);
    control.note_capabilities(&["operator-confirm-answer-at/v1".to_owned()]);
    let phone = json!({"op":"operator.confirm", "outcome":"confirmed",
        "answered_at":"paired_device", "interactive":true});
    for (reply, expected) in [(yes_here(), Ok(())), (phone, Err(HereRefusal::Unavailable))] {
        let ask = confirm_here(
            Some(&control),
            OperatorConfirmRequest::new("Allow it?", DESKTOP, 1),
            SIGN,
        );
        let answer = async {
            let frame = frames.recv().await.unwrap();
            let sent: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(sent["answer_at"], "this_computer");
            assert_eq!(sent["summary"], "Allow it?");
            // A named kind could be confirmed without a question.
            assert!(sent.get("kind").is_none() && sent.get("operation").is_none());
            let reply = Frame::build(
                FrameType::Response,
                crate::control_flags(),
                0,
                0,
                frame.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            )
            .unwrap();
            assert!(control.dispatch(&reply));
        };
        let (confirmed, ()) = tokio::join!(ask, answer);
        assert_eq!(confirmed, expected);
    }
}

#[tokio::test]
async fn approver_signature_waits_for_the_answer() {
    let mut rig = Rig::new(105);
    let public_key = rig.create().await;
    let text = texts::permission(&fingerprint(&public_key), texts::one_bot());
    let mut questions = rig.hold();
    rig.request(DESKTOP, 7, SIGN, &params(&text)).await;
    let question = questions.recv().await.unwrap();
    assert!(rig.signatures().is_empty());
    assert!(rig.replies.try_recv().is_err());
    question.answer.send(()).unwrap();
    let (_, body) = rig.reply().await;
    verified(&body["result"], &text.input, &public_key);
    assert_eq!(rig.signatures().len(), 1);
}

/// One answer gives one signature, of the text that was asked about.
#[tokio::test]
async fn approver_answers_belong_to_one_text_and_one_signature() {
    let mut rig = Rig::new(106);
    let public_key = rig.create().await;
    let fp = fingerprint(&public_key);
    let first = texts::permission(&fp, texts::bots(2));
    // The same question: only the second row differs.
    let mut other = texts::bots(3);
    other.rows.remove(1);
    let second = texts::permission(&fp, other);
    assert_ne!(first.input, second.input);

    let mut questions = rig.hold();
    rig.request(DESKTOP, 7, SIGN, &params(&first)).await;
    let first_question = questions.recv().await.unwrap();
    rig.request(DESKTOP, 8, SIGN, &params(&second)).await;
    let second_question = questions.recv().await.unwrap();
    let asked = rig.asked();
    assert_eq!(asked[0]["summary"], asked[1]["summary"]);

    first_question.answer.send(()).unwrap();
    let (_, body) = rig.reply().await;
    verified(&body["result"], &first.input, &public_key);
    assert_eq!(rig.signatures().len(), 1);
    assert!(rig.replies.try_recv().is_err());

    second_question.answer.send(()).unwrap();
    let (_, body) = rig.reply().await;
    verified(&body["result"], &second.input, &public_key);
    let hashes: HashSet<_> = rig
        .signatures()
        .into_iter()
        .map(|row| row.payload_hash.unwrap())
        .collect();
    assert_eq!(
        hashes,
        HashSet::from([fingerprint(&first.input), fingerprint(&second.input)])
    );

    // The same text again asks again.
    rig.request(DESKTOP, 9, SIGN, &params(&first)).await;
    let again = questions.recv().await.unwrap();
    assert_eq!(rig.signatures().len(), 2);
    drop(again.answer);
}

#[tokio::test]
async fn approver_cancel_or_a_closed_route_withdraws_the_question_unsigned() {
    for cancel in [true, false] {
        let mut rig = Rig::new(107);
        let text = texts::permission(&fingerprint(&rig.create().await), texts::one_bot());
        let mut questions = rig.hold();
        rig.request(DESKTOP, 7, SIGN, &params(&text)).await;
        let Held { answer, withdrawn } = questions.recv().await.unwrap();
        let ty = if cancel {
            FrameType::Cancel
        } else {
            FrameType::Goodbye
        };
        rig.send(ty, DESKTOP, 7, Vec::new()).await;
        // The question is gone, not merely unanswered.
        assert!(withdrawn.await.is_err());
        assert!(answer.send(()).is_err());
        if cancel {
            let (kind, _) = rig.reply().await;
            assert_eq!(kind, FrameType::Error);
            assert_eq!(rig.call(STATUS, json!({})).await["state"], "held");
        } else {
            assert!(rig.replies.try_recv().is_err());
        }
        assert!(rig.signatures().is_empty(), "cancel: {cancel}");
    }
}

/// A card is one question and one signature, over all its parts as they were asked about.
#[tokio::test]
async fn approver_signs_a_whole_card_after_one_question() {
    let mut rig = Rig::new(123);
    let public_key = rig.create().await;
    let fp = fingerprint(&public_key);
    let card = texts::card(&fp, texts::six_grants(), None);
    // The question can't tell these two apart: only the last record differs.
    let mut grants = texts::six_grants();
    grants[5].expires_at_ms = Some(NOW + 86_400_000);
    let changed = texts::card(&fp, grants, None);
    assert_eq!(card.statements[..5], changed.statements[..5]);
    assert_ne!(card.input, changed.input);

    let mut questions = rig.hold();
    rig.request(DESKTOP, 7, SIGN, &params(&card)).await;
    let question = questions.recv().await.unwrap();
    rig.request(DESKTOP, 8, SIGN, &params(&changed)).await;
    let other_question = questions.recv().await.unwrap();
    let asked = rig.asked();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0]["summary"], asked[1]["summary"]);
    question.answer.send(()).unwrap();
    let (_, body) = rig.reply().await;
    assert_eq!(body["result"].as_object().unwrap().len(), 1);
    let signature = verified(&body["result"], &card.input, &public_key);
    assert!(credentials_core::agent_secret::verify_approval_signature(
        &changed.input,
        &signature,
        &public_key
    )
    .is_err());
    assert_eq!(rig.signatures().len(), 1);
    assert!(rig.asked().is_empty() && questions.try_recv().is_err());
    // Nobody answers the other question, and the first answer doesn't count for it.
    drop(other_question);
    let (_, body) = rig.reply().await;
    assert_eq!(
        body["result"],
        error("operator_presence_unavailable", "transient")
    );

    // A changed record under the text that was made for the others is refused unasked, and
    // nothing of the card is signed.
    let mut mixed = card.clone();
    mixed.statements[5] = changed.statements[5].clone();
    mixed.payloads = changed.payloads.clone();
    assert_eq!(rig.sign(&mixed).await, not_signable(Value::Null));
    let mut bad = card.clone();
    bad.payloads.as_mut().unwrap()[3].push(b' ');
    assert_eq!(rig.sign(&bad).await, not_signable(json!({"index": 3})));
    assert!(rig.asked().is_empty());
    assert_eq!(rig.signatures().len(), 1);
}

/// The answer and the end of the route arrive together.
#[tokio::test]
async fn approver_does_not_sign_for_a_route_that_ended_during_the_answer() {
    let mut rig = Rig::new(108);
    let text = texts::permission(&fingerprint(&rig.create().await), texts::one_bot());
    let mut questions = rig.hold();
    let decoded = sign_params(&params(&text)).unwrap();
    let header = Frame::build_with_version(
        subc_protocol::PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        DESKTOP,
        1,
        7,
        Vec::new(),
    )
    .unwrap()
    .header;
    let signing = sign(&rig.surface, &rig.admin, header, decoded, || false);
    let answer = async {
        questions.recv().await.unwrap().answer.send(()).unwrap();
    };
    let (signed, ()) = tokio::join!(signing, answer);
    assert!(matches!(signed.unwrap(), Ok(None)));
    assert!(rig.signatures().is_empty());
}

#[tokio::test]
async fn approver_refuses_texts_before_any_question() {
    let mut rig = Rig::new(109);
    let text = texts::permission(&"cd".repeat(32), texts::one_bot());
    assert_eq!(
        rig.sign(&text).await,
        error("approver_key_missing", "permanent")
    );
    let fp = fingerprint(&rig.create().await);
    for (name, foreign) in texts::every_kind(&"cd".repeat(32)) {
        let detail = match foreign.envelope {
            Some(_) => json!({"part": "envelope"}),
            None => Value::Null,
        };
        assert_eq!(rig.sign(&foreign).await, not_signable(detail), "{name}");
    }
    for (name, mut wrong) in texts::every_kind(&fp) {
        wrong.statements[0].push(b' ');
        let detail = match wrong.payloads {
            Some(_) => json!({"index": 0}),
            None => Value::Null,
        };
        assert_eq!(rig.sign(&wrong).await, not_signable(detail), "{name}");
    }
    assert!(rig.asked().is_empty());
    assert!(rig.signatures().is_empty());
}

/// A name comes from the row with this Fonso's id, or not at all.
#[tokio::test]
async fn approver_question_names_the_right_fonso_or_none() {
    let mut rig = Rig::new(121);
    let text = texts::permission(&fingerprint(&rig.create().await), texts::one_bot());
    let whole = format!("Allow Fonso {} to use ", texts::AGENT);
    let named = "Allow Cedar (agent …4444) to use ".to_owned();
    let twin = "agent_9999999999994444";
    let mut damaged = fonso_list(&[(texts::AGENT, "Cedar")]);
    damaged["agents"]
        .as_array_mut()
        .unwrap()
        .insert(0, json!(7));
    let unavailable = || Err(OutboundError::Unavailable("no reply".into()));
    for (reply, start) in [
        (
            Ok(fonso_list(&[(twin, "Oak"), (texts::AGENT, "Cedar")])),
            &named,
        ),
        (Ok(damaged), &named),
        // Only others are known.
        (Ok(fonso_list(&[(twin, "Oak")])), &whole),
        // The name and the end of the id would fit both.
        (
            Ok(fonso_list(&[(texts::AGENT, "Cedar"), (twin, "Cedar")])),
            &whole,
        ),
        (Ok(fonso_list(&[(texts::AGENT, "Cedar\nOak")])), &whole),
        (Ok(fonso_list(&[(texts::AGENT, &"n".repeat(41))])), &whole),
        (Ok(json!({"unchanged":true})), &whole),
        (unavailable(), &whole),
    ] {
        rig.fonsos.lock().unwrap().reply = reply.clone();
        let signed = rig.sign(&text).await;
        assert!(signed.get("signature_b64url").is_some(), "{reply:?}");
        let asked = rig.asked();
        let question = asked[0]["summary"].as_str().unwrap();
        assert!(question.starts_with(start.as_str()), "{question}");
    }

    // Nobody looks up a name for a text that names no Fonso, or that isn't signable.
    rig.fonsos.lock().unwrap().calls = 0;
    let fp = fingerprint(&rig.create().await);
    rig.sign(&texts::passkey(&fp, MEMBER, "0123456789abcdef"))
        .await;
    rig.sign(&texts::permission(&"cd".repeat(32), texts::one_bot()))
        .await;
    assert_eq!(rig.fonsos.lock().unwrap().calls, 0);
}

/// The last moment at which a name still counts, and the first one at which it doesn't.
#[tokio::test(start_paused = true)]
async fn approver_question_waits_two_seconds_for_a_name_and_no_longer() {
    let mut rig = Rig::new(122);
    let public_key = rig.create().await;
    let text = texts::permission(&fingerprint(&public_key), texts::one_bot());
    let never = Duration::from_secs(1_000_000);
    for (after, named) in [
        (Duration::from_millis(1_999), true),
        (Duration::from_millis(2_001), false),
        (never, false),
    ] {
        rig.fonsos.lock().unwrap().after = after;
        let started = tokio::time::Instant::now();
        // The rig gives up on a reply after a minute of the paused clock.
        let reply = rig.sign(&text).await;
        verified(&reply, &text.input, &public_key);
        assert!(started.elapsed() < Duration::from_secs(3), "{after:?}");
        let asked = rig.asked();
        let question = asked[0]["summary"].as_str().unwrap();
        assert_eq!(question.starts_with("Allow Cedar "), named, "{question}");
    }
}

// ---- making, registering, deleting -------------------------------------------------------

#[tokio::test]
async fn approver_key_is_held_only_once_connected_devices_lists_it() {
    let mut rig = Rig::new(110);
    let none = json!({"state":"none"});
    assert_eq!(rig.call(STATUS, json!({})).await, none);
    let unavailable = error("approver_registration_unavailable", "transient");
    let refused = error("approver_registration_refused", "permanent");
    let mut replaced = refused.clone();
    replaced["error"]["detail"] = json!({"fingerprint":"ef".repeat(32)});
    let text = texts::permission(&"cd".repeat(32), texts::one_bot());
    for (refuse, expected) in [
        (("fed_not_ready", Value::Null), &unavailable),
        (("fed_target_unavailable", Value::Null), &unavailable),
        (("a_new_code", Value::Null), &unavailable),
        (("fed_not_authorized", Value::Null), &refused),
        (("fed_bad_request", Value::Null), &refused),
        (
            (
                "fed_approval_key_exists",
                json!({"fingerprint":"ef".repeat(32)}),
            ),
            &replaced,
        ),
        // Only a fingerprint is passed on.
        (
            ("fed_approval_key_exists", json!({"fingerprint":"a name"})),
            &refused,
        ),
    ] {
        rig.devices.lock().unwrap().refuse = Some(refuse.clone());
        assert_eq!(&rig.call(CREATE, json!({})).await, expected, "{}", refuse.0);
        assert_eq!(rig.call(STATUS, json!({})).await, none);
        assert_eq!(
            rig.sign(&text).await,
            error("approver_key_missing", "permanent")
        );
    }
    rig.devices.lock().unwrap().refuse = None;
    rig.devices.lock().unwrap().down = true;
    assert_eq!(rig.call(CREATE, json!({})).await, unavailable);
    rig.devices.lock().unwrap().down = false;

    // The first try made the key; the others went on with it.
    let calls = std::mem::take(&mut rig.devices.lock().unwrap().calls);
    let keys: HashSet<_> = calls
        .iter()
        .map(|call| call["params"]["public_key_b64url"].to_string())
        .collect();
    assert_eq!((calls.len(), keys.len()), (8, 1));
    let public_key = rig.create().await;
    assert_eq!(rig.audited("approver_key_create").len(), 1);
    assert_eq!(
        rig.store.fleet_desktop_key().unwrap(),
        Some(public_key.clone())
    );
    // Registering again repairs nothing here, and changes nothing.
    assert_eq!(rig.create().await, public_key);
    assert_eq!(rig.devices.lock().unwrap().calls.len(), 2);
    assert_eq!(rig.audited("approver_key_create").len(), 1);
    assert!(rig.asked().is_empty());
}

/// The recorded calls of Connected Devices, through the vault's own client.
#[tokio::test]
async fn approver_registration_replays_connected_devices_samples() {
    const SUMS: &str = include_str!(
        "../../credentials-module/tests/fixtures/callosum/vault-approval-key/SHA256SUMS"
    );
    const CASES: &str = include_str!(
        "../../credentials-module/tests/fixtures/callosum/vault-approval-key/cases.json"
    );
    const README: &str = include_str!(
        "../../credentials-module/tests/fixtures/callosum/vault-approval-key/README.md"
    );
    assert_eq!(
        fingerprint(SUMS.as_bytes()),
        "24fd89559d42425e2821a054762e0bb7b3365011c4f7a0af12cefda30487ce29"
    );
    assert_eq!(
        SUMS,
        format!(
            "{}  README.md\n{}  cases.json\n",
            fingerprint(README.as_bytes()),
            fingerprint(CASES.as_bytes())
        )
    );
    let samples: Value = serde_json::from_str(CASES).unwrap();
    let cases = samples["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);

    let (surface, _, _, _, _root) = scoped_rig_with_db(119);
    let current = Arc::new(Mutex::new(Value::Null));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let (case, requests) = (Arc::clone(&current), Arc::clone(&sent));
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new(move |call| {
            let bytes = crate::federation::outbound::encode_request_body(&call.request).unwrap();
            requests.lock().unwrap().push(bytes);
            let case = case.lock().unwrap();
            let reply = match case.get("error") {
                None => Ok(case["reply"].clone()),
                Some(error) => Err(OutboundError::ModuleRefused {
                    code: error["code"].as_str().unwrap().into(),
                    message: error["message"].as_str().unwrap().into(),
                    refusal: Some(error.clone()),
                }),
            };
            Box::pin(std::future::ready(reply))
        }))
        .is_ok());
    let callosum = surface.fleet_carrier.callosum(None);
    for sample in cases {
        *current.lock().unwrap() = sample.clone();
        let (request, name) = (&sample["request"], sample["name"].as_str().unwrap());
        if request["method"] == REGISTER {
            let key = request["params"]["public_key_b64url"].as_str().unwrap();
            let public_key = URL_SAFE_NO_PAD.decode(key).unwrap();
            let key = HeldApproverKey {
                fingerprint: fingerprint(&public_key),
                public_key,
                registered: false,
            };
            match (register(&callosum, &key, &[]).await, sample.get("error")) {
                (Ok(()), None) => assert_eq!(sample["reply"]["fingerprint"], key.fingerprint),
                (Err(refusal), Some(error)) => assert_eq!(
                    refusal.body(),
                    json!({"error":{"code":"approver_registration_refused", "class":"permanent",
                        "detail":error["detail"]}}),
                ),
                (outcome, _) => panic!("{name}: {outcome:?}"),
            }
        } else {
            let fingerprint = request["params"]["fingerprint"].as_str().unwrap();
            assert!(unregister(&callosum, fingerprint).await, "{name}");
        }
        assert_eq!(
            sent.lock().unwrap().pop().unwrap(),
            serde_json::to_vec(request).unwrap(),
            "{name}"
        );
    }
    assert!(sent.lock().unwrap().is_empty());
}

/// Alfonso registered a key of its own with Connected Devices, and the vault hasn't heard.
#[tokio::test]
async fn approver_key_steps_back_when_another_key_is_registered() {
    let mut rig = Rig::new(120);
    let own = fingerprint(&rig.create().await);
    let other = "ef".repeat(32);
    rig.devices.lock().unwrap().listed = Some(other.clone());
    rig.devices.lock().unwrap().calls.clear();
    let mut refused = error("approver_registration_refused", "permanent");
    refused["error"]["detail"] = json!({"fingerprint": other});
    assert_eq!(rig.call(CREATE, json!({})).await, refused);
    assert_eq!(rig.call(STATUS, json!({})).await, json!({"state":"none"}));
    assert_eq!(rig.store.fleet_desktop_key().unwrap(), None);
    let text = texts::permission(&own, texts::one_bot());
    assert_eq!(
        rig.sign(&text).await,
        error("approver_key_missing", "permanent")
    );
    // Deleting the vault's key asks only about that one, so the other stays.
    assert_eq!(rig.call(DELETE, json!({})).await, json!({"state":"none"}));
    let devices = rig.devices.lock().unwrap();
    assert_eq!(devices.listed.as_deref(), Some("ef".repeat(32).as_str()));
    let removals: Vec<_> = devices
        .calls
        .iter()
        .filter(|call| call["method"] == REMOVE)
        .map(|call| call["params"]["fingerprint"].clone())
        .collect();
    assert_eq!(removals, [json!(own)]);
}

/// Every place where making the key can break off leaves none or one that works later.
#[tokio::test]
async fn approver_key_survives_a_creation_that_broke_off() {
    // After the vault kept the key, before Connected Devices heard of it.
    let mut rig = Rig::new(111);
    let kept = rig
        .store
        .keep_approver_key(MACHINE, NewApproverKey::from_scalar_for_test(&SCALAR))
        .unwrap();
    assert_eq!(rig.call(STATUS, json!({})).await, json!({"state":"none"}));
    assert_eq!(rig.create().await, kept.public_key);

    // After Connected Devices listed it, before the vault did.
    let mut rig = Rig::new(112);
    let kept = rig
        .store
        .keep_approver_key(MACHINE, NewApproverKey::from_scalar_for_test(&SCALAR))
        .unwrap();
    rig.devices.lock().unwrap().listed = Some(kept.fingerprint.clone());
    assert_eq!(rig.call(STATUS, json!({})).await, json!({"state":"none"}));
    assert_eq!(rig.create().await, kept.public_key);
    let text = texts::permission(&kept.fingerprint, texts::one_bot());
    verified(&rig.sign(&text).await, &text.input, &kept.public_key);
}

#[tokio::test(start_paused = true)]
async fn approver_key_deletion_repeats_the_withdrawal_until_it_gets_through() {
    let mut rig = Rig::new(113);
    let old = fingerprint(&rig.create().await);
    let task = crate::AbortOnDrop(tokio::spawn(run_withdrawals(
        Arc::clone(&rig.surface),
        None,
        Duration::from_secs(60),
    )));
    rig.surface.approver_key.pass_completed.notified().await;
    rig.devices.lock().unwrap().down = true;
    assert_eq!(rig.call(DELETE, json!({})).await, json!({"state":"none"}));
    assert_eq!(rig.call(STATUS, json!({})).await, json!({"state":"none"}));
    assert!(rig.store.approver_key(MACHINE).unwrap().is_none());
    assert_eq!(rig.store.fleet_desktop_key().unwrap(), None);
    // The task tries at once, and again while Connected Devices stays away.
    for _ in 0..2 {
        rig.surface.approver_key.pass_completed.notified().await;
        assert_eq!(
            rig.store.approver_key_withdrawals().unwrap(),
            std::slice::from_ref(&old)
        );
    }
    rig.devices.lock().unwrap().down = false;
    rig.surface.approver_key.pass_completed.notified().await;
    assert!(rig.store.approver_key_withdrawals().unwrap().is_empty());
    assert_eq!(rig.devices.lock().unwrap().listed, None);
    let last = rig.devices.lock().unwrap().calls.last().cloned();
    assert_eq!(
        last,
        Some(json!({"method":REMOVE, "params":{"fingerprint":old}}))
    );
    drop(task);

    // Without a key there's nothing to do, and no row says otherwise.
    assert_eq!(rig.call(DELETE, json!({})).await, json!({"state":"none"}));
    assert_eq!(rig.audited("approver_key_delete").len(), 1);
    assert!(rig.asked().is_empty());
}

/// The vault's own destroyed key stands in the way only until it is withdrawn.
#[tokio::test]
async fn approver_key_can_be_made_again_after_a_deletion() {
    let mut rig = Rig::new(114);
    let old = fingerprint(&rig.create().await);
    rig.devices.lock().unwrap().down = true;
    rig.call(DELETE, json!({})).await;
    rig.devices.lock().unwrap().down = false;
    // Connected Devices refuses the withdrawal and still lists the old key.
    rig.devices.lock().unwrap().refuse = Some((
        "fed_approval_key_exists",
        json!({"fingerprint": old.clone()}),
    ));
    assert_eq!(
        rig.call(CREATE, json!({})).await,
        error("approver_registration_unavailable", "transient")
    );
    rig.devices.lock().unwrap().refuse = None;
    rig.create().await;
    assert!(rig.store.approver_key_withdrawals().unwrap().is_empty());
}

// ---- the second key, for everyday permissions ---------------------------------------------

fn error_of(reply: &Value) -> &Value {
    &reply["error"]["code"]
}

/// It counts nowhere before the first key has signed for it, so making it is no event for
/// the person or for Connected Devices.
#[tokio::test]
async fn approver_tap_key_is_made_and_deleted_without_a_question_or_a_registration() {
    let mut rig = Rig::new(121);
    let none = json!({"state":"none"});
    assert_eq!(rig.call(TAP_STATUS, json!({})).await, none);
    // On a computer whose first key isn't in the vault.
    let tap = rig.create_tap_key().await;
    let held = json!({"state":"held", "public_key_b64url":URL_SAFE_NO_PAD.encode(&tap)});
    assert_eq!(rig.call(TAP_CREATE, json!({})).await, held);
    assert_eq!(rig.call(TAP_STATUS, json!({})).await, held);
    assert_eq!(rig.call(STATUS, json!({})).await, none);
    assert_eq!(rig.call(TAP_DELETE, json!({})).await, none);
    assert_eq!(rig.call(TAP_DELETE, json!({})).await, none);
    assert_eq!(rig.call(TAP_STATUS, json!({})).await, none);
    assert!(rig.asked().is_empty());
    assert!(rig.devices.lock().unwrap().calls.is_empty());
    assert!(rig.store.approver_key_withdrawals().unwrap().is_empty());
    assert_eq!(rig.audited("approver_tap_key_create").len(), 1);
    assert_eq!(rig.audited("approver_tap_key_delete").len(), 1);
}

/// Connected Devices takes the second key only with its own signature over the statement
/// that the first key signs. The desktop app gets both parts here and asks nobody for them.
#[tokio::test]
async fn approver_tap_key_proves_itself_for_the_registered_first_key() {
    let mut rig = Rig::new(127);
    let first = rig.create().await;
    let tap = rig.create_tap_key().await;
    let statement =
        credentials_core::store::approver_key::tap_key_statement(&fingerprint(&first), &tap);
    rig.asked();
    let status = rig.call(TAP_STATUS, json!({})).await;
    assert_eq!(status.as_object().unwrap().len(), 4, "{status}");
    assert_eq!(
        status["statement_b64url"],
        json!(URL_SAFE_NO_PAD.encode(&statement))
    );
    let proof = json!({"signature_b64url": status["tap_key_signature_b64url"]});
    verified(&proof, &statement, &tap);
    assert_eq!(rig.call(TAP_CREATE, json!({})).await, status);
    assert!(rig.asked().is_empty());
    assert!(rig.signatures().is_empty());
}

#[tokio::test]
async fn approver_tap_key_ends_with_the_first_key_on_every_route_that_ends_it() {
    for (seed, way) in [
        (122, DELETE),
        (123, "fleet.desktop_key_remove"),
        // Alfonso asks for its key while Connected Devices already lists another one.
        (124, CREATE),
    ] {
        let mut rig = Rig::new(seed);
        rig.create().await;
        rig.create_tap_key().await;
        if way == CREATE {
            rig.devices.lock().unwrap().listed = Some("ef".repeat(32));
        }
        rig.call(way, json!({})).await;
        assert_eq!(
            rig.call(TAP_STATUS, json!({})).await,
            json!({"state":"none"}),
            "{way}"
        );
        assert_eq!(rig.audited("approver_tap_key_delete").len(), 1, "{way}");
    }
}

#[tokio::test]
async fn approver_signs_a_card_and_the_second_key_after_one_question() {
    let mut rig = Rig::new(125);
    let public_key = rig.create().await;
    let tap = rig.create_tap_key().await;
    let fp = fingerprint(&public_key);
    let statement = credentials_core::store::approver_key::tap_key_statement(&fp, &tap);
    let mut card = texts::permission(&fp, texts::one_bot());
    card.tap_statement = Some(statement.clone());

    // No, and no person at this computer: neither signature.
    for (reply, code) in [
        (
            no_answer(error_codes::OPERATOR_DECLINED, "person"),
            "operator_declined",
        ),
        (json!({}), "operator_presence_unavailable"),
    ] {
        rig.answer_with(reply);
        let refused = rig.sign(&card).await;
        assert_eq!(error_of(&refused), code);
        assert_eq!(refused.as_object().unwrap().len(), 1);
        assert_eq!(rig.asked().len(), 1);
        assert!(rig.signatures().is_empty());
    }

    rig.answer_with(yes_here());
    let reply = rig.sign(&card).await;
    assert_eq!(reply.as_object().unwrap().len(), 2, "{reply}");
    verified(&reply, &card.input, &public_key);
    let second = json!({"signature_b64url": reply["tap_signature_b64url"]});
    verified(&second, &statement, &public_key);
    let asked = rig.asked();
    assert_eq!(asked.len(), 1);
    let question = asked[0]["summary"].as_str().unwrap();
    assert!(question.starts_with("Allow Cedar (agent …4444) to use the bot "));
    assert!(question.ends_with(" From then on, everyday permissions need only a press."));
    let hashes: Vec<_> = rig
        .signatures()
        .into_iter()
        .map(|row| row.payload_hash.unwrap())
        .collect();
    assert_eq!(hashes, [fingerprint(&card.input), fingerprint(&statement)]);

    // The store fails at the second audit row, after the first signature was made.
    let conn = rusqlite::Connection::open(&rig.db).unwrap();
    conn.execute_batch(&format!(
        "CREATE TRIGGER cut BEFORE INSERT ON audit_log WHEN NEW.payload_hash = '{}' \
         BEGIN SELECT RAISE(ABORT, 'cut'); END;",
        fingerprint(&statement)
    ))
    .unwrap();
    assert_eq!(rig.sign(&card).await, error("store_error", "transient"));
    assert_eq!(rig.signatures().len(), 2);
    conn.execute_batch("DROP TRIGGER cut").unwrap();
    rig.asked();

    // The statement by itself has one question and one signature.
    let alone = ApproverText {
        input: statement.clone(),
        statements: vec![statement.clone()],
        ..ApproverText::default()
    };
    let reply = rig.sign(&alone).await;
    assert_eq!(reply.as_object().unwrap().len(), 1, "{reply}");
    verified(&reply, &statement, &public_key);
    assert_eq!(
        rig.asked()[0]["summary"],
        "From now on, everyday permissions need only a press, without this check."
    );

    // A statement for a key that the vault no longer holds is refused before any question.
    rig.call(TAP_DELETE, json!({})).await;
    for text in [&alone, &card] {
        assert_eq!(rig.sign(text).await, not_signable(Value::Null));
    }
    assert!(rig.asked().is_empty());
}

/// The parameters of `approver.tap_sign` for one permission.
fn tap_params(fp: &str, input: texts::Grant, at: u64) -> Value {
    let text = texts::permission_at(fp, input, at);
    json!({
        "input_b64url": URL_SAFE_NO_PAD.encode(&text.input),
        "statement_b64url": URL_SAFE_NO_PAD.encode(&text.statements[0]),
        "payload_b64url": URL_SAFE_NO_PAD.encode(&text.payloads.unwrap()[0]),
    })
}

#[tokio::test]
async fn approver_tap_sign_signs_an_everyday_permission_and_asks_nobody() {
    let mut rig = Rig::new(127);
    let now = callosum_fleet::now_ms();
    let connection = texts::one_connection;
    let missing = tap_params(&"cd".repeat(32), connection(), now);
    assert_eq!(
        rig.call(TAP_SIGN, missing).await,
        error("approver_key_missing", "permanent")
    );
    let first = fingerprint(&rig.create().await);
    let public_key = rig.create_tap_key().await;
    let tap = fingerprint(&public_key);

    let params = tap_params(&tap, connection(), now);
    let input = URL_SAFE_NO_PAD
        .decode(params["input_b64url"].as_str().unwrap())
        .unwrap();
    let signed = rig.call(TAP_SIGN, params).await;
    verified(&signed, &input, &public_key);
    assert_eq!(signed.as_object().unwrap().len(), 1);
    assert_eq!(rig.audited("approver_tap_signed").len(), 1);

    let mut own = connection();
    own.issuer = "claustrum".into();
    let mut bot = texts::one_bot();
    bot.issuer = "plexus".into();
    for (why, input) in [("the vault's own", own), ("a bot", bot)] {
        assert_eq!(
            rig.call(TAP_SIGN, tap_params(&tap, input, now)).await,
            error("not_everyday", "permanent"),
            "{why}"
        );
    }
    // Taking back a "Don't allow" takes the first key, also with everything in its place.
    let lift = texts::lift(&tap, texts::three_denies().split_off(2));
    let lift = json!({
        "input_b64url": URL_SAFE_NO_PAD.encode(&lift.input),
        "statement_b64url": URL_SAFE_NO_PAD.encode(&lift.statements[0]),
        "payload_b64url": URL_SAFE_NO_PAD.encode(&lift.denies.unwrap()[0].payload),
    });
    // An unreadable text and the first key's text are refused for what they are.
    for params in [
        tap_params(&first, connection(), now),
        tap_params(&tap, connection(), now + 600_000),
        json!({"input_b64url":"AA", "statement_b64url":"AA", "payload_b64url":"AA"}),
        lift,
    ] {
        assert_eq!(rig.call(TAP_SIGN, params).await, not_signable(Value::Null));
    }
    assert!(rig.asked().is_empty());
    assert_eq!(rig.audited("approver_tap_signed").len(), 1);
}

/// The second key is replaced while the person reads the question about the old one.
#[tokio::test]
async fn approver_does_not_sign_for_a_second_key_that_went_during_the_answer() {
    let mut rig = Rig::new(126);
    let public_key = rig.create().await;
    let tap = rig.create_tap_key().await;
    let fp = fingerprint(&public_key);
    let mut card = texts::permission(&fp, texts::one_bot());
    card.tap_statement = Some(credentials_core::store::approver_key::tap_key_statement(
        &fp, &tap,
    ));
    let mut questions = rig.hold();
    rig.request(DESKTOP, 1, SIGN, &params(&card)).await;
    let question = questions.recv().await.unwrap();
    rig.store.delete_approver_tap_key().unwrap();
    question.answer.send(()).unwrap();
    let (_, body) = rig.reply().await;
    assert_eq!(
        body["result"],
        error("approver_key_missing", "permanent"),
        "{body}"
    );
    assert!(rig.signatures().is_empty());
}

// ---- the keys do nothing else -------------------------------------------------------------

#[tokio::test]
async fn approver_key_is_reached_by_no_other_call() {
    let mut rig = Rig::new(115);
    let public_key = rig.create().await;
    let fp = fingerprint(&public_key);
    let tap = rig.create_tap_key().await;
    let secrets = [
        public_key.as_slice(),
        SCALAR.as_slice(),
        tap.as_slice(),
        TAP_SCALAR.as_slice(),
    ]
    .map(|bytes| URL_SAFE_NO_PAD.encode(bytes));
    let operations = manage_operations();
    let ids = [
        "approver_key".to_owned(),
        "__vault_approver_key__".to_owned(),
        format!("__vault_approver_key__:{MACHINE}"),
        fp.clone(),
        "__vault_approver_tap_key__".to_owned(),
        format!("__vault_approver_tap_key__:{MACHINE}"),
        fingerprint(&tap),
    ];
    // The strongest access anybody can be given to a credential by these names.
    let mut handles = Vec::new();
    for id in &ids {
        assert!(rig.store.get(id).is_err(), "{id}");
        let handle = credentials_core::store::mint_handle().unwrap();
        rig.store
            .put_handle_hash(
                &handle.hash,
                id,
                credentials_core::audit::AuditCtx::admin(credentials_core::AuditOp::MintHandle),
            )
            .unwrap();
        handles.push(handle.raw);
        for operation in [GrantOperation::Read, GrantOperation::Sign] {
            // The store may refuse an id of this form, which is just as good.
            let _ = rig.store.create_read_grant_audited(
                "reserved",
                "prefrontal",
                SelectorKind::Exact,
                id,
                operation,
                credentials_core::audit::AuditCtx::admin(credentials_core::AuditOp::GrantCreate),
            );
        }
    }
    for channel in [DESKTOP, UNMARKED, PAIRED_APP, PHONE, MODULE, CALLOSUM] {
        for operation in &operations {
            if Op::parse(operation).is_some()
                || operation.contains("watch")
                || operation.starts_with("fleet.")
            {
                continue;
            }
            for (id, handle) in ids.iter().zip(&handles) {
                for params in [
                    json!({"credential_id":id, "payload_b64url":"AA", "operation":"sign"}),
                    json!({"credential_id":id}),
                    json!({"handle":handle}),
                    json!({"handle":handle, "payload_b64url":"AA"}),
                    json!({}),
                ] {
                    let (_, body) = rig.call_on(channel, operation, params).await;
                    let body = body.to_string();
                    for secret in &secrets {
                        assert!(!body.contains(secret.as_str()), "{operation}");
                    }
                    assert!(!body.contains("signature_b64url"), "{operation}");
                }
            }
        }
    }
    assert!(rig.signatures().is_empty());
}

fn manage_operations() -> Vec<String> {
    let manifest = crate::manifest("claustrum", None);
    let subc_protocol::manifest::ProviderRole::ManagementSurface { operations, .. } =
        &manifest.provides[0]
    else {
        panic!("management surface")
    };
    operations.iter().map(|op| op.name.clone()).collect()
}

/// End to end: the signed permission record is delivered as any phone's is, and applies.
#[tokio::test]
async fn approver_signature_makes_the_guard_apply_a_permission() {
    let mut rig = Rig::new(116);
    rig.store.fleet_name_current(FLEET).unwrap();
    let public_key = rig.create().await;
    let fp = fingerprint(&public_key);
    let book = callosum_fleet::fixture_watch_book(
        &rig.surface,
        &json!({"devices": [{
            "approval_key_fingerprint": fp,
            "approval_public_key_b64url": URL_SAFE_NO_PAD.encode(&public_key),
            "fleet_since_ms": 10,
        }]}),
        &json!({"peers": []}),
    );
    rig.surface.fleet_carrier.set_test_book(&rig.surface, &book);
    let now = callosum_fleet::now_ms();
    let text = texts::permission_at(&fp, texts::one_bot(), now);
    rig.add_bot();
    let reply = rig.sign(&text).await;
    let signature = verified(&reply, &text.input, &public_key);
    let (key, container) = texts::container(&text, &fp, &signature);
    let deliver = json!({"container_b64url":URL_SAFE_NO_PAD.encode(container)});
    let (_, delivered) = rig.call_on(CALLOSUM, "fleet.record_deliver", deliver).await;
    assert_eq!(delivered, wrap_result(json!({})));
    let answer = rig.store.fleet_held_record(&key).unwrap().unwrap().answer;
    assert_eq!(
        answer.state,
        credentials_core::fleet_record_guard::ResultState::Applied,
        "{:?}",
        answer.reason
    );
}

/// Neither the key nor what it signs is written to the log.
#[tokio::test]
async fn approver_log_lines_name_no_key_text_or_signature() {
    let logs = credentials_core::test_support::log_capture::CapturedLogs::new();
    let _capture = logs.on_this_thread();
    let mut rig = Rig::new(117);
    let public_key = rig.create().await;
    let fp = fingerprint(&public_key);
    let mut forbidden = vec![
        URL_SAFE_NO_PAD.encode(&public_key),
        URL_SAFE_NO_PAD.encode(SCALAR),
        fp.clone(),
        texts::AGENT.to_owned(),
        "hetzner".to_owned(),
        "example-org".to_owned(),
        "daily-report".to_owned(),
        "Cedar".to_owned(),
    ];
    let mut kinds = texts::every_kind(&fp);
    kinds.push(("lift", texts::lift(&fp, texts::three_denies())));
    forbidden.push("press@example.com".to_owned());
    for (_, text) in kinds {
        let params = params(&text);
        forbidden.push(params["input_b64url"].as_str().unwrap().to_owned());
        forbidden.push(fingerprint(&text.input));
        let request = crate::ReadRequest {
            method: SIGN.into(),
            params: params.clone(),
        };
        assert!(!format!("{request:?}").contains("input_b64url"));
        let reply = rig.sign(&text).await;
        forbidden.push(reply["signature_b64url"].as_str().unwrap().to_owned());
    }
    rig.answer_with(no_answer(error_codes::OPERATOR_DECLINED, "person"));
    let text = texts::permission(&fp, texts::one_bot());
    rig.sign(&text).await;
    rig.call(DELETE, json!({})).await;
    logs.assert_never_logged("approver.sign", forbidden);
}
