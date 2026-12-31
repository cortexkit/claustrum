use credentials_core::{
    admin_auth::{AdminMacKey, TranscriptParts},
    enrollment::decode_lower_hex_32,
    key::{MasterKey, MASTER_KEY_LEN},
    recovery::overwrite_confirmed_recovery_envelope_for_test,
};
use subc_protocol::{
    error_codes,
    session::{OperatorConfirmReply, OperatorConfirmRequest},
    ErrorBody,
};
use tokio::sync::{mpsc, oneshot};

use crate::{
    desktop_confirm::{ConfirmFailure, OperatorConfirmation},
    federation::{
        ingress::{ScopedCaller, CALLOSUM_MODULE_ID},
        remote_read::fed_provider_module,
    },
    recovery_create_route::ConfirmHooks,
    recovery_transfer::receiving::{Carrier, ReceivingService},
    transfer_local::{START, STATUS},
    Egress, RouteEpochs, RouteRequest, OP_ADMIN_CHALLENGE, OP_ADMIN_OP, PROTOCOL_VERSION,
};

use super::*;

// The recorded replies include a locked vault, whose key folder Windows doesn't have.
#[cfg(unix)]
#[path = "desktop_reply_sample_tests.rs"]
pub(in crate::recovery_transfer) mod desktop_reply_samples;

const DESKTOP: u16 = 1;
const ADMIN: u16 = 2;
const FIRST: &str = "01010101010101010101010101010101";
const NEXT: &str = "02020202020202020202020202020202";

type Answer = Result<Value, ConfirmFailure>;
type Prompt = (Value, oneshot::Sender<Answer>);

struct Here(mpsc::UnboundedSender<Prompt>);

#[async_trait::async_trait]
impl OperatorConfirmation for Here {
    async fn confirm(
        &self,
        _: OperatorConfirmRequest,
    ) -> Result<OperatorConfirmReply, ConfirmFailure> {
        panic!("a recovery transfer must ask only at this computer");
    }

    async fn confirm_here(&self, request: Value) -> Answer {
        let (send, receive) = oneshot::channel();
        self.0.send((request, send)).unwrap();
        receive.await.unwrap()
    }
}

struct StartRig {
    peer: Rig,
    routes: Arc<RouteEpochs>,
    prompts: mpsc::UnboundedReceiver<Prompt>,
    expected: String,
}

impl StartRig {
    async fn new(hooks: ConfirmHooks) -> Self {
        Self::with_routes(
            Rig::new().await,
            RouteEpochs {
                8: hooks,
                ..Default::default()
            },
            None,
        )
        .await
    }

    async fn with_routes(peer: Rig, routes: RouteEpochs, wall_ms: Option<u64>) -> Self {
        let routes = Arc::new(routes);
        if let Some(wall_ms) = wall_ms {
            let receiving = peer.surface.recovery_transfer_peers.receiving().unwrap();
            assert!(receiving
                .sample_clock
                .set(crate::recovery_transfer::clock::SampleClock::new(wall_ms))
                .is_ok());
        }
        for (channel, app) in [(DESKTOP, Some("alfonso-desktop".into())), (ADMIN, None)] {
            routes.install(channel, 1);
            peer.admin.record_connector_bind(
                channel,
                1,
                Principal::Direct,
                "",
                app,
                None,
                None,
                None,
            );
        }
        let (send, prompts) = mpsc::unbounded_channel();
        peer.admin.attach_desktop_confirmation(Arc::new(Here(send)));
        let expected = recovery_key_id(&RecoveryKey::new([8; 32]));
        assert_ne!(expected, peer.key_id);
        peer.answer_receiving_offer(
            &peer.receiving_peer(),
            &expected,
            wall_ms.unwrap_or_else(|| TimeSample::now().unwrap().wall_ms),
        )
        .await;
        Self {
            peer,
            routes,
            prompts,
            expected,
        }
    }

    async fn dispatch(&self, channel: u16, method: &str, params: Value) -> mpsc::Receiver<Frame> {
        let (route, receive) = mpsc::channel(1);
        let (control, _) = mpsc::channel(1);
        crate::handle_frame(
            request_frame(channel, method, params),
            &Egress { route, control },
            &self.peer.surface,
            &self.peer.admin,
            &self.routes,
        )
        .await
        .unwrap();
        receive
    }

    async fn start(&self, carrier: Carrier, id: &str, expected: &str) -> mpsc::Receiver<Frame> {
        let params = start_params(id, expected);
        match carrier {
            Carrier::Desktop => self.dispatch(DESKTOP, START, params).await,
            Carrier::Admin => {
                let params = self.admin_start_params(params).await;
                self.dispatch(ADMIN, OP_ADMIN_OP, params).await
            }
        }
    }

    async fn admin_start_params(&self, mut params: Value) -> Value {
        let challenge =
            result(&mut self.dispatch(ADMIN, OP_ADMIN_CHALLENGE, json!({})).await).await;
        let decode = |key: &str| decode_lower_hex_32(challenge[key].as_str().unwrap()).unwrap();
        let key = MasterKey::from_bytes([140; MASTER_KEY_LEN]);
        params["op"] = json!(START);
        params["v"] = json!(2);
        let body = params.to_string();
        let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
            vault_id: &decode("vault_id_hex"),
            key_id: key.key_id(),
            nonce: &decode("nonce_hex"),
            op_body: body.as_bytes(),
        });
        json!({"op_body":body,"tag_hex":hex(&tag)})
    }

    async fn prompt(&mut self, replies: &mut mpsc::Receiver<Frame>) -> Prompt {
        wait_for_signal(async {
            tokio::select! {
                prompt = self.prompts.recv() => prompt.unwrap(),
                reply = replies.recv() => panic!("start completed before asking here: {reply:?}"),
            }
        })
        .await
    }

    fn request_frames(&self) -> usize {
        self.peer
            .stand
            .methods(&fed_provider_module(CALLER))
            .iter()
            .filter(|method| *method == OP_RECOVERY_KEY_REQUEST)
            .count()
    }

    fn receiving(&self) -> Arc<ReceivingService> {
        self.peer
            .surface
            .recovery_transfer_peers
            .receiving()
            .unwrap()
    }

    fn assert_not_installed(&self) {
        assert_eq!(
            self.request_frames(),
            0,
            "sent a request to the paired computer"
        );
        assert!(
            self.receiving().report(None).ok().unwrap().is_none(),
            "installed an attempt"
        );
        assert!(
            self.peer
                .store
                .recovery_transfer_progress()
                .unwrap()
                .is_none(),
            "wrote progress"
        );
    }
}

fn start_params(id: &str, expected: &str) -> Value {
    json!({"from":CALLER,"expect_id":expected,"replace":true,"start_id":id})
}

fn request_frame(channel: u16, method: &str, params: Value) -> Frame {
    Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        crate::control_flags(),
        channel,
        1,
        1,
        serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    )
    .unwrap()
}

async fn result(replies: &mut mpsc::Receiver<Frame>) -> Value {
    let reply = wait_for_signal(replies.recv()).await.expect("route reply");
    assert_eq!(reply.header.ty, FrameType::Response);
    serde_json::from_slice::<Value>(&reply.body).unwrap()["result"].take()
}

fn refusal(code: &str, class: &str, prompt_shown: bool) -> Value {
    json!({"error":{"code":code,"class":class,"origin":"local","prompt_shown":prompt_shown}})
}

fn desktop_wait_refusal(code: &str, prompt_shown: bool) -> Value {
    let mut reply = refusal(code, "transient", prompt_shown);
    reply["error"]["detail"] = json!({"causes":[{"code":code,"group":"wait","started":"no"}]});
    reply
}

fn refused(code: &str, reason: &str) -> ConfirmFailure {
    ConfirmFailure::Refused(
        serde_json::from_value::<ErrorBody>(json!({
            "code":code,"message":"local confirmation refused","detail":{"reason":reason},
        }))
        .unwrap(),
    )
}

/// The service asked nobody, because its last question was a moment ago.
fn asked_too_soon(retry_after_ms: u64) -> ConfirmFailure {
    ConfirmFailure::Refused(
        serde_json::from_value::<ErrorBody>(json!({
            "code":error_codes::OPERATOR_DECLINED,"message":"local confirmation refused",
            "detail":{"reason":"backoff","retry_after_ms":retry_after_ms},
        }))
        .unwrap(),
    )
}

fn answer(send: oneshot::Sender<Answer>, reply: Answer) {
    assert!(
        send.send(reply).is_ok(),
        "the confirmation waiter disappeared"
    );
}

fn approve(send: oneshot::Sender<Answer>) {
    answer(
        send,
        Ok(
            json!({"op":"operator.confirm","outcome":"confirmed","answered_at":"this_computer","interactive":true}),
        ),
    );
}

async fn refused_confirmation(failure: ConfirmFailure, code: &str, class: &str) {
    let mut rig = StartRig::new(ConfirmHooks::default()).await;
    let mut original = rig.start(Carrier::Desktop, FIRST, &rig.expected).await;
    let (question, send) = rig.prompt(&mut original).await;
    assert_eq!(question["answer_at"], "this_computer");
    let mut timing = rig
        .dispatch(DESKTOP, STATUS, json!({"start_id":FIRST}))
        .await;
    assert_eq!(
        result(&mut timing).await,
        json!({
            "boot_id":rig.receiving().boot_id(),"question":true,"handoff_age_ms":null,
        })
    );
    answer(send, Err(failure));
    let expected = if class == "transient" {
        desktop_wait_refusal(code, true)
    } else {
        refusal(code, class, true)
    };
    assert_eq!(result(&mut original).await, expected);
    rig.assert_not_installed();
    let mut timing = rig
        .dispatch(DESKTOP, STATUS, json!({"start_id":FIRST}))
        .await;
    assert_eq!(
        result(&mut timing).await,
        json!({"error":{"code":"request_unknown","class":"permanent"}})
    );

    let mut retry = rig.start(Carrier::Desktop, NEXT, &rig.expected).await;
    let (again, send) = rig.prompt(&mut retry).await;
    assert_eq!(again, question);
    answer(send, Err(refused(error_codes::OPERATOR_DECLINED, "person")));
    assert_eq!(
        result(&mut retry).await,
        refusal("approval_declined", "permanent", true)
    );
    rig.assert_not_installed();
}

#[tokio::test]
async fn recovery_transfer_start_refuses_declined_confirmation() {
    refused_confirmation(
        refused(error_codes::OPERATOR_DECLINED, "person"),
        "approval_declined",
        "permanent",
    )
    .await;
}

#[tokio::test]
async fn recovery_transfer_start_says_that_nobody_was_asked_and_how_long_to_wait() {
    let mut rig = StartRig::new(ConfirmHooks::default()).await;
    let mut start = rig.start(Carrier::Desktop, FIRST, &rig.expected).await;
    let (_, send) = rig.prompt(&mut start).await;
    answer(send, Err(asked_too_soon(24_000)));
    let mut expected = refusal("approval_declined", "permanent", false);
    expected["error"]["reason"] = json!("backoff");
    expected["error"]["retry_after_ms"] = json!(24_000);
    assert_eq!(result(&mut start).await, expected);
    rig.assert_not_installed();
}

#[tokio::test]
async fn recovery_transfer_start_refuses_unavailable_confirmation() {
    refused_confirmation(
        refused(
            error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
            "unsupported_platform",
        ),
        "approval_unavailable",
        "transient",
    )
    .await;
}

#[tokio::test]
async fn recovery_transfer_start_refuses_confirmation_without_account_password() {
    refused_confirmation(
        refused(
            error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
            "account_without_password",
        ),
        "account_password_missing",
        "permanent",
    )
    .await;
}

#[tokio::test]
async fn recovery_transfer_start_is_busy_while_first_question_is_open() {
    let mut rig = StartRig::new(ConfirmHooks::default()).await;
    let mut first = rig.start(Carrier::Desktop, FIRST, &rig.expected).await;
    let (_, send) = rig.prompt(&mut first).await;

    let mut second = rig.start(Carrier::Admin, NEXT, &rig.expected).await;
    let reply = wait_for_signal(async {
        tokio::select! {
            reply = result(&mut second) => reply,
            _ = rig.prompts.recv() => panic!("a second start asked while the first question was open"),
        }
    }).await;
    assert_eq!(reply, refusal("recovery_busy", "transient", false));
    assert!(matches!(
        rig.prompts.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    rig.assert_not_installed();

    answer(send, Err(refused(error_codes::OPERATOR_DECLINED, "person")));
    assert_eq!(
        result(&mut first).await,
        refusal("approval_declined", "permanent", true)
    );
}

#[tokio::test]
async fn recovery_transfer_start_does_not_join_a_different_expected_key() {
    let mut rig = StartRig::new(ConfirmHooks::default()).await;
    let remote = Held::new();
    rig.peer.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_REQUEST,
        Reply::Hold(remote.clone()),
    );
    let mut first = rig.start(Carrier::Desktop, FIRST, &rig.expected).await;
    let (_, send) = rig.prompt(&mut first).await;
    approve(send);
    let started = result(&mut first).await;
    assert_eq!(started["result"], "started");
    remote.arrived().await;
    assert_eq!(rig.request_frames(), 1);

    let different = recovery_key_id(&RecoveryKey::new([7; 32]));
    assert_ne!(different, started["transfer"]["recovery_key_id"]);
    let mut second = rig.start(Carrier::Desktop, NEXT, &different).await;
    assert_eq!(
        result(&mut second).await,
        desktop_wait_refusal("recovery_busy", false)
    );
    assert!(matches!(
        rig.prompts.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(
        rig.receiving()
            .report(None)
            .ok()
            .flatten()
            .unwrap()
            .request_id,
        started["transfer"]["request_id"]
    );
    assert_eq!(rig.request_frames(), 1);
}

struct InstallPause {
    arrived: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

fn pause_before_install() -> (ConfirmHooks, InstallPause) {
    let (reached, arrived) = oneshot::channel();
    let (release, resume) = oneshot::channel();
    let signals = Mutex::new(Some((reached, resume)));
    let mut hooks = ConfirmHooks::default();
    let _ = hooks.before_lock.insert(Box::new(move || {
        let (reached, resume) = signals.lock().unwrap().take().unwrap();
        reached.send(()).unwrap();
        resume.blocking_recv().unwrap();
    }));
    (hooks, InstallPause { arrived, release })
}

async fn retired_before_install(carrier: Carrier) {
    let (hooks, pause) = pause_before_install();
    let mut rig = StartRig::new(hooks).await;
    let mut start = rig.start(carrier, FIRST, &rig.expected).await;
    let (_, send) = rig.prompt(&mut start).await;
    approve(send);
    wait_for_signal(pause.arrived).await.unwrap();
    // The async route checks have all passed. Retire only the part of the bind
    // checked at install for each carrier; the admin channel itself can stay open.
    match carrier {
        Carrier::Desktop => rig.routes.remove(DESKTOP),
        Carrier::Admin => rig.peer.admin.drop_bind_at(ADMIN, 1),
    }
    pause.release.send(()).unwrap();

    let reply = wait_for_signal(start.recv()).await;
    match carrier {
        Carrier::Desktop => assert!(reply.is_none(), "a retired desktop route got a reply"),
        Carrier::Admin => {
            let frame = reply.expect("admin bind refusal");
            assert_eq!(frame.header.ty, FrameType::Error);
            assert_eq!(
                serde_json::from_slice::<Value>(&frame.body).unwrap(),
                json!({
                    "code":"admin_refused","message":"admin ops require the same direct bind",
                })
            );
            assert!(wait_for_signal(start.recv()).await.is_none());
        }
    }
    rig.assert_not_installed();
}

#[tokio::test]
async fn recovery_transfer_start_does_not_install_on_retired_desktop_route() {
    retired_before_install(Carrier::Desktop).await;
}

#[tokio::test]
async fn recovery_transfer_start_does_not_install_on_retired_admin_route() {
    retired_before_install(Carrier::Admin).await;
}

#[tokio::test]
async fn recovery_transfer_start_rechecks_the_kept_key_at_install() {
    let (hooks, pause) = pause_before_install();
    let mut rig = StartRig::new(hooks).await;
    let mut start = rig.start(Carrier::Desktop, FIRST, &rig.expected).await;
    let (_, send) = rig.prompt(&mut start).await;
    approve(send);
    wait_for_signal(pause.arrived).await.unwrap();

    let new_key = RecoveryKey::new([6; 32]);
    let new_id = recovery_key_id(&new_key);
    assert_ne!(new_id, rig.peer.key_id);
    assert_ne!(new_id, rig.expected);
    let store = &rig.peer.store;
    {
        let _guard = rig.routes.recovery_change_lock().lock().unwrap();
        store
            .stage_recovery_key(RecoveryChange::Replaced, &new_key)
            .unwrap();
        store
            .publish_recovery_wrap(rig.peer.db.parent().unwrap(), &new_key)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }
    pause.release.send(()).unwrap();

    assert_eq!(
        result(&mut start).await,
        refusal("recovery_key_changed", "permanent", true)
    );
    rig.assert_not_installed();
    assert_eq!(
        recovery_key_id(&store.read_confirmed_recovery_key().unwrap().unwrap()),
        new_id
    );
}

#[tokio::test]
async fn recovery_transfer_start_rechecks_the_kept_row_after_the_offer() {
    let mut rig = StartRig::new(ConfirmHooks::default()).await;
    let (_, offer) = rig.peer.receiving_offer(&rig.expected).await;
    let remote = Held::new();
    rig.peer.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_COLLECT,
        Reply::Hold(remote.clone()),
    );
    let mut start = rig.start(Carrier::Desktop, FIRST, &rig.expected).await;
    remote.arrived().await;

    // A row change from another connection does not fire the writer's temporary
    // generation trigger. Peer evidence alone cannot detect this change.
    let conn = rusqlite::Connection::open(&rig.peer.db).unwrap();
    assert_eq!(
        overwrite_confirmed_recovery_envelope_for_test(&conn, b"unreadable kept row").unwrap(),
        1
    );
    remote.release(Reply::Ok(json!(ReplyKind::Offer(offer.offered().clone()))));

    let reply = wait_for_signal(async {
        tokio::select! {
            reply = result(&mut start) => reply,
            _ = rig.prompts.recv() => panic!("start asked about replacing a key that changed during the offer"),
        }
    }).await;
    assert_eq!(reply, refusal("recovery_key_changed", "permanent", false));
    rig.assert_not_installed();
}

#[tokio::test]
async fn recovery_transfer_start_refuses_removed_computer_before_peer_work() {
    let mut rig = StartRig::new(ConfirmHooks::default()).await;
    rig.peer.store.record_removal_from_account(true).unwrap();
    let peer = fed_provider_module(CALLER);
    let before = rig.peer.stand.methods(&peer);
    let roster_before = rig.peer.stand.methods(CALLOSUM_MODULE_ID);
    assert!(roster_before
        .iter()
        .any(|method| method == "callosum.computers_read"));

    let mut start = rig.start(Carrier::Desktop, FIRST, &rig.expected).await;
    let reply = wait_for_signal(async {
        tokio::select! {
            reply = result(&mut start) => reply,
            _ = rig.prompts.recv() => panic!("a removed computer asked to start a transfer"),
        }
    })
    .await;
    assert_eq!(
        reply,
        refusal("transfer_computer_removed", "permanent", false)
    );
    assert_eq!(rig.peer.stand.methods(&peer), before);
    assert_eq!(
        rig.peer.stand.methods(CALLOSUM_MODULE_ID),
        roster_before,
        "a removed computer started a Callosum roster lookup"
    );
    rig.assert_not_installed();
}

#[tokio::test]
async fn recovery_transfer_start_admin_refuses_retired_epoch_with_bind_intact() {
    let mut rig = StartRig::new(ConfirmHooks::default()).await;
    let params = rig
        .admin_start_params(start_params(FIRST, &rig.expected))
        .await;
    let frame = request_frame(ADMIN, OP_ADMIN_OP, params);
    let (writer, mut replies) = mpsc::channel(1);
    // Bypass the outer writer's epoch filter so it cannot hide a reply from
    // the admin handler after the route has gone away.
    let serve = crate::serve_read_request(
        RouteRequest::decode(frame),
        &writer,
        &rig.peer.surface,
        &rig.peer.admin,
        ScopedCaller::hand_only(Some(Principal::Direct)),
        &rig.routes,
    );
    let retire = async {
        let (_, send) = wait_for_signal(rig.prompts.recv()).await.unwrap();
        rig.routes.remove(ADMIN);
        assert!(rig.peer.admin.direct_route_live(ADMIN, 1)());
        approve(send);
    };
    wait_for_signal(async { tokio::join!(serve, retire) })
        .await
        .0
        .unwrap();
    drop(writer);

    let frame = wait_for_signal(replies.recv())
        .await
        .expect("admin bind refusal");
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "a retired admin epoch got a transfer answer"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&frame.body).unwrap(),
        json!({
            "code":"admin_refused","message":"admin ops require the same direct bind",
        })
    );
    assert!(wait_for_signal(replies.recv()).await.is_none());
    rig.assert_not_installed();
}
