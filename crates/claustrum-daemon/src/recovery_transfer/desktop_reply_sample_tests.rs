use std::{collections::BTreeMap, fs, path::Path};

use credentials_core::recovery_transfer::{AnswerAt, CardBinding};
use sha2::{Digest, Sha256};

use crate::recovery_transfer::local::CANCEL;

use super::*;

const DESKTOP_REPLIES: &str = "desktop-replies.json";
const SUMS: &str = "SHA256SUMS";
const REQUEST: &str = "00000000000000000000000000000001";

#[derive(Default)]
struct Recorder(Vec<Value>);

impl Recorder {
    fn record(&mut self, case: &str, method: &str, params: Value, frame: Frame) -> Value {
        assert_eq!(frame.header.ty, FrameType::Response, "{case}");
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert!(body.get("result").is_some(), "{case}: {body}");
        self.0.push(json!({
            "case": case,
            "request": {"method": method, "params": params},
            "reply": body,
        }));
        body["result"].clone()
    }

    async fn call(&mut self, case: &str, rig: &StartRig, method: &str, params: Value) -> Value {
        self.record(
            case,
            method,
            params.clone(),
            desktop_frame(rig, method, params).await,
        )
    }

    async fn status(&mut self, case: &str, rig: &StartRig) -> Value {
        self.call(case, rig, STATUS, json!({})).await
    }

    fn pin(self) {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../credentials-module/tests/fixtures/recovery-transfer-v1");
        let emit = std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some();
        let bytes = format!("{}\n", serde_json::to_string_pretty(&self.0).unwrap());
        pin(&dir.join(DESKTOP_REPLIES), bytes.as_bytes(), emit);

        let files = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                assert!(entry.file_type().unwrap().is_file());
                entry.file_name().into_string().unwrap()
            })
            .filter(|name| name != SUMS)
            .map(|name| {
                let digest = Sha256::digest(fs::read(dir.join(&name)).unwrap());
                (name, digest)
            })
            .collect::<BTreeMap<_, _>>();
        let checksums: String = files
            .into_iter()
            .map(|(name, digest)| format!("{digest:x}  {name}\n"))
            .collect();
        pin(&dir.join(SUMS), checksums.as_bytes(), emit);
    }
}

fn pin(path: &Path, bytes: &[u8], emit: bool) {
    if emit {
        fs::write(path, bytes).unwrap();
    } else {
        assert!(
            fs::read(path).unwrap() == bytes,
            "{} changed; see the fixture README",
            path.display()
        );
    }
}

async fn desktop_frame(rig: &StartRig, method: &str, params: Value) -> Frame {
    wait_for_signal(rig.dispatch(DESKTOP, method, params).await.recv())
        .await
        .unwrap()
}

async fn sample_rig(routes: RouteEpochs) -> StartRig {
    StartRig::with_routes(Rig::new().await, routes, Some(TEST_WALL)).await
}

async fn offers(record: &mut Recorder) {
    use crate::{federation::hub_binding::HubBindings, recovery_transfer::Side};

    let rig = sample_rig(RouteEpochs::default()).await;
    let evidence = &rig.peer.surface.recovery_transfer_peers;
    let reply = record.status("status-unknown", &rig).await;
    assert_eq!(reply["offers_reason"], "unknown");
    assert_eq!(reply["known"], false);

    let mut empty = rig.peer.paired.clone();
    empty["devices"] = json!([]);
    rig.peer
        .answer_devices("callosum.paired_devices_read", empty.clone());
    rig.peer.observe_pairing_notice(&empty);
    let reply = record.status("status-no-computer", &rig).await;
    assert_eq!(reply["offers_reason"], "no_computer");

    rig.peer
        .answer_devices("callosum.paired_devices_read", rig.peer.paired.clone());
    rig.peer.observe_pairing_notice(&rig.peer.paired);
    // Prime the roster, then give the watch synthetic verified rows.
    assert!(evidence
        .refresh(
            rig.peer.store.clone(),
            rig.peer.admin.home().outbound().unwrap(),
            Side::Receiver,
            CALLER,
            Instant::now() + HOME_OP_DEADLINE
        )
        .await
        .is_ok());
    let bindings = {
        let state = evidence.lock();
        HubBindings::join(
            OWN_BOX,
            state.paired.as_ref().unwrap(),
            state.peers.as_ref().unwrap(),
        )
        .unwrap()
    };
    let (_connected, connection) = tokio::sync::watch::channel(0);
    let watch = evidence.publication_watch(OWN_BOX, Some(&bindings), connection, None);
    let key = rig.expected.clone();
    let other = rig.peer.key_id.clone();
    for (case, first, second, conflict, count) in [
        ("status-no-key", None, None, false, 0),
        ("status-one-offer", Some(key.clone()), None, false, 1),
        (
            "status-two-offers-same-key",
            Some(key.clone()),
            Some(key.clone()),
            false,
            2,
        ),
        (
            "status-two-offers-conflict",
            Some(key.clone()),
            Some(other),
            true,
            2,
        ),
    ] {
        let id = if conflict { None } else { first.clone() };
        watch.publish(
            &BTreeMap::from([(PEER_BOX.into(), first), (THIRD_BOX.into(), second)]),
            (id, conflict, true),
        );
        let reply = record.status(case, &rig).await;
        assert_eq!(reply["known"], true, "{case}");
        assert_eq!(reply["conflict"], conflict, "{case}");
        assert_eq!(reply["offers"].as_array().unwrap().len(), count, "{case}");
        assert_eq!(
            reply["offers_reason"],
            if count == 0 {
                json!("no_key")
            } else {
                Value::Null
            },
            "{case}"
        );
        if count == 2 {
            assert!(
                reply["offers"][0]["sender"]["computer"].as_str()
                    < reply["offers"][1]["sender"]["computer"].as_str()
            );
        }
    }

    let mut unnamed = rig.peer.computers.clone();
    for computer in unnamed["computers"].as_array_mut().unwrap() {
        computer.as_object_mut().unwrap().remove("name");
    }
    rig.peer.answer_devices("callosum.computers_read", unnamed);
    let reply = record.status("status-unusable", &rig).await;
    assert_eq!(reply["offers_reason"], "unusable");
    rig.peer.store.record_removal_from_account(true).unwrap();
    let reply = record.status("status-computer-removed", &rig).await;
    assert_eq!(reply["offers_reason"], "computer_removed");
}

fn peer_refusal(code: RefusalCode, retry_at_ms: Option<u64>) -> Value {
    json!({"error": RefusalBody { code, class: code.class(), retry_at_ms }})
}

fn assert_start_error(reply: &Value, code: &str, origin: &str, prompt_shown: bool) {
    assert_eq!(reply["error"]["code"], code);
    assert_eq!(reply["error"]["origin"], origin);
    assert_eq!(reply["error"]["prompt_shown"], prompt_shown);
}

async fn start_refusals(record: &mut Recorder) {
    let mut rig = sample_rig(RouteEpochs::default()).await;
    let kept = record
        .call(
            "start-already-kept",
            &rig,
            START,
            start_params(FIRST, &rig.peer.key_id),
        )
        .await;
    assert_eq!(kept["result"], "already_kept");

    for (case, number, failure, code) in [
        (
            "start-local-declined",
            2,
            refused(error_codes::OPERATOR_DECLINED, "person"),
            "approval_declined",
        ),
        (
            "start-local-refused-after-question",
            3,
            refused(
                error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
                "unsupported_platform",
            ),
            "approval_unavailable",
        ),
    ] {
        let params = start_params(&format!("{number:032x}"), &rig.expected);
        let mut frames = rig.dispatch(DESKTOP, START, params.clone()).await;
        let (_, respond) = rig.prompt(&mut frames).await;
        answer(respond, Err(failure));
        let reply = record.record(
            case,
            START,
            params,
            wait_for_signal(frames.recv()).await.unwrap(),
        );
        assert_start_error(&reply, code, "local", true);
    }

    let params = start_params(&format!("{:032x}", 8), &rig.expected);
    let mut frames = rig.dispatch(DESKTOP, START, params.clone()).await;
    let (_, respond) = rig.prompt(&mut frames).await;
    answer(respond, Err(asked_too_soon(24_000)));
    let reply = record.record(
        "start-local-asked-too-soon",
        START,
        params,
        wait_for_signal(frames.recv()).await.unwrap(),
    );
    assert_start_error(&reply, "approval_declined", "local", false);

    let params = start_params(&format!("{:032x}", 4), &rig.expected);
    let mut frames = rig.dispatch(DESKTOP, START, params.clone()).await;
    let (_, respond) = rig.prompt(&mut frames).await;
    let mut renamed = rig.peer.computers.clone();
    renamed["computers"][0]["name"] = json!("Studio renamed");
    rig.peer.answer_devices("callosum.computers_read", renamed);
    approve(respond);
    let reply = record.record(
        "start-sender-changed-after-question",
        START,
        params,
        wait_for_signal(frames.recv()).await.unwrap(),
    );
    assert_start_error(&reply, "transfer_sender_changed", "sender", true);

    let retry = TEST_WALL + TRANSFER_VALIDITY_LIMIT_MS;
    for (case, number, refusal, retry_at_ms) in [
        (
            "start-sender-refused-before-question",
            5,
            RefusalCode::TransferKeyUnavailable,
            None,
        ),
        (
            "start-sender-busy",
            6,
            RefusalCode::TransferReceiverBusy,
            Some(retry),
        ),
    ] {
        rig.peer.stand.answer(
            TARGET_MODULE,
            OP_RECOVERY_KEY_COLLECT,
            Reply::Ok(peer_refusal(refusal, retry_at_ms)),
        );
        let reply = record
            .call(
                case,
                &rig,
                START,
                start_params(&format!("{number:032x}"), &rig.expected),
            )
            .await;
        let expected = peer_refusal(refusal, retry_at_ms);
        assert_start_error(
            &reply,
            expected["error"]["code"].as_str().unwrap(),
            "sender",
            false,
        );
        assert_eq!(
            reply["error"].get("retry_at_ms"),
            expected["error"].get("retry_at_ms")
        );
    }

    rig.peer.store.record_removal_from_account(true).unwrap();
    let reply = record
        .call(
            "start-computer-removed-before-question",
            &rig,
            START,
            start_params(&format!("{:032x}", 7), &rig.expected),
        )
        .await;
    assert_start_error(&reply, "transfer_computer_removed", "local", false);
    rig.assert_not_installed();
}

#[derive(Clone, Copy)]
enum PeerStep {
    Requesting,
    Waiting,
    Approved,
    Deliver,
    Decline,
    Busy,
}

struct Filed {
    body: RequestBody,
    digest: String,
    statement: credentials_core::recovery_transfer::Statement,
}

impl Filed {
    fn new(mutation: &credentials_core::recovery_transfer::DecodedMutation) -> Self {
        let body = mutation.body().clone();
        let digest = mutation.start_sha256().unwrap();
        let public = body.receive_key().unwrap();
        let statement = CardBinding {
            request_id: &body.request_id,
            sender: &body.sender,
            receiver: &body.receiver,
            fleet_id: &body.fleet_id,
            recovery_key_id: &body.recovery_key_id,
            receive_key_sha256: &crate::recovery_transfer::approvals::sha256(
                &[public.ml_kem_768.as_slice(), public.x25519.as_slice()].concat(),
            ),
            request_sha256: &digest,
        }
        .build(body.issued_at_ms, body.expires_at_ms - 1)
        .unwrap();
        Self {
            body,
            digest,
            statement,
        }
    }

    fn receipt(&self, state: ReceiptState, nonce: Option<String>) -> Reply {
        let filed = matches!(state, ReceiptState::Waiting | ReceiptState::Approved);
        Reply::Ok(json!(ReplyKind::Receipt(Receipt {
            process_id: self.body.process_id.clone(),
            request_id: self.body.request_id.clone(),
            request_sha256: self.digest.clone(),
            state,
            nonce,
            card_id: filed.then(|| BOUND_CARD.into()),
            statement_b64url: filed.then(|| URL_SAFE_NO_PAD.encode(self.statement.bytes())),
            answer_at: filed.then_some(AnswerAt {
                phone: true,
                local_desktop: true
            }),
            reason: None,
        })))
    }

    fn seal(&self, nonce: String, signer: &str) -> Reply {
        let start = &self.body;
        let context = DeliveryContext {
            v: DeliveryContext::VERSION.to_owned(),
            process_id: start.process_id.clone(),
            request_id: start.request_id.clone(),
            request_sha256: self.digest.clone(),
            statement_sha256: self.statement.sha256().to_string(),
            card_id: BOUND_CARD.to_owned(),
            sender: start.sender.clone(),
            receiver: start.receiver.clone(),
            fleet_id: start.fleet_id.clone(),
            recovery_key_id: start.recovery_key_id.clone(),
            nonce,
            issued_at_ms: TEST_WALL,
            expires_at_ms: TEST_WALL + 10_000,
        };
        let key = RecoveryKey::new([8; 32]);
        let sealed = sync_seal::seal(
            &start.receive_key().unwrap(),
            key.expose(),
            &context.aad().unwrap(),
        )
        .unwrap();
        let mut reply = SealedReply {
            context,
            encapsulation_b64url: URL_SAFE_NO_PAD.encode(sealed.encapsulation),
            ciphertext_b64url: URL_SAFE_NO_PAD.encode(sealed.ciphertext),
            signature_b64url: String::new(),
        };
        reply.sign(signer).unwrap();
        Reply::Ok(json!(ReplyKind::Sealed(reply)))
    }
}

async fn scripted_receiver(
    rig: &StartRig,
    initial: PeerStep,
    confirm_cancel: bool,
) -> tokio::sync::watch::Sender<PeerStep> {
    let (steps, step) = tokio::sync::watch::channel(initial);
    let request = Arc::new(Mutex::new(None::<Filed>));
    let mutation_request = request.clone();
    rig.peer.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_REQUEST,
        Reply::Handler(Responder(Arc::new(move |params| {
            let request = mutation_request.clone();
            Box::pin(async move {
                let mutation =
                    SignedMutation::decode(&serde_json::to_vec(&params).unwrap()).unwrap();
                let mut request = request.lock().unwrap();
                match mutation.body().action {
                    MutationAction::Start if matches!(initial, PeerStep::Busy) => {
                        Reply::Ok(peer_refusal(
                            RefusalCode::TransferReceiverBusy,
                            Some(TEST_WALL + TRANSFER_VALIDITY_LIMIT_MS),
                        ))
                    }
                    MutationAction::Start => {
                        let filed = Filed::new(&mutation);
                        let receipt = filed.receipt(ReceiptState::Requesting, None);
                        *request = Some(filed);
                        receipt
                    }
                    MutationAction::Cancel if confirm_cancel => request
                        .as_ref()
                        .unwrap()
                        .receipt(ReceiptState::Cancelled, None),
                    MutationAction::Cancel => Reply::RetrySafe("fed_peer_offline".into()),
                    MutationAction::Ack => request
                        .as_ref()
                        .unwrap()
                        .receipt(ReceiptState::Delivered, None),
                }
            })
        }))),
    );

    let candidate = rig.peer.receiving_peer().fresh(CALLER).await.ok().unwrap();
    let offer = json!(ReplyKind::Offer(Offer {
        process_id: "b".repeat(32),
        sender_binding_sha256: "f".repeat(64),
        sender: candidate.peer().clone(),
        receiver: candidate.own().clone(),
        fleet_id: candidate.fleet().to_owned(),
        recovery_key_id: rig.expected.clone(),
        issued_at_ms: TEST_WALL,
    }));
    let signer = rig.peer.signer.clone();
    rig.peer.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_COLLECT,
        Reply::Handler(Responder(Arc::new(move |params| {
            let response = if params["action"] == "offer" {
                Reply::Ok(offer.clone())
            } else {
                let nonce = params["nonce"].as_str().unwrap().to_owned();
                let request = request.lock().unwrap();
                let request = request.as_ref().unwrap();
                let state = match *step.borrow() {
                    PeerStep::Requesting => ReceiptState::Requesting,
                    PeerStep::Waiting => ReceiptState::Waiting,
                    PeerStep::Approved => ReceiptState::Approved,
                    PeerStep::Decline => ReceiptState::Declined,
                    PeerStep::Deliver => {
                        let response = request.seal(nonce, &signer);
                        return Box::pin(async move { response });
                    }
                    PeerStep::Busy => unreachable!("a refused request never polls"),
                };
                request.receipt(state, Some(nonce))
            };
            Box::pin(async move { response })
        }))),
    );
    steps
}

fn request_id() -> Value {
    json!({"request_id": REQUEST})
}

async fn start_attempt(record: &mut Recorder, rig: &mut StartRig, sample: bool) {
    let params = start_params(FIRST, &rig.expected);
    let mut frames = rig.dispatch(DESKTOP, START, params.clone()).await;
    let (_, respond) = rig.prompt(&mut frames).await;
    if sample {
        let reply = record
            .call(
                "status-by-start-id-question",
                rig,
                STATUS,
                json!({"start_id": FIRST}),
            )
            .await;
        assert_eq!(reply["question"], true);
        assert!(reply["handoff_age_ms"].is_null());
    }
    approve(respond);
    let frame = wait_for_signal(frames.recv()).await.unwrap();
    let reply = if sample {
        record.record("start-started", START, params, frame)
    } else {
        serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
    };
    assert_eq!(reply["result"], "started");
    assert_eq!(reply["transfer"]["request_id"], REQUEST);
    assert_eq!(reply["transfer"]["state"], "requesting");
}

async fn report_state(record: &mut Recorder, rig: &StartRig, state: &str) -> Value {
    wait_for_signal(async {
        loop {
            let reply = desktop_frame(rig, STATUS, request_id()).await;
            let body: Value = serde_json::from_slice(&reply.body).unwrap();
            if body["result"]["transfer"]["state"] == state {
                break;
            }
        }
    })
    .await;
    let reply = record.status(&format!("status-attempt-{state}"), rig).await;
    assert_eq!(reply["transfer"]["state"], state);
    reply
}

async fn receiving(record: &mut Recorder) {
    use crate::recovery_import_route::ImportHooks;

    let mut rig = sample_rig(RouteEpochs::default()).await;
    let steps = scripted_receiver(&rig, PeerStep::Requesting, true).await;
    start_attempt(record, &mut rig, true).await;
    let requesting = report_state(record, &rig, "requesting").await;
    assert!(requesting["transfer"]["answer_at"].is_null());
    let reply = record
        .call(
            "status-by-start-id-handed-off",
            &rig,
            STATUS,
            json!({"start_id": FIRST}),
        )
        .await;
    assert_eq!(reply["question"], false);
    assert_eq!(reply["handoff_age_ms"], 0);
    steps.send_replace(PeerStep::Waiting);
    let waiting = report_state(record, &rig, "waiting").await;
    assert_eq!(
        waiting["transfer"]["answer_at"],
        json!({"phone":true,"local_desktop":true})
    );
    let narrow = record
        .call("status-by-request-id", &rig, STATUS, request_id())
        .await;
    assert_eq!(
        narrow,
        json!({"boot_id":waiting["boot_id"], "transfer":waiting["transfer"]})
    );
    let unknown = record
        .call(
            "status-unknown-id",
            &rig,
            STATUS,
            json!({"request_id":"ad".repeat(16)}),
        )
        .await;
    assert_eq!(unknown["error"]["code"], "request_unknown");
    let reply = record
        .call("cancel-cancelled", &rig, CANCEL, request_id())
        .await;
    assert_eq!(reply["result"], "cancelled");
    report_state(record, &rig, "cancelled").await;
    let reply = record
        .call("cancel-already-final", &rig, CANCEL, request_id())
        .await;
    assert_eq!(reply["result"], "already_final");

    let mut rig = sample_rig(RouteEpochs::default()).await;
    let _steps = scripted_receiver(&rig, PeerStep::Waiting, false).await;
    start_attempt(record, &mut rig, false).await;
    wait_until(|| {
        rig.receiving()
            .report(None)
            .ok()
            .flatten()
            .is_some_and(|report| {
                report.phase == crate::recovery_transfer::receiving::Phase::Waiting
            })
    })
    .await;
    let reply = record
        .call("cancel-cancelling", &rig, CANCEL, request_id())
        .await;
    assert_eq!(reply["result"], "cancelling");
    let reply = record
        .status("status-attempt-cancel-unconfirmed", &rig)
        .await;
    assert_eq!(reply["transfer"]["state"], "waiting");
    assert_eq!(reply["transfer"]["reason"], "cancel_unconfirmed");
    assert_eq!(reply["progress"]["state"], "cancelled");

    for (state, step) in [
        ("declined", PeerStep::Decline),
        ("expired", PeerStep::Requesting),
        ("failed", PeerStep::Busy),
    ] {
        let mut rig = sample_rig(RouteEpochs::default()).await;
        let _steps = scripted_receiver(&rig, step, true).await;
        start_attempt(record, &mut rig, false).await;
        if state == "expired" {
            rig.receiving()
                .sample_clock
                .get()
                .unwrap()
                .set_wall(TEST_WALL + TRANSFER_VALIDITY_LIMIT_MS);
        }
        let reply = report_state(record, &rig, state).await;
        if state == "failed" {
            assert_eq!(reply["transfer"]["reason"], "transfer_receiver_busy");
            assert_eq!(
                reply["transfer"]["retry_at_ms"],
                TEST_WALL + TRANSFER_VALIDITY_LIMIT_MS
            );
        }
    }

    let (here, reached) = oneshot::channel();
    let (resume, next) = std::sync::mpsc::channel();
    let barrier = Mutex::new(Some((here, next)));
    let mut routes = RouteEpochs::default();
    routes.8.after_stage = Some(Box::new(move |_| {
        let (here, next) = barrier.lock().unwrap().take().unwrap();
        here.send(()).unwrap();
        next.recv().unwrap();
    }));
    let mut rig = sample_rig(routes).await;
    let steps = scripted_receiver(&rig, PeerStep::Approved, true).await;
    start_attempt(record, &mut rig, false).await;
    report_state(record, &rig, "approved").await;
    steps.send_replace(PeerStep::Deliver);
    wait_for_signal(reached).await.unwrap();
    report_state(record, &rig, "committing").await;
    let reply = record
        .call("cancel-committing", &rig, CANCEL, request_id())
        .await;
    assert_eq!(reply["result"], "committing");
    resume.send(()).unwrap();
    report_state(record, &rig, "imported").await;

    let mut rig = sample_rig(RouteEpochs {
        9: ImportHooks {
            fail_commit_status_read: Some(Box::new(|| true)),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    let steps = scripted_receiver(&rig, PeerStep::Approved, true).await;
    start_attempt(record, &mut rig, false).await;
    wait_until(|| {
        rig.receiving()
            .report(None)
            .ok()
            .flatten()
            .is_some_and(|report| {
                report.phase == crate::recovery_transfer::receiving::Phase::Approved
            })
    })
    .await;
    steps.send_replace(PeerStep::Deliver);
    let reply = report_state(record, &rig, "unfinished").await;
    assert_eq!(reply["transfer"]["reason"], "recovery_change_unfinished");
}

async fn giving(record: &mut Recorder) {
    use crate::recovery_transfer::giving::RequestKey;

    for wanted in [
        "requesting",
        "waiting",
        "approved",
        "delivered",
        "declined",
        "expired",
        "cancelled",
        "failed",
    ] {
        let rig = sample_rig(RouteEpochs::default()).await;
        let start = if matches!(wanted, "approved" | "delivered") {
            rig.peer.approved_phone_request(TEST_WALL).await
        } else {
            let start = rig.peer.body(rig.peer.offer().await, 1);
            if wanted == "waiting" {
                rig.peer.file_card(&start, false).await;
            } else {
                let reply = rig
                    .peer
                    .call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.peer.sign(&start))
                    .await;
                assert_eq!(reply["state"], "requesting");
            }
            start
        };
        let giving = rig.peer.surface.recovery_transfer_peers.giving().unwrap();
        let key = RequestKey {
            id: start.request_id.clone(),
            digest: start_digest(&start),
        };
        giving
            .with_giving(|state, now| {
                match wanted {
                    "declined" => state.finish(&key, None, now)?,
                    "failed" => state.fail_open(&key, RefusalCode::TransferApprovalInvalid, now),
                    _ => {}
                }
                Ok(())
            })
            .map_err(|refusal| refusal.code)
            .unwrap();
        match wanted {
            "expired" => rig.peer.wall(start.expires_at_ms),
            "cancelled" | "delivered" => {
                if wanted == "delivered" {
                    assert!(rig.peer.collect(&start).await["ciphertext_b64url"].is_string());
                }
                let action = if wanted == "cancelled" {
                    MutationAction::Cancel
                } else {
                    MutationAction::Ack
                };
                let reply = rig
                    .peer
                    .call(
                        CALLER,
                        OP_RECOVERY_KEY_REQUEST,
                        rig.peer.sign(&control(&start, action)),
                    )
                    .await;
                assert_eq!(reply["state"], wanted);
            }
            _ => {}
        }
        let reply = record
            .status(&format!("status-giving-{wanted}"), &rig)
            .await;
        assert_eq!(reply["giving"].as_array().unwrap().len(), 1);
        assert_eq!(reply["giving"][0]["state"], wanted);
    }
}

async fn reopened(record: &mut Recorder) {
    use credentials_core::store::{
        RecoveryTransferProgress, RecoveryTransferProgressState as Saved,
    };

    for (state, shown) in [
        (Saved::Requesting, "interrupted"),
        (Saved::Committing, "unfinished"),
    ] {
        let rig = sample_rig(RouteEpochs::default()).await;
        let expires_at_ms = TEST_WALL + TRANSFER_VALIDITY_LIMIT_MS;
        let past_boot = "24".repeat(16);
        rig.peer
            .store
            .start_recovery_transfer_progress(&RecoveryTransferProgress {
                request_id: REQUEST.into(),
                boot_id: past_boot.clone(),
                recovery_key_id: rig.expected.clone(),
                state: Saved::Requesting,
                expires_at_ms,
                code: None,
            })
            .unwrap();
        if state == Saved::Committing {
            assert!(rig
                .peer
                .store
                .update_recovery_transfer_progress(REQUEST, state, expires_at_ms, None)
                .unwrap());
        }
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: rig.peer.db.to_str().unwrap().into(),
            },
        };
        let vault_id = credentials_core::vault_id_for(rig.peer.db.parent().unwrap()).unwrap();
        let old_writer = Arc::downgrade(&rig.peer.store);
        drop((rig.peer.surface, rig.peer.admin, rig.peer.store));
        wait_until(|| old_writer.upgrade().is_none()).await;
        let key = MasterKey::from_bytes([140; MASTER_KEY_LEN]);
        let store = EncryptedStore::open(
            crate::open_sqlite(&descriptor).unwrap(),
            MasterKey::from_bytes([140; MASTER_KEY_LEN]),
        )
        .unwrap();
        let engine = Arc::new(crate::RefreshEngine::new(
            Arc::new(store),
            Vec::new(),
            Arc::new(crate::test_support::NoHttp),
        ));
        let surface = Arc::new(ReadSurface::new(
            engine.clone(),
            crate::FetchLimiter::new(crate::Caps::default()),
        ));
        surface.recovery_transfer_peers.use_test_wall(TEST_WALL);
        let admin = Arc::new(AdminSurface::new(
            engine,
            AdminMacKey::derive(&key),
            vault_id,
            key.key_id(),
        ));
        admin.record_connector_bind(
            DESKTOP,
            1,
            Principal::Direct,
            "",
            Some("alfonso-desktop".into()),
            None,
            None,
            None,
        );

        let params = json!({});
        let (route, mut frames) = mpsc::channel(1);
        let (control, _) = mpsc::channel(1);
        crate::handle_frame(
            request_frame(DESKTOP, STATUS, params.clone()),
            &Egress { route, control },
            &surface,
            &admin,
            &rig.routes,
        )
        .await
        .unwrap();
        let reply = record.record(
            &format!("status-reopened-{shown}"),
            STATUS,
            params,
            wait_for_signal(frames.recv()).await.unwrap(),
        );
        assert_eq!(reply["progress"]["state"], shown);
        assert_ne!(reply["boot_id"], past_boot);
        assert!(reply["transfer"].is_null());
    }
}

pub(crate) async fn locked_sample_replies(channel: u16, requests: Vec<Value>) -> Vec<Frame> {
    use crate::{federation::outbound::RegistrationClaims, startup_frames::LockedFrames};
    use credentials_core::{
        resolver::{self, PasswordStore, StartLook, VaultPassword},
        secret::Secret,
    };
    use subc_protocol::{
        peer::{OperatorApp, RouteBindPeer},
        session::ModuleControlRequest,
        BindIdentity, RouteTarget,
    };

    let root = TestTempDir::new("locked-local-transfer");
    let passwords = PasswordStore::system();
    let password = VaultPassword::new(&Secret::new("a fixture vault password".to_owned())).unwrap();
    passwords.bootstrap(root.path(), &password).unwrap();
    passwords.restart_computer_for_test(root.path());
    let StartLook::Closed(vault, _) = resolver::look_before_start(root.path(), None).unwrap()
    else {
        panic!("the fixture vault must be locked");
    };
    let (_state, closed) =
        tokio::sync::watch::channel(crate::startup_frames::ClosedReason::Locked(vault));
    let (incoming, mut ingress) = mpsc::channel(requests.len() + 1);
    let (route, mut replies) = mpsc::channel(requests.len());
    let (control, _controls) = mpsc::channel(8);
    let egress = Egress { route, control };
    let claims = RegistrationClaims::new(egress.control.clone());
    let mut locked = LockedFrames {
        ingress: &mut ingress,
        egress: &egress,
        control: &claims,
        closed,
    };
    let send = |channel, epoch, corr, value: Value| {
        incoming
            .try_send(Ok(Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                crate::control_flags(),
                channel,
                epoch,
                corr,
                serde_json::to_vec(&value).unwrap(),
            )
            .unwrap()))
            .unwrap();
    };
    let bind = ModuleControlRequest::RouteBind {
        route_channel: channel,
        epoch: 1,
        target: RouteTarget::ManagementSurface {
            module_id: credentials_core::MODULE_ID.into(),
        },
        identity: BindIdentity::new("fixture-desktop", "test"),
        principal: Some(Principal::Direct),
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: None,
        call_mode: None,
    };
    let mut bind = json!(bind);
    let stamp =
        json!(RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1))));
    bind.as_object_mut()
        .unwrap()
        .extend(stamp.as_object().unwrap().clone());
    send(0, 0, 1, bind);
    let count = requests.len();
    for (index, request) in requests.into_iter().enumerate() {
        send(channel, 1, 2 + index as u64, request);
    }
    drop(incoming);
    assert!(!locked.serve_until(std::future::pending()).await.unwrap());
    let frames = (0..count)
        .map(|index| {
            let frame = replies.try_recv().unwrap();
            assert_eq!(frame.header.corr, 2 + index as u64);
            frame
        })
        .collect();
    assert!(replies.try_recv().is_err());
    frames
}

#[tokio::test]
async fn recovery_transfer_desktop_replies_are_recorded_and_pinned() {
    let mut record = Recorder::default();
    offers(&mut record).await;
    start_refusals(&mut record).await;
    receiving(&mut record).await;
    giving(&mut record).await;
    reopened(&mut record).await;

    let params = start_params(FIRST, &"ac".repeat(16));
    let mut frames =
        locked_sample_replies(DESKTOP, vec![json!({"method": START, "params": params})]).await;
    let locked = record.record("start-vault-locked", START, params, frames.pop().unwrap());
    assert_eq!(
        locked,
        json!({"error":{"code":"vault_locked","class":"transient"}})
    );
    record.pin();
}
