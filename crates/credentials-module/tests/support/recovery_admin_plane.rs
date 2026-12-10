use super::*;
use crate::{OP_ADMIN_CHALLENGE, OP_ADMIN_OP, OP_OPERATOR_OP};
use credentials_core::{
    admin_auth::TranscriptParts, admin_ops::ADMIN_OP_SCHEMA_V2, enrollment::decode_lower_hex_32,
    settings::TerminalWidening,
};

const ADMIN: u16 = 2;
const EPOCH: u32 = 1;
const CREATE_PROMPT: &str = "Create a recovery key for this vault";
const REPLACE_PROMPT: &str = "Replace this vault's recovery key";

fn admin_rig(routes: RouteEpochs) -> Rig {
    let rig = rig_at(|_| routes);
    rig.bind(ADMIN, EPOCH, None);
    assert_eq!(
        rig.store.advisory_safety_settings().terminal_widening,
        TerminalWidening::Allowed,
    );
    rig
}

fn op(method: &str, mut params: Value) -> Value {
    params["op"] = json!(method);
    params["v"] = json!(ADMIN_OP_SCHEMA_V2);
    params
}

fn prepare_op(replace: bool) -> Value {
    op(PREPARE, json!({"replace": replace}))
}

fn export_op() -> Value {
    op(PASSWORD_FILE_CREATE, json!({"password": PASSWORD}))
}

async fn signed(rig: &Rig, op: &Value) -> Value {
    let challenge = rig
        .dispatch(OP_ADMIN_CHALLENGE, ADMIN, EPOCH, json!({}))
        .await;
    let challenge = success(admin_reply(challenge).await);
    let nonce = decode_lower_hex_32(challenge["nonce_hex"].as_str().unwrap()).unwrap();
    let vault_id = decode_lower_hex_32(challenge["vault_id_hex"].as_str().unwrap()).unwrap();
    let key = master_key();
    assert_eq!(challenge["key_id_hex"], key.key_id().to_hex());
    let op_body = Secret::new(serde_json::to_string(op).unwrap());
    let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
        vault_id: &vault_id,
        key_id: key.key_id(),
        nonce: &nonce,
        op_body: op_body.expose().as_bytes(),
    });
    let tag_hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    json!({"op_body": op_body.expose(), "tag_hex": tag_hex})
}

async fn dispatch(rig: &Rig, op: Value) -> mpsc::Receiver<Frame> {
    rig.dispatch(OP_ADMIN_OP, ADMIN, EPOCH, signed(rig, &op).await)
        .await
}

async fn admin_reply(replies: mpsc::Receiver<Frame>) -> Frame {
    with_hang_guard(
        "the authenticated admin reply",
        reply(replies, ADMIN, EPOCH),
    )
    .await
}

async fn unprompted(
    replies: mpsc::Receiver<Frame>,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
) -> Frame {
    tokio::select! {
        frame = admin_reply(replies) => frame,
        _ = prompts.recv() => panic!("admin operation asked an unexpected approval prompt"),
    }
}

async fn prompt(
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
    replies: &mut mpsc::Receiver<Frame>,
    summary: &str,
) -> oneshot::Sender<Answer> {
    expect_prompt_on(prompts, replies, summary, ADMIN, EPOCH).await
}

fn success(frame: Frame) -> Value {
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].take()
}

fn error_message(frame: Frame) -> String {
    assert_eq!(frame.header.ty, FrameType::Error);
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "admin_refused");
    error.message
}

async fn prepare(rig: &Rig, prompts: &mut mpsc::UnboundedReceiver<Prompt>, replace: bool) -> Value {
    let mut replies = dispatch(rig, prepare_op(replace)).await;
    let summary = if replace {
        REPLACE_PROMPT
    } else {
        CREATE_PROMPT
    };
    approve(prompt(prompts, &mut replies, summary).await);
    success(unprompted(replies, prompts).await)
}

#[tokio::test]
async fn admin_recovery_create_and_replace_prompt_only_at_prepare() {
    let rig = admin_rig(RouteEpochs::default());
    let mut prompts = rig.prompts();
    let mut kept: Option<String> = None;
    for (replace, keep_op) in [
        (false, "recovery_key_created"),
        (true, "recovery_key_replaced"),
    ] {
        let before = rig.store.read_audit(None).unwrap();
        let prepared = prepare(&rig, &mut prompts, replace).await;
        let id = prepared["recovery_key_id"].as_str().unwrap();
        let file = success(
            unprompted(
                dispatch(&rig, op(PASSWORD_FILE_CREATE, password_params(&prepared))).await,
                &mut prompts,
            )
            .await,
        );
        rig.assert_status(kept.as_deref(), false);
        assert_eq!(rig.store.read_audit(None).unwrap(), before);
        assert_password_file(&file, id, PASSWORD);

        let kept_reply = success(
            unprompted(
                dispatch(&rig, op(CONFIRM, params(&prepared))).await,
                &mut prompts,
            )
            .await,
        );
        assert_eq!(kept_reply["recovery_key_id"], id);
        rig.assert_status(Some(id), false);
        let mut rows: Vec<_> = rig
            .store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|row| row.payload_hash.as_deref() == Some(id))
            .collect();
        rows.sort_by_key(|row| row.seq);
        assert_eq!(
            rows.iter().map(|row| row.op.as_str()).collect::<Vec<_>>(),
            [keep_op, "recovery_key_exported"]
        );
        for row in rows {
            assert_eq!(row.actor, "route-admin");
            assert_eq!(
                row.alarm_reason.as_deref(),
                Some(AlarmReason::AdminWrite.as_str())
            );
        }
        kept = Some(id.into());
    }
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
}

#[tokio::test]
async fn admin_recovery_kept_export_prompts_at_open_safety_and_audits_after_approval() {
    let rig = admin_rig(RouteEpochs::default());
    let id = rig.seed_key();
    let mut prompts = rig.prompts();
    let before = rig.store.read_audit(None).unwrap();
    let mut replies = dispatch(&rig, export_op()).await;
    let answer = prompt(&mut prompts, &mut replies, PASSWORD_PROMPT).await;
    assert_eq!(rig.store.read_audit(None).unwrap(), before);
    approve(answer);
    let file = success(unprompted(replies, &mut prompts).await);
    assert_password_file(&file, &id, PASSWORD);
    let rows = rig.store.read_audit(None).unwrap();
    assert_eq!(rows.len(), before.len() + 1);
    let export = rows
        .iter()
        .find(|r| r.op == "recovery_key_exported")
        .unwrap();
    assert_eq!(export.actor, "route-admin");
    assert_eq!(export.payload_hash.as_deref(), Some(id.as_str()));
    assert_eq!(
        export.alarm_reason.as_deref(),
        Some(AlarmReason::AdminWrite.as_str())
    );
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
}

#[tokio::test]
async fn admin_recovery_no_confirmer_refuses_only_ops_that_need_approval() {
    let rig = admin_rig(RouteEpochs::default());
    assert_eq!(
        error_message(admin_reply(dispatch(&rig, prepare_op(false)).await).await),
        "approval_unavailable/transient: reason=unsupported_platform",
    );
    let id = rig.seed_key();
    let before = rig.store.read_audit(None).unwrap();
    assert_eq!(
        error_message(admin_reply(dispatch(&rig, export_op()).await).await),
        "approval_unavailable/transient: reason=unsupported_platform",
    );
    let unknown = op(
        CONFIRM,
        json!({"request_id":"00".repeat(16), "recovery_key_id":id}),
    );
    assert_eq!(
        error_message(admin_reply(dispatch(&rig, unknown).await).await),
        "request_unknown/permanent",
    );
    assert_eq!(rig.store.read_audit(None).unwrap(), before);
}

#[tokio::test]
async fn admin_recovery_preserves_presence_and_decline_reasons() {
    let rig = admin_rig(RouteEpochs::default());
    let id = rig.seed_key();
    let before = rig.store.read_audit(None).unwrap();
    let mut prompts = rig.prompts();
    for (supervisor_code, code_class, reasons) in [
        (
            "operator_presence_unavailable",
            "approval_unavailable/transient",
            &[
                "no_presence",
                "operator_prompt_setup_required",
                "provider_error",
                "root_user",
            ][..],
        ),
        (
            "operator_declined",
            "approval_declined/permanent",
            &["person", "backoff"][..],
        ),
    ] {
        for reason in reasons {
            for (body, summary) in [
                (prepare_op(true), REPLACE_PROMPT),
                (export_op(), PASSWORD_PROMPT),
            ] {
                let mut replies = dispatch(&rig, body).await;
                let answer = prompt(&mut prompts, &mut replies, summary).await;
                supervisor_refuses(answer, supervisor_code, reason);
                assert_eq!(
                    error_message(unprompted(replies, &mut prompts).await),
                    format!("{code_class}: reason={reason}"),
                );
                assert!(rig.routes.try_acquire_kdf_permit().is_some());
            }
        }
    }
    rig.assert_status(Some(&id), false);
    assert_eq!(rig.store.read_audit(None).unwrap(), before);
}

#[tokio::test]
async fn admin_recovery_distinguishes_decoding_version_and_classified_refusals() {
    let rig = admin_rig(RouteEpochs::default());
    let mut prompts = rig.prompts();
    let request_id = "00".repeat(16);
    let key_id = "11".repeat(16);
    for malformed in [
        op(PREPARE, json!({})),
        op(PREPARE, json!({"replace": 1})),
        op(PASSWORD_FILE_CREATE, json!({})),
        op(PASSWORD_FILE_CREATE, json!({"password":false})),
        op(
            PASSWORD_FILE_CREATE,
            json!({"password":PASSWORD,"create_request_id":null}),
        ),
        op(
            PASSWORD_FILE_CREATE,
            json!({"password":PASSWORD,"extra":true}),
        ),
        op(CONFIRM, json!({"request_id":request_id})),
        op(
            CONFIRM,
            json!({"request_id":false,"recovery_key_id":key_id}),
        ),
        op(
            CONFIRM,
            json!({"request_id":request_id,"recovery_key_id":false}),
        ),
    ] {
        let text = error_message(unprompted(dispatch(&rig, malformed).await, &mut prompts).await);
        assert!(text.starts_with("admin op body not decodable: "));
        assert!(!text.contains(PASSWORD));
    }
    for mut body in [
        prepare_op(false),
        export_op(),
        op(
            CONFIRM,
            json!({"request_id":request_id,"recovery_key_id":key_id}),
        ),
    ] {
        body["v"] = json!(1);
        let text = error_message(unprompted(dispatch(&rig, body).await, &mut prompts).await);
        assert!(text.contains("unsupported"));
        assert!(!text.starts_with("admin op body not decodable:"));
    }
    for (body, expected) in [
        (prepare_op(true), "no_recovery_key/permanent"),
        (
            op(PASSWORD_FILE_CREATE, json!({"password":"short"})),
            "password_rejected/permanent",
        ),
        (
            op(
                PASSWORD_FILE_CREATE,
                json!({"password":PASSWORD,"create_request_id":request_id}),
            ),
            "request_unknown/permanent",
        ),
        (
            op(
                CONFIRM,
                json!({"request_id":request_id,"recovery_key_id":"AB".repeat(16)}),
            ),
            "invalid_params/permanent",
        ),
    ] {
        assert_eq!(
            error_message(unprompted(dispatch(&rig, body).await, &mut prompts).await),
            expected
        );
    }
    rig.assert_status(None, false);
    assert!(rig.store.read_audit(None).unwrap().is_empty());
}

#[tokio::test]
async fn admin_recovery_exempt_ops_cannot_use_an_open_create_request() {
    let rig = admin_rig(RouteEpochs::default());
    let mut prompts = rig.prompts();
    let prepared = prepare(&rig, &mut prompts, false).await;
    for body in [
        prepare_op(false),
        op(PASSWORD_FILE_CREATE, password_params(&prepared)),
        op(CONFIRM, params(&prepared)),
    ] {
        assert_eq!(
            without_prompt(request(&rig, OP_OPERATOR_OP, body).await, &mut prompts).await,
            json!({"error": {
                "code": "operator_op_not_allowed",
                "class": "permanent",
                "message": "This operation is not available from the desktop app."
            }}),
        );
    }
    rig.assert_status(None, false);
    assert!(rig.store.read_audit(None).unwrap().is_empty());
    let kept = success(
        unprompted(
            dispatch(&rig, op(CONFIRM, params(&prepared))).await,
            &mut prompts,
        )
        .await,
    );
    assert_eq!(kept["recovery_key_id"], prepared["recovery_key_id"]);
    assert_audit(
        &rig,
        kept["recovery_key_id"].as_str().unwrap(),
        "route-admin",
        &["recovery_key_created"],
    );
}

#[tokio::test]
async fn admin_recovery_confirm_refuses_a_different_key_id() {
    let rig = admin_rig(RouteEpochs::default());
    let mut prompts = rig.prompts();
    let prepared = prepare(&rig, &mut prompts, false).await;
    let mut wrong = params(&prepared);
    let id = prepared["recovery_key_id"].as_str().unwrap();
    let different = if id.starts_with('0') { '1' } else { '0' };
    wrong["recovery_key_id"] = json!(format!("{different}{}", &id[1..]));
    let refused = unprompted(dispatch(&rig, op(CONFIRM, wrong)).await, &mut prompts).await;
    assert_eq!(error_message(refused), "recovery_key_mismatch/permanent");
    rig.assert_status(None, false);
    assert!(rig.store.read_audit(None).unwrap().is_empty());
}

#[tokio::test]
async fn admin_recovery_rechecks_direct_liveness_after_approval() {
    for (body, summary) in [
        (prepare_op(false), CREATE_PROMPT),
        (export_op(), PASSWORD_PROMPT),
    ] {
        let rig = admin_rig(RouteEpochs::default());
        if summary == PASSWORD_PROMPT {
            rig.seed_key();
        }
        let before = rig.store.read_audit(None).unwrap();
        let mut prompts = rig.prompts();
        let mut replies = dispatch(&rig, body).await;
        let answer = prompt(&mut prompts, &mut replies, summary).await;
        // Retire the admin bind but leave the test's reply receiver attached to the old epoch.
        rig.admin.drop_bind(ADMIN);
        approve(answer);
        assert_eq!(
            error_message(unprompted(replies, &mut prompts).await),
            "approval_unavailable/transient: reason=route_closed"
        );
        assert!(rig.routes.try_acquire_kdf_permit().is_some());
        assert_eq!(rig.store.read_audit(None).unwrap(), before);
    }
}

#[tokio::test]
async fn admin_recovery_busy_refuses_before_prompt_while_import_owns_kdf() {
    let (started, worker_started) = oneshot::channel();
    let (release, worker_release) = oneshot::channel();
    let signals = Mutex::new(Some((started, worker_release)));
    let rig = admin_rig(RouteEpochs {
        9: crate::recovery_import_route::ImportHooks {
            while_kdf_permit_held: Some(Box::new(move || {
                let (started, worker_release) = signals.lock().unwrap().take().unwrap();
                if started.send(()).is_ok() {
                    let _ = worker_release.blocking_recv();
                }
            })),
            ..Default::default()
        },
        ..Default::default()
    });
    let id = rig.seed_key();
    let before = rig.store.read_audit(None).unwrap();
    let import_key = RecoveryKey::new([43; 32]);
    let import_file = seal_export_file(&import_key, &Secret::new(PASSWORD.into())).unwrap();
    let mut import = request(
        &rig,
        crate::recovery_import_route::IMPORT,
        json!({
            "expect_id": id,
            "password_file_b64url": URL_SAFE_NO_PAD.encode(import_file),
            "password": PASSWORD,
        }),
    )
    .await;
    let mut prompts = rig.prompts();
    with_hang_guard("the import worker holding the KDF permit", async {
        tokio::select! {
            started = worker_started => started.unwrap(),
            _ = import.recv() => panic!("the import did not reach the KDF worker"),
            _ = prompts.recv() => panic!("the import prompted before opening its file"),
        }
    })
    .await;
    assert_eq!(
        error_message(unprompted(dispatch(&rig, export_op()).await, &mut prompts).await),
        "recovery_busy/transient",
    );
    release.send(()).unwrap();
    assert_refusal(
        without_prompt(import, &mut prompts).await,
        "recovery_key_mismatch",
        "permanent",
    );
    assert_eq!(rig.store.read_audit(None).unwrap(), before);
}

#[tokio::test]
async fn admin_recovery_file_limit_refuses_without_consuming_create() {
    let rig = admin_rig(RouteEpochs::default());
    let mut prompts = rig.prompts();
    let prepared = prepare(&rig, &mut prompts, false).await;
    let request_id = prepared["request_id"].as_str().unwrap();
    let key_id = prepared["recovery_key_id"].as_str().unwrap();
    // Populate the shared cap without running seven password KDFs.
    for _ in 0..7 {
        rig.routes
            .create_requests()
            .record_file(
                request_id,
                CreateSurface::for_actor(RecoveryChangeActor::RouteAdmin),
                RecoveryFileKind::Passkey,
                |_| Ok(()),
            )
            .unwrap();
    }
    let body = op(PASSWORD_FILE_CREATE, password_params(&prepared));
    let eighth = success(unprompted(dispatch(&rig, body.clone()).await, &mut prompts).await);
    assert_eq!(eighth["recovery_key_id"], key_id);
    assert_eq!(
        error_message(unprompted(dispatch(&rig, body).await, &mut prompts).await),
        "file_limit_reached/permanent",
    );
    assert!(rig.store.read_audit(None).unwrap().is_empty());
    let kept = success(
        unprompted(
            dispatch(&rig, op(CONFIRM, params(&prepared))).await,
            &mut prompts,
        )
        .await,
    );
    assert_eq!(kept["recovery_key_id"], key_id);
    let mut ops = vec!["recovery_key_created"];
    ops.extend(std::iter::repeat_n("recovery_key_passkey_exported", 7));
    ops.push("recovery_key_exported");
    assert_audit(&rig, key_id, "route-admin", &ops);
}

#[tokio::test]
async fn admin_recovery_and_desktop_cannot_take_each_others_requests() {
    for opened_on_admin in [true, false] {
        let rig = admin_rig(RouteEpochs::default());
        let mut prompts = rig.prompts();
        if opened_on_admin {
            let prepared = prepare(&rig, &mut prompts, false).await;
            for (method, body) in [
                (PASSWORD_FILE_CREATE, password_params(&prepared)),
                (CONFIRM, params(&prepared)),
            ] {
                assert_refusal(
                    without_prompt(request(&rig, method, body).await, &mut prompts).await,
                    "request_unknown",
                    "permanent",
                );
            }
            let kept = success(
                unprompted(
                    dispatch(&rig, op(CONFIRM, params(&prepared))).await,
                    &mut prompts,
                )
                .await,
            );
            assert_audit(
                &rig,
                kept["recovery_key_id"].as_str().unwrap(),
                "route-admin",
                &["recovery_key_created"],
            );
        } else {
            let prepared = rig.prepare(false, &mut prompts).await;
            for body in [
                op(PASSWORD_FILE_CREATE, password_params(&prepared)),
                op(CONFIRM, params(&prepared)),
            ] {
                assert_eq!(
                    error_message(unprompted(dispatch(&rig, body).await, &mut prompts).await),
                    "request_unknown/permanent"
                );
            }
            let kept = without_prompt(
                request(&rig, CONFIRM, params(&prepared)).await,
                &mut prompts,
            )
            .await;
            assert_audit(
                &rig,
                kept["recovery_key_id"].as_str().unwrap(),
                "operator_app:alfonso-desktop",
                &["recovery_key_created"],
            );
        }
    }
}
