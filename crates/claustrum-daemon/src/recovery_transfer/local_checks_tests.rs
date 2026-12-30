use std::{
    future::Future,
    pin::Pin,
    task::{Context, Waker},
};

use crate::{
    federation::ingress::ScopedCaller,
    recovery_transfer::receiving::{install_local_attempt, with_receiving_locked, Carrier},
    serve_read_request, transfer_local, ReadRequest, RouteRequest,
};

use super::*;

fn request_frame(channel: u16, method: &str, params: &Value) -> Frame {
    Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        channel,
        1,
        7,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
    )
    .unwrap()
}

fn retire_while_status_is_pending(
    rig: &Rig,
    status: Pin<&mut (impl Future + ?Sized)>,
    retire: impl FnOnce(),
) {
    let receiving = rig.surface.recovery_transfer_peers.receiving().unwrap();
    // The status handler checks its bind before it awaits the receiver snapshot.
    // Holding the receiving state forces that await to stay pending on the first poll.
    with_receiving_locked(&receiving, || {
        assert!(status
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        retire();
    });
}

#[tokio::test]
async fn local_transfer_cancel_rejects_an_unknown_member() {
    let rig = Rig::new(ConfirmHooks::default());
    pinned(
        desktop(&rig, CANCEL, json!({"request_id": REQUEST, "extra": true})).await,
        FrameType::Response,
        1,
    );
}

#[tokio::test]
async fn local_transfer_desktop_status_drops_its_answer_after_unbind() {
    let rig = Rig::new(ConfirmHooks::default());
    let params = json!({});
    let frame = request_frame(DESKTOP, STATUS, &params);
    let bind = rig.admin.capture_operator_bind(DESKTOP, 1).unwrap();
    // The outer frame writer also checks the epoch. Test the handler's own reply
    // fence before that check can discard the result independently.
    let mut status = std::pin::pin!(transfer_local::serve_desktop(
        STATUS,
        &rig.surface,
        &rig.routes,
        frame.header,
        Some(&bind),
        &rig.admin,
        (&params, Some(&frame.body)),
    ));
    retire_while_status_is_pending(&rig, status.as_mut(), || rig.routes.remove(DESKTOP));
    assert_eq!(
        with_hang_guard("the retired desktop status", status).await,
        None
    );
}

#[tokio::test]
async fn local_transfer_admin_status_refuses_after_unbind() {
    let rig = Rig::new(ConfirmHooks::default());
    rig.bind(ADMIN, 1, None);
    let challenge = reply(
        rig.dispatch(OP_ADMIN_CHALLENGE, ADMIN, 1, json!({})).await,
        ADMIN,
        1,
    )
    .await;
    assert_eq!(challenge.header.ty, FrameType::Response);
    let challenge: Value = serde_json::from_slice(&challenge.body).unwrap();
    let nonce = decode_lower_hex_32(challenge["result"]["nonce_hex"].as_str().unwrap()).unwrap();
    let vault_id =
        decode_lower_hex_32(challenge["result"]["vault_id_hex"].as_str().unwrap()).unwrap();
    let key = master_key();
    let body = json!({"op": STATUS, "v": 2}).to_string();
    let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
        vault_id: &vault_id,
        key_id: key.key_id(),
        nonce: &nonce,
        op_body: body.as_bytes(),
    });
    let tag_hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    let frame = request_frame(
        ADMIN,
        OP_ADMIN_OP,
        &json!({"op_body": body, "tag_hex": tag_hex}),
    );
    let (writer, replies) = mpsc::channel(1);
    let mut status = serve_read_request(
        RouteRequest::decode(frame),
        &writer,
        &rig.surface,
        &rig.admin,
        ScopedCaller::hand_only(Some(Principal::Direct)),
        &rig.routes,
    );
    retire_while_status_is_pending(&rig, status.as_mut(), || {
        rig.routes.remove(ADMIN);
        rig.admin.drop_bind_at(ADMIN, 1);
    });
    with_hang_guard("the retired admin status", status)
        .await
        .unwrap();
    drop(writer);

    let frame = reply(replies, ADMIN, 1).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "a retired admin bind got a status answer"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&frame.body).unwrap(),
        json!({
            "code": "admin_refused",
            "message": "admin ops require the same direct bind",
        })
    );
}

#[tokio::test]
async fn local_transfer_cancel_refuses_the_other_carrier_without_stopping_the_attempt() {
    for starter in [Carrier::Desktop, Carrier::Admin] {
        let rig = Rig::new(ConfirmHooks::default());
        rig.bind(ADMIN, 1, None);
        let receiving = rig.surface.recovery_transfer_peers.receiving().unwrap();
        let id = install_local_attempt(&receiving, Arc::clone(&rig.store), starter);
        let params = json!({"request_id": id});

        let before = desktop(&rig, STATUS, params.clone()).await;
        assert_eq!(before.header.ty, FrameType::Response);
        let status: Value = serde_json::from_slice(&before.body).unwrap();
        assert_eq!(status["result"]["transfer"]["request_id"], id);
        assert_eq!(status["result"]["transfer"]["state"], "requesting");

        let refusal = match starter {
            Carrier::Desktop => {
                let op = json!({"op": CANCEL, "v": 2, "request_id": id});
                admin(&rig, &op.to_string(), true).await
            }
            Carrier::Admin => desktop(&rig, CANCEL, params.clone()).await,
        };
        pinned(refusal, FrameType::Response, 2);
        let after = desktop(&rig, STATUS, params).await;
        assert_eq!(after.header.ty, FrameType::Response);
        assert_eq!(after.body, before.body);
    }
}

#[tokio::test]
async fn local_transfer_status_says_computer_removed_without_a_connection() {
    let rig = Rig::new(ConfirmHooks::default());
    assert!(rig.admin.home().outbound().is_none());
    let before = result(rig.dispatch(STATUS, DESKTOP, 1, json!({})).await, 1).await;
    assert_eq!(before["offers_reason"], "unknown");

    rig.store.record_removal_from_account(true).unwrap();
    let after = result(rig.dispatch(STATUS, DESKTOP, 1, json!({})).await, 1).await;
    assert_eq!(after["offers"], json!([]));
    assert_eq!(after["offers_reason"], "computer_removed");
}

#[test]
fn local_transfer_request_debug_redacts_status_and_cancel_parameters() {
    for method in [STATUS, CANCEL] {
        let request: ReadRequest = serde_json::from_value(json!({
            "method": method,
            "params": {"request_id": REQUEST},
        }))
        .unwrap();
        assert_eq!(request.params["request_id"], REQUEST);
        let debug = format!("{request:?}");
        assert!(debug.contains(method));
        assert!(!debug.contains(REQUEST), "{method} exposed the request ID");
    }
}
