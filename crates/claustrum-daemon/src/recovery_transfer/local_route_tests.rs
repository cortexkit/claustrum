use super::*;
use crate::{transfer_local::{STATUS, CANCEL, START}, OP_ADMIN_CHALLENGE, OP_ADMIN_OP};
use credentials_core::{
    admin_auth::TranscriptParts,
    enrollment::decode_lower_hex_32,
    store::{RecoveryTransferProgress, RecoveryTransferProgressState},
};

const ADMIN: u16 = 2;
const REQUEST: &str = "01010101010101010101010101010101";

fn pinned(frame: Frame, ty: FrameType, line: usize) {
    let frames = include_str!("../../../credentials-module/tests/fixtures/recovery-transfer-v1/local-refusal-frames.jsonl");
    assert_eq!(frame.header.ty, ty);
    assert_eq!(frame.body, frames.lines().nth(line - 1).unwrap().as_bytes());
}

async fn desktop(rig: &Rig, method: &str, params: Value) -> Frame {
    with_hang_guard("the desktop transfer reply", reply(rig.dispatch(method, DESKTOP, 1, params).await, DESKTOP, 1)).await
}

async fn admin(rig: &Rig, body: &str, authenticate: bool) -> Frame {
    let challenge = with_hang_guard("the admin challenge", reply(rig.dispatch(OP_ADMIN_CHALLENGE, ADMIN, 1, json!({})).await, ADMIN, 1)).await;
    assert_eq!(challenge.header.ty, FrameType::Response);
    let challenge: Value = serde_json::from_slice(&challenge.body).unwrap();
    let challenge = &challenge["result"];
    let nonce = decode_lower_hex_32(challenge["nonce_hex"].as_str().unwrap()).unwrap();
    let vault_id = decode_lower_hex_32(challenge["vault_id_hex"].as_str().unwrap()).unwrap();
    let key = master_key();
    assert_eq!(challenge["key_id_hex"], key.key_id().to_hex());
    let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
        vault_id: &vault_id,
        key_id: key.key_id(),
        nonce: &nonce,
        op_body: body.as_bytes(),
    });
    let tag_hex: String = if authenticate {
        tag.iter().map(|b| format!("{b:02x}")).collect()
    } else {
        "00".repeat(tag.len())
    };
    with_hang_guard("the authenticated admin transfer reply", reply(rig.dispatch(OP_ADMIN_OP, ADMIN, 1, json!({"op_body":body,"tag_hex":tag_hex})).await, ADMIN, 1)).await
}

#[tokio::test]
async fn recovery_transfer_local_carriers_pin_status_and_refusal_frames() {
    let rig = Rig::new(ConfirmHooks::default());
    rig.bind(ADMIN, 1, None);
    let frame = desktop(&rig, STATUS, json!({})).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let ok: Value = serde_json::from_slice(&frame.body).unwrap();
    let boot = ok["result"]["boot_id"].as_str().unwrap();
    assert!(credentials_core::federation::is_lower_hex_16_bytes(boot));
    assert_eq!(ok, json!({"result": {
        "boot_id": boot, "offers": [], "offers_reason": "unknown", "known": false,
        "conflict": false, "transfer": null, "giving": [], "progress": null,
    }}));
    let all = r#"{"op":"recovery.transfer_status","v":2}"#;
    let direct = admin(&rig, all, true).await;
    assert_eq!(direct.header.ty, FrameType::Response);
    assert_eq!(direct.body, frame.body);

    for method in [STATUS, CANCEL] {
        let malformed = json!({"request_id": "bad id"});
        pinned(desktop(&rig, method, malformed.clone()).await, FrameType::Response, 1);
        let op = json!({"op": method, "v": 2, "request_id": malformed["request_id"]});
        pinned(admin(&rig, &op.to_string(), true).await, FrameType::Response, 1);
        pinned(desktop(&rig, method, json!({"request_id": REQUEST})).await, FrameType::Response, 2);
        let op = json!({"op": method, "v": 2, "request_id": REQUEST});
        pinned(admin(&rig, &op.to_string(), true).await, FrameType::Response, 2);
    }
    pinned(admin(&rig, r#"{"op":"recovery.transfer_status","v":1}"#, true).await, FrameType::Response, 1);
    pinned(admin(&rig, all, false).await, FrameType::Error, 6);
    pinned(admin(&rig, "{", true).await, FrameType::Error, 7);

    let request = br#"{"method":"recovery.transfer_status","params":{"request_id":"01010101010101010101010101010101","request_id":"02020202020202020202020202020202"}}"#;
    let repeated = rig.dispatch_bytes(DESKTOP, 1, request.to_vec()).await;
    pinned(reply(repeated, DESKTOP, 1).await, FrameType::Response, 1);
    for params in [Value::Null, json!({"request_id": null}), json!({"extra": true})] {
        pinned(desktop(&rig, STATUS, params).await, FrameType::Response, 1);
    }
    pinned(desktop(&rig, CANCEL, json!({})).await, FrameType::Response, 1);

    let untrusted = reply(rig.dispatch(STATUS, ADMIN, 1, json!({})).await, ADMIN, 1).await;
    assert_operator_carrier_required(untrusted.header.ty, &untrusted.body, STATUS);
    let mut retired = rig.dispatch(STATUS, DESKTOP, 0, json!({})).await;
    assert!(retired.recv().await.is_none());

    rig.store.start_recovery_transfer_progress(&RecoveryTransferProgress {
        request_id: REQUEST.into(),
        boot_id: boot.into(),
        recovery_key_id: "ef".repeat(16),
        state: RecoveryTransferProgressState::Requesting,
        expires_at_ms: 3_900_000,
        code: None,
    }).unwrap();
    let frame = desktop(&rig, STATUS, json!({})).await;
    let saved: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(saved["result"]["progress"], json!({
        "request_id": REQUEST, "state": "interrupted", "code": "recovery_transfer_interrupted",
        "expires_at_ms": 3_900_000,
    }));
    assert!(saved["result"]["transfer"].is_null());
    pinned(desktop(&rig, STATUS, json!({"request_id": REQUEST})).await, FrameType::Response, 2);

    sql(rig.dir(), "UPDATE settings SET value='invalid json' WHERE name='recovery.transfer_progress'");
    pinned(desktop(&rig, STATUS, json!({})).await, FrameType::Response, 3);
    pinned(admin(&rig, all, true).await, FrameType::Response, 3);
    let legacy = result(rig.dispatch(crate::recovery_status_route::STATUS, DESKTOP, 1, json!({})).await, 1).await;
    assert_eq!(legacy["recovery_change_pending"], false);
    assert!(legacy.get("boot_id").is_none());
    assert!(legacy.get("progress").is_none());
}

#[tokio::test]
async fn recovery_transfer_local_carriers_pin_locked_frames() {
    use crate::{federation::outbound::RegistrationClaims, startup_frames::LockedFrames};
    use credentials_core::{resolver::{self, PasswordStore, StartLook, VaultPassword}, secret::Secret};
    use subc_protocol::{session::ModuleControlRequest, BindIdentity, RouteTarget};

    let root = TestTempDir::new("locked-local-transfer");
    let dir = root.path();
    let passwords = PasswordStore::system();
    let password = VaultPassword::new(&Secret::new("a fixture vault password".to_owned())).unwrap();
    passwords.bootstrap(dir, &password).unwrap();
    passwords.restart_computer_for_test(dir);
    let StartLook::Closed(vault, _) = resolver::look_before_start(dir, None).unwrap() else {
        panic!("the fixture vault must be locked");
    };
    let (_state, closed) = watch::channel(vault);
    let (incoming, mut ingress) = mpsc::channel(8);
    let (route, mut replies) = mpsc::channel(8);
    let (control, _controls) = mpsc::channel(8);
    let egress = Egress { route, control };
    let claims = RegistrationClaims::new(egress.control.clone());
    let mut locked = LockedFrames { ingress: &mut ingress, egress: &egress, control: &claims, closed };
    let send = |channel, epoch, corr, value: Value| {
        incoming.try_send(Ok(Frame::build_with_version(PROTOCOL_VERSION, FrameType::Request,
            control_flags(), channel, epoch, corr, serde_json::to_vec(&value).unwrap()).unwrap())).unwrap();
    };
    let bind = ModuleControlRequest::RouteBind {
        route_channel: DESKTOP, epoch: 1,
        target: RouteTarget::ManagementSurface { module_id: credentials_core::MODULE_ID.into() },
        identity: BindIdentity::new("terminal", "test"),
        principal: Some(Principal::Direct), consumer_capabilities: None,
        role_versions: None, admission_facts: None, scope: None, call_mode: None,
    };
    send(0, 0, 1, serde_json::to_value(bind).unwrap());
    send(DESKTOP, 1, 2, json!({"method": STATUS, "params": {}}));
    send(DESKTOP, 1, 3, json!({"method": CANCEL, "params": {"request_id": REQUEST}}));
    send(DESKTOP, 1, 4, json!({"method": OP_ADMIN_CHALLENGE, "params": {}}));
    send(DESKTOP, 1, 5, json!({"method": OP_ADMIN_OP, "params": {
        "op_body": "{\"op\":\"recovery.transfer_status\",\"v\":2}", "tag_hex": ""
    }}));
    send(DESKTOP, 1, 6, json!({"method": START, "params": {}}));
    drop(incoming);
    assert!(!locked.serve_until(std::future::pending()).await.unwrap());
    for (corr, ty, line) in [(2, FrameType::Response, 4), (3, FrameType::Response, 4),
        (4, FrameType::Error, 5), (5, FrameType::Error, 5), (6, FrameType::Response, 4)] {
        let frame = replies.try_recv().unwrap();
        assert_eq!(frame.header.corr, corr);
        pinned(frame, ty, line);
    }
    assert!(replies.try_recv().is_err());
}

#[tokio::test]
async fn recovery_transfer_local_start_checks_the_local_key_without_peer_work() {
    let rig = Rig::new(ConfirmHooks::default());
    rig.bind(ADMIN, 1, None);
    let mut prompts = rig.prompts();
    let key_id = rig.seed_key();
    let audit_before = rig.store.read_audit(None).unwrap().len();
    let args = |id: u128, key: &str| json!({
        "from":"fed-computer:00112233445566778899aabbccddeeff", "expect_id":key,
        "replace":false,"start_id":format!("{id:032x}"),
    });
    let expected = json!({"result":{"result":"already_kept","recovery_key_id":key_id}});
    let kept = desktop(&rig, START, args(1, &key_id)).await;
    assert_eq!(serde_json::from_slice::<Value>(&kept.body).unwrap(), expected);
    let mut body = args(2, &key_id);
    body["op"] = json!(START);
    body["v"] = json!(2);
    let kept = admin(&rig, &body.to_string(), true).await;
    assert_eq!(serde_json::from_slice::<Value>(&kept.body).unwrap(), expected);

    let no_handoff = desktop(&rig, STATUS, json!({"start_id":args(1, &key_id)["start_id"]})).await;
    pinned(no_handoff, FrameType::Response, 2);
    pinned(desktop(&rig, START, args(1, &key_id)).await, FrameType::Response, 8);
    body["v"] = json!(1);
    pinned(admin(&rig, &body.to_string(), true).await, FrameType::Response, 8);
    pinned(desktop(&rig, START, json!({"start_id":REQUEST})).await, FrameType::Response, 8);
    pinned(desktop(&rig, STATUS, json!({"request_id":REQUEST,"start_id":REQUEST})).await, FrameType::Response, 1);

    let other = "4".repeat(32);
    let needs_replace = desktop(&rig, START, args(3, &other)).await;
    assert_eq!(serde_json::from_slice::<Value>(&needs_replace.body).unwrap()["result"]["error"]["code"], "recovery_key_exists");
    damage_confirmed_row(rig.dir());
    let unreadable = desktop(&rig, START, args(4, &other)).await;
    assert_eq!(serde_json::from_slice::<Value>(&unreadable.body).unwrap()["result"]["error"]["code"], "recovery_key_unreadable");
    assert!(prompts.try_recv().is_err());
    assert!(rig.store.recovery_transfer_progress().unwrap().is_none());
    assert_eq!(rig.store.read_audit(None).unwrap().len(), audit_before);
}

#[test]
fn recovery_transfer_local_health_reports_only_a_different_verified_key() {
    use subc_protocol::session::ModuleControlResponse;
    const DETAIL: &str = "your other computers keep a different recovery key: see ck auth status";
    let rig = Rig::new(ConfirmHooks::default());
    let fleet = rig.admin.fleet_recovery();
    let other = "f".repeat(32);
    fleet.set_status_for_test(Some(&other), false, false);
    assert!(!rig.health().contains(DETAIL));
    let key_id = rig.seed_key();
    let health = || {
        let ModuleControlResponse::HealthCheck { status, detail, .. } = health_report_with_usage(&rig.surface) else { panic!("expected a health report"); };
        (status, detail.unwrap_or_default().contains(DETAIL))
    };
    fleet.set_status_for_test(None, false, false);
    let (unchanged, false) = health() else { panic!("an unknown fleet must not show a different key"); };
    for (peer, conflict, known, line) in [
        (Some(other.as_str()), false, false, true),
        (Some(other.as_str()), false, true, true),
        (Some(key_id.as_str()), false, true, false),
        (None, true, true, false),
    ] {
        fleet.set_status_for_test(peer, conflict, known);
        assert_eq!(health(), (unchanged, line));
    }
    fleet.set_status_for_test(Some(&other), false, true);
    damage_confirmed_row(rig.dir());
    assert!(!rig.health().contains(DETAIL));
}
