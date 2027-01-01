use super::*;
use std::{process::Output, process::Stdio};

// Relay the real CLI's signed request to the real vault. The stand-in supervisor
// provides route discovery and the person's answer, but never signs a request.
async fn run_cover(
    vault: &Vault,
    daemon: &mut Daemon,
    direct: Route,
    pair: Option<&Value>,
) -> Output {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let info = ConnectionInfo {
        schema: connection_file::SCHEMA_VERSION,
        wire_version: None,
        endpoints: vec![Endpoint {
            host: addr.ip().to_string(),
            port: addr.port(),
        }],
        key: vec![7; 32],
        daemon_id: [11; 16],
        pid: std::process::id(),
        daemon_ver: "test".into(),
    };
    let path = vault.root.join("cover-connection.json");
    connection_file::write_atomic(&path, &info).unwrap();
    let mut command = Command::from(vault.command(&["recovery-key", "cover"]));
    command
        .arg("--subc")
        .arg(path)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    timeout(SETUP_TIMEOUT, async {
        let relay = async {
            relay_call(&listener, &info, daemon, direct, None).await;
            if pair.is_some() {
                relay_call(&listener, &info, daemon, direct, pair).await;
            }
        };
        let (output, ()) = tokio::join!(command.output(), relay);
        output.unwrap()
    })
    .await
    .expect("cover did not finish talking to the vault")
}

async fn relay_call(
    listener: &TcpListener,
    info: &ConnectionInfo,
    daemon: &mut Daemon,
    direct: Route,
    pair: Option<&Value>,
) {
    let (mut client, _) = listener.accept().await.unwrap();
    authenticate_server(
        &mut client,
        &info.key,
        &info.daemon_id,
        "test",
        SETUP_TIMEOUT,
    )
    .await
    .unwrap();
    for (op, response) in [
        ("catalog.list", json!({"modules":[{"module_id":MODULE_ID}]})),
        (
            "route.open",
            json!({"route_channel":direct.channel,"route_epoch":direct.epoch}),
        ),
    ] {
        let frame = read_frame_timeout(&mut client).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.body).unwrap()["op"],
            op
        );
        let reply = control_frame(
            FrameType::Response,
            frame.header.corr,
            serde_json::to_vec(&response).unwrap(),
        );
        write_frame(&mut client, &reply).await.unwrap();
    }
    let challenge = read_frame_timeout(&mut client).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&challenge.body).unwrap()["method"],
        "admin.challenge"
    );
    write_frame(&mut daemon.peer, &challenge).await.unwrap();
    let reply = read_frame_timeout(&mut daemon.peer).await;
    write_frame(&mut client, &reply).await.unwrap();

    let frame = read_frame_timeout(&mut client).await;
    let request: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(request["method"], "admin.op");
    let signed: Value =
        serde_json::from_str(request["params"]["op_body"].as_str().unwrap()).unwrap();
    let reply = if let Some(pair) = pair {
        assert_eq!(signed, lock_confirm_admin(pair));
        let prompt = daemon.lock_question_for(direct, pair, request, false).await;
        let body = daemon
            .answer_lock_question(direct, prompt, FrameType::Response, yes_here())
            .await;
        Frame::build(
            FrameType::Response,
            frame.header.flags,
            direct.channel,
            direct.epoch,
            frame.header.corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap()
    } else {
        assert_eq!(signed, json!({"op":"admin.status","v":1}));
        write_frame(&mut daemon.peer, &frame).await.unwrap();
        read_frame_timeout(&mut daemon.peer).await
    };
    write_frame(&mut client, &reply).await.unwrap();
}

#[tokio::test]
async fn recovery_lock_cover_cli_names_the_key_that_no_longer_opens_the_backup() {
    let (vault, mut daemon, _, _, _, pair) = waiting_lock_on(false).await;
    let id = pair["recovery_key_id"].as_str().unwrap();
    let earlier = recovery::recovery_key_id(&RecoveryKey::new([0x42; 32]));
    daemon.lock_asks = Some(format!(
        "Let your account's recovery key ({id}) open this computer's backup? \
         Recovery key {earlier} then no longer opens it."
    ));
    let direct = daemon.bind(9, Principal::Direct, None).await;
    let output = run_cover(&vault, &mut daemon, direct, Some(&pair)).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "Your account's recovery key ({id}) now opens this computer's backup.\n\
             Recovery key {earlier} no longer opens it.\n"
        )
    );
    daemon.finish().await;
}

#[tokio::test]
async fn recovery_lock_cover_cli_reads_status_and_uses_a_signed_confirmation() {
    let (vault, daemon, _, _, _, pair) = waiting_lock().await;
    daemon.finish().await;
    vault
        .store()
        .record_safety_raises(credentials_core::settings::SafetySettings::STRICT)
        .unwrap();
    let mut daemon = vault.start().await;
    let direct = daemon.bind(9, Principal::Direct, None).await;
    let output = run_cover(&vault, &mut daemon, direct, Some(&pair)).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = pair["recovery_key_id"].as_str().unwrap();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("Your account's recovery key ({id}) now opens this computer's backup, too.\n")
    );
    assert_eq!(vault.lock_entries(), 2);
    assert_eq!(vault.audit().last().unwrap().actor, "route-admin");

    let output = run_cover(&vault, &mut daemon, direct, None).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("No recovery key is waiting for your approval."));
    assert_eq!(vault.lock_entries(), 2);
    daemon.finish().await;
}

#[tokio::test]
async fn recovery_lock_cover_rejects_an_old_yes_and_does_not_consume_the_new_question() {
    use recovery::lock_entry::LockEntry;

    let (vault, mut daemon, engram, desktop, offered, pair) = waiting_lock().await;
    let direct = daemon.bind(9, Principal::Direct, None).await;
    let op = lock_confirm_admin(&pair);
    let request = daemon.signed_admin(direct, &vault, &op).await;
    let prompt = daemon
        .lock_question_for(direct, &pair, request, false)
        .await;
    // Reuse the key from the prompt, but link its new body to an unaccepted predecessor.
    let unrelated = RecoveryKey::new([0x44; 32]);
    let predecessor = LockEntry::build(LOCK_ACCOUNT, &unrelated, None, None)
        .unwrap()
        .validate(LOCK_ACCOUNT)
        .unwrap();
    let newer =
        LockEntry::build(LOCK_ACCOUNT, &offered, Some(&predecessor), Some(&unrelated)).unwrap();
    assert_eq!(
        daemon
            .sync_lock(engram, lock_params(LOCK_ACCOUNT, vec![json!(newer)]))
            .await["result"]["state"],
        "needs_person"
    );
    assert_refusal(
        daemon
            .answer_lock_question(direct, prompt, FrameType::Response, yes_here())
            .await,
        "lock_entry_changed",
        "permanent",
    );
    let waiting = daemon.lock_status(desktop).await["recovery_lock_waiting"].clone();
    assert_eq!(waiting["recovery_key_id"], pair["recovery_key_id"]);
    assert_ne!(waiting["entry_sha256"], pair["entry_sha256"]);
    assert_eq!(vault.lock_entries(), 1);
    daemon.finish().await;
}
