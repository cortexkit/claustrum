//! A sign-in that finds its id taken when it saves, after its first look found it free.

use super::*;
use std::io::Write;

/// Sign in with a device code, and let another command create the same id after the first
/// look and before the save.
///
/// The recorded provider replies come through a named pipe. The command opens it after its
/// first look, and then waits for the replies, so the other create always lands between.
fn login_that_loses_to_another_create(
    vault: &GrantCliVault,
    peer: Option<&ProviderRoutePeer>,
) -> std::process::Output {
    let inputs: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/login_oracle/inputs.json")).unwrap();
    let case = inputs["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "device_oauth")
        .unwrap();
    let id = case["id"].as_str().unwrap();
    let replies = vault.root.join("replies.pipe");
    assert!(Command::new("mkfifo")
        .arg(&replies)
        .status()
        .unwrap()
        .success());
    let command = |args: &[&str]| {
        let mut command = cli();
        command
            .args(args)
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path);
        if let Some(peer) = peer {
            command.arg("--subc").arg(&peer.connection);
        }
        command
    };

    let provider = case["provider"].as_str().unwrap();
    let mut login = command(&["login", "--provider", provider, "--id", id, "--device"])
        .env("CK_AUTH_TEST_LOGIN_REPLIES", &replies)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (opened, pipe) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let pipe = std::fs::OpenOptions::new().write(true).open(replies);
        let _ = opened.send(pipe);
    });
    let mut pipe = match pipe.recv_timeout(std::time::Duration::from_secs(120)) {
        Ok(pipe) => pipe.unwrap(),
        Err(_) => {
            let _ = login.kill();
            let output = login.wait_with_output().unwrap();
            panic!("the sign-in never asked its provider: {output:?}");
        }
    };

    let other = command(&["put", "--id", id, "--payload-file", &payload_file("other")])
        .output()
        .unwrap();
    assert!(other.status.success(), "{other:?}");
    pipe.write_all(&serde_json::to_vec(&case["replies"]).unwrap())
        .unwrap();
    drop(pipe);
    login.wait_with_output().unwrap()
}

#[test]
fn device_login_gives_the_same_advice_live_and_offline_when_another_create_wins() {
    // Only a debug build can take its provider replies from a file.
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    for online in [false, true] {
        let vault = GrantCliVault::new("login-create-collision");
        vault.bootstrap();
        let peer = online.then(|| ProviderRoutePeer::start(&vault));
        let output = login_that_loses_to_another_create(&vault, peer.as_ref());
        assert_eq!(output.status.code(), Some(1), "online={online}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "error: 'oauth:xai' already holds a credential; use --replace or a labeled id\n",
            "online={online}"
        );
        if let Some(peer) = &peer {
            let ops = peer.observed.lock().unwrap();
            assert_eq!(
                ops.iter().map(|op| &op["op"]).collect::<Vec<_>>(),
                ["admin.store", "admin.store"],
                "the sign-in must reach the vault and be refused there"
            );
        }
        drop(peer);
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let kept = store.get("oauth:xai").unwrap();
        assert_eq!(kept.record_version, 1);
        assert!(kept.payload.expose() == b"other");
    }
}
