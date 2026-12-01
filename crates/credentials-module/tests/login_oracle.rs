//! Replay legacy login replies through `ck-auth` and compare the durable results.
#![cfg(all(debug_assertions, feature = "test-support"))]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::store::EncryptedStore;
use serde_json::{json, Map, Value};

#[path = "support/isolated_cli.rs"]
mod isolated_cli;

#[path = "support/login_oracle_fixture.rs"]
mod fixture;
use fixture::{snapshot, Browser, Case, Inputs, Vault, EXPECTED, INPUTS};

impl Vault {
    fn capture(self, case: &Case, wall_ms: i64) -> Value {
        let replies = self.root.join("replies.json");
        std::fs::write(&replies, serde_json::to_vec(&case.replies).unwrap()).unwrap();

        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .arg("--data-dir")
            .arg(self.data_dir())
            .arg("--key-path")
            .arg(self.root.join("master.key"))
            .args(["login", "--provider", &case.provider, "--id", &case.id])
            .env("CK_AUTH_TEST_LOGIN_WALL_MS", wall_ms.to_string())
            .env("CK_AUTH_TEST_LOGIN_REPLIES", replies)
            .env_remove("CORTEXKIT_TEST_BYPASS_VALIDATION");
        if case.device {
            command.arg("--device");
        }
        if let Some(key) = &case.key {
            let path = self.root.join("payload");
            std::fs::write(&path, key).unwrap();
            command.arg("--payload-file").arg(path);
        }
        if let Some(account) = &case.account_id {
            command.args(["--account-id", account]);
        }

        let output = match &case.browser {
            Some(browser) => run_browser(command, browser),
            None => command.output().expect("run ck-auth login"),
        };
        assert!(
            output.status.success(),
            "{}: ck-auth login failed",
            case.name
        );

        let store = EncryptedStore::open(self.sqlite(), self.master_key).unwrap();
        snapshot(&store, &case.id)
    }
}

fn run_browser(mut command: Command, browser: &Browser) -> std::process::Output {
    let heading = format!("{}?", browser.wire["authorize_url"].as_str().unwrap());
    let mut child = command
        .args(["--approve-on", "other", "--browser", "show"])
        .env("CK_AUTH_TEST_LOGIN_WIRE", browser.wire.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start browser login");

    let stdout = child.stdout.take().unwrap();
    let (state_tx, state_rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut state_tx = Some(state_tx);
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let Some(query) = line.trim().strip_prefix(&heading) else {
                continue;
            };
            if let Some(state) = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("state="))
            {
                if let Some(tx) = state_tx.take() {
                    let _ = tx.send(state.to_owned());
                }
            }
        }
    });
    let state = match state_rx.recv_timeout(Duration::from_secs(120)) {
        Ok(state) => state,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ck-auth did not present a browser authorization URL");
        }
    };
    // Login state uses the unescaped base64url alphabet. Keep the generated state so
    // the subprocess exercises the real callback check rather than a test bypass.
    writeln!(child.stdin.take().unwrap(), "{}#{state}", browser.code).unwrap();
    let output = child.wait_with_output().unwrap();
    reader.join().unwrap();
    output
}

#[test]
fn legacy_login_oracle_matches_durable_cli_outputs() {
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let mut actual = Map::new();
    for case in &inputs.cases {
        assert!(case
            .replies
            .iter()
            .all(|reply| reply["body"].get("expires_in").is_none()));
        let projection = Vault::new(&case.name, &inputs).capture(case, inputs.wall_ms);
        assert!(actual.insert(case.name.clone(), projection).is_none());
    }
    let expected: Map<String, Value> = serde_json::from_str(EXPECTED).unwrap();
    assert_eq!(actual.len(), expected.len());
    for (name, projection) in actual {
        assert!(
            expected.get(&name) == Some(&projection),
            "legacy result changed for {name}"
        );
    }
}

#[test]
fn cli_wall_clock_drives_relative_browser_and_device_expiry() {
    let mut inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let cases = std::mem::take(&mut inputs.cases);
    for mut case in cases
        .into_iter()
        .filter(|case| case.browser.is_some() || case.device)
    {
        case.replies.last_mut().unwrap()["body"]["expires_in"] = json!(17);
        let name = format!("{}-relative-clock", case.name);
        let output = Vault::new(&name, &inputs).capture(&case, inputs.wall_ms);
        let expiry = json!(inputs.wall_ms + 17_000);
        assert_eq!(output["record"]["expires_at_ms"], expiry);
        assert_eq!(output["record"]["oauth"]["expires_at_ms"], expiry);
    }
}
