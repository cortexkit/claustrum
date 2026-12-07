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
    fn login_command(&self, case: &Case, wall_ms: i64) -> Command {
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
            .args(["login", "--provider", &case.provider])
            .env("CK_AUTH_TEST_LOGIN_WALL_MS", wall_ms.to_string())
            .env("CK_AUTH_TEST_LOGIN_REPLIES", replies)
            .env_remove("CORTEXKIT_TEST_BYPASS_VALIDATION");
        command
    }

    fn capture(self, case: &Case, wall_ms: i64) -> Value {
        let mut command = self.login_command(case, wall_ms);
        command.args(["--id", &case.id]);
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
    command.env("CK_AUTH_TEST_LOGIN_WIRE", browser.wire.to_string());
    run_pasted_browser(
        command,
        browser.wire["authorize_url"].as_str().unwrap(),
        &browser.code,
    )
}

fn run_pasted_browser(
    mut command: Command,
    authorize_url: &str,
    code: &str,
) -> std::process::Output {
    let heading = format!("{authorize_url}?");
    let mut child = command
        .args(["--approve-on", "other", "--browser", "show"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start browser login");

    let stdout = child.stdout.take().unwrap();
    let (state_tx, state_rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut state_tx = Some(state_tx);
        let mut output = String::new();
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            output.push_str(&line);
            output.push('\n');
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
        output.into_bytes()
    });
    let state = match state_rx.recv_timeout(Duration::from_secs(120)) {
        Ok(state) => state,
        Err(_) => {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            reader.join().unwrap();
            panic!(
                "ck-auth did not present a browser authorization URL: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    };
    // Login state uses the unescaped base64url alphabet. Keep the generated state so
    // the subprocess exercises the real callback check rather than a test bypass.
    writeln!(child.stdin.take().unwrap(), "{code}#{state}").unwrap();
    let mut output = child.wait_with_output().unwrap();
    output.stdout = reader.join().unwrap();
    output
}

#[test]
fn cli_hosted_mcp_sign_in_saves_public_and_confidential_profiles_without_printing_secrets() {
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let inert_secret = "cli-inert-mcp-client-secret-marker";
    for (provider, issuer, recorded) in [
        ("notion", "https://mcp.notion.com", None),
        ("linear", "https://mcp.linear.app", None),
        (
            "figma",
            "https://api.figma.com",
            Some(include_str!(
                "fixtures/hosted-mcp-metadata/figma-authorization.json"
            )),
        ),
        (
            "supabase",
            "https://api.supabase.com",
            Some(include_str!(
                "fixtures/hosted-mcp-metadata/supabase-authorization.json"
            )),
        ),
    ] {
        let id = format!("oauth:{provider}");
        let metadata: Value = recorded.map_or_else(|| json!({
            "issuer":issuer, "authorization_endpoint":format!("{issuer}/authorize"),
            "token_endpoint":format!("{issuer}/token"),
            "registration_endpoint":format!("{issuer}/register"), "code_challenge_methods_supported":["S256"],
        }), |doc| serde_json::from_str(doc).unwrap());
        let authorize_url = metadata["authorization_endpoint"].as_str().unwrap();
        let mut registration = json!({"client_id":"oracle-hosted-mcp-client"});
        if recorded.is_some() {
            registration["client_secret"] = json!(inert_secret);
            registration["token_endpoint_auth_method"] = json!("client_secret_basic");
        }
        let case = Case {
            name: format!("hosted-mcp-{provider}"),
            provider: provider.into(),
            id: id.clone(),
            device: false,
            browser: None,
            key: None,
            account_id: None,
            replies: vec![
                json!({"method":"GET", "url":format!("{issuer}/.well-known/oauth-authorization-server"), "status":200, "body":metadata}),
                json!({"method":"POST", "url":metadata["registration_endpoint"], "status":201, "body":registration}),
                json!({"method":"POST", "url":metadata["token_endpoint"], "status":200, "body":{
                    "access_token":"cli-inert-mcp-access-marker", "refresh_token":"cli-inert-mcp-refresh-marker", "expires_in":3600,
                }}),
            ],
        };
        let vault = Vault::new(&case.name, &inputs);
        let output = run_pasted_browser(
            vault.login_command(&case, inputs.wall_ms),
            authorize_url,
            "cli-inert-mcp-code-marker",
        );
        assert!(output.status.success(), "{provider}: ck-auth login failed");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(&format!("logged in and stored {id}")));
        let stderr = String::from_utf8_lossy(&output.stderr);
        for marker in [
            "cli-inert-mcp-access-marker",
            "cli-inert-mcp-refresh-marker",
            "cli-inert-mcp-code-marker",
            inert_secret,
        ] {
            assert!(
                !stdout.contains(marker) && !stderr.contains(marker),
                "CLI emitted private OAuth material"
            );
        }
        let store = EncryptedStore::open(vault.sqlite(), vault.master_key).unwrap();
        let record = store.get(&id).unwrap();
        assert_eq!(record.refresh_adapter.as_deref(), Some("hosted-mcp"));
        let oauth = record.oauth.unwrap();
        assert_eq!(oauth.client_id.as_deref(), Some("oracle-hosted-mcp-client"));
        assert_eq!(oauth.expires_at_ms, Some(inputs.wall_ms + 3_600_000));
        assert!(
            oauth
                .client_secret
                .as_ref()
                .map(|secret| secret.expose().as_str())
                == recorded.map(|_| inert_secret)
        );
        assert!(!format!("{oauth:?}").contains(inert_secret));
        assert_eq!(store.provider_ids(&id).unwrap(), [provider]);
    }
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

const ANTHROPIC_ID: &str = "oauth:anthropic";
const FALLBACK_NOTE: &str =
    "NOTE: Claude did not grant a 1-year token; storing a refreshing login.";

fn anthropic_cli_login(
    vault: &Vault,
    wall_ms: i64,
    body: Value,
    valid: bool,
    replace: bool,
) -> String {
    use credentials_core::{catalog::login_provider, plan_detection::PROFILE_URL};

    let wire = login_provider("anthropic").unwrap();
    let mut replies = vec![json!({"method":"POST","url":wire.token_url,"status":200,"body":body})];
    if valid {
        replies.push(json!({"method":"GET","url":PROFILE_URL,"status":200,"body":fixture::anthropic_profile()}));
    }
    let case = Case {
        name: "anthropic".into(),
        provider: "anthropic".into(),
        id: ANTHROPIC_ID.into(),
        device: false,
        browser: None,
        key: None,
        account_id: None,
        replies,
    };
    let mut cmd = vault.login_command(&case, wall_ms);
    if replace {
        cmd.args(["--id", ANTHROPIC_ID, "--replace"]);
    }
    let browser = Browser {
        wire: serde_json::from_str::<Inputs>(INPUTS)
            .unwrap()
            .cases
            .into_iter()
            .find_map(|case| case.browser)
            .unwrap()
            .wire,
        code: "fixture-code".into(),
    };
    let output = run_browser(cmd, &browser);
    assert_eq!(
        output.status.success(),
        valid,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let authorize_url = stdout
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(browser.wire["authorize_url"].as_str().unwrap()))
        .unwrap();
    let url = reqwest::Url::parse(authorize_url).unwrap();
    let query: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query["scope"], "user:profile user:inference");
    assert_eq!(query["redirect_uri"], wire.code_redirect_uri.unwrap());
    stdout
}

#[test]
fn anthropic_cli_sign_in_and_replace_persist_long_lived_or_report_fallback() {
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let vault = Vault::new("anthropic-grants", &inputs);
    let db = rusqlite::Connection::open(vault.data_dir().join("store.db")).unwrap();
    for (replace, exchange_ms, version) in [
        (false, inputs.wall_ms, 1),
        (true, inputs.wall_ms + 70_000, 2),
    ] {
        let output = anthropic_cli_login(
            &vault,
            exchange_ms,
            fixture::anthropic_tokens(31_536_000),
            true,
            replace,
        );
        assert!(!output.contains(FALLBACK_NOTE));
        let store = EncryptedStore::open(vault.sqlite(), inputs.master_key()).unwrap();
        let record = store.get(ANTHROPIC_ID).unwrap();
        assert!(record.payload.expose() == fixture::ANTHROPIC_ACCESS.as_bytes());
        let oauth = record.oauth.unwrap();
        assert!(oauth.refresh_token.expose().is_empty());
        assert!(oauth.access_token.expose() == fixture::ANTHROPIC_ACCESS);
        let deadline = exchange_ms + 31_536_000_000;
        assert_eq!(record.expires_at_ms, Some(deadline));
        assert_eq!(oauth.expires_at_ms, Some(deadline));
        let (incarnation, stored_version, _) = fixture::stored_envelope(&db, ANTHROPIC_ID);
        assert_eq!(stored_version, version);
        assert_eq!(
            fixture::end_row(&db, ANTHROPIC_ID),
            Some((incarnation, version, deadline))
        );
        assert!(store
            .read_audit(None)
            .unwrap()
            .iter()
            .any(|entry| entry.op == "login" && entry.ts_ms != exchange_ms));
    }

    for (seconds, deadline) in [(28_800, inputs.wall_ms + 28_800_000), (i64::MAX, i64::MAX)] {
        let output = anthropic_cli_login(
            &vault,
            inputs.wall_ms,
            fixture::anthropic_tokens(seconds),
            true,
            true,
        );
        assert!(output.lines().any(|line| line == FALLBACK_NOTE));
        let store = EncryptedStore::open(vault.sqlite(), inputs.master_key()).unwrap();
        let oauth = store.get(ANTHROPIC_ID).unwrap().oauth.unwrap();
        assert!(oauth.refresh_token.expose() == fixture::ANTHROPIC_REFRESH);
        assert_eq!(oauth.expires_at_ms, Some(deadline));
        assert_eq!(fixture::end_row(&db, ANTHROPIC_ID), None);
    }
}

#[test]
fn anthropic_cli_refuses_invalid_grants_without_creating_or_replacing() {
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let vault = Vault::new("anthropic-refusals", &inputs);
    let db = rusqlite::Connection::open(vault.data_dir().join("store.db")).unwrap();
    let invalid = fixture::invalid_anthropic_grants();
    for (label, body) in &invalid {
        let output = anthropic_cli_login(&vault, inputs.wall_ms, body.clone(), false, false);
        assert!(!output.contains(FALLBACK_NOTE), "{label}");
        let store = EncryptedStore::open(vault.sqlite(), inputs.master_key()).unwrap();
        assert!(
            matches!(
                store.get(ANTHROPIC_ID),
                Err(credentials_core::store::StoreOpError::NotFound)
            ),
            "{label}"
        );
        assert_eq!(fixture::end_row(&db, ANTHROPIC_ID), None, "{label}");
    }
    anthropic_cli_login(
        &vault,
        inputs.wall_ms,
        fixture::anthropic_tokens(31_536_000),
        true,
        false,
    );
    let original = fixture::stored_envelope(&db, ANTHROPIC_ID);
    let end = fixture::end_row(&db, ANTHROPIC_ID);
    assert!(end.is_some());
    for (label, body) in invalid {
        let output = anthropic_cli_login(&vault, inputs.wall_ms, body, false, true);
        assert!(!output.contains(FALLBACK_NOTE), "{label}");
        assert!(
            fixture::stored_envelope(&db, ANTHROPIC_ID) == original,
            "{label} rewrote the sealed credential"
        );
        assert_eq!(fixture::end_row(&db, ANTHROPIC_ID), end, "{label}");
    }
}
