//! Replay legacy login replies through `ck-auth` and compare the durable results.
#![cfg(debug_assertions)]

use std::io::{BufRead, BufReader, Read, Write};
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

fn run_pasted_browser(command: Command, authorize_url: &str, code: &str) -> std::process::Output {
    run_pasted_browser_mode(command, authorize_url, code, false)
}

fn run_pasted_browser_mode(
    command: Command,
    authorize_url: &str,
    code: &str,
    json: bool,
) -> std::process::Output {
    run_pasted_callback(command, authorize_url, json, |state| {
        format!("{code}#{state}")
    })
}

/// Paste whatever `callback` makes of the login's state.
fn run_pasted_callback(
    mut command: Command,
    authorize_url: &str,
    json: bool,
    callback: impl FnOnce(&str) -> String,
) -> std::process::Output {
    let heading = format!("{authorize_url}?");
    let mut child = command
        .args(["--approve-on", "other", "--browser", "show"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start browser login");

    let progress: Box<dyn Read + Send> = if json {
        Box::new(child.stderr.take().unwrap())
    } else {
        Box::new(child.stdout.take().unwrap())
    };
    let (state_tx, state_rx) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut state_tx = Some(state_tx);
        let mut output = String::new();
        for line in BufReader::new(progress).lines().map_while(Result::ok) {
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
    writeln!(child.stdin.take().unwrap(), "{}", callback(&state)).unwrap();
    let mut output = child.wait_with_output().unwrap();
    if json {
        output.stderr = reader.join().unwrap();
    } else {
        output.stdout = reader.join().unwrap();
    }
    output
}

fn normalize_login_progress(stdout: &str, endpoint: &str) -> String {
    stdout
        .lines()
        .map(|line| {
            if !line.trim().starts_with(endpoint) {
                return line.to_owned();
            }
            let mut url = reqwest::Url::parse(line.trim()).unwrap();
            let mut pairs: Vec<_> = url.query_pairs().into_owned().collect();
            for (key, value) in &mut pairs {
                *value = match key.as_str() {
                    "state" => "fixed-fixture-state".into(),
                    "code_challenge" => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                    _ => continue,
                };
            }
            url.query_pairs_mut().clear().extend_pairs(pairs);
            format!("  {url}")
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

#[test]
fn mcp_cli_refuses_a_changed_client_document_and_names_its_digest() {
    const RESOURCE: &str = "https://server.example.test/team/mcp";
    const ISSUER: &str = "https://issuer.example.test";
    const AUTHORIZE: &str = "https://issuer.example.test/authorize";
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let vault = Vault::new("mcp-cli-changed-document", &inputs);
    let case = Case {
        name: "changed client document".into(),
        provider: "mcp".into(),
        id: "oauth:mcp:server.example.test".into(),
        device: false,
        browser: None,
        key: None,
        account_id: None,
        replies: vec![
            json!({"method":"POST","url":RESOURCE,"status":401,"body":null}),
            json!({"method":"GET","url":"https://server.example.test/.well-known/oauth-protected-resource/team/mcp","status":200,
                   "body":{"resource":RESOURCE,"authorization_servers":[ISSUER]}}),
            json!({"method":"GET","url":format!("{ISSUER}/.well-known/oauth-authorization-server"),"status":200,"body":{
                "issuer":ISSUER,"authorization_endpoint":AUTHORIZE,"token_endpoint":format!("{ISSUER}/token"),
                "code_challenge_methods_supported":["S256"],"client_id_metadata_document_supported":true}}),
            json!({"method":"GET","url":"https://account.cortexkit.io/oauth/mcp-client-v1.json","status":200,"body":{}}),
        ],
    };
    let output = vault
        .login_command(&case, inputs.wall_ms)
        .args([
            "--resource",
            RESOURCE,
            "--approve-on",
            "other",
            "--browser",
            "show",
        ])
        .output()
        .expect("run ck-auth login");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("The CortexKit client file changed unexpectedly (received SHA-256: 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a); sign-in refused."), "{stderr}");
    assert!(!String::from_utf8(output.stdout)
        .unwrap()
        .contains(AUTHORIZE));
}

#[test]
fn mcp_cli_says_that_the_service_does_not_let_the_vault_register() {
    const RESOURCE: &str = "https://server.example.test/team/mcp";
    const ISSUER: &str = "https://issuer.example.test";
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let vault = Vault::new("mcp-cli-registration-refused", &inputs);
    let case = Case {
        name: "registration refused".into(),
        provider: "mcp".into(),
        id: "oauth:mcp:server.example.test".into(),
        device: false,
        browser: None,
        key: None,
        account_id: None,
        replies: vec![
            json!({"method":"POST","url":RESOURCE,"status":401,"body":null}),
            json!({"method":"GET","url":"https://server.example.test/.well-known/oauth-protected-resource/team/mcp","status":200,
                   "body":{"resource":RESOURCE,"authorization_servers":[ISSUER]}}),
            json!({"method":"GET","url":format!("{ISSUER}/.well-known/oauth-authorization-server"),"status":200,"body":{
                "issuer":ISSUER,"authorization_endpoint":format!("{ISSUER}/authorize"),"token_endpoint":format!("{ISSUER}/token"),
                "registration_endpoint":format!("{ISSUER}/register"),"code_challenge_methods_supported":["S256"]}}),
            json!({"method":"POST","url":format!("{ISSUER}/register"),"status":403,"body":{}}),
        ],
    };
    let output = vault
        .login_command(&case, inputs.wall_ms)
        .args(["--resource", RESOURCE])
        .args(["--approve-on", "other", "--browser", "show"])
        .output()
        .expect("run ck-auth login");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("This service only lets in programs it has approved, and CortexKit isn't one of them yet. (HTTP 403)"),
        "{stderr}"
    );
}

#[test]
fn mcp_cli_scope_adds_to_the_recorded_grant_and_keeps_it_when_the_server_grants_less() {
    const RESOURCE: &str = "https://server.example.test/team/mcp";
    const ISSUER: &str = "https://issuer.example.test";
    const AUTHORIZE: &str = "https://issuer.example.test/authorize";
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let vault = Vault::new("mcp-cli-more-access", &inputs);
    let case = |granted: &str| Case {
        name: "more access".into(),
        provider: "mcp".into(),
        id: "oauth:mcp:server.example.test".into(),
        device: false,
        browser: None,
        key: None,
        account_id: None,
        replies: vec![
            json!({"method":"POST","url":RESOURCE,"status":401,"body":null}),
            json!({"method":"GET","url":"https://server.example.test/.well-known/oauth-protected-resource/team/mcp","status":200,
                       "body":{"resource":RESOURCE,"authorization_servers":[ISSUER],"scopes_supported":["user:read"]}}),
            json!({"method":"GET","url":format!("{ISSUER}/.well-known/oauth-authorization-server"),"status":200,"body":{
                    "issuer":ISSUER,"authorization_endpoint":AUTHORIZE,"token_endpoint":format!("{ISSUER}/token"),
                    "registration_endpoint":format!("{ISSUER}/register"),"code_challenge_methods_supported":["S256"]}}),
            json!({"method":"POST","url":format!("{ISSUER}/register"),"status":201,"body":{"client_id":"public-client"}}),
            json!({"method":"POST","url":format!("{ISSUER}/token"),"status":200,"body":{
                    "access_token":format!("inert access for {granted}"),"refresh_token":"inert-refresh","scope":granted}}),
        ],
    };
    let run = |granted: &str, args: &[&str]| {
        let mut command = vault.login_command(&case(granted), inputs.wall_ms);
        command.args(["--resource", RESOURCE]).args(args);
        let output = run_pasted_browser(command, AUTHORIZE, "fixture-code");
        (
            output.status.success(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let (ok, stdout, stderr) = run("user:read account:read", &[]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("scope=user%3Aread&"), "{stdout}");

    let more = [
        "--replace",
        "--scope",
        "workers:write",
        "--scope",
        "zones:read",
    ];
    let asked = "scope=account%3Aread+user%3Aread+workers%3Awrite+zones%3Aread&";
    let (ok, stdout, stderr) = run("workers:write user:read", &more);
    assert!(!ok);
    assert!(stdout.contains(asked), "{stdout}");
    assert!(
        stdout.ends_with("missing from the new sign-in: account:read\n"),
        "{stdout}"
    );
    assert!(stderr.contains("scope_not_granted"), "{stderr}");
    assert!(!stderr.contains("account:read"), "{stderr}");
    let rows = |vault: &Vault| {
        credentials_core::store::list_meta_read_only(&vault.data_dir().join("store.db")).unwrap()
    };
    let kept = rows(&vault);
    assert_eq!(kept[0].1.record_version, 1);
    assert_eq!(
        kept[0].1.mcp_granted_scopes.as_deref().unwrap(),
        ["account:read", "user:read"]
    );

    // One of the two added names is missing, which is not a loss.
    let (ok, stdout, stderr) = run("workers:write user:read account:read", &more);
    assert!(ok, "{stderr}");
    assert!(stdout.contains(asked), "{stdout}");
    assert_eq!(
        rows(&vault)[0].1.mcp_granted_scopes.as_deref().unwrap(),
        ["account:read", "user:read", "workers:write"]
    );

    // Refused before any prompt or request.
    for (provider, args, text) in [
        ("mcp", vec!["--scope", "zones:read"], "pass --replace"),
        (
            "mcp",
            vec!["--replace", "--scope", "two names"],
            "OAuth scope names",
        ),
        (
            "notion",
            vec!["--replace", "--scope", "zones:read"],
            "--scope requires --provider",
        ),
        (
            "mcp",
            vec!["--replace", "--client-id", "own"],
            "--client-secret-file require",
        ),
    ] {
        let mut case = case("");
        case.provider = provider.into();
        let mut command = vault.login_command(&case, inputs.wall_ms);
        if provider == "mcp" {
            command.args(["--resource", RESOURCE]);
        }
        let output = command.args(&args).output().expect("run ck-auth login");
        assert!(!output.status.success(), "{args:?}");
        let text_seen = [output.stdout, output.stderr].concat();
        let text_seen = String::from_utf8(text_seen).unwrap();
        assert!(text_seen.contains(text), "{args:?}: {text_seen}");
    }
    assert_eq!(rows(&vault)[0].1.record_version, 2);
}

fn pin_own_client_samples(directory: &str, human: &[u8], success: &[u8], refusal: &[u8]) {
    use sha2::{Digest, Sha256};

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(directory);
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    for (name, bytes) in [
        ("cli-human.txt", human),
        ("cli-json.json", success),
        ("cli-refusal.json", refusal),
    ] {
        if emit {
            std::fs::write(dir.join(name), bytes).unwrap();
        } else {
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), bytes, "{name}");
        }
    }
    let mut sums = String::new();
    for name in [
        "README.md",
        "cli-human.txt",
        "cli-json.json",
        "cli-refusal.json",
        "desktop.json",
    ] {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        sums += &format!("{:x}  {name}\n", Sha256::digest(bytes));
    }
    if emit {
        std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(
            std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
            sums
        );
    }
}

#[test]
fn workspace_cli_output_samples_and_offline_client_reuse() {
    use credentials_core::google_workspace as workspace;

    const GMAIL: &str = "https://www.googleapis.com/auth/gmail.send";
    const CALENDAR: &str = "https://www.googleapis.com/auth/calendar.events";
    const CLIENT: &str = "fixture-desktop-client";
    const SECRET: &str = "fixture-private-workspace-client";
    const ACCESS: &str = "fixture-workspace-access";
    const REFRESH: &str = "fixture-workspace-refresh";
    const EMAIL: &str = "fixture@example.test";
    const SUBJECT: &str = "fixture-google-subject";
    const NOW_MS: i64 = 1755000000000;
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let vault = Vault::new("workspace-cli-samples", &inputs);
    let mut case = Case {
        name: "google-workspace".into(),
        provider: workspace::PROVIDER.into(),
        id: workspace::DEFAULT_ID.into(),
        device: false,
        key: None,
        account_id: None,
        browser: None,
        replies: vec![
            json!({"method":"POST", "url":workspace::TOKEN_URL, "status":200, "body":{
                "access_token":ACCESS, "refresh_token":REFRESH, "scope":format!("openid email {GMAIL}"),
            }}),
            json!({"method":"GET", "url":workspace::USERINFO_URL, "status":200, "body":{
                "sub":SUBJECT, "email":EMAIL, "email_verified":true,
            }}),
        ],
    };
    let path = vault.root.join("workspace-secret");
    std::fs::write(&path, format!("{SECRET}\n")).unwrap();
    let mut command = vault.login_command(&case, NOW_MS);
    command
        .env_remove("CK_AUTH_TEST_LOGIN_WIRE")
        .args(["--client-id", CLIENT, "--client-secret-file"])
        .arg(path)
        .args(["--scope", GMAIL]);
    let human = run_pasted_browser(command, workspace::AUTHORIZE_URL, "fixture-code");
    assert!(human.status.success());
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(human_stdout
        .ends_with("account: fixture@example.test\nlogged in and stored oauth:google-workspace\n"));
    let human_stdout = normalize_login_progress(&human_stdout, workspace::AUTHORIZE_URL);

    case.replies[0]["body"] =
        json!({"access_token":ACCESS, "scope":format!("openid email {GMAIL} {CALENDAR}")});
    let mut command = vault.login_command(&case, NOW_MS);
    command
        .env_remove("CK_AUTH_TEST_LOGIN_WIRE")
        .args(["--scope", CALENDAR, "--json"]);
    let reconsent =
        run_pasted_browser_mode(command, workspace::AUTHORIZE_URL, "fixture-code", true);
    assert!(
        reconsent.status.success(),
        "offline re-consent must reuse the sealed Desktop client"
    );
    let success: Value = serde_json::from_slice(&reconsent.stdout).unwrap();
    assert_eq!(
        success,
        json!({"id":workspace::DEFAULT_ID, "account_id":SUBJECT, "email":EMAIL,
        "scopes":["email", CALENDAR, GMAIL, "openid"], "replaced":true})
    );
    assert!(String::from_utf8_lossy(&reconsent.stderr).contains(workspace::AUTHORIZE_URL));
    let mut command = vault.login_command(&case, NOW_MS);
    let refusal = command
        .args(["--scope", "no-such-scope", "--json"])
        .output()
        .unwrap();
    assert!(!refusal.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&refusal.stdout).unwrap(),
        json!({"error":{"code":"scope_not_allowed", "class":"permanent"}})
    );
    let debug_logs = format!(
        "{} {} {} {} {}",
        human_stdout,
        String::from_utf8_lossy(&human.stderr),
        String::from_utf8_lossy(&reconsent.stdout),
        String::from_utf8_lossy(&reconsent.stderr),
        String::from_utf8_lossy(&refusal.stderr)
    );
    for forbidden in [SECRET, REFRESH, ACCESS] {
        assert!(!debug_logs.contains(forbidden));
    }
    let online_commands = [
        vault.login_command(&case, NOW_MS),
        vault.login_command(&case, NOW_MS),
    ];
    let store = EncryptedStore::open(vault.sqlite(), vault.master_key).unwrap();
    let record = store.get(workspace::DEFAULT_ID).unwrap();
    assert!(
        credentials_core::own_client::Provider::Workspace
            .credential(&record)
            .unwrap()
            .refresh_token
            .expose()
            == REFRESH
    );
    assert_eq!(record.record_version, 2);

    // Holding the writer lease models a live daemon. Both refusals happen
    // locally, before CLI re-consent can present an authorization URL.
    for (mut command, (flags, reason)) in online_commands.into_iter().zip([
        (
            vec![],
            "give --client-id and --client-secret-file again, or use the Desktop sign-in sheet",
        ),
        (
            vec![
                "--client-id",
                "different-client",
                "--client-secret-file",
                "not-read",
            ],
            "client_mismatch",
        ),
    ]) {
        let output = command
            .args(["--approve-on", "other", "--no-browser"])
            .args(flags)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
    }
    assert_eq!(store.get(workspace::DEFAULT_ID).unwrap().record_version, 2);

    pin_own_client_samples(
        "google-workspace-signin-v1",
        human_stdout.as_bytes(),
        &reconsent.stdout,
        &refusal.stdout,
    );
}

#[test]
fn slack_cli_samples_and_offline_client_reuse() {
    use credentials_core::slack;

    const CLIENT: &str = "fixture-slack-cli-client";
    const SECRET: &str = "fixture-slack-cli-client-secret";
    const ACCESS: &str = "fixture-slack-cli-access-token";
    const REFRESH: &str = "fixture-slack-cli-refresh-token";
    const CODE: &str = "fixture-slack-cli-callback-code";
    const NOW_MS: i64 = 1755000000000;
    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let vault = Vault::new("slack-cli-samples", &inputs);
    let body = json!({"ok":true, "access_token":ACCESS, "token_type":"Bearer", "scope":"search:read",
        "user_id":"UFIXTURE", "app_id":"AFIXTURE", "team":{"id":"TFIXTURE","name":"Example Workspace"},
        "enterprise":null,"is_enterprise_install":false});
    let mut case = Case {
        name: "slack".into(),
        provider: slack::PROVIDER.into(),
        id: "oauth:slack:work".into(),
        device: false,
        key: None,
        account_id: None,
        browser: None,
        replies: vec![json!({"method":"POST", "url":slack::TOKEN_URL, "status":200, "body":body})],
    };
    let path = vault.root.join("slack-client-secret");
    std::fs::write(&path, format!("{SECRET}\n")).unwrap();
    let mut command = vault.login_command(&case, NOW_MS);
    command
        .args([
            "--id",
            &case.id,
            "--client-id",
            CLIENT,
            "--scope",
            "search:read",
            "--client-secret-file",
        ])
        .arg(path);
    let first = run_pasted_browser(command, slack::AUTHORIZE_URL, CODE);
    assert!(first.status.success());
    let stdout = std::str::from_utf8(&first.stdout).unwrap();
    assert!(
        stdout.ends_with("workspace: Example Workspace\nlogged in and stored oauth:slack:work\n")
    );
    assert!(stdout.contains("user_scope=search%3Aread"));
    let human = normalize_login_progress(stdout, slack::AUTHORIZE_URL);

    case.replies[0]["body"]["scope"] = json!("search:read,channels:read");
    case.replies[0]["body"]["refresh_token"] = json!(REFRESH);
    case.replies[0]["body"]["expires_in"] = json!(3600);
    let mut command = vault.login_command(&case, NOW_MS);
    command.args(["--id", &case.id, "--scope", "channels:read", "--json"]);
    let success = run_pasted_browser_mode(command, slack::AUTHORIZE_URL, CODE, true);
    assert!(success.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&success.stdout).unwrap(),
        json!({
            "id":"oauth:slack:work", "account_id":"TFIXTURE:UFIXTURE", "org_name":"Example Workspace",
            "scopes":["channels:read", "search:read"], "replaced":true,
        })
    );
    assert!(String::from_utf8_lossy(&success.stderr)
        .contains("user_scope=channels%3Aread%2Csearch%3Aread"));

    case.replies[0]["body"]["scope"] = json!("search:read");
    let mut command = vault.login_command(&case, NOW_MS);
    command.args(["--id", &case.id, "--json"]);
    let refusal = run_pasted_browser_mode(command, slack::AUTHORIZE_URL, CODE, true);
    assert!(!refusal.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&refusal.stdout).unwrap(),
        json!({
            "error":{"code":"scope_not_granted", "class":"permanent", "missing_scopes":["channels:read"]},
        })
    );
    let store = EncryptedStore::open(vault.sqlite(), vault.master_key).unwrap();
    assert_eq!(store.get(&case.id).unwrap().record_version, 2);
    let audit = format!("{:?}", store.read_audit(None).unwrap());
    for forbidden in [SECRET, ACCESS, REFRESH, CODE] {
        assert!(!audit.contains(forbidden));
        assert!(!human.contains(forbidden));
        for output in [&first, &success, &refusal] {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(forbidden));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(forbidden));
        }
    }
    pin_own_client_samples(
        "slack-signin-v1",
        human.as_bytes(),
        &success.stdout,
        &refusal.stdout,
    );
}

#[test]
fn own_client_sign_in_that_loses_its_id_in_the_browser_gives_advice_that_works() {
    use credentials_core::record::{CredentialKind, RecordIdentity, VaultRecord};
    use credentials_core::{google_workspace as workspace, slack, OAuthCredential};

    let inputs: Inputs = serde_json::from_str(INPUTS).unwrap();
    let slack_reply = json!({"method":"POST", "url":slack::TOKEN_URL, "status":200, "body":{
        "ok":true, "access_token":"fixture-access", "token_type":"Bearer", "scope":"search:read",
        "user_id":"UFIXTURE", "app_id":"AFIXTURE", "team":{"id":"TFIXTURE","name":"Example Workspace"},
        "enterprise":null, "is_enterprise_install":false}});
    let workspace_replies = vec![
        json!({"method":"POST", "url":workspace::TOKEN_URL, "status":200, "body":{
            "access_token":"fixture-access", "refresh_token":"fixture-refresh",
            "scope":"openid email"}}),
        json!({"method":"GET", "url":workspace::USERINFO_URL, "status":200, "body":{
            "sub":"fixture-subject", "email":"fixture@example.test", "email_verified":true}}),
    ];
    let other_kind =
        || VaultRecord::new_static(CredentialKind::Opaque, "test", b"winner".to_vec(), None);
    let slack_login = |client_id: &str, account: &str| {
        let oauth = OAuthCredential {
            access_token: "winner".to_owned().into(),
            refresh_token: String::new().into(),
            expires_at_ms: None,
            token_url: slack::TOKEN_URL.into(),
            client_id: Some(client_id.into()),
            client_secret: Some("fixture-secret".to_owned().into()),
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec!["search:read".into()],
        };
        VaultRecord::new_oauth("test", slack::PROVIDER, oauth, b"winner".to_vec()).with_identity(
            RecordIdentity {
                account_id: Some(account.into()),
                ..Default::default()
            },
        )
    };
    let workspace_id = workspace::DEFAULT_ID;
    let slack_id = "oauth:slack:work";
    let account = "TFIXTURE:UFIXTURE";
    // `same_app` decides the advice. Only for the same account does the first half of it work.
    for (name, id, winner, json_output, same_app, replaced) in [
        (
            "workspace-other-kind",
            workspace_id,
            other_kind(),
            false,
            false,
            false,
        ),
        (
            "workspace-json",
            workspace_id,
            other_kind(),
            true,
            false,
            false,
        ),
        (
            "slack-other-kind",
            slack_id,
            other_kind(),
            false,
            false,
            false,
        ),
        ("slack-json", slack_id, other_kind(), true, false, false),
        (
            "slack-other-app",
            slack_id,
            slack_login("other-client", account),
            false,
            false,
            false,
        ),
        (
            "slack-same-app",
            slack_id,
            slack_login("fixture-client", account),
            false,
            true,
            true,
        ),
        (
            "slack-same-app-other-account",
            slack_id,
            slack_login("fixture-client", "TOTHER:UOTHER"),
            false,
            true,
            false,
        ),
    ] {
        let (provider, default_id, authorize_url, scopes, replies) = if id == workspace_id {
            (
                workspace::PROVIDER,
                workspace::DEFAULT_ID,
                workspace::AUTHORIZE_URL,
                &[][..],
                workspace_replies.clone(),
            )
        } else {
            (
                slack::PROVIDER,
                slack::DEFAULT_ID,
                slack::AUTHORIZE_URL,
                &["--scope", "search:read"][..],
                vec![slack_reply.clone()],
            )
        };
        let vault = Vault::new(&format!("own-client-collision-{name}"), &inputs);
        let case = Case {
            name: name.into(),
            provider: provider.into(),
            id: id.into(),
            device: false,
            browser: None,
            key: None,
            account_id: None,
            replies,
        };
        let secret = vault.root.join("client-secret");
        std::fs::write(&secret, "fixture-secret\n").unwrap();
        let open = || EncryptedStore::open(vault.sqlite(), inputs.master_key()).unwrap();
        let login = |id: &str| {
            let mut command = vault.login_command(&case, inputs.wall_ms);
            command
                .env_remove("CK_AUTH_TEST_LOGIN_WIRE")
                .args(["--id", id, "--client-id", "fixture-client"])
                .arg("--client-secret-file")
                .arg(&secret)
                .args(scopes);
            if json_output {
                command.arg("--json");
            }
            command
        };
        // The other sign-in saves the id while this one waits for the browser.
        let output = run_pasted_callback(login(id), authorize_url, json_output, |state| {
            open().create(id, &winner).unwrap();
            format!("fixture-code#{state}")
        });
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}: {stderr}");
        let advice = if same_app {
            format!(
                "error: another sign-in with the same app saved '{id}' in the meantime. This \
                 one wasn't saved. If both are for the same account, run the same command again \
                 to replace the saved one (keeps its handles). Otherwise run it with a new id: \
                 --id {default_id}:<label>\n"
            )
        } else {
            format!(
                "error: '{id}' already holds another credential. Nothing was saved. Run the \
                 same command with a new id: --id {default_id}:<label>\n"
            )
        };
        assert!(stderr.ends_with(&advice), "{name}: {stderr}");
        if json_output {
            // Scripts still get the code of the store's own refusal.
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                json!({"error":{"code":"store_error", "class":"transient"}}),
                "{name}"
            );
        }
        assert_eq!(open().get(id).unwrap().record_version, 1, "{name}");

        // The person does what the refusal says.
        let next_id = if replaced {
            id.to_owned()
        } else {
            format!("{default_id}:second")
        };
        let followed = run_pasted_callback(login(&next_id), authorize_url, json_output, |state| {
            format!("fixture-code#{state}")
        });
        assert!(
            followed.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&followed.stderr)
        );
        let store = open();
        assert!(
            store.get(&next_id).unwrap().payload.expose() == b"fixture-access",
            "{name}"
        );
        let kept = store.get(id).unwrap();
        if replaced {
            assert_eq!(kept.record_version, 2, "{name}");
        } else {
            assert_eq!(kept.record_version, 1, "{name}");
            assert!(kept.payload.expose() == b"winner", "{name}");
        }
    }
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
        let output = run_pasted_callback(
            vault.login_command(&case, inputs.wall_ms),
            authorize_url,
            false,
            |state| {
                format!("http://127.0.0.1:54545/callback?code=cli-inert-mcp-code-marker&state={state}&iss={issuer}")
            },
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
    // Each device sign-in really waits 5 s before it asks again, so the cases run at once.
    let actual: Map<String, Value> = std::thread::scope(|scope| {
        let runs: Vec<_> = inputs
            .cases
            .iter()
            .map(|case| {
                assert!(case
                    .replies
                    .iter()
                    .all(|reply| reply["body"].get("expires_in").is_none()));
                let vault = Vault::new(&case.name, &inputs);
                let wall_ms = inputs.wall_ms;
                scope.spawn(move || (case.name.clone(), vault.capture(case, wall_ms)))
            })
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    });
    assert_eq!(actual.len(), inputs.cases.len());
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
const FALLBACK_NOTE: &str = "NOTE: Claude didn't grant a sign-in for a year. The vault renews \
     this one, but Claude ends it after about four weeks. Then sign in again.";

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
