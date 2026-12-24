//! `ck auth github-app record-fonsos` against a vault with a really signed policy.

use super::*;
use serde_json::{json, Value};

const OWNED: &str = "agent_0000000000000001";
const MISSING: &str = "agent_0000000000000002";
const APP: &str = "github_app:by-hand";
const MACHINE: &str = "fed-computer:0000000000000000000000000000000a";

fn run_ok(vault: &GrantCliVault, args: &[&str]) -> String {
    let output = vault.run(args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn sql(vault: &GrantCliVault) -> rusqlite::Connection {
    rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap()
}

fn owner(vault: &GrantCliVault) -> Option<String> {
    sql(vault)
        .query_row(
            "SELECT github_app_agent FROM credentials WHERE credential_id = ?1",
            [APP],
            |row| row.get(0),
        )
        .unwrap()
}

/// Save one App by hand and sign a policy for `agents`. Only the first of them has its
/// App in the vault.
fn vault(tag: &str, agents: &[(&str, &str)]) -> GrantCliVault {
    let vault = GrantCliVault::new(tag);
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let oauth = credentials_core::oauth::OAuthCredential {
        access_token: String::new().into(),
        refresh_token: include_str!(
            "../../../credentials-core/tests/fixtures/github_app/test_private_key.pem"
        )
        .to_owned()
        .into(),
        expires_at_ms: None,
        token_url: String::new(),
        client_id: Some("fixture-client".into()),
        client_secret: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    store
        .create(
            APP,
            &credentials_core::VaultRecord::new_oauth("operator", "github_app", oauth, Vec::new()),
        )
        .unwrap();
    drop(store);

    let root = run_ok(&vault, &["policy-root", "init"]);
    let key_id = root
        .lines()
        .find_map(|line| line.strip_prefix("key_id "))
        .unwrap();
    let repos: serde_json::Map<String, Value> = agents
        .iter()
        .map(|(agent, slug)| (format!("Org/{slug}"), json!(agent)))
        .collect();
    let bindings: Vec<Value> = agents
        .iter()
        .map(|(agent, slug)| {
            json!({"agent": agent, "identity": format!("github_app:{slug}"),
                "resources": [format!("org/{slug}")], "service": "github"})
        })
        .collect();
    let manifest = vault.root.join("manifest.json");
    let policy = vault.root.join("policy.json");
    std::fs::write(
        &manifest,
        serde_json::to_string_pretty(&json!({
            "manifest_version": 41, "issued_at_unix_secs": 1, "bindings": repos
        }))
        .unwrap()
            + "\n",
    )
    .unwrap();
    std::fs::write(
        &policy,
        json!({"bindings": bindings, "issued_at_unix_secs": 1, "root_key_id": key_id,
            "rule_sets": {}, "schema": "ck-agent-policy/v1", "version": 1})
        .to_string(),
    )
    .unwrap();
    let approver = ["--approver", "tester"];
    let mut sign = vec!["manifest", "sign", "--file", manifest.to_str().unwrap()];
    sign.extend(approver);
    run_ok(&vault, &sign);
    let mut sign = vec!["policy", "sign", "--file", policy.to_str().unwrap()];
    sign.extend(["--manifest-version", "41"]);
    sign.extend(approver);
    run_ok(&vault, &sign);

    // The first refresh learns the App's id and slug, and a computer's report makes the
    // policy active. Neither has a CLI command that works without the daemon.
    let conn = sql(&vault);
    conn.execute(
        "UPDATE credentials SET github_app_id = '101', github_app_slug = 'by-hand'
         WHERE credential_id = ?1",
        [APP],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 1)",
        [credentials_core::federation::SELF_MEMBER_SETTING, MACHINE],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO gh_manifest_activations
             (member_id, version, payload_sha256, verdict, reported_at_ms)
         SELECT ?1, version, manifest_sha256, 'valid', 1 FROM gh_manifests",
        [MACHINE],
    )
    .unwrap();
    vault
}

#[test]
fn record_fonsos_needs_yes_without_a_terminal_and_reports_refusals_in_its_exit_code() {
    let vault = vault(
        "record-fonsos",
        &[(OWNED, "by-hand"), (MISSING, "not-here")],
    );
    let audit = run_ok(&vault, &["audit"]);

    let refused = vault.run(&["github-app", "record-fonsos"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("requires --yes"));

    let preview = vault.run(&["github-app", "record-fonsos", "--dry-run"]);
    assert_eq!(preview.status.code(), Some(1), "one App is refused");
    let text = String::from_utf8(preview.stdout).unwrap();
    assert!(
        text.starts_with(&format!("would be recorded: 1\n  {APP}, Fonso {OWNED}\n")),
        "{text}"
    );
    assert_eq!(owner(&vault), None);
    assert_eq!(run_ok(&vault, &["audit"]), audit);

    let recorded = vault.run(&["github-app", "record-fonsos", "--yes", "--json"]);
    assert_eq!(recorded.status.code(), Some(1), "one App is refused");
    let report: Value = serde_json::from_slice(&recorded.stdout).unwrap();
    assert_eq!(report["dry_run"], false);
    assert_eq!(
        report["apps"],
        json!([
            {"credential_id": APP, "agent": OWNED, "outcome": "recorded"},
            {"credential_id": "github_app:not-here", "agent": MISSING, "outcome": "refused",
             "reason": "app_missing"},
        ])
    );
    assert_eq!(owner(&vault).as_deref(), Some(OWNED));
    let audit = run_ok(&vault, &["audit"]);
    assert!(audit.contains("github_app.owner_record"), "{audit}");
    assert!(audit.contains(&format!("/owner:{OWNED}")), "{audit}");

    let again = vault.run(&["github-app", "record-fonsos", "--yes"]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(again.stdout).unwrap(),
        format!(
            "recorded: 0\nalready recorded: 1\nrefused: 1\n  github_app:not-here, Fonso \
             {MISSING}\n    app_missing: this vault has no such App\n"
        )
    );
    assert_eq!(run_ok(&vault, &["audit"]), audit);
}

#[test]
fn record_fonsos_explains_a_vault_without_an_active_policy() {
    let vault = GrantCliVault::new("record-fonsos-no-policy");
    vault.bootstrap();
    let output = vault.run(&["github-app", "record-fonsos", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("policy_not_converged") && stderr.contains("ck auth policy list"),
        "{stderr}"
    );
}

#[test]
fn record_fonsos_help_fits_and_bad_flags_do_not_open_the_vault() {
    let vault = GrantCliVault::new("record-fonsos-help");
    let page = run_ok(&vault, &["help", "github-app", "record-fonsos"]);
    assert!(page.starts_with("ck auth github-app record-fonsos"));
    assert!(
        page.lines().all(|line| line.chars().count() <= 80),
        "{page}"
    );
    for flag in ["--dry-run", "--json", "--yes"] {
        assert!(page
            .lines()
            .any(|line| line.starts_with(&format!("  {flag} "))));
    }
    assert!(run_ok(&vault, &["help", "github-app"]).contains("record-fonsos"));
    for flags in [&["--force"][..], &["--yes", "--yes"], &["extra"]] {
        let args = [&["github-app", "record-fonsos"], flags].concat();
        assert!(!vault.run(&args).status.success(), "{args:?}");
        assert!(!vault.data_dir.join("store.db").exists());
    }
}

#[cfg(unix)]
#[test]
fn record_fonsos_asks_before_it_writes() {
    let vault = vault("record-fonsos-ask", &[(OWNED, "by-hand")]);
    let answer = |answer: &[u8]| {
        let mut command = cli();
        command
            .args(["github-app", "record-fonsos", "--data-dir"])
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path);
        let (status, screen) =
            terminal_cli::run(command, &[("Record these Fonsos?", answer, false)]);
        assert!(status.success(), "{screen}");
        assert!(screen.contains("would be recorded: 1"), "{screen}");
        screen
    };
    assert!(answer(b"n\n").contains("Nothing was recorded."));
    assert_eq!(owner(&vault), None);
    answer(b"y\n");
    assert_eq!(owner(&vault).as_deref(), Some(OWNED));
}
