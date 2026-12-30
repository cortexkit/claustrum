use super::*;
use credentials_core::{google_workspace as workspace, test_support::TestTempDir, OAuthCredential};
use serde_json::json;
use std::process::Command;

const NOTICE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HELD: &str = "This computer was replaced. Keep it as a new computer before signing in again.";
const AFTER_KEEP: &str = "Sign in again on this computer.";

struct Vault {
    root: TestTempDir,
    global: GlobalArgs,
}

impl Vault {
    fn new(name: &str) -> Self {
        let root = TestTempDir::new(name);
        let global = deposit_cli_tests::global(&root);
        let output = deposit_cli_tests::command(&root, &["bootstrap"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        drop(open_for_admin(&global, true).unwrap());
        // An empty replay refuses any unexpected request without contacting a provider.
        std::fs::write(root.join("replies.json"), "[]").unwrap();
        Self { root, global }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = deposit_cli_tests::command(&self.root, args);
        command.env("CK_AUTH_TEST_LOGIN_REPLIES", self.root.join("replies.json"));
        command
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(store_path(&self.global)).unwrap()
    }

    fn replace(&self) {
        self.db()
            .execute(
                "INSERT INTO replacement_ledger (id, at_ms, original_state, state)
             VALUES (?1, 10, 'replaced', 'replaced')",
                [NOTICE],
            )
            .unwrap();
    }
}

#[test]
fn held_provider_logins_stop_before_authorization() {
    let vault = Vault::new("login-preflight-held");
    // Keep the writer leased, as it would be with a running vault. Preflight needs no lease.
    let store = open_for_admin(&vault.global, true).unwrap();
    vault.replace();
    let before = store.audit_tip().unwrap();
    let rows = store.list_meta().unwrap().len();
    let client = [
        "--client-id",
        "fixture-client",
        "--client-secret-file",
        "not-read",
    ];
    for (provider, extra) in [
        ("xai", [].as_slice()),
        ("mcp", &["--resource", "http://127.0.0.1:49152/mcp"]),
        ("openai", &["--device"]),
        ("devin", &[]),
        ("google", &[]),
        ("google-workspace", client.as_slice()),
        ("slack", client.as_slice()),
    ] {
        let mut args = vec![
            "login",
            "--provider",
            provider,
            "--approve-on",
            "other",
            "--browser",
            "show",
        ];
        args.extend_from_slice(extra);
        let output = vault.command(&args).output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success(), "{provider}: {stderr}");
        assert!(
            stderr.ends_with(&format!("{HELD}\n")),
            "{provider}: {stderr}"
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            stdout.trim(),
            "running 1 test",
            "{provider} wrote login output"
        );
    }
    assert_eq!(store.audit_tip().unwrap(), before);
    assert_eq!(store.list_meta().unwrap().len(), rows);
}

#[test]
fn older_schema_allows_preflight_but_a_missing_current_ledger_does_not() {
    let vault = Vault::new("login-preflight-schema");
    let db = vault.db();
    let schema = |db: &rusqlite::Connection| -> i64 {
        db.query_row(
            "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace = 'credentials'",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    db.execute_batch("DROP TABLE replacement_ledger;").unwrap();
    let preflight = || {
        preflight_login(
            &vault.global,
            LoginMethod::ProviderSignIn,
            "oauth:xai",
            false,
            String::new(),
        )
    };
    assert!(
        matches!(preflight(), Err(CliError::Store(StoreOpError::Store(error)))
        if error.contains("no such table: replacement_ledger"))
    );
    // Neither schema 100 nor schema 97 has a replacement_ledger table.
    for version in [100, 97] {
        db.execute(
            "DELETE FROM cortexkit_schema_version WHERE namespace = 'credentials' AND version > ?1",
            [version],
        )
        .unwrap();
        assert_eq!(schema(&db), version);
        preflight().unwrap();
        assert_eq!(schema(&db), version, "preflight must not migrate");
    }
}

#[test]
fn key_gateway_and_github_app_deposits_work_while_held() {
    let vault = Vault::new("login-preflight-keys");
    vault.replace();
    let payload = vault.root.join("fixture-key");
    std::fs::write(&payload, "fixture-api-key").unwrap();
    for (provider, id) in [("openai", "apikey:openai"), ("zai", "apikey:zai")] {
        let output = vault
            .command(&[
                "login",
                "--provider",
                provider,
                "--id",
                id,
                "--payload-file",
                payload.to_str().unwrap(),
            ])
            .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{id}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let gateway = "apikey:openai-gw-fixture";
    let gateway_key = preflight_login(
        &vault.global,
        LoginMethod::StaticKey,
        gateway,
        false,
        String::new(),
    )
    .unwrap();
    commit_admin_over(
        &vault.global,
        AdminOpBody::GatewayCreate {
            this_computer_only: None,
            v: ADMIN_OP_SCHEMA_V2,
            id: gateway.into(),
            record: Box::new(VaultRecord::new_static(
                CredentialKind::ApiKey,
                "login",
                b"fixture-gateway-key".to_vec(),
                None,
            )),
            audit_op: AdminAuditOp::Put,
            base_url: "http://127.0.0.1:49152/v1".into(),
            auth_header: "authorization".into(),
            auth_scheme: "bearer".into(),
            headers: vec![],
            provider_ids: vec!["openai-gw-fixture".into()],
        },
        Some(gateway_key),
        admin_client::commit_sign_in,
    )
    .unwrap();

    let app = "github_app:fixture";
    let record = oauth_record("github_app", "fixture-app-key");
    save_login(&vault, app, record, StoreMode::Create).unwrap();

    let store = open_for_admin(&vault.global, true).unwrap();
    for id in ["apikey:openai", "apikey:zai", gateway, app] {
        assert_eq!(
            store.meta(id).unwrap().state,
            credentials_core::store::RecordState::Active
        );
    }
}

fn oauth_record(adapter: &str, refresh: &str) -> VaultRecord {
    VaultRecord::new_oauth(
        "login",
        adapter,
        OAuthCredential {
            access_token: "fixture-access".to_owned().into(),
            refresh_token: refresh.to_owned().into(),
            expires_at_ms: None,
            token_url: workspace::TOKEN_URL.into(),
            client_id: Some("fixture-client".into()),
            client_secret: Some("fixture-secret".to_owned().into()),
            mcp_token_auth: None,
            scopes: vec!["openid".into(), "email".into()],
            service_resource: None,
        },
        b"fixture-access".to_vec(),
    )
    .with_identity(RecordIdentity {
        account_id: Some("fixture-subject".into()),
        ..Default::default()
    })
}

fn save_login(
    vault: &Vault,
    id: &str,
    record: VaultRecord,
    mode: StoreMode,
) -> Result<serde_json::Value, CliError> {
    commit_login_admin(
        &vault.global,
        store_op(id, record, AdminAuditOp::Login, mode),
        resolve_store_key(&vault.global)?,
        &[],
    )
}

#[test]
fn workspace_save_json_keeps_fenced_and_missing_refresh_refusals() {
    let vault = Vault::new("login-workspace-fence");
    let id = workspace::DEFAULT_ID;
    let missing = || oauth_record(workspace::PROVIDER, "");
    let no_token = save_login(&vault, id, missing(), StoreMode::Create).unwrap_err();
    assert!(matches!(
        no_token,
        CliError::Store(StoreOpError::OwnClientRefreshTokenMissing)
    ));
    save_login(
        &vault,
        id,
        oauth_record(workspace::PROVIDER, "fixture-refresh"),
        StoreMode::Create,
    )
    .unwrap();

    vault.replace();
    let store = open_for_admin(&vault.global, true).unwrap();
    store.invalidate(id).unwrap();
    let before = store.audit_tip().unwrap();
    drop(store);
    let db = vault.db();
    // Model the committed state left by replacement and keep for this sign-in.
    assert_eq!(
        db.execute(
            "INSERT INTO replacement_sign_in_fence (sign_in_id)
         SELECT COALESCE(sign_in_id, incarnation) FROM credentials WHERE credential_id = ?1",
            [id]
        )
        .unwrap(),
        1
    );
    db.execute(
        "UPDATE replacement_ledger SET state = 'kept' WHERE id = ?1",
        [NOTICE],
    )
    .unwrap();

    let key = preflight_login(
        &vault.global,
        LoginMethod::ProviderSignIn,
        id,
        true,
        String::new(),
    )
    .unwrap();
    let fenced = commit_login_admin(
        &vault.global,
        store_op(
            id,
            missing(),
            AdminAuditOp::Login,
            StoreMode::ReplaceUnconditional,
        ),
        key,
        &[],
    )
    .unwrap_err();
    assert_eq!(fenced.to_string(), AFTER_KEEP);

    for (error, code, class) in [
        (fenced, "needs_reauth", "auth_required"),
        (no_token, "refresh_token_missing", "permanent"),
    ] {
        let CliError::Store(ref refused) = error else {
            panic!("expected a store refusal, got {error}");
        };
        let expected = json!({"error": {"code": code, "class": class}});
        let routed = CliError::route_refused(format!(
            "{}/{}: {refused}",
            refused.wire_code().unwrap(),
            refused.wire_class().unwrap()
        ));
        assert_eq!(google_login::own_client_error_reply(&error), expected);
        assert_eq!(google_login::own_client_error_reply(&routed), expected);
    }
    let store = open_for_admin(&vault.global, true).unwrap();
    assert_eq!(
        store.meta(id).unwrap().state,
        credentials_core::store::RecordState::NeedsReauth
    );
    assert_eq!(store.audit_tip().unwrap(), before);
}
