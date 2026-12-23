use super::*;
use credentials_core::audit::{AuditCtx, AuditOp};

/// `dev-desktop-approvals` once let the trusted desktop approve without a device key. It must
/// be refused like any word that never was a verb, and must store nothing.
#[test]
fn dev_desktop_approvals_is_an_unknown_secret_verb() {
    let vault = GrantCliVault::new("dev-desktop-approvals");
    vault.bootstrap();
    // A known switch, so the settings table exists and an empty result means something.
    assert!(vault
        .run(&["secret", "desktop-confirm", "off"])
        .status
        .success());
    for action in [&["on"][..], &["off"], &["status"], &[]] {
        let refusal = |verb: &str| {
            let out = vault.run(&[&["secret", verb], action].concat());
            assert!(!out.status.success(), "{action:?}");
            assert!(out.stdout.is_empty(), "{action:?}");
            String::from_utf8(out.stderr).unwrap()
        };
        let refused = refusal("dev-desktop-approvals");
        assert!(refused.contains("'dev-desktop-approvals'"), "{refused}");
        assert_eq!(
            refused.replace("dev-desktop-approvals", "frobnicate"),
            refusal("frobnicate")
        );
    }
    let stored: i64 = rusqlite::Connection::open(vault.data_dir.join("store.db"))
        .unwrap()
        .query_row(
            "SELECT count(*) FROM settings WHERE name LIKE '%dev_desktop%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, 0);
}

/// Vaults that once accepted desktop approvals without a device key keep the audit rows for
/// good: the switch being turned, and grants approved by `desktop-development`.
#[test]
fn audit_rows_of_unsigned_desktop_approvals_stay_readable_and_verify() {
    let vault = GrantCliVault::new("old-desktop-audit");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    for (op, selector) in [
        (AuditOp::SecretDevDesktopApprovalsSet, "apikey:switch"),
        (AuditOp::AccessApproval, "apikey:grant"),
    ] {
        store
            .create_read_grant_audited(
                "reserved",
                "fixture",
                credentials_core::store::SelectorKind::Exact,
                selector,
                credentials_core::store::GrantOperation::Read,
                AuditCtx::route_admin(op, "desktop-development"),
            )
            .unwrap();
    }
    drop(store);
    let ok = |command: &str| {
        let out = vault.run(&[command]);
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let audit = ok("audit");
    for op in ["secret_dev_desktop_approvals_set", "access_approval"] {
        assert!(
            audit
                .lines()
                .any(|line| line.contains(op) && line.contains("desktop-development")),
            "{op}: {audit}"
        );
    }
    assert!(ok("verify-audit").contains("intact"));
    ok("events");
}

#[test]
fn desktop_confirm_cli_setting_is_persisted_and_audited() {
    // The first "off" on a new vault is stored, or the next daemon start would turn it on.
    check_setting("desktop-confirm", "secret_desktop_confirm_set", 3);
}

fn check_setting(verb: &str, audit_op: &str, expected_changes: i64) {
    let vault = GrantCliVault::new(verb);
    let ok = |args: &[&str]| {
        let out = vault.run(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(
        ok(&["secret", verb, "status"]),
        format!("{verb} setting off\n")
    );
    vault.bootstrap();
    for action in ["off", "on", "on", "off", "off"] {
        assert_eq!(
            ok(&["secret", verb, action]),
            format!("{verb} setting {action}\n")
        );
        assert_eq!(
            ok(&["secret", verb, "status"]),
            format!("{verb} setting {action}\n")
        );
    }
    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    let changes: i64 = conn
        .query_row(
            "SELECT count(*) FROM audit_log WHERE op=?1",
            [audit_op],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(changes, expected_changes);
    if std::env::var_os(CLI_BIN_ENV).is_none() {
        let peer = ProviderRoutePeer::start(&vault);
        let out = cli()
            .args(["secret", verb, "on", "--data-dir"])
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path)
            .arg("--subc")
            .arg(&peer.connection)
            .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            ok(&["secret", verb, "status"]),
            format!("{verb} setting on\n")
        );
        assert_eq!(
            peer.observed
                .lock()
                .unwrap()
                .iter()
                .filter(|v| v["op"] == format!("admin.{audit_op}"))
                .count(),
            1
        );
    }
    assert!(!vault.run(&["secret", verb, "bogus"]).status.success());
}
