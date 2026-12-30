#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use std::{fs, path::Path};

// Name the operational entries rather than treating every resolver call as a
// key lookup. Store/lease inspection and doctor reading custody are safe without a guard.
fn unguarded_calls(source: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut function = "<outside a function>";
    let mut function_indent = "";
    let mut guarded = false;
    let mut test_attribute = false;
    let mut test_indent = None;
    for line in source.lines() {
        let trimmed = line.trim_start();
        let indent = &line[..line.len() - trimmed.len()];
        if let Some(depth) = test_indent {
            if indent == depth && trimmed.trim_end() == "}" {
                test_indent = None;
            }
            continue;
        }
        if trimmed.starts_with("//") || trimmed.is_empty() {
            continue;
        }
        if trimmed == "#[cfg(test)]" || trimmed.starts_with("#[cfg(all(test,") {
            test_attribute = true;
            continue;
        }
        if test_attribute && trimmed.starts_with("mod ") && trimmed.ends_with('{') {
            test_indent = Some(indent);
        }
        if !trimmed.starts_with("#[") {
            test_attribute = false;
        }
        if test_indent.is_some() {
            continue;
        }
        if let Some((prefix, signature)) = trimmed.split_once("fn ") {
            if prefix
                .split_whitespace()
                .all(|word| word.starts_with("pub") || matches!(word, "async" | "const" | "unsafe"))
            {
                function = signature.split(['(', '<']).next().unwrap();
                function_indent = indent;
                guarded = false;
            }
        }
        if trimmed == "}" && indent == function_indent {
            function = "<outside a function>";
            guarded = false;
        }
        if trimmed.contains("guard_custody(") {
            guarded = true;
        }
        if trimmed.contains(r#".join("key-source")"#)
            || (trimmed.contains(".join(KEY_SOURCE)") && function != "permissions")
        {
            found.push((function.into(), "direct key-source access".into()));
        }
        for call in trimmed.split("resolver::").skip(1) {
            let call = call
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap();
            let operational = matches!(
                call,
                "bootstrap"
                    | "resolve"
                    | "resolve_for_startup"
                    | "resolve_read_only"
                    | "resolve_for_db"
                    | "resolve_for_db_read_only"
                    | "key_source"
                    | "key_source_with_overrides"
                    | "key_source_without_store"
                    | "key_source_for_open_store"
                    | "read_key_source"
                    | "choose_key_source"
                    | "key_status"
                    | "look_before_start"
                    | "check_copied_vault"
                    | "recorded_custody"
                    | "preflight_recovery_custody"
                    | "look_at_recovery_custody"
                    | "finish_setting_aside"
                    | "set_vault_aside"
                    | "set_key_aside"
                    | "try_key_file"
                    | "record_resolved_key_source"
            );
            if (operational && !guarded) || call == "parse_key_source_record" {
                found.push((function.into(), call.into()));
            }
        }
    }
    found
}

#[test]
fn operational_custody_calls_go_through_the_guard() {
    fn scan(dir: &Path, violations: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, violations);
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && !path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .ends_with("tests.rs")
            {
                let source = fs::read_to_string(&path).unwrap();
                violations.extend(
                    unguarded_calls(&source)
                        .into_iter()
                        .map(|(function, call)| {
                            format!(
                                "{}: {function} calls {call} without checked custody",
                                path.display()
                            )
                        }),
                );
            }
        }
    }

    let mut violations = Vec::new();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for name in ["claustrum-cli", "claustrum-daemon"] {
        scan(&crates.join(name).join("src"), &mut violations);
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));

    let guarded = "fn setup() {\n    crate::guard_custody(dir, None, op)?;\n    resolver::bootstrap(config)?;\n}";
    assert!(unguarded_calls(guarded).is_empty());
    let missing = guarded.replace("crate::guard_custody(dir, None, op)?;", "");
    assert_eq!(
        unguarded_calls(&missing),
        [("setup".into(), "bootstrap".into())]
    );
    assert_eq!(
        unguarded_calls("fn key() {\n    fs::read(dir.join(\"key-source\"))\n}"),
        [("key".into(), "direct key-source access".into())]
    );
}

#[test]
fn explicitly_naming_the_ordinary_vault_does_not_bypass_the_key_name_record() {
    use cortexkit_test_support::{ckdev_binary, dev_command};
    use credentials_core::{contract::MODULE_ID, test_support::TestTempDir};

    let root = TestTempDir::new(format!("custody-cli-{}", std::process::id()));
    let home = root.canonicalize().unwrap();
    let fleet = home.join("share/cortexkit");
    fs::create_dir_all(&fleet).unwrap();
    let vault = fleet.join(MODULE_ID);
    let key_path = home.join("operator-key");
    let machine_id = "0123456789abcdef0123456789abcdef";
    fs::write(fleet.join("machine-id"), format!("{machine_id}\n")).unwrap();
    let marker = fleet.join("vault-key-name");
    fs::write(
        &marker,
        format!("version:1\nmachine-id:{machine_id}\nscope:12121212121212121212121212121212\n"),
    )
    .unwrap();
    cortexkit_lease::protect_file(&marker).unwrap();

    let bootstrap = || {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        isolated_cli::isolate_in(&mut command, &home);
        command
            .arg("bootstrap")
            .arg("--data-dir")
            .arg(&vault)
            .arg("--key-path")
            .arg(&key_path)
            .output()
            .unwrap()
    };
    let scoped = bootstrap();
    assert_eq!(scoped.status.code(), Some(4));
    assert!(scoped.stdout.is_empty());
    assert!(String::from_utf8_lossy(&scoped.stderr).contains("remove the conflicting"));
    assert!(!vault.exists());
    assert!(!key_path.exists());

    // The same record is ignored after the service changes the machine ID.
    fs::write(fleet.join("machine-id"), "fedcba9876543210fedcba9876543210").unwrap();
    assert!(bootstrap().status.success());
    assert!(vault.join("key-source").is_file());
    assert!(key_path.is_file());
}
