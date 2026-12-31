#[path = "../../claustrum-cli/src/cli_support/command_paths.rs"]
mod command_paths;
#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_test_support::{ckdev_binary, dev_command};
use std::path::PathBuf;
use std::process::Output;

const AUTH: &str = env!("CARGO_BIN_EXE_ck-auth");
const DAEMON: &str = env!("CARGO_BIN_EXE_ck-claustrum");

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        // A per-process counter, not only the clock: macOS reports time in whole
        // microseconds, so two tests starting together could share a name, and one
        // test's cleanup would delete the other's home mid-run.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        // The system temp folder, not the build tree: on Windows the vault refuses a key
        // file whose folder grants access to other users, and a CI checkout's folders do.
        let parent = std::env::temp_dir();
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self(parent.join(format!("cli-help-{}-{n}-{nonce}", std::process::id())))
    }

    fn run(&self, exe: &str, args: &[&str]) -> Output {
        self.run_with_stdout(exe, args, std::process::Stdio::piped())
    }

    fn run_with_stdout(&self, exe: &str, args: &[&str], stdout: std::process::Stdio) -> Output {
        let mut command = dev_command(ckdev_binary(exe));
        isolated_cli::isolate_in(&mut command, &self.0)
            .env_remove(subc_protocol::SUBC_MODULE_ID_ENV)
            .current_dir(&self.0)
            .stdout(stdout)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("run {exe} {args:?}: {e}"))
    }

    fn assert_empty(&self, args: &[&str]) {
        let entries: Vec<_> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, ["tmp"], "{args:?} created a file in the home");
        assert_eq!(
            std::fs::read_dir(self.0.join("tmp")).unwrap().count(),
            0,
            "{args:?} created a file in tmp"
        );
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn windows_roaming_help_is_available_without_opening_a_vault() {
    let home = Home::new();
    let args = ["help", "windows-roaming"];
    let output = home.run(AUTH, &args);
    let page = std::str::from_utf8(&output.stdout).unwrap();
    for step in [
        "ck module stop claustrum",
        r#"ck auth --data-dir "$env:APPDATA\cortexkit\claustrum" recovery-key create"#,
        r#"ck auth --data-dir "%APPDATA%\cortexkit\claustrum" recovery-key create"#,
        r"Move %APPDATA%\cortexkit\claustrum to %LOCALAPPDATA%\cortexkit\claustrum",
        "4. Recover the master key at the new location. Enter the words when prompted.\n   ck auth recover\n",
        "ck module start claustrum",
    ] {
        assert!(page.contains(step), "missing help step: {step}");
    }
    assert_eq!(
        home.run(AUTH, &["help", "windows-roaming", "--help"])
            .stdout,
        output.stdout
    );
    checked_help(output, &args, "ck auth help windows-roaming");
    home.assert_empty(&args);
}

#[cfg(windows)]
#[test]
fn windows_roaming_cli_refuses_the_default_vault_with_move_help() {
    let home = Home::new();
    let roaming = home.0.join("appdata").join("cortexkit").join("claustrum");
    let local = home
        .0
        .join("localappdata")
        .join("cortexkit")
        .join("claustrum");
    std::fs::create_dir_all(&roaming).unwrap();
    std::fs::File::create(roaming.join("store.db")).unwrap();

    // `recovery-key create` is not listed: it refuses without a terminal before it
    // resolves the vault folder, and this test runs without one.
    for args in [&["status"][..], &["bootstrap"], &["list"]] {
        let mut command = dev_command(ckdev_binary(AUTH));
        let output = isolated_cli::isolate_in(&mut command, &home.0)
            .env_remove("XDG_DATA_HOME")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(41), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty());
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(stderr.contains("still in the Roaming folder"), "{stderr}");
        assert!(stderr.contains(roaming.to_str().unwrap()), "{stderr}");
        assert!(
            stderr
                .trim_end()
                .ends_with("`ck auth help windows-roaming`"),
            "{stderr}"
        );
        assert!(!local.exists());
    }
}

#[cfg(windows)]
#[test]
fn windows_recover_refuses_scoped_moves_before_checking_roaming() {
    use credentials_core::resolver::{encode_key_source_v2, KeyScope};

    let home = Home::new();
    let roaming = home.0.join("appdata/cortexkit/claustrum");
    let local = home.0.join("localappdata/cortexkit/claustrum");
    std::fs::create_dir_all(&roaming).unwrap();
    std::fs::File::create(roaming.join("store.db")).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    let recover = || {
        let mut command = dev_command(ckdev_binary(AUTH));
        isolated_cli::isolate_in(&mut command, &home.0)
            .env_remove("XDG_DATA_HOME")
            .env_remove(subc_protocol::SUBC_MODULE_ID_ENV)
            .args(["recover", "--set-aside"])
            .output()
            .unwrap()
    };

    // With no local key record, the same request reports the old Roaming vault.
    let output = recover();
    assert_eq!(output.status.code(), Some(41), "{output:?}");

    let record = encode_key_source_v2(KeyScope::from_bytes([0x42; 16]), None).unwrap();
    std::fs::write(local.join("key-source"), record).unwrap();
    let output = recover();
    assert_eq!(output.status.code(), Some(54), "{output:?}");
    assert!(output.stdout.is_empty());
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        stderr.contains("recover into another empty folder instead"),
        "{stderr}"
    );
    assert!(!stderr.contains("Roaming"), "{stderr}");
}

fn paths(home: &Home) -> Vec<String> {
    fn walk(path: String, paths: &mut Vec<String>) {
        for child in command_paths::children(&path) {
            walk(format!("{path} {child}"), paths);
        }
        paths.push(path);
    }

    let output = home.run(AUTH, &[]);
    assert!(output.status.success());
    let table = String::from_utf8(output.stdout).unwrap();
    let verbs = table
        .split_once("\nverbs:\n")
        .expect("rendered verb table")
        .1;
    let mut paths = vec![String::new(), "help".into()];
    for row in verbs.lines().take_while(|line| !line.is_empty()) {
        walk(row.split_whitespace().next().unwrap().into(), &mut paths);
    }
    assert!(paths.iter().any(|path| path == "federation sharing status"));
    assert!(paths.iter().any(|path| path == "secret desktop-confirm on"));
    assert!(paths.iter().any(|path| path == "this-computer-only"));
    paths
}

fn checked_help(output: Output, args: &[&str], synopsis_for: &str) {
    assert!(output.status.success(), "{args:?}: {output:?}");
    assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    let page = String::from_utf8(output.stdout).unwrap();
    let mut lines = page.lines();
    let first = lines.next().expect("help has a synopsis");
    let synopsis = if synopsis_for == "ck auth" {
        // The root page has a headline above its synopsis.
        lines.find(|line| line.starts_with("usage: ")).unwrap_or("")
    } else {
        first
    };
    let synopsis = synopsis.strip_prefix("usage: ").unwrap_or(synopsis);
    let exact = synopsis == synopsis_for
        || synopsis
            .strip_prefix(synopsis_for)
            .and_then(|tail| tail.strip_prefix(' '))
            .is_some_and(|tail| tail.starts_with(['<', '[', '(', '-']));
    assert!(
        exact,
        "{args:?}: expected a synopsis for `{synopsis_for}`, got {synopsis:?}"
    );
    assert!(page
        .lines()
        .any(|line| !line.is_empty() && !line.starts_with("ck auth ") && line != first));
    for line in page.lines() {
        assert!(
            line.chars().count() <= 80,
            "{args:?}: help line exceeds 80 columns: {line}"
        );
    }
}

#[test]
fn github_app_continue_help_and_json_argument_refusals_work_offline() {
    let home = Home::new();
    let help_args = ["github-app", "create", "--help"];
    let help = home.run(AUTH, &help_args);
    assert!(std::str::from_utf8(&help.stdout)
        .unwrap()
        .contains("--continue <slug>"));
    checked_help(help, &help_args, "ck auth github-app create");

    let base = [
        "github-app",
        "create",
        "--agent",
        "agent_0123456789abcdef",
        "--json",
    ];
    for (flags, code) in [
        (&["--continue", "saved-app"][..], "vault_unavailable"),
        (&["--continue", "Saved-App"], "invalid_params"),
        (
            &["--continue", "saved-app", "--org", "acme"],
            "invalid_params",
        ),
        (
            &["--continue", "saved-app", "--name", "Mira"],
            "invalid_params",
        ),
        (&["--continue", "saved-app", "--no-relay"], "invalid_params"),
    ] {
        let output = home.run(AUTH, &[base.as_slice(), flags].concat());
        assert_eq!(output.status.code(), Some(1), "{flags:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{flags:?}: {output:?}");
        let line: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(line["event"], "refused", "{flags:?}");
        assert_eq!(line["code"], code, "{flags:?}");
    }
}

#[test]
fn every_command_path_has_its_own_offline_help() {
    let home = Home::new();
    for path in paths(&home) {
        let words: Vec<_> = path.split_whitespace().collect();
        let synopsis = format!("ck auth {path}");
        for flag in ["--help", "-h"] {
            let mut plain = words.clone();
            plain.push(flag);
            checked_help(home.run(AUTH, &plain), &plain, synopsis.trim_end());
            home.assert_empty(&plain);

            let mut mixed = vec!["--data-dir", "unused-vault"];
            let pivot = words.len().min(1);
            mixed.extend_from_slice(&words[..pivot]);
            mixed.extend(["--key-path", flag]);
            mixed.extend_from_slice(&words[pivot..]);
            mixed.extend(["--bogus", "--subc"]);
            checked_help(home.run(AUTH, &mixed), &mixed, synopsis.trim_end());
            home.assert_empty(&mixed);
        }
    }
    // A flag-shaped filename does not suppress a separate request for help.
    for (filename, flag) in [("--help", "-h"), ("-h", "--help")] {
        let args = ["put", "--payload-file", filename, flag];
        checked_help(home.run(AUTH, &args), &args, "ck auth put");
        home.assert_empty(&args);
    }
}

#[test]
fn help_names_the_refusals_of_a_vault_with_its_own_key_name() {
    let home = Home::new();
    for (verb, move_flag) in [("bootstrap", "--replace-empty"), ("recover", "--set-aside")] {
        let args = [verb, "--help"];
        let output = home.run(AUTH, &args);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let page = String::from_utf8(output.stdout).unwrap();
        let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(page.contains("vault that Keep both set up"), "{page}");
        assert!(
            page.contains("refuses --key-path and CK_MASTER_KEY_PATH"),
            "{page}"
        );
        assert!(page.contains(&format!("{move_flag} exits 54")), "{page}");
        if verb == "recover" {
            assert!(page.contains("into such a vault is refused"), "{page}");
            assert!(page.contains("another empty folder"), "{page}");
        }
        home.assert_empty(&args);
    }
    let args = ["key", "password", "--help"];
    let output = home.run(AUTH, &args);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let page = String::from_utf8(output.stdout).unwrap();
    assert!(
        page.contains("vault that Keep both set up")
            && page.contains("cannot move its key from another source"),
        "{page}"
    );
    home.assert_empty(&args);
}

/// A person revokes a permission but removes a thing such as a key.
#[test]
fn help_for_ending_a_permission_says_revoke() {
    let home = Home::new();
    for path in ["enroll revoke", "member revoke", "secret revoke"] {
        let mut args: Vec<_> = path.split_whitespace().collect();
        args.push("--help");
        let output = home.run(AUTH, &args);
        assert!(output.status.success(), "{path}: {output:?}");
        let page = String::from_utf8(output.stdout).unwrap();
        assert!(page.contains("\n\nRevoke "), "{path}: {page}");
        assert!(!page.to_lowercase().contains("remove "), "{path}: {page}");
    }
}

fn check_refusal(output: Output, args: &[&str], token: &str, help: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
    assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    let reason = stderr.lines().next().expect("refusal has a reason");
    if args.starts_with(&["secret", "edit"]) {
        // Even a flag-shaped token can be a key pasted in the wrong place.
        assert!(!stderr.contains(token), "{args:?}: {stderr}");
        assert!(reason.contains("unexpected argument"), "{args:?}: {stderr}");
    } else {
        assert!(reason.contains(token), "{args:?}: {stderr}");
    }
    assert!(reason.contains(help), "{args:?}: {stderr}");
}

#[test]
fn every_command_path_handles_json_or_refuses_it() {
    let home = Home::new();
    for path in paths(&home) {
        let mut args: Vec<_> = path.split_whitespace().collect();
        args.push("--json");
        match path.as_str() {
            "import" => {
                // This flag selects an input file; it isn't a JSON output switch.
                check_refusal(home.run(AUTH, &args), &args, "--json", "requires a value");
            }
            // Answers for a computer without a vault as well.
            "key status" => {
                let output = home.run(AUTH, &args);
                assert!(output.status.success(), "{output:?}");
                let json = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
                assert_eq!(
                    json,
                    serde_json::json!({"key_source": null, "open": false, "never_used": false})
                );
            }
            "module-secret set-aside" => {
                args.extend([
                    "--module",
                    "callosum",
                    "--name",
                    "identity",
                    "--expected-version",
                    "1",
                ]);
                let output = home.run(AUTH, &args);
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                assert!(output.stderr.is_empty(), "{output:?}");
                assert_eq!(
                    output.stdout,
                    b"{\"error\":{\"code\":\"approval_unavailable\",\"class\":\"transient\"}}\n"
                );
            }
            "list" | "status" | "sync status" => {
                let vault = Home::new();
                let globals = ["--data-dir", "vault", "--key-path", "master.key"];
                let boot = vault.run(AUTH, &[globals.as_slice(), &["bootstrap"]].concat());
                assert!(boot.status.success(), "bootstrap test vault: {boot:?}");
                if path != "list" {
                    // Bootstrap leaves recovery and sync tables for the first writer to migrate.
                    let put = [
                        "put",
                        "--id",
                        "status-fixture",
                        "--kind",
                        "opaque",
                        "--generate-hex",
                        "16",
                    ];
                    let init = vault.run(AUTH, &[globals.as_slice(), &put].concat());
                    assert!(
                        init.status.success(),
                        "initialize status test vault: {init:?}"
                    );
                }
                let output = vault.run(AUTH, &[globals.as_slice(), &args].concat());
                assert!(output.status.success(), "{path} test vault: {output:?}");
                let json = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
                match path.as_str() {
                    "list" => assert_eq!(json, serde_json::json!({"v": 1, "credentials": []})),
                    "status" => assert_eq!(json["status"], "ok"),
                    "sync status" => {
                        assert_eq!(json["duplicates"], 0);
                        assert_eq!(json["peers"], serde_json::json!([]));
                    }
                    _ => unreachable!(),
                }
            }
            "secret switch dry-run" | "secret switch status" | "secret switch start" => {
                // All three take --json. Status reads the store offline with the master
                // key; dry-run and start need the running vault (and start a terminal or
                // --yes), so offline they refuse on that, never on the flag.
                let vault = Home::new();
                let globals = ["--data-dir", "vault", "--key-path", "master.key"];
                let boot = vault.run(AUTH, &[globals.as_slice(), &["bootstrap"]].concat());
                assert!(boot.status.success(), "bootstrap test vault: {boot:?}");
                let output = vault.run(AUTH, &[globals.as_slice(), &args].concat());
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    !stderr.contains("--json"),
                    "{path} refused the flag: {output:?}"
                );
                if output.status.success() {
                    assert_eq!(path, "secret switch status", "{output:?}");
                    let json = serde_json::from_slice::<serde_json::Value>(&output.stdout)
                        .unwrap_or_else(|_| panic!("{path} --json printed no JSON: {output:?}"));
                    assert_eq!(json["mode"], "forwarded", "{path}: {json}");
                }
            }
            "github-app create" => {
                // Its --json output ends with a refusal line, and stderr stays empty.
                let output = home.run(AUTH, &args);
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                assert!(output.stderr.is_empty(), "{output:?}");
                let json = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
                assert_eq!(json["event"], "refused");
                assert_eq!(json["code"], "invalid_params");

                // The same holds for a vault that can't even be named. Exit 4 is the code
                // for a key problem; without --json the reason stays on stderr.
                let unusable = [args.as_slice(), &["--key-path", ""]].concat();
                let output = home.run(AUTH, &unusable);
                assert_eq!(output.status.code(), Some(4), "{output:?}");
                assert!(output.stderr.is_empty(), "{output:?}");
                let json = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
                assert_eq!(json["code"], "vault_unavailable");
                let output = home.run(AUTH, &["github-app", "create", "--key-path", ""]);
                assert_eq!(output.status.code(), Some(4), "{output:?}");
                assert!(output.stdout.is_empty(), "{output:?}");
                assert!(String::from_utf8_lossy(&output.stderr).contains("key path"));
            }
            "github-app relay-retry" => {
                let output = home.run(AUTH, &args);
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                assert!(output.stderr.is_empty(), "{output:?}");
                assert_eq!(output.stdout, b"{\"event\":\"refused\",\"code\":\"invalid_params\",\"message\":\"The request isn't valid.\"}\n");

                let invalid = home.run(
                    AUTH,
                    &["github-app", "relay-retry", "--slug", "Bad Slug", "--json"],
                );
                assert_eq!(invalid.status.code(), Some(1), "{invalid:?}");
                assert!(invalid.stderr.is_empty(), "{invalid:?}");
                assert_eq!(invalid.stdout, output.stdout);

                let unusable = [args.as_slice(), &["--key-path", ""]].concat();
                let output = home.run(AUTH, &unusable);
                assert_eq!(output.status.code(), Some(4), "{output:?}");
                assert!(output.stderr.is_empty(), "{output:?}");
                assert_eq!(output.stdout, b"{\"event\":\"refused\",\"code\":\"vault_unavailable\",\"message\":\"The vault didn't answer or can't work right now.\"}\n");

                let plain = home.run(AUTH, &["github-app", "relay-retry"]);
                assert_eq!(plain.status.code(), Some(1), "{plain:?}");
                assert!(plain.stdout.is_empty(), "{plain:?}");
                assert!(String::from_utf8_lossy(&plain.stderr).contains("expected --slug <slug>"));

                for bad in [
                    vec!["github-app", "relay-retry", "--slug", "--json"],
                    vec!["github-app", "relay-retry", "--unknown", "--json"],
                    vec![
                        "github-app",
                        "rotate-webhook-secret",
                        "--slug",
                        "mira-alfonso",
                        "--json",
                    ],
                ] {
                    let output = home.run(AUTH, &bad);
                    assert!(!output.status.success(), "{output:?}");
                    assert!(output.stdout.is_empty(), "{output:?}");
                    assert!(!output.stderr.is_empty(), "{output:?}");
                }
            }
            "login" => {
                // --json selects the sign-in's JSON reply. Without a terminal, login
                // still needs --provider, so it refuses on that, never on the flag.
                let output = home.run(AUTH, &args);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!output.status.success(), "{path}: {output:?}");
                assert!(output.stdout.is_empty(), "{path}: {output:?}");
                assert!(
                    stderr.contains("needs --provider") && !stderr.contains("--json"),
                    "{path} refused the flag: {output:?}"
                );
            }
            "secret copies-check" | "secret copies" => {
                // --json selects the answer's form. Without an id the command refuses on
                // that, never on the flag.
                let output = home.run(AUTH, &args);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(output.status.code(), Some(1), "{path}: {output:?}");
                assert!(output.stdout.is_empty(), "{path}: {output:?}");
                assert!(
                    stderr.contains("once with 32") && !stderr.contains("--json"),
                    "{path} refused the flag: {output:?}"
                );
            }
            "move" => {
                // --json selects the answer's form. Without a sign-in and a computer the
                // command refuses on those, never on the flag.
                let output = home.run(AUTH, &args);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!output.status.success(), "{path}: {output:?}");
                assert!(output.stdout.is_empty(), "{path}: {output:?}");
                assert!(
                    stderr.contains("needs --to") && !stderr.contains("--json"),
                    "{path} refused the flag: {output:?}"
                );
            }
            "secret program list" => {
                // --json selects the list's form. Without a vault the command refuses on
                // that, never on the flag.
                let output = home.run(AUTH, &args);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(!output.status.success(), "{path}: {output:?}");
                assert!(output.stdout.is_empty(), "{path}: {output:?}");
                assert!(
                    stderr.contains("no vault at") && !stderr.contains("--json"),
                    "{path} refused the flag: {output:?}"
                );
            }
            _ => {
                let help = format!("{} --help", format!("ck auth {path}").trim_end());
                check_refusal(home.run(AUTH, &args), &args, "--json", &help);
            }
        }
        home.assert_empty(&args);
    }
}

#[test]
fn invalid_arguments_name_or_redact_the_token_and_point_to_the_right_help() {
    let home = Home::new();
    for path in paths(&home) {
        let mut args: Vec<_> = path.split_whitespace().collect();
        args.push("--census-bad-option");
        let help = format!("{} --help", format!("ck auth {path}").trim_end());
        check_refusal(home.run(AUTH, &args), &args, "--census-bad-option", &help);
        home.assert_empty(&args);
    }
    for (args, help) in [
        (&["stray"][..], "ck auth --help"),
        (&["list", "stray"][..], "ck auth list --help"),
    ] {
        check_refusal(home.run(AUTH, args), args, "stray", help);
        home.assert_empty(args);
    }
}

#[test]
fn previously_ignored_arguments_are_refused_by_name() {
    let home = Home::new();
    for (args, token, help) in [
        (
            &["enroll", "list", "approve"][..],
            "approve",
            "ck auth enroll list --help",
        ),
        (
            &["member", "list", "grant"][..],
            "grant",
            "ck auth member list --help",
        ),
        (
            &["remote", "list", "remove"][..],
            "remove",
            "ck auth remote list --help",
        ),
        (
            &["transfer", "receive", "stray"][..],
            "stray",
            "ck auth transfer receive --help",
        ),
        (&["help", "stray"][..], "stray", "ck auth --help"),
        (&["stray", "--help"][..], "stray", "ck auth --help"),
        (
            &["help", "list", "stray"][..],
            "stray",
            "ck auth list --help",
        ),
    ] {
        check_refusal(home.run(AUTH, args), args, token, help);
        home.assert_empty(args);
    }
}

#[test]
fn auth_closed_reader_distinguishes_reports_from_probes() {
    let home = Home::new();
    for (flag, required) in [
        ("--help", false),
        ("--version", false),
        ("--causes", true),
        ("--ck-domain", true),
    ] {
        let control = home.run(AUTH, &[flag]);
        assert!(control.status.success() && !control.stdout.is_empty());
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = home.run_with_stdout(AUTH, &[flag], writer.into());
        assert_eq!(
            out.status.code(),
            Some(i32::from(required)),
            "{flag}: {out:?}"
        );
        if required {
            assert!(String::from_utf8_lossy(&out.stderr).contains("stdout"));
        } else {
            assert!(out.stderr.is_empty(), "{flag}: {out:?}");
        }
        home.assert_empty(&[flag]);
    }
}

#[test]
fn daemon_closed_reader_keeps_the_status_of_help_and_version() {
    let home = Home::new();
    for args in [
        &["--help"][..],
        &["-h"][..],
        &["--version"][..],
        &["doctor", "--help"][..],
    ] {
        let control = home.run(DAEMON, args);
        assert!(control.status.success(), "{args:?}: {control:?}");
        assert!(!control.stdout.is_empty(), "{args:?}");
        // Close before the first byte. A small report can fit in a pipe before head exits.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = home.run_with_stdout(DAEMON, args, writer.into());
        assert_eq!(out.status, control.status, "{args:?}: {out:?}");
        assert!(out.stderr.is_empty(), "{args:?}: {out:?}");
        home.assert_empty(args);
    }
}

#[test]
fn daemon_closed_reader_fails_required_machine_output_without_panicking() {
    let home = Home::new();
    for flag in ["--causes", "--manifest"] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = home.run_with_stdout(DAEMON, &[flag], writer.into());
        assert_eq!(out.status.code(), Some(1), "{flag}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("stdout"), "{flag}: {stderr}");
        assert!(!stderr.contains("panicked"), "{flag}: {stderr}");
        home.assert_empty(&[flag]);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_full_output_device_is_an_error_even_for_help() {
    let home = Home::new();
    for flag in ["--help", "--version", "--causes", "--manifest"] {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let out = home.run_with_stdout(DAEMON, &[flag], full.into());
        assert_eq!(out.status.code(), Some(1), "{flag}: {out:?}");
        assert!(!out.stderr.is_empty(), "{flag}");
        home.assert_empty(&[flag]);
    }
}

#[test]
fn daemon_help_and_bad_options_do_not_need_a_connection_file() {
    let home = Home::new();
    for flag in ["--help", "-h"] {
        let args = [flag];
        checked_help(home.run(DAEMON, &args), &args, "ck-claustrum");
        home.assert_empty(&args);
    }
    // A probe next to any other argument is refused like any extra argument.
    for args in [
        &["--bogus", "--help"][..],
        &["--help", "--bogus"][..],
        &["--help", "-h"][..],
        &["--version", "--help"][..],
    ] {
        check_daemon_refusal(&home, args, args[0]);
    }
    for token in ["--bogus", "extra-word", "--json"] {
        let args = [token];
        check_daemon_refusal(&home, &args, token);
    }
}

#[test]
fn restore_key_helper_requires_a_connection_and_does_not_open_a_store() {
    let home = Home::new();
    for args in [
        &["restore-key"][..],
        &["restore-key", "--stdin", "--run"][..],
        &["restore-key", "--skip"][..],
        &["restore-key", "--stdin", "--skip", "--run", "r"][..],
        &["restore-key", "--skip", "--run", "r", "--run", "s"][..],
        &["restore-key", "synthetic-invalid-words"][..],
    ] {
        let out = home.run(DAEMON, args);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(out.stderr.is_empty());
        home.assert_empty(args);
    }
    for args in [
        &["restore-key", "--stdin"][..],
        &["restore-key", "--stdin", "--run", "r"][..],
        &["restore-key", "--skip", "--run", "r"][..],
    ] {
        let out = home.run(DAEMON, args);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            out.stdout,
            b"{\"result\":\"refused\",\"code\":\"recovery_unavailable\"}\n"
        );
        assert!(out.stderr.is_empty());
        home.assert_empty(args);
    }
}

#[test]
fn restore_program_answers_without_opening_a_store() {
    let home = Home::new();
    for args in [
        &["restore"][..],
        &["restore", "/prepared", "--check"][..],
        &["restore", "/prepared", "--run", "r", "--replace"][..],
        &["restore", "--undo", "/undo", "--run", "r"][..],
        &["restore", "--here", "--since", "1"][..],
    ] {
        let out = home.run(DAEMON, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("prepared"));
        home.assert_empty(args);
    }
    for (args, code, result, reason) in [
        (
            &["restore", "--here", "--json"][..],
            0,
            "nothing",
            "nothing",
        ),
        (
            &["restore", "/prepared", "--check", "--run", "r", "--json"][..],
            1,
            "refused",
            "run_unknown",
        ),
        (
            &["restore", "/prepared", "--run", "r", "--json"][..],
            1,
            "refused",
            "run_unknown",
        ),
    ] {
        let out = home.run(DAEMON, args);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
        assert!(out.stderr.is_empty());
        let line: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            (&line["result"], &line["code"]),
            (&result.into(), &reason.into())
        );
        home.assert_empty(args);
    }
}

#[tokio::test]
async fn restore_key_helper_passes_the_pipe_to_the_live_vault_as_direct() {
    use std::{net::Ipv4Addr, process::Stdio, time::Duration};
    use subc_protocol::{Flags, Frame, FrameType, Priority};
    use subc_transport::{
        authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
    };
    use tokio::{io::AsyncWriteExt, net::TcpListener, time::timeout};

    let home = Home::new();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connection = ConnectionInfo {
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
    for (args, method, run, reads_stdin) in [
        (
            &["restore-key", "--stdin"][..],
            "recovery.restore_key_enter",
            None,
            true,
        ),
        (
            &["restore-key", "--stdin", "--run", "r"][..],
            "recovery.restore_key_enter",
            Some("r"),
            true,
        ),
        (
            &["restore-key", "--skip", "--run", "r"][..],
            "recovery.restore_key_skip",
            Some("r"),
            false,
        ),
    ] {
        let mut command = dev_command(ckdev_binary(DAEMON));
        isolated_cli::isolate_in(&mut command, &home.0);
        let path = home.0.join("connection.json");
        connection_file::write_atomic(&path, &connection).unwrap();
        let mut child = tokio::process::Command::from(command)
            .env("SUBC_CONNECTION_FILE", &path)
            .env(subc_protocol::SUBC_MODULE_ID_ENV, "inherited-module")
            .current_dir(&home.0)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let key = credentials_core::recovery::RecoveryKey::new([0x42; 32]);
        let words = credentials_core::recovery::encode_words(&key);
        let pipe = if reads_stdin {
            pipe.write_all(words.expose().as_bytes()).await.unwrap();
            pipe.write_all(b"\r\n").await.unwrap();
            drop(pipe);
            None
        } else {
            // Keep the pipe open: the skip must not wait on stdin.
            Some(pipe)
        };

        let bound = Duration::from_secs(5);
        timeout(bound, async {
            let (mut peer, _) = listener.accept().await.unwrap();
            authenticate_server(
                &mut peer,
                &connection.key,
                &connection.daemon_id,
                "test",
                bound,
            )
            .await
            .unwrap();
            let bind = read_frame(&mut peer).await.unwrap().expect("route.open");
            let body: serde_json::Value = serde_json::from_slice(&bind.body).unwrap();
            assert_eq!(bind.header.channel, 0);
            assert_eq!(body["op"], "route.open");
            assert_eq!(body["target"]["module_id"], "claustrum");
            assert!(body.get("consumer_identity").is_none());
            let flags = Flags::new(false, Priority::Interactive, false);
            let bound = Frame::build(
                FrameType::Response,
                flags,
                0,
                0,
                bind.header.corr,
                br#"{"route_channel":7,"route_epoch":1}"#.to_vec(),
            )
            .unwrap();
            write_frame(&mut peer, &bound).await.unwrap();
            let request = read_frame(&mut peer).await.unwrap().expect("entry request");
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(request.header.channel, 7);
            assert_eq!(body["method"], method);
            assert_eq!(
                body["params"]
                    .get("run")
                    .and_then(serde_json::Value::as_str),
                run
            );
            if reads_stdin {
                assert!(body["params"]["words"].as_str() == Some(words.expose()));
            } else {
                assert_eq!(body["params"], serde_json::json!({"run":run}));
            }
            let reply = Frame::build(
                FrameType::Response,
                flags,
                7,
                1,
                request.header.corr,
                br#"{"result":{"result":"accepted"}}"#.to_vec(),
            )
            .unwrap();
            write_frame(&mut peer, &reply).await.unwrap();

            let out = child.wait_with_output().await.unwrap();
            assert_eq!(out.status.code(), Some(0));
            assert_eq!(out.stdout, b"{\"result\":\"accepted\"}\n");
            assert!(out.stderr.is_empty());
        })
        .await
        .expect("the helper should run with no local vault");
        drop(pipe);
        std::fs::remove_file(path).unwrap();
        home.assert_empty(args);
    }
}

/// The daemon refuses an unknown launch shape before any work: exit 2, one
/// stderr line naming the argument and a second usage line, with nothing
/// created in the throwaway home.
fn check_daemon_refusal(home: &Home, args: &[&str], token: &str) {
    let output = home.run(DAEMON, args);
    assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
    assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut lines = stderr.lines();
    let first = lines.next().expect("refusal has a reason");
    assert!(first.contains(token), "{args:?}: {stderr}");
    assert_eq!(
        lines.next(),
        Some("Run 'ck-claustrum --help' for usage."),
        "{args:?}: {stderr}"
    );
    assert!(lines.next().is_none(), "{args:?}: {stderr}");
    home.assert_empty(args);
}

#[test]
fn both_programs_print_the_same_cause_list_without_setup() {
    let home = Home::new();
    let args = ["--causes"];
    for program in [DAEMON, AUTH] {
        let output = home.run(program, &args);
        assert!(output.status.success(), "{program}: {output:?}");
        assert!(output.stderr.is_empty(), "{program}: {output:?}");
        let list = cortexkit_causes::CauseList::parse(&output.stdout).unwrap();
        assert_eq!(list.file_name(), "causes-claustrum.json");
        assert_eq!(list.to_json().as_bytes(), output.stdout);
        assert_eq!(
            output.stdout,
            include_bytes!("../../../causes-claustrum.json")
        );
        home.assert_empty(&args);
    }
    check_daemon_refusal(&home, &["--causes", "extra"], "--causes");
}

#[test]
fn daemon_manifest_is_offline_and_matches_the_protocol_version() {
    use subc_protocol::{manifest::ModuleManifest, PROTOCOL_VERSION};

    let home = Home::new();
    let args = ["--manifest"];
    let output = home.run(DAEMON, &args);
    assert!(output.status.success(), "{args:?}: {output:?}");
    assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    let manifest: ModuleManifest = serde_json::from_slice(&output.stdout).expect("manifest JSON");
    assert_eq!(manifest.protocol_ver, PROTOCOL_VERSION);
    assert_eq!(manifest.module_id, "claustrum");
    home.assert_empty(&args);
}

#[test]
fn daemon_launch_uses_the_first_connection_file_and_refuses_anything_else() {
    let home = Home::new();
    for args in [
        &["--subc", "missing-connection.json"][..],
        &["--subc=missing-connection.json"][..],
        &["--subc", "missing-connection.json", "--subc", "other.json"][..],
        &["--subc=missing-connection.json", "--subc=other.json"][..],
        &["--subc", "missing-connection.json", "--subc=other.json"][..],
    ] {
        // The nonexistent file stops startup before it tries to connect.
        let output = home.run(DAEMON, args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        assert!(
            stderr.contains("reading connection file:"),
            "{args:?}: {stderr}"
        );
        home.assert_empty(args);
    }
    for (args, token) in [
        (&["--subc="][..], "--subc="),
        (&["--subc"][..], "--subc"),
        (&["--subc", "--help"][..], "--help"),
        (
            &["--subc", "missing-connection.json", "--help"][..],
            "--help",
        ),
        (
            &["--subc", "missing-connection.json", "--version"][..],
            "--version",
        ),
        (
            &["--subc", "missing-connection.json", "--manifest"][..],
            "--manifest",
        ),
        (&["--subc", "missing-connection.json", "-h"][..], "-h"),
        (
            &["--subc", "missing-connection.json", "--bogus"][..],
            "--bogus",
        ),
        (
            &["--subc", "missing-connection.json", "extra-word"][..],
            "extra-word",
        ),
        (
            &["--help", "--subc", "missing-connection.json"][..],
            "--help",
        ),
        (
            &["--version", "--subc", "missing-connection.json"][..],
            "--version",
        ),
        (&["--version", "extra"][..], "--version"),
        (&["--manifest", "extra"][..], "--manifest"),
        (&["--help", "extra"][..], "--help"),
        (&["--subc=missing-connection.json", "--help"][..], "--help"),
        (
            &["--subc", "missing-connection.json", "--subc"][..],
            "--subc",
        ),
    ] {
        check_daemon_refusal(&home, args, token);
    }
    let empty: &[&str] = &[];
    check_daemon_refusal(&home, empty, "--subc");
}
