#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

#[cfg(target_os = "linux")]
mod linux {
    use cortexkit_test_support::{ckdev_binary, dev_command};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    struct ReapedChild(Child);

    impl Drop for ReapedChild {
        fn drop(&mut self) {
            // Also reap children when an assertion fails, rather than leaving a
            // login process blocked on stdin or a control process running.
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub(super) fn ck_auth_process_is_non_dumpable() {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        super::isolated_cli::isolate(&mut command);
        super::isolated_cli::assert_isolated(&command);

        // With no account, Snowflake login prompts before accessing the vault or
        // opening a callback listener. An empty EOF is invalid, so closing stdin
        // ends the command without entering the network or vault paths.
        let mut auth = ReapedChild(
            command
                .args(["login", "--provider", "snowflake"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn isolated ck-auth"),
        );
        let stdout = auth.0.stdout.take().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
            let _ = sender.send(result);
        });
        let prompt = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("ck-auth must reach the stdin prompt")
            .expect("read ck-auth prompt");
        assert_eq!(prompt.trim(), "Snowflake account identifier:");
        assert!(auth.0.try_wait().unwrap().is_none(), "ck-auth exited early");

        let control = ReapedChild(
            Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn dumpable control"),
        );
        assert!(
            std::fs::read_link(format!("/proc/{}/exe", control.0.id())).is_ok(),
            "the same-user control image must be readable",
        );
        let mountinfo =
            std::fs::read_to_string("/proc/self/mountinfo").expect("read procfs mount options");
        let super_options = mountinfo
            .lines()
            .find_map(|line| {
                let (mount, filesystem) = line.split_once(" - ")?;
                let mut filesystem = filesystem.split_whitespace();
                if mount.split_whitespace().nth(4)? != "/proc" || filesystem.next()? != "proc" {
                    return None;
                }
                filesystem.next()?;
                filesystem.next()
            })
            .expect("find /proc super options");
        let hides_non_dumpable = super_options
            .split(',')
            .any(|option| matches!(option, "hidepid=invisible" | "hidepid=2"));
        let image = std::fs::read_link(format!("/proc/{}/exe", auth.0.id()));
        assert!(
            auth.0.try_wait().unwrap().is_none(),
            "ck-auth must still be alive when its image is read (procfs: {super_options})",
        );

        drop(auth.0.stdin.take());
        let status = auth.0.wait().expect("reap ck-auth after EOF");
        assert!(!status.success(), "empty Snowflake account must be refused");
        let error = image.expect_err(&format!(
            "a non-dumpable ck-auth image must be unreadable (procfs: {super_options})"
        ));
        // hidepid=2 hides the whole non-dumpable process directory; ordinary
        // procfs exposes the directory but refuses access to its image link.
        assert!(
            error.kind() == std::io::ErrorKind::PermissionDenied
                || (hides_non_dumpable && error.kind() == std::io::ErrorKind::NotFound),
            "unexpected image error {error:?} (procfs: {super_options})",
        );
    }
}

#[test]
fn ck_auth_process_is_non_dumpable() {
    #[cfg(target_os = "linux")]
    linux::ck_auth_process_is_non_dumpable();
    #[cfg(not(target_os = "linux"))]
    eprintln!("SKIPPING: process dumpability is Linux-only");
}

/// Source scans run on every OS: the hardening calls are platform-specific,
/// but the order of statements in the entry points is not.
fn main_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let (_, body) = source.split_once(signature).expect("main signature exists");
    body.trim_start()
}

fn claustrum_daemon_body(source: &str) -> &str {
    let entry = main_body(
        source,
        "pub fn main(version: &'static str) -> std::process::ExitCode {",
    );
    let (entry, _) = entry.split_once("\n}\n").expect("main ends");
    assert_eq!(
        entry.lines().map(str::trim).collect::<Vec<_>>(),
        [
            "PROGRAM_VERSION.get_or_init(|| version);",
            "let args: Vec<_> = std::env::args_os().skip(1).collect();",
            "match args.split_first() {",
            "Some((verb, rest)) if verb == \"doctor\" => doctor::run(rest),",
            "Some((verb, rest)) if verb == \"copied\" => copied::run(rest),",
            "Some((verb, rest)) if verb == \"restore-key\" => restore_key_command::run(rest),",
            "Some((verb, rest)) if verb == \"restore\" => restore_command::run(rest),",
            "_ => std::process::Termination::report(daemon_main(args)),",
            "}",
        ],
        "only these commands bypass daemon initialization",
    );
    main_body(
        source,
        "fn daemon_main(args: Vec<std::ffi::OsString>) -> Result<(), ModuleError> {",
    )
}

/// The entry functions scanned below lead only if the programs do nothing before them.
#[test]
fn both_programs_only_call_the_entry_function_of_their_library() {
    for (program, call) in [
        (
            include_str!("../src/bin/ck-claustrum/main.rs"),
            "claustrum_daemon::main(env!(\"CARGO_PKG_VERSION\"))",
        ),
        (
            include_str!("../src/bin/ck-auth/main.rs"),
            "claustrum_cli::main(env!(\"CARGO_PKG_VERSION\"))",
        ),
    ] {
        let code: Vec<_> = program
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .collect();
        assert_eq!(
            code,
            [
                "#![forbid(unsafe_code)]",
                "fn main() -> std::process::ExitCode {",
                call,
                "}",
            ]
        );
    }
}

#[test]
fn ck_auth_hardens_immediately_after_tls_setup() {
    assert!(
        main_body(
            include_str!("../../claustrum-cli/src/lib.rs"),
            "pub fn main(version: &'static str) -> ExitCode {",
        )
        .strip_prefix("ensure_tls_provider();")
        .expect("ck-auth must install the TLS provider first")
        .trim_start()
        .starts_with("if let Err(error) = credentials_core::harden_process() {"),
        "ck-auth must fail closed on process hardening immediately after TLS setup",
    );
}

#[test]
fn the_restore_key_command_protects_the_process_before_reading_the_words() {
    let source = include_str!("../../claustrum-daemon/src/restore_key_command.rs");
    let body = main_body(
        source,
        "fn invoke(path: PathBuf, run: Option<&str>) -> EntryAnswer {",
    );
    let (checks, _) = body
        .split_once("return EntryAnswer::unavailable();")
        .unwrap();
    assert_eq!(
        checks.split_whitespace().collect::<Vec<_>>(),
        r#"
        if io::stdin().is_terminal()
            || subc_os::protect_current_thread().is_err()
            || credentials_core::harden_process().is_err()
        {
        "#
        .split_whitespace()
        .collect::<Vec<_>>(),
    );
}

#[test]
fn the_offline_copy_check_protects_the_process_before_accessing_a_key() {
    let source = include_str!("../../claustrum-daemon/src/copied.rs");
    let body = main_body(source, "pub(super) fn run(args: &[OsString]) -> ExitCode {");
    let (dispatch, access) = body
        .split_once("let home = effective_data_home();")
        .unwrap();
    assert_eq!(
        dispatch.split_whitespace().collect::<Vec<_>>(),
        r#"
        let separate = match args {
            [check, json] if check == "--check" && json == "--json" => None,
            [separate, folder, record, file, machine_id, id, json]
                if separate == "--separate"
                    && record == "--record"
                    && machine_id == "--machine-id"
                    && json == "--json" =>
            {
                Some((folder, file, id))
            }
            _ => return ExitCode::from(2),
        };
        if subc_os::protect_current_thread().is_err() || credentials_core::harden_process().is_err() {
            return ExitCode::FAILURE;
        }
        if let Some((folder, file, id)) = separate {
            return separate::run(folder, file, id);
        }
        "#.split_whitespace().collect::<Vec<_>>(),
    );
    assert!(access.trim_start().starts_with("if !home.is_absolute() {"));
}

#[test]
fn ck_claustrum_protects_main_thread_and_process_before_building_tokio() {
    let source = include_str!("../../claustrum-daemon/src/lib.rs").replace("\r\n", "\n");
    let main = claustrum_daemon_body(&source);
    let main = main
        .strip_prefix("ensure_tls_provider();")
        .expect("ck-claustrum must install the TLS provider first");
    let mut statements = main.splitn(3, ';').map(str::trim_start);
    assert!(
        statements.next().is_some_and(
            |stmt| stmt.starts_with("subc_os::protect_current_thread()") && stmt.ends_with('?')
        ),
        "ck-claustrum must protect the main thread immediately after TLS setup and fail closed on error",
    );
    assert!(
        statements.next().is_some_and(|stmt| stmt
            .starts_with("credentials_core::harden_process()")
            && stmt.ends_with('?')),
        "ck-claustrum must harden the process and fail closed before creating runtime threads",
    );
    assert!(statements
        .next()
        .unwrap()
        .starts_with("tokio::runtime::Builder::new_multi_thread()"));
}

#[test]
fn ck_claustrum_protects_tokio_threads_and_exits_if_protection_fails() {
    let source = include_str!("../../claustrum-daemon/src/lib.rs").replace("\r\n", "\n");
    let main = claustrum_daemon_body(&source);
    let (main, _) = main.split_once("\n}\n").expect("main ends");
    let (_, hook) = main
        .split_once(".on_thread_start(|| {")
        .expect("Tokio worker and blocking-pool threads must have a start hook");
    let (hook, after_hook) = hook.split_once("\n        })").expect("start hook ends");
    assert!(after_hook.trim_start().starts_with(".build()"));
    assert!(
        hook.trim_start()
            .starts_with("if let Err(error) = subc_os::protect_current_thread() {"),
        "Tokio threads must protect themselves before doing any work",
    );
    assert!(
        hook.contains("std::process::exit(1);"),
        "thread protection failure must stop the daemon, not just panic in Tokio",
    );
}

/// `harden_process` must apply each platform's protection and propagate its error,
/// so dropping either line, or swallowing a failure with `.ok()`, fails here.
#[test]
fn harden_process_applies_the_linux_and_windows_protections() {
    // A Windows checkout may have CRLF line endings, so compare on LF.
    let source =
        include_str!("../../credentials-core/src/process_hardening.rs").replace("\r\n", "\n");
    let (_, body) = source
        .split_once("pub fn harden_process() -> std::io::Result<()> {")
        .expect("harden_process exists");
    let body = &body[..body.find("\n}\n").expect("harden_process ends")];
    for (platform, call) in [
        (
            "linux",
            "#[cfg(target_os = \"linux\")]\n    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;",
        ),
        (
            "windows",
            "#[cfg(windows)]\n    subc_os::windows_acl::restrict_current_process()?;",
        ),
    ] {
        assert!(body.contains(call), "harden_process must apply the {platform} protection and propagate its error");
    }
}
