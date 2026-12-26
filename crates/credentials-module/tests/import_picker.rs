#![cfg(all(debug_assertions, feature = "import-prompt-seam"))]

use cortexkit_test_support::ckdev_binary;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const PROMPT_ENV: &str = "CK_AUTH_IMPORT_PROMPT_SCRIPT";
const COMMIT_ENV: &str = "CK_AUTH_IMPORT_COMMIT_SCRIPT";
const SHIPPED_ENV: &str = "CK_AUTH_IMPORT_SHIPPED_BINARY";

struct Fixture {
    root: PathBuf,
    data_dir: PathBuf,
    key_path: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ck-import-picker-{}-{label}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("data/opencode")).unwrap();
        std::fs::create_dir_all(root.join("home/.pi/agent")).unwrap();
        std::fs::create_dir_all(root.join("home/.gemini")).unwrap();
        std::fs::create_dir_all(root.join("config/opencode")).unwrap();
        std::fs::write(
            root.join("data/opencode/auth.json"),
            br#"{
              "anthropic":{"type":"oauth","access":"anthropic-access-fixture","refresh":"anthropic-refresh-fixture","expires":4102444800000},
              "openrouter":{"type":"api","key":"openrouter-key-fixture"},
              "broken":{"type":"api","key":42}
            }"#,
        )
        .unwrap();
        Self {
            data_dir: root.join("vault"),
            key_path: root.join("master.key"),
            root,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn command(&self, binary: impl AsRef<Path>) -> Command {
        let mut command = Command::new(ckdev_binary(binary.as_ref()));
        command
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("HOME", self.root.join("home"));
        command
    }

    fn global(&self, command: &mut Command) {
        command
            .arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--key-path")
            .arg(&self.key_path);
    }

    fn bootstrap(&self) {
        let mut command = self.command(env!("CARGO_BIN_EXE_ck-auth"));
        command.arg("bootstrap");
        self.global(&mut command);
        let output = command.output().expect("bootstrap picker vault");
        assert!(
            output.status.success(),
            "bootstrap failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn write_script(&self, name: &str, json: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, json).unwrap();
        path
    }

    fn picker(&self, script: &Path) -> Output {
        let mut command = self.command(env!("CARGO_BIN_EXE_ck-auth"));
        command.arg("import");
        self.global(&mut command);
        command
            .env(PROMPT_ENV, script)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run picker")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn injected_prompts_outrank_missing_tty_and_batch_commit_uses_final_ids() {
    let fixture = Fixture::new("driver");
    fixture.bootstrap();
    let script = fixture.write_script(
        "prompts.json",
        r#"[
          {"pick":["oauth:anthropic","apikey:openrouter"]},
          {"id":"oauth:anthropic"},
          {"id":"apikey:openrouter:work"},
          {"confirm":true}
        ]"#,
    );
    let output = fixture.picker(&script);
    assert!(
        output.status.success(),
        "picker failed: {}",
        combined(&output)
    );
    let text = combined(&output);
    // The plan's rule stands before the confirmed batch, and only once, when it is shown.
    let rule = "Anthropic doesn't allow using a Claude plan";
    let shown = usize::from(credentials_core::catalog::PLAN_RULES_SHOWN);
    assert_eq!(text.matches(rule).count(), shown, "{text}");
    assert!(
        text.find(rule) < text.find("oauth:anthropic: stored"),
        "{text}"
    );
    assert!(text.contains("oauth:anthropic: stored"), "{text}");
    assert!(text.contains("apikey:openrouter:work: stored"), "{text}");
    // Said once, for the Claude login and not for the key.
    let ends = "Claude ends this sign-in after about four weeks. For one that lasts a year, \
                sign in again: ck auth login --provider anthropic --id oauth:anthropic --replace";
    assert_eq!(text.matches(ends).count(), 1, "{text}");
    assert_eq!(text.matches("four weeks").count(), 1, "{text}");
    assert!(!text.contains("anthropic-access-fixture"), "{text}");
    assert!(!text.contains("openrouter-key-fixture"), "{text}");

    let mut list = fixture.command(env!("CARGO_BIN_EXE_ck-auth"));
    list.arg("list");
    fixture.global(&mut list);
    let listed = list.output().unwrap();
    assert!(
        listed.status.success(),
        "list failed: {}",
        combined(&listed)
    );
    let listing = String::from_utf8_lossy(&listed.stdout);
    assert!(listing.contains("oauth:anthropic"), "{listing}");
    assert!(listing.contains("apikey:openrouter:work"), "{listing}");
    assert!(!listing.contains("apikey:openrouter "), "{listing}");
}

/// Both programs would renew the same token, and the service would end the login for both.
#[test]
fn a_login_shared_with_another_program_is_explained_before_the_confirmation() {
    let fixture = Fixture::new("shared-login");
    std::fs::write(
        fixture.path("config/opencode/antigravity-accounts.json"),
        br#"{"version":4,"activeIndex":0,"accounts":[{"email":"a@example.com","refreshToken":"antigravity-refresh-fixture"}]}"#,
    )
    .unwrap();
    std::fs::write(
        fixture.path("home/.gemini/oauth_creds.json"),
        br#"{"access_token":"gemini-access-fixture","refresh_token":"gemini-refresh-fixture","expiry_date":4102444800000}"#,
    )
    .unwrap();
    fixture.bootstrap();
    // Declining leaves only what the picker says before the person answers.
    let declined = |name: &str, id: &str| {
        let script = fixture.write_script(
            name,
            &format!(r#"[{{"pick":["{id}"]}},{{"id":"{id}"}},{{"confirm":false}}]"#),
        );
        let output = fixture.picker(&script);
        assert!(output.status.success(), "{}", combined(&output));
        combined(&output)
    };

    for (id, program) in [
        ("oauth:anthropic", "OpenCode"),
        ("antigravity:google", "OpenCode's Antigravity plugin"),
    ] {
        let text = declined("rotating.json", id);
        assert!(text.contains(&format!("{id} (in {program})")), "{text}");
        assert!(text.contains("other program must stop using"), "{text}");
        let login = text.find("Better: answer no, and run `ck auth login`");
        assert!(login.is_some(), "{text}");
        assert!(login < text.find("If you import it anyway"), "{text}");
    }

    let text = declined("lasting.json", "oauth:google");
    assert!(text.contains("oauth:google (in Gemini CLI)"), "{text}");
    assert!(text.contains("other program must stop using"), "{text}");
    assert!(text.contains("We recommend `ck auth login`"), "{text}");
    assert!(!text.contains("Better: answer no"), "{text}");

    let text = declined("key.json", "apikey:openrouter");
    assert!(!text.contains("ck auth login"), "{text}");
    assert!(!text.contains("other program"), "{text}");
}

#[test]
fn pseudo_rows_and_submit_time_drops_have_distinct_exit_semantics() {
    let fixture = Fixture::new("pseudo");
    fixture.bootstrap();

    let none = fixture.write_script("none.json", r#"[{"pick":["[none]","oauth:anthropic"]}]"#);
    let output = fixture.picker(&none);
    assert!(
        output.status.success(),
        "[none] must be quiet: {}",
        combined(&output)
    );
    assert!(output.stdout.is_empty(), "[none] printed a report");

    let both = fixture.write_script(
        "both.json",
        r#"[
          {"pick":["[all]","[none]"]},
          {"pick":["[none]"]}
        ]"#,
    );
    let output = fixture.picker(&both);
    assert!(
        output.status.success(),
        "both-checked retry failed: {}",
        combined(&output)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot both be checked"));

    let malformed_label = format!(
        "opencode: opencode file '{}' provider 'broken': missing field 'key' — not importable",
        fixture.root.join("data/opencode/auth.json").display()
    );
    let script_text = format!(r#"[{{"pick":["{malformed_label}"]}}]"#);
    let malformed = fixture.write_script("malformed.json", &script_text);
    let output = fixture.picker(&malformed);
    assert!(!output.status.success());
    assert!(combined(&output).contains("not importable"));
}

#[test]
fn invalid_id_edits_share_one_bounded_attempt_counter() {
    let fixture = Fixture::new("attempts");
    fixture.bootstrap();
    let script = fixture.write_script(
        "attempts.json",
        r#"[
          {"pick":["oauth:anthropic"]},
          {"id":"oauth:google"},
          {"id":"oauth:anthropic:a:b"},
          {"id":"oauth:anthropic"},
          {"confirm":true}
        ]"#,
    );
    let output = fixture.picker(&script);
    assert!(
        output.status.success(),
        "third open should commit: {}",
        combined(&output)
    );
    assert_eq!(
        combined(&output).matches("invalid credential id").count(),
        2
    );

    let repeated = fixture.write_script(
        "exhausted.json",
        r#"[
          {"pick":["apikey:openrouter"]},
          {"id":"apikey:other"},
          {"id":"apikey:other"},
          {"id":"apikey:other"},
          {"id":"apikey:openrouter"}
        ]"#,
    );
    let output = fixture.picker(&repeated);
    assert!(!output.status.success());
    assert!(combined(&output).contains("id prompt exhausted"));
}

#[test]
fn cli_review_indeterminate_import_stops_after_possibly_committed_row() {
    let fixture = Fixture::new("indeterminate");
    fixture.bootstrap();
    let prompts = fixture.write_script(
        "prompts.json",
        r#"[
          {"pick":["oauth:anthropic","apikey:openrouter"]},
          {"id":"oauth:anthropic"},
          {"id":"apikey:openrouter"},
          {"confirm":true}
        ]"#,
    );
    let commits = fixture.write_script(
        "commits.json",
        r#"[{"indeterminate":true},{"stored":true}]"#,
    );
    let mut command = fixture.command(env!("CARGO_BIN_EXE_ck-auth"));
    command.arg("import");
    fixture.global(&mut command);
    let output = command
        .env(PROMPT_ENV, prompts)
        .env(COMMIT_ENV, commits)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = combined(&output);
    assert_eq!(output.status.code(), Some(5), "{text}");
    assert!(text.contains("oauth:anthropic: outcome unknown"), "{text}");
    assert!(!text.contains("oauth:anthropic: refused"), "{text}");
    assert!(
        text.contains("verify with `list`/`verify-audit` before retrying"),
        "{text}"
    );
    assert!(!text.contains("anthropic-access-fixture"), "{text}");
    assert!(!text.contains("openrouter-key-fixture"), "{text}");
    let mut list = fixture.command(env!("CARGO_BIN_EXE_ck-auth"));
    list.arg("list");
    fixture.global(&mut list);
    let listed = list.output().unwrap();
    assert!(listed.status.success(), "{}", combined(&listed));
    let listing = String::from_utf8_lossy(&listed.stdout);
    assert!(listing.contains("oauth:anthropic"), "{listing}");
    assert!(!listing.contains("apikey:openrouter"), "{listing}");
}

#[test]
fn declared_commit_seam_continues_after_a_refused_row_without_leaking_material() {
    let fixture = Fixture::new("commit-seam");
    fixture.bootstrap();
    let prompts = fixture.write_script(
        "prompts.json",
        r#"[
          {"pick":["oauth:anthropic","apikey:openrouter"]},
          {"id":"oauth:anthropic"},
          {"id":"apikey:openrouter"},
          {"confirm":true}
        ]"#,
    );
    let commits = fixture.write_script("commits.json", r#"[{"stored":true},{"refused":true}]"#);
    let mut command = fixture.command(env!("CARGO_BIN_EXE_ck-auth"));
    command.arg("import");
    fixture.global(&mut command);
    let output = command
        .env(PROMPT_ENV, prompts)
        .env(COMMIT_ENV, commits)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = combined(&output);
    assert!(text.contains("oauth:anthropic: stored"), "{text}");
    assert!(text.contains("apikey:openrouter: refused"), "{text}");
    assert!(!text.contains("anthropic-access-fixture"), "{text}");
    assert!(!text.contains("openrouter-key-fixture"), "{text}");

    let mut list = fixture.command(env!("CARGO_BIN_EXE_ck-auth"));
    list.arg("list");
    fixture.global(&mut list);
    let listed = list.output().unwrap();
    let listing = String::from_utf8_lossy(&listed.stdout);
    assert!(listing.contains("oauth:anthropic"), "{listing}");
    assert!(!listing.contains("apikey:openrouter"), "{listing}");
}

#[test]
fn shipped_binary_probe_requires_the_gate_export_and_distinguishes_the_seam_binary() {
    let shipped = std::env::var_os(SHIPPED_ENV).unwrap_or_else(|| {
        panic!("{SHIPPED_ENV} must name the default-feature binary built by scripts/gate.sh")
    });
    let fixture = Fixture::new("shipped");
    fixture.bootstrap();
    let marker = fixture.path("consumed-marker");
    let script = fixture.write_script(
        "probe.json",
        &format!(r#"[{{"pick":["{}"]}}]"#, marker.to_string_lossy()),
    );

    let run = |binary: &Path| {
        let mut command = fixture.command(binary);
        command.arg("import");
        fixture.global(&mut command);
        command
            .env(PROMPT_ENV, &script)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    };
    let shipped_bytes = std::fs::read(&shipped).expect("read shipped ck-auth binary");
    let contains = |needle: &str| {
        shipped_bytes
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
    };
    assert!(
        !contains(PROMPT_ENV),
        "the prompt-script seam name is present in the default-feature binary"
    );
    assert!(
        !contains(COMMIT_ENV),
        "the commit-script seam name is present in the default-feature binary"
    );
    assert!(
        contains("unlock-keychain"),
        "release-binary string scan missed its positive control"
    );

    let production = run(Path::new(&shipped));
    assert!(!production.status.success());
    assert!(combined(&production).contains("use the flag form"));
    assert!(!marker.exists());

    let seam = run(Path::new(env!("CARGO_BIN_EXE_ck-auth")));
    assert!(
        !combined(&seam).contains("use the flag form"),
        "negative control did not distinguish seam-enabled binary"
    );
}

#[test]
fn first_use_without_a_store_is_empty_inventory_but_broken_preflight_never_prompts() {
    let fixture = Fixture::new("first-use");
    fixture.bootstrap();
    std::fs::remove_file(fixture.data_dir.join("store.db")).unwrap();
    let script = fixture.write_script(
        "first-use.json",
        r#"[
          {"pick":["oauth:anthropic"]},
          {"id":"oauth:anthropic"},
          {"confirm":true}
        ]"#,
    );
    let output = fixture.picker(&script);
    assert!(
        output.status.success(),
        "first use failed: {}",
        combined(&output)
    );
    assert!(combined(&output).contains("oauth:anthropic: create"));
    assert!(fixture.data_dir.join("store.db").is_file());

    let broken = Fixture::new("broken-key");
    broken.bootstrap();
    std::fs::remove_file(&broken.key_path).unwrap();
    let marker = broken.path("marker");
    let impossible = broken.write_script(
        "must-not-open.json",
        &format!(r#"[{{"pick":["{}"]}}]"#, marker.display()),
    );
    let output = broken.picker(&impossible);
    assert!(!output.status.success());
    assert!(
        !combined(&output).contains(marker.to_str().unwrap()),
        "the prompt seam was invoked after key resolution failed"
    );
}

#[test]
fn flag_shaped_imports_never_open_the_picker_and_keep_validation_errors() {
    let fixture = Fixture::new("flag-drift");
    let marker = fixture.path("marker");
    let script = fixture.write_script(
        "must-not-open.json",
        &format!(r#"[{{"pick":["{}"]}}]"#, marker.display()),
    );
    for tail in [
        vec!["import", "--replace"],
        vec!["import", "--adapter", "x"],
        vec!["import", "--account-id", "y"],
        vec!["import", "--bogus"],
        vec!["import", "--store", "/tmp/nope"],
    ] {
        let mut command = fixture.command(env!("CARGO_BIN_EXE_ck-auth"));
        command
            .args(tail)
            .env(PROMPT_ENV, &script)
            .stdin(Stdio::null());
        let output = command.output().unwrap();
        assert!(!output.status.success(), "flag form unexpectedly succeeded");
        assert!(
            !combined(&output).contains(marker.to_str().unwrap()),
            "a flag-shaped invocation opened the picker"
        );
    }
}

#[cfg(unix)]
fn run_terminal_picker(fixture: &Fixture, input: &[u8]) -> (std::process::ExitStatus, String) {
    run_in_terminal(fixture, &["import"], input, None)
}

/// Run `ck auth <args>` on the slave side of a fresh PTY, feed `input` through the master,
/// and return the exit status with everything the terminal displayed. With `wait_for`, no
/// input is sent until that text has been displayed, as a person would wait for a prompt:
/// bytes typed before a prompt turns echo off are echoed by the terminal itself.
#[cfg(unix)]
fn run_in_terminal(
    fixture: &Fixture,
    args: &[&str],
    input: &[u8],
    wait_for: Option<&str>,
) -> (std::process::ExitStatus, String) {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::thread;
    use std::time::{Duration, Instant};

    // Keep diagnostic bytes static: pre_exec must not allocate or format errors.
    let failure = |call: &[u8]| {
        let error = io::Error::last_os_error();
        // SAFETY: stderr is the open slave and call is valid for its stated length.
        let written = unsafe { libc::write(libc::STDERR_FILENO, call.as_ptr().cast(), call.len()) };
        if written == -1 {
            return io::Error::last_os_error();
        }
        error
    };
    let (mut master_fd, mut slave_fd) = (-1, -1);
    // SAFETY: both output pointers are valid; null optional arguments request defaults.
    let opened = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(opened, 0, "openpty failed: {}", io::Error::last_os_error());
    // SAFETY: successful openpty returned two distinct owned descriptors.
    let (mut master, slave) =
        unsafe { (File::from_raw_fd(master_fd), File::from_raw_fd(slave_fd)) };
    for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
        // SAFETY: fd is an open descriptor owned by a live File.
        let result = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        assert_ne!(
            result,
            -1,
            "fcntl(F_SETFD) failed: {}",
            io::Error::last_os_error()
        );
    }
    // SAFETY: master is open; openpty supplies a blocking descriptor with no other status flags.
    let result = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    assert_ne!(
        result,
        -1,
        "fcntl(F_SETFL) failed: {}",
        io::Error::last_os_error()
    );

    let mut command = fixture.command(env!("CARGO_BIN_EXE_ck-auth"));
    command.args(args);
    fixture.global(&mut command);
    command
        .env_remove(PROMPT_ENV)
        .stdin(slave.try_clone().expect("clone PTY stdin"))
        .stdout(slave.try_clone().expect("clone PTY stdout"))
        .stderr(slave);
    // SAFETY: after fork this closure uses only async-signal-safe setsid/ioctl/write and
    // nonallocating error bookkeeping. Stdin has already been attached to the slave.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(failure(b"setsid failed"));
            }
            // Claim the slave as this session's controlling terminal, preserving real
            // terminal job control and terminal-generated signals such as SIGINT.
            // NO TEST DEFENDS THIS CLAIM: the picker's is_terminal() predicate uses
            // isatty(fd), which observes a tty descriptor, not a controlling terminal.
            // Removing TIOCSCTTY costs no test coverage today (all eight still pass),
            // but changes behavior once the widget depends on terminal-generated signals.
            // Keep the claim; if that dependency appears, add a signal-driven test.
            // The discriminating control for this helper is withholding PTY input bytes:
            // real_terminal_adapter_exercises_submit_controls_drop_and_attempt_bound
            // fails by name, with the other seven tests passing, and exercises the
            // eight-second SIGKILL deadline. That proves PTY IO, not this ioctl.
            if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(failure(b"ioctl(TIOCSCTTY) failed"));
            }
            Ok(())
        });
    }
    let spawned = command.spawn();
    // Command retains its Stdio handles after spawn; release every parent slave copy.
    drop(command);
    let mut child = spawned.unwrap_or_else(|error| {
        let mut diagnostic = String::new();
        let _ = master.read_to_string(&mut diagnostic);
        if diagnostic.is_empty() {
            panic!("spawn picker / write(pre_exec diagnostic) failed: {error}");
        }
        panic!("{diagnostic}: {error}");
    });

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut bytes = Vec::new();
    let mut remaining = input;
    let mut status = None;
    loop {
        let mut buffer = [0; 4096];
        let eof = match master.read(&mut buffer) {
            Ok(0) => true,
            Ok(n) => {
                bytes.extend_from_slice(&buffer[..n]);
                false
            }
            // Linux reports EIO when the last slave closes; macOS reports EOF.
            Err(error) if error.raw_os_error() == Some(libc::EIO) => true,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                false
            }
            Err(error) => panic!("read PTY master failed: {error}"),
        };
        if status.is_none() {
            status = child.try_wait().expect("poll picker");
        }
        if status.is_some() {
            if eof {
                break;
            }
        } else if Instant::now() >= deadline {
            // SAFETY: the child has not been reaped, so its pid cannot have been reused.
            let killed = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGKILL) };
            assert_eq!(
                killed,
                0,
                "kill(SIGKILL) failed: {}",
                io::Error::last_os_error()
            );
            status = Some(child.wait().expect("reap killed picker"));
        } else if !remaining.is_empty()
            && wait_for.is_none_or(|prompt| String::from_utf8_lossy(&bytes).contains(prompt))
        {
            match master.write(remaining) {
                Ok(n) => remaining = &remaining[n..],
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => panic!("write PTY master failed: {error}"),
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    let status = child.wait().expect("reap picker");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(unix)]
#[test]
fn real_terminal_adapter_exercises_submit_controls_drop_and_attempt_bound() {
    let all = Fixture::new("pty-all");
    all.bootstrap();
    let (status, screen) = run_terminal_picker(&all, b" \r\r\ry\r");
    assert!(status.success(), "pty [all] failed:\n{screen}");
    assert!(
        screen.contains("[all]"),
        "pseudo-row was not rendered:\n{screen}"
    );
    assert!(
        screen.contains("[none]"),
        "pseudo-row was not rendered:\n{screen}"
    );
    assert!(screen.contains("oauth:anthropic: stored"), "{screen}");
    assert!(screen.contains("apikey:openrouter: stored"), "{screen}");
    assert!(!screen.contains("anthropic-access-fixture"), "{screen}");
    assert!(!screen.contains("openrouter-key-fixture"), "{screen}");

    let none = Fixture::new("pty-none");
    none.bootstrap();
    let (status, screen) = run_terminal_picker(&none, b"\x1b[B \r");
    assert!(status.success(), "pty [none] failed:\n{screen}");
    assert!(!screen.contains("Import summary"), "{screen}");

    let both = Fixture::new("pty-both");
    both.bootstrap();
    let (status, screen) = run_terminal_picker(&both, b" \x1b[B \r\x1b");
    assert!(status.success(), "pty both-checked retry failed:\n{screen}");
    assert!(screen.contains("cannot both be checked"), "{screen}");

    let dropped = Fixture::new("pty-drop");
    dropped.bootstrap();
    let (status, screen) = run_terminal_picker(&dropped, b"\x1b[B\x1b[B \x1b[B \x1b[B \r");
    assert!(
        !status.success(),
        "non-importable-only submit succeeded:\n{screen}"
    );
    assert!(screen.contains("not importable"), "{screen}");

    let exhausted = Fixture::new("pty-bound");
    exhausted.bootstrap();
    let (status, screen) = run_terminal_picker(
        &exhausted,
        b"\x1b[B\x1b[B\x1b[B\x1b[B \roauth:google\roauth:google\roauth:google\r",
    );
    assert!(
        !status.success(),
        "fourth id-prompt open was allowed:\n{screen}"
    );
    assert!(screen.contains("id prompt exhausted"), "{screen}");
}

/// A secret typed at the `ck auth secret put` prompt must not appear on the terminal: the
/// help page promises nothing is echoed, and an echoed key lands in scrollback and in any
/// captured transcript.
#[cfg(unix)]
#[test]
fn secret_put_reads_a_typed_key_without_echoing_it() {
    const TYPED: &str = "typed-key-canary-7f3a";
    let fixture = Fixture::new("pty-secret-put");
    fixture.bootstrap();
    let (status, screen) = run_in_terminal(
        &fixture,
        &[
            "secret", "put", "pty-key", "--kind", "api-key", "--host", "x.test",
        ],
        format!("{TYPED}\r").as_bytes(),
        Some("API key"),
    );
    assert!(status.success(), "secret put under a PTY failed:\n{screen}");
    assert!(
        screen.contains("API key"),
        "the prompt was not shown:\n{screen}"
    );
    assert!(screen.contains("stored secret pty-key"), "{screen}");
    assert!(
        !screen.contains(TYPED),
        "the typed key was echoed to the terminal:\n{screen}"
    );
}
