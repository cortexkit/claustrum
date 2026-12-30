#![deny(unsafe_code)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[cfg(unix)]
#[allow(unsafe_code)] // Reuse the existing PTY driver; the restore tests add no unsafe code.
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // Wraps Linux PTY and termios calls in safe helpers for the terminal confirm test.
mod terminal_pty {
    use std::fs::File;
    use std::io::{self, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    pub(super) struct Pty {
        // Held open until the CLI and stand-in daemon have finished.
        _master: File,
        slave: File,
    }

    impl Pty {
        pub(super) fn fd(&self) -> libc::c_int {
            self.slave.as_raw_fd()
        }
    }

    pub(super) fn open_pty() -> Pty {
        let (mut master_fd, mut slave_fd) = (-1, -1);
        // SAFETY: output pointers are valid; null termios/winsize keep defaults.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "openpty: {}",
            io::Error::last_os_error()
        );
        for fd in [master_fd, slave_fd] {
            // SAFETY: both are live openpty descriptors owned by this test.
            assert_ne!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                -1
            );
        }
        // SAFETY: openpty returned two distinct owned descriptors.
        Pty {
            _master: unsafe { File::from_raw_fd(master_fd) },
            slave: unsafe { File::from_raw_fd(slave_fd) },
        }
    }

    pub(super) fn echo_is_on(fd: libc::c_int) -> bool {
        let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: fd is an open PTY slave; termios points to writable storage.
        assert_eq!(
            unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) },
            0,
            "tcgetattr"
        );
        // SAFETY: tcgetattr returned 0 and initialized termios.
        unsafe { termios.assume_init() }.c_lflag & libc::ECHO != 0
    }

    pub(super) fn set_echo(fd: libc::c_int, on: bool) {
        let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: fd is an open PTY slave; termios points to writable storage.
        assert_eq!(
            unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) },
            0,
            "tcgetattr"
        );
        // SAFETY: tcgetattr returned 0 and initialized termios.
        let mut current = unsafe { termios.assume_init() };
        if on {
            current.c_lflag |= libc::ECHO;
        } else {
            current.c_lflag &= !libc::ECHO;
        }
        // SAFETY: current came from tcgetattr on this open PTY slave.
        assert_eq!(
            unsafe { libc::tcsetattr(fd, libc::TCSANOW, &current) },
            0,
            "tcsetattr"
        );
        assert_eq!(echo_is_on(fd), on, "PTY echo flag did not update");
    }

    pub(super) fn poll_readable<F: AsRawFd + ?Sized>(
        file: &F,
        timeout: Duration,
    ) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        loop {
            // SAFETY: pfd points to one initialized pollfd for the call duration.
            let ready = unsafe { libc::poll(&mut pfd, 1, ms) };
            if ready >= 0 {
                return Ok(ready > 0);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub(super) fn kill_pid(pid: u32) {
        // SAFETY: sends SIGKILL to a child pid that has not been reaped yet.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }

    /// Spawn `command` with its controlling terminal on `tty_fd` and
    /// `terminal_confirm`'s `AGENT_ENV` set to the spawned process's own pid.
    pub(super) fn spawn_on_pty(
        command: &Command,
        tty_fd: libc::c_int,
        passkey_stdin: &str,
    ) -> Child {
        let mut shell = Command::new("/bin/sh");
        let script = format!(
            "export {}=$$; exec \"$@\"",
            subc_client_rs::terminal_confirm::AGENT_ENV
        );
        shell
            .arg("-c")
            .arg(script)
            .arg("ck-auth-terminal-confirm")
            .arg(command.get_program())
            .args(command.get_args());
        for (name, value) in command.get_envs() {
            if let Some(value) = value {
                shell.env(name, value);
            } else {
                shell.env_remove(name);
            }
        }
        if let Some(dir) = command.get_current_dir() {
            shell.current_dir(dir);
        }
        shell
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: after fork only setsid and TIOCSCTTY on an open PTY slave run.
        unsafe {
            shell.pre_exec(move || {
                if libc::setsid() == -1 || libc::ioctl(tty_fd, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = shell.spawn().expect("spawn ck-auth on a terminal");
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(format!("{passkey_stdin}\n").as_bytes())
            .unwrap();
        drop(stdin);
        child
    }
}

mod success {
    #![forbid(unsafe_code)]

    #[cfg(unix)]
    use super::terminal_cli;
    use super::{common, isolated_cli};
    use std::collections::BTreeSet;
    use std::fs;
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    #[cfg(unix)]
    use std::process::Output;
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use common::route_daemon::{spawn_route_server, TestDaemon};
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use cortexkit_test_support::{ckdev_binary, dev_command};
    use credentials_core::{
        contract::{MODULE_ID, STORAGE_NAMESPACE},
        recovery::{self, derive_engram_key, RecoveryChange, RecoveryChangeActor, RecoveryKey},
        resolver::{self, KeySlot, KeySource},
        secret::Secret,
        store::{
            fleet_guard_state::{GuardBook, StandingHold},
            EncryptedStore,
        },
        MasterKey,
    };
    use serde_json::{json, Value};
    use subc_os::create_private_directory_exclusive;
    use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, RouteTarget};
    use subc_transport::{read_frame, write_frame};

    const BACKUP_SAMPLES: &str =
        include_str!("fixtures/engram-recover-vault-key-v1/engram-backup-app-v5/replies.json");
    const RECOVERY_SAMPLES: &str = include_str!(
        "fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/samples.json"
    );
    const RESTORE_SAMPLES: &str = include_str!(
        "fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/restore-run.json"
    );
    const COMPUTER: &str = "00000000000000000000000000000001";
    const CURSOR: &str = "<opaque-cursor>";
    const NEWEST: u64 = 2;
    const ENTRIES: [&str; 2] = ["claustrum/store", "claustrum/recovery"];
    const ROUTE: (u16, u32) = (7, 3);

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Reply {
        Recover,
        Computers,
        FirstPage,
        LastPage,
        Browse,
        Preview,
        Restore,
    }

    struct Samples {
        backup: Value,
        recovery: Value,
        restore: Value,
    }

    impl Samples {
        fn load() -> Self {
            let parse = |text| serde_json::from_str::<Value>(text).expect("frozen sample JSON");
            Self {
                backup: parse(BACKUP_SAMPLES),
                recovery: parse(RECOVERY_SAMPLES),
                restore: parse(RESTORE_SAMPLES),
            }
        }

        fn frozen_reply(&self, reply: Reply) -> &Value {
            let sample = match reply {
                Reply::Recover => &self.recovery["samples"]["success"],
                Reply::Computers => &self.backup["samples"]["computers-with-names"],
                Reply::FirstPage | Reply::LastPage => {
                    &self.backup["samples"]["restore-points-with-deletion-status"]
                }
                Reply::Browse => &self.backup["samples"]["browse-entries"],
                Reply::Preview => &self.restore["samples"]["dry-run"],
                Reply::Restore => &self.restore["samples"]["success"],
            };
            assert_eq!(sample["frame"], "response");
            &sample["reply"]
        }

        fn reply(&self, reply: Reply, wrap_name: &str) -> Value {
            let mut body = self.frozen_reply(reply).clone();
            match reply {
                Reply::Recover => {}
                Reply::Computers => {
                    // The sample's only computer with restore points must be a lost peer, not this computer.
                    body["result"]["items"][0]["thisComputer"] = json!(false);
                }
                Reply::FirstPage | Reply::LastPage => {
                    // Split the two kept generations so the newest can only be seen after paging.
                    let result = &mut body["result"];
                    let i = usize::from(reply == Reply::LastPage);
                    let mut point = result["items"][i].clone();
                    point["thisComputer"] = json!(false);
                    result["items"] = json!([point]);
                    if reply == Reply::FirstPage {
                        // The sample has one page; SCHEMAS.stage2.md:612-613 permits nextCursor for backup.list.
                        result["nextCursor"] = json!(CURSOR);
                    }
                }
                Reply::Browse => {
                    // The sample's config tree cannot recover a vault; use its row shape for both vault entries.
                    let mut row = body["result"]["items"][0].clone();
                    let rows = ENTRIES.map(|entry| {
                        row["entry"] = json!(entry);
                        row["restoreOptions"][0]["params"]["paths"][0] = json!(entry);
                        row["restoreOptions"][0]["params"]["generation"] = json!(NEWEST);
                        row.clone()
                    });
                    body["result"]["items"] = json!(rows);
                }
                Reply::Preview | Reply::Restore => {
                    // The sample's first generation and trust/data.bin plan are not the vault on page two.
                    let result = &mut body["result"];
                    result["generation"] = json!(NEWEST);
                    result["paths"] = json!(ENTRIES);
                    result["plan"][0]["path"] = json!("db");
                    result["plan"][1]["entry"] = json!(ENTRIES[1]);
                    result["plan"][1]["path"] = json!(wrap_name);
                    if reply == Reply::Restore {
                        result["restored"] = json!(ENTRIES);
                    }
                }
            }
            body
        }

        fn check_request_keys(&self, request: &Value, method: &str) {
            let frozen = match method {
                "engram.recover" => &self.recovery["samples"]["request-vault-key"]["request"],
                "restore.run" if request["params"]["dryRun"] == true => {
                    &self.restore["samples"]["dry-run"]["request"]
                }
                "restore.run" => &self.restore["samples"]["success"]["request"],
                _ => {
                    assert_eq!(keys(request), BTreeSet::from(["method", "params"]));
                    let fields: &[&str] = match method {
                        // SCHEMAS.stage2.md, "Restore points and computers" (lines 697-745).
                        "backup.computers" => &[],
                        "backup.list" if request["params"].get("cursor").is_some() => {
                            &["computer", "limit", "cursor"]
                        }
                        "backup.list" => &["computer", "limit"],
                        "backup.browse" => &["computer", "generation"],
                        _ => panic!("unknown Engram method"),
                    };
                    assert_eq!(keys(&request["params"]), fields.iter().copied().collect());
                    return;
                }
            };
            assert_eq!(keys(request), keys(frozen));
            assert_eq!(keys(&request["params"]), keys(&frozen["params"]));
        }
    }

    fn keys(value: &Value) -> BTreeSet<&str> {
        value
            .as_object()
            .expect("expected a JSON object")
            .keys()
            .map(String::as_str)
            .collect()
    }

    fn same_member_shape(actual: &Value, frozen: &Value) -> bool {
        match (actual, frozen) {
            (Value::Object(actual), Value::Object(frozen)) => {
                actual.len() == frozen.len()
                    && actual.iter().all(|(key, value)| {
                        frozen
                            .get(key)
                            .is_some_and(|sample| same_member_shape(value, sample))
                    })
            }
            (Value::Array(actual), Value::Array(frozen)) => {
                // Copies or subsets of sample rows are allowed, but every distinct row shape must remain.
                actual
                    .iter()
                    .all(|a| frozen.iter().any(|f| same_member_shape(a, f)))
                    && frozen
                        .iter()
                        .all(|f| actual.iter().any(|a| same_member_shape(a, f)))
            }
            (Value::Object(_) | Value::Array(_), _) | (_, Value::Object(_) | Value::Array(_)) => {
                false
            }
            _ => true,
        }
    }

    #[test]
    fn stand_in_replies_keep_the_frozen_member_shapes() {
        let samples = Samples::load();
        for kind in [
            Reply::Recover,
            Reply::Computers,
            Reply::FirstPage,
            Reply::LastPage,
            Reply::Browse,
            Reply::Preview,
            Reply::Restore,
        ] {
            let mut reply = samples.reply(kind, "master-key.fixture.wrapped");
            if kind == Reply::FirstPage {
                let result = reply["result"].as_object_mut().unwrap();
                assert_eq!(result.remove("nextCursor"), Some(json!(CURSOR)));
            }
            assert!(
                same_member_shape(&reply, samples.frozen_reply(kind)),
                "{kind:?}"
            );
        }
        assert_eq!(
            samples.reply(Reply::Recover, ""),
            *samples.frozen_reply(Reply::Recover)
        );
    }

    struct Snapshot {
        db: PathBuf,
        wrap: PathBuf,
    }

    impl Snapshot {
        fn wrap_name(&self) -> &str {
            self.wrap.file_name().unwrap().to_str().unwrap()
        }

        fn restore_into(&self, target: &Path) {
            let store = target.join("claustrum_store");
            let recovery = target.join("claustrum_recovery");
            for dir in [&store, &recovery] {
                create_private_directory_exclusive(dir).unwrap();
            }
            write_private(&store.join("db"), &fs::read(&self.db).unwrap());
            write_private(
                &recovery.join(self.wrap_name()),
                &fs::read(&self.wrap).unwrap(),
            );
        }
    }

    type RecordedBodies = Arc<Mutex<Vec<Secret<Vec<u8>>>>>;

    type ReplyHook = Box<dyn FnMut(&Value, &mut Value) + Send>;

    fn stand_in(
        root: &Path,
        data_dir: PathBuf,
        snapshot: Snapshot,
        consumed_file: Option<PathBuf>,
    ) -> (TestDaemon, RecordedBodies) {
        stand_in_hooked(root, data_dir, snapshot, consumed_file, None)
    }

    fn stand_in_hooked(
        root: &Path,
        data_dir: PathBuf,
        snapshot: Snapshot,
        mut consumed_file: Option<PathBuf>,
        before_reply: Option<ReplyHook>,
    ) -> (TestDaemon, RecordedBodies) {
        let mut before_reply = before_reply;
        let bodies: RecordedBodies = Arc::default();
        let seen = bodies.clone();
        let daemon = spawn_route_server(root, move |mut stream| async move {
            let samples = Samples::load();
            let mut route_open = false;
            while let Some(frame) = read_frame(&mut stream).await.expect("read stand-in frame") {
                assert_eq!(frame.header.ty, FrameType::Request);
                seen.lock().unwrap().push(Secret::new(frame.body.to_vec()));
                let body: Value =
                    serde_json::from_slice(&frame.body).expect("stand-in request JSON");
                let (ty, mut reply) = if frame.header.channel == 0 {
                    assert_eq!(frame.header.epoch, 0);
                    if body.get("method").is_some() {
                        (FrameType::Error, json!({"code": "expected_route_channel"}))
                    } else {
                        let reply = match body["op"].as_str() {
                            Some("catalog.list") => json!({"modules": [
                                {"module_id": "engram", "state": "running"}
                            ]}),
                            Some("route.open") => {
                                assert!(!route_open, "Engram route opened twice");
                                assert_eq!(
                                    body["target"],
                                    json!(RouteTarget::ManagementSurface {
                                        module_id: "engram".into(),
                                    })
                                );
                                assert_eq!(
                                    body["identity"],
                                    json!(BindIdentity::new("ck-auth", "recover"))
                                );
                                route_open = true;
                                json!({"route_channel": ROUTE.0, "route_epoch": ROUTE.1})
                            }
                            _ => panic!("unexpected control request"),
                        };
                        (FrameType::Response, reply)
                    }
                } else {
                    assert!(route_open, "Engram request before opening the route");
                    assert_eq!((frame.header.channel, frame.header.epoch), ROUTE);
                    let method = body["method"].as_str().expect("routed method");
                    samples.check_request_keys(&body, method);
                    let params = &body["params"];
                    let kind = match method {
                        "engram.recover" => {
                            // By now the CLI has read the input; any later attempt to open it must fail.
                            if let Some(path) = consumed_file.take() {
                                fs::remove_file(path)
                                    .expect("remove the consumed recovery input file");
                            }
                            Reply::Recover
                        }
                        "backup.computers" => Reply::Computers,
                        "backup.list" if params.get("cursor").is_none() => Reply::FirstPage,
                        "backup.list" => Reply::LastPage,
                        "backup.browse" => Reply::Browse,
                        "restore.run" if params["dryRun"] == true => Reply::Preview,
                        "restore.run" => {
                            let target = Path::new(params["targetRoot"].as_str().unwrap());
                            assert!(target.is_absolute());
                            assert_eq!(target.parent(), data_dir.parent());
                            assert!(!target.starts_with(&data_dir));
                            assert_private_dir(target);
                            assert!(fs::read_dir(target).unwrap().next().is_none());
                            snapshot.restore_into(target);
                            Reply::Restore
                        }
                        _ => panic!("unexpected routed method"),
                    };
                    (
                        FrameType::Response,
                        samples.reply(kind, snapshot.wrap_name()),
                    )
                };
                if let Some(hook) = before_reply.as_mut() {
                    if body.get("method").is_some() {
                        hook(&body, &mut reply);
                    }
                }
                let response = Frame::build(
                    ty,
                    Flags::new(false, Priority::Passive, false),
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    serde_json::to_vec(&reply).unwrap(),
                )
                .unwrap();
                write_frame(&mut stream, &response)
                    .await
                    .expect("write stand-in reply");
            }
        });
        (daemon, bodies)
    }

    fn assert_private_dir(path: &Path) {
        let meta = fs::symlink_metadata(path).expect("private directory exists");
        assert!(meta.is_dir());
        #[cfg(unix)]
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        #[cfg(windows)]
        subc_os::windows_acl::test_support::assert_owner_only(path, true, true);
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        cortexkit_lease::create_private_file(path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    fn snapshot(root: &Path, master: &MasterKey, key: &RecoveryKey) -> Snapshot {
        let data = root.join("source-vault");
        create_private_directory_exclusive(&data).unwrap();
        let db = data.join("store.db");
        let sqlite = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db.to_str().unwrap().into(),
            },
        })
        .unwrap();
        EncryptedStore::migrate_with_key(&sqlite, master).unwrap();
        let store =
            EncryptedStore::open(sqlite, MasterKey::from_bytes(*master.as_bytes())).unwrap();
        store
            .stage_recovery_key(RecoveryChange::Created, key)
            .unwrap();
        store.publish_recovery_wrap(&data, key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        drop(store);
        let wrap = data
            .join("recovery")
            .join(format!("master-key.{}.wrapped", master.key_id().to_hex()));
        Snapshot { db, wrap }
    }

    fn cli(home: &Path) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        isolated_cli::isolate_in(&mut command, home);
        command
    }

    #[cfg(unix)]
    fn terminal_input(command: Command, root: &Path, prompt: &str, answer: &[u8]) -> Output {
        // Keep stdin and stderr on the existing PTY, but collect stdout without terminal line endings.
        let stdout = root.join("cli-stdout");
        write_private(&stdout, b"");
        let mut shell = Command::new("/bin/sh");
        shell
            .arg("-c")
            .arg("out=$1; shift; exec \"$@\" >\"$out\"")
            .arg("ck-auth-test")
            .arg(&stdout)
            .arg(command.get_program())
            .args(command.get_args());
        for (name, value) in command.get_envs() {
            if let Some(value) = value {
                shell.env(name, value);
            } else {
                shell.env_remove(name);
            }
        }
        if let Some(dir) = command.get_current_dir() {
            shell.current_dir(dir);
        }
        let (status, screen) = terminal_cli::run(shell, &[(prompt, answer, true)]);
        assert_eq!(
            screen.matches(prompt).count(),
            1,
            "CLI must ask for the recovery input once"
        );
        Output {
            status,
            stdout: fs::read(stdout).unwrap(),
            stderr: screen.into_bytes(),
        }
    }

    const SUB: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const ACCOUNT_ID: &str = "01563e3ab5d3d6764c61efb99302bd5b";

    fn account_file(path: &Path) -> Secret<String> {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"sub": SUB})).unwrap());
        let jwt = Secret::new(format!("e30.{payload}.AA"));
        write_private(path, format!("{}\n", jwt.expose()).as_bytes());
        jwt
    }

    fn check_requests(bodies: &RecordedBodies, jwt: &Secret<String>, key: &RecoveryKey) -> PathBuf {
        let bodies: Vec<Value> = bodies
            .lock()
            .unwrap()
            .iter()
            .map(|raw| serde_json::from_slice(raw.expose()).unwrap())
            .collect();
        let routed: Vec<_> = bodies
            .iter()
            .filter(|body| body.get("method").is_some())
            .collect();
        let methods: Vec<_> = routed
            .iter()
            .map(|body| body["method"].as_str().unwrap())
            .collect();
        assert_eq!(
            methods,
            [
                "engram.recover",
                "backup.computers",
                "backup.list",
                "backup.list",
                "backup.browse",
                "restore.run",
                "restore.run",
            ]
        );
        let recover = &routed[0]["params"];
        assert!(
            recover["accountId"] == ACCOUNT_ID,
            "account id must decode the JWT subject"
        );
        assert!(
            recover["accountJwt"] == *jwt.expose(),
            "CLI must send the account file JWT without its newline"
        );
        let derived = Secret::new(URL_SAFE_NO_PAD.encode(derive_engram_key(key).expose()));
        assert!(
            recover["derivedKey"] == *derived.expose(),
            "Engram must receive the key derived from this input"
        );

        assert_eq!(routed[1]["params"], json!({}));
        assert_eq!(
            routed[2]["params"],
            json!({"computer": COMPUTER, "limit": 100})
        );
        assert_eq!(
            routed[3]["params"],
            json!({"computer": COMPUTER, "limit": 100, "cursor": CURSOR})
        );
        assert_eq!(
            routed[4]["params"],
            json!({"computer": COMPUTER, "generation": NEWEST})
        );
        let mut preview = routed[5]["params"].as_object().unwrap().clone();
        let real = &routed[6]["params"];
        assert_eq!(preview.remove("dryRun"), Some(json!(true)));
        assert_eq!(&Value::Object(preview), real);
        assert_eq!(real["device"], COMPUTER);
        assert_eq!(real["generation"], NEWEST);
        assert_eq!(real["paths"], json!(ENTRIES));
        assert_eq!(real["privateTarget"], true);
        PathBuf::from(real["targetRoot"].as_str().unwrap())
    }

    enum Input {
        #[cfg(unix)]
        Words,
        #[cfg(unix)]
        PasswordFile,
        PasskeyFile,
    }

    fn recover(input: Input, already_recovered: bool) {
        restore(input, already_recovered, false);
    }

    fn restore(input: Input, already_recovered: bool, test_fleet_state: bool) {
        let temp = common::tmp_root("backup-restore");
        let root = temp.canonicalize().unwrap().join("private");
        create_private_directory_exclusive(&root).unwrap();
        let home = root.join("home");
        let data_dir = home.join("share/cortexkit/claustrum");
        let key_path = root.join("restored-master.key");
        let key_source = KeySource::OperatorPath {
            path: key_path.clone(),
        };
        let master = MasterKey::generate().unwrap();
        let key = RecoveryKey::new([42; 32]);
        let snapshot = snapshot(&root, &master, &key);
        let old_question = test_fleet_state.then(|| seed_backup_fleet(&snapshot.db, &master));
        let wrap_name = snapshot.wrap_name().to_owned();
        let jwt_path = root.join("account.jwt");
        let jwt = account_file(&jwt_path);
        let input_file = root.join("recovery-input");
        let words = recovery::encode_words(&key);
        let password = Secret::new("throwaway recovery file password".to_owned());
        let passkey_secret = recovery::PrfOutput::new([31; 32]);
        let passkey_stdin = Secret::new(URL_SAFE_NO_PAD.encode(passkey_secret.expose()));
        let removal = match input {
            #[cfg(unix)]
            Input::Words => None,
            #[cfg(unix)]
            Input::PasswordFile => {
                let file = recovery::seal_export_file(&key, &password).unwrap();
                write_private(&input_file, &file);
                Some(input_file.clone())
            }
            Input::PasskeyFile => {
                let file = recovery::seal_passkey_file(
                    &key,
                    b"test credential",
                    &[7; 32],
                    &passkey_secret,
                )
                .unwrap();
                write_private(&input_file, &file);
                Some(input_file.clone())
            }
        };

        if already_recovered {
            key_source
                .backend()
                .store_slot(&data_dir, KeySlot::Current, &master)
                .unwrap();
        } else {
            assert!(!key_path.exists());
        }
        assert!(
            !data_dir.exists(),
            "even an already recovered key must start without a vault"
        );

        let (daemon, bodies) = stand_in(&root, data_dir.clone(), snapshot, removal);
        let mut command = cli(&home);
        command
            .arg("--subc")
            .arg(&daemon.connection)
            .arg("--key-path")
            .arg(&key_path)
            .args(["recover", "--from-backup", "--account-file"])
            .arg(&jwt_path);
        let output = match input {
            #[cfg(unix)]
            Input::Words => {
                let line = Secret::new(format!("{}\n", words.expose()));
                terminal_input(
                    command,
                    &root,
                    "Recovery words (hidden): ",
                    line.expose().as_bytes(),
                )
            }
            #[cfg(unix)]
            Input::PasswordFile => {
                command.arg("--recovery-file").arg(&input_file);
                let line = Secret::new(format!("{}\n", password.expose()));
                terminal_input(
                    command,
                    &root,
                    "Recovery file password (hidden): ",
                    line.expose().as_bytes(),
                )
            }
            Input::PasskeyFile => {
                let line = Secret::new(format!("{}\n", passkey_stdin.expose()));
                let mut child = command
                    .arg("--recovery-file")
                    .arg(&input_file)
                    .arg("--passkey-secret-stdin")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                // Drop the only writer after one line so a second read sees EOF, not another secret.
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(line.expose().as_bytes())
                    .unwrap();
                child.wait_with_output().unwrap()
            }
        };
        drop(daemon);

        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        let derived = Secret::new(URL_SAFE_NO_PAD.encode(derive_engram_key(&key).expose()));
        for secret in [
            words.expose(),
            password.expose(),
            passkey_stdin.expose(),
            jwt.expose(),
            derived.expose(),
        ] {
            assert!(
                !stdout.contains(secret) && !stderr.contains(secret),
                "CLI exposed a recovery secret"
            );
        }
        assert_eq!(
            output.status.code(),
            Some(0),
            "ck auth recover --from-backup"
        );
        let verb = if already_recovered {
            "already_recovered"
        } else {
            "recovered"
        };
        assert!(
            stdout == format!("{verb} {}\n", master.key_id().to_hex()),
            "unexpected recovery stdout"
        );
        assert_eq!(
            stderr.lines().last(),
            Some("next: ck module start claustrum")
        );
        assert!(!input_file.exists());
        let target = check_requests(&bodies, &jwt, &key);
        assert_eq!(
            fs::symlink_metadata(target).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );

        assert_private_dir(&data_dir);
        assert_private_dir(&data_dir.join("recovery"));
        assert!(data_dir.join("recovery").join(wrap_name).is_file());
        let db = fs::symlink_metadata(data_dir.join("store.db")).unwrap();
        assert!(db.is_file());
        #[cfg(unix)]
        assert_eq!(db.permissions().mode() & 0o777, 0o600);
        #[cfg(windows)]
        subc_os::windows_acl::test_support::assert_owner_only(
            &data_dir.join("store.db"),
            false,
            true,
        );
        let installed = key_source
            .backend()
            .load_slot(&data_dir, KeySlot::Current)
            .unwrap()
            .unwrap();
        assert_eq!(installed.key_id(), master.key_id());
        assert!(
            installed.as_bytes() == master.as_bytes(),
            "the matching master key was not installed"
        );
        assert_eq!(
            resolver::read_key_source(&data_dir).unwrap(),
            Some(key_source)
        );

        // No daemon connection, key override or explicit data dir: status must open the restored vault offline.
        let status = cli(&home).arg("status").output().unwrap();
        assert_eq!(status.status.code(), Some(0), "offline ck auth status");
        let status = String::from_utf8(status.stdout).unwrap();
        assert!(status.lines().any(|line| line.starts_with("vault: ")));
        assert!(status
            .lines()
            .any(|line| line == format!("recovery key id {}", recovery::recovery_key_id(&key))));
        if let Some(old_question) = old_question {
            assert_recovered_fleet(&data_dir.join("store.db"), &master, &old_question);
        }
    }

    const FLEET: &str = "00000000000000000000000000000002";
    const HELD: &str = "backup-hold";

    fn fleet_store(path: &Path, master: &MasterKey) -> EncryptedStore {
        let sqlite = cortexkit_store::open_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().unwrap().into(),
            },
        })
        .unwrap();
        EncryptedStore::open(sqlite, MasterKey::from_bytes(*master.as_bytes())).unwrap()
    }

    fn fleet_book(store: &EncryptedStore, hold: Option<&str>) {
        let book = GuardBook::decode(
            &json!({"box_id":COMPUTER,"fleet_id":FLEET,"hold":hold,"membership":"M",
                "devices":[],"computers":[]}),
            COMPUTER,
        )
        .unwrap();
        store
            .submit_fleet_guard_book(&book, || store.retry_fleet_guard_mark())
            .unwrap();
        store
            .fleet_guard_rechecked(store.fleet_guard_book_epoch().unwrap())
            .unwrap();
    }

    fn shared_allowed(path: &Path, store: &EncryptedStore) -> bool {
        let mut conn = rusqlite::Connection::open(path).unwrap();
        let tx = conn.transaction().unwrap();
        store.shared_fleet_allowed_in(&tx, FLEET).unwrap()
    }

    fn seed_backup_fleet(path: &Path, master: &MasterKey) -> String {
        let store = fleet_store(path, master);
        store.fleet_name_current(FLEET).unwrap();
        store.start_fleet_guard().unwrap();
        fleet_book(&store, None);
        let old = store.fleet_guard_catch_up_request().unwrap().unwrap();
        store
            .record_fleet_caught_up(Some(FLEET), 1, Some(&old))
            .unwrap();
        assert!(shared_allowed(path, &store));
        fleet_book(&store, Some(HELD));

        // Model a return that the vault has already verified and retained. The command
        // must preserve the stored bytes; signature verification isn't part of restore.
        rusqlite::Connection::open(path)
            .unwrap()
            .execute(
                "INSERT INTO fleet_retained_signed_returns (fleet_id, record_id, record_digest, container_hash, container)
                 VALUES (?1, 'kept', 'digest', 'hash', X'0102')",
                [FLEET],
            )
            .unwrap();
        old
    }

    fn assert_recovered_fleet(path: &Path, master: &MasterKey, old_question: &str) {
        let conn = rusqlite::Connection::open(path).unwrap();
        assert_eq!(
            StandingHold::read(&conn).unwrap(),
            Some(StandingHold {
                id: HELD.into(),
                fleet: Some(FLEET.into())
            }),
        );
        assert_eq!(
            conn.query_row(
                "SELECT container FROM fleet_retained_signed_returns WHERE record_id = 'kept'",
                [],
                |row| row.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
            vec![1, 2],
        );
        assert_eq!(
            conn.query_row(
                "SELECT invalidation_cause FROM fleet_paused_fleets WHERE fleet_id = ?1",
                [FLEET],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "recovery",
        );
        drop(conn);

        let store = fleet_store(path, master);
        store.start_fleet_guard().unwrap();
        fleet_book(&store, Some(HELD));
        assert!(!shared_allowed(path, &store));
        assert_eq!(store.fleet_guard_catch_up_request().unwrap(), None);

        fleet_book(&store, None);
        let retired = store.fleet_guard_catch_up_request().unwrap().unwrap();
        assert_ne!(retired, old_question);
        store
            .record_fleet_caught_up(Some(FLEET), 2, Some(old_question))
            .unwrap();
        assert!(!shared_allowed(path, &store));
        let fresh = store.fleet_guard_catch_up_request().unwrap().unwrap();
        assert_ne!(fresh, retired);
        store
            .record_fleet_caught_up(Some(FLEET), 3, Some(&fresh))
            .unwrap();
        assert!(shared_allowed(path, &store));
    }

    #[test]
    fn backup_recovery_keeps_hold_and_returns_but_requires_a_fresh_catch_up() {
        restore(Input::PasskeyFile, false, true);
    }

    #[cfg(unix)]
    #[test]
    fn restores_a_vault_from_recovery_words() {
        recover(Input::Words, false);
    }

    #[test]
    fn restores_a_vault_with_the_key_already_recovered() {
        #[cfg(unix)]
        recover(Input::Words, true);
        #[cfg(windows)]
        recover(Input::PasskeyFile, true);
    }

    #[cfg(unix)]
    #[test]
    fn restores_a_vault_from_a_password_protected_recovery_file() {
        recover(Input::PasswordFile, false);
    }

    #[cfg(unix)]
    #[test]
    fn restores_a_vault_from_a_passkey_file_and_one_stdin_secret() {
        recover(Input::PasskeyFile, false);
    }

    #[cfg(windows)]
    #[test]
    fn windows_backup_recovery_publishes_an_owner_only_vault_and_store() {
        recover(Input::PasskeyFile, false);
    }

    #[tokio::test]
    async fn stand_in_refuses_engram_requests_on_the_control_channel() {
        let root = common::tmp_root("backup-control-channel");
        let snapshot = snapshot(
            &root,
            &MasterKey::generate().unwrap(),
            &RecoveryKey::new([42; 32]),
        );
        let (daemon, _) = stand_in(&root, root.join("destination"), snapshot, None);
        let mut stream = common::connect_consumer(&daemon.connection).await;
        let body = Samples::load().recovery["samples"]["request-vault-key"]["request"].clone();
        let request = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            1,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        write_frame(&mut stream, &request).await.unwrap();
        let reply = common::read_frame_timeout(&mut stream).await;
        drop(stream);
        drop(daemon);
        assert_eq!(reply.header.ty, FrameType::Error);
        assert_eq!(reply.header.channel, 0);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap(),
            json!({"code": "expected_route_channel"})
        );
    }

    #[cfg(target_os = "linux")]
    mod terminal_confirm {
        use super::*;
        use crate::terminal_pty;
        use std::io::Read;
        use std::process::{Child, ExitStatus};
        use std::sync::mpsc;
        use std::time::Duration;

        const WARNING_PREFIX: &[u8] = b"Warning from Backup and Restore: ";
        // Larger than any pipe buffer on this host, so the CLI is still inside the
        // first warning write while the parent checks the terminal's echo flag.
        const WARNING_FILL: usize = 8 * 1024 * 1024;
        const NEXT_LINE: &str = "next: ck module start claustrum\n";
        const HANG_GUARD: Duration = Duration::from_secs(60);

        struct RunningChild(Option<Child>);

        impl Drop for RunningChild {
            fn drop(&mut self) {
                if let Some(child) = self.0.as_mut() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        fn child_mut(child: &mut RunningChild) -> &mut Child {
            child.0.as_mut().unwrap()
        }

        fn wait_for_child(child: &mut RunningChild) -> ExitStatus {
            let child = child_mut(child);
            let pid = child.id();
            let (done_tx, done_rx) = mpsc::channel::<()>();
            let watchdog = std::thread::spawn(move || {
                if done_rx.recv_timeout(HANG_GUARD).is_err() {
                    terminal_pty::kill_pid(pid);
                }
            });
            let status = child.wait().expect("wait for ck-auth");
            let _ = done_tx.send(());
            let _ = watchdog.join();
            status
        }

        fn backup_command(
            home: &Path,
            conn: &Path,
            key_path: &Path,
            jwt_path: &Path,
            passkey_file: &Path,
        ) -> Command {
            let mut command = cli(home);
            command
                .arg("--subc")
                .arg(conn)
                .arg("--key-path")
                .arg(key_path)
                .args(["recover", "--from-backup", "--account-file"])
                .arg(jwt_path)
                .arg("--recovery-file")
                .arg(passkey_file)
                .arg("--passkey-secret-stdin");
            command
        }

        struct PositiveObserved {
            echo_on_at_preview: Option<bool>,
            echo_on_at_real_request: Option<bool>,
            real_restore_requests: usize,
        }

        /// Drives the real `ck auth recover --from-backup` on its own controlling
        /// terminal, using `terminal_confirm`'s `AGENT_ENV` so `enable()` builds a
        /// real guard on `/dev/tty` without spawning `/usr/bin/pkttyagent` in tests.
        /// Dropping that guard restores terminal echo if echo went off while it lived
        /// and echo was on when `enable()` ran, which makes the guard's lifetime
        /// observable from outside without any test hook in the shipped program.
        #[test]
        fn terminal_confirm_wraps_only_approved_restore_and_is_gone_before_output() {
            // Root is never asked, so nothing may touch its terminal at any time.
            let is_asked = subc_os::effective_uid() != 0;
            let temp = common::tmp_root("backup-terminal-confirm");
            let root = temp.canonicalize().unwrap().join("private");
            create_private_directory_exclusive(&root).unwrap();
            let master = MasterKey::generate().unwrap();
            let key = RecoveryKey::new([42; 32]);
            let base_snapshot = snapshot(&root, &master, &key);
            let jwt_path = root.join("account.jwt");
            let jwt = account_file(&jwt_path);
            let passkey_secret = recovery::PrfOutput::new([31; 32]);
            let passkey_stdin = Secret::new(URL_SAFE_NO_PAD.encode(passkey_secret.expose()));
            let passkey_file = root.join("passkey-file");
            write_private(
                &passkey_file,
                &recovery::seal_passkey_file(&key, b"test credential", &[7; 32], &passkey_secret)
                    .unwrap(),
            );

            // Part 1: armed before the approved restore.run, dropped before the warning line.
            let pty = terminal_pty::open_pty();
            terminal_pty::set_echo(pty.fd(), true);
            let run_root = root.join("approved");
            create_private_directory_exclusive(&run_root).unwrap();
            let home = run_root.join("home");
            let data_dir = home.join("share/cortexkit/claustrum");
            let key_path = run_root.join("restored-master.key");
            let observed = Arc::new(Mutex::new(PositiveObserved {
                echo_on_at_preview: None,
                echo_on_at_real_request: None,
                real_restore_requests: 0,
            }));
            let hook_observed = observed.clone();
            let big_code = "a".repeat(WARNING_FILL);
            let tty_fd = pty.fd();
            let (daemon, bodies) = stand_in_hooked(
                &run_root,
                data_dir,
                Snapshot {
                    db: base_snapshot.db.clone(),
                    wrap: base_snapshot.wrap.clone(),
                },
                None,
                Some(Box::new(move |body, reply| {
                    if body["method"] != "restore.run" {
                        return;
                    }
                    let mut observed = hook_observed.lock().unwrap();
                    if body["params"]["dryRun"] == true {
                        observed.echo_on_at_preview = Some(terminal_pty::echo_is_on(tty_fd));
                    } else {
                        observed.real_restore_requests += 1;
                        observed.echo_on_at_real_request = Some(terminal_pty::echo_is_on(tty_fd));
                        terminal_pty::set_echo(tty_fd, false);
                        reply["result"]["warnings"] = json!([{ "code": big_code }]);
                    }
                })),
            );
            let command = backup_command(
                &home,
                &daemon.connection,
                &key_path,
                &jwt_path,
                &passkey_file,
            );
            let mut child = RunningChild(Some(terminal_pty::spawn_on_pty(
                &command,
                tty_fd,
                passkey_stdin.expose(),
            )));

            let mut stderr = child_mut(&mut child).stderr.take().unwrap();
            let mut collected = Vec::new();
            let mut buf = [0u8; 256];
            let mut failure = None;
            while !collected
                .windows(WARNING_PREFIX.len())
                .any(|window| window == WARNING_PREFIX)
            {
                match terminal_pty::poll_readable(&stderr, HANG_GUARD) {
                    Ok(true) => match stderr.read(&mut buf) {
                        Ok(0) => {
                            failure = Some("stderr closed before restore warning".into());
                            break;
                        }
                        Ok(n) => collected.extend_from_slice(&buf[..n]),
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) => {
                            failure = Some(format!("read stderr: {error}"));
                            break;
                        }
                    },
                    Ok(false) => {
                        failure = Some("no restore warning arrived before hang guard".into());
                        break;
                    }
                    Err(error) => {
                        failure = Some(format!("poll stderr: {error}"));
                        break;
                    }
                }
            }
            let mut echo_on_while_warning_printing = false;
            let mut rest = Vec::new();
            let mut stdout = Vec::new();
            let mut status = None;
            if failure.is_none() {
                // The child has only written a small prefix of an 8 MiB stderr line and
                // is blocked on the pipe: it cannot have reached code after the warning.
                echo_on_while_warning_printing = terminal_pty::echo_is_on(tty_fd);
                stderr.read_to_end(&mut rest).unwrap();
                child_mut(&mut child)
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_end(&mut stdout)
                    .unwrap();
                status = Some(child_mut(&mut child).wait().unwrap());
            } else {
                let _ = child_mut(&mut child).kill();
                let _ = child_mut(&mut child).wait();
            }
            drop(daemon);
            if let Some(failure) = failure {
                panic!(
                    "{failure}; stderr so far: {}",
                    String::from_utf8_lossy(&collected[..collected.len().min(4096)])
                );
            }
            {
                let observed = observed.lock().unwrap();
                assert_eq!(observed.echo_on_at_preview, Some(true));
                assert_eq!(observed.echo_on_at_real_request, Some(true));
                assert_eq!(observed.real_restore_requests, 1);
            }
            assert_eq!(
                echo_on_while_warning_printing, is_asked,
                "terminal confirm guard must be dropped (restoring echo) before warnings print"
            );
            assert_eq!(status.unwrap().code(), Some(0));
            assert_eq!(
                String::from_utf8(stdout).unwrap(),
                format!("recovered {}\n", master.key_id().to_hex())
            );
            collected.extend_from_slice(&rest);
            let mut expected_stderr = Vec::with_capacity(WARNING_PREFIX.len() + WARNING_FILL + 128);
            expected_stderr.extend_from_slice(WARNING_PREFIX);
            expected_stderr.extend(std::iter::repeat_n(b'a', WARNING_FILL));
            expected_stderr.push(b'\n');
            expected_stderr.extend_from_slice(NEXT_LINE.as_bytes());
            assert!(
                collected == expected_stderr,
                "unexpected stderr length {}",
                collected.len()
            );
            check_requests(&bodies, &jwt, &key);

            // Part 2: not armed for any earlier routed call (including dry-run and engram.recover).
            // Turn echo off when `target_index`'s request arrives and leave it off. A
            // guard created while echo was on restores it on drop; the only guard
            // expected later (around real restore.run) captures echo off and leaves
            // it off, so echo is still off after exit only if nothing earlier had one.
            for target_index in 0..6usize {
                let pty = terminal_pty::open_pty();
                terminal_pty::set_echo(pty.fd(), true);
                let run_root = root.join(format!("not-armed-{target_index}"));
                create_private_directory_exclusive(&run_root).unwrap();
                let home = run_root.join("home");
                let data_dir = home.join("share/cortexkit/claustrum");
                let key_path = run_root.join("restored-master.key");
                let seen_routed = Arc::new(Mutex::new(0usize));
                let hook_seen = seen_routed.clone();
                let tty_fd = pty.fd();
                let (daemon, bodies) = stand_in_hooked(
                    &run_root,
                    data_dir,
                    Snapshot {
                        db: base_snapshot.db.clone(),
                        wrap: base_snapshot.wrap.clone(),
                    },
                    None,
                    Some(Box::new(move |_, _| {
                        let mut seen = hook_seen.lock().unwrap();
                        if *seen == target_index {
                            terminal_pty::set_echo(tty_fd, false);
                        }
                        *seen += 1;
                    })),
                );
                let command = backup_command(
                    &home,
                    &daemon.connection,
                    &key_path,
                    &jwt_path,
                    &passkey_file,
                );
                let mut child = RunningChild(Some(terminal_pty::spawn_on_pty(
                    &command,
                    tty_fd,
                    passkey_stdin.expose(),
                )));
                let status = wait_for_child(&mut child);
                let mut stderr_text = Vec::new();
                let mut stdout_text = Vec::new();
                child_mut(&mut child)
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_end(&mut stderr_text)
                    .unwrap();
                child_mut(&mut child)
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_end(&mut stdout_text)
                    .unwrap();
                drop(daemon);
                assert_eq!(
                    status.code(),
                    Some(0),
                    "target_index={target_index}: stderr={} stdout={}",
                    String::from_utf8_lossy(&stderr_text),
                    String::from_utf8_lossy(&stdout_text)
                );
                assert!(
                    !terminal_pty::echo_is_on(tty_fd),
                    "target_index={target_index}: terminal confirm guard outlived an unapproved call"
                );
                check_requests(&bodies, &jwt, &key);
            }
        }
    }
}
