#![deny(unsafe_code)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[cfg(unix)]
#[allow(unsafe_code)] // Reuse the existing PTY driver; the restore tests add no unsafe code.
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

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
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use cortexkit_test_support::{ckdev_binary, dev_command};
    use credentials_core::{
        contract::{MODULE_ID, STORAGE_NAMESPACE},
        recovery::{self, derive_engram_key, RecoveryChange, RecoveryChangeActor, RecoveryKey},
        resolver::{self, KeySlot, KeySource},
        secret::Secret,
        store::EncryptedStore,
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

    fn stand_in(
        root: &Path,
        data_dir: PathBuf,
        snapshot: Snapshot,
        mut consumed_file: Option<PathBuf>,
    ) -> (TestDaemon, RecordedBodies) {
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
                let (ty, reply) = if frame.header.channel == 0 {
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
        let sqlite = open_sqlite(&StorageDescriptor {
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
        let wrap_name = snapshot.wrap_name().to_owned();
        let jwt_path = root.join("account.jwt");
        let jwt = account_file(&jwt_path);
        let input_file = root.join("recovery-input");
        let words = recovery::encode_words(&key);
        let password = Secret::new("throwaway recovery file password".to_owned());
        let passkey_secret = Secret::new([31; 32]);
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
}
