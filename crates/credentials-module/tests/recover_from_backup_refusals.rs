#![deny(unsafe_code)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[cfg(unix)]
#[allow(unsafe_code)] // The existing PTY driver waits for echo to be disabled.
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Stdio;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use common::route_daemon::{spawn_route_server, TestDaemon};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{derive_engram_key, encode_words, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    secret::Secret,
    store::EncryptedStore,
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::{json, Value};
use subc_os::create_private_directory_exclusive;
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, RouteTarget};
use subc_transport::{read_frame, write_frame};

const BACKUP: &str =
    include_str!("fixtures/engram-recover-vault-key-v1/engram-backup-app-v5/replies.json");
const RECOVERY: &str =
    include_str!("fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/samples.json");
const RESTORE: &str = include_str!(
    "fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/restore-run.json"
);
const FIRST: &str = "00000000000000000000000000000001";
const SECOND: &str = "22222222222222222222222222222222";
const FIRST_NAME: &str = "Lost \"laptop\"\ncloset";
const ENTRIES: [&str; 2] = ["claustrum/store", "claustrum/recovery"];
const PROMPT: &str = "Recovery words (hidden): ";
const ROUTE: (u16, u32) = (7, 3);

/// What the person enters, in the order in which it is asked.
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(windows, allow(dead_code))]
enum Answer {
    Words,
    /// Whether the vault that is there may move aside.
    Move(&'static str),
}

struct Fixture {
    _temp: TestTempDir,
    root: PathBuf,
    home: PathBuf,
    data: PathBuf,
    account: PathBuf,
    key_path: PathBuf,
    key: RecoveryKey,
    words: Secret<String>,
    #[cfg(windows)]
    passkey: Secret<String>,
    jwt: Secret<String>,
    derived: Secret<String>,
}

impl Fixture {
    fn new() -> Self {
        let temp = common::tmp_root("backup-restore-refusal");
        let root = temp.canonicalize().unwrap().join("private");
        create_private_directory_exclusive(&root).unwrap();
        let home = root.join("home");
        fs::create_dir(&home).unwrap();
        let data = home.join("new vault's folder");
        let account = root.join("account.jwt");
        let key = RecoveryKey::new([67; 32]);
        let jwt = account_jwt("01ARZ3NDEKTSV4RRFFQ69G5FAV");
        write_private(&account, jwt.expose().as_bytes());
        #[cfg(windows)]
        let passkey = {
            let secret = credentials_core::recovery::PrfOutput::new([43; 32]);
            let file = credentials_core::recovery::seal_passkey_file(
                &key,
                b"test credential",
                &[7; 32],
                &secret,
            )
            .unwrap();
            write_private(&root.join("recovery-input"), &file);
            Secret::new(URL_SAFE_NO_PAD.encode(secret.expose()))
        };
        Self {
            _temp: temp,
            key_path: root.join("recovered-master.key"),
            root,
            home,
            data,
            account,
            words: Secret::new(encode_words(&key).expose().to_owned()),
            #[cfg(windows)]
            passkey,
            derived: Secret::new(URL_SAFE_NO_PAD.encode(derive_engram_key(&key).expose())),
            jwt,
            key,
        }
    }

    fn run(&self, connection: &Path, answers: &[Answer]) -> Output {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        isolated_cli::isolate_in(&mut command, &self.home);
        command
            .env("RUST_LOG", "trace")
            .arg("--subc")
            .arg(connection)
            .arg("--key-path")
            .arg(&self.key_path)
            .arg("--data-dir")
            .arg(&self.data)
            .args(["recover", "--from-backup", "--account-file"])
            .arg(&self.account);

        self.run_with_input(command, answers)
    }

    #[cfg(unix)]
    fn run_with_input(&self, command: Command, answers: &[Answer]) -> Output {
        // Keep stdout byte-exact while the PTY drives stdin and captures stderr.
        let stdout = self.root.join("stdout");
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
        let line = Secret::new(format!("{}\n", self.words.expose()));
        let steps: Vec<(&str, &[u8], bool)> = answers
            .iter()
            .map(|answer| match answer {
                Answer::Words => (PROMPT, line.expose().as_bytes(), true),
                Answer::Move(answer) => ("[y/N] ", answer.as_bytes(), false),
            })
            .collect();
        let (status, screen) = terminal_cli::run(shell, &steps);
        Output {
            status,
            stdout: fs::read(stdout).unwrap(),
            stderr: screen.into_bytes(),
        }
    }

    #[cfg(windows)]
    fn run_with_input(&self, mut command: Command, answers: &[Answer]) -> Output {
        let provide_input = answers.contains(&Answer::Words);
        let mut child = command
            .arg("--recovery-file")
            .arg(self.root.join("recovery-input"))
            .arg("--passkey-secret-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        if provide_input {
            writeln!(stdin, "{}", self.passkey.expose()).unwrap();
        }
        drop(stdin);
        child.wait_with_output().unwrap()
    }

    fn assert_no_secrets(&self, output: &Output) {
        let check = |bytes: &[u8], source: &str| {
            let text = String::from_utf8_lossy(bytes);
            for (name, secret) in [
                ("recovery words", &self.words),
                ("account JWT", &self.jwt),
                ("Engram derived key", &self.derived),
                #[cfg(windows)]
                ("passkey secret", &self.passkey),
            ] {
                assert!(
                    !text.contains(secret.expose()),
                    "{source} exposed the {name}"
                );
            }
        };
        check(&output.stdout, "stdout");
        check(&output.stderr, "stderr");
        for log in log_files(&self.root, false) {
            check(&fs::read(log).unwrap(), "log file");
        }
    }

    fn targets(&self) -> Vec<PathBuf> {
        let prefix = format!(
            "{}.restore-",
            self.data.file_name().unwrap().to_str().unwrap()
        );
        fs::read_dir(&self.home)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with(&prefix)
            })
            .collect()
    }

    fn assert_unpublished(&self) {
        assert!(!self.data.exists(), "destination must not be published");
        assert!(!self.key_path.exists(), "no master key may be installed");
    }
}

fn log_files(dir: &Path, in_logs_dir: bool) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let path = entry.path();
        if ty.is_dir() {
            files.extend(log_files(&path, in_logs_dir || entry.file_name() == "logs"));
        } else if ty.is_file() && (in_logs_dir || path.extension().is_some_and(|ext| ext == "log"))
        {
            files.push(path);
        }
    }
    files
}

fn account_jwt(sub: &str) -> Secret<String> {
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"sub": sub})).unwrap());
    Secret::new(format!("e30.{payload}.AA"))
}

fn write_private(path: &Path, bytes: &[u8]) {
    cortexkit_lease::create_private_file(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

#[derive(Clone)]
struct Snapshot {
    db: PathBuf,
    wrap: PathBuf,
    master_id: String,
}

impl Snapshot {
    fn new(fixture: &Fixture) -> Self {
        let source = fixture.root.join("source-vault");
        create_private_directory_exclusive(&source).unwrap();
        let db = source.join("store.db");
        let master = MasterKey::generate().unwrap();
        let master_id = master.key_id().to_hex();
        let sqlite = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db.to_str().unwrap().into(),
            },
        })
        .unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        store
            .stage_recovery_key(RecoveryChange::Created, &fixture.key)
            .unwrap();
        store.publish_recovery_wrap(&source, &fixture.key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        let wrap = source
            .join("recovery")
            .join(format!("master-key.{master_id}.wrapped"));
        Self {
            db,
            wrap,
            master_id,
        }
    }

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

fn sample(family: &str, name: &str) -> Value {
    let suite: Value = serde_json::from_str(family).expect("frozen sample JSON");
    let sample = suite["samples"][name].clone();
    assert!(sample.is_object(), "missing frozen sample {name}");
    sample
}

enum Request {
    Control(Value),
    Routed(Value),
    Recover,
    Preview,
    Real,
}

#[derive(Default)]
enum BeforeReply {
    #[default]
    None,
    RestoreFiles,
    CheckAssembly,
    CreateDestination,
}

struct Step {
    request: Request,
    reply: Option<(FrameType, Value)>,
    before_reply: BeforeReply,
}

impl Step {
    fn response(request: Request, response: Value) -> Self {
        Self {
            request,
            reply: Some((FrameType::Response, response)),
            before_reply: BeforeReply::None,
        }
    }

    fn from_sample(request: Request, mut sample: Value) -> Self {
        let ty = match sample["frame"].as_str() {
            Some("response") => FrameType::Response,
            Some("error") => FrameType::Error,
            _ => panic!("expected a reply sample"),
        };
        Self {
            request,
            reply: Some((ty, sample["reply"].take())),
            before_reply: BeforeReply::None,
        }
    }

    fn before_reply(mut self, action: BeforeReply) -> Self {
        self.before_reply = action;
        self
    }

    fn drop_reply(mut self) -> Self {
        self.reply = None;
        self
    }
}

fn catalog(claustrum: bool, engram: bool) -> Step {
    let state = |running| if running { "running" } else { "stopped" };
    Step::response(
        Request::Control(json!({"op":"catalog.list"})),
        json!({"modules":[
            {"module_id":"claustrum", "state":state(claustrum)},
            {"module_id":"engram", "state":state(engram)},
        ]}),
    )
}

fn recover(sample: Value) -> Vec<Step> {
    vec![
        catalog(false, true),
        catalog(false, true),
        Step::response(
            Request::Control(json!({
                "op":"route.open",
                "target": RouteTarget::ManagementSurface { module_id: "engram".into() },
                "identity": BindIdentity::new("ck-auth", "recover"),
            })),
            json!({"route_channel":ROUTE.0, "route_epoch":ROUTE.1}),
        ),
        Step::from_sample(Request::Recover, sample),
    ]
}

#[derive(Clone, Copy)]
enum Selection {
    One,
    Ambiguous,
    MissingWrap,
}

fn selection(mode: Selection) -> Vec<Step> {
    let mut steps = recover(sample(RECOVERY, "success"));
    let mut computers = sample(BACKUP, "computers-with-names");
    let items = computers["reply"]["result"]["items"]
        .as_array_mut()
        .unwrap();
    // Make the first sample row a lost computer. For ambiguity, make the peer
    // eligible too, omit its name, and present it first to test sorting.
    items[0]["thisComputer"] = json!(false);
    items[0]["name"] = json!(FIRST_NAME);
    if matches!(mode, Selection::Ambiguous) {
        items[1]["restorePoints"] = json!(1);
        items[1].as_object_mut().unwrap().remove("name");
        items.swap(0, 1);
    }
    steps.push(Step::from_sample(
        Request::Routed(json!({"method":"backup.computers", "params":{}})),
        computers,
    ));
    if matches!(mode, Selection::Ambiguous) {
        steps.extend(computer_backup(SECOND, 3, 1800000000001, &ENTRIES));
    }
    let entries = if matches!(mode, Selection::MissingWrap) {
        &ENTRIES[..1]
    } else {
        &ENTRIES
    };
    steps.extend(computer_backup(FIRST, 2, 1800000000000, entries));
    steps
}

fn computer_backup(
    computer: &str,
    generation: u64,
    captured_at: u64,
    entries: &[&str],
) -> [Step; 2] {
    let mut points = sample(BACKUP, "restore-points-with-deletion-status");
    // Keep only the newest row and set its computer, generation and capture time.
    let items = &mut points["reply"]["result"]["items"];
    let mut point = items[1].clone();
    point["computer"] = json!(computer);
    point["thisComputer"] = json!(false);
    point["generation"] = json!(generation);
    point["capturedAt"] = json!(captured_at);
    *items = json!([point]);

    let mut browse = sample(BACKUP, "browse-entries");
    // Use the frozen config-tree row for each vault entry this point has.
    let items = &mut browse["reply"]["result"]["items"];
    let row = &items[0];
    let rows = entries
        .iter()
        .map(|entry| {
            let mut row = row.clone();
            row["entry"] = json!(entry);
            let params = &mut row["restoreOptions"][0]["params"];
            params["device"] = json!(computer);
            params["generation"] = json!(generation);
            params["paths"] = json!([entry]);
            row
        })
        .collect::<Vec<_>>();
    *items = json!(rows);
    [
        Step::from_sample(
            Request::Routed(json!({
                "method":"backup.list", "params":{"computer":computer, "limit":100},
            })),
            points,
        ),
        Step::from_sample(
            Request::Routed(json!({
                "method":"backup.browse", "params":{"computer":computer, "generation":generation},
            })),
            browse,
        ),
    ]
}

fn restore_sample(name: &str, wrap_name: &str) -> Value {
    let mut reply = sample(RESTORE, name);
    // Point the frozen store/trust plan at the two vault entries and their files.
    let result = &mut reply["reply"]["result"];
    result["generation"] = json!(2);
    result["paths"] = json!(ENTRIES);
    result["plan"][0]["path"] = json!("db");
    result["plan"][1]["entry"] = json!(ENTRIES[1]);
    result["plan"][1]["path"] = json!(wrap_name);
    if name == "success" {
        result["restored"] = json!(ENTRIES);
    }
    reply
}

fn restore(snapshot: &Snapshot) -> Vec<Step> {
    let mut steps = selection(Selection::One);
    steps.push(Step::from_sample(
        Request::Preview,
        restore_sample("dry-run", snapshot.wrap_name()),
    ));
    steps.push(
        Step::from_sample(
            Request::Real,
            restore_sample("success", snapshot.wrap_name()),
        )
        .before_reply(BeforeReply::RestoreFiles),
    );
    steps
}

#[derive(Default)]
struct Observed {
    steps: usize,
    target: Option<PathBuf>,
}

fn stand_in(
    fixture: &Fixture,
    script: Vec<Step>,
    snapshot: Option<Snapshot>,
) -> (TestDaemon, Arc<Mutex<Observed>>) {
    let data = fixture.data.clone();
    let jwt = Secret::new(fixture.jwt.expose().clone());
    let derived = Secret::new(fixture.derived.expose().clone());
    let observed = Arc::new(Mutex::new(Observed::default()));
    let seen = observed.clone();
    let daemon = spawn_route_server(&fixture.root, move |mut stream| async move {
        let mut target = None;
        for step in script {
            let frame = read_frame(&mut stream)
                .await
                .unwrap()
                .expect("missing scripted request");
            assert_eq!(frame.header.ty, FrameType::Request);
            let body: Value = serde_json::from_slice(&frame.body).expect("request JSON");
            let route = if matches!(step.request, Request::Control(_)) {
                (0, 0)
            } else {
                ROUTE
            };
            assert_eq!((frame.header.channel, frame.header.epoch), route);
            match step.request {
                Request::Control(expected) | Request::Routed(expected) => {
                    assert!(
                        body == expected,
                        "unexpected catalog, route, or backup request"
                    );
                }
                Request::Recover => {
                    let frozen = sample(RECOVERY, "request-vault-key");
                    assert_request_shape(&body, &frozen["request"]);
                    assert!(body["params"]["accountId"] == "01563e3ab5d3d6764c61efb99302bd5b");
                    assert!(
                        body["params"]["accountJwt"] == *jwt.expose(),
                        "stand-in did not receive the fixture JWT"
                    );
                    assert!(
                        body["params"]["derivedKey"] == *derived.expose(),
                        "stand-in did not receive the derived key"
                    );
                }
                Request::Preview => {
                    let path = PathBuf::from(body["params"]["targetRoot"].as_str().unwrap());
                    assert_eq!(path.parent(), data.parent());
                    assert_ne!(path, data);
                    assert!(fs::read_dir(&path).unwrap().next().is_none());
                    #[cfg(unix)]
                    assert_eq!(
                        fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
                        0o700
                    );
                    #[cfg(windows)]
                    subc_os::windows_acl::test_support::assert_owner_only(&path, true, true);
                    assert_restore_request(&body, &path, true);
                    seen.lock().unwrap().target = Some(path.clone());
                    target = Some(path);
                }
                Request::Real => {
                    let path = target.as_deref().expect("dry run before real run");
                    assert_restore_request(&body, path, false);
                    assert!(fs::read_dir(path).unwrap().next().is_none());
                }
            }
            seen.lock().unwrap().steps += 1;

            match step.before_reply {
                BeforeReply::None => {}
                BeforeReply::RestoreFiles => {
                    snapshot
                        .as_ref()
                        .unwrap()
                        .restore_into(target.as_deref().unwrap());
                }
                BeforeReply::CheckAssembly | BeforeReply::CreateDestination => {
                    let vault = target.as_ref().unwrap().join("vault");
                    assert!(vault.join("store.db").is_file());
                    assert!(vault
                        .join("recovery")
                        .join(snapshot.as_ref().unwrap().wrap_name())
                        .is_file());
                    assert!(!data.exists());
                    if matches!(step.before_reply, BeforeReply::CreateDestination) {
                        fs::create_dir(&data).unwrap();
                        write_private(&data.join("keep"), b"racing writer");
                    }
                }
            }

            let Some((ty, reply)) = step.reply else {
                // Close only after the request and its planned side effects, without sending a frame.
                return;
            };
            let response = Frame::build(
                ty,
                Flags::new(false, Priority::Passive, false),
                route.0,
                route.1,
                frame.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            )
            .unwrap();
            write_frame(&mut stream, &response).await.unwrap();
        }
        assert!(
            read_frame(&mut stream).await.unwrap().is_none(),
            "unexpected request after scripted exchanges"
        );
    });
    (daemon, observed)
}

fn assert_request_shape(body: &Value, sample: &Value) {
    let same_keys = |actual: &Value, expected: &Value| {
        let actual = actual.as_object().unwrap();
        let expected = expected.as_object().unwrap();
        actual.len() == expected.len() && expected.keys().all(|key| actual.contains_key(key))
    };
    assert!(
        same_keys(body, sample),
        "request keys differ from the frozen sample"
    );
    assert!(
        same_keys(&body["params"], &sample["params"]),
        "parameter keys differ from the frozen sample"
    );
    assert!(
        body["method"] == sample["method"],
        "request method differs from the frozen sample"
    );
}

fn assert_restore_request(body: &Value, target: &Path, dry_run: bool) {
    let name = if dry_run { "dry-run" } else { "success" };
    let frozen = sample(RESTORE, name);
    assert_request_shape(body, &frozen["request"]);
    let mut params = json!({
        "device":FIRST, "generation":2, "paths":ENTRIES, "privateTarget":true, "targetRoot":target,
    });
    if dry_run {
        params["dryRun"] = json!(true);
    }
    assert!(body["params"] == params, "unexpected restore parameters");
}

fn run_script(
    fixture: &Fixture,
    script: Vec<Step>,
    snapshot: Option<Snapshot>,
    answer_prompt: bool,
) -> (Output, Option<PathBuf>) {
    let answers = if answer_prompt {
        &[Answer::Words][..]
    } else {
        &[]
    };
    run_script_answering(fixture, script, snapshot, answers)
}

/// Windows tests have no terminal, so nothing is asked there.
#[cfg(unix)]
const NO_TO_MOVING: &[Answer] = &[Answer::Move("\n")];
#[cfg(windows)]
const NO_TO_MOVING: &[Answer] = &[];

fn run_script_answering(
    fixture: &Fixture,
    script: Vec<Step>,
    snapshot: Option<Snapshot>,
    answers: &[Answer],
) -> (Output, Option<PathBuf>) {
    let run = |connection: &Path| fixture.run(connection, answers);
    run_script_with(
        fixture,
        script,
        snapshot,
        answers.contains(&Answer::Words),
        run,
    )
}

fn run_script_with(
    fixture: &Fixture,
    script: Vec<Step>,
    snapshot: Option<Snapshot>,
    answer_prompt: bool,
    run: impl FnOnce(&Path) -> Output,
) -> (Output, Option<PathBuf>) {
    let count = script.len();
    let (daemon, observed) = stand_in(fixture, script, snapshot);
    let output = run(&daemon.connection);
    drop(daemon);
    fixture.assert_no_secrets(&output);
    assert_prompt_count(&output, answer_prompt);
    let observed = observed.lock().unwrap();
    assert_eq!(observed.steps, count, "scripted exchanges completed");
    (output, observed.target.clone())
}

fn assert_prompt_count(output: &Output, answer_prompt: bool) {
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert_eq!(
        stderr.matches(PROMPT).count(),
        usize::from(cfg!(unix) && answer_prompt),
        "recovery prompts"
    );
}

fn refusal<'a>(output: &'a Output, status: i32, code: Option<&str>, detail: &str) -> &'a str {
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert_eq!(
        output.status.code(),
        Some(status),
        "refusal {code:?}: {detail}"
    );
    assert!(output.stdout.is_empty(), "refusal must not print success");
    if let Some(code) = code {
        assert!(
            stderr
                .lines()
                .any(|line| line == format!("refused: {code}")),
            "missing refusal {code}"
        );
    }
    assert!(stderr.contains(detail), "missing refusal detail: {detail}");
    stderr
}

/// The refusal says why the restore can't finish and what works, as its own line.
fn says_it_cant_finish_yet(stderr: &str) {
    let line = "Recovery from Backup and Restore can't finish yet: this command needs a stopped \
                vault, and Backup and Restore needs a running one. A vault folder that you have, \
                from a disk backup or another computer, opens with ck auth recover --data-dir <folder>.";
    assert_eq!(
        stderr.lines().filter(|shown| *shown == line).count(),
        1,
        "{stderr}"
    );
}

fn quoted(path: &Path) -> String {
    #[cfg(unix)]
    let escape = "'\\''";
    #[cfg(windows)]
    let escape = "''";
    format!("'{}'", path.to_str().unwrap().replace('\'', escape))
}

fn no_leftover(fixture: &Fixture, output: &Output, target: Option<PathBuf>) {
    assert!(target.is_none(), "restore must not reach the dry run");
    assert!(
        fixture.targets().is_empty(),
        "refusal left a private target"
    );
    assert!(!fixture.key_path.exists());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("remove with:"));
}

fn kept_target(fixture: &Fixture, stderr: &str, target: Option<PathBuf>) -> PathBuf {
    let target = target.expect("expected a private target from the dry run");
    let quoted = quoted(&target);
    #[cfg(unix)]
    let hint = format!("left {quoted}; remove with: rm -rf -- {quoted}");
    #[cfg(windows)]
    let hint =
        format!("left {quoted}; remove with: Remove-Item -LiteralPath {quoted} -Recurse -Force");
    assert!(
        stderr.lines().last() == Some(hint.as_str()),
        "missing exact removal command for {target:?}"
    );
    assert_eq!(fixture.targets(), std::slice::from_ref(&target));
    assert!(target.is_dir(), "leftover target must still exist");
    assert!(!fixture.key_path.exists());
    target
}

#[test]
fn an_unreadable_store_at_the_destination_counts_as_a_vault_that_holds_something() {
    let fixture = Fixture::new();
    fs::create_dir(&fixture.data).unwrap();
    let store = fixture.data.join("store.db");
    fs::write(&store, b"existing store").unwrap();
    let (output, target) = run_script_answering(&fixture, vec![], None, NO_TO_MOVING);
    let stderr = refusal(
        &output,
        32,
        Some("backup_vault_exists"),
        &format!(
            "There is a vault in {} that holds something. Nothing was changed.",
            quoted(&fixture.data),
        ),
    );
    says_it_cant_finish_yet(stderr);
    if let Some(question) = stderr.find("Move this vault aside") {
        assert!(
            stderr.find("can't finish yet").unwrap() < question,
            "{stderr}"
        );
    }
    assert_eq!(fs::read(store).unwrap(), b"existing store");
    no_leftover(&fixture, &output, target);
}

#[test]
fn empty_destination_is_refused_without_input_or_daemon_requests() {
    let fixture = Fixture::new();
    fs::create_dir(&fixture.data).unwrap();
    // The test supplies no input and the daemon expects not even a catalog request.
    let (output, target) = run_script(&fixture, vec![], None, false);
    let stderr = refusal(
        &output,
        32,
        Some("backup_vault_exists"),
        &format!(
            "the destination {} already exists; move it aside and rerun",
            quoted(&fixture.data),
        ),
    );
    says_it_cant_finish_yet(stderr);
    assert_eq!(fs::read_dir(&fixture.data).unwrap().count(), 0);
    no_leftover(&fixture, &output, target);
}

/// The running vault is found before the catalog is asked for, so the script is empty.
#[test]
fn a_running_vault_at_the_destination_refuses_with_the_reason_that_nothing_else_helps() {
    let fixture = Fixture::new();
    fs::create_dir(&fixture.data).unwrap();
    let store = fixture.data.join("store.db");
    fs::write(&store, b"existing store").unwrap();
    let lease = cortexkit_store::acquire_store_lease(&StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: store.to_str().unwrap().into(),
        },
    })
    .unwrap();
    let (output, target) = run_script(&fixture, vec![], None, false);
    let stderr = refusal(
        &output,
        3,
        None,
        "Stop the daemon (ck module stop claustrum)",
    );
    says_it_cant_finish_yet(stderr);
    drop(lease);
    assert_eq!(fs::read(store).unwrap(), b"existing store");
    no_leftover(&fixture, &output, target);
}

#[test]
fn a_destination_created_during_the_catalog_recheck_is_not_changed() {
    let fixture = Fixture::new();
    let snapshot = Snapshot::new(&fixture);
    let mut script = restore(&snapshot);
    script.push(catalog(false, true).before_reply(BeforeReply::CreateDestination));
    script.push(catalog(false, true));
    let (output, target) = run_script(&fixture, script, Some(snapshot), true);
    let stderr = refusal(
        &output,
        32,
        Some("backup_vault_exists"),
        &format!(
            "the destination {} already exists; move it aside and rerun",
            quoted(&fixture.data),
        ),
    );
    assert_eq!(
        fs::read(fixture.data.join("keep")).unwrap(),
        b"racing writer"
    );
    assert_eq!(fs::read_dir(&fixture.data).unwrap().count(), 1);
    let target = kept_target(&fixture, stderr, target);
    assert!(target.join("vault/store.db").is_file());
}

#[test]
fn claustrum_running_at_start_refuses_before_input() {
    let fixture = Fixture::new();
    let (output, target) = run_script(&fixture, vec![catalog(true, true)], None, false);
    let stderr = refusal(
        &output,
        3,
        None,
        "Stop the daemon (ck module stop claustrum)",
    );
    says_it_cant_finish_yet(stderr);
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();
}

#[test]
fn claustrum_started_before_publication_refuses_and_keeps_the_assembled_target() {
    let fixture = Fixture::new();
    let snapshot = Snapshot::new(&fixture);
    let mut script = restore(&snapshot);
    script.push(catalog(true, true).before_reply(BeforeReply::CheckAssembly));
    let (output, target) = run_script(&fixture, script, Some(snapshot), true);
    let stderr = refusal(
        &output,
        3,
        None,
        "Stop the daemon (ck module stop claustrum)",
    );
    let target = kept_target(&fixture, stderr, target);
    assert!(target.join("vault/store.db").is_file());
    fixture.assert_unpublished();
}

#[test]
fn unreachable_daemon_refuses_before_input() {
    let fixture = Fixture::new();
    let (daemon, _) = stand_in(&fixture, vec![], None);
    let connection = daemon.connection.clone();
    // Leave genuine connection information behind, but stop the daemon before invoking the CLI.
    drop(daemon);
    assert!(connection.is_file());
    let output = fixture.run(&connection, &[]);
    assert_prompt_count(&output, false);
    refusal(
        &output,
        33,
        Some("backup_engram_unavailable"),
        "the CortexKit daemon isn't reachable",
    );
    no_leftover(&fixture, &output, None);
    fixture.assert_unpublished();
}

#[test]
fn stopped_engram_refuses_before_input() {
    let fixture = Fixture::new();
    let (output, target) = run_script(
        &fixture,
        vec![catalog(false, false), catalog(false, false)],
        None,
        false,
    );
    let stderr = refusal(
        &output,
        33,
        Some("backup_engram_unavailable"),
        "Backup and Restore isn't running",
    );
    says_it_cant_finish_yet(stderr);
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();
}

#[test]
fn an_error_frame_is_not_a_valid_catalog_even_if_it_lists_running_engram() {
    let fixture = Fixture::new();
    let mut step = catalog(false, true);
    // Preserve the valid catalog body but change the envelope to Error.
    step.reply.as_mut().unwrap().0 = FrameType::Error;
    let (output, target) = run_script(&fixture, vec![step], None, false);
    refusal(
        &output,
        33,
        Some("backup_engram_unavailable"),
        "could not read the CortexKit module catalog",
    );
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();
}

fn invalid_account_file(fixture: &Fixture) {
    let (output, target) = run_script(fixture, vec![], None, false);
    refusal(
        &output,
        34,
        Some("backup_account_file_invalid"),
        "use the private file written by ck account human-token --output <file>",
    );
    no_leftover(fixture, &output, target);
    fixture.assert_unpublished();
}

#[cfg(unix)]
#[test]
fn a_symlink_is_not_an_account_file() {
    let fixture = Fixture::new();
    let real_file = fixture.root.join("private-account.jwt");
    fs::rename(&fixture.account, &real_file).unwrap();
    symlink(&real_file, &fixture.account).unwrap();
    invalid_account_file(&fixture);
}

#[test]
fn an_account_file_readable_by_others_is_refused() {
    let fixture = Fixture::new();
    #[cfg(unix)]
    fs::set_permissions(&fixture.account, fs::Permissions::from_mode(0o640)).unwrap();
    #[cfg(windows)]
    subc_os::windows_acl::test_support::grant_everyone_read(&fixture.account);
    invalid_account_file(&fixture);
}

#[test]
fn an_account_file_with_a_noncanonical_sub_is_refused() {
    let mut fixture = Fixture::new();
    // The first Crockford digit must fit in the highest three bits of the ULID.
    fixture.jwt = account_jwt("81ARZ3NDEKTSV4RRFFQ69G5FAV");
    fs::write(&fixture.account, fixture.jwt.expose()).unwrap();
    invalid_account_file(&fixture);
}

#[test]
fn an_engram_jwt_refusal_instructs_the_operator_to_mint_a_new_token() {
    let fixture = Fixture::new();
    let script = recover(sample(RECOVERY, "account_jwt_required"));
    let (output, target) = run_script(&fixture, script, None, true);
    refusal(
        &output,
        34,
        Some("backup_account_file_invalid"),
        "mint a fresh 15-minute token with ck account human-token --output <file>",
    );
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();
}

#[test]
fn engram_recovery_key_wrong_is_recovery_input_invalid() {
    let fixture = Fixture::new();
    let script = recover(sample(RECOVERY, "recovery_key_wrong"));
    let (output, target) = run_script(&fixture, script, None, true);
    refusal(
        &output,
        13,
        Some("recovery_input_invalid"),
        "refused: recovery_input_invalid",
    );
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();
}

#[test]
fn approval_decline_is_not_a_restore_failure_or_unknown_outcome() {
    let fixture = Fixture::new();
    let mut declined = sample(RECOVERY, "recovery_key_wrong");
    // Replace the Engram-specific refusal body with the daemon's approval error message.
    declined["reply"] = json!({"message":"approval_declined/permanent"});
    let (output, target) = run_script(&fixture, recover(declined), None, true);
    refusal(
        &output,
        35,
        Some("backup_declined"),
        "Not recovered. You declined Verify it's you.",
    );
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();
}

fn assert_retry_succeeds(fixture: &Fixture, snapshot: Snapshot) {
    let mut script = restore(&snapshot);
    script.push(catalog(false, true).before_reply(BeforeReply::CheckAssembly));
    script.push(catalog(false, true));
    let success = format!("recovered {}\n", snapshot.master_id);
    // The restarted stand-in writes the same connection file, so the argv and input are unchanged.
    let (output, target) = run_script(fixture, script, Some(snapshot), true);
    assert_eq!(
        output.status.code(),
        Some(0),
        "rerun must recover the vault"
    );
    assert!(
        output.stdout == success.as_bytes(),
        "rerun must print the recovered master key id"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).lines().last()
            == Some("next: ck module start claustrum")
    );
    assert!(
        !target.unwrap().exists(),
        "successful retry must remove its own target"
    );
    assert!(fixture.data.join("store.db").is_file());
    assert!(fixture.key_path.is_file());
}

#[test]
fn dropped_recover_reply_means_unknown_outcome_and_the_same_command_can_retry() {
    let fixture = Fixture::new();
    let mut script = recover(sample(RECOVERY, "success"));
    // Accept the frozen success sample's request, but send no reply.
    let step = script.pop().unwrap().drop_reply();
    script.push(step);
    let (output, target) = run_script(&fixture, script, None, true);
    refusal(
        &output,
        36,
        Some("backup_outcome_unknown"),
        "Backup and Restore may have completed the request; rerun the same command",
    );
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();

    assert_retry_succeeds(&fixture, Snapshot::new(&fixture));
    assert!(fixture.targets().is_empty());
}

#[test]
fn dropped_real_restore_reply_keeps_the_target_and_the_same_command_can_retry() {
    let fixture = Fixture::new();
    let snapshot = Snapshot::new(&fixture);
    let mut script = restore(&snapshot);
    // Write the files as for the frozen real-run success sample, then close without its reply.
    let step = script.pop().unwrap().drop_reply();
    script.push(step);
    let (output, target) = run_script(&fixture, script, Some(snapshot.clone()), true);
    let stderr = refusal(
        &output,
        36,
        Some("backup_outcome_unknown"),
        "Backup and Restore may have completed the request; rerun the same command",
    );
    let target = kept_target(&fixture, stderr, target);
    assert!(target.join("claustrum_store/db").is_file());
    fixture.assert_unpublished();

    assert_retry_succeeds(&fixture, snapshot);
    assert_eq!(fixture.targets(), std::slice::from_ref(&target));
    assert!(target.join("claustrum_store/db").is_file());
}

#[test]
fn ambiguous_computers_print_both_sorted_candidate_lines() {
    let fixture = Fixture::new();
    let (output, target) = run_script(&fixture, selection(Selection::Ambiguous), None, true);
    let stderr = refusal(
        &output,
        37,
        Some("backup_computer_ambiguous"),
        "use --computer to select a backup computer",
    );
    let expected = [
        r#"00000000000000000000000000000001 "Lost \"laptop\"\ncloset" generation=2 captured=1800000000000"#,
        "22222222222222222222222222222222 - generation=3 captured=1800000000001",
    ];
    let mut lines = stderr
        .lines()
        .skip_while(|line| *line != "use --computer to select a backup computer");
    lines.next().unwrap();
    assert!(
        lines.eq(expected),
        "candidate lines must be exact and sorted by id"
    );
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();
}

#[test]
fn no_candidate_has_both_vault_entries() {
    let fixture = Fixture::new();
    let (output, target) = run_script(&fixture, selection(Selection::MissingWrap), None, true);
    refusal(
        &output,
        38,
        Some("backup_vault_not_found"),
        "no restorable backup contains both the vault store and its recovery files",
    );
    no_leftover(&fixture, &output, target);
    fixture.assert_unpublished();
}

fn invalid_plan(fixture: &Fixture, preview: Value) {
    let mut script = selection(Selection::One);
    // The script ends at the preview; any real-run frame fails the stand-in assertion.
    script.push(Step::from_sample(Request::Preview, preview));
    let (output, target) = run_script(fixture, script, None, true);
    let stderr = refusal(
        &output,
        39,
        Some("backup_restore_failed"),
        "Backup and Restore returned an unsafe dry-run restore plan",
    );
    let target = kept_target(fixture, stderr, target);
    assert!(fs::read_dir(target).unwrap().next().is_none());
    fixture.assert_unpublished();
}

#[test]
fn an_unrequested_plan_entry_refuses_without_a_real_run() {
    let fixture = Fixture::new();
    let mut preview = restore_sample("dry-run", "master-key.fixture.wrapped");
    let plan = preview["reply"]["result"]["plan"].as_array_mut().unwrap();
    // Add a third row copied from the frozen plan, naming an entry that was not requested.
    let mut extra = plan[1].clone();
    extra["entry"] = json!("claustrum/logs");
    extra["path"] = json!("backup.log");
    plan.push(extra);
    invalid_plan(&fixture, preview);
}

#[test]
fn a_parent_component_in_a_plan_path_refuses_without_a_real_run() {
    let fixture = Fixture::new();
    let mut preview = restore_sample("dry-run", "master-key.fixture.wrapped");
    // Keep the requested entry but replace its relative filename by a traversal path.
    preview["reply"]["result"]["plan"][1]["path"] = json!("sub/../master-key.fixture.wrapped");
    invalid_plan(&fixture, preview);
}

#[test]
fn older_engram_without_private_restore_support_uses_the_restore_failure_exit() {
    for refuse_real_run in [false, true] {
        let fixture = Fixture::new();
        let mut script = selection(Selection::One);
        let request = if refuse_real_run {
            script.push(Step::from_sample(
                Request::Preview,
                restore_sample("dry-run", "master-key.fixture.wrapped"),
            ));
            Request::Real
        } else {
            Request::Preview
        };
        script.push(Step {
            request,
            reply: Some((FrameType::Error, json!({"code": "unsupported"}))),
            before_reply: BeforeReply::None,
        });
        let (output, target) = run_script(&fixture, script, None, true);
        let stderr = refusal(
            &output,
            39,
            Some("backup_restore_failed"),
            "Backup and Restore refused the request: unsupported",
        );
        says_it_cant_finish_yet(stderr);
        let target = kept_target(&fixture, stderr, target);
        assert!(fs::read_dir(target).unwrap().next().is_none());
        fixture.assert_unpublished();
    }
}

#[test]
fn a_backup_with_a_damaged_vault_is_refused_in_plain_words_and_changes_nothing() {
    let fixture = Fixture::new();
    let mut script = selection(Selection::One);
    script.push(Step::from_sample(
        Request::Preview,
        restore_sample("dry-run", "master-key.fixture.wrapped"),
    ));
    script.push(Step {
        request: Request::Real,
        reply: Some((
            FrameType::Error,
            // The reply of `restore-private-damaged-database` in Backup and Restore's tag
            // engram-backup-app-v9, for the vault's entry.
            json!({
                "code": "restored_database_damaged",
                "detail": {"damaged": [{
                    "detail": "row 1 missing from index by_a",
                    "entryId": "claustrum/store",
                    "path": "claustrum/store",
                    "sentence": "The database of the Credential Vault was already damaged when it was backed up. It was not restored.",
                }]},
                "message": "The database of the Credential Vault was already damaged when it was backed up. It was not restored.",
            }),
        )),
        before_reply: BeforeReply::None,
    });
    let (output, target) = run_script(&fixture, script, None, true);
    let stderr = refusal(
        &output,
        39,
        Some("backup_restore_failed"),
        "the vault in this computer's newest backup is damaged. Nothing was changed",
    );
    assert!(!stderr.contains("can't finish yet"), "{stderr}");
    kept_target(&fixture, stderr, target);
    fixture.assert_unpublished();
}

#[test]
fn captured_stdout_stderr_and_logs_do_not_contain_recovery_secrets() {
    // An unsafe remote refusal may echo request values. Put the key or the account's token
    // in the code and all three inputs in free-form text so raw logging would expose them.
    for account_token in [false, true] {
        let fixture = Fixture::new();
        let mut echoed = sample(RECOVERY, "wrapper_missing");
        echoed["reply"]["code"] = json!(if account_token {
            fixture.jwt.expose()
        } else {
            fixture.derived.expose()
        });
        echoed["reply"]["message"] = json!(format!(
            "{} {} {}",
            fixture.words.expose(),
            fixture.jwt.expose(),
            fixture.derived.expose(),
        ));
        let (output, target) = run_script(&fixture, recover(echoed), None, true);
        refusal(
            &output,
            39,
            Some("backup_restore_failed"),
            "Backup and Restore refused the recovery request",
        );
        no_leftover(&fixture, &output, target);
        fixture.assert_unpublished();
    }
}

#[test]
fn a_key_file_of_another_vault_refuses_before_the_backup_is_published() {
    let fixture = Fixture::new();
    let snapshot = Snapshot::new(&fixture);
    write_private(&fixture.key_path, "62".repeat(32).as_bytes());
    let mut script = restore(&snapshot);
    script.push(catalog(false, true));
    script.push(catalog(false, true));
    let (output, target) = run_script(&fixture, script, Some(snapshot), true);
    refusal(
        &output,
        20,
        Some("key_store_occupied"),
        "is another vault's; name a file that doesn't exist yet",
    );
    assert!(!fixture.data.exists());
    assert_eq!(
        fs::read_to_string(&fixture.key_path).unwrap(),
        "62".repeat(32)
    );
    assert!(target.unwrap().join("vault/store.db").is_file());
}

/// A computer that is set up already. Every test does exactly what the messages say, with
/// a key store of its own: a stand-in for systemd's, so that no real key store is used.
#[cfg(target_os = "linux")]
mod on_a_computer_that_is_set_up {
    use super::*;

    const STAND_IN: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
    );

    fn set_up() -> Fixture {
        let fixture = Fixture::new();
        symlink(STAND_IN, fixture.root.join("systemd-creds")).unwrap();
        let output = ck(&fixture, &["bootstrap", "--data-dir", path(&fixture.data)]);
        assert!(output.status.success(), "{}", text(&output.stderr));
        assert_eq!(
            key_status(&fixture, &fixture.data),
            "system-credential open"
        );
        fixture
    }

    fn path(path: &Path) -> &str {
        path.to_str().unwrap()
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).replace('\r', "")
    }

    fn on_this_computer(fixture: &Fixture, mut command: Command) -> Command {
        isolated_cli::isolate_in(&mut command, &fixture.home);
        command.env(
            isolated_cli::SYSTEMD_CREDS,
            fixture.root.join("systemd-creds"),
        );
        command.env("CK_TEST_KEY_MEMORY", fixture.root.join("memory"));
        command
    }

    fn ck(fixture: &Fixture, args: &[&str]) -> Output {
        on_this_computer(
            fixture,
            dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth"))),
        )
        .args(args)
        .output()
        .unwrap()
    }

    fn key_status(fixture: &Fixture, vault: &Path) -> String {
        let output = ck(
            fixture,
            &["key", "status", "--json", "--data-dir", path(vault)],
        );
        let status: Value = serde_json::from_slice(&output.stdout).unwrap();
        let open = if status["open"] == true {
            "open"
        } else {
            "shut"
        };
        format!("{} {open}", status["key_source"].as_str().unwrap_or("none"))
    }

    fn put_something(fixture: &Fixture) {
        let secret = fixture.root.join("secret");
        write_private(&secret, b"something of a person");
        let data = path(&fixture.data);
        let args = ["put", "--data-dir", data, "--id", "operator:mine"];
        let output = ck(
            fixture,
            &[&args[..], &["--payload-file", path(&secret)]].concat(),
        );
        assert!(output.status.success(), "{}", text(&output.stderr));
    }

    fn holds_mine(fixture: &Fixture, vault: &Path) -> bool {
        let output = ck(fixture, &["list", "--data-dir", path(vault)]);
        assert!(output.status.success(), "{}", text(&output.stderr));
        text(&output.stdout).contains("operator:mine")
    }

    /// Run a line that a person pastes into a shell, against the script's daemon.
    fn paste(
        fixture: &Fixture,
        line: &str,
        script: Vec<Step>,
        snapshot: Option<Snapshot>,
        answers: &[Answer],
    ) -> Output {
        let words = answers.contains(&Answer::Words);
        let run = |connection: &Path| {
            let mut shell = on_this_computer(fixture, Command::new("/bin/sh"));
            let ck_auth = ckdev_binary(env!("CARGO_BIN_EXE_ck-auth"));
            let line = line.replace("ck auth", &quoted(&ck_auth));
            shell.arg("-c").arg(line);
            shell.env("SUBC_CONNECTION_FILE", connection);
            fixture.run_with_input(shell, answers)
        };
        run_script_with(fixture, script, snapshot, words, run).0
    }

    fn recover_line(fixture: &Fixture) -> String {
        format!(
            "ck auth recover --from-backup --account-file {} --data-dir {}",
            quoted(&fixture.account),
            quoted(&fixture.data)
        )
    }

    fn restore_all(snapshot: &Snapshot) -> Vec<Step> {
        let mut script = restore(snapshot);
        script.extend([catalog(false, true), catalog(false, true)]);
        script
    }

    /// The commands a refusal gives, in their order.
    fn commands(output: &Output) -> Vec<String> {
        text(&output.stderr)
            .lines()
            .filter_map(|line| line.strip_prefix("  "))
            .map(str::to_owned)
            .collect()
    }

    fn refused(output: &Output, status: i32, code: &str) {
        let stderr = text(&output.stderr);
        assert_eq!(output.status.code(), Some(status), "{stderr}");
        assert_eq!(
            stderr.matches(&format!("refused: {code}\n")).count(),
            1,
            "{stderr}"
        );
        assert!(stderr.contains("Nothing was changed."), "{stderr}");
        assert!(!stderr.contains("--key-path"), "{stderr}");
    }

    fn recovered(output: &Output, snapshot: &Snapshot) {
        let stderr = text(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert_eq!(
            text(&output.stdout),
            format!("recovered {}\n", snapshot.master_id)
        );
    }

    fn aside(fixture: &Fixture) -> PathBuf {
        let mut found: Vec<PathBuf> = fs::read_dir(&fixture.home)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_str().unwrap();
                name.contains(".aside-") && !name.ends_with("-key")
            })
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        found.remove(0)
    }

    #[test]
    fn an_empty_vault_gives_way_to_the_backup_by_itself() {
        let fixture = set_up();
        let snapshot = Snapshot::new(&fixture);
        let output = paste(
            &fixture,
            &recover_line(&fixture),
            restore_all(&snapshot),
            Some(snapshot.clone()),
            &[Answer::Words],
        );
        recovered(&output, &snapshot);
        let aside = aside(&fixture);
        let stderr = text(&output.stderr);
        let line = format!(
            "The empty vault that was here is now in {}.",
            quoted(&aside)
        );
        assert_eq!(stderr.matches(&line).count(), 1, "{stderr}");
        for vault in [&fixture.data, &aside] {
            assert_eq!(key_status(&fixture, vault), "system-credential open");
        }
    }

    #[test]
    fn a_scoped_vault_neither_moves_nor_offers_to_move_at_the_terminal() {
        for used in [false, true] {
            let fixture = set_up();
            if used {
                put_something(&fixture);
            }
            assert_eq!(
                credentials_core::store::vault_never_held_anything(&fixture.data),
                !used
            );
            let marker = fixture.data.join("key-source");
            let pending = credentials_core::resolver::encode_key_source_v2(
                credentials_core::resolver::KeyScope::from_bytes([0x42; 16]),
                None,
            )
            .unwrap();
            fs::write(&marker, &pending).unwrap();
            let db = fixture.data.join("store.db");
            let before = fs::read(&db).unwrap();
            let output = paste(&fixture, &recover_line(&fixture), vec![], None, &[]);
            let stderr = text(&output.stderr);
            assert_eq!(output.status.code(), Some(32), "{stderr}");
            assert!(output.stdout.is_empty());
            assert!(stderr.contains("refused: backup_vault_exists"), "{stderr}");
            assert!(stderr.contains("another empty folder"), "{stderr}");
            for impossible in ["Move this vault aside", "--set-aside", "--replace-empty"] {
                assert!(!stderr.contains(impossible), "{stderr}");
            }
            assert_eq!(fs::read(marker).unwrap(), pending);
            assert!(fs::read(db).unwrap() == before);
            assert!(fs::read_dir(&fixture.home).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".aside-")
            }));
        }
    }

    #[test]
    fn a_vault_that_holds_something_stays_and_both_named_ways_work() {
        let fixture = set_up();
        put_something(&fixture);
        let snapshot = Snapshot::new(&fixture);
        let output = paste(
            &fixture,
            &recover_line(&fixture),
            vec![],
            None,
            NO_TO_MOVING,
        );
        refused(&output, 32, "backup_vault_exists");
        assert!(holds_mine(&fixture, &fixture.data));
        let ways = commands(&output);
        assert_eq!(ways.len(), 2, "{ways:?}");

        let new = fixture.data.with_file_name("new vault's folder-recovered");
        for (way, recovered_to) in ways.iter().zip([&new, &fixture.data]) {
            let output = paste(
                &fixture,
                way,
                restore_all(&snapshot),
                Some(snapshot.clone()),
                &[Answer::Words],
            );
            recovered(&output, &snapshot);
            assert!(!holds_mine(&fixture, recovered_to));
        }
        let aside = aside(&fixture);
        assert!(holds_mine(&fixture, &aside));
        assert!(text(&output.stderr).contains(&quoted(&aside)));
    }

    fn with_password(fixture: &Fixture, args: &[&str]) {
        use std::process::Stdio;
        let ck_auth = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        let mut child = on_this_computer(fixture, ck_auth)
            .args(args)
            .args(["--password-stdin", "--data-dir", path(&fixture.data)])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "correct horse battery").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
    }

    /// The sealed key names the vault's folder, so the vault opens only in that one.
    #[test]
    fn a_vault_with_a_password_says_how_it_opens_again_after_it_moved() {
        let fixture = Fixture::new();
        symlink(STAND_IN, fixture.root.join("systemd-creds")).unwrap();
        fs::create_dir(fixture.root.join("memory")).unwrap();
        with_password(&fixture, &["bootstrap"]);
        put_something(&fixture);
        let snapshot = Snapshot::new(&fixture);
        // Also without the record of where the key is, which a backup never brings back.
        let record = fixture.data.join("key-source");
        let put_away = fixture.root.join("key-source");
        for recorded in [false, true] {
            if recorded {
                fs::rename(&put_away, &record).unwrap();
            } else {
                fs::rename(&record, &put_away).unwrap();
            }
            let output = paste(
                &fixture,
                &recover_line(&fixture),
                vec![],
                None,
                NO_TO_MOVING,
            );
            refused(&output, 32, "backup_vault_exists");
            let stderr = text(&output.stderr);
            assert!(
                stderr
                    .contains(" (it opens again once it has its old name back), and recover here:"),
                "{stderr}"
            );
            assert!(!stderr.contains("still opens"), "{stderr}");
        }

        let output = paste(
            &fixture,
            &(recover_line(&fixture) + " --set-aside"),
            restore_all(&snapshot),
            Some(snapshot.clone()),
            &[Answer::Words],
        );
        recovered(&output, &snapshot);
        let aside = aside(&fixture);
        let key_of = |vault: &Path| {
            let name = vault.file_name().unwrap().to_str().unwrap();
            vault.with_file_name(format!("{name}-key"))
        };
        let line = format!(
            "The vault that was here is now in {}, and its key in {}. It doesn't open there. \
             To open it with its password, give both folders their old names back: {} and {}.\n",
            quoted(&aside),
            quoted(&key_of(&aside)),
            quoted(&fixture.data),
            quoted(&key_of(&fixture.data)),
        );
        let stderr = text(&output.stderr);
        assert_eq!(stderr.matches(&line).count(), 1, "{stderr}");
        assert!(!stderr.contains("ck auth list"), "{stderr}");
        assert_eq!(key_status(&fixture, &aside), "password shut");

        // Do what the line says, after a restart of the computer.
        let away = fixture.root.join("recovered vault");
        for (from, to) in [(&fixture.data, &away), (&aside, &fixture.data)] {
            fs::rename(from, to).unwrap();
            fs::rename(key_of(from), key_of(to)).unwrap();
        }
        for entry in fs::read_dir(fixture.root.join("memory")).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        with_password(&fixture, &["unlock"]);
        assert!(holds_mine(&fixture, &fixture.data));
    }

    #[test]
    fn a_person_can_say_yes_to_moving_the_vault() {
        let fixture = set_up();
        put_something(&fixture);
        let snapshot = Snapshot::new(&fixture);
        let output = paste(
            &fixture,
            &recover_line(&fixture),
            restore_all(&snapshot),
            Some(snapshot.clone()),
            &[Answer::Move("y\n"), Answer::Words],
        );
        recovered(&output, &snapshot);
        assert!(holds_mine(&fixture, &aside(&fixture)));
    }

    #[test]
    fn a_vault_moved_away_by_hand_left_its_key_and_both_named_ways_work() {
        let fixture = set_up();
        put_something(&fixture);
        let moved = fixture.home.join("moved by hand");
        fs::rename(&fixture.data, &moved).unwrap();
        let snapshot = Snapshot::new(&fixture);
        // Refused before the daemon is asked for anything, let alone for the backup.
        let output = paste(&fixture, &recover_line(&fixture), vec![], None, &[]);
        refused(&output, 20, "key_store_occupied");
        assert!(!fixture.data.exists());
        let ways = commands(&output);
        assert_eq!(ways.len(), 2, "{ways:?}");
        for way in &ways {
            let output = paste(
                &fixture,
                way,
                restore_all(&snapshot),
                Some(snapshot.clone()),
                &[Answer::Words],
            );
            recovered(&output, &snapshot);
        }
        // "Put the files of the vault you moved into that folder, and it opens there."
        let aside = aside(&fixture);
        for file in fs::read_dir(&moved).unwrap() {
            let file = file.unwrap();
            fs::rename(file.path(), aside.join(file.file_name())).unwrap();
        }
        assert!(holds_mine(&fixture, &aside));
    }

    /// The other order: the folder comes back first, and setup runs after it.
    #[test]
    fn setup_after_a_restored_folder_makes_no_key_and_names_the_way() {
        let fixture = Fixture::new();
        symlink(STAND_IN, fixture.root.join("systemd-creds")).unwrap();
        let snapshot = Snapshot::new(&fixture);
        fs::rename(fixture.root.join("source-vault"), &fixture.data).unwrap();
        for args in [&["bootstrap"][..], &["bootstrap", "--check", "--json"]] {
            let output = ck(
                &fixture,
                &[args, &["--data-dir", path(&fixture.data)]].concat(),
            );
            let stderr = text(&output.stderr);
            assert_eq!(output.status.code(), Some(4), "{stderr}");
            let way = format!("ck auth recover --data-dir {}", quoted(&fixture.data));
            assert!(stderr.contains(&way), "{stderr}");
        }
        assert!(!fixture.home.join("new vault's folder-key").exists());
        assert!(!fixture.data.join("key-source").exists());
        let way = format!("ck auth recover --data-dir {}", quoted(&fixture.data));
        let output = paste(&fixture, &way, vec![], None, &[Answer::Words]);
        recovered(&output, &snapshot);
        assert_eq!(
            key_status(&fixture, &fixture.data),
            "system-credential open"
        );
    }

    #[test]
    fn a_restored_folder_in_the_place_of_another_vault_has_two_ways() {
        for chosen in [0, 1] {
            let fixture = set_up();
            put_something(&fixture);
            let moved = fixture.home.join("moved by hand");
            fs::rename(&fixture.data, &moved).unwrap();
            let snapshot = Snapshot::new(&fixture);
            fs::rename(fixture.root.join("source-vault"), &fixture.data).unwrap();
            let line = format!("ck auth recover --data-dir {}", quoted(&fixture.data));
            let output = paste(&fixture, &line, vec![], None, &[Answer::Words]);
            refused(&output, 20, "key_store_occupied");
            let lines = commands(&output);
            assert_eq!(lines.len(), 3, "{lines:?}");
            let way = match chosen {
                0 => format!("{}\n{}", lines[0], lines[1]),
                _ => lines[2].clone(),
            };
            let output = paste(&fixture, &way, vec![], None, &[Answer::Words]);
            recovered(&output, &snapshot);
            if chosen == 1 {
                assert_eq!(fs::read_dir(aside(&fixture)).unwrap().count(), 1);
            }
        }
    }

    #[test]
    fn a_running_vault_is_never_moved() {
        let fixture = set_up();
        let lease = cortexkit_store::acquire_store_lease(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path(&fixture.data.join("store.db")).into(),
            },
        })
        .unwrap();
        for flag in ["", " --set-aside"] {
            let line = recover_line(&fixture) + flag;
            let output = paste(&fixture, &line, vec![], None, &[]);
            assert_eq!(output.status.code(), Some(3));
            assert!(text(&output.stderr).contains("ck module stop claustrum"));
        }
        drop(lease);
        assert_eq!(
            key_status(&fixture, &fixture.data),
            "system-credential open"
        );
    }
}
