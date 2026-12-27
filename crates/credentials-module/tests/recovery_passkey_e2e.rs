#![cfg(unix)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Seek, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use common::{control_rpc, read_frame_timeout, tmp_root, Route, SETUP_TIMEOUT};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::AuditEntry,
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, PasskeyFile, PrfOutput, RecoveryKey},
    resolver::{self, KeySlot, KeySource, ResolverConfig},
    secret::Secret,
    store::{read_audit_read_only, EncryptedStore},
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{ScopeKind, ScopeStamp},
    session::{ModuleControlRequest, ModuleControlResponse},
    BindIdentity, Flags, Frame, FrameType, Principal, Priority, RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{
    authenticate_server,
    connection_file::{self, ConnectionInfo, Endpoint},
    write_frame,
};
use tokio::{
    net::{TcpListener, TcpStream},
    process::Child,
    time::timeout,
};

const PREPARE: &str = "recovery.passkey_prepare";
const SEAL: &str = "recovery.passkey_seal";
const DESKTOP: &str = "alfonso-desktop";
const CREDENTIAL: &str = "apikey:passkey-recovery";
const PAYLOAD: &[u8] = b"passkey e2e: stored credential bytes";
const RECOVER: &[&str] = &["recover"];
const IMPORT: &[&str] = &["recovery-key", "import"];

struct Vault {
    root: TestTempDir,
    data: PathBuf,
    key_path: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = tmp_root(label);
        let path = root.canonicalize().unwrap();
        Self {
            data: path.join("vault"),
            key_path: path.join("master.key"),
            root,
        }
    }

    fn bootstrapped(label: &str) -> Self {
        let vault = Self::new(label);
        vault.ok(&["bootstrap"]);
        // Bootstrap provisions custody; the first credential write initializes the store.
        let payload = vault.root.join("payload");
        fs::write(&payload, PAYLOAD).unwrap();
        vault.ok(&[
            "put",
            "--id",
            CREDENTIAL,
            "--payload-file",
            payload.to_str().unwrap(),
        ]);
        vault
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        isolated_cli::isolate_in(&mut command, &self.root.join("home"));
        command
            .args(args)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--key-path")
            .arg(&self.key_path);
        command
    }

    fn ok(&self, args: &[&str]) -> Output {
        let output = self.command(args).output().unwrap();
        assert!(output.status.success(), "{}: {}", args[0], output.status);
        output
    }

    fn status_id(&self) -> Option<String> {
        let status = String::from_utf8(self.ok(&["status"]).stdout).unwrap();
        let mut ids = status
            .lines()
            .filter_map(|line| line.strip_prefix("recovery key id "));
        let id = ids.next().map(str::to_owned);
        assert!(
            ids.next().is_none(),
            "status reported more than one recovery key id"
        );
        id
    }

    fn create(&self, replace: bool) -> RecoveryKey {
        let mut command = self.command(&["recovery-key", "create", "--format", "lines"]);
        if replace {
            command.arg("--replace");
        }
        let (status, screen) = terminal_cli::run(command, &[]);
        let screen = Secret::new(screen);
        assert!(status.success(), "create failed: {status}");
        let words = screen
            .expose()
            .lines()
            .find(|line| line.split_whitespace().count() == 24)
            .expect("create did not print recovery words");
        recovery::read_words(|line| {
            line.push_str(words);
            Ok(words.len())
        })
        .expect("created recovery words did not decode")
    }

    fn import_words(&self, key: &RecoveryKey, id: &str) {
        let mut command = self.command(IMPORT);
        command.args(["--expect-id", id]);
        let words = recovery::encode_words(key);
        let line = Secret::new(format!("{}\n", words.expose()));
        let (status, screen) = terminal_cli::run(
            command,
            &[("Recovery words (hidden): ", line.expose().as_bytes(), true)],
        );
        let _screen = Secret::new(screen);
        assert!(status.success(), "fixture words import failed: {status}");
    }

    fn db(&self) -> PathBuf {
        self.data.join("store.db")
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.db().to_str().unwrap().into(),
            },
        }
    }

    fn audit(&self) -> Vec<AuditEntry> {
        read_audit_read_only(&self.db(), None).unwrap()
    }

    fn master(&self) -> MasterKey {
        KeySource::OperatorPath {
            path: self.key_path.clone(),
        }
        .backend()
        .load_slot(&self.data, KeySlot::Current)
        .unwrap()
        .expect("no key in the isolated custody slot")
    }

    fn data_copy(&self, label: &str) -> Self {
        // The daemon can still be open between seals, so put its committed WAL
        // contents into store.db before copying. No operation is in flight.
        let busy: i64 = rusqlite::Connection::open(self.db())
            .unwrap()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .unwrap();
        assert_eq!(busy, 0, "snapshot checkpoint did not finish");
        let copy = Vault::new(label);
        copy_tree(&self.data, &copy.data);
        assert!(!copy.key_path.exists());
        assert!(!copy.root.join("home").exists());
        copy
    }

    fn persistent_state(&self) -> BTreeMap<PathBuf, Option<[u8; 32]>> {
        fn capture(path: &Path, state: &mut BTreeMap<PathBuf, Option<[u8; 32]>>) {
            if path.is_dir() {
                state.insert(path.to_owned(), None);
                for entry in fs::read_dir(path).unwrap() {
                    capture(&entry.unwrap().path(), state);
                }
            } else if path.is_file() {
                let contents = Secret::new(fs::read(path).unwrap());
                state.insert(
                    path.to_owned(),
                    Some(Sha256::digest(contents.expose()).into()),
                );
            }
        }

        let mut state = BTreeMap::new();
        // The CLI locks the vault while it checks input, which can update the
        // lock record. The store, wraps, source record, and keys must not change.
        for path in [
            self.db(),
            self.data.join("store.db-wal"),
            self.data.join("store.db-shm"),
            self.data.join("key-source"),
            self.data.join("recovery"),
            self.key_path.clone(),
            self.key_path.with_extension("key.next"),
        ] {
            capture(&path, &mut state);
        }
        state
    }

    fn passkey_command(&self, args: &[&str], file: &Path) -> Command {
        let mut command = self.command(args);
        command
            .arg("--recovery-file")
            .arg(file)
            .arg("--passkey-secret-stdin");
        command
    }

    fn import(&self, file: &Path, expected: &str, replace: bool) -> Command {
        let mut command = self.passkey_command(IMPORT, file);
        command.args(["--expect-id", expected]);
        if replace {
            command.arg("--replace");
        }
        command
    }

    fn recover(&self, file: &Path, prf: &PrfOutput) -> Output {
        with_passkey_stdin(self.passkey_command(RECOVER, file), prf)
    }

    fn assert_recovered(&self, output: Output, master_id: &str) {
        assert_receipt(output, &format!("recovered {master_id}\n"));
        let verified = self.ok(&["verify-audit"]);
        assert!(String::from_utf8(verified.stdout)
            .unwrap()
            .contains("intact"));
        let store = EncryptedStore::open_for_recovery(
            open_sqlite(&self.descriptor()).unwrap(),
            self.master(),
        )
        .unwrap();
        assert!(store.get(CREDENTIAL).unwrap().payload.expose() == PAYLOAD);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        // After the checkpoint the database needs neither SQLite sidecar.
        if matches!(
            entry.file_name().to_str(),
            Some("store.db-wal" | "store.db-shm")
        ) {
            continue;
        }
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn with_passkey_stdin(mut command: Command, prf: &PrfOutput) -> Output {
    let encoded = Secret::new(URL_SAFE_NO_PAD.encode(prf.expose()));
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Drop the pipe after the line: passkey input must end at EOF.
    writeln!(child.stdin.take().unwrap(), "{}", encoded.expose()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        [&output.stdout, &output.stderr]
            .into_iter()
            .all(|stream| !stream
                .windows(encoded.expose().len())
                .any(|bytes| bytes == encoded.expose().as_bytes())),
        "passkey output reached the CLI transcript"
    );
    output
}

fn assert_receipt(output: Output, receipt: &str) {
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, receipt.as_bytes());
    assert!(output.stderr.is_empty());
}

fn assert_cli_refusal(output: Output, status: i32, code: &str) {
    assert_eq!(output.status.code(), Some(status));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, format!("refused: {code}\n").as_bytes());
}

fn assert_mismatch_before_stdin(mut command: Command, root: &Path) {
    // A duplicated file descriptor shares its offset with the child. Even a
    // read followed by a mismatch refusal would move the offset.
    let path = root.join("observed-stdin");
    fs::write(&path, [b'x'; 64]).unwrap();
    let mut input = File::open(path).unwrap();
    let output = command.stdin(input.try_clone().unwrap()).output().unwrap();
    assert_cli_refusal(output, 15, "recovery_key_mismatch");
    assert_eq!(input.stream_position().unwrap(), 0, "import read stdin");
}

struct Daemon {
    child: Child,
    peer: TcpStream,
    next_corr: u64,
}

impl Daemon {
    async fn start(vault: &Vault) -> Self {
        // Stand in for the supervisor and desktop prompt. The subprocess still
        // runs the production vault startup, route admission and seal handlers.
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
        let path = vault.root.join("connection.json");
        connection_file::write_atomic(&path, &connection).unwrap();
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum")));
        command
            .env_clear()
            .env("HOME", vault.root.canonicalize().unwrap())
            .arg("--subc")
            .arg(path);
        let mut child = tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (mut peer, _) = tokio::select! {
            accepted = timeout(SETUP_TIMEOUT, listener.accept()) => accepted.expect("module did not connect").unwrap(),
            status = child.wait() => panic!("module exited before HELLO: {:?}", status.unwrap()),
        };
        authenticate_server(
            &mut peer,
            &connection.key,
            &connection.daemon_id,
            "test",
            SETUP_TIMEOUT,
        )
        .await
        .unwrap();
        let hello = read_frame_timeout(&mut peer).await;
        assert_eq!(hello.header.ty, FrameType::Hello);
        let ack = json!({
            "negotiated_ver": PROTOCOL_VERSION,
            "subc_ops": ["operator.confirm"],
            "subc_capabilities": [],
            "storage": vault.descriptor(),
        });
        write_frame(
            &mut peer,
            &control_frame(FrameType::HelloAck, hello.header.corr, ack),
        )
        .await
        .unwrap();
        Self {
            child,
            peer,
            next_corr: 100,
        }
    }

    async fn bind(
        &mut self,
        channel: u16,
        principal: Principal,
        harness: &str,
        app: Option<&str>,
        scope: Option<ScopeStamp>,
    ) -> Route {
        let route = Route { channel, epoch: 1 };
        let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch: route.epoch,
            target: RouteTarget::ManagementSurface {
                module_id: MODULE_ID.into(),
            },
            identity: BindIdentity::new(harness, "test"),
            principal: Some(principal),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope,
            call_mode: None,
        })
        .unwrap();
        let peer = RouteBindPeer::new().with_operator_app(app.map(|app| OperatorApp::new(app, 1)));
        bind.as_object_mut().unwrap().extend(
            serde_json::to_value(peer)
                .unwrap()
                .as_object()
                .unwrap()
                .clone(),
        );
        let reply = control_rpc(&mut self.peer, u64::from(channel), bind).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert!(matches!(
            serde_json::from_slice::<ModuleControlResponse>(&reply.body).unwrap(),
            ModuleControlResponse::RouteBindAck {}
        ));
        route
    }

    async fn desktop(&mut self) -> Route {
        self.bind(7, Principal::Direct, "desktop", Some(DESKTOP), None)
            .await
    }

    async fn send(&mut self, route: Route, method: &str, params: Value) -> u64 {
        let corr = self.next_corr;
        self.next_corr += 1;
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            route.channel,
            route.epoch,
            corr,
            serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
        )
        .unwrap();
        write_frame(&mut self.peer, &frame).await.unwrap();
        corr
    }

    async fn reply(&mut self, route: Route, corr: u64) -> Frame {
        let frame = read_frame_timeout(&mut self.peer).await;
        assert_eq!(
            (frame.header.channel, frame.header.epoch, frame.header.corr),
            (route.channel, route.epoch, corr)
        );
        frame
    }

    async fn call(&mut self, route: Route, method: &str, params: Value) -> Frame {
        let corr = self.send(route, method, params).await;
        self.reply(route, corr).await
    }

    async fn prepare(&mut self, route: Route) -> Prepared {
        let body = result(self.call(route, PREPARE, json!({})).await);
        assert_eq!(body["rp_id"], "recovery.cortexkit.io");
        assert!(body["expires_at_ms"].is_u64());
        Prepared {
            id: body["request_id"].as_str().unwrap().to_owned(),
            key_id: body["recovery_key_id"].as_str().unwrap().to_owned(),
            prf_input: URL_SAFE_NO_PAD
                .decode(body["prf_input_b64url"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }

    async fn read_confirmation(&mut self, route: Route) -> u64 {
        let frame = read_frame_timeout(&mut self.peer).await;
        assert_eq!(frame.header.ty, FrameType::Request);
        assert_eq!((frame.header.channel, frame.header.epoch), (0, 0));
        let body = serde_json::from_slice::<Value>(&frame.body).unwrap();
        assert!(
            body == json!({
                "op": "operator.confirm",
                "summary": "Make a recovery file that your passkey opens",
                "route_channel": route.channel,
                "route_epoch": route.epoch,
            }),
            "unexpected operator confirmation request"
        );
        frame.header.corr
    }

    async fn answer_confirmation(&mut self, corr: u64, confirmed: bool) {
        let (kind, body) = if confirmed {
            (
                FrameType::Response,
                json!({"op": "operator.confirm", "outcome": "confirmed"}),
            )
        } else {
            (
                FrameType::Error,
                json!({"code": "operator_declined", "message": "test refusal", "detail": {"reason": "person"}}),
            )
        };
        write_frame(&mut self.peer, &control_frame(kind, corr, body))
            .await
            .unwrap();
    }

    async fn seal(&mut self, route: Route, params: Value, confirmed: bool) -> Value {
        let corr = self.send(route, SEAL, params).await;
        let confirmation = self.read_confirmation(route).await;
        self.answer_confirmation(confirmation, confirmed).await;
        result(self.reply(route, corr).await)
    }

    async fn finish(mut self) {
        let goodbye = Frame::build(
            FrameType::Goodbye,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            0,
            Vec::new(),
        )
        .unwrap();
        write_frame(&mut self.peer, &goodbye).await.unwrap();
        let status = timeout(SETUP_TIMEOUT, self.child.wait())
            .await
            .expect("module did not exit")
            .unwrap();
        assert!(
            status.success(),
            "module did not shut down cleanly: {status}"
        );
    }
}

fn control_frame(kind: FrameType, corr: u64, body: Value) -> Frame {
    Frame::build(
        kind,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap()
}

fn result(frame: Frame) -> Value {
    assert_eq!(frame.header.ty, FrameType::Response);
    let mut body: Value = serde_json::from_slice(&frame.body).unwrap();
    body.as_object_mut()
        .unwrap()
        .remove("result")
        .expect("missing result")
}

fn assert_route_refusal(reply: Frame, method: &str) {
    assert_eq!(reply.header.ty, FrameType::Error, "{method}");
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["code"], "operator_carrier_required", "{method}");
}

fn assert_request_unknown(body: Value) {
    assert!(
        body == json!({"error": {"code": "request_unknown", "class": "permanent"}}),
        "expected only request_unknown"
    );
}

struct Prepared {
    id: String,
    key_id: String,
    prf_input: [u8; 32],
}

impl Prepared {
    fn seal_params(&self, credential: &[u8]) -> Value {
        let prf = stand_in_prf(credential, &self.prf_input);
        json!({
            "request_id": self.id,
            "credential_id_b64url": URL_SAFE_NO_PAD.encode(credential),
            "prf_output_b64url": URL_SAFE_NO_PAD.encode(prf.expose()),
        })
    }
}

fn stand_in_prf(credential: &[u8], input: &[u8; 32]) -> PrfOutput {
    // This deterministic test double is not WebAuthn. Its fixed-length input
    // suffix means the output depends unambiguously on both fields of the file.
    let mut hash = Sha256::new();
    hash.update(b"passkey e2e test double\0");
    hash.update(credential);
    hash.update(input);
    PrfOutput::new(hash.finalize().into())
}

fn checked_file(
    reply: Value,
    request: &Prepared,
    credential: &[u8],
    status_id: &str,
    key: &RecoveryKey,
    path: &Path,
) -> PrfOutput {
    assert_eq!(reply["recovery_key_id"], status_id);
    assert_eq!(request.key_id, status_id);
    let bytes = URL_SAFE_NO_PAD
        .decode(reply["file_b64url"].as_str().unwrap())
        .unwrap();
    let rest = bytes
        .strip_prefix(b"ck-recovery-passkey/v1\n")
        .expect("not a v1 passkey file");
    assert_eq!(
        &rest[..2],
        &u16::try_from(credential.len()).unwrap().to_be_bytes()
    );
    assert_eq!(bytes.len(), 145 + credential.len());
    fs::write(path, &bytes).unwrap();
    let file = PasskeyFile::from_bytes(bytes).unwrap();
    assert_eq!(file.credential_id(), credential);
    assert_eq!(file.prf_input(), &request.prf_input);
    assert_eq!(file.header_id(), status_id);
    let prf = stand_in_prf(file.credential_id(), file.prf_input());
    assert!(
        file.open(&prf).unwrap().expose() == key.expose(),
        "file opened to the wrong recovery key"
    );
    prf
}

#[tokio::test]
async fn passkey_files_recover_and_import_across_vault_copies() {
    let vault = Vault::bootstrapped("passkey-source");
    let key = RecoveryKey::new([42; 32]);
    let initial_id = recovery::recovery_key_id(&key);
    vault.import_words(&key, &initial_id);
    let id = vault.status_id().unwrap();
    assert_eq!(id, initial_id);
    let master_id = vault.master().key_id().to_hex();

    let mut daemon = Daemon::start(&vault).await;
    let route = daemon.desktop().await;
    let first = daemon.prepare(route).await;
    let second = daemon.prepare(route).await;
    assert_ne!(first.id, second.id);
    assert_ne!(first.prf_input, second.prf_input);

    let old_file = vault.root.join("second.ckrec");
    let credential = b"second\xff\0";
    let reply = daemon
        .seal(route, second.seal_params(credential), true)
        .await;
    let prf = checked_file(reply, &second, credential, &id, &key, &old_file);
    // Take the backup between seals. It must contain exactly the export row
    // for the file used to recover it, not the later export of the first request.
    let before_replace = vault.data_copy("passkey-before-replace");

    let credential = b"first\0";
    let reply = daemon
        .seal(route, first.seal_params(credential), true)
        .await;
    checked_file(
        reply,
        &first,
        credential,
        &id,
        &key,
        &vault.root.join("first.ckrec"),
    );
    daemon.finish().await;
    assert_eq!(vault.status_id().as_deref(), Some(id.as_str()));

    let new_key = vault.create(true);
    let new_id = vault.status_id().unwrap();
    assert_eq!(new_id, recovery::recovery_key_id(&new_key));
    assert_ne!(new_id, id);
    let after_replace = vault.data_copy("passkey-after-replace");

    let wrong_backup = before_replace.data_copy("passkey-wrong-prf");
    let before = wrong_backup.persistent_state();
    let mut wrong_prf = Secret::new(*prf.expose()).into_inner();
    wrong_prf[0] ^= 1;
    assert_cli_refusal(
        wrong_backup.recover(&old_file, &PrfOutput::new(*wrong_prf)),
        13,
        "recovery_input_invalid",
    );
    assert!(
        wrong_backup.persistent_state() == before,
        "wrong PRF wrote to the backup"
    );
    assert!(!wrong_backup.key_path.exists());

    before_replace.assert_recovered(before_replace.recover(&old_file, &prf), &master_id);
    let audit = before_replace.audit();
    let exports: Vec<_> = audit
        .iter()
        .filter(|row| row.op == "recovery_key_passkey_exported")
        .collect();
    let [export] = exports.as_slice() else {
        panic!("expected one passkey export in the recovered audit chain")
    };
    assert_eq!(export.payload_hash.as_deref(), Some(id.as_str()));
    assert_eq!(export.actor, "operator_app:alfonso-desktop");

    let after = after_replace.persistent_state();
    assert_cli_refusal(
        after_replace.recover(&old_file, &prf),
        13,
        "recovery_input_invalid",
    );
    assert!(
        after_replace.persistent_state() == after,
        "stale file wrote to the backup"
    );
    assert!(!after_replace.key_path.exists());

    // Import needs a custody key to open the store. Relocate the key and its
    // source record so import cannot consult or change the original vault.
    fs::copy(&vault.key_path, &after_replace.key_path).unwrap();
    fs::remove_file(after_replace.data.join("key-source")).unwrap();
    resolver::record_resolved_key_source(&ResolverConfig {
        data_dir: after_replace.data.clone(),
        source: KeySource::OperatorPath {
            path: after_replace.key_path.clone(),
        },
    })
    .unwrap();
    let after = after_replace.persistent_state();
    assert_mismatch_before_stdin(
        after_replace.import(&old_file, &new_id, true),
        &after_replace.root,
    );
    assert!(
        after_replace.persistent_state() == after,
        "mismatched import wrote to the backup"
    );

    let target = Vault::bootstrapped("passkey-import-target");
    assert_mismatch_before_stdin(target.import(&old_file, &new_id, false), &target.root);
    assert!(target.status_id().is_none(), "mismatched import kept a key");
    assert_receipt(
        with_passkey_stdin(
            target.import(&old_file, &id.to_ascii_uppercase(), false),
            &prf,
        ),
        &format!("imported {id}\n"),
    );
    assert_eq!(target.status_id().as_deref(), Some(id.as_str()));

    let lowercase = Vault::bootstrapped("passkey-import-lowercase");
    assert!(lowercase.status_id().is_none());
    assert_ne!(
        id,
        id.to_ascii_uppercase(),
        "fixture id must exercise case folding"
    );
    assert_receipt(
        with_passkey_stdin(lowercase.import(&old_file, &id, false), &prf),
        &format!("imported {id}\n"),
    );
    assert_eq!(lowercase.status_id().as_deref(), Some(id.as_str()));
}

#[tokio::test]
async fn passkey_admission_refuses_before_creating_or_claiming_requests() {
    let vault = Vault::bootstrapped("passkey-admission");
    vault.create(false);
    let mut daemon = Daemon::start(&vault).await;
    let desktop = daemon.desktop().await;
    let unstamped = daemon
        .bind(8, Principal::Direct, "desktop", None, None)
        .await;
    let phone = daemon
        .bind(
            9,
            Principal::Reserved {
                module_id: "callosum".into(),
            },
            "fed-phone:11111111111111111111111111111111",
            Some(DESKTOP),
            None,
        )
        .await;
    let scoped = daemon
        .bind(
            10,
            Principal::Direct,
            "desktop",
            Some(DESKTOP),
            Some(ScopeStamp::new(
                Principal::Direct,
                "agent",
                1,
                ScopeKind::Head,
            )),
        )
        .await;
    let before = vault.audit().len();
    let never_issued = json!({
        "request_id": "00000000000000000000000000000000",
        "credential_id_b64url": "YQ",
        "prf_output_b64url": URL_SAFE_NO_PAD.encode([0; 32]),
    });
    for route in [unstamped, phone, scoped] {
        assert_route_refusal(daemon.call(route, SEAL, never_issued.clone()).await, SEAL);
    }
    let oldest = daemon.prepare(desktop).await;
    // A denied prepare must not evict the oldest of four live requests.
    for _ in 0..3 {
        daemon.prepare(desktop).await;
    }
    let params = oldest.seal_params(b"oldest");
    for route in [unstamped, phone, scoped] {
        assert_route_refusal(daemon.call(route, PREPARE, json!({})).await, PREPARE);
        assert_route_refusal(daemon.call(route, PREPARE, json!(false)).await, PREPARE);
        assert_route_refusal(daemon.call(route, SEAL, json!(false)).await, SEAL);
        assert_route_refusal(daemon.call(route, SEAL, params.clone()).await, SEAL);
    }
    assert_eq!(vault.audit().len(), before);
    // If any refused call had inserted or claimed a request, this one would be gone.
    assert!(daemon.seal(desktop, params, true).await["file_b64url"].is_string());
    daemon.finish().await;
    assert_eq!(vault.audit().len(), before + 1);
}

#[tokio::test]
async fn passkey_seal_claims_requests_once_even_before_confirmation() {
    let vault = Vault::bootstrapped("passkey-claim");
    vault.create(false);
    let mut daemon = Daemon::start(&vault).await;
    let desktop = daemon.desktop().await;
    let other = daemon
        .bind(8, Principal::Direct, "desktop", Some(DESKTOP), None)
        .await;
    let before = vault.audit().len();

    // Expiry itself is pinned with an injected clock by
    // passkey_request_alive_below_600000_ms_and_fifth_prepare_evicts.
    let unknown = Prepared {
        id: "00000000000000000000000000000000".into(),
        key_id: String::new(),
        prf_input: [0; 32],
    };
    assert_request_unknown(result(
        daemon
            .call(desktop, SEAL, unknown.seal_params(b"unknown"))
            .await,
    ));

    let declined = daemon.prepare(desktop).await.seal_params(b"declined");
    let reply = daemon.seal(desktop, declined.clone(), false).await;
    assert!(
        reply
            == json!({"error": {
                "code": "approval_declined", "class": "permanent", "reason": "person",
                "detail": {"causes": [{"code": "approval_declined", "group": "permission", "started": "no"}]}
            }}),
        "decline must return only the refusal, not a file"
    );
    assert_request_unknown(result(daemon.call(desktop, SEAL, declined).await));
    assert_eq!(vault.audit().len(), before, "a decline wrote an audit row");

    let oldest = daemon.prepare(desktop).await;
    for _ in 0..3 {
        daemon.prepare(desktop).await;
    }
    let latest = daemon.prepare(desktop).await;
    assert_request_unknown(result(
        daemon
            .call(desktop, SEAL, oldest.seal_params(b"evicted"))
            .await,
    ));

    let params = latest.seal_params(b"interleaved");
    let first = daemon.send(desktop, SEAL, params.clone()).await;
    // Keep the first confirmation in flight until the other route has tried
    // to claim the very same request; no timer is needed to order the calls.
    let confirmation = daemon.read_confirmation(desktop).await;
    assert_request_unknown(result(daemon.call(other, SEAL, params.clone()).await));
    assert_eq!(vault.audit().len(), before);
    daemon.answer_confirmation(confirmation, true).await;
    let reply = result(daemon.reply(desktop, first).await);
    assert!(reply["file_b64url"].is_string());
    assert_request_unknown(result(daemon.call(desktop, SEAL, params).await));
    daemon.finish().await;
    assert_eq!(vault.audit().len(), before + 1);
}
