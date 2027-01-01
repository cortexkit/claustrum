#![cfg(unix)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/recovery_lock_cover_cli.rs"]
mod recovery_lock_cover_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use common::{control_rpc, raw_route_frame, read_frame_timeout, tmp_root, Route, SETUP_TIMEOUT};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::AuditEntry,
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, lock_row::LockSetActor, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, KeySource, ResolverConfig},
    secret::Secret,
    store::{read_audit_read_only, EncryptedStore},
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fmt::Write as _, fs, net::Ipv4Addr, path::PathBuf, process::Command as StdCommand};
use subc_protocol::{
    manifest::{ManagementOperationKind, ProviderRole},
    peer::{CallerAttestation, CallerClaim, CallerOrigin, OperatorApp, RouteBindPeer},
    session::{ModuleControlRequest, ModuleControlResponse},
    BindIdentity, Flags, Frame, FrameType, ModuleHelloBody, Principal, Priority, RouteTarget,
    PROTOCOL_VERSION,
};
use subc_transport::{authenticate_server, connection_file, write_frame, ConnectionInfo, Endpoint};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};

const METHOD: &str = "recovery.derived_key";
const LOCK_CONFIRM: &str = "recovery.lock_confirm";
const PURPOSE: &str = "engram/recovery-copy/v1";
const SERVED: &str = "recovery_derived_key_served";

struct Vault {
    root: TestTempDir,
    config: ResolverConfig,
    descriptor: StorageDescriptor,
    key_path: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let vault = Self::empty(label);
        let master = resolver::bootstrap(&vault.config).unwrap();
        let sqlite = credentials_core::test_support::open_ready_sqlite(&vault.descriptor).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        drop(EncryptedStore::open(sqlite, master).unwrap());
        vault
    }

    fn empty(label: &str) -> Self {
        let root = tmp_root(label);
        let path = root.canonicalize().unwrap();
        let data_dir = path.join("vault");
        let key_path = path.join("master.key");
        let config = ResolverConfig {
            data_dir: data_dir.clone(),
            source: KeySource::OperatorPath {
                path: key_path.clone(),
            },
        };
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_str().unwrap().into(),
            },
        };
        Self {
            root,
            config,
            descriptor,
            key_path,
        }
    }

    fn master(&self) -> MasterKey {
        resolver::resolve(&self.config, None).unwrap()
    }

    fn store(&self) -> EncryptedStore {
        EncryptedStore::open_for_recovery(open_sqlite(&self.descriptor).unwrap(), self.master())
            .unwrap()
    }

    fn keep(&self, key: &RecoveryKey) {
        let store = self.store();
        store
            .stage_recovery_key(RecoveryChange::Created, key)
            .unwrap();
        store
            .publish_recovery_wrap(&self.config.data_dir, key)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn sql(&self, sql: &str) {
        rusqlite::Connection::open(self.config.data_dir.join("store.db"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn audit(&self) -> Vec<AuditEntry> {
        read_audit_read_only(&self.config.data_dir.join("store.db"), None).unwrap()
    }

    fn command(&self, args: &[&str]) -> StdCommand {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .args(args)
            .arg("--data-dir")
            .arg(&self.config.data_dir)
            .arg("--key-path")
            .arg(&self.key_path);
        command
    }

    fn import(&self, words: &str, id: &str) {
        let command = self.command(&["recovery-key", "import", "--expect-id", id]);
        let input = Secret::new(format!("{words}\r"));
        let (status, screen) = terminal_cli::run(
            command,
            &[("Recovery words (hidden): ", input.expose().as_bytes(), true)],
        );
        let screen = Secret::new(screen);
        assert!(status.success(), "word import did not succeed: {status}");
        assert!(screen.expose().ends_with(&format!("imported {id}\r\n")));
    }

    fn create(&self, replace: bool) -> (Secret<String>, String) {
        let mut command = self.command(&["recovery-key", "create", "--format", "lines"]);
        if replace {
            command.arg("--replace");
        }
        let (status, screen) = terminal_cli::run(command, &[]);
        let screen = Secret::new(screen);
        assert!(status.success(), "create failed: {status}");
        let mut lines = screen.expose().lines();
        let words = lines
            .find(|line| line.split_whitespace().count() == 24)
            .expect("missing 24-word line");
        let key = recovery::read_words(|input| {
            input.push_str(words);
            Ok(words.len())
        })
        .expect("created words did not decode");
        (
            Secret::new(words.to_owned()),
            recovery::recovery_key_id(&key),
        )
    }

    fn verify_audit(&self) {
        let result = self.command(&["verify-audit"]).output().unwrap();
        assert!(result.status.success());
        assert!(String::from_utf8(result.stdout).unwrap().contains("intact"));
    }

    fn relocated_copy(&self) -> Self {
        let copy = Self::empty("recovery-audit-relocated");
        let source = &self.config.data_dir;
        let target = &copy.config.data_dir;
        fs::create_dir(target).unwrap();
        let busy: i64 = rusqlite::Connection::open(source.join("store.db"))
            .unwrap()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .unwrap();
        assert_eq!(busy, 0, "snapshot checkpoint did not finish");
        for file in ["store.db", "key-source"] {
            fs::copy(source.join(file), target.join(file)).unwrap();
        }
        let wraps = source.join("recovery");
        let copied_wraps = target.join("recovery");
        fs::create_dir(&copied_wraps).unwrap();
        fs::set_permissions(&copied_wraps, fs::metadata(&wraps).unwrap().permissions()).unwrap();
        for file in fs::read_dir(wraps).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), copied_wraps.join(file.file_name())).unwrap();
        }
        copy
    }

    async fn start(&self) -> Daemon {
        // Stand in for the supervisor; the binary performs production startup, bind and dispatch.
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
        let path = self.root.join("connection.json");
        connection_file::write_atomic(&path, &connection).unwrap();
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum")));
        command
            .env_clear()
            .env("HOME", self.root.canonicalize().unwrap())
            .arg("--subc")
            .arg(path);
        let mut child = Command::from(command).kill_on_drop(true).spawn().unwrap();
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
        let manifest = serde_json::from_slice::<ModuleHelloBody>(&hello.body)
            .unwrap()
            .manifest;
        let [ProviderRole::ManagementSurface { operations, .. }, ..] = manifest.provides.as_slice()
        else {
            panic!("expected a management surface");
        };
        for method in [METHOD, LOCK_CONFIRM] {
            let kinds: Vec<_> = operations
                .iter()
                .filter(|op| op.name == method)
                .map(|op| &op.kind)
                .collect();
            assert_eq!(kinds, [&ManagementOperationKind::Mutate]);
        }

        let ack = json!({
            "negotiated_ver": PROTOCOL_VERSION,
            "subc_ops": ["operator.confirm"],
            "subc_capabilities": ["operator-confirm-answer-at/v1"],
            "storage": self.descriptor,
        });
        write_frame(
            &mut peer,
            &control_frame(
                FrameType::HelloAck,
                hello.header.corr,
                serde_json::to_vec(&ack).unwrap(),
            ),
        )
        .await
        .unwrap();
        Daemon {
            child,
            peer,
            lock_asks: None,
        }
    }
}

struct Daemon {
    child: Child,
    peer: TcpStream,
    /// What the vault has to ask about a waiting key, if it isn't the usual question.
    lock_asks: Option<String>,
}

impl Daemon {
    async fn bind(
        &mut self,
        channel: u16,
        principal: Principal,
        claim: Option<CallerClaim>,
    ) -> Route {
        self.bind_route(channel, principal, claim, false).await
    }

    async fn desktop(&mut self, channel: u16) -> Route {
        self.bind_route(channel, Principal::Direct, None, true)
            .await
    }

    async fn bind_route(
        &mut self,
        channel: u16,
        principal: Principal,
        claim: Option<CallerClaim>,
        desktop: bool,
    ) -> Route {
        let route = Route { channel, epoch: 1 };
        let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch: route.epoch,
            target: RouteTarget::ManagementSurface {
                module_id: MODULE_ID.into(),
            },
            identity: BindIdentity::new("recovery-test", "test"),
            principal: Some(principal),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        })
        .unwrap();
        if desktop {
            let stamp = RouteBindPeer::new()
                .with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1)));
            bind.as_object_mut().unwrap().extend(
                serde_json::to_value(stamp)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .clone(),
            );
        }
        if let Some(claim) = claim {
            let caller = CallerAttestation::new(
                "recovery-test",
                1,
                1,
                claim,
                false,
                CallerOrigin::Release,
                "approved",
            )
            .unwrap();
            bind["caller"] = serde_json::to_value(caller).unwrap();
        }
        let reply = control_rpc(&mut self.peer, u64::from(channel), bind).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert!(matches!(
            serde_json::from_slice::<ModuleControlResponse>(&reply.body).unwrap(),
            ModuleControlResponse::RouteBindAck {}
        ));
        route
    }

    async fn engram(&mut self) -> Route {
        self.bind(7, reserved("engram"), Some(CallerClaim::Own))
            .await
    }

    async fn call(&mut self, route: Route, params: Value) -> Value {
        serde_json::from_slice(&self.call_body(route, request(params)).await)
            .expect("derived-key reply must be JSON")
    }

    async fn sync_lock(&mut self, route: Route, params: Value) -> Value {
        let reply = self
            .call_body(
                route,
                json!({"method": "recovery.lock_sync", "params": params}),
            )
            .await;
        serde_json::from_slice(&reply).expect("lock-sync reply must be JSON")
    }

    async fn lock_status(&mut self, route: Route) -> Value {
        let body = self
            .call_body(route, json!({"method":"recovery.status", "params":{}}))
            .await;
        serde_json::from_slice::<Value>(&body).unwrap()["result"].clone()
    }

    async fn confirm_lock(&mut self, route: Route, pair: &Value) -> Value {
        let body = self
            .call_body(route, json!({"method":LOCK_CONFIRM, "params":pair}))
            .await;
        serde_json::from_slice(&body).unwrap()
    }

    async fn lock_question(&mut self, route: Route, pair: &Value) -> u64 {
        self.lock_question_for(
            route,
            pair,
            json!({"method":LOCK_CONFIRM, "params":pair}),
            true,
        )
        .await
    }

    async fn lock_question_for(
        &mut self,
        route: Route,
        pair: &Value,
        request: Value,
        desktop: bool,
    ) -> u64 {
        let request = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            route.channel,
            route.epoch,
            LOCK_QUESTION_CORR,
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        write_frame(&mut self.peer, &request).await.unwrap();
        let prompt = read_frame_timeout(&mut self.peer).await;
        assert_eq!(
            prompt.header.ty,
            FrameType::Request,
            "expected a local confirmation question, got {}",
            String::from_utf8_lossy(&prompt.body)
        );
        assert_eq!((prompt.header.channel, prompt.header.epoch), (0, 0));
        let id = pair["recovery_key_id"].as_str().unwrap();
        let mut expected = json!({
            "op":"operator.confirm",
            "summary":self.lock_asks.clone().unwrap_or_else(|| format!(
                "Let your account's recovery key ({id}) open this computer's backup, too?"
            )),
            "route_channel":route.channel, "route_epoch":route.epoch,
        });
        if desktop {
            expected["answer_at"] = json!("this_computer");
        }
        assert_eq!(
            serde_json::from_slice::<Value>(&prompt.body).unwrap(),
            expected
        );
        prompt.header.corr
    }

    async fn signed_admin(&mut self, route: Route, vault: &Vault, op: &Value) -> Value {
        use credentials_core::{
            admin_auth::{AdminMacKey, TranscriptParts},
            enrollment::decode_lower_hex_32,
        };

        let challenge = self
            .call_body(route, json!({"method":"admin.challenge"}))
            .await;
        let challenge = &serde_json::from_slice::<Value>(&challenge).unwrap()["result"];
        let nonce = decode_lower_hex_32(challenge["nonce_hex"].as_str().unwrap()).unwrap();
        let vault_id = decode_lower_hex_32(challenge["vault_id_hex"].as_str().unwrap()).unwrap();
        let key = vault.master();
        assert_eq!(challenge["key_id_hex"], key.key_id().to_hex());
        let op_body = op.to_string();
        let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
            vault_id: &vault_id,
            key_id: key.key_id(),
            nonce: &nonce,
            op_body: op_body.as_bytes(),
        });
        let tag_hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
        json!({"method":"admin.op", "params":{"op_body":op_body, "tag_hex":tag_hex}})
    }

    async fn answer_lock_question(
        &mut self,
        route: Route,
        prompt: u64,
        kind: FrameType,
        body: Value,
    ) -> Value {
        let reply = control_frame(kind, prompt, serde_json::to_vec(&body).unwrap());
        write_frame(&mut self.peer, &reply).await.unwrap();
        let reply = read_frame_timeout(&mut self.peer).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(
            (reply.header.channel, reply.header.epoch, reply.header.corr),
            (route.channel, route.epoch, LOCK_QUESTION_CORR)
        );
        serde_json::from_slice(&reply.body).unwrap()
    }

    async fn call_body(&mut self, route: Route, request: Value) -> Vec<u8> {
        let reply = raw_route_frame(&mut self.peer, route, 99, request).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(reply.header.channel, route.channel);
        assert_eq!(reply.header.epoch, route.epoch);
        reply.body
    }

    async fn finish(mut self) {
        write_frame(
            &mut self.peer,
            &control_frame(FrameType::Goodbye, 100, Vec::new()),
        )
        .await
        .unwrap();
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

fn control_frame(kind: FrameType, corr: u64, body: Vec<u8>) -> Frame {
    Frame::build(
        kind,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        body,
    )
    .unwrap()
}

fn reserved(module_id: &str) -> Principal {
    Principal::Reserved {
        module_id: module_id.into(),
    }
}

fn params() -> Value {
    json!({"purpose": PURPOSE})
}

fn request(params: Value) -> Value {
    json!({"method": METHOD, "params": params})
}

fn assert_refusal(reply: Value, code: &str, class: &str) {
    assert!(
        reply == json!({"result": {"error": {"code": code, "class": class}}}),
        "expected only the {code}/{class} result refusal"
    );
}

const LOCK_ACCOUNT: &str = "01K00000000000000000000080";
const OTHER_ACCOUNT: &str = "01K00000000000000000000081";
const LOCK_QUESTION_CORR: u64 = 123;

fn lock_params(account: &str, entries: Vec<Value>) -> Value {
    json!({
        "purpose": "engram/recovery-lock/v1", "account_id": account,
        "copy_recovery_key_id": null, "entries": entries, "can_add": false,
    })
}

impl Vault {
    fn machine_path(&self) -> PathBuf {
        self.root
            .join(".local/state/cortexkit/account/machine.json")
    }

    fn sign_in(&self, account: &str) {
        use credentials_core::{
            record::{CredentialKind, VaultRecord},
            signing::public_key_ed25519,
            test_support::secret_page::ed25519_pem,
        };
        use std::{io::Write, os::unix::fs::OpenOptionsExt};

        const VAULT_KEY: &str = "signing:ck-account-machine:1";
        let pem = ed25519_pem([0x15; 32]);
        let public = public_key_ed25519(&pem).unwrap().public_key_hex;
        let path = self.machine_path();
        if !path.exists() {
            self.store()
                .create(
                    VAULT_KEY,
                    &VaultRecord::new_static(
                        CredentialKind::SigningKey,
                        "Test machine",
                        pem.into_bytes(),
                        None,
                    ),
                )
                .unwrap();
            fs::create_dir_all(path.parent().unwrap()).unwrap();
        }
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(
                json!({
                    "account": account, "key_id": "01MCC5RM006NDK01XD1WTB7Z1P",
                    "label": "Test machine", "public_key_hex": public, "vault_key_id": VAULT_KEY,
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap();
    }

    fn lock_path(&self) -> PathBuf {
        self.config.data_dir.join("recovery").join(format!(
            "master-key.{}.locked",
            self.master().key_id().to_hex()
        ))
    }

    fn lock_entries(&self) -> usize {
        self.audit()
            .iter()
            .filter(|row| row.op == "recovery_lock_set")
            .count()
    }
}

fn lock_entry(account: &str, key: &RecoveryKey) -> Value {
    json!(recovery::lock_entry::LockEntry::build(account, key, None, None).unwrap())
}

fn lock_confirm_admin(pair: &Value) -> Value {
    json!({
        "op":"admin.recovery_lock_confirm", "v":1,
        "recovery_key_id":pair["recovery_key_id"], "entry_sha256":pair["entry_sha256"],
    })
}

fn foreign_lock_halves(claimed_id: &str, key: &RecoveryKey) -> Value {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    use credentials_core::{enrollment::decode_lower_hex_32, signing};

    let entry = recovery::lock_entry::LockEntry::build(LOCK_ACCOUNT, key, None, None).unwrap();
    let mut body: Value = serde_json::from_slice(&entry.body_bytes()).unwrap();
    let pem = credentials_core::test_support::secret_page::ed25519_pem([0x45; 32]);
    let public = signing::public_key_ed25519(&pem).unwrap().public_key_hex;
    body["sign_ed25519"] = json!(URL_SAFE_NO_PAD.encode(decode_lower_hex_32(&public).unwrap()));
    body["recovery_key_id"] = json!(claimed_id);
    // The test body has only ASCII strings and null, so sorted compact JSON is canonical.
    let body = serde_json::to_vec(&body).unwrap();
    let input = [b"claustrum/recovery-lock/v1\0".as_slice(), &body].concat();
    let signature = signing::sign_ed25519(&pem, &input).unwrap();
    let signature = STANDARD.decode(signature.signature_b64).unwrap();
    json!({
        "body_b64url":URL_SAFE_NO_PAD.encode(body),
        "signature_b64url":URL_SAFE_NO_PAD.encode(signature),
        "previous_signature_b64url":null,
    })
}

fn coverage_members(mut status: Value) -> Value {
    status.as_object_mut().unwrap().retain(|member, _| {
        matches!(
            member.as_str(),
            "recovery_opens_with" | "recovery_lock" | "recovery_lock_waiting"
        )
    });
    status
}

#[tokio::test]
async fn recovery_lock_wire_samples_match_the_live_daemon() {
    let vault = Vault::new("lock-wire-samples");
    let own = RecoveryKey::new([0x42; 32]);
    let other = RecoveryKey::new([0x43; 32]);
    let own_id = recovery::recovery_key_id(&own);
    let other_id = recovery::recovery_key_id(&other);
    vault.keep(&own);
    vault.sign_in(LOCK_ACCOUNT);
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let desktop = daemon.desktop(8).await;
    let direct = daemon.bind(9, Principal::Direct, None).await;
    let mut sync_samples = Vec::new();
    for (state, entries, can_add) in [
        ("waiting", vec![], false),
        ("waiting", vec![], true),
        ("covered", vec![lock_entry(LOCK_ACCOUNT, &own)], false),
        (
            "wrong_entry",
            vec![foreign_lock_halves(&own_id, &other)],
            false,
        ),
        (
            "needs_person",
            vec![lock_entry(LOCK_ACCOUNT, &other)],
            false,
        ),
    ] {
        let mut params = lock_params(LOCK_ACCOUNT, entries);
        let mut expected = json!({"result":{"state":state,"opens_with":[own_id]}});
        if can_add {
            params["can_add"] = json!(true);
            params["copy_recovery_key_id"] = json!(own_id);
            expected["result"]["add"] = lock_entry(LOCK_ACCOUNT, &own);
        }
        let reply = daemon.sync_lock(engram, params.clone()).await;
        assert_eq!(reply, expected);
        let status = coverage_members(daemon.lock_status(desktop).await);
        let admin = daemon
            .signed_admin(direct, &vault, &json!({"op":"admin.status","v":1}))
            .await;
        let bytes = daemon.call_body(direct, admin).await;
        let admin = &serde_json::from_slice::<Value>(&bytes).unwrap()["result"];
        assert_eq!(status, coverage_members(admin.clone()));
        sync_samples.push(json!({
            "request":{"method":"recovery.lock_sync","params":params},
            "response":reply, "status":status,
        }));
    }
    let pair = sync_samples.last().unwrap()["status"]["recovery_lock_waiting"].clone();
    assert_eq!(pair["recovery_key_id"], other_id);
    let op = lock_confirm_admin(&pair);
    let admin = daemon.signed_admin(direct, &vault, &op).await;
    let prompt = daemon.lock_question_for(direct, &pair, admin, false).await;
    let response = daemon
        .answer_lock_question(direct, prompt, FrameType::Response, yes_here())
        .await;
    assert_eq!(response, json!({"result":{"recovery_key_id":other_id}}));
    let status = coverage_members(daemon.lock_status(desktop).await);
    assert_eq!(status, json!({"recovery_opens_with":[own_id,other_id]}));
    daemon.finish().await;

    let samples = json!({
        "recovery.lock_sync":sync_samples,
        "admin.recovery_lock_confirm":{"op_body":op,"response":response,"status":status},
    });
    let mut bytes = serde_json::to_vec_pretty(&samples).unwrap();
    bytes.push(b'\n');
    let sums = format!("{:x}  samples.json\n", Sha256::digest(&bytes));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/recovery-lock-v1");
    for (file, output) in [
        ("samples.json", bytes.as_slice()),
        ("SHA256SUMS", sums.as_bytes()),
    ] {
        let path = dir.join(file);
        if std::env::var("CK_EMIT_RECOVERY_LOCK_FIXTURES").as_deref() == Ok("1") {
            fs::write(&path, output).unwrap();
        } else {
            assert_eq!(
                fs::read(path).unwrap(),
                output,
                "fixture bytes changed: {file}"
            );
        }
    }
}

#[tokio::test]
async fn lock_sync_refuses_in_order_and_repairs_only_after_admission_and_checks() {
    let vault = Vault::new("lock-sync-refusals");
    let key = RecoveryKey::new([0x42; 32]);
    vault.keep(&key);
    vault.sign_in(LOCK_ACCOUNT);
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let direct = daemon.bind(8, Principal::Direct, None).await;
    let valid = lock_params(LOCK_ACCOUNT, vec![lock_entry(LOCK_ACCOUNT, &key)]);
    let covered =
        json!({"result": {"state": "covered", "opens_with": [recovery::recovery_key_id(&key)]}});
    assert_eq!(daemon.sync_lock(engram, valid.clone()).await, covered);
    assert_eq!(vault.lock_entries(), 1);
    let path = vault.lock_path();
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"damaged").unwrap();

    vault.sql("INSERT INTO vault_secrets(name, key_id, envelope)
               SELECT 'recovery_key_pending', key_id, X'00' FROM vault_secrets WHERE name = 'recovery_key'");
    assert_refusal(
        daemon.sync_lock(direct, Value::Null).await,
        "not_found",
        "permanent",
    );
    for bearer in ["handle", "enrollment_token"] {
        let mut params = valid.clone();
        params[bearer] = Value::Null;
        assert_refusal(
            daemon.sync_lock(engram, params).await,
            "not_found",
            "permanent",
        );
    }
    let mut unknown_member = valid.clone();
    unknown_member["extra"] = json!(false);
    let invalid_base64 = lock_params(
        LOCK_ACCOUNT,
        vec![json!({
            "body_b64url": "%%%", "signature_b64url": "", "previous_signature_b64url": null
        })],
    );
    let mut missing_envelope_field = valid.clone();
    missing_envelope_field["entries"][0]
        .as_object_mut()
        .unwrap()
        .remove("previous_signature_b64url");
    for invalid in [
        Value::Null,
        unknown_member,
        invalid_base64,
        missing_envelope_field,
    ] {
        assert_refusal(
            daemon.sync_lock(engram, invalid).await,
            "invalid_params",
            "permanent",
        );
    }
    let machine = vault.machine_path();
    let signed_out = machine.with_extension("saved");
    fs::rename(&machine, &signed_out).unwrap();
    assert_refusal(
        daemon.sync_lock(engram, valid.clone()).await,
        "recovery_change_unfinished",
        "transient",
    );
    vault.sql("DELETE FROM vault_secrets WHERE name = 'recovery_key_pending'");
    assert_refusal(
        daemon.sync_lock(engram, valid.clone()).await,
        "account_unknown",
        "transient",
    );
    fs::rename(&signed_out, &machine).unwrap();

    vault.sql("CREATE TABLE original_recovery_key AS SELECT envelope FROM vault_secrets WHERE name = 'recovery_key';
               UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key'");
    assert_refusal(
        daemon
            .sync_lock(engram, lock_params(OTHER_ACCOUNT, vec![]))
            .await,
        "account_mismatch",
        "permanent",
    );
    assert_refusal(
        daemon.sync_lock(engram, valid.clone()).await,
        "recovery_key_unreadable",
        "permanent",
    );
    assert_eq!(fs::read(&path).unwrap(), b"damaged");
    assert_eq!(vault.lock_entries(), 1);

    vault.sql("UPDATE vault_secrets SET envelope = (SELECT envelope FROM original_recovery_key) WHERE name = 'recovery_key';
               DROP TABLE original_recovery_key");
    assert_eq!(daemon.sync_lock(engram, valid).await, covered);
    let repaired = fs::read(&path).unwrap();
    assert_eq!(repaired.len(), original.len());
    assert_ne!(repaired, original, "repair reseals the file");
    let recovery::lock_file::LockRead::Present(file) =
        recovery::lock_file::read_lock_file(&vault.config.data_dir, vault.master().key_id())
            .unwrap()
    else {
        panic!("repaired lock file did not parse");
    };
    assert_eq!(file.open(&key).unwrap().key_id(), vault.master().key_id());
    assert_eq!(vault.lock_entries(), 1);

    vault.sql("ALTER TABLE recovery_lock RENAME TO inaccessible_lock");
    assert_refusal(
        daemon
            .sync_lock(engram, lock_params(LOCK_ACCOUNT, vec![]))
            .await,
        "store_error",
        "transient",
    );
    assert_eq!(fs::read(&path).unwrap(), repaired);
    vault.sql("ALTER TABLE inaccessible_lock RENAME TO recovery_lock");

    vault.sign_in(OTHER_ACCOUNT);
    assert_refusal(
        daemon
            .sync_lock(engram, lock_params(LOCK_ACCOUNT, vec![]))
            .await,
        "account_mismatch",
        "permanent",
    );
    assert!(!path.exists());
    assert_eq!(vault.lock_entries(), 1);
    daemon.finish().await;
    assert!(vault.store().read_recovery_lock().unwrap().is_none());
}

#[tokio::test]
async fn lock_sync_startup_drops_the_old_account_before_repairing_after_rotation() {
    let vault = Vault::new("lock-sync-account-switch");
    let key = RecoveryKey::new([0x42; 32]);
    vault.keep(&key);
    vault.sign_in(LOCK_ACCOUNT);
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    assert_eq!(
        daemon
            .sync_lock(
                engram,
                lock_params(LOCK_ACCOUNT, vec![lock_entry(LOCK_ACCOUNT, &key)])
            )
            .await["result"]["state"],
        "covered"
    );
    daemon.finish().await;
    let old = vault.lock_path();
    assert!(old.is_file());
    assert!(vault
        .command(&["rotate-master-key"])
        .output()
        .unwrap()
        .status
        .success());
    let rotated = vault.lock_path();
    assert_ne!(rotated, old);
    assert!(rotated.is_file());
    let temporary = rotated.with_file_name(format!(
        ".{}.tmp",
        rotated.file_name().unwrap().to_str().unwrap()
    ));
    fs::copy(&rotated, &temporary).unwrap();
    fs::write(&rotated, b"damaged").unwrap();
    // Repairing for the old account would write its file and then try to update
    // the row. Refuse that update so a misordered startup cannot quietly pass.
    vault.sql(
        "CREATE TRIGGER reject_old_account_repair BEFORE UPDATE ON recovery_lock
               BEGIN SELECT RAISE(ABORT, 'repaired for old account'); END;",
    );
    vault.sign_in(OTHER_ACCOUNT);
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    assert!(!old.exists());
    assert!(!rotated.exists());
    assert!(!temporary.exists());
    assert!(rotated.with_extension("wrapped").is_file());
    let rows: i64 = rusqlite::Connection::open(vault.config.data_dir.join("store.db"))
        .unwrap()
        .query_row("SELECT count(*) FROM recovery_lock", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0, "startup must remove the old account row");

    let new_account_entry = lock_entry(OTHER_ACCOUNT, &RecoveryKey::new([0x43; 32]));
    let reply = daemon
        .sync_lock(engram, lock_params(OTHER_ACCOUNT, vec![new_account_entry]))
        .await;
    assert_eq!(
        reply,
        json!({"result": {"state": "waiting", "opens_with": [recovery::recovery_key_id(&key)]}})
    );
    assert!(!rotated.exists());
    assert_eq!(vault.lock_entries(), 1);
    daemon.finish().await;
    let row = vault.store().read_recovery_lock().unwrap().unwrap();
    assert_eq!(row.account_id, OTHER_ACCOUNT);
    assert!(row.accepted.is_none());
    assert!(row.waiting.is_none());
}

#[tokio::test]
async fn a_lock_file_that_cannot_be_repaired_does_not_keep_the_vault_from_starting() {
    let vault = Vault::new("lock-sync-unrepairable");
    let key = RecoveryKey::new([0x42; 32]);
    vault.keep(&key);
    vault.sign_in(LOCK_ACCOUNT);
    let call = || lock_params(LOCK_ACCOUNT, vec![lock_entry(LOCK_ACCOUNT, &key)]);
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    assert_eq!(
        daemon.sync_lock(engram, call()).await["result"]["state"],
        "covered"
    );
    daemon.finish().await;
    // No file can be renamed over a folder that isn't empty.
    let path = vault.lock_path();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("in-the-way"), b"").unwrap();

    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    assert_refusal(
        daemon.sync_lock(engram, call()).await,
        "store_error",
        "transient",
    );
    fs::remove_dir_all(&path).unwrap();
    assert_eq!(
        daemon.sync_lock(engram, call()).await["result"]["state"],
        "covered"
    );
    assert!(path.is_file());
    daemon.finish().await;
}

#[tokio::test]
async fn lock_sync_keeps_an_unused_vault_without_a_lock_and_waits_for_an_unloaded_roster() {
    let vault = Vault::new("lock-sync-no-backup");
    vault.sign_in(LOCK_ACCOUNT);
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    assert!(!vault.lock_path().exists());
    assert_eq!(vault.lock_entries(), 0);
    let entry = lock_entry(LOCK_ACCOUNT, &RecoveryKey::new([0x42; 32]));
    let rubbish = json!({"body_b64url": "bm90LWpzb24", "signature_b64url": "", "previous_signature_b64url": null});
    assert_eq!(
        daemon
            .sync_lock(
                engram,
                lock_params(LOCK_ACCOUNT, vec![rubbish.clone(), entry, rubbish])
            )
            .await,
        json!({"result": {"state": "waiting", "opens_with": []}})
    );
    assert!(!vault.lock_path().exists());
    assert_eq!(vault.lock_entries(), 0);
    daemon.finish().await;
    assert!(vault.store().read_recovery_lock().unwrap().is_none());
}

fn yes_here() -> Value {
    json!({
        "op":"operator.confirm", "outcome":"confirmed",
        "answered_at":"this_computer", "interactive":true,
    })
}

async fn waiting_lock() -> (Vault, Daemon, Route, Route, RecoveryKey, Value) {
    waiting_lock_on(true).await
}

/// The account's first key opens the backup already, and another one waits. The first is this
/// computer's own key only if `keeps_first`.
async fn waiting_lock_on(keeps_first: bool) -> (Vault, Daemon, Route, Route, RecoveryKey, Value) {
    let vault = Vault::new("lock-confirm");
    let own = RecoveryKey::new([0x42; 32]);
    let offered = RecoveryKey::new([0x43; 32]);
    if keeps_first {
        vault.keep(&own);
    } else {
        // Without paired computers to ask, the vault wouldn't take a stranger's key by itself.
        let entry = credentials_core::recovery::lock_entry::LockEntry::build(
            LOCK_ACCOUNT,
            &own,
            None,
            None,
        );
        let entry = entry.unwrap().validate(LOCK_ACCOUNT).unwrap();
        vault
            .store()
            .accept_recovery_lock(&vault.config.data_dir, &entry, LockSetActor::Engram)
            .unwrap();
    }
    vault.sign_in(LOCK_ACCOUNT);
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let desktop = daemon.desktop(8).await;
    let accepted = lock_params(LOCK_ACCOUNT, vec![lock_entry(LOCK_ACCOUNT, &own)]);
    assert_eq!(
        daemon.sync_lock(engram, accepted).await["result"]["state"],
        "covered"
    );

    // The accepted entry is not in this history window.
    let waiting = lock_params(LOCK_ACCOUNT, vec![lock_entry(LOCK_ACCOUNT, &offered)]);
    assert_eq!(
        daemon.sync_lock(engram, waiting).await["result"]["state"],
        "needs_person"
    );
    let status = daemon.lock_status(desktop).await;
    assert_eq!(status["recovery_lock"], "needs_person");
    let pair = status["recovery_lock_waiting"].clone();
    assert_eq!(pair["recovery_key_id"], recovery::recovery_key_id(&offered));
    (vault, daemon, engram, desktop, offered, pair)
}

#[tokio::test]
async fn lock_confirm_rechecks_the_exact_waiting_pair_then_accepts_it_after_restart() {
    use credentials_core::recovery::lock_entry::LockEntry;

    let (vault, mut daemon, engram, desktop, offered, first_pair) = waiting_lock().await;
    let old_file = fs::read(vault.lock_path()).unwrap();
    let prompt = daemon.lock_question(desktop, &first_pair).await;

    // Make another body for the same key. Its predecessor isn't the accepted entry.
    let other = RecoveryKey::new([0x44; 32]);
    let predecessor = LockEntry::build(LOCK_ACCOUNT, &other, None, None)
        .unwrap()
        .validate(LOCK_ACCOUNT)
        .unwrap();
    let second =
        LockEntry::build(LOCK_ACCOUNT, &offered, Some(&predecessor), Some(&other)).unwrap();
    assert_eq!(
        daemon
            .sync_lock(engram, lock_params(LOCK_ACCOUNT, vec![json!(second)]))
            .await["result"]["state"],
        "needs_person"
    );
    let second_pair = daemon.lock_status(desktop).await["recovery_lock_waiting"].clone();
    assert_eq!(
        first_pair["recovery_key_id"],
        second_pair["recovery_key_id"]
    );
    assert_ne!(first_pair["entry_sha256"], second_pair["entry_sha256"]);
    assert_refusal(
        daemon
            .answer_lock_question(desktop, prompt, FrameType::Response, yes_here())
            .await,
        "lock_entry_changed",
        "permanent",
    );
    assert_eq!(fs::read(vault.lock_path()).unwrap(), old_file);
    assert_eq!(vault.lock_entries(), 1);
    daemon.finish().await;

    let mut daemon = vault.start().await;
    let desktop = daemon.desktop(8).await;
    assert_eq!(
        daemon.lock_status(desktop).await["recovery_lock_waiting"],
        second_pair
    );
    let prompt = daemon.lock_question(desktop, &second_pair).await;
    let id = recovery::recovery_key_id(&offered);
    assert_eq!(
        daemon
            .answer_lock_question(desktop, prompt, FrameType::Response, yes_here())
            .await,
        json!({"result":{"recovery_key_id":id}})
    );
    let status = daemon.lock_status(desktop).await;
    assert!(status.get("recovery_lock_waiting").is_none());
    assert!(status.get("recovery_lock").is_none());
    assert_eq!(
        status["recovery_opens_with"].as_array().unwrap().last(),
        Some(&json!(id))
    );
    assert_refusal(
        daemon.confirm_lock(desktop, &second_pair).await,
        "lock_entry_changed",
        "permanent",
    );
    let rows = vault.audit();
    let lock_rows: Vec<_> = rows
        .iter()
        .filter(|row| row.op == "recovery_lock_set")
        .collect();
    assert_eq!(lock_rows.len(), 2);
    assert_eq!(lock_rows[1].actor, "operator_app:alfonso-desktop");
    assert_eq!(lock_rows[1].payload_hash.as_deref(), Some(id.as_str()));
    daemon.finish().await;

    let mut daemon = vault.start().await;
    let desktop = daemon.desktop(8).await;
    let status = daemon.lock_status(desktop).await;
    assert!(status.get("recovery_lock_waiting").is_none());
    assert!(status.get("recovery_lock").is_none());
    assert_refusal(
        daemon.confirm_lock(desktop, &second_pair).await,
        "lock_entry_changed",
        "permanent",
    );
    assert_eq!(vault.lock_entries(), 2);
    daemon.finish().await;
    let master = vault.master();
    let recovery::WrapRead::Present(files) =
        recovery::read_wrap_file(&vault.config.data_dir, master.key_id()).unwrap()
    else {
        panic!("expected a recovery file");
    };
    assert_eq!(files.open(&offered).unwrap().key_id(), master.key_id());
}

#[tokio::test]
async fn lock_confirm_refusals_do_not_consume_the_waiting_entry() {
    let (vault, mut daemon, _, desktop, _, pair) = waiting_lock().await;
    let old_file = fs::read(vault.lock_path()).unwrap();
    let unstamped = daemon.bind(9, Principal::Direct, None).await;
    let frame = raw_route_frame(
        &mut daemon.peer,
        unstamped,
        99,
        json!({"method":LOCK_CONFIRM,"params":null}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&frame.body).unwrap()["code"],
        "operator_carrier_required"
    );
    let mut bearer = pair.clone();
    bearer["enrollment_token"] = Value::Null;
    assert_refusal(
        daemon.confirm_lock(desktop, &bearer).await,
        "not_found",
        "permanent",
    );
    let mut invalid = pair.clone();
    invalid["entry_sha256"] = json!("A".repeat(64));
    assert_refusal(
        daemon.confirm_lock(desktop, &invalid).await,
        "invalid_params",
        "permanent",
    );

    let prompt = daemon.lock_question(desktop, &pair).await;
    let refusal = daemon.answer_lock_question(desktop, prompt, FrameType::Error, json!({
        "code":"operator_declined", "message":"person declined", "detail":{"reason":"person"},
    })).await;
    assert_refusal(refusal, "approval_declined", "permanent");
    let prompt = daemon.lock_question(desktop, &pair).await;
    let refusal = daemon.answer_lock_question(desktop, prompt, FrameType::Response, json!({
        "op":"operator.confirm", "outcome":"confirmed", "answered_at":"this_computer", "interactive":false,
    })).await;
    assert_eq!(refusal["result"]["error"]["code"], "approval_unavailable");
    assert_eq!(refusal["result"]["error"]["class"], "transient");

    let prompt = daemon.lock_question(desktop, &pair).await;
    vault.sql("INSERT INTO vault_secrets(name, key_id, envelope)
               SELECT 'recovery_key_pending', key_id, X'00' FROM vault_secrets WHERE name = 'recovery_key'");
    assert_refusal(
        daemon
            .answer_lock_question(desktop, prompt, FrameType::Response, yes_here())
            .await,
        "recovery_change_unfinished",
        "transient",
    );
    vault.sql("DELETE FROM vault_secrets WHERE name = 'recovery_key_pending'");

    let prompt = daemon.lock_question(desktop, &pair).await;
    let signed_out = vault.machine_path().with_extension("signed-out");
    fs::rename(vault.machine_path(), &signed_out).unwrap();
    assert_refusal(
        daemon
            .answer_lock_question(desktop, prompt, FrameType::Response, yes_here())
            .await,
        "account_unknown",
        "transient",
    );
    assert_eq!(fs::read(vault.lock_path()).unwrap(), old_file);
    assert_eq!(vault.lock_entries(), 1);
    assert_eq!(
        daemon.lock_status(desktop).await["recovery_lock_waiting"],
        pair
    );

    fs::rename(signed_out, vault.machine_path()).unwrap();
    let prompt = daemon.lock_question(desktop, &pair).await;
    vault.sign_in(OTHER_ACCOUNT);
    assert_refusal(
        daemon
            .answer_lock_question(desktop, prompt, FrameType::Response, yes_here())
            .await,
        "lock_entry_changed",
        "permanent",
    );
    assert!(!vault.lock_path().exists());
    assert_eq!(vault.lock_entries(), 1);
    let status = daemon.lock_status(desktop).await;
    assert!(status.get("recovery_lock_waiting").is_none());
    assert_eq!(
        status["recovery_opens_with"],
        json!([recovery::recovery_key_id(&RecoveryKey::new([0x42; 32]))])
    );
    daemon.finish().await;
}

#[tokio::test]
async fn a_yes_after_the_app_left_does_not_accept_the_waiting_lock() {
    let (vault, mut daemon, _, desktop, _, pair) = waiting_lock().await;
    let old_file = fs::read(vault.lock_path()).unwrap();
    let prompt = daemon.lock_question(desktop, &pair).await;
    let left = Frame::build(
        FrameType::Goodbye,
        Flags::new(false, Priority::Passive, false),
        desktop.channel,
        desktop.epoch,
        0,
        Vec::new(),
    )
    .unwrap();
    write_frame(&mut daemon.peer, &left).await.unwrap();
    let yes = control_frame(
        FrameType::Response,
        prompt,
        serde_json::to_vec(&yes_here()).unwrap(),
    );
    write_frame(&mut daemon.peer, &yes).await.unwrap();

    let desktop = daemon.desktop(9).await;
    assert_eq!(
        daemon.lock_status(desktop).await["recovery_lock_waiting"],
        pair
    );
    daemon.finish().await;
    assert_eq!(fs::read(vault.lock_path()).unwrap(), old_file);
    assert_eq!(vault.lock_entries(), 1);
}

#[tokio::test]
async fn lock_confirm_only_writes_for_an_authenticated_row_and_repairs_a_failed_commit() {
    use credentials_core::recovery::lock_file::{read_lock_file, LockRead};

    let (vault, mut daemon, _, desktop, offered, pair) = waiting_lock().await;
    let prompt = daemon.lock_question(desktop, &pair).await;
    vault.sql(
        "CREATE TRIGGER stop_acceptance BEFORE UPDATE ON recovery_lock
               WHEN NEW.waiting_entry IS NULL BEGIN SELECT RAISE(FAIL, 'test commit refusal'); END",
    );
    assert_refusal(
        daemon
            .answer_lock_question(desktop, prompt, FrameType::Response, yes_here())
            .await,
        "store_error",
        "transient",
    );
    assert_eq!(
        daemon.lock_status(desktop).await["recovery_lock_waiting"],
        pair
    );
    assert_eq!(vault.lock_entries(), 1);
    let LockRead::Present(file) =
        read_lock_file(&vault.config.data_dir, vault.master().key_id()).unwrap()
    else {
        panic!("expected the repaired lock file");
    };
    assert!(file.open(&RecoveryKey::new([0x42; 32])).is_ok());
    assert!(file.open(&offered).is_err());
    vault.sql("DROP TRIGGER stop_acceptance");

    let prompt = daemon.lock_question(desktop, &pair).await;
    let old_file = fs::read(vault.lock_path()).unwrap();
    vault.sql("UPDATE recovery_lock SET sealed_digest = X'00'");
    assert_refusal(
        daemon
            .answer_lock_question(desktop, prompt, FrameType::Response, yes_here())
            .await,
        "lock_entry_changed",
        "permanent",
    );
    assert_eq!(fs::read(vault.lock_path()).unwrap(), old_file);
    assert_eq!(vault.lock_entries(), 1);
    daemon.finish().await;
}

#[tokio::test]
async fn derived_key_matches_published_vector_and_is_already_audited() {
    let vault = Vault::new("derived-key-vector");
    // The published vector fixes the recovery entropy, not this vault's master key.
    vault.keep(&RecoveryKey::new(std::array::from_fn(|i| i as u8)));
    let vector: Value = serde_json::from_str(include_str!(
        "../../credentials-core/tests/vectors/recovery-key-v1/vectors.json"
    ))
    .unwrap();
    let expected = &vector["outputs"];

    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let before = vault.audit();
    let reply = daemon.call(engram, params()).await;
    assert!(
        reply
            == json!({"result": {
                "key_b64url": expected["key_b64url"],
                "recovery_key_id": expected["recovery_key_id"],
            }}),
        "expected exactly one result envelope with the published vector"
    );
    let after = vault.audit();
    assert_eq!(&after[..before.len()], before);
    let [served] = &after[before.len()..] else {
        panic!("expected one committed audit row")
    };
    assert_eq!(served.op, SERVED);
    assert_eq!(served.actor, "reserved:engram");
    assert!(!served.alarm);
    assert_eq!(served.alarm_reason, None);
    assert_eq!(served.credential_id, None);
    assert_eq!(
        served.payload_hash.as_deref(),
        expected["recovery_key_id"].as_str()
    );
    daemon.finish().await;
    assert_eq!(vault.store().verify_audit_chain().unwrap(), None);
}

#[tokio::test]
async fn derived_key_checks_admission_before_decoding() {
    let vault = Vault::new("derived-key-admission");
    vault.keep(&RecoveryKey::new([0x42; 32]));
    let mut daemon = vault.start().await;
    let mut refused = Vec::new();
    for (channel, principal, claim) in [
        (10, Principal::Direct, None),
        (11, reserved("another-module"), Some(CallerClaim::Own)),
        (12, reserved("engram"), Some(CallerClaim::Relay)),
        (13, reserved("engram"), None),
    ] {
        refused.push(daemon.bind(channel, principal, claim).await);
    }
    let engram = daemon.engram().await;
    let before = vault.audit();
    for route in refused {
        for request in [json!(null), params()] {
            assert_refusal(daemon.call(route, request).await, "not_found", "permanent");
        }
    }
    for bearer in ["handle", "enrollment_token"] {
        assert_refusal(
            daemon.call(engram, json!({bearer: null})).await,
            "not_found",
            "permanent",
        );
        assert_refusal(
            daemon
                .call(engram, json!({"purpose": PURPOSE, bearer: "test"}))
                .await,
            "not_found",
            "permanent",
        );
    }
    assert_eq!(vault.audit(), before);
    daemon.finish().await;
}

#[tokio::test]
async fn derived_key_validates_params_before_reading_the_confirmed_row() {
    let vault = Vault::new("derived-key-unreadable");
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let before = vault.audit();
    for bad in [
        json!(null),
        json!([PURPOSE]),
        json!({}),
        json!({"purpose":42}),
        json!({"purpose":"another-purpose"}),
        json!({"purpose":PURPOSE, "extra":true}),
    ] {
        assert_refusal(
            daemon.call(engram, bad).await,
            "invalid_params",
            "permanent",
        );
    }
    assert_refusal(
        daemon.call(engram, params()).await,
        "no_recovery_key",
        "permanent",
    );
    assert_eq!(vault.audit(), before);
    daemon.finish().await;

    vault.keep(&RecoveryKey::new([0x42; 32]));
    vault.sql("UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key'");
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let before = vault.audit();
    assert_refusal(
        daemon.call(engram, params()).await,
        "recovery_key_unreadable",
        "permanent",
    );
    assert_eq!(vault.audit(), before);
    daemon.finish().await;
}

#[tokio::test]
async fn derived_key_checks_pending_before_confirmed_presence_and_does_not_audit() {
    for confirmed in [false, true] {
        let vault = Vault::new("derived-key-pending");
        if confirmed {
            vault.keep(&RecoveryKey::new([0x42; 32]));
        }
        vault
            .store()
            .stage_recovery_key(RecoveryChange::Imported, &RecoveryKey::new([0x43; 32]))
            .unwrap();
        // An unopenable pending row survives startup heal and still blocks release.
        vault.sql("UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key_pending'");
        let mut daemon = vault.start().await;
        let engram = daemon.engram().await;
        let before = vault.audit();
        assert_refusal(
            daemon.call(engram, json!(null)).await,
            "invalid_params",
            "permanent",
        );
        assert_refusal(
            daemon.call(engram, params()).await,
            "recovery_change_unfinished",
            "transient",
        );
        assert_eq!(vault.audit(), before);
        daemon.finish().await;
    }
}

#[tokio::test]
async fn derived_key_does_not_release_either_field_when_the_audit_append_fails() {
    let vault = Vault::new("derived-key-audit-failure");
    vault.keep(&RecoveryKey::new([0x42; 32]));
    vault.sql(
        "CREATE TRIGGER reject_derived_key_audit BEFORE INSERT ON audit_log
         WHEN NEW.op = 'recovery_derived_key_served'
         BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
    );
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let before = vault.audit();
    assert_refusal(
        daemon.call(engram, params()).await,
        "store_error",
        "transient",
    );
    assert_eq!(vault.audit(), before);
    daemon.finish().await;
}

#[tokio::test]
async fn derived_key_is_identical_after_importing_words_into_an_isolated_vault() {
    let source = Vault::new("derived-key-source");
    let target = Vault::new("derived-key-target");
    assert_ne!(source.master().key_id(), target.master().key_id());
    let key = RecoveryKey::new([0x42; 32]);
    source.keep(&key);
    let words = recovery::encode_words(
        &source
            .store()
            .read_confirmed_recovery_key()
            .unwrap()
            .unwrap(),
    );
    let id = recovery::recovery_key_id(&key);
    target.import(words.expose(), &id);
    assert_eq!(target.audit().last().unwrap().op, "recovery_key_imported");

    let mut daemon = source.start().await;
    let engram = daemon.engram().await;
    let source_reply = daemon.call(engram, params()).await;
    assert_eq!(
        source_reply["result"]["recovery_key_id"].as_str(),
        Some(id.as_str())
    );
    assert!(source_reply["result"]["key_b64url"].is_string());
    daemon.finish().await;

    let mut daemon = target.start().await;
    let engram = daemon.engram().await;
    let target_reply = daemon.call(engram, params()).await;
    assert!(
        target_reply == source_reply,
        "the imported words must give the same result"
    );
    daemon.finish().await;
}

#[tokio::test]
async fn derived_key_wire_samples_match_the_live_daemon() {
    let vault = Vault::new("derived-key-wire-samples");
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let other = daemon
        .bind(8, reserved("another-module"), Some(CallerClaim::Own))
        .await;
    let req = request(params());
    let mut samples = vec![("request".to_owned(), serde_json::to_vec(&req).unwrap())];
    for (code, class, route, body) in [
        ("not_found", "permanent", other, req.clone()),
        (
            "invalid_params",
            "permanent",
            engram,
            request(json!({"purpose": "another-purpose"})),
        ),
        ("no_recovery_key", "permanent", engram, req.clone()),
    ] {
        let bytes = daemon.call_body(route, body).await;
        assert_refusal(serde_json::from_slice(&bytes).unwrap(), code, class);
        samples.push((code.to_owned(), bytes));
    }
    daemon.finish().await;

    let vector: Value = serde_json::from_str(include_str!(
        "../../credentials-core/tests/vectors/recovery-key-v1/vectors.json"
    ))
    .unwrap();
    vault.keep(&RecoveryKey::new(std::array::from_fn(|i| i as u8)));
    let mut daemon = vault.start().await;
    let engram = daemon.engram().await;
    let success = daemon.call_body(engram, req.clone()).await;
    let reply: Value = serde_json::from_slice(&success).unwrap();
    let expected = &vector["outputs"];
    assert!(
        reply
            == json!({"result": {
                "key_b64url": expected["key_b64url"],
                "recovery_key_id": expected["recovery_key_id"],
            }}),
        "only the fixed synthetic vector may be recorded"
    );
    samples.push(("success".to_owned(), success));
    samples.push((
        "derivation".to_owned(),
        serde_json::to_vec(&json!({
            "purpose": req["params"]["purpose"],
            "recovery_key_hex": vector["inputs"]["recovery_key_hex"],
            "key_b64url": reply["result"]["key_b64url"],
            "recovery_key_id": reply["result"]["recovery_key_id"],
        }))
        .unwrap(),
    ));

    for (code, class, sql) in [
        (
            "store_error",
            "transient",
            "CREATE TRIGGER reject_derived_key_audit BEFORE INSERT ON audit_log
             WHEN NEW.op = 'recovery_derived_key_served'
             BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
        ),
        (
            "recovery_change_unfinished",
            "transient",
            "DROP TRIGGER reject_derived_key_audit;
             INSERT INTO vault_secrets (name, key_id, envelope)
             SELECT 'recovery_key_pending', key_id, X'00' FROM vault_secrets
             WHERE name = 'recovery_key';",
        ),
        (
            "recovery_key_unreadable",
            "permanent",
            "DELETE FROM vault_secrets WHERE name = 'recovery_key_pending';
             UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key';",
        ),
    ] {
        vault.sql(sql);
        let bytes = daemon.call_body(engram, req.clone()).await;
        assert_refusal(serde_json::from_slice(&bytes).unwrap(), code, class);
        samples.push((code.to_owned(), bytes));
    }
    daemon.finish().await;

    samples.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/recovery-derived-key-v1");
    let emit = std::env::var("CK_EMIT_RECOVERY_DERIVED_KEY_FIXTURES").as_deref() == Ok("1");
    let compare_or_emit = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        if emit {
            fs::write(&path, bytes).unwrap();
        } else {
            let pinned = fs::read(&path).unwrap_or_else(|err| panic!("read {name}: {err}"));
            assert!(pinned == bytes, "fixture bytes changed: {name}");
        }
    };
    let mut checksums = String::new();
    for (name, bytes) in samples {
        let file = format!("{name}.json");
        writeln!(checksums, "{:x}  {file}", Sha256::digest(&bytes)).unwrap();
        compare_or_emit(&file, &bytes);
    }
    compare_or_emit("SHA256SUMS", checksums.as_bytes());
}

fn assert_audit_rows(rows: &[AuditEntry], expected: &[(&str, Option<&str>)]) {
    assert_eq!(rows.len(), expected.len());
    for (row, &(op, payload_hash)) in rows.iter().zip(expected) {
        assert_eq!(row.op, op);
        // Pin the row's plain text fields so no key material or filename can slip into them.
        assert!(
            row.payload_hash.as_deref() == payload_hash,
            "unexpected audit payload for {op}"
        );
        assert!(
            row.credential_id.is_none(),
            "unexpected credential id for {op}"
        );
        if op == SERVED {
            assert_eq!(row.actor, "reserved:engram");
            assert!(!row.alarm);
            assert!(row.alarm_reason.is_none());
        } else {
            assert_eq!(row.actor, "offline-cli");
            assert!(row.alarm);
            assert_eq!(row.alarm_reason.as_deref(), Some("admin_write"));
        }
    }
}

#[tokio::test]
async fn recovery_audit_chain_is_per_database_after_relocation() {
    let a = Vault::new("recovery-audit-a");
    let (_, first_id) = a.create(false);
    let exported = a.root.join("exported-key");
    let out = a.command(&["recovery-key", "export", "--to", exported.to_str().unwrap()]);
    let password = b"synthetic export password\r";
    let (status, _) = terminal_cli::run(
        out,
        &[
            ("Recovery export password (hidden): ", password, true),
            (
                "Confirm recovery export password (hidden): ",
                password,
                true,
            ),
        ],
    );
    assert!(status.success(), "export failed: {status}");
    assert!(exported.is_file());
    assert!(a
        .command(&["rotate-master-key"])
        .output()
        .unwrap()
        .status
        .success());
    let (kept_words, kept_id) = a.create(true);
    let a_rows = a.audit();
    let a_expected = [
        ("recovery_key_created", Some(first_id.as_str())),
        ("recovery_key_exported", Some(first_id.as_str())),
        ("rotate_master_key", None),
        ("recovery_key_replaced", Some(kept_id.as_str())),
    ];
    assert_audit_rows(&a_rows, &a_expected);

    let b = Vault::new("recovery-audit-b");
    b.import(kept_words.expose(), &kept_id);
    let b_rows = b.audit();
    assert_audit_rows(&b_rows, &[("recovery_key_imported", Some(&kept_id))]);

    let copy = a.relocated_copy();
    assert_eq!(copy.audit(), a_rows);
    assert!(!copy.key_path.exists());
    let words = Secret::new(format!("{}\r", kept_words.expose()));
    let (status, screen) = terminal_cli::run(
        copy.command(&["recover"]),
        &[("Recovery words (hidden): ", words.expose().as_bytes(), true)],
    );
    let screen = Secret::new(screen);
    assert!(status.success(), "recover failed: {status}");
    assert!(
        !screen.expose().contains(kept_words.expose()),
        "recover echoed the words"
    );
    let master_id = a.master().key_id().to_hex();
    let recovered = copy.audit();
    assert_eq!(&recovered[..a_rows.len()], a_rows);
    assert_audit_rows(
        &recovered[a_rows.len()..],
        &[("recovery_used", Some(master_id.as_str()))],
    );

    let mut daemon = copy.start().await;
    let engram = daemon.engram().await;
    let before_call = copy.audit();
    let response = daemon.call(engram, params()).await;
    assert!(response["result"]["key_b64url"].is_string());
    assert_eq!(
        response["result"]["recovery_key_id"].as_str(),
        Some(kept_id.as_str())
    );
    let served = copy.audit();
    assert_eq!(&served[..before_call.len()], before_call);
    assert_audit_rows(&served[before_call.len()..], &[(SERVED, Some(&kept_id))]);
    daemon.finish().await;

    let copy_rows = copy.audit();
    assert_eq!(&copy_rows[..recovered.len()], recovered);
    // The daemon can also append its regular startup audit events on the relocated vault.
    let recovery_rows: Vec<_> = copy_rows
        .into_iter()
        .filter(|row| row.op.starts_with("recovery_") || row.op == "rotate_master_key")
        .collect();
    let mut copy_expected = a_expected.to_vec();
    copy_expected.extend([
        ("recovery_used", Some(master_id.as_str())),
        (SERVED, Some(&kept_id)),
    ]);
    assert_audit_rows(&recovery_rows, &copy_expected);
    assert_eq!(a.audit(), a_rows);
    assert_eq!(b.audit(), b_rows);
    for vault in [&a, &b, &copy] {
        vault.verify_audit();
    }
}
