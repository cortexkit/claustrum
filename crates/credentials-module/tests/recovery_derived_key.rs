#![cfg(unix)]

mod common;
#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use common::{control_rpc, raw_route_frame, read_frame_timeout, tmp_root, Route, SETUP_TIMEOUT};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::AuditEntry,
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, KeySource, ResolverConfig},
    secret::Secret,
    store::{read_audit_read_only, EncryptedStore},
    test_support::TestTempDir,
    MasterKey,
};
use serde_json::{json, Value};
use std::{net::Ipv4Addr, path::PathBuf};
use subc_protocol::{
    manifest::{ManagementOperationKind, ProviderRole},
    peer::{CallerAttestation, CallerClaim, CallerOrigin},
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
        let master = resolver::bootstrap(&config).unwrap();
        let sqlite = open_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        drop(EncryptedStore::open(sqlite, master).unwrap());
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

    fn import(&self, words: &Secret<String>, id: &str) {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .args(["recovery-key", "import", "--expect-id", id, "--data-dir"])
            .arg(&self.config.data_dir)
            .arg("--key-path")
            .arg(&self.key_path);
        let input = Secret::new(format!("{}\r", words.expose()));
        let (status, screen) = terminal_cli::run(
            command,
            &[("Recovery words (hidden): ", input.expose().as_bytes(), true)],
        );
        let screen = Secret::new(screen);
        assert!(status.success(), "word import did not succeed: {status}");
        assert!(screen.expose().ends_with(&format!("imported {id}\r\n")));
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
        let kinds: Vec<_> = operations
            .iter()
            .filter(|op| op.name == METHOD)
            .map(|op| &op.kind)
            .collect();
        assert_eq!(kinds, [&ManagementOperationKind::Mutate]);

        let ack = json!({
            "negotiated_ver": PROTOCOL_VERSION, "subc_ops": [], "subc_capabilities": [],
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
        Daemon { child, peer }
    }
}

struct Daemon {
    child: Child,
    peer: TcpStream,
}

impl Daemon {
    async fn bind(
        &mut self,
        channel: u16,
        principal: Principal,
        claim: Option<CallerClaim>,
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
        let reply = raw_route_frame(
            &mut self.peer,
            route,
            99,
            json!({"method": METHOD, "params": params}),
        )
        .await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(reply.header.channel, route.channel);
        assert_eq!(reply.header.epoch, route.epoch);
        serde_json::from_slice(&reply.body).expect("derived-key reply must be JSON")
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

fn assert_refusal(reply: Value, code: &str, class: &str) {
    assert!(
        reply == json!({"result": {"error": {"code": code, "class": class}}}),
        "expected only the {code}/{class} result refusal"
    );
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
    target.import(&words, &id);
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
