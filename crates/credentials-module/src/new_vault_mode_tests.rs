//! Real starts of the frame loop on one home directory, with the test as the service.

use std::{path::PathBuf, time::Duration};

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    resolver::{self, KeySource, ResolverConfig},
    test_support::TestTempDir,
};
use rusqlite::OptionalExtension;
use serde_json::{json, Value};
use subc_protocol::{Frame, FrameType, ModuleHelloAckBody, PROTOCOL_VERSION};
use subc_transport::{read_frame, write_frame};
use tokio::{io::DuplexStream, sync::mpsc, task::JoinHandle};

use super::*;
use crate::{
    tests::federation_fixture_support as transport_support, Egress, ModuleConfig, ModuleError,
};

const ASKS: &[&str] = &["policy_root.get"];

/// A computer's vault directory. It outlives the starts, as on a real computer.
pub(crate) struct Home {
    root: TestTempDir,
}

impl Home {
    /// The home of a new vault. Its empty store has every schema step done, so the first
    /// start doesn't run them.
    pub(crate) fn new() -> Self {
        let home = Self::fresh();
        let store = credentials_core::test_support::open_ready_sqlite(&home.descriptor());
        drop(store.unwrap());
        home
    }

    /// The home of a vault that has a key and no store yet.
    fn fresh() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "new-vault-mode-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let home = Self { root };
        resolver::bootstrap(&home.resolver()).unwrap();
        std::fs::write(home.root.join("claustrum.jsonc"), "{}").unwrap();
        home
    }

    fn resolver(&self) -> ResolverConfig {
        ResolverConfig {
            data_dir: self.root.join("vault"),
            source: KeySource::OperatorPath {
                path: self.root.join("master.key"),
            },
        }
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.root.join("vault").join("store.db")
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.path().to_string_lossy().into_owned(),
            },
        }
    }

    /// The ended start gives up the store's lease when its last task is gone. With the
    /// clock stopped, a new start would wait for that lease for ever.
    async fn unlocked(&self) -> cortexkit_store::SqliteStore {
        let mut db = None;
        transport_support::wait_until(|| {
            db = open_sqlite(&self.descriptor()).ok();
            db.is_some()
        })
        .await;
        db.unwrap()
    }

    /// Open the store while no start is running.
    pub(crate) async fn open(&self) -> EncryptedStore {
        let db = self.unlocked().await;
        let key_id = EncryptedStore::read_db_key_id(&db).unwrap();
        let key = resolver::resolve_for_startup(&self.resolver(), key_id).unwrap();
        EncryptedStore::migrate_with_key(&db, &key).unwrap();
        EncryptedStore::open(db, key).unwrap()
    }

    fn sql(&self, sql: &str) {
        rusqlite::Connection::open(self.path())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn mode(&self) -> Option<String> {
        rusqlite::Connection::open(self.path())
            .unwrap()
            .query_row(
                "SELECT value FROM settings WHERE name = 'authorization.mode'",
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    }

    fn switches(&self) -> i64 {
        rusqlite::Connection::open(self.path())
            .unwrap()
            .query_row(
                "SELECT count(*) FROM audit_log WHERE op = 'agent_policy_switch'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    async fn start(&self, ops: &[&str], gated: bool) -> Start {
        let nobody = self.root.join("no-outbound-daemon");
        self.start_on(ops, gated, None, nobody).await
    }

    /// A start on a computer with this machine id, asking other modules through the service
    /// that `connection_file` names.
    pub(crate) async fn start_on(
        &self,
        ops: &[&str],
        gated: bool,
        machine: Option<&str>,
        connection_file: PathBuf,
    ) -> Start {
        drop(self.unlocked().await);
        let gate: &[&str] = if gated {
            &[subc_protocol::config::CONFIG_GATE_CAPABILITY]
        } else {
            &[]
        };
        let mut ack: ModuleHelloAckBody = serde_json::from_value(json!({
            "negotiated_ver": PROTOCOL_VERSION, "subc_ops": ops, "subc_capabilities": gate,
            "storage": self.descriptor(),
        }))
        .unwrap();
        ack.machine_id = machine.map(str::to_owned);
        let (module, wire) = tokio::io::duplex(65536);
        let (reader, write) = tokio::io::split(module);
        let (control, control_rx) = mpsc::channel(crate::CONTROL_EGRESS_BUFFER);
        let (route, route_rx) = mpsc::channel(crate::EGRESS_BUFFER);
        let writer = tokio::spawn(crate::drain_writer(write, control_rx, route_rx));
        let config = ModuleConfig {
            connection_file_path: connection_file,
            module_id: credentials_core::MODULE_ID.into(),
            registration: crate::Registration::Legacy,
            launch_nonce: Some("test-nonce".into()),
            launch_nonce_source: None,
            account_finish: None,
        };
        let config_path = self.root.join("claustrum.jsonc");
        let task = tokio::spawn(async move {
            crate::module_loop_with_config_path(
                reader,
                Egress { control, route },
                &config,
                config_path,
                |_| Ok(()),
                |_| std::future::ready(None),
                |_, _| None,
            )
            .await
        });
        let mut start = Start { wire, task, writer };
        assert_eq!(start.recv().await.header.ty, FrameType::Hello);
        let ack = serde_json::to_value(ack).unwrap();
        start.send(FrameType::HelloAck, 1, ack).await;
        start
    }

    /// One start that is told that no root is pinned, then a clean stop.
    pub(crate) async fn start_once_without_a_root(&self) {
        let mut start = self.start(ASKS, false).await;
        let ask = start.asked().await;
        start.answer(&ask, no_root()).await;
        start.serves_routes().await;
        start.stop().await;
    }
}

pub(crate) struct Start {
    wire: DuplexStream,
    task: JoinHandle<Result<(), ModuleError>>,
    writer: JoinHandle<Result<(), ModuleError>>,
}

impl Start {
    async fn recv(&mut self) -> Frame {
        transport_support::wait_for_signal(read_frame(&mut self.wire))
            .await
            .unwrap()
            .unwrap()
    }

    async fn send(&mut self, ty: FrameType, corr: u64, value: Value) {
        let body = if matches!(ty, FrameType::Ping | FrameType::Goodbye) {
            vec![]
        } else {
            serde_json::to_vec(&value).unwrap()
        };
        let frame = Frame::build(ty, crate::control_flags(), 0, 0, corr, body).unwrap();
        write_frame(&mut self.wire, &frame).await.unwrap();
    }

    async fn asked(&mut self) -> Frame {
        let ask = self.recv().await;
        assert_eq!(ask.header.ty, FrameType::Request);
        assert_eq!(
            serde_json::from_slice::<Value>(&ask.body).unwrap(),
            json!({"op": "policy_root.get"})
        );
        ask
    }

    async fn answer(&mut self, ask: &Frame, (ty, body): (FrameType, Value)) {
        self.send(ty, ask.header.corr, body).await;
    }

    async fn bind(&mut self) {
        let bind = subc_protocol::session::ModuleControlRequest::RouteBind {
            route_channel: 51,
            epoch: 1,
            target: crate::federation::management_surface(credentials_core::MODULE_ID),
            identity: subc_protocol::BindIdentity::new("terminal", "test"),
            principal: Some(subc_protocol::Principal::Direct),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        self.send(FrameType::Request, 700, serde_json::to_value(bind).unwrap())
            .await;
    }

    async fn bound(&mut self) {
        let bound = self.recv().await;
        assert_eq!(
            (bound.header.ty, bound.header.corr),
            (FrameType::Response, 700)
        );
    }

    /// The next frame after the bind is its answer, so the start asked nothing (more).
    pub(crate) async fn serves_routes(&mut self) {
        self.bind().await;
        self.bound().await;
    }

    pub(crate) async fn stop(mut self) {
        self.send(FrameType::Goodbye, 0, Value::Null).await;
        transport_support::wait_for_signal(self.task)
            .await
            .unwrap()
            .unwrap();
        drop(self.wire);
        let _ = transport_support::wait_for_signal(self.writer).await;
    }
}

fn no_root() -> (FrameType, Value) {
    let body = json!({"op": "policy_root.get", "pin": null, "generation": 0});
    (FrameType::Response, body)
}

#[tokio::test(start_paused = true)]
async fn a_fresh_home_has_cards_before_the_first_route_is_served() {
    let home = Home::fresh();
    let mut start = home.start(ASKS, false).await;
    let ask = start.asked().await;
    // While the question is open the vault answers probes, but binds no route. The frame
    // loop would finish the bind before the health check that follows it.
    start.bind().await;
    start
        .send(FrameType::Request, 900, json!({"op": "health.check"}))
        .await;
    let health = start.recv().await;
    assert_eq!(
        (health.header.ty, health.header.corr),
        (FrameType::Response, 900)
    );
    assert_eq!(home.mode(), None);
    start.answer(&ask, no_root()).await;
    start.bound().await;
    assert_eq!(home.mode().as_deref(), Some("grants"));
    start.stop().await;

    let mut second = home.start(ASKS, false).await;
    second.serves_routes().await;
    second.stop().await;
    assert_eq!(home.switches(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_start_with_the_config_gate_asks_after_the_first_delivery() {
    let home = Home::new();
    let mut start = home.start(ASKS, true).await;
    let declare = start.recv().await;
    let refusal = json!(subc_protocol::ErrorBody::new("test_refusal", "test"));
    start.answer(&declare, (FrameType::Error, refusal)).await;
    let ask = start.asked().await;
    start.answer(&ask, no_root()).await;
    start.serves_routes().await;
    assert_eq!(home.mode().as_deref(), Some("grants"));
    start.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_pinned_root_or_no_clean_answer_keeps_the_mode_and_the_next_start_asks_again() {
    let home = Home::new();
    let pin = json!({"key_id": "0123456789abcdef", "public_key_hex": "00".repeat(32),
        "retired_key_ids": []});
    let response = |body| (FrameType::Response, body);
    for (why, reply) in [
        (
            "a pinned root",
            response(json!({"op": "policy_root.get", "pin": pin, "generation": 3})),
        ),
        (
            "a refusal",
            (
                FrameType::Error,
                json!(subc_protocol::ErrorBody::new("config_unavailable", "test")),
            ),
        ),
        ("another reply", response(json!({"op": "catalog.update"}))),
        (
            "a reply without the pin",
            response(json!({"op": "policy_root.get", "generation": "0"})),
        ),
    ] {
        let mut start = home.start(ASKS, false).await;
        let ask = start.asked().await;
        start.answer(&ask, reply).await;
        start.serves_routes().await;
        start.stop().await;
        assert_eq!((home.mode(), home.switches()), (None, 0), "{why}");
    }

    let mut silent = home.start(ASKS, false).await;
    let ask = silent.asked().await;
    tokio::time::advance(crate::federation::ADMIN_OP_BUDGET + Duration::from_millis(1)).await;
    silent.serves_routes().await;
    // An answer that comes too late changes nothing.
    silent.answer(&ask, no_root()).await;
    silent.send(FrameType::Ping, 901, Value::Null).await;
    assert_eq!(silent.recv().await.header.ty, FrameType::Pong);
    silent.stop().await;
    assert_eq!(home.mode(), None);

    let mut names_nothing = home.start(&[], false).await;
    names_nothing.serves_routes().await;
    names_nothing.stop().await;
    assert_eq!(home.mode(), None);

    home.start_once_without_a_root().await;
    assert_eq!(
        (home.mode().as_deref(), home.switches()),
        (Some("grants"), 1)
    );
}

/// Otherwise a new computer with such a service would keep waiting for a signed policy that
/// nobody can make any more, and its bots would never get a permission.
#[tokio::test(start_paused = true)]
async fn a_service_without_policy_roots_gives_a_new_vault_approval_cards_without_a_question() {
    let home = Home::new();
    let mut start = home.start(&["operator.confirm"], false).await;
    start.serves_routes().await;
    start.stop().await;
    assert_eq!(
        (home.mode().as_deref(), home.switches()),
        (Some("grants"), 1)
    );
}

#[tokio::test(start_paused = true)]
async fn a_vault_with_an_app_without_a_fonso_does_not_ask_and_keeps_its_mode() {
    let home = Home::new();
    let record = credentials_core::record::VaultRecord::new_static(
        credentials_core::record::CredentialKind::ApiKey,
        "test",
        b"key".to_vec(),
        None,
    );
    home.open()
        .await
        .create("github_app:by-hand", &record)
        .unwrap();
    let mut start = home.start(ASKS, false).await;
    start.serves_routes().await;
    start.stop().await;
    assert_eq!((home.mode(), home.switches()), (None, 0));
}

#[tokio::test(start_paused = true)]
async fn a_failed_write_does_not_stop_the_start() {
    let home = Home::new();
    drop(home.open().await);
    home.sql(
        "CREATE TRIGGER refuse_mode BEFORE INSERT ON settings WHEN NEW.name = 'authorization.mode'
         BEGIN SELECT RAISE(ABORT, 'test write failure'); END;",
    );
    home.start_once_without_a_root().await;
    assert_eq!((home.mode(), home.switches()), (None, 0));
    home.sql("DROP TRIGGER refuse_mode;");
    home.start_once_without_a_root().await;
    assert_eq!(home.mode().as_deref(), Some("grants"));
}
