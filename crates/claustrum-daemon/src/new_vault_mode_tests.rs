//! Real starts of the frame loop on one home directory, with the test as the service.

use std::path::PathBuf;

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

    /// The next frame after the bind is its answer; startup asks no service question.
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

#[tokio::test(start_paused = true)]
async fn startup_records_grants_before_serving_the_first_route_without_asking_for_a_root() {
    let home = Home::fresh();
    for previous in [None, Some("policy"), Some("unknown")] {
        drop(home.open().await);
        home.sql("DELETE FROM settings WHERE name = 'authorization.mode'");
        if let Some(previous) = previous {
            home.sql(&format!("INSERT INTO settings (name, value, updated_at_ms) VALUES ('authorization.mode', '{previous}', 1)"));
        }
        let mut start = home.start(&["policy_root.get"], false).await;
        start.serves_routes().await;
        assert_eq!(home.mode().as_deref(), Some("grants"));
        start.stop().await;
    }
}
