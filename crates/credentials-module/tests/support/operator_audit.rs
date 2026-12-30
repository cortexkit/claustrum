use std::path::PathBuf;
use std::process::Output;
use std::sync::Arc;

use claustrum_daemon::test_access::admin_surface::AdminSurface;
use claustrum_daemon::test_access::operator_admission::{execute_operator_op, RouteEpochMap};
use cortexkit_store::{Isolation, SqliteStore, StorageBackend, StorageDescriptor};
use credentials_core::admin_auth::AdminMacKey;
use credentials_core::engine::RefreshEngine;
use credentials_core::http::ReqwestTransport;
use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
use credentials_core::store::EncryptedStore;
use credentials_core::test_support::TestTempDir;
use rusqlite::Connection;
use serde_json::json;
use subc_protocol::{Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};

use super::{cli, payload_file, write_operator_master_key};

const KEY_BYTE: u8 = 0x47;
const CHANNEL: u16 = 7;
const EPOCH: u32 = 1;
const ID: &str = "apikey:operator-history";

struct Vault {
    root: TestTempDir,
}

impl Vault {
    fn new() -> Self {
        let root = TestTempDir::new(format!("operator-audit-{}", std::process::id()));
        write_operator_master_key(
            &root.join("master.key"),
            &format!("{KEY_BYTE:02x}").repeat(32),
        );
        let vault = Self { root };
        std::fs::create_dir(vault.data_dir()).unwrap();
        vault
    }

    fn data_dir(&self) -> PathBuf {
        self.root.join("vault")
    }

    fn sqlite(&self) -> SqliteStore {
        credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.data_dir().join("store.db").to_str().unwrap().into(),
            },
        })
        .unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        cli()
            .args(args)
            .arg("--data-dir")
            .arg(self.data_dir())
            .arg("--key-path")
            .arg(self.root.join("master.key"))
            .output()
            .expect("run ck-auth")
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "ck-auth {}: {}",
            args[0],
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn db(&self) -> Connection {
        Connection::open(self.data_dir().join("store.db")).unwrap()
    }
}

#[tokio::test]
async fn operator_op_extends_historical_audit_and_cli_shows_both_actors() {
    let vault = Vault::new();
    EncryptedStore::migrate(&vault.sqlite()).unwrap();
    let db = vault.db();
    db.execute_batch(include_str!("../fixtures/operator_audit_history.sql"))
        .unwrap();
    let rows = || {
        let mut stmt = db.prepare("SELECT * FROM audit_log ORDER BY seq").unwrap();
        let width = stmt.column_count();
        stmt.query_map([], |row| {
            (0..width)
                .map(|i| row.get(i))
                .collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>()
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
    };
    let historical = rows();
    assert_eq!(historical.len(), 2);
    assert!(vault.ok(&["verify-audit"]).contains("intact"));

    vault.ok(&[
        "put",
        "--id",
        ID,
        "--payload-file",
        &payload_file("inert-current"),
    ]);
    {
        let key = MasterKey::from_bytes([KEY_BYTE; MASTER_KEY_LEN]);
        let mac_key = AdminMacKey::derive(&key);
        let key_id = key.key_id();
        let store = Arc::new(EncryptedStore::open(vault.sqlite(), key).unwrap());
        let engine = Arc::new(RefreshEngine::new(
            store,
            vec![],
            Arc::new(ReqwestTransport::new().unwrap()),
        ));
        let vault_id = credentials_core::vault_id_for(&vault.data_dir()).unwrap();
        let admin = AdminSurface::new(engine, mac_key, vault_id, key_id);
        use claustrum_daemon::test_access::operator_confirmation::{confirmed, StandIn};
        StandIn::attach(&admin, Ok(confirmed()), None);
        admin.record_desktop_bind_for_test(CHANNEL, EPOCH);
        let bind = admin.capture_operator_bind(CHANNEL, EPOCH).unwrap();
        let epochs = Arc::new(RouteEpochMap::new([(CHANNEL, EPOCH)].into()));
        let header = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            CHANNEL,
            EPOCH,
            1,
            vec![],
        )
        .unwrap()
        .header;
        let reply = execute_operator_op(
            &admin,
            Some(&bind),
            &epochs,
            header,
            json!({"op":"admin.remove","v":1,"id":ID}),
        )
        .await;
        assert_eq!(reply, Some(json!({"removed":true,"handles_deleted":0})));
    }

    let extended = rows();
    assert_eq!(extended.len(), 4);
    assert_eq!(&extended[..historical.len()], historical.as_slice());
    assert!(vault.ok(&["verify-audit"]).contains("intact"));
    let listing = vault.ok(&["audit"]);
    assert!(
        listing.contains(&format!("3 put {ID} offline-cli")),
        "{listing}"
    );
    assert!(
        listing.contains(&format!("4 remove {ID} operator_app:alfonso-desktop")),
        "{listing}"
    );

    assert_eq!(
        db.execute(
            "UPDATE audit_log SET actor = 'offline-cli' WHERE seq = 4",
            []
        )
        .unwrap(),
        1
    );
    let broken = vault.run(&["verify-audit"]);
    assert!(!broken.status.success());
    assert!(String::from_utf8_lossy(&broken.stderr).contains("BROKEN at seq 4"));
}
