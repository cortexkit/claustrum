use super::*;
use crate::manage_phone::decode_computer_names;
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    federation::NewRemoteRecord, key::MasterKey, record::RecordIdentity, test_support::TestTempDir,
};
use serde_json::json;
use tokio::sync::mpsc;

const STUDIO: &str = "0123456789abcdef0123456789abcdef";
const LAPTOP: &str = "fedcba9876543210fedcba9876543210";

fn store(label: &str) -> (TestTempDir, Arc<EncryptedStore>) {
    let root = TestTempDir::new(format!("computer-names-{label}-{}", std::process::id()));
    let db = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::migrate(&db).unwrap();
    let store = Arc::new(EncryptedStore::open(db, MasterKey::from_bytes([25; 32])).unwrap());
    (root, store)
}

fn copy_from(store: &EncryptedStore, id: &str, computer: &str) {
    store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: id.into(),
            home_member: format!("fed-computer:{computer}"),
            refresh_adapter: None,
            detected_plan: None,
            identity: RecordIdentity::default(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();
}

/// Connected Devices is asked only for a vault that holds a copy, again for a computer it
/// hasn't been asked for, and otherwise only after a while.
#[tokio::test(start_paused = true)]
async fn the_names_are_read_while_logins_of_other_computers_are_here() {
    let (_root, store) = store("read");
    let (asked, mut asks) = mpsc::unbounded_channel();
    let task = AbortOnDrop(tokio::spawn(keep_computer_names(
        Arc::clone(&store),
        move || {
            let _ = asked.send(Instant::now());
            async {
                decode_computer_names(&json!({"computers": [
                    {"fingerprint": STUDIO, "name": "Mac Studio"},
                    {"fingerprint": LAPTOP, "name": "Laptop"},
                ]}))
            }
        },
    )));
    let start = Instant::now();
    // Nothing asks for a vault without a copy, however long it takes.
    assert!(
        tokio::time::timeout(Duration::from_secs(24 * 60 * 60), asks.recv())
            .await
            .is_err()
    );
    copy_from(&store, "oauth:anthropic", STUDIO);
    let first = asks.recv().await.unwrap();
    copy_from(&store, "oauth:xai", LAPTOP);
    let second = asks.recv().await.unwrap();
    // Another login of a computer that was asked for is no reason to ask again.
    copy_from(&store, "oauth:kimi", LAPTOP);
    let third = asks.recv().await.unwrap();
    assert!(first > start);
    assert!(third - second >= NAMES_REFRESH, "{:?}", third - second);
    assert_eq!(
        store
            .computer_names()
            .unwrap()
            .into_values()
            .collect::<Vec<_>>(),
        ["Mac Studio", "Laptop"]
    );
    drop(task);
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_read_keeps_the_known_names_and_is_repeated_soon() {
    let (_root, store) = store("retry");
    copy_from(&store, "oauth:anthropic", STUDIO);
    let known = [(format!("fed-computer:{STUDIO}"), "Mac Studio".to_owned())].into();
    store.record_computer_names(&known).unwrap();
    let (asked, mut asks) = mpsc::unbounded_channel();
    let _task = AbortOnDrop(tokio::spawn(keep_computer_names(
        Arc::clone(&store),
        move || {
            let _ = asked.send(Instant::now());
            async { ComputerNames::default() }
        },
    )));
    let first = asks.recv().await.unwrap();
    let second = asks.recv().await.unwrap();
    assert!(second - first >= NAMES_RETRY && second - first < NAMES_REFRESH);
    assert_eq!(store.computer_names().unwrap(), known);
}
