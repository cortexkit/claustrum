use super::*;
use crate::test_support::{open_ready_sqlite, TestTempDir};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};

struct Vault(TestTempDir);

impl Vault {
    fn new(tag: &str) -> Self {
        Self(TestTempDir::new(format!("unused-{tag}")))
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.0.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    fn open(&self) -> EncryptedStore {
        let sqlite = open_ready_sqlite(&self.descriptor()).unwrap();
        let key = || MasterKey::from_bytes([1; 32]);
        EncryptedStore::migrate_with_key(&sqlite, &key()).unwrap();
        EncryptedStore::open(sqlite, key()).unwrap()
    }

    /// Everything the vault writes at its starts without anybody asking for it.
    fn started(tag: &str) -> Self {
        let vault = Self::new(tag);
        let store = vault.open();
        store.ensure_secret_deposit_key().unwrap();
        store.turn_on_unset_access_switches().unwrap();
        store.ensure_cortexkit_github_record().unwrap();
        store.ensure_fleet_keys(now_ms()).unwrap();
        store.ensure_sync_key().unwrap();
        store
            .learn_federation_self_member_if_unset("fed-computer:00112233445566778899aabbccddeeff")
            .unwrap();
        assert!(store
            .start_with_approval_cards(ServicePolicyRoot::Absent)
            .unwrap());
        // Setup starts other modules before the person has finished it.
        for module in ["insula", "magic-context"] {
            let nothing = DeclaredGrantSet::default();
            assert!(store
                .record_declared_grants_seen(module, Some("ff"), None, Some("release"), &nothing, 0)
                .unwrap());
            store
                .record_scoped_first_use(
                    "credential.list_scoped",
                    "reserved",
                    Some(module),
                    GrantOperation::List,
                )
                .unwrap();
        }
        drop(store);
        vault
    }

    fn unused(&self) -> bool {
        vault_never_held_anything(self.0.path())
    }

    fn change(&self, sql: &str) {
        let conn = rusqlite::Connection::open(self.0.join("store.db")).unwrap();
        conn.execute_batch(sql).unwrap();
    }
}

#[test]
fn a_vault_that_only_started_never_held_anything() {
    let started = Vault::started("started");
    let conn = crate::usable::open_store_read_only(&started.0.join("store.db")).unwrap();
    let mut filled = Vec::new();
    let mut tables = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap();
    let names = tables.query_map([], |row| row.get::<_, String>(0)).unwrap();
    for name in names.map(Result::unwrap) {
        if exists(&conn, &format!("SELECT 1 FROM \"{name}\""), []).unwrap() {
            filled.push(name);
        }
    }
    // The answer below means something only if a start does fill the tables it looks at.
    for table in [
        "audit_log",
        "auth_events",
        "credentials",
        "declared_grant_sets",
        "settings",
        "sync_name_backing",
    ] {
        assert!(filled.iter().any(|name| name == table), "{filled:?}");
    }
    assert_eq!(table_with_foreign_rows(&conn).unwrap(), None);
    assert!(started.unused());

    let bootstrapped = Vault::new("bootstrapped");
    drop(open_sqlite(&bootstrapped.descriptor()).unwrap());
    assert!(bootstrapped.unused());
}

#[test]
fn a_vault_that_held_something_is_not_unused() {
    let vault = Vault::started("put");
    let store = vault.open();
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "operator", b"x".to_vec(), None);
    store
        .create_audited("api_key:one", &record, AuditCtx::admin(AuditOp::Put))
        .unwrap();
    drop(store);
    assert!(!vault.unused());
    // Removing the key again leaves its history, and that was a person's action.
    vault.change("DELETE FROM credentials WHERE credential_id = 'api_key:one'");
    assert!(!vault.unused());

    for (tag, sql) in [
        (
            "switch",
            "UPDATE settings SET value = 'false' WHERE name = 'secret.multi_host'",
        ),
        (
            "setting",
            "INSERT INTO settings (name, value, updated_at_ms) VALUES ('new', 'true', 1)",
        ),
        (
            "actor",
            "UPDATE audit_log SET actor = 'operator' WHERE seq = 1",
        ),
        (
            "declaration-by-somebody-else",
            "UPDATE audit_log SET actor = 'operator' WHERE op = 'declaration_seen'",
        ),
        (
            "another-program-looked",
            "UPDATE auth_events SET principal_kind = 'enrolled'",
        ),
        (
            "a-module-used-a-key",
            "UPDATE auth_events SET credential_id = 'api_key:one'",
        ),
        (
            "a-failed-sign-in",
            "UPDATE auth_events SET kind = 'refresh_failed'",
        ),
        (
            "unknown-table",
            "CREATE TABLE \"some \"\"new\"\" table\" (x); INSERT INTO \"some \"\"new\"\" table\" VALUES (1)",
        ),
        (
            "synced-from-another-computer",
            "INSERT INTO sync_name_backing (domain, name, item_id) \
             VALUES ('credential', 'api_key:theirs', 'item')",
        ),
        (
            "recovery-key",
            "INSERT INTO vault_secrets SELECT 'recovery-key', key_id, envelope FROM vault_secrets",
        ),
    ] {
        let vault = Vault::started(tag);
        vault.change(sql);
        assert!(!vault.unused(), "{tag}");
    }
}

#[test]
fn files_and_unreadable_stores_count_as_something_held() {
    let vault = Vault::started("files");
    for folder in ["recovery", "signed-payloads", "signed-envelopes"] {
        let folder = vault.0.join(folder);
        std::fs::create_dir(&folder).unwrap();
        assert!(vault.unused());
        std::fs::write(folder.join("file"), "x").unwrap();
        assert!(!vault.unused());
        std::fs::remove_dir_all(folder).unwrap();
    }
    std::fs::write(vault.0.join("store.db"), "not a database").unwrap();
    assert!(!vault.unused());
    std::fs::remove_file(vault.0.join("store.db")).unwrap();
    assert!(!vault.unused());
}
