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
        store.write_grants_compatibility_setting().unwrap();
        store.fill_in_token_ends().unwrap();
        store
            .settle_local_programs(Some("00112233445566778899aabbccddeeff"))
            .unwrap();
        drop(store);
        vault
    }

    /// A started vault, and the rows of a real one that Setup had left at `stage`.
    fn after_setup(tag: &str, rows: &str) -> Self {
        let vault = Self::started(tag);
        vault.change(rows);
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
        "credentials",
        "secret_edit_initialization",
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
            "unknown-table",
            "CREATE TABLE \"some \"\"new\"\" table\" (x); INSERT INTO \"some \"\"new\"\" table\" VALUES (1)",
        ),
        (
            "accepted-coverage",
            "INSERT INTO fleet_secret_covered (grant_id, row_key, incarnation, covered)
             VALUES ('grant', 'row', 'incarnation', '[]')",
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

/// Setup waits for the person to keep a recovery key; the modules it started before ran.
const AT_THE_RECOVERY_KEY: &str =
    include_str!("../tests/fixtures/stores/setup-at-the-recovery-key.sql");
/// All modules had run, and nobody had saved, signed in to or allowed anything.
const FINISHED: &str = include_str!("../tests/fixtures/stores/setup-finished.sql");

#[test]
fn what_setup_leaves_before_a_recovery_key_is_kept_is_nothing_of_a_person() {
    let vault = Vault::after_setup("at-the-recovery-key", AT_THE_RECOVERY_KEY);
    let conn = crate::usable::open_store_read_only(&vault.0.join("store.db")).unwrap();
    for table in ["auth_events", "declared_grant_sets"] {
        assert!(exists(&conn, &format!("SELECT 1 FROM {table}"), []).unwrap());
    }
    assert_eq!(table_with_foreign_rows(&conn).unwrap(), None);
    assert!(vault.unused());
}

/// Setup can't finish again with an empty vault then: Connected Devices doesn't start without
/// the identity it kept here, because other devices know this computer by it.
#[test]
fn a_vault_of_a_finished_setup_was_used() {
    let vault = Vault::after_setup("finished", FINISHED);
    assert!(!vault.unused());
    for (tag, table) in [
        ("finished-identity", "module_secrets"),
        ("finished-group", "fleet_epochs"),
        ("finished-keys", "credentials"),
    ] {
        let vault = Vault::after_setup(tag, AT_THE_RECOVERY_KEY);
        let rows = FINISHED
            .split(";\n")
            .find(|insert| insert.contains(&format!(" INTO {table} (")))
            .unwrap();
        vault.change(rows);
        assert!(!vault.unused(), "{tag}");
    }
}

#[test]
fn what_a_person_does_during_setup_counts() {
    let audit = |op: &str, id: &str, actor: &str| {
        format!(
            "INSERT INTO audit_log (ts_ms, op, credential_id, actor, prev_mac, entry_mac) \
             VALUES (1, '{op}', '{id}', '{actor}', '', '')"
        )
    };
    for (tag, sql) in [
        ("their-key", audit("put", "apikey:one", "route-admin")),
        (
            "permission-for-a-program",
            audit(
                "grant_create",
                "grant:read:enrolled:editor:category|llm-provider",
                "route-admin",
            ),
        ),
        (
            "a-permission",
            "INSERT INTO read_grants VALUES \
             ('enrolled', 'editor', 'category', 'llm-provider', 'read', 1, 'operator')"
                .into(),
        ),
        (
            "permission-taken-back",
            audit(
                "grant_revoke",
                "grant:read:reserved:broca:category|llm-provider",
                "route-admin",
            ),
        ),
        (
            "declared-by-somebody-else",
            audit("declaration_seen", "declaration|ff", "route-admin"),
        ),
        (
            "something-else-from-the-settings-file",
            "INSERT INTO audit_log (ts_ms, op, actor, prev_mac, entry_mac) \
             SELECT 1, 'grant_create', actor, '', '' FROM audit_log \
             WHERE op = 'login_sharing_set'"
                .into(),
        ),
        (
            "a-program-looked",
            "UPDATE auth_events SET principal_kind = 'enrolled'".into(),
        ),
        (
            "login-sharing-turned-off",
            "UPDATE settings SET value = 'false' WHERE name = 'federation.login_sharing'".into(),
        ),
        (
            "a-sign-in-failed",
            "UPDATE auth_events SET kind = 'refresh_failed'".into(),
        ),
    ] {
        let vault = Vault::after_setup(tag, AT_THE_RECOVERY_KEY);
        vault.change(&sql);
        assert!(!vault.unused(), "{tag}");
    }
}
