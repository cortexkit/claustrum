#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::{AuditOp, AuditRecord},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    key::MasterKey,
    resolver::{self, KeySource, ResolverConfig},
    store::EncryptedStore,
    test_support::TestTempDir,
};
use rusqlite::Connection;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
};

struct Vault {
    root: TestTempDir,
    config: ResolverConfig,
    key_path: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("verify-audit-store-{label}"));
        let path = root.canonicalize().unwrap();
        let keys = path.join("keys");
        cortexkit_lease::create_private_dir(&keys).unwrap();
        let key_path = keys.join("master.key");
        let config = ResolverConfig {
            data_dir: path.join("vault"),
            source: KeySource::OperatorPath {
                path: key_path.clone(),
            },
        };
        let vault = Self {
            root,
            config,
            key_path,
        };
        let master = resolver::bootstrap(&vault.config).unwrap();
        let sqlite =
            credentials_core::test_support::open_ready_sqlite(&vault.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        append(&store);
        vault
    }

    fn db(&self) -> PathBuf {
        self.config.data_dir.join("store.db")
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

    fn writer(&self) -> EncryptedStore {
        let master = resolver::resolve(&self.config, None).unwrap();
        EncryptedStore::open(open_sqlite(&self.descriptor()).unwrap(), master).unwrap()
    }

    fn run(&self, data: &Path, args: &[&str]) -> Output {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .arg("verify-audit")
            .args(args)
            .arg("--data-dir")
            .arg(data)
            .arg("--key-path")
            .arg(&self.key_path)
            .output()
            .expect("run isolated ck-auth")
    }

    fn check(&self) -> Output {
        self.run(&self.config.data_dir, &["--store"])
    }
}

fn append(store: &EncryptedStore) -> i64 {
    store
        .append_audit(&AuditRecord {
            op: AuditOp::Put,
            credential_id: None,
            payload_hash: None,
            actor: "test".into(),
            alarm: None,
        })
        .unwrap()
        .seq
}

fn assert_intact(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout,
        b"database check: ok\naudit chain verified: intact\n"
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn verify_store_reads_wal_only_audit_rows_while_writer_holds_the_lease() {
    let vault = Vault::new("wal");
    let writer = vault.writer();
    let db = vault.db();
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    let main_file = fs::read(&db).unwrap();

    let seq = append(&writer);
    assert!(
        main_file == fs::read(&db).unwrap(),
        "new audit entry must be WAL-only"
    );
    assert_intact(vault.check());

    assert_eq!(
        conn.execute(
            "UPDATE audit_log SET actor = 'tampered' WHERE seq = ?1",
            [seq]
        )
        .unwrap(),
        1
    );
    assert!(
        main_file == fs::read(&db).unwrap(),
        "tampered audit entry must be WAL-only"
    );
    let broken = vault.check();
    assert_eq!(broken.status.code(), Some(1));
    assert_eq!(broken.stdout, b"database check: ok\n");
    assert_eq!(
        String::from_utf8(broken.stderr).unwrap(),
        format!("audit check: audit chain BROKEN at seq {seq} (tamper detected)\n")
    );
}

fn damage_unrelated_leaf(vault: &Vault, damage: impl FnOnce(&mut [u8])) -> (PathBuf, u32) {
    let (page, page_size): (u32, u32) = {
        let conn = Connection::open(vault.db()).unwrap();
        conn.execute_batch("CREATE TABLE unrelated(n INTEGER); INSERT INTO unrelated VALUES(1);")
            .unwrap();
        let page = conn
            .query_row(
                "SELECT rootpage FROM sqlite_schema WHERE name = 'unrelated'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let page_size = conn
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .unwrap();
        (page, page_size)
    };

    // The test table fits in its root leaf. Only alter that page in the closed copy.
    let copy_dir = vault.root.join("closed-copy");
    fs::create_dir(&copy_dir).unwrap();
    let copy_path = copy_dir.join("store.db");
    fs::copy(vault.db(), &copy_path).unwrap();
    let mut image = fs::read(&copy_path).unwrap();
    assert!(page > 1, "unrelated table must not be on the schema page");
    let offset = usize::try_from(u64::from(page - 1) * u64::from(page_size)).unwrap();
    let leaf = &mut image[offset..offset + page_size as usize];
    assert_eq!(leaf[0], 0x0d, "expected a table leaf header");
    damage(leaf);
    fs::write(&copy_path, image).unwrap();
    (copy_dir, page)
}

#[test]
fn verify_store_reports_unrelated_page_damage_without_suppressing_intact_audit() {
    let vault = Vault::new("unrelated-page");
    let (copy_dir, page) = damage_unrelated_leaf(&vault, |leaf| {
        // Spoil the fragment count without making the leaf unreadable so quick_check
        // can finish and name the damaged page.
        assert_eq!(leaf[7], 0, "new leaf has no fragmented bytes");
        leaf[7] = 1;
    });

    let damaged = vault.run(&copy_dir, &["--store"]);
    let stderr = String::from_utf8(damaged.stderr).unwrap();
    assert_eq!(damaged.status.code(), Some(1), "{stderr}");
    assert_eq!(damaged.stdout, b"audit chain verified: intact\n");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.starts_with("database check: SQLite reported damage: "),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "Fragmentation of 0 bytes reported as 1 on page {page}"
        )),
        "{stderr}"
    );
    assert!(
        stderr
            .contains("change nothing and send a `ck-claustrum doctor check --json` report first"),
        "{stderr}"
    );
}

#[test]
fn verify_store_reports_damage_that_stops_quick_check_without_suppressing_intact_audit() {
    let vault = Vault::new("unreadable-page");
    let (copy_dir, _) = damage_unrelated_leaf(&vault, |leaf| {
        // An invalid page type makes quick_check abort, but the audit pages are readable.
        leaf[0] = 0;
    });
    let damaged = vault.run(&copy_dir, &["--store"]);
    let stderr = String::from_utf8(damaged.stderr).unwrap();
    assert_eq!(damaged.status.code(), Some(1), "{stderr}");
    assert_eq!(damaged.stdout, b"audit chain verified: intact\n");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.starts_with("database check: SQLite reported damage: "),
        "{stderr}"
    );
    assert!(
        stderr.contains("database disk image is malformed"),
        "{stderr}"
    );
}

#[test]
fn verify_store_preserves_plain_output_and_reports_tampering_with_a_sound_database() {
    let vault = Vault::new("plain");
    let plain = || vault.run(&vault.config.data_dir, &[]);
    let healthy = plain();
    assert_eq!(healthy.status.code(), Some(0));
    assert_eq!(healthy.stdout, b"audit chain verified: intact\n");
    assert!(healthy.stderr.is_empty());

    let seq = append(&vault.writer());
    {
        let conn = Connection::open(vault.db()).unwrap();
        assert_eq!(
            conn.execute(
                "UPDATE audit_log SET actor = 'tampered' WHERE seq = ?1",
                [seq]
            )
            .unwrap(),
            1
        );
    }
    let broken = plain();
    assert_eq!(broken.status.code(), Some(1));
    assert!(broken.stdout.is_empty());
    let message = format!("audit chain BROKEN at seq {seq} (tamper detected)");
    assert_eq!(
        String::from_utf8(broken.stderr).unwrap(),
        format!("error: {message}\n")
    );

    let both = vault.check();
    assert_eq!(both.status.code(), Some(1));
    assert_eq!(both.stdout, b"database check: ok\n");
    assert_eq!(
        String::from_utf8(both.stderr).unwrap(),
        format!("audit check: {message}\n")
    );
}

#[test]
fn verify_store_checks_sqlite_even_when_master_key_resolution_fails() {
    let vault = Vault::new("key-errors");
    let wrong = MasterKey::generate().unwrap();
    resolver::stage_next(&vault.config, &wrong).unwrap();
    resolver::promote_next(&vault.config).unwrap();
    let unavailable = |expected: &str| {
        let output = vault.check();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(4), "{stderr}");
        assert_eq!(output.stdout, b"database check: ok\n");
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(stderr.starts_with("audit check: master key: "), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
    };
    unavailable("no master key slot holds the key this vault is sealed under");
    fs::remove_file(&vault.key_path).unwrap();
    unavailable("no master key is visible");

    fs::write(vault.config.data_dir.join("key-source"), b"malformed\n").unwrap();
    unavailable("key-source");
}

#[test]
fn verify_store_reports_a_missing_audit_key_without_suppressing_sqlite() {
    let vault = Vault::new("missing-audit-key");
    let conn = Connection::open(vault.db()).unwrap();
    assert_eq!(
        conn.execute(
            "DELETE FROM vault_secrets WHERE name = ?1",
            [credentials_core::store::AUDIT_KEY_SECRET_NAME],
        )
        .unwrap(),
        1
    );
    drop(conn);

    let output = vault.check();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"database check: ok\n");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.starts_with("audit check: this vault has no audit key"),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
}

#[test]
fn verify_store_distinguishes_unfinished_sqlite_checks_from_reported_damage() {
    let vault = Vault::new("malformed-file");
    fs::write(vault.db(), b"this is not SQLite".repeat(128)).unwrap();
    let not_sqlite = vault.check();
    let stderr = String::from_utf8(not_sqlite.stderr).unwrap();
    assert_eq!(not_sqlite.status.code(), Some(1), "{stderr}");
    assert!(not_sqlite.stdout.is_empty());
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{stderr}");
    assert!(
        lines[0].starts_with("database check: SQLite reported damage: "),
        "{stderr}"
    );
    assert!(lines[1].starts_with("audit check: "), "{stderr}");

    fs::remove_file(vault.db()).unwrap();
    let missing = vault.check();
    let stderr = String::from_utf8(missing.stderr).unwrap();
    assert_eq!(missing.status.code(), Some(1), "{stderr}");
    assert!(missing.stdout.is_empty());
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{stderr}");
    assert!(
        lines[0].starts_with("database check: could not run: "),
        "{stderr}"
    );
    assert_eq!(
        lines[1],
        "audit check: could not run without a store read snapshot"
    );
    assert!(!vault.db().exists());
}

#[test]
fn verify_store_leaves_vault_files_and_permissions_as_it_found_them() {
    let vault = Vault::new("read-only");
    let data = &vault.config.data_dir;
    let key_source = data.join("key-source");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A resolver that secures the directory before reading the key would change it.
        fs::set_permissions(data, fs::Permissions::from_mode(0o750)).unwrap();
    }

    let capture = || {
        let mut paths = vec![data.clone(), vault.key_path.clone()];
        paths.extend(
            fs::read_dir(data)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|path| {
                    !matches!(
                        path.file_name().unwrap().to_str(),
                        Some("store.db-wal" | "store.db-shm")
                    )
                }),
        );
        paths.sort();
        #[cfg(unix)]
        let modes = {
            use std::os::unix::fs::PermissionsExt;
            paths
                .iter()
                .map(|path| fs::metadata(path).unwrap().permissions().mode())
                .collect::<Vec<_>>()
        };
        #[cfg(not(unix))]
        let modes = paths
            .iter()
            .map(|path| fs::metadata(path).unwrap().permissions().readonly())
            .collect::<Vec<_>>();
        (paths, modes)
    };

    let source_bytes = fs::read(&key_source).unwrap();
    let paths_and_modes = capture();
    assert_intact(vault.check());
    assert_eq!(capture(), paths_and_modes);
    assert_eq!(fs::read(&key_source).unwrap(), source_bytes);

    // Older stores may not have a key-source file. Verification should not create
    // one even when the operator supplies the correct key path.
    fs::remove_file(&key_source).unwrap();
    let paths_and_modes = capture();
    assert_intact(vault.check());
    assert_eq!(capture(), paths_and_modes);
    assert!(!key_source.exists());
}
