use std::io::Write;
use std::path::{Path, PathBuf};

use cortexkit_store::{Isolation, SqliteStore, StorageBackend, StorageDescriptor};
use credentials_core::key::MasterKey;
use credentials_core::store::{EncryptedStore, AUDIT_KEY_SECRET_NAME};
use credentials_core::test_support::TestTempDir;
use serde::Deserialize;
use serde_json::{json, Value};

pub const INPUTS: &str = include_str!("../fixtures/login_oracle/inputs.json");
pub const EXPECTED: &str = include_str!("../fixtures/login_oracle/expected.json");

pub const ANTHROPIC_ACCESS: &str = "fixture-anthropic-access-sentinel";
pub const ANTHROPIC_REFRESH: &str = "fixture-anthropic-refresh-sentinel";

pub fn anthropic_tokens(expires_in: i64) -> Value {
    json!({
        "access_token": ANTHROPIC_ACCESS,
        "refresh_token": ANTHROPIC_REFRESH,
        "expires_in": expires_in,
        "account": {"uuid": "fixture-account", "email_address": "fixture@example.test"},
        "organization": {"name": "Fixture Organization"},
    })
}

pub fn anthropic_profile() -> Value {
    json!({"organization": {"organization_type": "claude_pro"}})
}

pub fn invalid_anthropic_grants() -> [(&'static str, Value); 4] {
    let mut missing = anthropic_tokens(31_536_000);
    missing.as_object_mut().unwrap().remove("expires_in");
    let mut non_integer = anthropic_tokens(31_536_000);
    non_integer["expires_in"] = json!(31_536_000.5);
    let mut no_refresh = anthropic_tokens(28_800);
    no_refresh["refresh_token"] = json!("");
    let mut no_access = anthropic_tokens(31_536_000);
    no_access["access_token"] = json!("");
    [
        ("missing-expiry", missing),
        ("fractional-expiry", non_integer),
        ("empty-refresh", no_refresh),
        ("empty-access", no_access),
    ]
}

pub fn stored_envelope(db: &rusqlite::Connection, id: &str) -> (String, i64, Vec<u8>) {
    db.query_row(
        "SELECT incarnation, record_version, envelope FROM credentials WHERE credential_id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap()
}

pub fn end_row(db: &rusqlite::Connection, id: &str) -> Option<(String, i64, i64)> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT incarnation, record_version, ends_at_ms FROM credential_token_ends WHERE credential_id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .unwrap()
}

#[derive(Clone, Deserialize)]
pub struct Inputs {
    pub wall_ms: i64,
    master_key_hex: String,
    audit_key_hex: String,
    pub cases: Vec<Case>,
}

impl Inputs {
    pub fn master_key(&self) -> MasterKey {
        MasterKey::from_bytes(decode_key(&self.master_key_hex))
    }
}

#[derive(Clone, Deserialize)]
pub struct Case {
    pub name: String,
    pub provider: String,
    pub id: String,
    #[serde(default)]
    pub device: bool,
    pub browser: Option<Browser>,
    pub key: Option<String>,
    pub account_id: Option<String>,
    pub replies: Vec<Value>,
}

#[derive(Clone, Deserialize)]
pub struct Browser {
    pub wire: Value,
    pub code: String,
}

pub struct Vault {
    pub root: TestTempDir,
    pub master_key: MasterKey,
}

impl Vault {
    pub fn new(name: &str, inputs: &Inputs) -> Self {
        let vault = Self {
            root: TestTempDir::new(format!("login-oracle-{}-{name}", std::process::id())),
            master_key: inputs.master_key(),
        };
        std::fs::create_dir(vault.data_dir()).unwrap();
        write_master_key(&vault.root.join("master.key"), &inputs.master_key_hex);

        EncryptedStore::migrate(&vault.sqlite()).unwrap();
        let envelope = credentials_core::seal(
            &vault.master_key,
            &decode_key(&inputs.audit_key_hex),
            &credentials_core::RecordBinding {
                credential_id: AUDIT_KEY_SECRET_NAME,
                record_version: 0,
            },
        )
        .unwrap();
        let db = rusqlite::Connection::open(vault.data_dir().join("store.db")).unwrap();
        db.execute(
            "INSERT INTO vault_secrets (name, key_id, envelope) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                AUDIT_KEY_SECRET_NAME,
                vault.master_key.key_id().to_hex(),
                envelope
            ],
        )
        .unwrap();
        vault
    }

    pub fn data_dir(&self) -> PathBuf {
        self.root.join("vault")
    }

    pub fn sqlite(&self) -> SqliteStore {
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
}

fn write_master_key(path: &Path, hex: &str) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .unwrap()
        .write_all(hex.as_bytes())
        .unwrap();
}

fn decode_key(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "fixture key must encode 32 bytes");
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}
pub fn snapshot(store: &EncryptedStore, id: &str) -> Value {
    let record = store.get(id).unwrap();
    let mut record: Value = serde_json::from_slice(&record.encode().unwrap()).unwrap();
    // The provider-reported tier and raw name are stable; the observation time is not.
    let fields = record.as_object_mut().unwrap();
    fields.remove("detected_plan_tier_observed_at_ms");
    if let Some(plan) = fields
        .get_mut("detected_plan")
        .and_then(Value::as_object_mut)
    {
        plan.remove("observed_at_ms");
    }
    let meta = store.meta(id).unwrap();
    assert_eq!(store.verify_audit_chain().unwrap(), None);
    let audit: Vec<Value> = store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .map(|entry| {
            json!({
                "seq": entry.seq,
                "op": entry.op,
                "credential_id": entry.credential_id,
                "payload_hash": entry.payload_hash,
                "actor": entry.actor,
                "alarm": entry.alarm,
                "alarm_reason": entry.alarm_reason,
            })
        })
        .collect();
    assert!(!audit.is_empty(), "the login must leave an audit entry");
    json!({
        "record": record,
        "metadata": {"categories": meta.categories, "provider_ids": meta.provider_ids},
        "audit": audit,
    })
}
