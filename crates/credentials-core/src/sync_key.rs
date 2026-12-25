//! The vault's reserved hybrid recipient, stored as a seed rather than an expanded key.

use super::*;
use crate::sync_seal::{self, Plaintext, PrivateKey, PublicKey, ML_KEM_SEED_LEN, X25519_LEN};

pub const SYNC_KEY_RECORD_ID: &str = "kem:vault-sync:1";
const KEY_MARKER: &[u8] = b"claustrum/vault-sync-key/v1\0";
const PAYLOAD_LEN: usize = KEY_MARKER.len() + X25519_LEN + ML_KEM_SEED_LEN;

struct StoredKey {
    state: String,
    version: i64,
    envelope: Vec<u8>,
}

fn read_row(conn: &rusqlite::Connection) -> rusqlite::Result<Option<StoredKey>> {
    conn.query_row(
        "SELECT state, record_version, envelope FROM credentials WHERE credential_id = ?1",
        [SYNC_KEY_RECORD_ID],
        |r| {
            Ok(StoredKey {
                state: r.get(0)?,
                version: r.get(1)?,
                envelope: r.get(2)?,
            })
        },
    )
    .optional()
}

fn derive_private(payload: &[u8]) -> Option<PrivateKey> {
    let bytes = payload.strip_prefix(KEY_MARKER)?;
    let (x25519, seed) = bytes.split_at_checked(X25519_LEN)?;
    PrivateKey::from_seed(x25519.try_into().ok()?, seed.try_into().ok()?).ok()
}

fn generate_payload() -> rusqlite::Result<Vec<u8>> {
    let mut payload = zeroize::Zeroizing::new(vec![0; PAYLOAD_LEN]);
    payload[..KEY_MARKER.len()].copy_from_slice(KEY_MARKER);
    getrandom::getrandom(&mut payload[KEY_MARKER.len()..])
        .map_err(|_| rusqlite_err("sync key randomness unavailable"))?;
    Ok(std::mem::take(&mut *payload))
}

impl EncryptedStore {
    fn derive_stored_sync_key(&self, row: &StoredKey) -> Option<PrivateKey> {
        if row.state != RecordState::Active.as_str() {
            return None;
        }
        let binding = RecordBinding {
            credential_id: SYNC_KEY_RECORD_ID,
            record_version: row.version.try_into().ok()?,
        };
        let bytes = envelope::open(&self.key, &row.envelope, &binding).ok()?;
        let record = VaultRecord::decode(&bytes).ok()?;
        if record.kind != CredentialKind::KemKey {
            return None;
        }
        derive_private(record.payload.expose())
    }

    /// Sync startup: reuse a readable key, or install and audit a fresh pair in
    /// one fenced transaction. Store read errors abort rather than reminting.
    pub fn ensure_sync_key(&self) -> Result<PublicKey, StoreOpError> {
        self.fenced_write(|tx| {
            let row = read_row(tx)?;
            if let Some(public) = row.as_ref()
                .and_then(|row| self.derive_stored_sync_key(row))
                .and_then(|key| key.public_key().ok())
            {
                return Ok(public);
            }
            let mut record = VaultRecord::new_static(CredentialKind::KemKey, "vault", generate_payload()?, None);
            let public = derive_private(record.payload.expose())
                .and_then(|key| key.public_key().ok())
                .ok_or_else(|| rusqlite_err("invalid generated sync key"))?;
            let version = row.as_ref().map_or(0, |row| row.version).checked_add(1)
                .ok_or_else(|| rusqlite_err("sync key record version overflow"))?;
            record.record_version = version.try_into().map_err(|_| rusqlite_err("invalid sync key record version"))?;
            let blob = self.seal_record(SYNC_KEY_RECORD_ID, &record)
                .map_err(|_| rusqlite_err("sync key record seal failed"))?;
            let now = now_ms();
            tx.execute(
                "INSERT INTO credentials (credential_id, record_version, key_id, envelope, state, updated_at_ms, created_at_ms, created_by) \
                 VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?5, 'vault') \
                 ON CONFLICT(credential_id) DO UPDATE SET record_version = excluded.record_version, \
                 key_id = excluded.key_id, envelope = excluded.envelope, state = 'active', stale_pending = 0, \
                 updated_at_ms = excluded.updated_at_ms, incarnation = lower(hex(randomblob(16)))",
                rusqlite::params![SYNC_KEY_RECORD_ID, version, self.key_id.to_hex(), blob, now],
            )?;
            write_token_end_tx(tx, SYNC_KEY_RECORD_ID, &record)?;
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op: if row.is_some() { AuditOp::Overwrite } else { AuditOp::Put },
                credential_id: Some(SYNC_KEY_RECORD_ID.to_owned()),
                actor: "vault".to_owned(),
                payload_hash: Some(hex32(&audit::payload_fingerprint(&self.audit_key, record.payload.expose()))),
                alarm: None,
            })?;
            Ok(public)
        }).map_err(StoreOpError::from)
    }

    /// Open with the reserved key after the caller validates the hub signature
    /// and address. Unreadable records are replaced only by sync startup.
    pub fn open_sync_entry(
        &self,
        encapsulation: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Plaintext, StoreOpError> {
        let row = self.store.with_conn(read_row).map_err(StoreOpError::from)?;
        let private = row
            .as_ref()
            .and_then(|row| self.derive_stored_sync_key(row))
            .ok_or(StoreOpError::NotFound)?;
        sync_seal::open(&private, encapsulation, ciphertext, aad)
            .map_err(|_| StoreOpError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::open_ready_sqlite;
    use crate::{kem, test_support::TestTempDir};
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn new_store() -> (TestTempDir, EncryptedStore) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = TestTempDir::new(format!(
            "ck-sync-key-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let store = open_store(&root, 11);
        (root, store)
    }

    fn open_store(root: &TestTempDir, seed: u8) -> EncryptedStore {
        let sqlite = open_ready_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        EncryptedStore::open(sqlite, MasterKey::from_bytes([seed; 32])).unwrap()
    }

    fn corrupt(store: &EncryptedStore) {
        store.fenced_write(|tx| {
            let count = tx.execute("UPDATE credentials SET envelope = X'00', state = 'corrupt' WHERE credential_id = ?1", [SYNC_KEY_RECORD_ID])?;
            assert_eq!(count, 1);
            Ok(())
        }).unwrap();
    }

    #[test]
    fn sync_key_survives_restart_and_master_key_rotation() {
        let (root, store) = new_store();
        let public = store.ensure_sync_key().unwrap();
        let row = store.get(SYNC_KEY_RECORD_ID).unwrap();
        assert_eq!(row.kind, CredentialKind::KemKey);
        assert!(!row.kind.payload_gettable());
        assert!(row.payload.expose().starts_with(KEY_MARKER));
        assert_eq!(row.payload.expose().len(), PAYLOAD_LEN);
        let version = row.record_version;
        let payload = b"sync entry";
        let aad = b"signed address";
        let sealed = sync_seal::seal(&public, payload, aad).unwrap();
        drop(store);

        let mut store = open_store(&root, 11);
        assert_eq!(store.ensure_sync_key().unwrap().key_id(), public.key_id());
        store
            .rotate_master_key(MasterKey::from_bytes([12; 32]))
            .unwrap();
        drop(store);

        let store = open_store(&root, 12);
        assert_eq!(store.ensure_sync_key().unwrap(), public);
        assert_eq!(
            store.get(SYNC_KEY_RECORD_ID).unwrap().record_version,
            version
        );
        let opened = store
            .open_sync_entry(&sealed.encapsulation, &sealed.ciphertext, aad)
            .unwrap();
        assert!(opened.as_ref() == payload);
        assert_eq!(store.verify_audit_chain().unwrap(), None);
        assert_eq!(key_audit_ops(&store), ["put"]);
    }

    fn key_audit_ops(store: &EncryptedStore) -> Vec<String> {
        store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.credential_id.as_deref() == Some(SYNC_KEY_RECORD_ID))
            .map(|entry| entry.op)
            .collect()
    }

    #[test]
    fn sync_key_replaces_unreadable_record_on_restart() {
        let (root, store) = new_store();
        let old = store.ensure_sync_key().unwrap();
        let sealed = sync_seal::seal(&old, b"old list", b"aad").unwrap();
        // Simulate damage not yet diagnosed by quarantine or rotation.
        store
            .fenced_write(|tx| {
                assert_eq!(
                    tx.execute(
                        "UPDATE credentials SET envelope = X'00' WHERE credential_id = ?1",
                        [SYNC_KEY_RECORD_ID]
                    )?,
                    1
                );
                Ok(())
            })
            .unwrap();
        drop(store);
        let store = open_store(&root, 11);
        let new = store.ensure_sync_key().unwrap();
        assert_ne!(old.key_id(), new.key_id());
        assert_eq!(store.ensure_sync_key().unwrap(), new);
        assert!(store
            .open_sync_entry(&sealed.encapsulation, &sealed.ciphertext, b"aad")
            .is_err());
        assert_eq!(key_audit_ops(&store), ["put", "overwrite"]);
    }

    #[test]
    fn sync_key_marker_refused_by_legacy_kem() {
        // The remainder may be valid UTF-8 by chance. The marker must still
        // prevent the legacy PEM paths from using these bytes.
        let mut payload = vec![b'x'; PAYLOAD_LEN];
        payload[..KEY_MARKER.len()].copy_from_slice(KEY_MARKER);
        assert!(derive_private(&payload).is_some());
        let marked = std::str::from_utf8(&payload).unwrap();
        let pem = kem::generate_key().unwrap();
        let (public, _) = kem::public_half(&pem).unwrap();
        let (enc, ct) = kem::seal_base(&public, b"test", b"info", b"aad").unwrap();
        assert!(kem::open_base(marked, &enc, &ct, b"info", b"aad").is_err());
        assert!(kem::seal_auth(marked, &public, b"test", b"info", b"aad").is_err());
        assert!(kem::open_base(&pem, &enc, &ct, b"info", b"aad").unwrap() == b"test");
        assert!(kem::seal_auth(&pem, &public, b"test", b"info", b"aad").is_ok());
        assert!(derive_private(&payload[..PAYLOAD_LEN - 1]).is_none());
        payload.push(0);
        assert!(derive_private(&payload).is_none());
    }

    fn assert_reserved(op: impl Fn(&EncryptedStore) -> Result<(), StoreOpError>) {
        let (_root, store) = new_store();
        assert!(
            matches!(op(&store), Err(StoreOpError::NotFound)),
            "reserved key slot is absent"
        );
        assert!(store.store.with_conn(read_row).unwrap().is_none());
        store.ensure_sync_key().unwrap();
        assert!(
            matches!(op(&store), Err(StoreOpError::NotFound)),
            "reserved key slot is active"
        );
        corrupt(&store);
        assert!(
            matches!(op(&store), Err(StoreOpError::NotFound)),
            "reserved key slot is corrupt"
        );
        let row = store.store.with_conn(read_row).unwrap().unwrap();
        assert_eq!(row.state, "corrupt");
        assert_eq!(row.version, 1);
        assert_eq!(key_audit_ops(&store), ["put"]);
    }

    fn ordinary_kem_record() -> VaultRecord {
        VaultRecord::new_static(
            CredentialKind::KemKey,
            "operator",
            kem::generate_key().unwrap().into_bytes(),
            None,
        )
    }

    #[test]
    fn sync_key_refuses_generic_create() {
        let record = ordinary_kem_record();
        assert_reserved(|store| store.create(SYNC_KEY_RECORD_ID, &record));
    }

    #[test]
    fn sync_key_refuses_generic_overwrite() {
        let record = ordinary_kem_record();
        assert_reserved(|store| {
            store.overwrite_unconditional_audited(
                SYNC_KEY_RECORD_ID,
                &record,
                AuditCtx::admin(AuditOp::Overwrite),
            )
        });
    }

    #[test]
    fn sync_key_refuses_generic_remove() {
        assert_reserved(|store| {
            store
                .remove_audited(SYNC_KEY_RECORD_ID, AuditCtx::admin(AuditOp::Remove))
                .map(|_| ())
        });
    }
}
