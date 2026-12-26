//! The sender keys for phone alerts in the store: reading them, making the next one with
//! its grants, and removing an old one with its grants. The key itself, its root and the
//! derivation of a phone's secret are in [`crate::push_key`].

use super::federation_store::{member_grants_conn, revoke_member_grant_tx};
use super::*;
use crate::federation::MemberGrantSelector;
use crate::push_key::{
    derive_phone_secret, new_kem_record, sender_number, FINGERPRINT_LEN, ROOT_LEN,
    SENDER_KEY_PREFIX,
};
use crate::secret::{Secret, SecretBytes};

/// The module that sends phone alerts. It alone gets grants for a new sender key.
pub const PUSH_SENDER_MODULE: &str = "prefrontal";
const PUSH_SENDER_ACTOR: &str = "reserved:prefrontal";

/// One active sender key. Its root can't leave this module.
#[derive(Debug, Clone)]
pub struct PushSenderKey {
    pub credential_id: String,
    pub key_id: String,
    pub public_key: Vec<u8>,
    /// When the key's row was made. Replacing the key under the same id keeps it.
    pub created_at_ms: i64,
    number: u64,
    root: Option<SecretBytes>,
}

impl PushSenderKey {
    /// Whether the key was made with a root, so that alerts can use a phone's secret.
    pub fn has_secret(&self) -> bool {
        self.root.is_some()
    }

    fn from_record(credential_id: &str, record: &VaultRecord, created_at_ms: i64) -> Option<Self> {
        if record.kind != CredentialKind::KemKey {
            return None;
        }
        let pem = std::str::from_utf8(record.payload.expose()).ok()?;
        let (public_key, key_id) = crate::kem::public_half(pem).ok()?;
        let root = record.push_root.clone();
        if root
            .as_ref()
            .is_some_and(|root| root.expose().len() != ROOT_LEN)
        {
            return None;
        }
        Some(Self {
            credential_id: credential_id.to_owned(),
            key_id,
            public_key,
            created_at_ms,
            number: sender_number(credential_id)?,
            root,
        })
    }
}

/// One phone's secret for one sender key.
#[derive(Debug, Clone)]
pub struct PushPhoneSecret {
    pub key_id: String,
    pub psk: Secret<[u8; 32]>,
}

/// What [`EncryptedStore::push_sender_key_next`] answers with.
#[derive(Debug, Clone)]
pub struct NextPushSenderKey {
    pub key: PushSenderKey,
    /// False if the key was there already.
    pub created: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushKeyRetirement {
    Retired,
    /// The vault has no such key.
    Absent,
    /// This is the newest key, so alerts are sealed with it. Nothing was changed.
    InUse,
}

/// The first text after every id with the prefix `kem:mac-push:`.
fn prefix_end() -> String {
    // ';' is the character after ':'.
    format!("{};", SENDER_KEY_PREFIX.trim_end_matches(':'))
}

/// The highest number a sender key has had in this vault, removed keys included: the audit
/// log keeps every id that was ever stored.
fn highest_number(conn: &rusqlite::Connection) -> rusqlite::Result<u64> {
    let mut statement = conn.prepare(
        "SELECT credential_id FROM credentials WHERE credential_id >= ?1 AND credential_id < ?2 \
         UNION \
         SELECT credential_id FROM audit_log WHERE credential_id >= ?1 AND credential_id < ?2",
    )?;
    let ids = statement.query_map([SENDER_KEY_PREFIX, &prefix_end()], |row| {
        row.get::<_, String>(0)
    })?;
    let mut highest = 0;
    for id in ids {
        highest = highest.max(sender_number(&id?).unwrap_or(0));
    }
    Ok(highest)
}

impl EncryptedStore {
    /// Make the next sender key's record from this one instead of from random bytes, so a
    /// recorded sample stays the same. Never compiled into a release build.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fix_next_push_record_for_test(&self, record: VaultRecord) {
        *self.next_push_record.lock().unwrap() = Some(record);
    }

    fn new_push_record(&self, credential_id: &str) -> Result<VaultRecord, String> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(record) = self.next_push_record.lock().unwrap().take() {
            return Ok(record);
        }
        new_kem_record(credential_id, "vault")
    }

    /// The active sender keys, newest first. A key that can't be read is left out: the
    /// others keep working.
    pub fn push_sender_keys(&self) -> Result<Vec<PushSenderKey>, StoreOpError> {
        self.store
            .with_read(|conn| self.push_sender_keys_conn(conn))
            .map_err(StoreOpError::from)
    }

    fn push_sender_keys_conn(
        &self,
        conn: &rusqlite::Connection,
    ) -> rusqlite::Result<Vec<PushSenderKey>> {
        // Only a row older than the column can lack its creation time. Its last change is
        // the closest time known, and it is never earlier than the creation.
        let mut statement = conn.prepare(
            "SELECT credential_id, record_version, envelope, \
                    COALESCE(created_at_ms, updated_at_ms) FROM credentials \
             WHERE state = 'active' AND credential_id >= ?1 AND credential_id < ?2",
        )?;
        let rows = statement.query_map([SENDER_KEY_PREFIX, &prefix_end()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                get_sql_uint::<u64>(row, 1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut keys = Vec::new();
        for row in rows {
            let (credential_id, record_version, blob, created_at_ms) = row?;
            let binding = RecordBinding {
                credential_id: &credential_id,
                record_version,
            };
            let record = envelope::open(&self.key, &blob, &binding)
                .ok()
                .and_then(|body| VaultRecord::decode(&body).ok());
            keys.extend(
                record.and_then(|r| PushSenderKey::from_record(&credential_id, &r, created_at_ms)),
            );
        }
        keys.sort_by_key(|key| std::cmp::Reverse(key.number));
        Ok(keys)
    }

    /// One phone's secret for each active sender key that has a root, newest first.
    pub fn push_phone_secrets(
        &self,
        fingerprint: &[u8; FINGERPRINT_LEN],
    ) -> Result<Vec<PushPhoneSecret>, StoreOpError> {
        Ok(self
            .push_sender_keys()?
            .into_iter()
            .filter_map(|key| {
                let psk = derive_phone_secret(key.root.as_ref()?, fingerprint)?.psk;
                Some(PushPhoneSecret {
                    key_id: key.key_id,
                    psk,
                })
            })
            .collect())
    }

    /// Return the next sender key, making it if needed.
    ///
    /// While an older active key exists, the newest one is the next one: the sender is
    /// still moving its phones to it. So a repeated call after a lost answer makes no
    /// further key then, and a third key needs the retirement of an old one first. Without
    /// an older key, a repeated call does make a second one. The key, its root and the
    /// sender's two grants are one transaction.
    pub fn push_sender_key_next(&self) -> Result<NextPushSenderKey, StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            let mut keys = self.push_sender_keys_conn(tx)?;
            if keys.len() > 1 {
                return Ok(Ok(NextPushSenderKey {
                    key: keys.swap_remove(0),
                    created: false,
                }));
            }
            let Some(number) = highest_number(tx)?.checked_add(1) else {
                return Ok(Err(StoreOpError::Store(
                    "no number is left for a phone alert key".into(),
                )));
            };
            let id = format!("{SENDER_KEY_PREFIX}{number}");
            let record = match self.new_push_record(&id) {
                Ok(record) => record,
                Err(error) => return Ok(Err(StoreOpError::Store(error))),
            };
            let now = now_ms();
            let Some(key) = PushSenderKey::from_record(&id, &record, now) else {
                return Ok(Err(StoreOpError::Store(
                    "the new phone alert key is unusable".into(),
                )));
            };
            let ctx = |op| AuditCtx {
                op,
                actor: PUSH_SENDER_ACTOR,
                alarm: None,
            };
            if let Err(error) =
                self.create_audited_in_tx(tx, &id, &record, ctx(AuditOp::Put), now)?
            {
                return Ok(Err(error));
            }
            for operation in [GrantOperation::Read, GrantOperation::Seal] {
                if let Err(error) = validate_read_grant(
                    "reserved",
                    PUSH_SENDER_MODULE,
                    SelectorKind::Exact,
                    &id,
                    operation,
                ) {
                    return Ok(Err(error));
                }
                create_read_grant_audited_tx(
                    tx,
                    &self.audit_key,
                    "reserved",
                    PUSH_SENDER_MODULE,
                    SelectorKind::Exact,
                    &id,
                    operation,
                    grant_install_ms(),
                    GrantProvenance::BuiltInDefault,
                    ctx(AuditOp::GrantCreate),
                )?;
            }
            Ok(Ok(NextPushSenderKey { key, created: true }))
        })
    }

    /// Remove an old sender key with its root, its handles and every grant that names it,
    /// in one transaction. The newest active key stays.
    pub fn push_sender_key_retire(
        &self,
        credential_id: &str,
    ) -> Result<PushKeyRetirement, StoreOpError> {
        if sender_number(credential_id).is_none() {
            return Ok(PushKeyRetirement::Absent);
        }
        self.fenced_write(|tx| {
            let keys = self.push_sender_keys_conn(tx)?;
            if keys
                .first()
                .is_some_and(|key| key.credential_id == credential_id)
            {
                return Ok(PushKeyRetirement::InUse);
            }
            if super::credentials::remove_credential_rows_tx(self, tx, credential_id)?.is_none() {
                return Ok(PushKeyRetirement::Absent);
            }
            append_audit_tx(
                tx,
                &self.audit_key,
                &AuditRecord {
                    op: AuditOp::Remove,
                    credential_id: Some(credential_id.to_owned()),
                    payload_hash: None,
                    actor: PUSH_SENDER_ACTOR.to_owned(),
                    alarm: None,
                },
            )?;
            for grant in read_grants_from_conn(tx, None, None, read_schema_version(tx)?)? {
                if grant.selector_kind != SelectorKind::Exact || grant.selector != credential_id {
                    continue;
                }
                revoke_read_grant_audited_tx(
                    tx,
                    &self.audit_key,
                    &grant.principal_kind,
                    &grant.principal_id,
                    grant.selector_kind,
                    &grant.selector,
                    grant.operation,
                    AuditCtx {
                        op: AuditOp::GrantRevoke,
                        actor: PUSH_SENDER_ACTOR,
                        alarm: None,
                    },
                )?;
            }
            // A grant to a paired computer could never read a KEM key, but it names this one.
            for grant in member_grants_conn(tx)? {
                if matches!(&grant.selector, MemberGrantSelector::Exact(id) if id == credential_id)
                {
                    revoke_member_grant_tx(tx, &self.audit_key, &grant)?;
                }
            }
            Ok(PushKeyRetirement::Retired)
        })
        .map_err(StoreOpError::from)
    }
}

#[cfg(test)]
#[path = "store_push_keys_tests.rs"]
mod tests;
