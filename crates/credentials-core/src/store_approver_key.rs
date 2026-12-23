//! The approval key the vault keeps for a computer that can't keep one itself.
//!
//! A signature by this key counts as a person's approval on every computer of that person,
//! so the store signs only a [`SignableText`]: an input it has read completely, together
//! with the question it wrote from it. Signing consumes the value, so one answer from the
//! person can't produce two signatures.

use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use zeroize::Zeroizing;

use super::{append_audit_tx, fleet_records::FleetRecordTransaction, EncryptedStore, StoreOpError};
use crate::{
    audit::{AuditOp, AuditRecord},
    envelope::{self, RecordBinding},
    KeyId, MasterKey,
};
use cortexkit_fleet_records::fingerprint;

#[path = "approver_text.rs"]
mod text;
pub use text::{
    ApprovalText, CardEnvelope, FaultyPart, Reader, SignableText, TextNotSignable, MAX_CARD_DIGESTS,
};

const ACTOR: &str = "operator_app:alfonso-desktop";

/// A new private key that isn't stored yet.
pub struct NewApproverKey(SigningKey);

impl NewApproverKey {
    pub fn generate() -> Result<Self, StoreOpError> {
        // A random scalar is out of range about once in 2^32 tries.
        for _ in 0..8 {
            let mut scalar = Zeroizing::new([0; 32]);
            getrandom::getrandom(scalar.as_mut_slice())
                .map_err(|_| StoreOpError::Store("csprng".into()))?;
            if let Ok(key) = SigningKey::from_slice(scalar.as_slice()) {
                return Ok(Self(key));
            }
        }
        Err(StoreOpError::Store("csprng".into()))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_scalar_for_test(scalar: &[u8; 32]) -> Self {
        Self(SigningKey::from_slice(scalar).expect("a valid test scalar"))
    }
}

/// The public half of the key this computer's vault can sign with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldApproverKey {
    /// The uncompressed SEC1 point.
    pub public_key: Vec<u8>,
    pub fingerprint: String,
    /// The vault's own list names it as this computer's key. Registration with Connected
    /// Devices comes before that, so a key that is only made is not registered.
    pub registered: bool,
}

struct Row {
    machine_id: String,
    public_key: Vec<u8>,
    envelope: Vec<u8>,
}

fn sealed_name(machine: &str) -> String {
    format!("__vault_approver_key__:{machine}")
}

fn public_half(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn read_row(conn: &Connection) -> rusqlite::Result<Option<Row>> {
    conn.query_row(
        "SELECT machine_id, public_key, envelope FROM approver_key WHERE singleton = 1",
        [],
        |row| {
            Ok(Row {
                machine_id: row.get(0)?,
                public_key: row.get(1)?,
                envelope: row.get(2)?,
            })
        },
    )
    .optional()
}

impl Row {
    /// `None` when this computer can't use the row: another computer made it, or it is damaged.
    fn open(&self, master_key: &MasterKey, machine: &str) -> Option<SigningKey> {
        if self.machine_id != machine {
            return None;
        }
        let name = sealed_name(machine);
        let scalar = envelope::open(master_key, &self.envelope, &binding(&name)).ok()?;
        let key = SigningKey::from_slice(&scalar).ok()?;
        (public_half(&key) == self.public_key).then_some(key)
    }

    fn held(self, conn: &Connection) -> rusqlite::Result<HeldApproverKey> {
        Ok(HeldApproverKey {
            fingerprint: fingerprint(&self.public_key),
            registered: listed(conn, &self.public_key)?,
            public_key: self.public_key,
        })
    }
}

fn binding(name: &str) -> RecordBinding<'_> {
    RecordBinding {
        credential_id: name,
        record_version: 0,
    }
}

fn seal(
    master_key: &MasterKey,
    machine: &str,
    key: &SigningKey,
) -> rusqlite::Result<(String, Vec<u8>)> {
    let scalar = Zeroizing::new(<[u8; 32]>::from(key.to_bytes()));
    let sealed = envelope::seal(
        master_key,
        scalar.as_slice(),
        &binding(&sealed_name(machine)),
    )
    .map_err(|_| super::rusqlite_err("cannot seal the approval key"))?;
    Ok((KeyId::to_hex(&master_key.key_id()), sealed))
}

/// Destroy the key and remember only its fingerprint, until Connected Devices has taken the
/// withdrawal. Connected Devices ignores a fingerprint that it doesn't list.
fn drop_key_tx(tx: &Transaction<'_>, public_key: &[u8]) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM approver_key", [])?;
    tx.execute(
        "INSERT INTO approver_key_withdrawals (fingerprint) VALUES (?1) ON CONFLICT DO NOTHING",
        [fingerprint(public_key)],
    )?;
    Ok(())
}

/// A restored store may be on another computer, where this key would approve in the name of
/// the first one. The recovery command can't tell, so the key never survives a restore.
pub(crate) fn discard_for_recovery(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    match read_row(tx)? {
        Some(row) => drop_key_tx(tx, &row.public_key),
        None => Ok(()),
    }
}

pub(super) fn rotate_tx(
    tx: &Transaction<'_>,
    old_key: &MasterKey,
    new_key: &MasterKey,
) -> rusqlite::Result<()> {
    let Some(row) = read_row(tx)? else {
        return Ok(());
    };
    let Some(key) = row.open(old_key, &row.machine_id) else {
        // An unreadable key can't sign and must not stop the rotation of everything else.
        return drop_key_tx(tx, &row.public_key);
    };
    let (key_id, sealed) = seal(new_key, &row.machine_id, &key)?;
    tx.execute(
        "UPDATE approver_key SET key_id = ?1, envelope = ?2 WHERE singleton = 1",
        params![key_id, sealed],
    )?;
    Ok(())
}

fn listed(conn: &Connection, public_key: &[u8]) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_desktop_key WHERE singleton = 1 AND public_key = ?1)",
        [public_key],
        |row| row.get(0),
    )
}

fn audit_record(op: AuditOp, payload_hash: String) -> AuditRecord {
    AuditRecord {
        op,
        credential_id: None,
        payload_hash: Some(payload_hash),
        actor: ACTOR.into(),
        alarm: None,
    }
}

impl EncryptedStore {
    /// The key this computer can sign with, if there is one.
    pub fn approver_key(&self, machine: &str) -> Result<Option<HeldApproverKey>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let Some(row) = read_row(&read)? else {
                    return Ok(None);
                };
                if row.open(&self.key, machine).is_none() {
                    return Ok(None);
                }
                row.held(&read).map(Some)
            })
            .map_err(Into::into)
    }

    /// Keep `new` unless this computer already has a usable key, and return the public half
    /// of the one it has now.
    pub fn keep_approver_key(
        &self,
        machine: &str,
        new: NewApproverKey,
    ) -> Result<HeldApproverKey, StoreOpError> {
        self.fenced_write(|tx| {
            if let Some(row) = read_row(tx)? {
                if row.open(&self.key, machine).is_some() {
                    return row.held(tx);
                }
                drop_key_tx(tx, &row.public_key)?;
            }
            let public_key = public_half(&new.0);
            let (key_id, sealed) = seal(&self.key, machine, &new.0)?;
            tx.execute(
                "INSERT INTO approver_key (singleton, machine_id, public_key, key_id, envelope)
                 VALUES (1, ?1, ?2, ?3, ?4)",
                params![machine, public_key, key_id, sealed],
            )?;
            let held = HeldApproverKey {
                fingerprint: fingerprint(&public_key),
                public_key,
                registered: false,
            };
            append_audit_tx(
                tx,
                &self.audit_key,
                &audit_record(AuditOp::ApproverKeyCreate, held.fingerprint.clone()),
            )?;
            Ok(held)
        })
        .map_err(Into::into)
    }

    /// Destroy the key at once, take it off the vault's own list, and queue its withdrawal
    /// from Connected Devices. A key that something else registered later stays listed.
    pub fn delete_approver_key(&self, now_ms: u64) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            let Some(row) = read_row(tx)? else {
                return Ok(());
            };
            if listed(tx, &row.public_key)? {
                FleetRecordTransaction::for_read(tx, self).set_desktop_key(None, now_ms)?;
                append_audit_tx(
                    tx,
                    &self.audit_key,
                    &audit_record(AuditOp::FleetDesktopKeyRemove, fingerprint(&row.public_key)),
                )?;
            }
            drop_key_tx(tx, &row.public_key)?;
            append_audit_tx(
                tx,
                &self.audit_key,
                &audit_record(AuditOp::ApproverKeyDelete, fingerprint(&row.public_key)),
            )?;
            Ok(())
        })
        .map_err(Into::into)
    }

    pub fn approver_key_withdrawals(&self) -> Result<Vec<String>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                conn.prepare("SELECT fingerprint FROM approver_key_withdrawals ORDER BY 1")?
                    .query_map([], |row| row.get(0))?
                    .collect()
            })
            .map_err(Into::into)
    }

    pub fn finish_approver_key_withdrawal(&self, fingerprint: &str) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            tx.execute(
                "DELETE FROM approver_key_withdrawals WHERE fingerprint = ?1",
                [fingerprint],
            )?;
            Ok(())
        })
        .map_err(Into::into)
    }

    /// Sign the text the person has just confirmed. `None` when the key it was read for is
    /// gone or no longer registered. The audit row commits before the signature is returned.
    pub fn sign_approver_text(
        &self,
        machine: &str,
        text: SignableText,
    ) -> Result<Option<Vec<u8>>, StoreOpError> {
        self.fenced_write(|tx| {
            let Some(row) = read_row(tx)? else {
                return Ok(None);
            };
            let Some(key) = row
                .open(&self.key, machine)
                .filter(|_| fingerprint(&row.public_key) == text.key_fingerprint())
            else {
                return Ok(None);
            };
            if !listed(tx, &row.public_key)? {
                return Ok(None);
            }
            let signature: Signature = key.sign(text.input());
            append_audit_tx(
                tx,
                &self.audit_key,
                &audit_record(AuditOp::ApproverKeySign, fingerprint(text.input())),
            )?;
            Ok(Some(signature.to_der().as_bytes().to_vec()))
        })
        .map_err(Into::into)
    }
}

#[cfg(test)]
#[path = "store_approver_key_tests.rs"]
mod tests;
