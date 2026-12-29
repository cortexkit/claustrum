//! The approval keys the vault keeps for this computer.
//!
//! The first one signs after "Verify it's you", for a computer that can't keep such a key
//! itself. The second one is for everyday permissions, which need only a press. Every
//! computer can have it, also one whose first key is kept by the desktop app. It is worth
//! nothing until the first key has signed for it, and it ends with the first key.
//!
//! A signature by the first key counts as a person's approval on every computer of that person,
//! so the store signs only a [`SignableText`]: an input it has read completely, together
//! with the question it wrote from it. Signing consumes the value, so one answer from the
//! person can't produce two signatures.

use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use zeroize::Zeroizing;

use super::{
    append_audit_tx,
    fleet_records::{desktop_key, FleetRecordTransaction},
    EncryptedStore, StoreOpError,
};
use crate::{
    audit::{AuditOp, AuditRecord},
    envelope::{self, RecordBinding},
    KeyId, MasterKey,
};
use cortexkit_fleet_records::fingerprint;

#[path = "approver_text.rs"]
mod text;
pub use text::{
    tap_key_statement, ApprovalText, CardEnvelope, FaultyPart, LiftedDocuments, Reader,
    SignableText, TapRefusal, TapText, TextNotSignable, TransferText, MAX_CARD_DIGESTS,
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

/// The signatures made after one answer by the person.
#[derive(Debug, PartialEq, Eq)]
pub struct ApproverSignatures {
    pub input: Vec<u8>,
    /// For the statement about the second key, if one was signed beside the input.
    pub tap_statement: Option<Vec<u8>>,
}

/// The second key, and what Connected Devices needs from it to register it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldTapKey {
    /// The uncompressed SEC1 point.
    pub public_key: Vec<u8>,
    /// `None` while this computer has no registered approval key, wherever that one is kept.
    pub registration: Option<TapKeyRegistration>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapKeyRegistration {
    /// What this computer's first key has to sign, too.
    pub statement: Vec<u8>,
    /// The second key's own signature over the statement. It proves that the second key is
    /// held here: without it a device could name another device's key as its own.
    pub signature: Vec<u8>,
}

/// What a key is for. Each purpose has at most one key.
#[derive(Clone, Copy)]
enum Purpose {
    Check,
    Tap,
}

impl Purpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Tap => "tap",
        }
    }

    /// Bound into the envelope, so that neither key can be put in the other one's row.
    fn sealed_name(self, machine: &str) -> String {
        match self {
            Self::Check => format!("__vault_approver_key__:{machine}"),
            Self::Tap => format!("__vault_approver_tap_key__:{machine}"),
        }
    }
}

struct Row {
    purpose: Purpose,
    machine_id: String,
    public_key: Vec<u8>,
    envelope: Vec<u8>,
}

fn public_half(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn read_row(conn: &Connection, purpose: Purpose) -> rusqlite::Result<Option<Row>> {
    conn.query_row(
        "SELECT machine_id, public_key, envelope FROM approver_key WHERE purpose = ?1",
        [purpose.as_str()],
        |row| {
            Ok(Row {
                purpose,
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
        let name = self.purpose.sealed_name(machine);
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
    purpose: Purpose,
    machine: &str,
    key: &SigningKey,
) -> rusqlite::Result<(String, Vec<u8>)> {
    let scalar = Zeroizing::new(<[u8; 32]>::from(key.to_bytes()));
    let sealed = envelope::seal(
        master_key,
        scalar.as_slice(),
        &binding(&purpose.sealed_name(machine)),
    )
    .map_err(|_| super::rusqlite_err("cannot seal the approval key"))?;
    Ok((KeyId::to_hex(&master_key.key_id()), sealed))
}

/// Seal and store a key whose purpose has none now, and return its public half.
fn insert_key_tx(
    tx: &Transaction<'_>,
    master_key: &MasterKey,
    purpose: Purpose,
    machine: &str,
    new: &NewApproverKey,
) -> rusqlite::Result<Vec<u8>> {
    let public_key = public_half(&new.0);
    let (key_id, sealed) = seal(master_key, purpose, machine, &new.0)?;
    tx.execute(
        "INSERT INTO approver_key (purpose, machine_id, public_key, key_id, envelope)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![purpose.as_str(), machine, public_key, key_id, sealed],
    )?;
    Ok(public_key)
}

fn remove_row_tx(tx: &Transaction<'_>, purpose: Purpose) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM approver_key WHERE purpose = ?1",
        [purpose.as_str()],
    )?;
    Ok(())
}

/// Destroy the first key and remember only its fingerprint, until Connected Devices has
/// taken the withdrawal. Connected Devices ignores a fingerprint that it doesn't list.
fn drop_key_tx(tx: &Transaction<'_>, public_key: &[u8]) -> rusqlite::Result<()> {
    remove_row_tx(tx, Purpose::Check)?;
    tx.execute(
        "INSERT INTO approver_key_withdrawals (fingerprint) VALUES (?1) ON CONFLICT DO NOTHING",
        [fingerprint(public_key)],
    )?;
    Ok(())
}

/// Destroy the second key because the first one is gone or another key took its place.
/// Nothing is withdrawn: Connected Devices ends the second key by itself with the first one.
pub(super) fn end_tap_key_tx(tx: &Transaction<'_>, audit_key: &[u8; 32]) -> rusqlite::Result<()> {
    let Some(row) = read_row(tx, Purpose::Tap)? else {
        return Ok(());
    };
    remove_row_tx(tx, Purpose::Tap)?;
    append_audit_tx(
        tx,
        audit_key,
        &audit_record(AuditOp::ApproverTapKeyDelete, fingerprint(&row.public_key)),
    )?;
    Ok(())
}

/// Whether this computer's registered approval key is another one than `public_key`.
fn another_is_listed(conn: &Connection, public_key: &[u8]) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_desktop_key WHERE public_key != ?1)",
        [public_key],
        |row| row.get(0),
    )
}

/// A restored store may be on another computer, where these keys would approve in the name
/// of the first one. The recovery command can't tell, so neither key survives a restore.
pub(crate) fn discard_for_recovery(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    remove_row_tx(tx, Purpose::Tap)?;
    match read_row(tx, Purpose::Check)? {
        Some(row) => drop_key_tx(tx, &row.public_key),
        None => Ok(()),
    }
}

pub(super) fn rotate_tx(
    tx: &Transaction<'_>,
    old_key: &MasterKey,
    new_key: &MasterKey,
    audit_key: &[u8; 32],
) -> rusqlite::Result<()> {
    for purpose in [Purpose::Check, Purpose::Tap] {
        let Some(row) = read_row(tx, purpose)? else {
            continue;
        };
        if let Some(key) = row.open(old_key, &row.machine_id) {
            let (key_id, sealed) = seal(new_key, purpose, &row.machine_id, &key)?;
            tx.execute(
                "UPDATE approver_key SET key_id = ?1, envelope = ?2 WHERE purpose = ?3",
                params![key_id, sealed, purpose.as_str()],
            )?;
            continue;
        }
        // An unreadable key can't sign and must not stop the rotation of everything else.
        if matches!(purpose, Purpose::Check) {
            drop_key_tx(tx, &row.public_key)?;
            if another_is_listed(tx, &row.public_key)? {
                continue;
            }
        }
        end_tap_key_tx(tx, audit_key)?;
    }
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
    pub(super) fn transfer_approver_key_is_current(
        &self,
        tx: &Connection,
        machine: &str,
        expected_fingerprint: &str,
    ) -> rusqlite::Result<bool> {
        let Some(row) = read_row(tx, Purpose::Check)? else {
            return Ok(false);
        };
        Ok(fingerprint(&row.public_key) == expected_fingerprint
            && listed(tx, &row.public_key)?
            && row.open(&self.key, machine).is_some())
    }

    /// The key this computer can sign with, if there is one.
    pub fn approver_key(&self, machine: &str) -> Result<Option<HeldApproverKey>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let Some(row) = read_row(&read, Purpose::Check)? else {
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
            if let Some(row) = read_row(tx, Purpose::Check)? {
                if row.open(&self.key, machine).is_some() {
                    return row.held(tx);
                }
                self.drop_first_key_tx(tx, &row.public_key)?;
            }
            let public_key = insert_key_tx(tx, &self.key, Purpose::Check, machine, &new)?;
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

    /// Destroy the first key, and the second one with it. The second one stays only when
    /// another key is registered already: then it belongs to that key.
    fn drop_first_key_tx(&self, tx: &Transaction<'_>, public_key: &[u8]) -> rusqlite::Result<()> {
        if !another_is_listed(tx, public_key)? {
            end_tap_key_tx(tx, &self.audit_key)?;
        }
        drop_key_tx(tx, public_key)
    }

    /// The key this computer can sign everyday permissions with. Its signature here approves
    /// nothing and is the same each time, so it has no audit row: the second key counts only
    /// once the first one has signed the same statement, after the person's answer.
    pub fn approver_tap_key(&self, machine: &str) -> Result<Option<HeldTapKey>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let Some(row) = read_row(&read, Purpose::Tap)? else {
                    return Ok(None);
                };
                let Some(key) = row.open(&self.key, machine) else {
                    return Ok(None);
                };
                let registration = desktop_key(&read)?.map(|first| {
                    let statement = tap_key_statement(&fingerprint(&first), &row.public_key);
                    let signature: Signature = key.sign(&statement);
                    TapKeyRegistration {
                        statement,
                        signature: signature.to_der().as_bytes().to_vec(),
                    }
                });
                Ok(Some(HeldTapKey {
                    public_key: row.public_key,
                    registration,
                }))
            })
            .map_err(Into::into)
    }

    fn usable_tap_key(
        &self,
        conn: &Connection,
        machine: &str,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        Ok(read_row(conn, Purpose::Tap)?
            .filter(|row| row.open(&self.key, machine).is_some())
            .map(|row| row.public_key))
    }

    /// Keep `new` as the second key unless this computer already has a usable one, and
    /// return the public half of the one it has now.
    pub fn keep_approver_tap_key(
        &self,
        machine: &str,
        new: NewApproverKey,
    ) -> Result<Vec<u8>, StoreOpError> {
        self.fenced_write(|tx| {
            if let Some(held) = self.usable_tap_key(tx, machine)? {
                return Ok(held);
            }
            end_tap_key_tx(tx, &self.audit_key)?;
            let public_key = insert_key_tx(tx, &self.key, Purpose::Tap, machine, &new)?;
            append_audit_tx(
                tx,
                &self.audit_key,
                &audit_record(AuditOp::ApproverTapKeyCreate, fingerprint(&public_key)),
            )?;
            Ok(public_key)
        })
        .map_err(Into::into)
    }

    /// Sign one everyday permission with the second key. The audit row commits before the
    /// signature is returned.
    pub fn sign_approver_tap_text(
        &self,
        machine: &str,
        now_ms: u64,
        tapped: &TapText,
    ) -> Result<Result<Vec<u8>, TapRefusal>, StoreOpError> {
        self.fenced_write(|tx| {
            let Some(row) = read_row(tx, Purpose::Tap)? else {
                return Ok(Err(TapRefusal::KeyMissing));
            };
            let Some(key) = row.open(&self.key, machine) else {
                return Ok(Err(TapRefusal::KeyMissing));
            };
            let own = fingerprint(&row.public_key);
            if let Err(refusal) = text::check_tap_text(&own, now_ms, tapped) {
                return Ok(Err(refusal));
            }
            let signature: Signature = key.sign(&tapped.input);
            append_audit_tx(
                tx,
                &self.audit_key,
                &audit_record(AuditOp::ApproverTapSigned, fingerprint(&tapped.input)),
            )?;
            Ok(Ok(signature.to_der().as_bytes().to_vec()))
        })
        .map_err(Into::into)
    }

    pub fn delete_approver_tap_key(&self) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| end_tap_key_tx(tx, &self.audit_key))
            .map_err(Into::into)
    }

    /// Destroy the key at once, take it off the vault's own list, and queue its withdrawal
    /// from Connected Devices. A key that something else registered later stays listed.
    pub fn delete_approver_key(&self, now_ms: u64) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            let Some(row) = read_row(tx, Purpose::Check)? else {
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
            self.drop_first_key_tx(tx, &row.public_key)?;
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

    /// Sign the text the person has just confirmed, and the statement about the second key if
    /// one came with it: both or neither. `None` when a key it was read for is gone or no
    /// longer registered. The audit rows commit before a signature is returned.
    pub fn sign_approver_text(
        &self,
        machine: &str,
        text: SignableText,
    ) -> Result<Option<ApproverSignatures>, StoreOpError> {
        self.sign_approver_text_while_live(machine, text, || true)
            .map(|signed| signed.unwrap_or(None))
    }

    /// A time-limited answer must still count after acquiring the write fence, just before
    /// signing. If it is late, there is no signature or success audit.
    pub fn sign_approver_text_while_live(
        &self,
        machine: &str,
        text: SignableText,
        still_live: impl FnOnce() -> bool,
    ) -> Result<Result<Option<ApproverSignatures>, TextNotSignable>, StoreOpError> {
        self.sign_registered_approver_text(
            machine,
            text.key_fingerprint(),
            || text.confirmed(),
            text.tap_key(),
            |_| Ok(still_live()),
        )
    }

    /// The giver holds its request lock and supplies the last local liveness check.
    /// Compare the frozen store generation on the signing transaction itself.
    pub fn sign_transfer_text_while_live(
        &self,
        machine: &str,
        text: &TransferText,
        generation: u64,
        still_live: impl FnOnce() -> bool,
    ) -> Result<Result<Option<ApproverSignatures>, TextNotSignable>, StoreOpError> {
        self.sign_registered_approver_text(
            machine,
            text.fingerprint(),
            || Some((text.bytes(), None)),
            None,
            |tx| Ok(Self::read_recovery_transfer_generation(tx)? == generation && still_live()),
        )
    }

    fn sign_registered_approver_text<'a>(
        &self,
        machine: &str,
        key_fingerprint: &str,
        confirmed: impl FnOnce() -> Option<(&'a [u8], Option<&'a [u8]>)>,
        tap_key: Option<&[u8]>,
        still_live: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<bool>,
    ) -> Result<Result<Option<ApproverSignatures>, TextNotSignable>, StoreOpError> {
        self.fenced_write(|tx| {
            let Some(row) = read_row(tx, Purpose::Check)? else {
                return Ok(Ok(None));
            };
            let Some(key) = row
                .open(&self.key, machine)
                .filter(|_| fingerprint(&row.public_key) == key_fingerprint)
            else {
                return Ok(Ok(None));
            };
            if !listed(tx, &row.public_key)? {
                return Ok(Ok(None));
            }
            if let Some(named) = tap_key {
                if self.usable_tap_key(tx, machine)?.as_deref() != Some(named) {
                    return Ok(Ok(None));
                }
            }
            let Some((input, tap_statement)) = confirmed() else {
                return Ok(Ok(None));
            };
            if !still_live(tx)? {
                return Ok(Err(TextNotSignable::default()));
            }
            let sign = |text: &[u8]| -> rusqlite::Result<Vec<u8>> {
                let signature: Signature = key.sign(text);
                append_audit_tx(
                    tx,
                    &self.audit_key,
                    &audit_record(AuditOp::ApproverKeySign, fingerprint(text)),
                )?;
                Ok(signature.to_der().as_bytes().to_vec())
            };
            Ok(Ok(Some(ApproverSignatures {
                input: sign(input)?,
                tap_statement: tap_statement.map(sign).transpose()?,
            })))
        })
        .map_err(Into::into)
    }
}

#[cfg(test)]
#[path = "store_approver_key_tests.rs"]
mod tests;
