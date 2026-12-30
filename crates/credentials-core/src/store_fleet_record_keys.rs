use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_records::{fingerprint, DeviceKey};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

use super::{
    arrivals, get_sql_uint, left_out, sql_i64, EncryptedStore, FleetRecordTransaction, LeftOut,
    StoreOpError,
};
use crate::{
    agent_secret::SecretError,
    audit::{AuditOp, AuditRecord},
    store::{
        append_audit_tx,
        approver_key::end_tap_key_tx,
        federation_store::write_setting_tx,
        fleet_guard_state::{self, PauseCause},
        grant_revoke::finalize_before_recovery,
        store_agent_secrets::serving_home_role_conn,
    },
};

/// A row from a validated Connected Devices read. The key must match
/// `approval_key_fingerprint` whether the row supplies it or the pairing selects it.
pub struct DeviceObservation {
    pub device_fingerprint: String,
    pub pairing_id: String,
    pub approval_key_fingerprint: String,
    /// Phone or paired Desktop approval key supplied by Connected Devices.
    /// A row without key bytes falls back to the vault registration for its pairing.
    pub approval_public_key: Option<Vec<u8>>,
    pub fleet_records: bool,
    pub fleet_since_ms: u64,
}

pub struct LocalDeviceObservation {
    pub approval_key_fingerprint: String,
    pub fleet_since_ms: u64,
}

/// A records signer vouched for by a computer in the same snapshot.
pub struct OwnAppObservation {
    pub approval_key_fingerprint: String,
    pub approval_public_key: Vec<u8>,
    pub fleet_since_ms: u64,
}

/// Complete, successfully decoded snapshot; never construct one from a failed read.
pub struct DeviceSnapshot {
    pub devices: Vec<DeviceObservation>,
    pub own_apps: Vec<OwnAppObservation>,
    pub self_app: Option<LocalDeviceObservation>,
    /// The account service has said that this computer was removed from the person's
    /// account. A reply that doesn't mention it means that it was not.
    pub removed_from_account: bool,
    /// Who is paired but of a class that this version doesn't know.
    pub left_out: LeftOut,
}

/// Present, with the value `true`, while Connected Devices says that this computer was
/// removed from the person's account. No row means that it was not.
pub(in crate::store) const REMOVED_FROM_ACCOUNT_SETTING: &str =
    "fleet.computer_removed_from_account";

/// Whether this computer was removed from the person's CortexKit account. Permissions that
/// the person gave for their computers then don't count here, and nobody is asked for new
/// ones. The records stay, and count again after the computer comes back and catches up.
///
/// Ask this where a permission takes effect or a new one is prepared, and when displaying or
/// revoking an unchecked shown row. Ordinary grant-id removals must not depend on it: a
/// removal that finds nothing to remove here would give the permission back when the computer
/// returns.
pub(crate) fn computer_was_removed(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM settings WHERE name = ?1)",
        [REMOVED_FROM_ACCOUNT_SETTING],
        |row| row.get(0),
    )
}

pub enum DesktopKeyChange<'a> {
    Register(&'a [u8]),
    Remove,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemovedKey {
    pub public_key: Vec<u8>,
    pub fleet_since_ms: u64,
    pub removed_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerKey {
    pub box_id: String,
    pub public_key: [u8; 32],
    pub first_seen_at_ms: u64,
}

#[derive(PartialEq, Eq)]
enum CountingState {
    Counting,
    Unreconciled(u64),
}

struct CountedKey {
    fingerprint: String,
    public_key: Vec<u8>,
    fleet_since_ms: u64,
    is_local: bool,
    state: CountingState,
}

struct Candidate {
    public_key: Option<Vec<u8>>,
    fleet_since_ms: u64,
    is_local: bool,
}

impl Candidate {
    fn offer(slot: &mut Option<Self>, candidate: Self) {
        // Only a row with a matching key can set the time for this list.
        if slot.as_ref().is_none_or(|current| {
            candidate.public_key.is_some()
                && (current.public_key.is_none()
                    || candidate.fleet_since_ms > current.fleet_since_ms)
        }) {
            *slot = Some(candidate);
        }
    }

    fn qualifies(&self, removal: Option<&RemovedKey>) -> bool {
        self.public_key.is_some()
            && removal.is_none_or(|key| {
                let threshold = if self.is_local {
                    key.fleet_since_ms
                } else {
                    key.removed_at_ms
                };
                self.fleet_since_ms > threshold
            })
    }
}

#[derive(Default)]
struct Candidates {
    device: Option<Candidate>,
    own_app: Option<Candidate>,
}

impl Candidates {
    fn counting(&self, removal: Option<&RemovedKey>) -> Option<(&Candidate, u64, Option<u64>)> {
        let qualifies = |candidate: &&Candidate| candidate.qualifies(removal);
        let device = self.device.as_ref().filter(qualifies);
        // The local registration takes precedence, even if it cannot be verified yet.
        if self
            .device
            .as_ref()
            .is_some_and(|candidate| candidate.is_local)
        {
            return device.map(|local| (local, local.fleet_since_ms, Some(local.fleet_since_ms)));
        }
        let own_app = self.own_app.as_ref().filter(qualifies);
        match (device, own_app) {
            (Some(device), own_app) => Some((
                device,
                own_app.map_or(device.fleet_since_ms, |app| {
                    app.fleet_since_ms.min(device.fleet_since_ms)
                }),
                Some(device.fleet_since_ms),
            )),
            (None, Some(app)) => Some((app, app.fleet_since_ms, None)),
            (None, None) => None,
        }
    }
}

impl EncryptedStore {
    pub(crate) fn append_own_fleet_record_key(
        &self,
        machine: &str,
        public_key: &[u8],
    ) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            tx.execute(
                "INSERT INTO fleet_own_key_history (machine_id, public_key) VALUES (?1, ?2) \
                 ON CONFLICT(machine_id, public_key) DO NOTHING",
                params![machine, public_key],
            )?;
            Ok(())
        })
        .map_err(Into::into)
    }

    pub fn fleet_desktop_key(&self) -> Result<Option<Vec<u8>>, StoreOpError> {
        self.store.with_conn(desktop_key).map_err(Into::into)
    }

    /// Read the local approval key and its registration fingerprint for a
    /// passkey recovery seal on a vault that serves its own secrets.
    pub fn recovery_passkey_desktop_key(&self) -> Result<(Vec<u8>, String), serde_json::Value> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                if let Some(refusal) = serving_home_role_conn(&read).phone_deposit_refusal() {
                    return Ok(Err(refusal.unwrap_or_else(SecretError::body)));
                }
                Ok(desktop_key(&read)?
                    .map(|key| {
                        let fingerprint = fingerprint(&key);
                        (key, fingerprint)
                    })
                    .ok_or_else(|| SecretError::PhoneNotRegistered.body()))
            })
            .map_err(|_| SecretError::StoreError.body())?
    }

    /// Store what a notice of `callosum.paired_devices_watch` says about this computer's place
    /// in the account. Every use of a permission reads the stored state, so a change counts at
    /// once. The commit also wakes the task that reads Connected Devices and evaluates the
    /// signed records again.
    pub fn record_removal_from_account(&self, removed: bool) -> Result<(), StoreOpError> {
        self.with_fleet_record_transaction(|tx| tx.set_removed_from_account(removed))
    }

    /// Whether the last notice said that this computer was removed from the account.
    pub fn removed_from_account(&self) -> Result<bool, StoreOpError> {
        self.store
            .with_conn(computer_was_removed)
            .map_err(Into::into)
    }

    /// Do not even enter a write transaction on a failed or invalid read.
    pub fn reconcile_fleet_devices(
        &self,
        snapshot: Option<&DeviceSnapshot>,
        observed_at_ms: u64,
    ) -> Result<Option<BTreeMap<String, DeviceKey>>, StoreOpError> {
        snapshot
            .map(|snapshot| {
                self.with_fleet_record_transaction(|tx| {
                    tx.reconcile_devices(snapshot, observed_at_ms)
                })
            })
            .transpose()
    }
}

pub(crate) fn discard_for_recovery(
    tx: &Transaction<'_>,
    restored_at_ms: i64,
) -> rusqlite::Result<()> {
    finalize_before_recovery(tx)?;
    super::recovered_grants::remember_accepted(tx, restored_at_ms)?;
    tx.execute_batch(
        "DELETE FROM fleet_held_records;
         DELETE FROM fleet_accepted_grants;
         DELETE FROM fleet_record_removals;
         DELETE FROM fleet_local_revoke_intents;
         DELETE FROM fleet_local_removals;
         DELETE FROM fleet_peer_key_versions;
         DELETE FROM fleet_desktop_key;",
    )?;
    if super::super::read_schema_version(tx)? >= super::super::FLEET_ACTION_REMOVALS_SCHEMA_VERSION
    {
        // A removal that an event asked for counts for the same grant when it comes back.
        tx.execute(
            "DELETE FROM fleet_local_action_removals WHERE durable = 0",
            [],
        )?;
    }
    arrivals::discard_for_recovery(tx)?;
    left_out::discard_for_recovery(tx)?;
    crate::store::recovery_transfer_store::discard_for_recovery(tx)?;
    super::super::sync::forget_computer_for_recovery_tx(tx)?;
    // The backup may come from another computer, so its answer says nothing about this one.
    // The next read of Connected Devices gives the right one.
    tx.execute(
        "DELETE FROM settings WHERE name = ?1",
        [REMOVED_FROM_ACCOUNT_SETTING],
    )?;
    let current: Option<String> = tx
        .query_row(
            "SELECT value FROM settings WHERE name = ?1",
            [super::super::fleet_store::CURRENT_FLEET_SETTING],
            |row| row.get(0),
        )
        .optional()?;
    if super::super::read_schema_version(tx)? >= super::super::FLEET_GUARD_STATE_SCHEMA_VERSION {
        super::super::fleet_guard_state::invalidate_for_recovery(tx)?;
    } else if let Some(current) = current.filter(|current| !current.is_empty()) {
        super::pause_fleet(tx, &current)?;
    }
    // A removal covers a counting period for the same fingerprint if its last-seen
    // fleet_since_ms is at least the period's. The next read decides what counts now.
    tx.execute(
        "UPDATE fleet_counted_device_keys SET state = 'not_counting', restored_at_ms = NULL
         WHERE state != 'not_counting' AND EXISTS (
           SELECT 1 FROM fleet_approver_key_removals AS removal
           WHERE removal.fingerprint = fleet_counted_device_keys.fingerprint
             AND removal.fleet_since_ms >= fleet_counted_device_keys.fleet_since_ms)",
        [],
    )?;
    tx.execute(
        "UPDATE fleet_counted_device_keys SET state = 'unreconciled', restored_at_ms = ?1
         WHERE state != 'not_counting'",
        [restored_at_ms],
    )?;
    Ok(())
}

pub(crate) fn desktop_key(conn: &Connection) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT public_key FROM fleet_desktop_key WHERE singleton = 1",
        [],
        |row| row.get(0),
    )
    .optional()
}

fn registered_key(
    conn: &Connection,
    device: &DeviceObservation,
) -> rusqlite::Result<Option<Vec<u8>>> {
    let key: Option<Vec<u8>> = conn
        .query_row(
            "SELECT approval_pub FROM secret_phone_keys WHERE fingerprint = ?1 AND pairing_id = ?2",
            params![device.device_fingerprint, device.pairing_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(key.filter(|key| fingerprint(key) == device.approval_key_fingerprint))
}

fn read_counted(conn: &Connection) -> rusqlite::Result<Vec<CountedKey>> {
    let mut stmt = conn.prepare(
        "SELECT fingerprint, public_key, fleet_since_ms, is_local, state, restored_at_ms \
         FROM fleet_counted_device_keys WHERE state != 'not_counting' ORDER BY fingerprint",
    )?;
    let rows = stmt.query_map([], |row| {
        let state = match row.get_ref(4)?.as_str()? {
            "counting" => CountingState::Counting,
            "unreconciled" => CountingState::Unreconciled(get_sql_uint(row, 5)?),
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        Ok(CountedKey {
            fingerprint: row.get(0)?,
            public_key: row.get(1)?,
            fleet_since_ms: get_sql_uint(row, 2)?,
            is_local: row.get(3)?,
            state,
        })
    })?;
    rows.collect()
}

fn retire(conn: &Connection, key: &CountedKey, removed_at_ms: u64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO fleet_approver_key_removals (fingerprint, public_key, fleet_since_ms, removed_at_ms) \
         VALUES (?1, ?2, ?3, ?4) ON CONFLICT(fingerprint) DO UPDATE SET \
           fleet_since_ms = MAX(fleet_since_ms, excluded.fleet_since_ms), \
           removed_at_ms = MAX(removed_at_ms, excluded.removed_at_ms)",
        params![key.fingerprint, key.public_key, sql_i64(key.fleet_since_ms)?, sql_i64(removed_at_ms)?],
    )?;
    conn.execute(
        "UPDATE fleet_counted_device_keys SET state = 'not_counting', restored_at_ms = NULL WHERE fingerprint = ?1",
        [&key.fingerprint],
    )?;
    Ok(())
}

/// Leave a key uncounted, as after a recovery, until a read lists its device again or shows
/// that it is gone. In the second case it counts as removed since `now_ms`.
fn stop_counting(conn: &Connection, fingerprint: &str, now_ms: u64) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE fleet_counted_device_keys SET state = 'unreconciled', restored_at_ms = ?2
         WHERE fingerprint = ?1 AND state = 'counting'",
        params![fingerprint, sql_i64(now_ms)?],
    )?;
    Ok(())
}

fn register_desktop(conn: &Connection, public_key: &[u8]) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO fleet_desktop_key (singleton, public_key) VALUES (1, ?1) \
         ON CONFLICT(singleton) DO UPDATE SET public_key = excluded.public_key",
        [public_key],
    )?;
    Ok(())
}

impl FleetRecordTransaction<'_, '_> {
    /// See [`computer_was_removed`].
    pub(crate) fn computer_was_removed(&self) -> rusqlite::Result<bool> {
        computer_was_removed(self.tx)
    }

    /// Write only a change, so that repeated reads leave no audit rows and wake nobody.
    fn set_removed_from_account(&self, removed: bool) -> rusqlite::Result<()> {
        if self.computer_was_removed()? == removed {
            return Ok(());
        }
        let op = if removed {
            write_setting_tx(self.tx, REMOVED_FROM_ACCOUNT_SETTING, "true")?;
            // A roster can report removal while the key-book watch is down. Its old
            // catch-up cannot cover revocations made while the computer is away.
            if let Some(fleet) = fleet_guard_state::current_fleet(self.tx)? {
                fleet_guard_state::invalidate_for_guard_pause(
                    self.tx,
                    &fleet,
                    PauseCause::BookFleet,
                )?;
            }
            AuditOp::FleetComputerRemoved
        } else {
            self.tx.execute(
                "DELETE FROM settings WHERE name = ?1",
                [REMOVED_FROM_ACCOUNT_SETTING],
            )?;
            AuditOp::FleetComputerReturned
        };
        append_audit_tx(
            self.tx,
            self.audit_key,
            &AuditRecord {
                op,
                credential_id: None,
                payload_hash: None,
                actor: "reserved:callosum".into(),
                alarm: None,
            },
        )?;
        Ok(())
    }

    pub(crate) fn own_key_history(&self, machine: &str) -> rusqlite::Result<Vec<[u8; 32]>> {
        let mut stmt = self.tx.prepare(
            "SELECT public_key FROM fleet_own_key_history WHERE machine_id = ?1 ORDER BY public_key",
        )?;
        let rows = stmt.query_map([machine], |row| row.get(0))?;
        rows.collect()
    }

    pub(crate) fn stored_computer_keys(&self, computer: &str) -> rusqlite::Result<Vec<[u8; 32]>> {
        let mut stmt = self.tx.prepare(
            "SELECT public_key FROM fleet_own_key_history WHERE machine_id = ?1
             UNION SELECT public_key FROM fleet_peer_key_versions WHERE box_id = ?1",
        )?;
        let keys = stmt.query_map([computer], |row| row.get(0))?;
        keys.collect()
    }

    /// Replace the set of listed peer key versions after a successful read,
    /// retaining when each version was first seen.
    pub fn reconcile_peer_keys(&self, versions: &[PeerKey]) -> rusqlite::Result<()> {
        for key in self.listed_peer_keys()? {
            if !versions
                .iter()
                .any(|new| new.box_id == key.box_id && new.public_key == key.public_key)
            {
                self.tx.execute(
                    "UPDATE fleet_peer_key_versions SET listed = 0 WHERE box_id = ?1 AND public_key = ?2",
                    params![key.box_id, key.public_key.as_slice()],
                )?;
            }
        }
        for key in versions {
            self.tx.execute(
                "INSERT INTO fleet_peer_key_versions (box_id, public_key, first_seen_at_ms, listed) \
                 VALUES (?1, ?2, ?3, 1) ON CONFLICT(box_id, public_key) DO UPDATE SET listed = 1 WHERE listed = 0",
                params![key.box_id, key.public_key.as_slice(), sql_i64(key.first_seen_at_ms)?],
            )?;
        }
        Ok(())
    }

    pub fn listed_peer_keys(&self) -> rusqlite::Result<Vec<PeerKey>> {
        self.read_peer_keys(true)
    }

    pub fn peer_key_history(&self) -> rusqlite::Result<Vec<PeerKey>> {
        self.read_peer_keys(false)
    }

    fn read_peer_keys(&self, listed_only: bool) -> rusqlite::Result<Vec<PeerKey>> {
        let mut stmt = self.tx.prepare(
            "SELECT box_id, public_key, first_seen_at_ms FROM fleet_peer_key_versions \
             WHERE NOT ?1 OR listed = 1 ORDER BY box_id, first_seen_at_ms, public_key",
        )?;
        let rows = stmt.query_map([listed_only], |row| {
            Ok(PeerKey {
                box_id: row.get(0)?,
                public_key: row.get(1)?,
                first_seen_at_ms: get_sql_uint(row, 2)?,
            })
        })?;
        rows.collect()
    }

    pub fn removed_keys(&self) -> rusqlite::Result<BTreeMap<String, RemovedKey>> {
        let mut stmt = self.tx.prepare(
            "SELECT fingerprint, public_key, fleet_since_ms, removed_at_ms FROM fleet_approver_key_removals",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                RemovedKey {
                    public_key: row.get(1)?,
                    fleet_since_ms: get_sql_uint(row, 2)?,
                    removed_at_ms: get_sql_uint(row, 3)?,
                },
            ))
        })?;
        rows.collect()
    }

    /// Distinguish unknown signers from removed ones. A signer awaiting
    /// reconciliation, or registered here but not yet counting, is not unknown either.
    pub(super) fn non_unknown_shown_signers(&self) -> rusqlite::Result<BTreeSet<String>> {
        let mut signers: BTreeSet<_> = read_counted(self.tx)?
            .into_iter()
            .map(|key| key.fingerprint)
            .collect();
        signers.extend(self.removed_keys()?.into_keys());
        signers.extend(desktop_key(self.tx)?.map(|key| fingerprint(&key)));
        Ok(signers)
    }

    /// Use only after a successful read. Only an observed absence writes a
    /// restore-time removal. A removed key counts again only in a newer period.
    pub fn reconcile_devices(
        &self,
        snapshot: &DeviceSnapshot,
        observed_at_ms: u64,
    ) -> rusqlite::Result<BTreeMap<String, DeviceKey>> {
        self.set_removed_from_account(snapshot.removed_from_account)?;
        let first = desktop_key(self.tx)?.map(|key| fingerprint(&key));
        let listed = snapshot
            .self_app
            .as_ref()
            .map(|local| &local.approval_key_fingerprint);
        if first.is_some() && first.as_ref() != listed {
            // Connected Devices has removed this computer's approval key or lists another
            // one. The key for everyday permissions belonged to it.
            end_tap_key_tx(self.tx, self.audit_key)?;
        }
        let mut candidates = BTreeMap::<_, Candidates>::new();
        for device in snapshot
            .devices
            .iter()
            .filter(|device| device.fleet_records)
        {
            let public_key = match &device.approval_public_key {
                Some(key) => {
                    (fingerprint(key) == device.approval_key_fingerprint).then(|| key.clone())
                }
                None => registered_key(self.tx, device)?,
            };
            Candidate::offer(
                &mut candidates
                    .entry(device.approval_key_fingerprint.clone())
                    .or_default()
                    .device,
                Candidate {
                    public_key,
                    fleet_since_ms: device.fleet_since_ms,
                    is_local: false,
                },
            );
        }
        for app in &snapshot.own_apps {
            let public_key = (fingerprint(&app.approval_public_key)
                == app.approval_key_fingerprint)
                .then(|| app.approval_public_key.clone());
            Candidate::offer(
                &mut candidates
                    .entry(app.approval_key_fingerprint.clone())
                    .or_default()
                    .own_app,
                Candidate {
                    public_key,
                    fleet_since_ms: app.fleet_since_ms,
                    is_local: false,
                },
            );
        }
        let previous = read_counted(self.tx)?;
        if let Some(local) = &snapshot.self_app {
            let mut registered = desktop_key(self.tx)?;
            if registered.is_none() {
                if let Some(saved) = previous.iter().find(|saved| {
                    saved.is_local
                        && matches!(saved.state, CountingState::Unreconciled(_))
                        && saved.fingerprint == local.approval_key_fingerprint
                }) {
                    register_desktop(self.tx, &saved.public_key)?;
                    registered = Some(saved.public_key.clone());
                }
            }
            let public_key =
                registered.filter(|key| fingerprint(key) == local.approval_key_fingerprint);
            candidates
                .entry(local.approval_key_fingerprint.clone())
                .or_default()
                .device = Some(Candidate {
                public_key,
                fleet_since_ms: local.fleet_since_ms,
                is_local: true,
            });
        }

        let mut removals = self.removed_keys()?;
        let mut retired = false;
        for key in previous {
            let listed = candidates.get(&key.fingerprint);
            if listed.is_none() && snapshot.left_out.may_hold_key(&key.fingerprint) {
                // The device is still paired. Its key doesn't count now, but nobody removed it.
                stop_counting(self.tx, &key.fingerprint, observed_at_ms)?;
                continue;
            }
            if let Some(listed) = listed {
                if listed.counting(removals.get(&key.fingerprint)).is_none() {
                    // A listed key without a qualifying period is not evidence of removal.
                    stop_counting(self.tx, &key.fingerprint, observed_at_ms)?;
                }
                continue;
            }
            let removal_time = match key.state {
                CountingState::Counting => observed_at_ms,
                CountingState::Unreconciled(restored_at_ms) => restored_at_ms,
            };
            retire(self.tx, &key, removal_time)?;
            retired = true;
        }
        if retired {
            removals = self.removed_keys()?;
        }

        let mut book = BTreeMap::new();
        for (fingerprint, rows) in candidates {
            let removal = removals.get(&fingerprint);
            let Some((candidate, fleet_since_ms, answer_since_ms)) = rows.counting(removal) else {
                continue;
            };
            let public_key = candidate
                .public_key
                .as_ref()
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let removed_after = removal.map(|key| key.removed_at_ms);
            self.tx.execute(
                "INSERT INTO fleet_counted_device_keys (fingerprint, public_key, fleet_since_ms, is_local, answer_since_ms, state) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'counting') ON CONFLICT(fingerprint) DO UPDATE SET \
                   fleet_since_ms = excluded.fleet_since_ms, is_local = excluded.is_local, \
                   answer_since_ms = CASE WHEN excluded.answer_since_ms IS NULL THEN NULL \
                     ELSE MAX(COALESCE(answer_since_ms, excluded.answer_since_ms), excluded.answer_since_ms) END, \
                   state = 'counting', restored_at_ms = NULL \
                 WHERE state != 'counting' OR fleet_since_ms != excluded.fleet_since_ms OR is_local != excluded.is_local \
                    OR (answer_since_ms IS NULL) != (excluded.answer_since_ms IS NULL) \
                    OR answer_since_ms < excluded.answer_since_ms",
                params![fingerprint, public_key, sql_i64(fleet_since_ms)?, candidate.is_local, answer_since_ms.map(sql_i64).transpose()?],
            )?;
            // Keep the actual removal cutoff so pre-removal grants stay refused. The
            // verifier needs a registration strictly after that cutoff to accept new grants;
            // only its view is adjusted, not the last-seen timestamp stored above.
            let registered_at_ms = match removed_after {
                Some(cutoff) if candidate.is_local => fleet_since_ms.max(cutoff + 1),
                _ => fleet_since_ms,
            };
            book.insert(
                fingerprint,
                DeviceKey {
                    public_key: public_key.clone(),
                    registered_at_ms,
                    removed_after,
                },
            );
        }
        for (fingerprint, removed) in removals {
            book.entry(fingerprint).or_insert(DeviceKey {
                public_key: removed.public_key,
                registered_at_ms: removed.fleet_since_ms,
                removed_after: Some(removed.removed_at_ms),
            });
        }
        Ok(book)
    }

    /// Recorded removals can narrow only keys in the watch. Keep the recorded cutoff
    /// and counting period until the watch qualifies the key for a new period.
    pub(crate) fn narrow_watched_device_keys(
        &self,
        devices: &BTreeMap<String, Vec<DeviceKey>>,
    ) -> rusqlite::Result<BTreeMap<String, DeviceKey>> {
        let local = desktop_key(self.tx)?.map(|key| fingerprint(&key));
        let removals = self.removed_keys()?;
        Ok(devices
            .iter()
            .filter_map(|(id, rows)| {
                let first = rows.first()?;
                let removed = removals.get(id);
                let removed_after = rows
                    .iter()
                    .filter_map(|row| row.removed_after)
                    .max()
                    .max(removed.map(|removal| removal.removed_at_ms));
                let is_local = local.as_ref() == Some(id);
                // A stale row cannot mask a later registration of the same key. Select the
                // earliest live period only after comparing every row with the cutoff.
                let first_live = rows
                    .iter()
                    .filter_map(|row| {
                        let start = row.registered_at_ms;
                        let start = match removed {
                            Some(removed) if is_local => {
                                if start <= removed.fleet_since_ms {
                                    return None;
                                }
                                start.max(removed.removed_at_ms.saturating_add(1))
                            }
                            _ => start,
                        };
                        removed_after
                            .is_none_or(|cutoff| start > cutoff)
                            .then_some(start)
                    })
                    .min();
                let registered_at_ms = first_live.unwrap_or_else(|| {
                    removed.map_or_else(
                        || {
                            rows.iter()
                                .map(|row| row.registered_at_ms)
                                .min()
                                .unwrap_or(first.registered_at_ms)
                        },
                        |removal| removal.fleet_since_ms,
                    )
                });
                Some((
                    id.clone(),
                    DeviceKey {
                        public_key: first.public_key.clone(),
                        registered_at_ms,
                        removed_after,
                    },
                ))
            })
            .collect())
    }

    pub(crate) fn change_desktop_key(
        &self,
        change: DesktopKeyChange<'_>,
        snapshot: &DeviceSnapshot,
        clock: impl FnOnce() -> u64,
    ) -> rusqlite::Result<bool> {
        let next = match change {
            DesktopKeyChange::Register(public) => {
                if !snapshot
                    .self_app
                    .as_ref()
                    .is_some_and(|local| local.approval_key_fingerprint == fingerprint(public))
                {
                    return Ok(false);
                }
                Some(public)
            }
            DesktopKeyChange::Remove => None,
        };
        let previous = desktop_key(self.tx)?;
        if previous.as_deref() == next {
            return Ok(true);
        }
        let op = match (previous.is_some(), next.is_some()) {
            (false, true) => AuditOp::FleetDesktopKeyRegister,
            (true, true) => AuditOp::FleetDesktopKeyReplace,
            (_, false) => AuditOp::FleetDesktopKeyRemove,
        };
        self.set_desktop_key(next, clock())?;
        append_audit_tx(
            self.tx,
            self.audit_key,
            &AuditRecord {
                op,
                credential_id: None,
                payload_hash: next.or(previous.as_deref()).map(fingerprint),
                actor: "operator_app:alfonso-desktop".into(),
                alarm: None,
            },
        )?;
        Ok(true)
    }

    pub(crate) fn set_desktop_key(&self, key: Option<&[u8]>, now_ms: u64) -> rusqlite::Result<()> {
        if let Some(previous) = desktop_key(self.tx)? {
            if Some(previous.as_slice()) == key {
                return Ok(());
            }
            let previous = fingerprint(&previous);
            if let Some(counted) = read_counted(self.tx)?.into_iter().find(|key| {
                key.is_local && key.state == CountingState::Counting && key.fingerprint == previous
            }) {
                retire(self.tx, &counted, now_ms)?;
            }
            end_tap_key_tx(self.tx, self.audit_key)?;
        }
        match key {
            Some(key) => register_desktop(self.tx, key),
            None => {
                self.tx.execute("DELETE FROM fleet_desktop_key", [])?;
                Ok(())
            }
        }
    }
}
