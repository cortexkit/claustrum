//! Audit-chain persistence and authentication observations.

use super::*;
use crate::audit::RecoveryTransferApproverRoute;
use crate::recovery::{
    RecoveryAudit, RecoveryChange, RecoveryChangeActor, RecoveryFileKind, RecoveryKey,
    RecoveryRowError, RecoveryTransaction,
};
use crate::recovery_transfer::{transfer_card, RefusalCode, Statement, MAX_TRANSFER_CARD_ID_BYTES};

fn recovery_transfer_approval_record(
    statement: &Statement,
    card_id: &str,
    route: RecoveryTransferApproverRoute,
    approver_key_fingerprint: &str,
) -> Result<AuditRecord, StoreOpError> {
    let invalid = || StoreOpError::Encode("invalid recovery transfer audit fields".into());
    let card = transfer_card(statement).ok_or_else(invalid)?;
    if card_id.is_empty()
        || card_id.len() > MAX_TRANSFER_CARD_ID_BYTES
        || !crate::federation::is_lower_hex_sha256(approver_key_fingerprint)
    {
        return Err(invalid());
    }
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let encoded_card = URL_SAFE_NO_PAD.encode(card_id.as_bytes());
    Ok(AuditRecord {
        op: AuditOp::RecoveryKeyTransferApproved,
        credential_id: Some(format!(
            "recovery-transfer|{}|{}|{}|{}|{}|{}|{}",
            card.receiver.computer,
            card.receiver.machine_id,
            card.recovery_key_id,
            card.request_id,
            encoded_card,
            route.as_str(),
            approver_key_fingerprint,
        )),
        payload_hash: Some(statement.sha256().to_string()),
        actor: "vault".to_owned(),
        alarm: Some(AlarmReason::AdminWrite),
    })
}

/// Load the vault's sealed audit key, or create it on a brand-new vault.
///
/// The audit key lives in `vault_secrets` under [`AUDIT_KEY_SECRET_NAME`], sealed
/// with the master key; that fixed name stands in for a credential id and, with
/// version 0, is the additional authenticated data (AAD) the seal is bound to. On an
/// existing row: decrypt it (a wrong master key fails closed here). On no row: only
/// create a fresh key from the operating system's secure random generator if the vault
/// is genuinely empty; otherwise the row's absence
/// is corruption and we fail closed rather than regenerate (which would orphan every
/// existing audit entry).
pub(super) fn load_or_create_audit_key(
    store: &SqliteStore,
    key: &MasterKey,
) -> Result<Zeroizing<[u8; 32]>, StoreOpError> {
    load_audit_key(store, key, true)
}

/// Open the existing audit key without ever provisioning a new one.
pub(super) fn load_existing_audit_key(
    store: &SqliteStore,
    key: &MasterKey,
) -> Result<Zeroizing<[u8; 32]>, StoreOpError> {
    load_audit_key(store, key, false)
}

fn load_audit_key(
    store: &SqliteStore,
    key: &MasterKey,
    allow_create: bool,
) -> Result<Zeroizing<[u8; 32]>, StoreOpError> {
    let binding = RecordBinding {
        credential_id: AUDIT_KEY_SECRET_NAME,
        record_version: AUDIT_KEY_RECORD_VERSION,
    };

    // Read the existing sealed audit-key envelope, if any.
    let existing: Option<Vec<u8>> = store
        .with_conn(|c| {
            c.query_row(
                "SELECT envelope FROM vault_secrets WHERE name = ?1",
                rusqlite::params![AUDIT_KEY_SECRET_NAME],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
        })
        .map_err(StoreOpError::from)?;

    if let Some(blob) = existing {
        return open_audit_key(key, &blob);
    }

    if !allow_create {
        return Err(StoreOpError::NotFound);
    }

    // No audit-key row. Only a brand-new (empty) vault may create one.
    let non_empty: bool = store
        .with_conn(|c| {
            // Before the agent-secret migration, only the legacy tables can hold data.
            let schema_version = read_schema_version(c)?;
            // Replacement fences outlive the logins they protect. A new audit
            // key would no longer recognize the saved token fingerprints.
            if schema_version >= REPLACEMENT_SCHEMA_VERSION
                && c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM replacement_ledger) \
                     OR EXISTS(SELECT 1 FROM replacement_sign_in_fence) \
                     OR EXISTS(SELECT 1 FROM replacement_token_fence)",
                    [],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Ok(true);
            }
            let flow_non_empty = schema_version >= FLOW_SECRET_SCHEMA_VERSION
                && c.query_row("SELECT EXISTS(SELECT 1 FROM secret_flow_grants)", [], |r| {
                    r.get::<_, bool>(0)
                })?;
            let module_non_empty = schema_version >= MODULE_SECRET_SCHEMA_VERSION
                && c.query_row("SELECT EXISTS(SELECT 1 FROM module_secrets)", [], |r| {
                    r.get::<_, bool>(0)
                })?;
            let outage_non_empty = schema_version >= REPEATED_AUTH_EVENTS_SCHEMA_VERSION
                && c.query_row("SELECT EXISTS(SELECT 1 FROM refresh_outages)", [], |r| {
                    r.get::<_, bool>(0)
                })?;
            let restore_non_empty = schema_version >= RESTORE_RECEIPTS_SCHEMA_VERSION
                && c.query_row("SELECT EXISTS(SELECT 1 FROM restore_receipts)", [], |r| {
                    r.get::<_, bool>(0)
                })?;
            let query = if schema_version >= AGENT_SECRET_SCHEMA_VERSION {
                "SELECT EXISTS(SELECT 1 FROM credentials) OR EXISTS(SELECT 1 FROM audit_log) \
                 OR EXISTS(SELECT 1 FROM agent_secrets) \
                 OR EXISTS(SELECT 1 FROM secret_phone_keys) \
                 OR EXISTS(SELECT 1 FROM secret_phone_observations) \
                 OR EXISTS(SELECT 1 FROM secret_pending_requests) \
                 OR EXISTS(SELECT 1 FROM secret_grants) \
                 OR EXISTS(SELECT 1 FROM secret_deposit_tombstones)"
            } else {
                "SELECT EXISTS(SELECT 1 FROM credentials) OR EXISTS(SELECT 1 FROM audit_log)"
            };
            c.query_row(query, [], |r| r.get::<_, i64>(0)).map(|v| {
                v != 0
                    || flow_non_empty
                    || module_non_empty
                    || outage_non_empty
                    || restore_non_empty
            })
        })
        .map_err(StoreOpError::from)?;
    if non_empty {
        return Err(StoreOpError::CorruptVault(
            "audit key missing on a non-empty vault (refusing to regenerate)".to_string(),
        ));
    }

    // Brand-new vault: mint a fresh audit key and seal it under the master key.
    let audit_key = Zeroizing::new(
        crate::audit::generate_audit_key()
            .map_err(|_| StoreOpError::Store("csprng".to_string()))?,
    );
    let blob = envelope::seal(key, &*audit_key, &binding).map_err(StoreOpError::Decrypt)?;
    let key_id_hex = key.key_id().to_hex();
    store
        .with_conn_fenced(|tx| {
            tx.execute(
                "INSERT INTO vault_secrets (name, key_id, envelope) VALUES (?1, ?2, ?3)",
                rusqlite::params![AUDIT_KEY_SECRET_NAME, key_id_hex, blob],
            )?;
            Ok(())
        })
        .map_err(StoreOpError::from)?;
    Ok(audit_key)
}

fn open_audit_key(key: &MasterKey, blob: &[u8]) -> Result<Zeroizing<[u8; 32]>, StoreOpError> {
    let binding = RecordBinding {
        credential_id: AUDIT_KEY_SECRET_NAME,
        record_version: AUDIT_KEY_RECORD_VERSION,
    };
    let plaintext = envelope::open(key, blob, &binding).map_err(StoreOpError::Decrypt)?;
    let bytes = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| StoreOpError::CorruptVault("audit key is not 32 bytes".into()))?;
    Ok(Zeroizing::new(bytes))
}

fn read_existing_audit_key(conn: &rusqlite::Connection) -> Result<Vec<u8>, StoreOpError> {
    conn.query_row(
        "SELECT envelope FROM vault_secrets WHERE name = ?1",
        rusqlite::params![AUDIT_KEY_SECRET_NAME],
        |r| r.get(0),
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => StoreOpError::NotFound,
        other => StoreError::Backend(other.to_string()).into(),
    })
}

/// Open the existing audit-key row without provisioning it or reading the chain.
pub(super) fn open_existing_audit_key_read_only(
    conn: &rusqlite::Connection,
    key: &MasterKey,
) -> Result<Zeroizing<[u8; 32]>, StoreOpError> {
    open_audit_key(key, &read_existing_audit_key(conn)?)
}

impl EncryptedStore {
    /// Authenticate the existing audit-key row without provisioning it or reading the chain.
    pub(crate) fn authenticate_audit_key_read_only(
        conn: &rusqlite::Connection,
        key: &MasterKey,
    ) -> Result<(), StoreOpError> {
        open_existing_audit_key_read_only(conn, key).map(drop)
    }
}

/// Verify the audit chain from a store file WITHOUT taking the single-writer lease.
///
/// Separate from [`EncryptedStore::verify_audit_chain`] for the reason that method
/// could never be used in production: opening an `EncryptedStore` acquires the lease,
/// so the tamper-evidence check required stopping the daemon. Nobody stops a vault to
/// run an integrity check, which means THE CHECK THAT JUSTIFIES THE HMAC CHAIN HAD
/// NEVER RUN ON THE LIVE STORE -- and a tamper-evidence mechanism nobody can afford to
/// invoke provides evidence of nothing.
///
/// The verification itself is a pure read: fetch the entries, recompute each MAC over
/// its predecessor. It needs the master key only to unseal the stored audit key, never
/// to write. Open read-only, not immutable, so the newest entries -- still in the
/// WAL on a live store, and the ones an operator is usually asking about -- are seen.
///
/// Returns the seq of the first broken entry, or `None` when the chain verifies.
pub fn verify_audit_chain_read_only(
    store_path: &std::path::Path,
    key: &MasterKey,
) -> Result<Option<i64>, StoreOpError> {
    let conn = rusqlite::Connection::open_with_flags(
        store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(audit_backend_error)?;
    verify_sealed_audit_chain(&conn, key)
}

fn verify_sealed_audit_chain(
    conn: &rusqlite::Connection,
    key: &MasterKey,
) -> Result<Option<i64>, StoreOpError> {
    // Unseal the audit key. Its absence is NOT an empty chain: it means this store was
    // never opened by a build that provisions one, and reporting "verified" for a store
    // whose key cannot be found would be the exact false green the chain exists to
    // prevent.
    let sealed = read_existing_audit_key(conn)?;
    // A decrypt failure here is the WRONG KEY, not a broken chain: say so, because
    // "verification failed" would send an operator hunting tampering when the real
    // answer is that the vault is sealed under a different master key.
    let audit_key = open_audit_key(key, &sealed).map_err(|e| match e {
        StoreOpError::Decrypt(e) => StoreOpError::from(StoreError::Backend(format!(
            "the audit key does not open under this master key ({e:?}) -- wrong key, \
             not a broken chain"
        ))),
        _ => StoreOpError::from(StoreError::Backend("audit key length".into())),
    })?;

    verify_audit_cursor(conn, &audit_key).map_err(audit_backend_error)
}

fn audit_backend_error(e: rusqlite::Error) -> StoreOpError {
    StoreError::Backend(e.to_string()).into()
}

#[derive(Debug)]
pub enum StoreDatabaseCheck {
    Ok,
    Damage(Vec<String>),
    Unfinished(rusqlite::Error),
}

#[derive(Debug)]
pub enum StoreAuditCheckError {
    MasterKey(crate::resolver::MasterKeyError),
    KeyChanged,
    Store(StoreOpError),
}

#[derive(Debug)]
pub struct StoreVerification {
    pub database: StoreDatabaseCheck,
    pub audit: Result<Option<i64>, StoreAuditCheckError>,
}

/// Verify SQLite and the sealed audit chain in one snapshot on a read-only connection.
/// The caller resolves the master key before calling so no keychain prompt can pin a
/// live vault's WAL. Keep its failure as a value so SQLite is still checked.
pub fn verify_store_snapshot(
    conn: &mut rusqlite::Connection,
    observed_key_id: Option<KeyId>,
    key: Result<MasterKey, crate::resolver::MasterKeyError>,
) -> rusqlite::Result<StoreVerification> {
    verify_store_snapshot_inner(
        conn,
        observed_key_id,
        key,
        #[cfg(test)]
        || {},
    )
}

fn verify_store_snapshot_inner(
    conn: &mut rusqlite::Connection,
    observed_key_id: Option<KeyId>,
    key: Result<MasterKey, crate::resolver::MasterKeyError>,
    #[cfg(test)] between_checks: impl FnOnce(),
) -> rusqlite::Result<StoreVerification> {
    let snapshot = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)?;
    let database = quick_check(&snapshot).unwrap_or_else(|e| match e.sqlite_error_code() {
        // Severe damage stops quick_check with one of these errors instead of a report.
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
            StoreDatabaseCheck::Damage(vec![e.to_string()])
        }
        _ => StoreDatabaseCheck::Unfinished(e),
    });
    #[cfg(test)]
    between_checks();
    // Some SQLite execution errors can roll back the transaction. A later successful
    // read would describe a different snapshot, not the one requested by the caller.
    let audit = if snapshot.is_autocommit() {
        Err(StoreAuditCheckError::Store(
            StoreError::Backend("the SQLite read snapshot was lost".into()).into(),
        ))
    } else {
        verify_audit_in_snapshot(&snapshot, observed_key_id, key)
    };
    Ok(StoreVerification { database, audit })
}

fn verify_audit_in_snapshot(
    snapshot: &rusqlite::Connection,
    observed_key_id: Option<KeyId>,
    key: Result<MasterKey, crate::resolver::MasterKeyError>,
) -> Result<Option<i64>, StoreAuditCheckError> {
    let hex = crate::usable::read_db_key_id_hex(snapshot)
        .map_err(|e| StoreAuditCheckError::Store(audit_backend_error(e)))?
        .ok_or(StoreAuditCheckError::Store(StoreOpError::NotFound))?;
    let snapshot_key_id = KeyId::from_hex(&hex).ok_or_else(|| {
        StoreAuditCheckError::Store(StoreOpError::CorruptVault("invalid audit key id".into()))
    })?;
    let expected_key_id = observed_key_id.or_else(|| key.as_ref().ok().map(MasterKey::key_id));
    if expected_key_id.is_some_and(|id| id != snapshot_key_id) {
        return Err(StoreAuditCheckError::KeyChanged);
    }
    let key = key.map_err(StoreAuditCheckError::MasterKey)?;
    verify_sealed_audit_chain(snapshot, &key).map_err(StoreAuditCheckError::Store)
}

// SQLite stops gathering diagnostics at the limit so a badly damaged store cannot
// flood the operator with page errors.
const QUICK_CHECK_MAX_MESSAGES: usize = 5;

fn quick_check(conn: &rusqlite::Connection) -> rusqlite::Result<StoreDatabaseCheck> {
    let mut statement = conn.prepare(&format!("PRAGMA quick_check({QUICK_CHECK_MAX_MESSAGES})"))?;
    let messages = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if messages == ["ok"] {
        Ok(StoreDatabaseCheck::Ok)
    } else if messages.is_empty() {
        Err(rusqlite::Error::QueryReturnedNoRows)
    } else {
        Ok(StoreDatabaseCheck::Damage(messages))
    }
}

/// Credential ids whose diagnostic history is AT the retention cap, and has therefore
/// almost certainly been trimmed.
///
/// `auth_events` is capped per credential and the trim is a silent DELETE. That is the
/// right behaviour -- an unbounded diagnostic table on a path a hostile consumer can
/// drive is a disk-exhaustion lever -- but it leaves a reader unable to tell "this is
/// everything that happened" from "this is what survived". Those need different
/// responses: the first closes an investigation, the second says the evidence is gone
/// and the window has to be reconstructed another way.
///
/// At-cap is a heuristic and deliberately so: a credential sitting at exactly the cap
/// might never have been trimmed. Reporting a possible loss that did not happen costs
/// an operator one sentence; concealing one that did costs them the wrong conclusion.
pub fn auth_events_at_cap_read_only(
    store_path: &std::path::Path,
) -> Result<Vec<String>, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn = rusqlite::Connection::open_with_flags(
        store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(map)?;

    let columns = auth_events_columns(&conn).map_err(map)?;
    if columns.is_empty() {
        return Err(StoreOpError::NotFound);
    }
    // Before repeat tracking, first-use rows counted toward the cap too.
    let mut stmt = conn
        .prepare(
            "SELECT credential_id FROM auth_events WHERE NOT ?2 OR kind != ?3 \
         GROUP BY credential_id HAVING COUNT(*) >= ?1 ORDER BY credential_id",
        )
        .map_err(map)?;
    let ids = stmt
        .query_map(
            rusqlite::params![
                AUTH_EVENTS_PER_CREDENTIAL,
                columns.iter().any(|c| c == "repeat_count"),
                AuthEventKind::ScopedFirstUse.as_str(),
            ],
            |r| r.get::<_, String>(0),
        )
        .map_err(map)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(map)?;
    Ok(ids)
}

/// Read the audit chain from a store file WITHOUT a lease or a master key.
///
/// Every column here is plaintext -- seq, op, credential id, actor, alarm -- so unlike
/// [`verify_audit_chain_read_only`] this needs no key at all, only a read-only
/// connection.
///
/// Separate from [`EncryptedStore::read_audit`] for the same reason as the other
/// lease-free readers: the moment an operator asks what happened is the moment the
/// vault is running, and a forensic log that requires an outage to read is unavailable
/// exactly when it is wanted.
///
/// `limit` caps to the most recent N entries; `None` reads the whole chain. Returned
/// oldest-first, matching chain order.
pub fn read_audit_read_only(
    store_path: &std::path::Path,
    limit: Option<usize>,
) -> Result<Vec<AuditEntry>, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn = rusqlite::Connection::open_with_flags(
        store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(map)?;

    // Newest-first with the cap, then reversed into chain order -- the same shape as
    // the leased reader, so a capped read returns the RECENT entries rather than the
    // oldest ones.
    let cap: i64 = limit.map(|n| n as i64).unwrap_or(-1);
    let mut stmt = conn
        .prepare(
            "SELECT seq, ts_ms, op, credential_id, payload_hash, actor, alarm, \
                    alarm_reason, prev_mac, entry_mac \
             FROM audit_log ORDER BY seq DESC LIMIT ?1",
        )
        .map_err(map)?;
    let mut entries = stmt
        .query_map(rusqlite::params![cap], row_to_audit)
        .map_err(map)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(map)?;
    entries.reverse();
    Ok(entries)
}

/// Read recent authentication events from a store file WITHOUT a lease or a key.
///
/// Separate from [`EncryptedStore::recent_auth_events`] because opening an
/// `EncryptedStore` acquires the single-writer lease, which requires the daemon
/// stopped. The moment an operator wants these rows is the moment a credential just
/// failed, i.e. while the vault is running -- a diagnostic that needs an outage to
/// read is useless exactly when it is needed.
///
/// Safe against a live vault: every column is plaintext (no envelope, so no master
/// key), and the connection is read-only, which also leaves the WAL untouched -- a
/// read-write open would checkpoint on close and rewrite the file being inspected.
///
/// Open read-only, not immutable: immutable skips the write-ahead log, and
/// against a live store the newest events -- the ones being asked about -- are exactly
/// what is still in the WAL.
pub fn read_auth_events_read_only(
    store_path: &std::path::Path,
    limit: u32,
) -> Result<Vec<AuthEvent>, StoreOpError> {
    read_auth_events_in(EventOrder::Inserted, store_path, limit)
}

/// As [`read_auth_events_read_only`], with the row that was seen last first. A repeated
/// event stays in its old row, so the order of insertion can hide one that still happens.
pub fn read_auth_events_by_last_seen_read_only(
    store_path: &std::path::Path,
    limit: u32,
) -> Result<Vec<AuthEvent>, StoreOpError> {
    read_auth_events_in(EventOrder::LastSeen, store_path, limit)
}

/// Which event rows come first. Both orders put the newer one first.
#[derive(Clone, Copy)]
enum EventOrder {
    Inserted,
    LastSeen,
}

fn read_auth_events_in(
    order: EventOrder,
    store_path: &std::path::Path,
    limit: u32,
) -> Result<Vec<AuthEvent>, StoreOpError> {
    let map = |e: rusqlite::Error| StoreOpError::from(StoreError::Backend(e.to_string()));
    let conn = rusqlite::Connection::open_with_flags(
        store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(map)?;

    // A MISSING TABLE IS NOT AN EMPTY ONE, and the caller has to be able to tell them
    // apart. The table arrived in a later migration, so a store written by an older
    // build has no `auth_events` at all -- and a running daemon does not migrate until
    // it restarts. Reported as its own outcome, because the raw sqlite "no such table"
    // reads like a broken install, and "no events" would be a lie: this vault cannot
    // record one yet.
    let columns = auth_events_columns(&conn).map_err(map)?;
    if columns.is_empty() {
        return Err(StoreOpError::NotFound);
    }

    let mut stmt = conn
        .prepare(&auth_events_select(&columns, order))
        .map_err(map)?;
    let rows = stmt
        .query_map(rusqlite::params![limit], auth_event_from_row)
        .map_err(map)?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(map)
}

fn auth_events_columns(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare("PRAGMA table_info(auth_events)")?;
    let rows = stmt.query_map([], |row| row.get(1))?;
    rows.collect()
}

// A read-only CLI can run before the daemon applies a migration. Supply the same
// positional projection to both readers, substituting defaults for absent columns.
fn auth_events_select(columns: &[String], order: EventOrder) -> String {
    let present = |name: &'static str, fallback| {
        if columns.iter().any(|c| c == name) {
            name
        } else {
            fallback
        }
    };
    let source = present("reporter_source", "NULL");
    let principal_kind = present("principal_kind", "NULL");
    let principal_id = present("principal_id", "NULL");
    let repeat = present("repeat_count", "1");
    let last = if columns.iter().any(|c| c == "last_seen_ms") {
        "COALESCE(last_seen_ms, ts_ms)"
    } else {
        "ts_ms"
    };
    let first = match order {
        EventOrder::Inserted => String::new(),
        EventOrder::LastSeen => format!("{last} DESC, "),
    };
    format!(
        "SELECT ts_ms, credential_id, kind, provider_status, detail, {source}, record_version, applied, \
                {principal_kind}, {principal_id}, {repeat}, {last} \
         FROM auth_events ORDER BY {first}seq DESC LIMIT ?1"
    )
}

/// Decode one `auth_events` row. Positional, so it is bound to the column order in
/// [`auth_events_select`].
fn auth_event_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuthEvent> {
    Ok(AuthEvent {
        ts_ms: r.get(0)?,
        credential_id: r.get(1)?,
        kind: r.get(2)?,
        provider_status: r.get::<_, Option<i64>>(3)?.map(|s| s as u16),
        detail: r.get(4)?,
        reporter_source: r.get(5)?,
        record_version: r.get::<_, Option<i64>>(6)?.map(|v| v as u64),
        applied: r.get::<_, i64>(7)? != 0,
        principal_kind: r.get(8)?,
        principal_id: r.get(9)?,
        repeat_count: get_sql_uint(r, 10)?,
        last_seen_ms: r.get(11)?,
    })
}

/// Record an observation, merging it into the newest row if identical. These
/// diagnostics are not authenticated by the audit chain and can be pruned. Do not rely on the
/// diagnostic history being complete.
///
/// `applied` records whether the observation actually changed the credential, which is
/// what separates "a consumer reported a dead token and we marked it" from "a consumer
/// reported against a version we had already replaced".
pub(crate) fn append_auth_event_tx(
    tx: &rusqlite::Transaction,
    credential_id: &str,
    obs: &AuthObservation<'_>,
    record_version: Option<u64>,
    applied: bool,
) -> rusqlite::Result<()> {
    append_secret_auth_event_tx(
        tx,
        credential_auth_subject(credential_id),
        obs,
        record_version,
        applied,
    )
}

fn credential_auth_subject(id: &str) -> &str {
    if id.contains('|') {
        "credential.invalid_id"
    } else {
        id
    }
}

/// Record the first use within the caller's transaction so a protected result can
/// be withheld if the transaction cannot commit.
pub(super) fn record_scoped_first_use_tx(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    principal_kind: &str,
    principal_id: Option<&str>,
    operation: &str,
) -> rusqlite::Result<()> {
    let credential_id = credential_auth_subject(credential_id);
    tx.execute(
        "INSERT INTO auth_events \
         (ts_ms, credential_id, kind, provider_status, detail, record_version, applied, principal_kind, principal_id, last_seen_ms) \
         SELECT ?1, ?2, ?3, NULL, ?4, NULL, 1, ?5, ?6, ?1 \
         WHERE NOT EXISTS ( \
           SELECT 1 FROM auth_events \
           WHERE credential_id = ?2 AND kind = ?3 AND detail = ?4 \
             AND principal_kind = ?5 AND principal_id IS ?6 \
         )",
        rusqlite::params![
            now_ms(),
            credential_id,
            AuthEventKind::ScopedFirstUse.as_str(),
            operation,
            principal_kind,
            principal_id,
        ],
    )?;
    Ok(())
}

// Secret diagnostics use disjoint subjects; generic credential writers must never enter them.
pub(super) fn append_secret_auth_event_tx(
    tx: &rusqlite::Transaction,
    credential_id: &str,
    obs: &AuthObservation<'_>,
    record_version: Option<u64>,
    applied: bool,
) -> rusqlite::Result<()> {
    append_secret_auth_event_at_tx(tx, credential_id, obs, record_version, applied, now_ms())
}

pub(super) fn append_secret_auth_event_at_tx(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    obs: &AuthObservation<'_>,
    record_version: Option<u64>,
    applied: bool,
    now: i64,
) -> rusqlite::Result<()> {
    write_auth_event_tx(
        tx,
        credential_id,
        obs,
        record_version,
        applied,
        now,
        (
            obs.principal.map(AuthEventPrincipal::kind),
            obs.principal.and_then(AuthEventPrincipal::id),
        ),
    )
}

fn write_auth_event_tx(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    obs: &AuthObservation<'_>,
    record_version: Option<u64>,
    applied: bool,
    now: i64,
    (principal_kind, principal_id): (Option<&str>, Option<&str>),
) -> rusqlite::Result<()> {
    let status = obs.provider_status.map(i64::from);
    let source = obs.reporter_source.map(ReporterSource::as_str);
    let version = record_version.map(|v| v as i64);
    let applied = i64::from(applied);
    let args = rusqlite::params![
        now,
        credential_id,
        obs.kind,
        status,
        obs.detail,
        source,
        version,
        applied,
        principal_kind,
        principal_id
    ];

    // Compare only the newest row for this credential, including NULL values. A
    // different version, outcome or reporting source is a different observation.
    let merged = tx.execute(
        "UPDATE auth_events SET repeat_count = repeat_count + 1, last_seen_ms = ?1 \
         WHERE seq = (SELECT MAX(seq) FROM auth_events WHERE credential_id = ?2) \
           AND kind = ?3 AND provider_status IS ?4 AND detail IS ?5 AND reporter_source IS ?6 \
           AND record_version IS ?7 AND applied = ?8 AND principal_kind IS ?9 AND principal_id IS ?10",
        args,
    )?;
    if merged != 0 {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO auth_events \
             (ts_ms, credential_id, kind, provider_status, detail, reporter_source, record_version, applied, principal_kind, principal_id, last_seen_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?1)",
        args,
    )?;
    trim_auth_events_tx(tx, credential_id)
}

// Ordinary auth-event inserts trim in the same transaction. First-use markers are
// kept separately so a burst of refusals cannot reset the recorded first use.
pub(super) fn trim_auth_events_tx(
    tx: &rusqlite::Transaction,
    credential_id: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM auth_events \
         WHERE credential_id = ?1 AND kind != ?3 AND seq NOT IN (\
              SELECT seq FROM auth_events WHERE credential_id = ?1 AND kind != ?3 \
             ORDER BY seq DESC LIMIT ?2\
         )",
        rusqlite::params![
            credential_id,
            AUTH_EVENTS_PER_CREDENTIAL,
            AuthEventKind::ScopedFirstUse.as_str()
        ],
    )?;
    Ok(())
}

/// Append an entry using the current tip MAC. When called in a mutation's
/// transaction, the audit entry and mutation commit together. The writer lease
/// prevents another appender from changing the tip between the read and insert.
pub(crate) fn append_audit_tx(
    tx: &rusqlite::Transaction,
    audit_key: &[u8; 32],
    record: &AuditRecord,
) -> rusqlite::Result<AuditEntry> {
    // An EMPTY audit table is the only reason to start from genesis (QueryReturnedNoRows
    // on the tip read). ANY OTHER query error (a broken/locked/damaged audit_log) must
    // propagate and fail the whole mutation's transaction — silently substituting genesis
    // would let a mutation commit against an unreadable chain, forking it. The
    // COALESCE(MAX(seq),0)+1 query returns a row even on an empty table, so it never hits
    // NoRows; only a real error surfaces there, and that too must propagate.
    let prev_mac: String = match tx.query_row(
        "SELECT entry_mac FROM audit_log ORDER BY seq DESC LIMIT 1",
        [],
        |r| r.get::<_, String>(0),
    ) {
        Ok(mac) => mac,
        Err(rusqlite::Error::QueryReturnedNoRows) => audit::GENESIS_MAC.to_string(),
        Err(e) => return Err(e),
    };

    let next_seq: i64 =
        tx.query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM audit_log", [], |r| {
            r.get(0)
        })?;

    let ts_ms = now_ms();
    let op = record.op.as_str();
    let alarm = record.alarm.is_some();
    let alarm_reason = record.alarm.map(AlarmReason::as_str);
    let entry_mac = audit::compute_entry_mac(
        audit_key,
        &prev_mac,
        &audit::MacFields {
            seq: next_seq,
            ts_ms,
            op,
            credential_id: record.credential_id.as_deref(),
            payload_hash: record.payload_hash.as_deref(),
            actor: &record.actor,
            alarm,
            alarm_reason,
        },
    );

    tx.execute(
        "INSERT INTO audit_log \
         (seq, ts_ms, op, credential_id, payload_hash, actor, alarm, alarm_reason, prev_mac, entry_mac) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            next_seq,
            ts_ms,
            op,
            record.credential_id,
            record.payload_hash,
            record.actor,
            alarm as i64,
            alarm_reason,
            prev_mac,
            entry_mac,
        ],
    )?;

    Ok(AuditEntry {
        seq: next_seq,
        ts_ms,
        op: op.to_string(),
        credential_id: record.credential_id.clone(),
        payload_hash: record.payload_hash.clone(),
        actor: record.actor.clone(),
        alarm,
        alarm_reason: alarm_reason.map(String::from),
        prev_mac,
        entry_mac,
    })
}

pub(super) fn row_to_audit(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
    let alarm = match row.get::<_, i64>(6)? {
        0 => false,
        1 => true,
        value => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Integer,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid audit alarm value {value}"),
                )
                .into(),
            ))
        }
    };
    Ok(AuditEntry {
        seq: row.get(0)?,
        ts_ms: row.get(1)?,
        op: row.get(2)?,
        credential_id: row.get(3)?,
        payload_hash: row.get(4)?,
        actor: row.get(5)?,
        alarm,
        alarm_reason: row.get(7)?,
        prev_mac: row.get(8)?,
        entry_mac: row.get(9)?,
    })
}

pub(super) fn verify_audit_cursor(
    conn: &rusqlite::Connection,
    audit_key: &[u8; 32],
) -> rusqlite::Result<Option<i64>> {
    let mut stmt = conn.prepare(
        "SELECT seq, ts_ms, op, credential_id, payload_hash, actor, alarm, \
                alarm_reason, prev_mac, entry_mac \
         FROM audit_log ORDER BY seq ASC",
    )?;
    let entries = stmt.query_map([], row_to_audit)?;
    let mut expected_prev = audit::GENESIS_MAC.to_string();
    for entry in entries {
        let entry = entry?;
        if !audit::entry_verifies(audit_key, &expected_prev, &entry) {
            return Ok(Some(entry.seq));
        }
        expected_prev = entry.entry_mac;
    }
    Ok(None)
}

impl EncryptedStore {
    /// Record an authentication observation WITHOUT changing the credential.
    ///
    /// For events that explain a credential's health but authorise no state change --
    /// chiefly a refresh that failed transiently, which clears its intent and leaves
    /// the record active. Nothing durable said the provider had been called and
    /// refused, so a credential could fail repeatedly and look untouched.
    ///
    /// Diagnostics only, and this write deliberately skips the fence that guards every
    /// credential mutation. That fence rejects a write from an instance whose lease has
    /// been taken over, which is right for anything carrying authority and wrong here:
    /// an explanatory row would then fail exactly when a handover is making the system
    /// hardest to explain.
    pub fn record_auth_event(
        &self,
        credential_id: &str,
        observation: AuthObservation<'_>,
        record_version: Option<u64>,
    ) -> Result<(), StoreOpError> {
        self.store
            .with_conn(|c| {
                let tx = c.unchecked_transaction()?;
                append_auth_event_tx(&tx, credential_id, &observation, record_version, false)?;
                tx.commit()
            })
            .map_err(StoreOpError::from)
    }

    /// Record why a principal-scoped read was refused. This is a trimmable diagnostic
    /// observation, not an authority transition, so it deliberately does not take the
    /// writer fence or append to the untrimmable audit chain.
    pub fn record_scoped_read_refusal(
        &self,
        credential_id: &str,
        principal_kind: &str,
        principal_id: Option<&str>,
        refusal: ScopedReadRefusal,
    ) -> Result<(), StoreOpError> {
        let credential_id = credential_auth_subject(credential_id);
        self.store
            .with_conn(|c| {
                let tx = c.unchecked_transaction()?;
                write_auth_event_tx(
                    &tx,
                    credential_id,
                    &AuthObservation {
                        kind: AuthEventKind::ScopedReadRefusal.as_str(),
                        provider_status: None,
                        detail: Some(refusal.as_str()),
                        reporter_source: None,
                        principal: None,
                    },
                    None,
                    false,
                    now_ms(),
                    (Some(principal_kind), principal_id),
                )?;
                tx.commit()
            })
            .map_err(StoreOpError::from)
    }

    /// Record the FIRST successful scoped use of a credential by a principal.
    ///
    /// Idempotent by construction: the INSERT is conditioned on no prior row for the
    /// same (credential, principal, operation), so a consumer calling ten thousand times
    /// writes exactly one row. The marker is not trimmed, so later failures cannot
    /// make a later successful use look like the first one.
    ///
    /// WHY IT EXISTS: the audit recorded only refusals, which leaves two states
    /// indistinguishable -- a consumer whose scoped calls work, and one that never makes
    /// any. Measured 2026-09-19: `prefrontal-core` held three grants over 22 credentials
    /// with 467 refreshes in 24h, and 23 live capability handles on those same
    /// credentials explained every refresh equally well. Nothing in the store could say
    /// whether one scoped call had ever succeeded.
    ///
    /// Best-effort at the call site, like the refusal path: a diagnostic that could fail
    /// a read would be worse than the blindness it cures.
    pub fn record_scoped_first_use(
        &self,
        credential_id: &str,
        principal_kind: &str,
        principal_id: Option<&str>,
        operation: GrantOperation,
    ) -> Result<(), StoreOpError> {
        let credential_id = credential_auth_subject(credential_id);
        self.store
            .with_conn(|c| {
                let kind = AuthEventKind::ScopedFirstUse.as_str();
                let operation = operation.as_str();
                // The credential index bounds this probe to one credential's events.
                // A hit needs no writer lock; on a miss the insert rechecks for races.
                let already_recorded: bool = c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM auth_events \
                     WHERE credential_id = ?1 AND kind = ?2 AND detail = ?3 \
                       AND principal_kind = ?4 AND principal_id IS ?5)",
                    rusqlite::params![credential_id, kind, operation, principal_kind, principal_id],
                    |row| row.get(0),
                )?;
                if already_recorded {
                    return Ok(());
                }

                let tx = c.unchecked_transaction()?;
                record_scoped_first_use_tx(
                    &tx,
                    credential_id,
                    principal_kind,
                    principal_id,
                    operation,
                )?;
                tx.commit()
            })
            .map_err(StoreOpError::from)
    }

    /// [`Self::record_scoped_first_use`] for a typed principal, so a caller cannot
    /// misspell the stored kind. A member (another vault on a federation channel) is
    /// recorded under its own member id rather than the channel's module.
    pub fn record_scoped_first_use_by(
        &self,
        credential_id: &str,
        principal: AuthEventPrincipal<'_>,
        operation: GrantOperation,
    ) -> Result<(), StoreOpError> {
        self.record_scoped_first_use(credential_id, principal.kind(), principal.id(), operation)
    }

    /// Record that a read served a reported-stale token because the credential's
    /// current version was written inside the engine's report cooldown.
    ///
    /// At most ONE row per (credential, record_version), whatever the number of reads.
    /// A version's cooldown opens when that version is written, so each window maps to
    /// one version and "once per version" is "once per window". A row per read would
    /// be wrong twice over: a consumer in a report loop reads in a loop too, and
    /// `auth_events` keeps only the newest [`AUTH_EVENTS_PER_CREDENTIAL`] rows per
    /// credential, so deferral rows would evict the refusal rows that explain the loop.
    ///
    /// Unfenced and best-effort at the call site, like the other diagnostic writers: an
    /// explanatory row must never fail the read it describes. Returns whether a row was
    /// written.
    pub fn record_stale_refresh_deferred(
        &self,
        credential_id: &str,
        record_version: u64,
    ) -> Result<bool, StoreOpError> {
        let credential_id = credential_auth_subject(credential_id);
        self.store
            .with_conn(|c| {
                let tx = c.unchecked_transaction()?;
                let written = tx.execute(
                    "INSERT INTO auth_events \
                     (ts_ms, credential_id, kind, provider_status, detail, record_version, applied, last_seen_ms) \
                     SELECT ?1, ?2, ?3, NULL, NULL, ?4, 0, ?1 \
                     WHERE NOT EXISTS ( \
                       SELECT 1 FROM auth_events \
                       WHERE credential_id = ?2 AND kind = ?3 AND record_version = ?4 \
                     )",
                    rusqlite::params![
                        now_ms(),
                        credential_id,
                        AuthEventKind::StaleRefreshDeferred.as_str(),
                        record_version as i64,
                    ],
                )?;
                trim_auth_events_tx(&tx, credential_id)?;
                tx.commit()?;
                Ok(written > 0)
            })
            .map_err(StoreOpError::from)
    }

    /// Read recent authentication event rows, newest first by insertion order. Diagnostics for an operator
    /// asking why a credential stopped working; never an authority for what happened.
    pub fn recent_auth_events(&self, limit: u32) -> Result<Vec<AuthEvent>, StoreOpError> {
        self.store
            .with_conn(|c| {
                let mut stmt = c.prepare(&auth_events_select(
                    &auth_events_columns(c)?,
                    EventOrder::Inserted,
                ))?;
                let rows = stmt.query_map(rusqlite::params![limit], auth_event_from_row)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(StoreOpError::from)
    }

    // ---- audit chain ----------------------------------------------------

    /// Append one entry to the tamper-evident audit chain, computing its HMAC over
    /// the previous entry's mac, in a fenced write. Standalone variant; mutation
    /// paths that must audit atomically use [`append_audit_tx`] inside their own
    /// transaction.
    pub fn append_audit(&self, record: &AuditRecord) -> Result<AuditEntry, StoreOpError> {
        self.append_audit_approved(record, crate::admin_approval::ApprovalGuard::EXEMPT)
    }

    pub(crate) fn append_audit_approved(
        &self,
        record: &AuditRecord,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<AuditEntry, StoreOpError> {
        let audit_key = self.audit_key.clone();
        self.fenced_write_approved(approval, |tx| append_audit_tx(tx, &audit_key, record))
    }

    /// Run recovery writes in one transaction that checks the writer lease before writing.
    /// Restore uses this to adopt the key that opened its wrap, discard pending state and
    /// audit recovery in one commit.
    /// Propagate operation errors from the closure so they roll back the whole transaction.
    pub fn with_recovery_transaction<T>(
        &self,
        f: impl FnOnce(&RecoveryTransaction<'_, '_>) -> Result<T, RecoveryRowError>,
    ) -> Result<T, RecoveryRowError> {
        self.fenced_write_or_rollback(|tx| {
            Ok(f(&RecoveryTransaction::new(tx, &self.key, &self.audit_key)))
        })
        .map_err(StoreOpError::from)?
    }

    /// Commit the pending change before create, replace or import publishes the wrap.
    pub fn stage_recovery_key(
        &self,
        change: RecoveryChange,
        key: &RecoveryKey,
    ) -> Result<(), RecoveryRowError> {
        self.with_recovery_transaction(|tx| tx.stage_pending(change, key))
    }

    /// After durable wrap publication (or heal validating that wrap), keep the pending key,
    /// delete the pending row and audit its stored op in one commit.
    pub fn confirm_recovery_key(&self, actor: RecoveryChangeActor) -> Result<(), RecoveryRowError> {
        self.confirm_recovery_key_with_files(actor, &[])
    }

    /// Keep a pending key after durable wrap publication. Record one export per
    /// already-sealed file in the same commit, in the order supplied.
    pub fn confirm_recovery_key_with_files(
        &self,
        actor: RecoveryChangeActor,
        files: &[RecoveryFileKind],
    ) -> Result<(), RecoveryRowError> {
        self.with_recovery_transaction(|tx| tx.confirm_pending_with_files(actor, files))
    }

    /// Commit pending deletion during heal or repair without changing the kept key.
    pub fn discard_pending_recovery_key(&self) -> Result<(), RecoveryRowError> {
        self.with_recovery_transaction(|tx| tx.discard_pending())
    }

    /// Commit a recovery audit event before releasing its result. Restore may
    /// combine its audit event with row changes using [`Self::with_recovery_transaction`].
    pub fn append_recovery_audit(
        &self,
        event: RecoveryAudit<'_>,
    ) -> Result<AuditEntry, RecoveryRowError> {
        self.with_recovery_transaction(|tx| tx.append_audit(event))
    }

    /// Commit the giving vault's acceptance of an already verified answer.
    /// The caller checks current authority and must not retry an uncertain append.
    pub fn append_recovery_transfer_approved(
        &self,
        statement: &Statement,
        card_id: &str,
        route: RecoveryTransferApproverRoute,
        approver_key_fingerprint: &str,
    ) -> Result<AuditEntry, StoreOpError> {
        self.append_audit(&recovery_transfer_approval_record(
            statement,
            card_id,
            route,
            approver_key_fingerprint,
        )?)
    }

    /// Recheck authority after acquiring the writer, so a change that wins that
    /// race cannot leave an approval row. `before_append` checks only in-memory
    /// evidence: it must not read the store or wait on another service.
    pub fn append_recovery_transfer_approved_while_live(
        &self,
        statement: &Statement,
        card_id: &str,
        route: RecoveryTransferApproverRoute,
        approver_key_fingerprint: &str,
        generation: u64,
        before_append: impl FnOnce() -> Result<(), RefusalCode>,
    ) -> Result<Result<AuditEntry, RefusalCode>, StoreOpError> {
        let record =
            recovery_transfer_approval_record(statement, card_id, route, approver_key_fingerprint)?;
        let card = transfer_card(statement)
            .ok_or_else(|| StoreOpError::Encode("invalid recovery transfer audit fields".into()))?;
        self.fenced_write_or_rollback(|tx| {
            if Self::read_recovery_transfer_generation(tx)? != generation {
                return Ok(Err(
                    if crate::store::fleet_records::computer_was_removed(tx)? {
                        RefusalCode::TransferKeyUnavailable
                    } else {
                        RefusalCode::TransferBindingChanged
                    },
                ));
            }
            if route == RecoveryTransferApproverRoute::LocalDesktop
                && !self.transfer_approver_key_is_current(
                    tx,
                    &card.sender.machine_id,
                    approver_key_fingerprint,
                )?
            {
                return Ok(Err(RefusalCode::TransferApprovalInvalid));
            }
            if let Err(code) = before_append() {
                return Ok(Err(code));
            }
            append_audit_tx(tx, &self.audit_key, &record).map(Ok)
        })
        .map_err(Into::into)
    }

    /// Record a confirmed relay slot open without storing any credential or slot URL.
    pub fn audit_github_app_relay_slot_open(
        &self,
        slot: &str,
        actor: &str,
    ) -> Result<AuditEntry, StoreOpError> {
        let ctx = AuditCtx::route_admin(AuditOp::GitHubAppRelaySlotOpen, actor);
        self.append_audit(&AuditRecord {
            op: ctx.op,
            credential_id: None,
            payload_hash: Some(hex32(&audit::payload_fingerprint(
                &self.audit_key,
                slot.as_bytes(),
            ))),
            actor: ctx.actor.into(),
            alarm: ctx.alarm,
        })
    }

    /// Record a signature only while the decoded key's generation is still current.
    /// `identity` is the version and incarnation read with the key. Checking both in
    /// the append transaction prevents replacement or removal/recreation from placing
    /// an old-key signature after the new key's audit row. Signed bytes are published
    /// with the signature, so their plain SHA-256 lets readers compare the published
    /// payload with its audit row without a vault key.
    pub fn append_signature_audit(
        &self,
        credential_id: &str,
        identity: (u64, &str),
        signed_payload: &[u8],
        actor: &str,
    ) -> Result<AuditEntry, StoreOpError> {
        self.append_operator_signature_audit(credential_id, identity, signed_payload, actor, None)
    }

    pub(crate) fn append_operator_signature_audit(
        &self,
        credential_id: &str,
        identity: (u64, &str),
        signed_payload: &[u8],
        actor: &str,
        confirmed: Option<&crate::account_approval::AccountApprovalPlan>,
    ) -> Result<AuditEntry, StoreOpError> {
        self.append_key_use_audit(
            AuditOp::Sign,
            credential_id,
            identity,
            &payload_hash(signed_payload),
            actor,
            confirmed,
        )
    }

    /// Record one `credential.seal` before its ciphertext is returned, under the same
    /// fence as a signature row: the row is written only while the key generation the
    /// daemon sealed with is still the stored one. Only a keyed fingerprint of
    /// `sealed_plaintext` is recorded, so database readers cannot test plaintext guesses.
    pub fn append_seal_audit(
        &self,
        credential_id: &str,
        identity: (u64, &str),
        sealed_plaintext: &[u8],
        actor: &str,
    ) -> Result<AuditEntry, StoreOpError> {
        self.append_key_use_audit(
            AuditOp::Seal,
            credential_id,
            identity,
            &audit::payload_fingerprint(&self.audit_key, sealed_plaintext),
            actor,
            None,
        )
    }

    fn append_key_use_audit(
        &self,
        op: AuditOp,
        credential_id: &str,
        identity: (u64, &str),
        payload_hash: &[u8; 32],
        actor: &str,
        confirmed: Option<&crate::account_approval::AccountApprovalPlan>,
    ) -> Result<AuditEntry, StoreOpError> {
        let audit_key = self.audit_key.clone();
        self.fenced_write(|tx| {
            let current: Option<(i64, String)> = tx
                .query_row(
                    "SELECT record_version, incarnation FROM credentials WHERE credential_id = ?1",
                    [credential_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some(plan) = confirmed {
                // The prepared signer must hold the key that was confirmed, and that
                // key must still be stored when we record the signature.
                if current
                    .as_ref()
                    .map(|(version, incarnation)| (*version as u64, incarnation.as_str()))
                    != Some(identity)
                {
                    return Ok(Err(StoreOpError::ApprovalStale));
                }
                if let Err(error) = plan.check(credential_id, identity, payload_hash) {
                    return Ok(Err(error));
                }
            }
            match current {
                Some((version, incarnation)) if incarnation == identity.1 => {
                    if version != identity.0 as i64 {
                        return Ok(Err(StoreOpError::CasMismatch));
                    }
                }
                _ => return Ok(Err(StoreOpError::NotFound)),
            }
            append_audit_tx(
                tx,
                &audit_key,
                &AuditRecord {
                    op,
                    credential_id: Some(credential_id.to_string()),
                    payload_hash: Some(hex32(payload_hash)),
                    actor: actor.to_string(),
                    alarm: None,
                },
            )
            .map(Ok)
        })
        .map_err(StoreOpError::from)?
    }

    /// Read the current audit-chain tip without scanning the chain.
    ///
    /// The sequence and entry MAC are returned together because the MAC binds the row at
    /// that sequence. A witness that records only the sequence cannot detect a truncated
    /// tail followed by fresh legitimate appends that reuse the same sequence number.
    /// Returns `None` when the audit chain is empty.
    pub fn audit_tip(&self) -> Result<Option<(i64, String)>, StoreOpError> {
        self.store
            .with_conn(|c| {
                c.query_row(
                    "SELECT seq, entry_mac FROM audit_log ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
            })
            .map_err(StoreOpError::from)
    }

    /// Read the audit chain (oldest first), capped at `limit` most-recent entries
    /// when `limit` is `Some`. Used by status/monitoring to surface alarms.
    pub fn read_audit(&self, limit: Option<usize>) -> Result<Vec<AuditEntry>, StoreOpError> {
        self.store
            .with_conn(|c| {
                // Fetch newest-first with the cap, then reverse to chain order.
                let cap: i64 = limit.map(|n| n as i64).unwrap_or(-1); // -1 = no limit
                let mut stmt = c.prepare(
                    "SELECT seq, ts_ms, op, credential_id, payload_hash, actor, alarm, \
                            alarm_reason, prev_mac, entry_mac \
                     FROM audit_log ORDER BY seq DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(rusqlite::params![cap], row_to_audit)?;
                let mut v = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                v.reverse();
                Ok(v)
            })
            .map_err(StoreOpError::from)
    }

    /// Verify the full audit chain against the persisted audit key, sealed under the master key.
    /// Returns the seq of the first broken entry, or `None` if it verifies.
    pub fn verify_audit_chain(&self) -> Result<Option<i64>, StoreOpError> {
        self.store
            .with_conn(|conn| verify_audit_cursor(conn, &self.audit_key))
            .map_err(StoreOpError::from)
    }
}

#[cfg(test)]
mod verification_tests {
    use super::*;
    use crate::test_support::open_ready_sqlite;
    use crate::test_support::TestTempDir;
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use rusqlite::Connection;

    fn vault(path: &std::path::Path) -> (EncryptedStore, MasterKey) {
        let sqlite = open_ready_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().unwrap().into(),
            },
        })
        .unwrap();
        let bytes = [0x93; crate::key::MASTER_KEY_LEN];
        let key = MasterKey::from_bytes(bytes);
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        (
            EncryptedStore::open(sqlite, MasterKey::from_bytes(bytes)).unwrap(),
            key,
        )
    }

    #[test]
    fn replacement_history_alone_prevents_audit_key_regeneration() {
        for (index, insert) in [
            "INSERT INTO replacement_ledger VALUES ('0123456789abcdef0123456789abcdef', 1, 'kept', 'kept')",
            "INSERT INTO replacement_sign_in_fence VALUES ('login')",
            // Simulate damage that left a fingerprint without its parent row.
            "INSERT INTO replacement_token_fence VALUES ('login', zeroblob(32))",
        ]
        .iter()
        .enumerate()
        {
            let root = TestTempDir::new(format!("replacement-audit-{index}"));
            let path = root.join("store.db");
            let (store, key) = vault(&path);
            // Use a separate fixture connection, never the vault's writer.
            let damage = Connection::open(&path).unwrap();
            damage.execute_batch("PRAGMA foreign_keys=OFF; DELETE FROM vault_secrets; DELETE FROM audit_log;").unwrap();
            assert_eq!(damage.execute(insert, []).unwrap(), 1);
            assert!(matches!(
                load_or_create_audit_key(&store.store, &key),
                Err(StoreOpError::CorruptVault(_))
            ), "{insert}");
            assert_eq!(damage.query_row("SELECT count(*) FROM vault_secrets", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        }
    }

    #[test]
    fn an_unreadable_replacement_table_is_not_an_empty_vault() {
        let root = TestTempDir::new("replacement-audit-missing-table");
        let path = root.join("store.db");
        let (store, key) = vault(&path);
        let damage = Connection::open(&path).unwrap();
        damage.execute_batch("DELETE FROM vault_secrets; DELETE FROM audit_log; DROP TABLE replacement_token_fence;").unwrap();
        assert!(load_or_create_audit_key(&store.store, &key).is_err());
        assert_eq!(
            damage
                .query_row("SELECT count(*) FROM vault_secrets", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn store_verification_keeps_one_snapshot_across_both_checks() {
        let root = TestTempDir::new("verify-store-one-snapshot");
        let path = root.join("store.db");
        let (store, key) = vault(&path);
        let row = store
            .append_audit(&AuditRecord {
                op: AuditOp::Put,
                credential_id: None,
                payload_hash: None,
                actor: "test".into(),
                alarm: None,
            })
            .unwrap();
        let mut reader = crate::usable::open_store_read_only(&path).unwrap();
        let observed_id = crate::usable::read_db_key_id_read_only(&reader);
        let writer = Connection::open(&path).unwrap();
        let checks = verify_store_snapshot_inner(&mut reader, observed_id, Ok(key), || {
            // This autocommit is after quick_check and before the first audit query.
            assert_eq!(
                writer
                    .execute(
                        "UPDATE audit_log SET actor = 'changed' WHERE seq = ?1",
                        [row.seq]
                    )
                    .unwrap(),
                1
            );
        })
        .unwrap();
        assert!(matches!(checks.database, StoreDatabaseCheck::Ok));
        assert_eq!(
            checks.audit.unwrap(),
            None,
            "audit must use the pre-write snapshot"
        );

        let key = MasterKey::from_bytes([0x93; crate::key::MASTER_KEY_LEN]);
        let later = verify_store_snapshot(&mut reader, observed_id, Ok(key)).unwrap();
        assert_eq!(later.audit.unwrap(), Some(row.seq));
    }

    #[test]
    fn store_verification_distinguishes_rotation_after_resolution() {
        let root = TestTempDir::new("verify-store-rotated");
        let path = root.join("store.db");
        let (mut store, old_key) = vault(&path);
        let mut reader = crate::usable::open_store_read_only(&path).unwrap();
        let observed_id = crate::usable::read_db_key_id_read_only(&reader);
        assert_eq!(observed_id, Some(old_key.key_id()));
        store
            .rotate_master_key(MasterKey::generate().unwrap())
            .unwrap();

        let checks = verify_store_snapshot(&mut reader, observed_id, Ok(old_key)).unwrap();
        assert!(matches!(checks.database, StoreDatabaseCheck::Ok));
        assert!(matches!(
            checks.audit,
            Err(StoreAuditCheckError::KeyChanged)
        ));
    }

    #[test]
    fn store_quick_check_reports_five_messages_and_caps_the_sixth() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON")
            .unwrap();
        for i in 1..=5 {
            // Distinct names tell us which diagnostics fit in the budget.
            conn.execute_batch(&format!(
                "CREATE TABLE damage_{i}(n INTEGER CHECK (n > 0));\
                 INSERT INTO damage_{i} VALUES(0);"
            ))
            .unwrap();
        }
        conn.execute_batch("PRAGMA ignore_check_constraints = OFF")
            .unwrap();
        let StoreDatabaseCheck::Damage(five) = quick_check(&conn).unwrap() else {
            panic!("expected five diagnostics");
        };
        assert_eq!(five.len(), 5);
        assert!((1..=5).all(|i| five
            .iter()
            .any(|message| message.contains(&format!("damage_{i}")))));
        conn.execute_batch(
            "PRAGMA ignore_check_constraints = ON;\
             CREATE TABLE damage_6(n INTEGER CHECK (n > 0));\
             INSERT INTO damage_6 VALUES(0);\
             PRAGMA ignore_check_constraints = OFF;",
        )
        .unwrap();
        let StoreDatabaseCheck::Damage(capped) = quick_check(&conn).unwrap() else {
            panic!("expected a capped list of diagnostics");
        };
        assert_eq!(capped.len(), 5);
    }
}
