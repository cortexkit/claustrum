//! Rollback detection for the fleet guard's durable pause and removal evidence.

use super::{EncryptedStore, StoreOpError};
use rusqlite::{types::ValueRef, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

const DOMAIN: &[u8] = b"ck-fleet-guard-mark/v1";
const NAME: &str = "fleet-guard.mark";
const PENDING: &str = ".fleet-guard.mark.pending";
const TEMPORARY: &str = ".fleet-guard.mark.tmp";
const PUBLICATION_ERROR: &str = "fleet guard mark could not be published";
const WORD_BYTES: usize = 32;
type Mark = [u8; 2 * WORD_BYTES];

// These projections are also the list of columns that can dirty the mark.
enum Input {
    Number,
    Entry {
        kind: &'static [u8],
        digest: EntryDigest,
    },
    Selector,
}

enum EntryDigest {
    Stored,
    Container,
    Fields,
}

struct Source {
    table: &'static str,
    columns: &'static str,
    // The filter is evaluated against current rows when hashing, and both the
    // old and new row when tracking writes. `entry` names the row being tested.
    filter: &'static str,
    input: Input,
}

const REVOKE: &str = "entry.kind = {revoke}";
const CONTAINER_IS_REVOKE: &str = "EXISTS (
    SELECT 1 FROM fleet_held_records h WHERE h.record_id = entry.record_id
    AND h.record_digest = entry.record_digest AND h.kind = {revoke})";

const SOURCES: &[Source] = &[
    Source {
        table: "fleet_guard_state",
        columns: "mark_number",
        filter: "1",
        input: Input::Number,
    },
    Source {
        table: "fleet_record_containers",
        columns: "record_id, record_digest, container_hash",
        filter: CONTAINER_IS_REVOKE,
        input: Input::Entry {
            kind: b"removal",
            digest: EntryDigest::Container,
        },
    },
    Source {
        table: "fleet_held_records",
        columns: "record_id, record_digest, kind, phase",
        filter: REVOKE,
        input: Input::Selector,
    },
    Source {
        table: "fleet_retained_signed_returns",
        columns: "record_id, record_digest",
        filter: "1",
        input: Input::Entry {
            kind: b"signed-return",
            digest: EntryDigest::Stored,
        },
    },
    Source {
        table: "fleet_local_revoke_intents",
        columns: "record_id, fleet_id, grant_id, row_key, action_id, more_grants, issued_at_ms",
        filter: "1",
        input: Input::Entry {
            kind: b"own-removal",
            digest: EntryDigest::Fields,
        },
    },
    Source {
        table: "fleet_secret_off_target_removal_intents",
        columns: "record_id, fleet_id, record_digest",
        filter: "1",
        input: Input::Entry {
            kind: b"off-target-intent",
            digest: EntryDigest::Fields,
        },
    },
    Source {
        table: "fleet_accepted_grants",
        columns: "grant_id, record_digest, replaces",
        filter: "entry.replaces IS NOT '[]'",
        input: Input::Entry {
            kind: b"replacing-grant",
            digest: EntryDigest::Stored,
        },
    },
];

fn quoted_revoke(conn: &Connection) -> rusqlite::Result<String> {
    // The stored kind is the enum encoded by the store, not the wire spelling.
    let kind = super::fleet_records::encode(&cortexkit_fleet_records::Kind::Revoke)?;
    conn.query_row("SELECT quote(?1)", [kind], |row| row.get(0))
}

fn install_tracking(conn: &Connection) -> rusqlite::Result<()> {
    let revoke = quoted_revoke(conn)?;
    let mut sql = String::from("CREATE TEMP TABLE fleet_mark_dirty (dirty INTEGER PRIMARY KEY);");
    for (
        index,
        Source {
            table,
            columns,
            filter,
            ..
        },
    ) in SOURCES.iter().enumerate()
    {
        let filter = filter.replace("{revoke}", &revoke);
        let old = filter.replace("entry.", "OLD.");
        let new = filter.replace("entry.", "NEW.");
        for (operation, when) in [
            ("INSERT".to_owned(), new.clone()),
            ("DELETE".to_owned(), old.clone()),
            (
                format!("UPDATE OF {columns}"),
                format!("({old}) OR ({new})"),
            ),
        ] {
            use std::fmt::Write as _;
            let verb = operation.split(' ').next().expect("trigger operation");
            write!(
                sql,
                "CREATE TEMP TRIGGER fleet_mark_{index}_{verb} AFTER {operation}
                ON main.{table} WHEN {when} BEGIN
                INSERT INTO fleet_mark_dirty (dirty) VALUES (1) ON CONFLICT DO NOTHING; END;"
            )
            .expect("writing to String cannot fail");
        }
    }
    conn.execute_batch(&sql)
}

pub(super) fn dirty(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM temp.fleet_mark_dirty)",
        [],
        |row| row.get(0),
    )
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    // SQLite limits each stored value to well below u32::MAX bytes.
    out.extend_from_slice(
        &u32::try_from(bytes.len())
            .expect("SQLite value length")
            .to_be_bytes(),
    );
    out.extend_from_slice(bytes);
}

pub(super) fn raw_value(out: &mut Vec<u8>, value: ValueRef<'_>) {
    match value {
        ValueRef::Null => out.push(0),
        ValueRef::Integer(n) => {
            out.push(1);
            field(out, n.to_string().as_bytes());
        }
        ValueRef::Real(n) => {
            out.push(2);
            field(out, &n.to_be_bytes());
        }
        ValueRef::Text(s) => {
            out.push(3);
            field(out, s);
        }
        ValueRef::Blob(b) => {
            out.push(4);
            field(out, b);
        }
    }
}

/// A malformed ID or a non-integer issue time is still evidence. Use the same
/// SQLite-value framing for the mark and for recovery snapshots.
pub(super) fn own_field_digest(
    row: &rusqlite::Row<'_>,
    columns: usize,
) -> rusqlite::Result<[u8; WORD_BYTES]> {
    let mut encoded = Vec::new();
    // The SELECT uses the ID first for entry framing; the field digest starts
    // with fleet followed by that same ID.
    for index in [1, 0].into_iter().chain(2..columns) {
        raw_value(&mut encoded, row.get_ref(index)?);
    }
    Ok(Sha256::digest(encoded).into())
}

fn compute(conn: &Connection) -> rusqlite::Result<Option<Mark>> {
    let revoke = quoted_revoke(conn)?;
    let mut number = None;
    let mut entries = Vec::new();
    for Source {
        table,
        columns,
        filter,
        input,
    } in SOURCES
    {
        match input {
            Input::Selector => continue,
            Input::Number => {
                number = conn
                    .query_row(&format!("SELECT {columns} FROM {table}"), [], |row| {
                        Ok(match row.get_ref(0)? {
                            ValueRef::Blob(bytes) => <[u8; WORD_BYTES]>::try_from(bytes).ok(),
                            _ => None,
                        })
                    })
                    .optional()?
                    .flatten();
            }
            Input::Entry { kind, digest } => {
                let mut sql = format!("SELECT {columns}");
                if matches!(digest, EntryDigest::Container) {
                    // A final revoke reached a post-signature date check; an
                    // accepted revoke also has just its verified container left.
                    sql.push_str(
                        ", (SELECT h.phase FROM fleet_held_records h WHERE
                        h.record_id = entry.record_id AND h.record_digest = entry.record_digest)",
                    );
                }
                let filter = filter.replace("{revoke}", &revoke);
                sql.push_str(&format!(" FROM {table} AS entry WHERE {filter}"));
                let mut stmt = conn.prepare(&sql)?;
                let columns = stmt.column_count();
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let mut entry = Vec::new();
                    let mut id = Vec::new();
                    raw_value(&mut id, row.get_ref(0)?);
                    field(&mut entry, kind);
                    field(&mut entry, &id);
                    match digest {
                        EntryDigest::Fields => field(&mut entry, &own_field_digest(row, columns)?),
                        EntryDigest::Stored | EntryDigest::Container => {
                            let index = if matches!(digest, EntryDigest::Container)
                                && row.get_ref(3)? == ValueRef::Text(b"held")
                            {
                                2
                            } else {
                                1
                            };
                            match row.get_ref(index)? {
                                ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
                                    field(&mut entry, bytes)
                                }
                                value => {
                                    let mut encoded = Vec::new();
                                    raw_value(&mut encoded, value);
                                    field(&mut entry, &encoded);
                                }
                            }
                        }
                    }
                    entries.push(entry);
                }
            }
        }
    }
    let Some(number) = number else {
        return Ok(None);
    };
    entries.sort_unstable();
    let mut header = Vec::new();
    field(&mut header, DOMAIN);
    field(&mut header, &number);
    let mut digest = Sha256::new();
    digest.update(header);
    for entry in entries {
        digest.update(entry);
    }
    let mut mark = [0; 2 * WORD_BYTES];
    mark[..WORD_BYTES].copy_from_slice(&number);
    mark[WORD_BYTES..].copy_from_slice(&digest.finalize());
    Ok(Some(mark))
}

#[derive(Default)]
pub(super) struct Publication {
    tracking: AtomicBool,
    owed: AtomicBool,
    // Held from the fenced snapshot through replacement. `true` records an
    // outage, including a failed replacement after its rename became visible.
    failed: Mutex<bool>,
    #[cfg(test)]
    attempts: std::sync::atomic::AtomicUsize,
}

impl Publication {
    pub(super) fn tracked_change(&self, conn: &Connection) -> rusqlite::Result<bool> {
        if self.tracking.load(Ordering::Relaxed) {
            dirty(conn)
        } else {
            Ok(false)
        }
    }

    pub(super) fn note_commit(&self, dirty: bool) {
        if dirty {
            self.owed.store(true, Ordering::Release);
        }
    }
}

impl StoreOpError {
    /// Identify a file publication failure without sampling the retry state:
    /// another writer may already have published a later mark.
    pub fn is_fleet_guard_mark_unpublished(&self) -> bool {
        matches!(self, StoreOpError::Store(message) if message == PUBLICATION_ERROR)
    }
}

impl EncryptedStore {
    pub fn fleet_guard_mark_pending(&self) -> bool {
        self.fleet_guard_mark.owed.load(Ordering::Acquire)
    }

    pub(super) fn publish_fleet_guard_mark_best_effort(&self) {
        if self.fleet_guard_mark_pending() {
            let _ = self.retry_fleet_guard_mark();
        }
    }

    pub(super) fn initialize_fleet_guard_mark(&self) -> Result<(), StoreOpError> {
        let matches = self.store.with_conn(|conn| {
            if super::read_schema_version(conn)? < super::FLEET_GUARD_STATE_SCHEMA_VERSION {
                return Ok(true);
            }
            install_tracking(conn)?;
            self.fleet_guard_mark
                .tracking
                .store(true, Ordering::Relaxed);
            let path = mark_path(conn)?;
            let Some(saved) = read_mark(&path) else {
                return Ok(false);
            };
            Ok(compute(conn)? == Some(saved))
        })?;
        if !matches {
            // Offline writers also do this before their first ordinary write;
            // otherwise a revoke could bless an already rolled-back database.
            self.fenced_write(super::fleet_guard_state::invalidate_for_mark_mismatch)?;
        }
        Ok(())
    }

    /// Retry a publication from current committed rows, not from saved bytes.
    pub fn retry_fleet_guard_mark(&self) -> Result<(), StoreOpError> {
        let mut failed = self
            .fleet_guard_mark
            .failed
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.fleet_guard_mark.owed.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let result = (|| {
            // The store holds the directory writer lease; the fenced snapshot
            // also rejects a superseded epoch before reading bytes to publish.
            let snapshot = self.store.with_conn_fenced(|tx| {
                if !*failed && !dirty(tx)? {
                    return Ok(None);
                }
                #[cfg(test)]
                self.fleet_guard_mark
                    .attempts
                    .fetch_add(1, Ordering::Relaxed);
                let mark = compute(tx)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                tx.execute("DELETE FROM temp.fleet_mark_dirty", [])?;
                Ok(Some((mark_path(tx)?, mark)))
            });
            if matches!(snapshot, Err(super::StoreError::Fenced { .. })) {
                self.fenced_out.store(true, Ordering::Relaxed);
            }
            if let Some((path, mark)) = snapshot? {
                publish(&path, &mark).map_err(|_| StoreOpError::Store(PUBLICATION_ERROR.into()))?;
            }
            Ok(())
        })();
        if result.is_err() {
            self.fleet_guard_mark.owed.store(true, Ordering::Release);
            if !*failed {
                tracing::warn!(target: "ck_claustrum::fleet_guard", "fleet guard mark could not be published");
                self.signal_commit(true);
            }
        }
        *failed = result.is_err();
        result
    }
}

fn mark_path(conn: &Connection) -> rusqlite::Result<PathBuf> {
    let path = conn
        .path()
        .filter(|path| !path.is_empty())
        .ok_or(rusqlite::Error::InvalidPath(PathBuf::new()))?;
    Ok(Path::new(path).with_file_name(NAME))
}

fn read_mark(path: &Path) -> Option<Mark> {
    // An interrupted replacement is not proof of publication, even if its
    // rename reached disk. The pending file contains no data.
    if !matches!(path.with_file_name(PENDING).symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound)
    {
        return None;
    }
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut mark = [0; 2 * WORD_BYTES];
    file.read_exact(&mut mark).ok()?;
    (file.read(&mut [0]).ok()? == 0).then_some(mark)
}

fn publish(path: &Path, mark: &Mark) -> io::Result<()> {
    let pending = path.with_file_name(PENDING);
    let temporary = path.with_file_name(TEMPORARY);
    let folder = path
        .parent()
        .ok_or_else(|| io::Error::other("mark path has no parent"))?;
    #[cfg(windows)]
    subc_os::windows_acl::verify_private_dir(folder)?;
    // Publish the empty sentinel before attempting the replacement. Leave it
    // present on any failure, including a failed sync after a visible rename.
    remove_temporary(&temporary)?;
    private_file(&temporary)?.sync_all()?;
    cortexkit_lease::durable_replace(&temporary, &pending)?;
    let result = (|| {
        let mut file = private_file(&temporary)?;
        file.write_all(mark)?;
        drop(file);
        cortexkit_lease::durable_replace(&temporary, path)?;
        #[cfg(test)]
        tests::after_replace(path)?;
        fs::remove_file(pending)?;
        // The mark itself is already durable. If the empty sentinel comes
        // back after a crash, startup conservatively detects a mismatch.
        #[cfg(unix)]
        let _ = File::open(folder).and_then(|folder| folder.sync_all());
        Ok(())
    })();
    if result.is_err() {
        let _ = remove_temporary(&temporary);
    }
    result
}

fn remove_temporary(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn private_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        subc_os::windows_acl::create_private_file(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private mark file unsupported",
        ))
    }
}

#[cfg(test)]
#[path = "store_fleet_guard_mark_tests.rs"]
mod tests;
