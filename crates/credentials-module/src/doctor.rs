//! On-disk diagnostics without a daemon, master-key access, or a writable store handle.

use cortexkit_doctor::module::{self, CheckError, FixOutcome, FixRefusal, PreflightError};
use cortexkit_doctor::{
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, PathCategory, Severity,
};
use credentials_core::contract::MODULE_ID;
use rusqlite::{Connection, OpenFlags};
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const MANIFEST: &str = include_str!("../doctor-manifest.json");
const KEY_SOURCE: &str = "key-source";
const STORE: &str = "store.db";

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    // The operator makes changes outside this process. With no automatic fix
    // plan to approve, the helper refuses a fix request before running either callback.
    module::run(
        args,
        |mode| {
            let home = crate::data_home::resolve_data_home_from(
                std::env::var_os("XDG_DATA_HOME"),
                None,
                None,
                None,
            );
            if !home.is_absolute() {
                return Err(CheckError);
            }
            check(&home, mode)
        },
        |_| Err(PreflightError::Failed),
        |_| FixOutcome::refused(FixRefusal::PlanChanged),
        MANIFEST,
    )
}

impl From<LocalError> for CheckError {
    fn from(_: LocalError) -> Self {
        Self
    }
}

// Never pass I/O, parser, or SQLite error text to doctor output.
struct LocalError;

fn check(home: &Path, mode: Mode) -> Result<Vec<Finding>, CheckError> {
    // Leave time for serialization and the runner's process startup. A SQLite
    // progress callback bounds large scans without taking a lock or setting a busy timeout.
    let deadline = Instant::now()
        + match mode {
            Mode::Quick => Duration::from_secs(9),
            Mode::Full => Duration::from_secs(29 * 60),
        };
    let fleet = home.join("cortexkit");
    let vault = fleet.join(MODULE_ID);
    for dir in [&fleet, &vault] {
        let Some(meta) = metadata(dir)? else {
            return Ok(vec![]);
        };
        if !meta.is_dir() || is_link(&meta) {
            return Err(CheckError);
        }
    }

    let mut findings = Vec::new();
    if let Some(permissions) = permissions(&vault, deadline)? {
        findings.push(permissions);
    }
    let store = vault.join(STORE);
    let store_meta = metadata(&store)?;
    let key_source = vault.join(KEY_SOURCE);
    if store_meta.is_some() && metadata(&key_source)?.is_some() && !readable_key_source(&key_source)
    {
        findings.push(finding(
            "key_source.unreadable", Severity::Error,
            "The Credential Vault can't read its record of where the master key is kept, so it won't start. Send a doctor report so it can be repaired.",
            vec![],
        ));
    }
    // A leftover sidecar is enough to distrust the main file, even if the vault
    // has already stopped. Do not recover, checkpoint, inspect or lock the sidecars.
    if sidecar_exists(&vault)? {
        findings.push(store_in_use());
        return Ok(findings);
    }
    if let Some(meta) = store_meta {
        if !meta.is_file() || is_link(&meta) {
            return Err(CheckError);
        }
        inspect_store(&store, mode, deadline, &mut findings)?;
    }
    Ok(findings)
}

fn metadata(path: &Path) -> Result<Option<Metadata>, LocalError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(LocalError),
    }
}

#[cfg(unix)]
fn is_link(meta: &Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn is_link(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn open_regular(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{open, Mode, OFlags};
        File::from(open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };
    let meta = file.metadata()?;
    if is_link(&meta) || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

fn readable_key_source(path: &Path) -> bool {
    // Custody metadata is only two lines. Do not read an unbounded malformed
    // file, consult the source it names, or surface parser messages with its contents.
    let mut raw = String::new();
    let limit = cortexkit_doctor::MAX_OUTPUT_BYTES;
    open_regular(path)
        .and_then(|file| file.take((limit + 1) as u64).read_to_string(&mut raw))
        .is_ok_and(|bytes| {
            bytes <= limit && credentials_core::resolver::parse_key_source_record(&raw).is_ok()
        })
}

fn sidecar_exists(vault: &Path) -> Result<bool, LocalError> {
    Ok(metadata(&vault.join("store.db-wal"))?.is_some()
        || metadata(&vault.join("store.db-shm"))?.is_some())
}

fn finding(
    id: &str,
    severity: Severity,
    summary: impl Into<String>,
    evidence: Vec<Evidence>,
) -> Finding {
    Finding::new(
        FindingId::new(id).expect("fixed finding id"),
        severity,
        summary,
        evidence,
        Fix::none(false),
    )
    .expect("bounded finding summary and evidence")
}

fn permissions(vault: &Path, deadline: Instant) -> Result<Option<Finding>, LocalError> {
    let mut affected = Vec::new();
    if let Some(mode) = non_private_mode(vault, true)? {
        affected.push((vault.to_owned(), mode));
    }
    for path in [vault.join(STORE), vault.join(KEY_SOURCE)] {
        if let Some(mode) = non_private_mode(&path, false)? {
            affected.push((path, mode));
        }
    }
    // The writer's lease is the only *.lease in a default vault. Do not copy
    // the lease implementation's filename derivation or open any lease file.
    for entry in fs::read_dir(vault).map_err(|_| LocalError)? {
        if Instant::now() >= deadline {
            return Err(LocalError);
        }
        let path = entry.map_err(|_| LocalError)?.path();
        if path.extension().is_some_and(|ext| ext == "lease") {
            if let Some(mode) = non_private_mode(&path, false)? {
                affected.push((path, mode));
            }
        }
    }
    if affected.is_empty() {
        return Ok(None);
    }
    affected.sort();
    let mut evidence: Vec<_> = path_evidence("folder".into(), vault).into_iter().collect();
    // Sixteen slots allow the folder, seven path/mode pairs and an omitted count.
    for (i, (path, mode)) in affected.iter().enumerate().take(7) {
        if let Some(entry) = path_evidence(format!("entry_{}", i + 1), path) {
            evidence.push(entry);
            if let Some(mode) = mode {
                evidence.push(
                    Evidence::new(
                        format!("mode_{}", i + 1),
                        EvidenceValue::Code(format!("{mode:04o}")),
                    )
                    .expect("octal mode"),
                );
            }
        }
    }
    if affected.len() > 7 {
        evidence.push(count("more", (affected.len() - 7) as u64));
    }
    #[cfg(unix)]
    let summary = "Other accounts on this computer can read the Credential Vault's data folder or files. Run `chmod -R go-rwx` on the folder shown so only you can read them.";
    #[cfg(windows)]
    let summary =
        "Other accounts on this computer can open the Credential Vault's data folder or files.";
    Ok(Some(finding(
        "data.permissions",
        Severity::Warning,
        summary,
        evidence,
    )))
}

fn path_evidence(name: String, path: &Path) -> Option<Evidence> {
    Evidence::new(
        name,
        EvidenceValue::Path {
            category: PathCategory::Data,
            path: path.to_str()?.to_owned(),
        },
    )
    .ok()
}

fn non_private_mode(path: &Path, directory: bool) -> Result<Option<Option<u32>>, LocalError> {
    let Some(meta) = metadata(path)? else {
        return Ok(None);
    };
    if is_link(&meta) || (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o7777;
        Ok((mode & if directory { 0o077 } else { 0o044 } != 0).then_some(Some(mode)))
    }
    #[cfg(windows)]
    {
        Ok(cortexkit_lease::verify_private(path)
            .is_err()
            .then_some(None))
    }
}

fn shell_arg(arg: &str) -> String {
    if crate::health_summary::command_id(arg).is_some() {
        return arg.to_owned();
    }
    #[cfg(unix)]
    let escaped = arg.replace('\'', "'\\''");
    #[cfg(windows)]
    let escaped = arg.replace('\'', "''");
    format!("'{escaped}'")
}

fn inspect_store(
    path: &Path,
    mode: Mode,
    deadline: Instant,
    findings: &mut Vec<Finding>,
) -> Result<(), LocalError> {
    let open = || {
        let mut file = open_regular(path).map_err(|_| LocalError)?;
        let mut version = [0; 4];
        file.seek(SeekFrom::Start(60)).map_err(|_| LocalError)?;
        file.read_exact(&mut version).map_err(|_| LocalError)?;
        // SQLite's header version is not the vault's migration version. Keep
        // both available, but only the namespace's migration ledger decides compatibility.
        let _header_user_version = u32::from_be_bytes(version);
        let uri = immutable_uri(&sqlite_path(path)?)?;
        let vault = path.parent().ok_or(LocalError)?;
        if sidecar_exists(vault)? {
            return Ok(None);
        }
        let mut conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| LocalError)?;
        conn.busy_timeout(Duration::ZERO).map_err(|_| LocalError)?;
        conn.progress_handler(1_000, Some(move || Instant::now() >= deadline))
            .map_err(|_| LocalError)?;
        Ok(Some(conn))
    };

    let conn = match open() {
        Ok(Some(opened)) => opened,
        Ok(None) => {
            findings.push(store_in_use());
            return Ok(());
        }
        Err(_) if mode == Mode::Full => {
            findings.push(quick_check_failed());
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let metadata = inspect_tables(&conn, findings);
    if mode == Mode::Full {
        let ok = conn
            .query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
            .is_ok_and(|answer| answer == "ok");
        if Instant::now() >= deadline {
            return Err(LocalError);
        }
        if !ok {
            findings.push(quick_check_failed());
            return Ok(());
        }
    }
    metadata.map_err(|_| LocalError)
}

fn quick_check_failed() -> Finding {
    finding("store.corrupt", Severity::Error,
        "The Credential Vault's store failed its integrity check. Send a doctor report before changing anything, so no key is lost.", vec![])
}

fn store_in_use() -> Finding {
    finding(
        "store.in_use",
        Severity::Info,
        "The Credential Vault's store is in use, so this check skipped it. Run `ck health claustrum` to see its live state.",
        vec![],
    )
}

/// SQLite's Unix file layer refuses `SQLITE_OPEN_NOFOLLOW` when any folder on
/// the path is a symbolic link, not only the file itself. A data home can sit
/// behind one (macOS's temporary folders are under `/var`, a link to
/// `/private/var`). Resolve the folders above the store so the flag only refuses
/// a link at `store.db`, which `open_regular` has already refused.
#[cfg(unix)]
fn sqlite_path(path: &Path) -> Result<PathBuf, LocalError> {
    let folder = path.parent().ok_or(LocalError)?;
    let name = path.file_name().ok_or(LocalError)?;
    Ok(fs::canonicalize(folder).map_err(|_| LocalError)?.join(name))
}

/// Windows' SQLite file layer does not check the folders above the file.
#[cfg(windows)]
fn sqlite_path(path: &Path) -> Result<PathBuf, LocalError> {
    Ok(path.to_path_buf())
}

fn immutable_uri(path: &Path) -> Result<String, LocalError> {
    use std::fmt::Write;
    let mut uri = String::from("file:");
    #[cfg(unix)]
    let bytes = path.as_os_str().as_encoded_bytes();
    #[cfg(windows)]
    let path = path.to_str().ok_or(LocalError)?.replace('\\', "/");
    #[cfg(windows)]
    let path = match path.strip_prefix("//?/") {
        Some(verbatim) => match verbatim.strip_prefix("UNC/") {
            Some(unc) => format!("////{unc}"),
            None => verbatim.to_owned(),
        },
        None if path.starts_with("//") => format!("//{path}"),
        None => path,
    };
    #[cfg(windows)]
    let bytes = path.as_bytes();
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || b"/-_.~:".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("writing a String cannot fail");
        }
    }
    uri.push_str("?immutable=1");
    Ok(uri)
}

fn has_table(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )
}

fn inspect_tables(conn: &Connection, findings: &mut Vec<Finding>) -> rusqlite::Result<()> {
    let supported = credentials_core::store::newest_migration_version();
    if has_table(conn, "cortexkit_schema_version")? {
        let version: Option<i64> = conn.query_row(
            "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace = 'credentials'",
            [],
            |row| row.get(0),
        )?;
        if let Some(version) = version.filter(|&version| version > i64::from(supported)) {
            findings.push(finding("store.newer_than_program", Severity::Error,
                "The Credential Vault's store was upgraded by a newer build, so this build won't start on it. Run `ck upgrade` to install the newest release.",
                vec![count("store_version", version as u64), count("supported_version", u64::from(supported))]));
            // Newer migrations may have changed the tables queried below.
            return Ok(());
        }
    }
    if has_table(conn, "credentials")? {
        if let Some(evidence) = login_evidence(conn, "credentials", "state = 'needs_reauth'")? {
            findings.push(finding(
                "login.needs_reauth",
                Severity::Warning,
                "Some sign-ins need signing in again. Run the command shown for each.",
                evidence,
            ));
        }
        if let Some(evidence) = row_evidence(
            conn,
            "credentials",
            "state = 'corrupt'",
            "credential",
            |_| None,
        )? {
            findings.push(finding("store.corrupt_rows", Severity::Warning,
                "Some saved keys or sign-ins can't be read. Sign in again, or replace each key shown with `ck auth put --replace`.", evidence));
        }
    }
    if has_table(conn, "refresh_intent")? {
        if let Some(evidence) = login_evidence(conn, "refresh_intent", "1")? {
            findings.push(finding("refresh.intent_left", Severity::Warning,
                "A sign-in was being renewed when the vault stopped, so it will need signing in again. Run the command shown.", evidence));
        }
    }
    Ok(())
}

fn count(name: &str, value: u64) -> Evidence {
    Evidence::new(name, EvidenceValue::Count(value.min((1 << 53) - 1))).expect("bounded count")
}

fn login_evidence(
    conn: &Connection,
    table: &str,
    condition: &str,
) -> rusqlite::Result<Option<Vec<Evidence>>> {
    // Key records cannot sign in again.
    let condition = format!(
        "{condition} AND credential_id NOT GLOB 'signing:*' AND credential_id NOT GLOB 'kem:*'"
    );
    row_evidence(conn, table, &condition, "login", |id| {
        crate::health_summary::login_command(id, &shell_arg(id))
    })
}

fn row_evidence(
    conn: &Connection,
    table: &str,
    condition: &str,
    label: &str,
    command: impl Fn(&str) -> Option<String>,
) -> rusqlite::Result<Option<Vec<Evidence>>> {
    // Both table and condition are fixed SQL fragments. Select only credential
    // IDs, not refresh hashes, audit details or ciphertext.
    let mut stmt = conn.prepare(&format!(
        "SELECT CASE WHEN length(CAST(credential_id AS BLOB)) <= 256 THEN credential_id END \
         FROM {table} WHERE {condition} ORDER BY credential_id"
    ))?;
    let mut rows = stmt.query([])?;
    let mut evidence = Vec::new();
    let mut more = 0;
    while let Some(row) = rows.next()? {
        // Keep one of the sixteen evidence slots for the omitted count.
        if evidence.len() < 15 {
            let id: Option<String> = row.get(0)?;
            if let Some(id) = id.filter(|id| {
                !id.chars().any(char::is_control) && cortexkit_doctor::redact_secrets(id) == *id
            }) {
                let index = evidence.len() + 1;
                let action = command(&id).and_then(|cmd| {
                    Evidence::new(format!("command_{index}"), EvidenceValue::Ref(cmd)).ok()
                });
                // An absent or oversized command can still identify the row,
                // but an id on its own must not be presented as a Run action.
                let entry = action.or_else(|| {
                    Evidence::new(format!("{label}_{index}"), EvidenceValue::Ref(id)).ok()
                });
                if let Some(entry) = entry {
                    evidence.push(entry);
                    continue;
                }
            }
        }
        more += 1;
    }
    if more > 0 {
        evidence.push(count("more", more));
    }
    Ok((!evidence.is_empty()).then_some(evidence))
}
