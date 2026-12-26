//! On-disk diagnostics without a daemon or a writable store handle. The only question about
//! the master key is whether the vault could start with it.

use cortexkit_doctor::module::{self, CheckError, FixOutcome, FixRefusal, PreflightError};
use cortexkit_doctor::store::{Store, READ_PRAGMAS};
use cortexkit_doctor::{
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, PathCategory, Severity,
};
use credentials_core::contract::MODULE_ID;
use credentials_core::resolver::{self, ClosedState, ClosedVault, KeySource, StartLook};
use rusqlite::{config::DbConfig, Connection, OpenFlags};
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const MANIFEST: &str = include_str!("../../credentials-module/doctor-manifest.json");
const KEY_SOURCE: &str = "key-source";
const STORE: &str = "store.db";
const RECOVERY: &str = "recovery";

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
    // progress callback bounds large scans without waiting for a writer.
    let deadline = Instant::now()
        + match mode {
            Mode::Quick => Duration::from_secs(9),
            Mode::Full => Duration::from_secs(29 * 60),
        };
    let fleet = home.join("cortexkit");
    let vault = fleet.join(MODULE_ID);
    for dir in [&fleet, &vault] {
        if metadata(dir)?.is_none() {
            return Ok(vec![]);
        }
        // A person may keep the folder on another disk and leave a link here. The vault
        // follows it, and so does this check.
        if !fs::metadata(dir).is_ok_and(|meta| meta.is_dir()) {
            return Err(CheckError);
        }
    }

    let mut findings = Vec::new();
    if let Some(permissions) = permissions(&vault, deadline)? {
        findings.push(permissions);
    }
    let store = vault.join(STORE);
    let key_source = vault.join(KEY_SOURCE);
    if metadata(&store)?.is_some()
        && metadata(&key_source)?.is_some()
        && !readable_key_source(&key_source)
    {
        findings.push(finding(
            "key_source.unreadable", Severity::Error,
            "The Credential Vault can't read its record of where the master key is kept, so it won't start. Send a doctor report so it can be repaired.",
            vec![],
        )
        .with_commands(vec!["ck auth key status".into()])
        .expect("fixed command"));
    }
    // The daemon and ck auth take their writer lease beside store.db, where
    // Store looks by default. Keep the SQLite findings separate until the
    // library confirms that no writer used the store during the check.
    match Store::new(store).read(|uri| inspect_store(uri, mode, deadline)) {
        Ok(Some(checked)) => findings.extend(checked?),
        Ok(None) => {}
        Err(not_read) => findings.push(not_read.finding()),
    }
    findings.extend(closed_vault(&vault, deadline));
    Ok(findings)
}

/// What the health of a closed vault says as well. It is found for a stopped vault, too.
fn closed_vault(vault: &Path, deadline: Instant) -> Option<Finding> {
    // A vault that holds its lease has its key, even if this session can't reach the store
    // where the key is, as over SSH.
    if resolver::store_in_use(vault) {
        return None;
    }
    // A key store that doesn't answer must not keep the other findings back.
    let (tell, told) = std::sync::mpsc::channel();
    let data_dir = vault.to_owned();
    std::thread::spawn(move || {
        let _ = tell.send(resolver::look_before_start(&data_dir, None));
    });
    let left = deadline.saturating_duration_since(Instant::now());
    let Ok(Ok(StartLook::Closed(closed, _))) = told.recv_timeout(left) else {
        return None;
    };
    closed_finding(&closed)
}

fn closed_finding(closed: &ClosedVault) -> Option<Finding> {
    let id = match closed.state {
        // The vault's health says how to enter the password.
        ClosedState::PasswordNeeded => return None,
        ClosedState::KeyMissing => "key.missing",
        ClosedState::KeyStoreUnavailable => "key.store_unavailable",
    };
    let evidence = match &closed.source {
        KeySource::OperatorPath { path } => path_evidence("key_file".into(), path),
        _ => None,
    };
    Some(finding(
        id,
        Severity::Error,
        closed.sentence_without_path(),
        evidence.into_iter().collect(),
    ))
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
    let leases = files_in(vault, deadline)?
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "lease"));
    // A backup often brings this folder back open to others. It holds the key's copy that the
    // recovery key opens.
    let recovery = vault.join(RECOVERY);
    let mut copies = Vec::new();
    if metadata(&recovery)?.is_some_and(|meta| meta.is_dir()) {
        if let Some(mode) = non_private_mode(&recovery, true)? {
            affected.push((recovery.clone(), mode));
        }
        copies = files_in(&recovery, deadline)?;
    }
    for path in leases.chain(copies) {
        if let Some(mode) = non_private_mode(&path, false)? {
            affected.push((path, mode));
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
    let summary = "Other accounts on this computer can open the Credential Vault's data folder or files. In the Properties of what is shown, under Security and Advanced, turn off inheritance and keep only your access.";
    Ok(Some(finding(
        "data.permissions",
        Severity::Warning,
        summary,
        evidence,
    )))
}

fn files_in(folder: &Path, deadline: Instant) -> Result<Vec<PathBuf>, LocalError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(folder).map_err(|_| LocalError)? {
        if Instant::now() >= deadline {
            return Err(LocalError);
        }
        paths.push(entry.map_err(|_| LocalError)?.path());
    }
    Ok(paths)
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
    // A link's own mode says nothing. Only the vault's folder itself may be one.
    let meta = if is_link(&meta) && directory {
        fs::metadata(path).map_err(|_| LocalError)?
    } else {
        meta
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

fn inspect_store(uri: &str, mode: Mode, deadline: Instant) -> Result<Vec<Finding>, LocalError> {
    let open = || {
        let mut conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        conn.execute_batch(READ_PRAGMAS)?;
        conn.progress_handler(1_000, Some(move || Instant::now() >= deadline))?;
        Ok::<_, rusqlite::Error>(conn)
    };

    let conn = match open() {
        Ok(opened) => opened,
        Err(_) if mode == Mode::Full => return Ok(vec![quick_check_failed()]),
        Err(_) => return Err(LocalError),
    };
    let mut findings = Vec::new();
    let metadata = inspect_tables(&conn, &mut findings);
    if mode == Mode::Full {
        let ok = conn
            .query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
            .is_ok_and(|answer| answer == "ok");
        if Instant::now() >= deadline {
            return Err(LocalError);
        }
        if !ok {
            findings.push(quick_check_failed());
            return Ok(findings);
        }
    }
    metadata.map_err(|_| LocalError)?;
    Ok(findings)
}

fn quick_check_failed() -> Finding {
    finding("store.corrupt", Severity::Error,
        "The Credential Vault's store failed its integrity check. Send a doctor report before changing anything, so no key is lost.", vec![])
        .with_detail("Stop the vault before you put back a good copy from a backup of your disk. If this computer no longer has the master key for that copy, use your recovery key with ck auth recover after restoring it. A recovery key restores access to a backup; it does not repair damaged data.")
        .expect("fixed detail")
        .with_commands(vec!["ck module stop claustrum".into()])
        .expect("fixed commands")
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
        let needs_sign_in = needs_sign_in_condition(conn)?;
        if let Some(evidence) = login_evidence(conn, "credentials", &needs_sign_in)? {
            findings.push(sign_in_finding(
                "login.needs_reauth",
                "Some sign-ins need signing in again. Run the command shown for each.",
                evidence,
            ));
        }
        if let Some(evidence) = row_evidence(
            conn,
            "credentials",
            "state = 'corrupt'",
            "credential",
            |_, _| None,
        )? {
            findings.push(finding("store.corrupt_rows", Severity::Warning,
                "Some saved keys or sign-ins can't be read. Sign in again, replace a signing key with `ck auth mint-signing-key --replace`, or replace an API key with `ck auth put --replace`.", evidence));
        }
    }
    if has_table(conn, "hub_login_homes")? && has_table(conn, "settings")? {
        let unread = credentials_core::store::unread_shared_logins_read_only(conn)?;
        if !unread.is_empty() {
            findings.push(finding("login.shared_unread", Severity::Warning,
                "This version of the vault can't read some logins that your other computers share. They are missing here, or what is shown of them is out of date. Run `ck upgrade`: the vault then reads them by itself.",
                login_names(unread)));
        }
    }
    if has_table(conn, "refresh_intent")? {
        if let Some(evidence) = login_evidence(conn, "refresh_intent", "1")? {
            findings.push(sign_in_finding("refresh.intent_left",
                "A sign-in was being renewed when the vault stopped. The vault tries again at its next start. If ck auth status asks for a new sign-in after that, run the command shown.", evidence));
        }
    }
    Ok(())
}

/// Logins that a read refuses until the person signs in again: the provider refused them, or
/// they are over at their known end. Nothing is stored for the second kind, because the clock
/// may be wrong.
fn needs_sign_in_condition(conn: &Connection) -> rusqlite::Result<String> {
    let noted: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('credentials') \
           WHERE name = 'refresh_adapter')",
        [],
        |row| row.get(0),
    )?;
    let refused = "state = 'needs_reauth'";
    if !noted || !has_table(conn, "credential_token_ends")? {
        return Ok(refused.to_owned());
    }
    let mut over = Vec::new();
    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut stmt = conn.prepare(
        "SELECT DISTINCT refresh_adapter FROM credentials WHERE refresh_adapter IS NOT NULL",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let adapter: String = row.get(0)?;
        if credentials_core::health::over_at_its_end(Some(&adapter)) {
            over.push(format!("'{}'", adapter.replace('\'', "''")));
        }
    }
    Ok(format!(
        "({refused} OR (state = 'active' AND refresh_adapter IN ({}) AND EXISTS( \
           SELECT 1 FROM credential_token_ends AS token_end \
           WHERE token_end.credential_id = credentials.credential_id \
             AND token_end.incarnation = credentials.incarnation \
             AND token_end.record_version = credentials.record_version \
             AND token_end.ends_at_ms <= {now_ms})))",
        over.join(", ")
    ))
}

/// A finding whose evidence has a command for each login, or only the id of a login whose id
/// doesn't tell which provider it is from.
fn sign_in_finding(id: &str, summary: &str, evidence: Vec<Evidence>) -> Finding {
    let without_command = evidence.iter().any(|e| e.name().starts_with("login_"));
    let found = finding(id, Severity::Warning, summary, evidence);
    if without_command {
        found
            .with_detail(
                "Where no command is shown, run ck auth usable. It says how to sign in again.",
            )
            .expect("fixed detail")
    } else {
        found
    }
}

fn count(name: &str, value: u64) -> Evidence {
    Evidence::new(name, EvidenceValue::Count(value.min((1 << 53) - 1))).expect("bounded count")
}

/// The ids of `logins` as evidence, without those that must not be printed.
fn login_names(logins: Vec<String>) -> Vec<Evidence> {
    let total = logins.len();
    // Keep one of the sixteen evidence slots for the omitted count.
    let mut evidence: Vec<_> = logins
        .into_iter()
        .filter(|id| id.len() <= 256 && printable_id(id))
        .take(15)
        .enumerate()
        .filter_map(|(index, id)| {
            Evidence::new(format!("login_{}", index + 1), EvidenceValue::Ref(id)).ok()
        })
        .collect();
    let more = total - evidence.len();
    if more > 0 {
        evidence.push(count("more", more as u64));
    }
    evidence
}

fn printable_id(id: &str) -> bool {
    !id.chars().any(char::is_control) && cortexkit_doctor::redact_secrets(id) == id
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
    row_evidence(conn, table, &condition, "login", |id, whose| {
        credentials_core::health::id_fits_the_record(id, whose)
            .then(|| crate::health_summary::login_command(id, &shell_arg(id)))
            .flatten()
    })
}

fn row_evidence(
    conn: &Connection,
    table: &str,
    condition: &str,
    label: &str,
    command: impl Fn(&str, Option<&str>) -> Option<String>,
) -> rusqlite::Result<Option<Vec<Evidence>>> {
    // Both table and condition are fixed SQL fragments. Select only credential
    // IDs and whose login each is, not refresh hashes, audit details or ciphertext.
    // A store that a vault hasn't upgraded yet doesn't say whose login it is.
    let noted: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('credentials') \
           WHERE name = 'refresh_adapter')",
        [],
        |row| row.get(0),
    )?;
    let whose = if noted {
        format!(
            "(SELECT login.refresh_adapter FROM credentials AS login \
               WHERE login.credential_id = {table}.credential_id)"
        )
    } else {
        "NULL".to_owned()
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT CASE WHEN length(CAST(credential_id AS BLOB)) <= 256 THEN credential_id END, \
           {whose} FROM {table} WHERE {condition} ORDER BY credential_id"
    ))?;
    let mut rows = stmt.query([])?;
    let mut evidence = Vec::new();
    let mut more = 0;
    while let Some(row) = rows.next()? {
        // Keep one of the sixteen evidence slots for the omitted count.
        if evidence.len() < 15 {
            let (id, whose): (Option<String>, Option<String>) = (row.get(0)?, row.get(1)?);
            if let Some(id) = id.filter(|id| printable_id(id)) {
                let index = evidence.len() + 1;
                let action = command(&id, whose.as_deref()).and_then(|cmd| {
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
