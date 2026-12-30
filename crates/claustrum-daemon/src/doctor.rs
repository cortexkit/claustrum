//! On-disk diagnostics without a daemon or a writable store handle. The only question about
//! the master key is whether the vault could start with it.

use crate::causes::{code, fact, Code};
use cortexkit_doctor::module::{self, CheckError, FixOutcome, FixRefusal, PreflightError};
use cortexkit_doctor::store::{Store, READ_PRAGMAS};
use cortexkit_doctor::{
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, PathCategory, Severity,
};
use credentials_core::contract::MODULE_ID;
use credentials_core::resolver::{
    self, ClosedState, ClosedVault, Custody, CustodyState, KeyNameState, KeyNameUnsafe, KeySource,
    SourceObject, StartLook, StoreKeyState,
};
use rusqlite::{config::DbConfig, Connection, OpenFlags};
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io;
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
    let custody =
        resolver::read_custody_for_diagnostics(&vault, home, cortexkit_doctor::MAX_OUTPUT_BYTES);
    let key_name = key_name_finding(&custody);
    let wrong_key_source = matches!(
        custody.state(),
        CustodyState::Invalid {
            not_this_computer: true,
            ..
        }
    );
    let has_custody_finding = key_name.is_some() || wrong_key_source;
    let mut findings: Vec<_> = key_name.into_iter().collect();
    for dir in [&fleet, &vault] {
        if metadata(dir)?.is_none() {
            return Ok(findings);
        }
        // A person may keep the folder on another disk and leave a link here. The vault
        // follows it, and so does this check.
        if !fs::metadata(dir).is_ok_and(|meta| meta.is_dir()) {
            return Err(CheckError);
        }
    }

    if let Some(permissions) = permissions(&vault, deadline)? {
        findings.push(permissions);
    }
    let store = vault.join(STORE);
    let store_exists = metadata(&store)?.is_some();
    if !wrong_key_source
        && (store_exists || matches!(custody.key_name(), KeyNameState::Matching(_)))
        && !matches!(custody.source_object(), SourceObject::Absent)
        && !custody.source_is_readable()
    {
        findings.push(finding(
            "key_source.unreadable", code!("key_source_unreadable"), Severity::Error,
            "The Credential Vault can't read its record of where the master key is kept, so it won't start. Send a doctor report so it can be repaired.",
            vec![],
        )
        .with_commands(vec!["ck auth key status".into()])
        .expect("fixed command"));
    }
    // The daemon and ck auth take their writer lease beside store.db, where
    // Store looks by default. Keep the SQLite findings separate until the
    // library confirms that no writer used the store during the check. The
    // same guard applies to advice based on whether this store has been keyed.
    let key_state =
        match Store::new(store).read(|uri| inspect_store(uri, mode, deadline, wrong_key_source)) {
            Ok(Some(Ok((checked, state)))) => {
                findings.extend(checked);
                state
            }
            // A refused SQLite read must not hide a custody finding already known from disk.
            Ok(Some(Err(_))) if has_custody_finding => StoreKeyState::Unverified,
            Ok(Some(Err(error))) => return Err(error.into()),
            Ok(None)
                if wrong_key_source
                    && !store_exists
                    && cortexkit_lease::FileLeaseStore::new(&vault)
                        .any_held()
                        .is_ok_and(|held| !held) =>
            {
                StoreKeyState::NeverKeyed
            }
            Ok(None) => StoreKeyState::Unverified,
            Err(not_read) => {
                findings.push(not_read.finding());
                StoreKeyState::Unverified
            }
        };
    if wrong_key_source {
        findings.push(key_source_not_this_computer(key_state));
    }
    if custody.scope().is_none() && !matches!(custody.state(), CustodyState::Invalid { .. }) {
        findings.extend(closed_vault(&vault, custody, deadline));
    }
    Ok(findings)
}

fn key_name_finding(custody: &Custody) -> Option<Finding> {
    let selected_v2 =
        custody.scope().is_some() && matches!(custody.state(), CustodyState::Selected(_));
    match custody.key_name() {
        KeyNameState::None if selected_v2 && custody.is_ordinary() => {
            let step = if custody.machine_id_is_readable() {
                "Restart the vault."
            } else {
                "Restart the CortexKit service. If this finding stays, send a doctor report."
            };
            Some(finding(
                "key_name.not_current",
                code!("key_name_not_current"),
                Severity::Warning,
                format!(
                    "The protection of the Credential Vault key's name is not up to date. {step}"
                ),
                vec![],
            ))
        }
        KeyNameState::Unsafe(cause) => {
            let severity = if selected_v2 {
                Severity::Warning
            } else {
                Severity::Error
            };
            let finding = finding(
                "key_name.unreadable",
                code!("key_name_unreadable"),
                severity,
                format!("The Credential Vault can't check its key-name record: {cause}."),
                vec![],
            );
            Some(match cause {
                KeyNameUnsafe::NotOwnerOnly | KeyNameUnsafe::MachineIdAbsent => finding,
                _ => finding
                    .with_detail("Without the record, the vault may use the old key names.")
                    .expect("fixed detail"),
            })
        }
        KeyNameState::Matching(_) | KeyNameState::None => None,
    }
}

fn key_source_not_this_computer(state: StoreKeyState) -> Finding {
    let (step, command) = match state {
        StoreKeyState::Keyed => ("Run `ck auth recover` to repair it.", "ck auth recover"),
        StoreKeyState::NeverKeyed => (
            "Move `key-source` out of the vault folder and run `ck auth bootstrap`.",
            "ck auth bootstrap",
        ),
        StoreKeyState::Unverified => (
            "Run `ck auth key status` to see the next step. Do not remove the record.",
            "ck auth key status",
        ),
    };
    finding(
        "key_source.not_this_computer",
        code!("key_source_not_this_computer"),
        Severity::Error,
        format!("The Credential Vault's key record doesn't belong to this computer. {step}"),
        vec![],
    )
    .with_commands(vec![command.into()])
    .expect("fixed command")
}

/// What the health of a closed vault says as well. It is found for a stopped vault, too.
fn closed_vault(vault: &Path, custody: Custody, deadline: Instant) -> Option<Finding> {
    // A vault that holds its lease has its key, even if this session can't reach the store
    // where the key is, as over SSH.
    if resolver::store_in_use(vault) {
        return None;
    }
    // A key store that doesn't answer must not keep the other findings back.
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let looked = custody.look_before_start(None);
        let _ = tell.send(looked);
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
    let (cause, summary) = closed.advice(false);
    Some(finding(
        id,
        cause,
        Severity::Error,
        summary,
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

fn finding(
    id: &str,
    cause: Code,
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
    .with_causes(vec![fact(cause)])
    .expect("checked cause with no values")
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
        code!("store_not_private"),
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

fn inspect_store(
    uri: &str,
    mode: Mode,
    deadline: Instant,
    check_key_state: bool,
) -> Result<(Vec<Finding>, StoreKeyState), LocalError> {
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
        Err(_) if mode == Mode::Full => {
            return Ok((
                vec![quick_check_failed(code!("store_unreadable"))],
                StoreKeyState::Unverified,
            ));
        }
        Err(_) => return Err(LocalError),
    };
    let mut findings = Vec::new();
    let metadata = inspect_tables(&conn, &mut findings);
    if mode == Mode::Full {
        let result = conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0));
        if Instant::now() >= deadline {
            return Err(LocalError);
        }
        if result.as_deref() != Ok("ok") {
            // A read failure alone does not establish that any data is damaged.
            let cause = if result.is_err() {
                code!("store_unreadable")
            } else {
                code!("store_damaged")
            };
            findings.push(quick_check_failed(cause));
            return Ok((findings, StoreKeyState::Unverified));
        }
    }
    metadata.map_err(|_| LocalError)?;
    let key_state = if check_key_state {
        resolver::read_store_key_state(&conn).unwrap_or(StoreKeyState::Unverified)
    } else {
        StoreKeyState::Unverified
    };
    Ok((findings, key_state))
}

fn quick_check_failed(cause: Code) -> Finding {
    finding("store.corrupt", cause, Severity::Error,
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
            findings.push(finding("store.newer_than_program", code!("store_newer"), Severity::Error,
                "The Credential Vault's store was upgraded by a newer build, so this build won't start on it. Run `ck upgrade` to install the newest release.",
                vec![count("store_version", version as u64), count("supported_version", u64::from(supported))]));
            // Newer migrations may have changed the tables queried below.
            return Ok(());
        }
    }
    if has_table(conn, "credentials")? {
        if let Some(evidence) = row_evidence(conn, Rows::NeedsSignIn)? {
            findings.push(sign_in_finding(
                "login.needs_reauth",
                code!("needs_sign_in"),
                "Some sign-ins need signing in again. Run the command shown for each.",
                evidence,
            ));
        }
        if let Some(evidence) = row_evidence(conn, Rows::Corrupt)? {
            findings.push(finding("store.corrupt_rows", code!("saved_item_unreadable"), Severity::Warning,
                "Some saved keys or sign-ins can't be read. Sign in again, replace a signing key with `ck auth mint-signing-key --replace`, or replace an API key with `ck auth put --replace`.", evidence));
        }
    }
    if has_table(conn, "hub_login_homes")? && has_table(conn, "settings")? {
        let unread = credentials_core::store::unread_shared_logins_read_only(conn)?;
        if !unread.is_empty() {
            findings.push(finding("login.shared_unread", code!("shared_login_update_needed"), Severity::Warning,
                "This version of the vault can't read some logins that your other computers share. They are missing here, or what is shown of them is out of date. Run `ck upgrade`: the vault then reads them by itself.",
                login_names(unread)));
        }
    }
    if has_table(conn, "refresh_intent")? {
        if let Some(evidence) = row_evidence(conn, Rows::InterruptedRenewal)? {
            findings.push(sign_in_finding("refresh.intent_left", code!("renewal_interrupted"),
                "A sign-in was being renewed when the vault stopped, so it will need signing in again. Run the command shown.", evidence));
        }
    }
    Ok(())
}

/// A finding whose evidence has a command for each login, or only the id of a login whose id
/// doesn't tell which provider it is from.
fn sign_in_finding(id: &str, cause: Code, summary: &str, evidence: Vec<Evidence>) -> Finding {
    let without_command = evidence.iter().any(|e| e.name().starts_with("login_"));
    let found = finding(id, cause, Severity::Warning, summary, evidence);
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

enum Rows {
    NeedsSignIn,
    Corrupt,
    InterruptedRenewal,
}

fn row_evidence(conn: &Connection, kind: Rows) -> rusqlite::Result<Option<Vec<Evidence>>> {
    // Older stores may lack the adapter or the end date. A stored refusal still counts.
    let noted: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('credentials') \
           WHERE name = 'refresh_adapter')",
        [],
        |row| row.get(0),
    )?;
    let (table, condition, clock_only) = match kind {
        Rows::NeedsSignIn if noted && has_table(conn, "credential_token_ends")? => (
            "credentials",
            "state = 'needs_reauth' OR (state = 'active' AND EXISTS( \
               SELECT 1 FROM credential_token_ends AS token_end \
               WHERE token_end.credential_id = credentials.credential_id \
                 AND token_end.incarnation = credentials.incarnation \
                 AND token_end.record_version = credentials.record_version \
                 AND token_end.ends_at_ms <= ?1))",
            "state = 'active'",
        ),
        Rows::NeedsSignIn => ("credentials", "state = 'needs_reauth'", "0"),
        Rows::Corrupt => ("credentials", "state = 'corrupt'", "0"),
        Rows::InterruptedRenewal => ("refresh_intent", "1", "0"),
    };
    let (label, exclude_keys) = if matches!(kind, Rows::Corrupt) {
        ("credential", "")
    } else {
        (
            "login",
            "AND credential_id NOT GLOB 'signing:*' AND credential_id NOT GLOB 'kem:*'",
        )
    };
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
           {whose}, {clock_only} FROM {table} WHERE ({condition}) {exclude_keys} ORDER BY credential_id"
    ))?;
    let mut rows = if stmt.parameter_count() == 0 {
        stmt.query([])?
    } else {
        stmt.query([chrono::Utc::now().timestamp_millis()])?
    };
    let mut evidence = Vec::new();
    let mut more = 0;
    while let Some(row) = rows.next()? {
        // Check the adapter on the row, not in a second scan that could see another login.
        let whose: Option<String> = row.get(1)?;
        if row.get::<_, bool>(2)? && !credentials_core::health::over_at_its_end(whose.as_deref()) {
            continue;
        }
        // Keep one of the sixteen evidence slots for the omitted count.
        if evidence.len() < 15 {
            let id: Option<String> = row.get(0)?;
            if let Some(id) = id.filter(|id| printable_id(id)) {
                let index = evidence.len() + 1;
                let command = !matches!(kind, Rows::Corrupt)
                    && credentials_core::health::id_fits_the_record(&id, whose.as_deref());
                let action = command
                    .then(|| crate::health_summary::login_command(&id, &shell_arg(&id)))
                    .flatten()
                    .and_then(|cmd| {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_doctor_check_cannot_infer_key_state_when_the_store_cannot_open() {
        use credentials_core::test_support::TestTempDir;

        let dir = TestTempDir::new("ck-doctor-store-open");
        let store = dir.join("store.db");
        // A store can disappear after doctor checks it exists but before SQLite opens it.
        let (findings, state) = inspect_store(
            store.to_str().unwrap(),
            Mode::Full,
            Instant::now() + Duration::from_secs(30),
            true,
        )
        .unwrap_or_else(|_| panic!("a full check must report the failed open"));
        assert_eq!(findings.len(), 1);
        assert!(matches!(state, StoreKeyState::Unverified));
    }
}
