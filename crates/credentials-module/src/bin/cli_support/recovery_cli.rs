//! Offline recovery-key commands and their shared preflight.

use super::{
    descriptor_for, resolve_data_dir, resolver, store_path_in, CliError, EncryptedStore, FlagSpec,
    MasterKeyError, ParsedOptions, ResolverConfig, StoreError,
};
use cortexkit_store::{acquire_store_lease, open_sqlite};
use credentials_core::{recovery, secret::Secret, usable::open_store_read_only};
use recovery::{ExportFile, RecoveryChange, RecoveryChangeActor, RecoveryKey, RecoveryRowError};
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

pub(super) const UNFINISHED_REPAIR: &str = "a recovery key change is unfinished: run \
    ck auth recovery-key create --replace --discard-pending";

/// Stable CLI statuses, independent of the order in which commands use them.
#[allow(
    dead_code,
    reason = "the table includes refusals for export, import and recover"
)]
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(super) enum RecoveryRefusal {
    NeedsTerminal = 10,
    RecoveryKeyExists = 11,
    NoRecoveryKey = 12,
    RecoveryInputInvalid = 13,
    RecoveryFileInvalid = 14,
    RecoveryKeyMismatch = 15,
    RecoveryWrapMissing = 16,
    RecoveryWrapStale = 17,
    RecoveryStoreUnreadable = 18,
    RecoveryKeyUnreadable = 19,
    KeyStoreOccupied = 20,
    KeyStoreUnavailable = 21,
    ExportDestinationExists = 22,
    ExportDestinationInVault = 23,
    ExportDestinationInvalid = 24,
    PasswordRejected = 25,
    RecoveryChangeUnfinished = 26,
    ExportWriteFailed = 27,
    RecoveryWrapUnreadable = 28,
}

impl RecoveryRefusal {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::NeedsTerminal => "needs_terminal",
            Self::RecoveryKeyExists => "recovery_key_exists",
            Self::NoRecoveryKey => "no_recovery_key",
            Self::RecoveryInputInvalid => "recovery_input_invalid",
            Self::RecoveryFileInvalid => "recovery_file_invalid",
            Self::RecoveryKeyMismatch => "recovery_key_mismatch",
            Self::RecoveryWrapMissing => "recovery_wrap_missing",
            Self::RecoveryWrapStale => "recovery_wrap_stale",
            Self::RecoveryStoreUnreadable => "recovery_store_unreadable",
            Self::RecoveryKeyUnreadable => "recovery_key_unreadable",
            Self::KeyStoreOccupied => "key_store_occupied",
            Self::KeyStoreUnavailable => "key_store_unavailable",
            Self::ExportDestinationExists => "export_destination_exists",
            Self::ExportDestinationInVault => "export_destination_in_vault",
            Self::ExportDestinationInvalid => "export_destination_invalid",
            Self::PasswordRejected => "password_rejected",
            Self::RecoveryChangeUnfinished => "recovery_change_unfinished",
            Self::ExportWriteFailed => "export_write_failed",
            Self::RecoveryWrapUnreadable => "recovery_wrap_unreadable",
        }
    }
}

impl From<RecoveryRefusal> for CliError {
    fn from(code: RecoveryRefusal) -> Self {
        Self::Recovery {
            code,
            detail: match code {
                RecoveryRefusal::RecoveryChangeUnfinished => Some(UNFINISHED_REPAIR),
                _ => None,
            },
        }
    }
}

pub(super) fn flag_spec(subcommand: &str) -> FlagSpec {
    match subcommand {
        "create" => (&[], &["--replace", "--discard-pending"]),
        "import" => (&["--expect-id", "--recovery-file"], &["--replace"]),
        _ => (&[], &[]),
    }
}

pub(super) fn guard_args(args: &[String], options: &ParsedOptions) -> Result<(), CliError> {
    match args.first().map(String::as_str) {
        Some("create")
            if options.has_flag("--discard-pending") && !options.has_flag("--replace") =>
        {
            Err(CliError::Usage(
                "--discard-pending requires --replace".into(),
            ))
        }
        Some("create" | "import") => Ok(()),
        _ => Err(CliError::Usage(
            "a recovery-key subcommand is required; see `ck auth recovery-key --help`".into(),
        )),
    }
}

pub(super) fn cmd_recovery_key(
    args: &[String],
    globals: &ParsedOptions,
    options: &ParsedOptions,
) -> Result<(), CliError> {
    match args.first().map(String::as_str) {
        Some("create") => cmd_create(globals, options),
        Some("import") => cmd_import(globals, options),
        _ => unreachable!("recovery-key arguments were validated by the parser"),
    }
}

pub(super) fn help_text(verb: &str) -> &'static str {
    match verb {
        "recovery-key create" => {
            "ck auth recovery-key create [flags]\n\n\
            \x20 --replace          replace the kept recovery key\n\
            \x20 --discard-pending  repair an unfinished change (requires --replace)\n\n\
            NOTES\n\
            Stop the vault module before running this command. A vault and a terminal\n\
            on stdout are required. The terminal shows the 24 words once.\n\
            Previous words still open vault backups taken before replacement."
        }
        "recovery-key import" => {
            "ck auth recovery-key import --expect-id <32 hex> [flags]\n\n\
            \x20 --expect-id <32 hex>   key id from ck auth status on the first vault\n\
            \x20 --recovery-file <file> use a password-protected file instead of words\n\
            \x20 --replace              allow replacing the kept recovery key\n\n\
            NOTES\n\
            Stop the vault module before running this command. A vault and a terminal\n\
            on stdin are required. Words or the file password are entered without echo.\n\n\
            On Windows, keep stderr on the console if you redirect stdout."
        }
        _ => {
            "ck auth recovery-key <subcommand>\n\n\
            SUBCOMMANDS\n\
            \x20 create   create or replace a recovery key\n\
            \x20 import   use the recovery key from another vault"
        }
    }
}

/// Check that the store exists for create, export, import and recover. Call after
/// path containment but before taking a lease or selecting a key source.
/// This check never opens SQLite.
pub(super) fn require_existing_store(data_dir: &Path) -> Result<(), CliError> {
    if !store_path_in(data_dir).is_file() {
        return Err(RecoveryRefusal::RecoveryStoreUnreadable.into());
    }
    Ok(())
}

pub(super) fn check_key_path(data_dir: &Path, path: &Path) -> Result<(), CliError> {
    if path.as_os_str().is_empty() {
        return Err(CliError::MasterKey(MasterKeyError::KeyPathInvalid(
            "key path must not be empty".into(),
        )));
    }
    let path = std::path::absolute(path)
        .map_err(|error| CliError::MasterKey(MasterKeyError::Io(error)))?;
    resolver::ensure_outside_data_dir(&path, data_dir).map_err(CliError::MasterKey)
}

/// Take the lease and open the keyed store for create, import and export. Recover
/// instead needs a lease without a write-open, since it has no master key yet.
pub(super) fn open_offline(
    data_dir: &Path,
    key_path: Option<&Path>,
) -> Result<EncryptedStore, CliError> {
    require_existing_store(data_dir)?;
    let descriptor = descriptor_for(data_dir);
    // The writer auto-claims ownerless files. Probe the owner read-only first so
    // an unrelated SQLite file is never claimed. Still take the lease before
    // reporting the probe failure, so an active writer takes precedence.
    let owned = open_store_read_only(&store_path_in(data_dir)).is_ok_and(|conn| {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM cortexkit_owner WHERE id = 1 \
             AND module_id = ?1 AND storage_namespace = ?2)",
            [&descriptor.module_id, &descriptor.storage_namespace],
            |row| row.get::<_, bool>(0),
        )
        .unwrap_or(false)
    });
    if !owned {
        let _lease = acquire_store_lease(&descriptor).map_err(offline_open_error)?;
        return Err(RecoveryRefusal::RecoveryStoreUnreadable.into());
    }
    // Closing the shared SQLite writer may checkpoint the existing write-ahead
    // log, moving committed pages without changing their logical contents.
    let sqlite = open_sqlite(&descriptor).map_err(offline_open_error)?;
    let db_key =
        EncryptedStore::recovery_store_key_id(&sqlite).map_err(|_| CliError::Recovery {
            code: RecoveryRefusal::RecoveryStoreUnreadable,
            detail: Some(
                "if the store needs migration, start the vault once, then stop it and retry",
            ),
        })?;
    let source = resolver::key_source(data_dir, key_path)
        .map_err(|_| RecoveryRefusal::RecoveryStoreUnreadable)?;
    let config = ResolverConfig {
        data_dir: data_dir.into(),
        source,
    };
    let key = resolver::resolve_for_db_read_only(&config, db_key).map_err(CliError::MasterKey)?;
    let store = EncryptedStore::open_for_recovery(sqlite, key)
        .map_err(|_| RecoveryRefusal::RecoveryStoreUnreadable)?;
    heal(data_dir, &store);
    Ok(store)
}

fn offline_open_error(error: StoreError) -> CliError {
    match error {
        StoreError::Lease(_) => CliError::DaemonRunning {
            route_path_exists: false,
        },
        _ => RecoveryRefusal::RecoveryStoreUnreadable.into(),
    }
}

pub(super) fn heal(data_dir: &Path, store: &EncryptedStore) {
    if let Err(error) = store.heal_recovery(data_dir, RecoveryChangeActor::OfflineCli) {
        eprintln!("{error}");
    }
}

fn open_change_store(globals: &ParsedOptions) -> Result<(PathBuf, EncryptedStore), CliError> {
    let (data_dir, _) = resolve_data_dir(globals);
    let key_path = globals.optional("--key-path").map(PathBuf::from);
    let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
    for path in key_path.iter().chain(env_path.iter()) {
        check_key_path(&data_dir, path)?;
    }
    let store = open_offline(&data_dir, key_path.as_deref())?;
    Ok((data_dir, store))
}

fn cmd_create(globals: &ParsedOptions, options: &ParsedOptions) -> Result<(), CliError> {
    let (data_dir, store) = open_change_store(globals)?;
    let replace = options.has_flag("--replace");
    let change = preflight_change(&data_dir, replace, options.has_flag("--discard-pending"))?;

    let stdout = io::stdout();
    if !stdout.is_terminal() {
        return Err(RecoveryRefusal::NeedsTerminal.into());
    }
    complete_create(
        &data_dir,
        &store,
        change,
        replace,
        &mut stdout.lock(),
        &mut io::stderr().lock(),
    )
}

fn cmd_import(globals: &ParsedOptions, options: &ParsedOptions) -> Result<(), CliError> {
    let expected_id = options.required("--expect-id")?;
    if expected_id.len() != 32 || !expected_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CliError::Usage(
            "--expect-id must be 32 hex characters".into(),
        ));
    }

    let (data_dir, store) = open_change_store(globals)?;
    let replace = options.has_flag("--replace");
    let change = preflight_change(&data_dir, replace, false)?;
    let file = options
        .optional("--recovery-file")
        .map(|path| recovery::read_export_file(Path::new(&path)))
        .transpose()
        .map_err(|_| RecoveryRefusal::RecoveryFileInvalid)?;

    let key = prompt_recovery_input(file)?;
    let id = recovery::recovery_key_id(&key);
    if !id.eq_ignore_ascii_case(&expected_id) {
        return Err(RecoveryRefusal::RecoveryKeyMismatch.into());
    }

    if change.confirmed {
        match store.confirmed_recovery_key_matches(&key) {
            Ok(true) => return write_import_receipt("unchanged", &id),
            Ok(false) | Err(RecoveryRowError::Unreadable) => (),
            Err(_) => return Err(RecoveryRefusal::RecoveryStoreUnreadable.into()),
        }
    }

    stage_change(&store, RecoveryChange::Imported, &key)?;
    publish_change(&data_dir, &store, &key)?;
    if replace {
        finish_replacement(&data_dir, &store, &mut io::stderr().lock())?;
    }
    write_import_receipt("imported", &id)
}

fn write_import_receipt(outcome: &str, id: &str) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{outcome} {id}")
        .and_then(|()| stdout.flush())
        .map_err(output_failed)
}

fn prompt_recovery_input(file: Option<ExportFile>) -> Result<RecoveryKey, CliError> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(RecoveryRefusal::NeedsTerminal.into());
    }
    let invalid = |_| RecoveryRefusal::RecoveryInputInvalid;
    #[cfg(unix)]
    let _hidden = super::browser_login::HiddenPaste::begin().map_err(invalid)?;
    #[cfg(not(unix))]
    let term = {
        let err = console::Term::stderr();
        let out = console::Term::stdout();
        if err.is_term() {
            err
        } else if out.is_term() {
            out
        } else {
            return Err(RecoveryRefusal::NeedsTerminal.into());
        }
    };

    let read_line = |prompt: &str, line: &mut String| -> io::Result<usize> {
        let mut stderr = io::stderr().lock();
        write!(stderr, "{prompt}: ")?;
        stderr.flush()?;
        #[cfg(unix)]
        let bytes = io::BufRead::read_line(&mut stdin.lock(), line)?;
        #[cfg(not(unix))]
        let bytes = {
            *line = term.read_secure_line()?;
            // The console reader strips the line ending; an empty line is not EOF.
            line.len() + 1
        };
        writeln!(stderr)?;
        Ok(bytes)
    };

    let input = match file {
        Some(file) => {
            let mut password = Secret::new(String::new()).into_inner();
            if read_line("Recovery file password (hidden)", &mut password).map_err(invalid)? == 0 {
                return Err(RecoveryRefusal::RecoveryInputInvalid.into());
            }
            if password.ends_with('\n') {
                password.pop();
                if password.ends_with('\r') {
                    password.pop();
                }
            }
            file.open(&Secret::new(std::mem::take(&mut *password)))
        }
        None => recovery::read_words(|line| read_line("Recovery words (hidden)", line)),
    };
    input.map_err(|_| RecoveryRefusal::RecoveryInputInvalid.into())
}

struct ChangePreflight {
    confirmed: bool,
    repair_pending: bool,
}

fn preflight_change(
    data_dir: &Path,
    replace: bool,
    discard: bool,
) -> Result<ChangePreflight, CliError> {
    let conn = open_store_read_only(&store_path_in(data_dir))
        .map_err(|_| RecoveryRefusal::RecoveryStoreUnreadable)?;
    let pending = recovery::has_pending_recovery_key(&conn)
        .map_err(|_| RecoveryRefusal::RecoveryStoreUnreadable)?;
    if pending && !discard {
        return Err(RecoveryRefusal::RecoveryChangeUnfinished.into());
    }
    // Existence suffices to refuse a change without --replace, even for a damaged row.
    let confirmed =
        recovery::has_recovery_key(&conn).map_err(|_| RecoveryRefusal::RecoveryStoreUnreadable)?;
    if confirmed && !replace {
        return Err(RecoveryRefusal::RecoveryKeyExists.into());
    }
    Ok(ChangePreflight {
        confirmed,
        repair_pending: pending,
    })
}

fn complete_create(
    data_dir: &Path,
    store: &EncryptedStore,
    change: ChangePreflight,
    replace: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    if change.repair_pending {
        store
            .repair_pending_recovery_change(data_dir)
            .map_err(|_| {
                CliError::Io("could not repair the unfinished recovery key change".into())
            })?;
    }
    let key = recovery::generate_recovery_key()
        .map_err(|_| CliError::Io("could not generate a recovery key".into()))?;
    let id = recovery::recovery_key_id(&key);
    let op = if change.confirmed {
        RecoveryChange::Replaced
    } else {
        RecoveryChange::Created
    };
    stage_change(store, op, &key)?;

    // Flush the only copy of the words shown to the operator before publishing the wrap.
    writeln!(
        stderr,
        "If done does not appear, keep these words only if ck auth status shows\n\
                      their id after the vault next opens."
    )
    .map_err(output_failed)?;
    {
        let words = recovery::encode_words(&key);
        writeln!(stdout, "{}", words.expose()).map_err(output_failed)?;
    }
    writeln!(stdout, "recovery key id {id}").map_err(output_failed)?;
    stdout.flush().map_err(output_failed)?;

    publish_change(data_dir, store, &key)?;
    if replace {
        finish_replacement(data_dir, store, stderr)?;
    }
    writeln!(stdout, "done {id}")
        .and_then(|()| stdout.flush())
        .map_err(output_failed)
}

fn stage_change(
    store: &EncryptedStore,
    op: RecoveryChange,
    key: &RecoveryKey,
) -> Result<(), CliError> {
    store
        .stage_recovery_key(op, key)
        .map_err(|_| CliError::Io("could not stage the recovery key change".into()))
}

fn publish_change(
    data_dir: &Path,
    store: &EncryptedStore,
    key: &RecoveryKey,
) -> Result<(), CliError> {
    store
        .publish_recovery_wrap(data_dir, key)
        .map_err(|_| CliError::Io("could not publish the master key wrap".into()))?;
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .map_err(|_| CliError::Io("could not confirm the recovery key change".into()))
}

fn finish_replacement(
    data_dir: &Path,
    store: &EncryptedStore,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    if recovery::prune_other_wraps(data_dir, store.key_id()).is_err() {
        writeln!(
            stderr,
            "warning: could not remove all obsolete wraps from recovery/"
        )
        .map_err(output_failed)?;
    }
    writeln!(
        stderr,
        "Previous words and exported files still open backups taken before\n\
                       replacement. A restore using those older wraps can bring them back.\n\
                       An older Engram copy still uses the previous key until resealed."
    )
    .map_err(output_failed)
}

fn output_failed(_: io::Error) -> CliError {
    CliError::Io("could not write recovery key output".into())
}

#[cfg(test)]
mod tests {
    use super::{CliError, MasterKeyError, RecoveryRefusal::*};
    use std::process::ExitCode;

    #[test]
    fn recovery_refusal_table_has_fixed_distinct_codes_and_statuses() {
        let prior_codes = [
            (CliError::Usage(String::new()), 1),
            (
                CliError::DaemonRunning {
                    route_path_exists: false,
                },
                3,
            ),
            (CliError::MasterKey(MasterKeyError::NotBootstrapped), 4),
            (CliError::RouteIndeterminate(String::new()), 5),
            (CliError::NothingRevoked(String::new()), 6),
        ];
        let mut statuses = std::collections::BTreeSet::from([0]);
        let mut codes = std::collections::BTreeSet::new();
        for (error, exit) in prior_codes {
            assert!(statuses.insert(exit));
            assert_eq!(error.exit_code(), ExitCode::from(exit));
        }
        for (refusal, code, exit) in [
            (NeedsTerminal, "needs_terminal", 10),
            (RecoveryKeyExists, "recovery_key_exists", 11),
            (NoRecoveryKey, "no_recovery_key", 12),
            (RecoveryInputInvalid, "recovery_input_invalid", 13),
            (RecoveryFileInvalid, "recovery_file_invalid", 14),
            (RecoveryKeyMismatch, "recovery_key_mismatch", 15),
            (RecoveryWrapMissing, "recovery_wrap_missing", 16),
            (RecoveryWrapStale, "recovery_wrap_stale", 17),
            (RecoveryStoreUnreadable, "recovery_store_unreadable", 18),
            (RecoveryKeyUnreadable, "recovery_key_unreadable", 19),
            (KeyStoreOccupied, "key_store_occupied", 20),
            (KeyStoreUnavailable, "key_store_unavailable", 21),
            (ExportDestinationExists, "export_destination_exists", 22),
            (ExportDestinationInVault, "export_destination_in_vault", 23),
            (ExportDestinationInvalid, "export_destination_invalid", 24),
            (PasswordRejected, "password_rejected", 25),
            (RecoveryChangeUnfinished, "recovery_change_unfinished", 26),
            (ExportWriteFailed, "export_write_failed", 27),
            (RecoveryWrapUnreadable, "recovery_wrap_unreadable", 28),
        ] {
            assert!(statuses.insert(refusal as u8));
            assert!(codes.insert(refusal.name()));
            let error = CliError::from(refusal);
            assert_eq!(error.exit_code(), ExitCode::from(exit));
            assert_eq!(
                error.to_string().lines().next().unwrap(),
                format!("refused: {code}")
            );
        }
    }
}
