//! Recovery-key commands: offline custody and authenticated operations on a running vault.

#[path = "recovery_online.rs"]
mod online;

use super::{
    admin_client::{self, RouteCommit},
    cli_support::make_room::{self, Place, Room},
    descriptor_for, resolve_data_dir, resolve_subc_connection, resolver, store_path_in,
    tokio_block_on, CliError, EncryptedStore, FlagSpec, MasterKeyError, ParsedOptions,
    ResolverConfig, StoreError,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::{acquire_store_lease, open_sqlite};
use credentials_core::{
    admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2},
    recovery::{
        self,
        recover::{
            AuthenticatedRecovery, CopiedAccess, PreflightError, RecoveryPreflight,
            WrongRecoveryKey,
        },
    },
    resolver::{Custody, RecoveryCustody, RecoveryCustodyError, VaultPassword},
    secret::Secret,
    usable::open_store_read_only,
};
use recovery::{
    ExportFile, PasskeyFile, RecoveryAudit, RecoveryChange, RecoveryChangeActor, RecoveryFileKind,
    RecoveryKey, RecoveryRowError, WrapRead, PASSKEY_FILE_READ_CAP_BYTES, PASSKEY_FILE_TAG,
};
use std::{
    fs::{self, File},
    future::Future,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) const UNFINISHED_REPAIR: &str = "a recovery key change is unfinished: run \
    ck auth recovery-key create --replace --discard-pending";
const MIN_EXPORT_PASSWORD_SCALARS: usize = 12;
const MAX_EXPORT_PASSWORD_BYTES: usize = 1_024;
const MAX_RECOVERY_STDIN_BYTES: usize = 4096;
const PHONE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const PHONE_FALLBACK: &str =
    "Make a password file instead: ck auth recovery-key export --to <file>";
const PHONE_APPROVAL: &str =
    "Approve on your phone: Make a recovery passkey file for this computer";
const VAULT_NOT_RUNNING: &str = "refused: vault_not_running: the vault module must be running; start it and run the command again";
/// Shown after every replacement. Backup and Restore looks for a new recovery key when it
/// starts and once a day, so its copy opens only with the old one until then. After that its
/// one copy, which holds the keys of every backup, is locked with the new key.
const OLD_WORDS_NOTE: &str =
    "If you use the cloud backup, keep the old words for one more day: it\n\
     opens with them until it has taken the new key. Then the new words open\n\
     all of its backups, the older ones too.\n\
     A copy of the vault that you made yourself before this change still\n\
     opens with the old words.";
const LOST_VAULT: &str = "Lost the vault while waiting; the phone may still save the file";

/// Stable CLI statuses, independent of the order in which commands use them.
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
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
    PasskeySecretRequired = 29,
    PasskeySecretUnexpected = 30,
    BackupVaultExists = 32,
    BackupEngramUnavailable = 33,
    BackupAccountFileInvalid = 34,
    BackupDeclined = 35,
    BackupOutcomeUnknown = 36,
    BackupComputerAmbiguous = 37,
    BackupVaultNotFound = 38,
    BackupRestoreFailed = 39,
    RecoveryBusy = 42,
    RequestUnknown = 43,
    FileLimitReached = 44,
    RecoveryOutcomeUnknown = 45,
    DiscardPendingNeedsStoppedVault = 46,
    VaultTooOld = 47,
    RecoveryKeyChanged = 48,
}

impl RecoveryRefusal {
    pub(super) fn with_detail(self, detail: impl Into<std::borrow::Cow<'static, str>>) -> CliError {
        CliError::Recovery {
            code: self,
            detail: Some(detail.into()),
        }
    }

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
            Self::PasskeySecretRequired => "passkey_secret_required",
            Self::PasskeySecretUnexpected => "passkey_secret_unexpected",
            Self::BackupVaultExists => "backup_vault_exists",
            Self::BackupEngramUnavailable => "backup_engram_unavailable",
            Self::BackupAccountFileInvalid => "backup_account_file_invalid",
            Self::BackupDeclined => "backup_declined",
            Self::BackupOutcomeUnknown => "backup_outcome_unknown",
            Self::BackupComputerAmbiguous => "backup_computer_ambiguous",
            Self::BackupVaultNotFound => "backup_vault_not_found",
            Self::BackupRestoreFailed => "backup_restore_failed",
            Self::RecoveryBusy => "recovery_busy",
            Self::RequestUnknown => "request_unknown",
            Self::FileLimitReached => "file_limit_reached",
            Self::RecoveryOutcomeUnknown => "recovery_outcome_unknown",
            Self::DiscardPendingNeedsStoppedVault => "discard_pending_needs_stopped_vault",
            Self::VaultTooOld => "vault_too_old",
            Self::RecoveryKeyChanged => "recovery_key_changed",
        }
    }
}

impl From<RecoveryRefusal> for CliError {
    fn from(code: RecoveryRefusal) -> Self {
        Self::Recovery {
            code,
            detail: match code {
                RecoveryRefusal::RecoveryChangeUnfinished => Some(UNFINISHED_REPAIR.into()),
                _ => None,
            },
        }
    }
}

pub(super) fn flag_spec(subcommand: &str) -> FlagSpec {
    match subcommand {
        "create" => (
            &["--format", "--to"],
            &["--replace", "--discard-pending", "--json"],
        ),
        "export" => (&["--to"], &["--json"]),
        "import" => (
            &["--expect-id", "--recovery-file"],
            &[
                "--replace",
                "--words-stdin",
                "--password-stdin",
                "--passkey-secret-stdin",
                "--from-other-computer",
                "--json",
            ],
        ),
        "passkey-file" => (&[], &["--phone"]),
        _ => (&[], &[]),
    }
}

pub(super) fn guard_args(args: &[String], options: &ParsedOptions) -> Result<(), CliError> {
    match args.first().map(String::as_str) {
        Some(verb @ ("create" | "export"))
            if options.has_flag("--json") && options.optional("--to").is_none() =>
        {
            Err(CliError::Usage(format!(
                "--json requires --to; see `ck auth recovery-key {verb} --help`"
            )))
        }
        Some("create")
            if options.optional("--format").is_some() && options.optional("--to").is_some() =>
        {
            Err(CliError::Usage("--format cannot be used with --to".into()))
        }
        Some("export") => options.required("--to").map(|_| ()),
        Some("create")
            if options.has_flag("--discard-pending") && !options.has_flag("--replace") =>
        {
            Err(CliError::Usage(
                "--discard-pending requires --replace".into(),
            ))
        }
        Some("create")
            if options
                .optional("--format")
                .is_some_and(|format| format != "lines") =>
        {
            Err(CliError::Usage("--format accepts only lines".into()))
        }
        Some("import") if options.has_flag("--from-other-computer") => {
            if options.optional("--recovery-file").is_some()
                || [
                    "--words-stdin",
                    "--password-stdin",
                    "--passkey-secret-stdin",
                ]
                .into_iter()
                .any(|flag| options.has_flag(flag))
            {
                return Err(CliError::Usage(
                    "--from-other-computer cannot be used with a recovery file or stdin flags"
                        .into(),
                ));
            }
            Ok(())
        }
        Some("import") if options.has_flag("--json") => Err(CliError::Usage(
            "--json requires --from-other-computer; see `ck auth recovery-key import --help`"
                .into(),
        )),
        Some("import") => guard_input_flags(options),
        Some("passkey-file") if !options.has_flag("--phone") => Err(CliError::Usage(
            "--phone is required; without it, make the file in the desktop app".into(),
        )),
        Some("create" | "cover" | "passkey-file") => Ok(()),
        _ => Err(CliError::Usage(
            "a recovery-key subcommand is required; see `ck auth recovery-key --help`".into(),
        )),
    }
}

pub(super) fn guard_input_flags(options: &ParsedOptions) -> Result<(), CliError> {
    let has_file = options.values.contains_key("--recovery-file");
    let passkey_stdin = options.has_flag("--passkey-secret-stdin");
    if passkey_stdin && !has_file {
        return Err(CliError::Usage(
            "--passkey-secret-stdin requires --recovery-file".into(),
        ));
    }
    if options.has_flag("--words-stdin") && has_file {
        return Err(CliError::Usage(
            "--words-stdin cannot be used with --recovery-file".into(),
        ));
    }
    if options.has_flag("--password-stdin") {
        if !has_file {
            return Err(CliError::Usage(
                "--password-stdin requires --recovery-file".into(),
            ));
        }
        if passkey_stdin {
            return Err(CliError::Usage(
                "--password-stdin cannot be used with --passkey-secret-stdin".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn cmd_recovery_key(
    args: &[String],
    globals: &ParsedOptions,
    options: &ParsedOptions,
) -> Result<(), CliError> {
    match args.first().map(String::as_str) {
        Some("create") => cmd_create(globals, options),
        Some("cover") => {
            let (data_dir, explicit) = resolve_data_dir(globals)?;
            online::Vault::cover(data_dir, explicit, globals)
        }
        Some("export") => cmd_export(globals, options),
        Some("import") if options.has_flag("--from-other-computer") => {
            super::recovery_transfer::run(globals, options)
        }
        Some("import") => cmd_import(globals, options),
        Some("passkey-file") => cmd_phone_passkey_file(globals),
        _ => unreachable!("recovery-key arguments were validated by the parser"),
    }
}

pub(super) fn help_text(verb: &str) -> &'static str {
    match verb {
        "recover" => {
            "ck auth recover [--data-dir <folder>] [--key-path <file>] [flags]\n\
            ck auth recover --words-stdin [--password-stdin]\n\
            ck auth recover --from-backup --account-file <file> [--computer <32 hex>]\n\
            \x20               [--recovery-file <file> [--passkey-secret-stdin]]\n\
            \x20               [--set-aside]\n\n\
            \x20 --from-backup         recover a vault from Backup and Restore\n\
            \x20 --account-file <file> read the private account token for --from-backup\n\
            \x20 --computer <32 hex>   select the computer whose backup to restore\n\
            \x20 --recovery-file <file> use a password or passkey file instead of words\n\
            \x20 --passkey-secret-stdin read the passkey secret from stdin\n\
            \x20 --words-stdin         read 24 recovery words from a pipe (see NOTES)\n\
            \x20 --password-stdin      with --words-stdin: a new vault password on line 2\n\
            \x20 --set-aside           move the vault or key that is in the place aside\n\n\
            NOTES\n\
            Stop the vault module before recovering. A vault that is closed\n\
            because its key or password is missing can stay running, and opens by itself.\n\
            Without --data-dir, this is the usual vault of this computer. If\n\
            that vault opens with its own key, recovery may report already_recovered.\n\
            Use --data-dir for a vault you restored to another folder.\n\n\
            A vault that Keep both set up keeps its key under a name of its own. Use\n\
            the recovery key there even if this computer still has the key but the\n\
            restored folder lost key-source. Recovery keeps that name and refuses\n\
            --key-path and CK_MASTER_KEY_PATH. --from-backup into such a vault is\n\
            refused, even if its folder is missing. --set-aside exits 54 without\n\
            moving it. For a backup under another master key, use another empty folder.\n\n\
            --from-backup can't finish yet: it needs a stopped vault, and Backup and\n\
            Restore needs a running one. A vault folder that you have, from a disk backup\n\
            or another computer, opens with ck auth recover --data-dir <folder>.\n\n\
            --from-backup needs Backup and Restore with private restore support. It puts the\n\
            vault into --data-dir or the default vault directory. A vault there that\n\
            never held anything moves aside by itself. One that holds something stays,\n\
            unless you give --set-aside: then it moves with its key to a folder named\n\
            <vault folder>.aside-<date> beside it, and still opens there. A vault with\n\
            a password doesn't open there: first give its folder and its key's folder\n\
            (the same name with -key at the end) their old names back.\n\
            Use ck account human-token --output <file> to create the account file.\n\
            Use --computer with a 32-character lowercase hex id to select a backup\n\
            computer when more than one has a recoverable vault.\n\n\
            Enter words or the file password at a hidden prompt (terminal required).\n\
            With a passkey file, use --passkey-secret-stdin to supply the app's output:\n\
            43 unpadded base64url characters, optionally followed by LF or CRLF, then EOF.\n\n\
            --words-stdin is only for this computer's existing vault. Send the 24 words\n\
            (up to 4,096 UTF-8 bytes), optionally followed by LF or CRLF, then EOF.\n\
            Terminal stdin is refused. Exit 13 (recovery_input_invalid) means the words\n\
            are malformed or wrong. Recheck the vault on exit 0; stop on any other error.\n\
            Add --password-stdin to send a new vault password on a second line. It is\n\
            used only if nothing but a password can keep the key (Linux). Exit 51 means\n\
            that it has fewer than 12 characters; then nothing was changed.\n\n\
            On Windows, keep stderr on the console if you redirect stdout.\n\n\
            BACKUP RECOVERY EXIT STATUSES\n\
            \x20 32  backup_vault_exists\n\
            \x20 33  backup_engram_unavailable\n\
            \x20 34  backup_account_file_invalid\n\
            \x20 35  backup_declined\n\
            \x20 36  backup_outcome_unknown\n\
            \x20 37  backup_computer_ambiguous\n\
            \x20 38  backup_vault_not_found\n\
            \x20 39  backup_restore_failed"
        }
        "recovery-key create" => {
            "ck auth recovery-key create [flags]\n\n\
            \x20 --replace          replace the kept recovery key\n\
            \x20 --discard-pending  repair an unfinished change with the vault stopped\n\
            \x20 --format lines     print plain lines, for scripts that drive a terminal\n\
            \x20 --to <path>        save a password file instead of showing the words\n\
            \x20 --json             print the key id and path as JSON (requires --to)\n\n\
            NOTES\n\
            A vault is required. If it is running, verify it's you when asked;\n\
            with an explicit --data-dir, also pass --subc <connection-file>.\n\
            Without --to, stdout must be a terminal. It shows the 24 words once.\n\
            With --to, enter the password twice at a terminal on stdin. Use at least\n\
            12 Unicode scalar values and at most 1,024 UTF-8 bytes.\n\
            If the save is uncertain, keep the words or file. Stop the vault and\n\
            wait for it to exit, start it, then run ck auth status to check the id.\n\
            --discard-pending requires --replace.\n\
            Previous words still open vault backups taken before replacement.\n\n\
            One key can serve all your computers. If the running vault knows that your\n\
            other computers have one, this asks before it makes a second key. It asks\n\
            nothing with --json, --format lines or without a terminal on stdin. To use\n\
            the same key here, see ck auth help recovery-key import.\n\n\
            With --format lines, the words appear on one line, then\n\
            \"recovery key id <id>\", then \"done <id>\" once the key is saved.\n\
            --format lines still needs a terminal and cannot be used with --to."
        }
        "recovery-key cover" => {
            "ck auth recovery-key cover\n\n\
            Let your account's recovery key open this computer's backup, too.\n\
            The vault must be running. Verify it's you when asked.\n\
            With an explicit --data-dir, also pass --subc <connection-file>."
        }
        "recovery-key export" => {
            "ck auth recovery-key export --to <path> [--json]\n\n\
            \x20 --to <path>  new file outside the vault data directory\n\
            \x20 --json       print the key id and path as JSON\n\n\
            NOTES\n\
            A terminal on stdin is required. Enter the password twice, without echo.\n\
            Use at least 12 Unicode scalar values and at most 1,024 UTF-8 bytes.\n\
            If the vault is running, verify it's you when asked; with an explicit\n\
            --data-dir, also pass --subc <connection-file>.\n\n\
            On Windows, keep stderr on the console if you redirect stdout."
        }
        "recovery-key import" => {
            "ck auth recovery-key import --expect-id <32 hex> [flags]\n\
            ck auth recovery-key import --from-other-computer\n\
            \x20           [--expect-id <32 hex>] [--replace] [--json]\n\n\
            \x20 --expect-id <32 hex>   key id from ck auth status, or from your paper\n\
            \x20 --recovery-file <file> use a password or passkey file instead of words\n\
            \x20 --words-stdin          read words from stdin (no --recovery-file)\n\
            \x20 --password-stdin       read password from stdin (requires --recovery-file)\n\
            \x20 --passkey-secret-stdin read the passkey secret from stdin\n\
            \x20 --replace              allow replacing the kept recovery key\n\
            \x20 --from-other-computer  request a key from a connected computer\n\
            \x20 --json                 write one result for --from-other-computer\n\n\
            NOTES\n\
            From another computer:\n\
            Leave the vault running. Verify it's you when asked here. The command\n\
            reports whether the request was filed; it doesn't wait for the other\n\
            computer to approve. See ck auth status for progress or to find the key\n\
            ID to select with --expect-id when other computers keep different keys.\n\
            This form does not read recovery material from stdin or a file.\n\n\
            From words or a file:\n\
            Stop the vault module before importing from words or a file.\n\
            By default, words and passwords use a hidden prompt (terminal required).\n\
            With --words-stdin or --password-stdin, supply up to 4096 bytes then EOF.\n\
            One final LF or CRLF is removed. No prompt or terminal is needed.\n\n\
            With a passkey file, use --passkey-secret-stdin to supply the app's output:\n\
            43 unpadded base64url characters, optionally followed by LF or CRLF, then EOF.\n\n\
             On Windows, keep stderr on the console if you redirect stdout."
        }
        "recovery-key passkey-file" => {
            "ck auth recovery-key passkey-file --phone\n\n\
            \x20 --phone  ask your phone to make the file\n\n\
            NOTES\n\
            The vault module must be running. Approve the request on your phone.\n\
            When the file is made, check that it is saved in Files on your phone.\n\
            Without --phone, make the file in the desktop app."
        }
        _ => {
            "ck auth recovery-key <subcommand>\n\n\
            SUBCOMMANDS\n\
            \x20 create   create or replace a recovery key (words or password file)\n\
            \x20 cover    let your account's recovery key open this backup\n\
            \x20 export   write a password-protected recovery key file\n\
            \x20 import   use a key from another computer, a prompt or stdin\n\
            \x20 passkey-file  ask your phone to make a recovery passkey file\n\n\
            Create and export work whether the vault module is running or stopped."
        }
    }
}

#[derive(serde::Deserialize)]
struct PhoneRequest {
    request_id: String,
    recovery_key_id: String,
}

#[derive(serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum PhoneOutcome {
    Pending,
    Sealing,
    Sealed,
    Declined,
    Expired,
    Failed { code: String },
}

fn cmd_phone_passkey_file(globals: &ParsedOptions) -> Result<(), CliError> {
    let (data_dir, explicit) = resolve_data_dir(globals)?;
    let key_path = globals.optional("--key-path").map(PathBuf::from);
    let custody = crate::custody_for(&data_dir);
    custody
        .validate_for_load(key_path.as_deref())
        .map_err(CliError::MasterKey)?;
    let conn = resolve_subc_connection(globals, explicit)
        .ok_or_else(|| CliError::PhoneRequest(VAULT_NOT_RUNNING.into()))?;
    tokio_block_on(async {
        let resolve = |key_id| {
            let config = ResolverConfig {
                source: custody
                    .select_source_without_store(key_path.as_deref())
                    .map_err(admin_client::signing_key_failure)?,
                data_dir: data_dir.clone(),
            };
            custody
                .resolve_read_only(&config, Some(key_id))
                .map_err(admin_client::signing_key_failure)
        };
        let mut key = None;
        let op = AdminOpBody::RecoveryPasskeyPhoneRequest {
            v: ADMIN_OP_SCHEMA_V2,
        };
        let request: PhoneRequest =
            match admin_client::commit_async(&data_dir, &conn, &op, None, &mut key, &resolve).await
            {
                RouteCommit::Committed(value) => serde_json::from_value(value)
                    .map_err(|_| CliError::PhoneRequestIndeterminate)?,
                RouteCommit::NoLiveModule(_) => {
                    return Err(CliError::PhoneRequest(VAULT_NOT_RUNNING.into()))
                }
                RouteCommit::VaultRestarting(message) => {
                    return Err(CliError::VaultRestarting(message));
                }
                RouteCommit::VaultClosed(message) => return Err(CliError::VaultClosed(message)),
                RouteCommit::Refused(reason) => {
                    return Err(CliError::PhoneRequest(format!(
                        "refused: {}",
                        refusal_code(&reason)
                    )));
                }
                RouteCommit::LocalFailure(reason) => return Err(CliError::LocalFailure(reason)),
                RouteCommit::Indeterminate(_) => return Err(CliError::PhoneRequestIndeterminate),
            };
        let status = AdminOpBody::RecoveryPasskeyPhoneStatus {
            v: ADMIN_OP_SCHEMA_V2,
            request_id: request.request_id,
        };
        // Poll the signal first: Tokio registers the handler on the first poll,
        // so an operator who sees the approval line can already interrupt the wait.
        tokio::select! {
            biased;
            signal = tokio::signal::ctrl_c() => match signal {
                Ok(()) => Err(CliError::PhoneWaitInterrupted),
                Err(error) => Err(CliError::Io(format!("cannot listen for Ctrl-C: {error}"))),
            },
            result = async {
                println!("{PHONE_APPROVAL}");
                wait_for_phone(async || {
                    admin_client::commit_async(
                        &data_dir, &conn, &status, None, &mut key, &resolve,
                    ).await
                }, tokio::time::sleep).await?;
                println!(
                    "Your phone made the passkey file (recovery key {}). Check that it is saved in Files on your phone.",
                    request.recovery_key_id,
                );
                Ok(())
            } => result,
        }
    })
}

fn refusal_code(reason: &str) -> &str {
    reason.split('/').next().unwrap_or(reason)
}

async fn wait_for_phone<Sleep: Future<Output = ()>>(
    mut status: impl AsyncFnMut() -> RouteCommit,
    sleep: impl Fn(Duration) -> Sleep,
) -> Result<(), CliError> {
    loop {
        let outcome = match status().await {
            RouteCommit::Committed(value) => serde_json::from_value(value)
                .map_err(|_| CliError::PhoneRequest(LOST_VAULT.into()))?,
            RouteCommit::Refused(reason) if refusal_code(&reason) == "request_unknown" => {
                return Err(CliError::PhoneRequest(
                    "The request ended on the vault (restarted or replaced)".into(),
                ));
            }
            // The vault never saw a request that was never sent: refuse instead
            // of reporting the vault as lost.
            RouteCommit::VaultRestarting(message) => {
                return Err(CliError::VaultRestarting(message));
            }
            RouteCommit::VaultClosed(message) => return Err(CliError::VaultClosed(message)),
            _ => return Err(CliError::PhoneRequest(LOST_VAULT.into())),
        };
        let message = match outcome {
            PhoneOutcome::Pending | PhoneOutcome::Sealing => {
                sleep(PHONE_POLL_INTERVAL).await;
                continue;
            }
            PhoneOutcome::Sealed => return Ok(()),
            PhoneOutcome::Declined => "Declined on the phone",
            PhoneOutcome::Expired => "Expired",
            PhoneOutcome::Failed { code } => {
                return Err(CliError::PhoneRequest(format!(
                    "The phone request failed: {code}"
                )));
            }
        };
        return Err(CliError::PhoneFileNotMade(format!(
            "{message}\n{PHONE_FALLBACK}"
        )));
    }
}

#[cfg(test)]
#[tokio::test]
async fn phone_poll_waits_two_seconds_after_pending_or_sealing() {
    use std::{cell::RefCell, future::ready};

    let events = RefCell::new(Vec::new());
    let mut replies = ["pending", "sealing", "sealed"].into_iter();
    wait_for_phone(
        async || {
            let outcome = replies.next().expect("no further poll after sealed");
            events.borrow_mut().push(outcome);
            RouteCommit::Committed(serde_json::json!({"outcome":outcome}))
        },
        |delay| {
            assert_eq!(delay, Duration::from_secs(2));
            events.borrow_mut().push("sleep");
            ready(())
        },
    )
    .await
    .unwrap();
    assert_eq!(
        events.into_inner(),
        ["pending", "sleep", "sealing", "sleep", "sealed"]
    );
}

pub(super) fn cmd_recover(
    globals: &ParsedOptions,
    options: &ParsedOptions,
) -> Result<(), CliError> {
    if options.has_flag("--words-stdin") && io::stdin().is_terminal() {
        return Err(CliError::Usage(
            "--words-stdin reads from a pipe; leave it out to type the words here".into(),
        ));
    }
    // A folder that the person names may be a copy from another computer, whose record of
    // where the key is means nothing here. The usual folder is this computer's own vault: if
    // it opens, its key and its record stay as they are.
    let own_vault = globals.optional("--data-dir").is_none();
    let (verified, custody) = preflight_recover(
        globals,
        options,
        prompt_recovery_input,
        |data_dir, key_path, key_id, records| {
            if own_vault && key_path.is_none() {
                if let Some(custody) = records
                    .recorded_custody(key_id)
                    .map_err(|_| RecoveryCustodyError::CustodyChanged)?
                {
                    return Ok(custody);
                }
            }
            custody_with_room(
                data_dir,
                key_path,
                key_id,
                options.has_flag("--set-aside"),
                records,
            )
        },
    )?;
    complete_recover(
        verified,
        custody,
        RecoveryCustody::install_current,
        io::stdout(),
    )
}

pub(super) fn recover_with_held_key(
    data_dir: &Path,
    key_path: Option<&Path>,
    held_key: RecoveryKey,
) -> Result<(), CliError> {
    let records = recovery_records(data_dir, key_path, false, true)?;
    let (verified, custody) = preflight_recover_at(
        data_dir,
        key_path,
        records,
        Entered::Words,
        move || Ok((held_key, None)),
        |data_dir, key_path, key_id, records| {
            custody_with_room(data_dir, key_path, key_id, false, records)
        },
        // The key store was looked at before the download, so this key is a new one.
        || RecoveryRefusal::KeyStoreOccupied.into(),
    )?;
    complete_recover(
        verified,
        custody,
        RecoveryCustody::install_current,
        io::stdout(),
    )
}

/// The place for the recovered key. A copy of a key that was set aside earlier is removed,
/// and with `--set-aside` any other vault's key moves aside.
fn custody_with_room(
    data_dir: &Path,
    key_path: Option<&Path>,
    key_id: credentials_core::KeyId,
    set_aside: bool,
    records: &Custody,
) -> Result<RecoveryCustody, RecoveryCustodyError> {
    crate::guard_custody(data_dir, key_path, resolver::CustodyOperation::Recovery)
        .map_err(|_| RecoveryCustodyError::Unavailable)?;
    let look = || resolver::preflight_recovery_custody(data_dir, key_path, key_id);
    let first = look();
    if key_path.is_some() || !matches!(first, Err(RecoveryCustodyError::Occupied)) {
        return first;
    }
    let _ = records.finish_setting_aside();
    records
        .recheck(data_dir)
        .map_err(|_| RecoveryCustodyError::CustodyChanged)?;
    match look() {
        Err(RecoveryCustodyError::Occupied) if set_aside => {
            Room::Key
                .make(data_dir)
                .map_err(|_| RecoveryCustodyError::Unavailable)?;
            eprintln!(
                "If the vault here comes from another computer, Connected Devices won't start \
                 with it on this one, because the vault holds the other computer's identity."
            );
            look()
        }
        second => second,
    }
}

/// How many keys the notice after `recover` names before it only counts the rest.
const NAMED_HANDLE_KEYS: usize = 5;

/// Said after `recover`. The vault can't tell whether it is an older copy, so the person has
/// to look for access that they had already taken away. `None` when no program has any;
/// access that couldn't be read is not the same as none, so the notice then says so.
fn copied_access_notice(access: Option<&CopiedAccess>, folder: &str) -> Option<String> {
    let Some(access) = access else {
        return Some(format!(
            "The access that programs have in this vault couldn't be checked. If the vault \
             comes from a backup, access that you took away after the backup counts again. \
             Check:\n  program permissions: ck auth grants{folder}\n  connected plugins: \
             ck auth enroll list{folder}"
        ));
    };
    let counted = |number: usize, one: &str, many: &str| match number {
        1 => format!("1 {one}"),
        _ => format!("{number} {many}"),
    };
    let mut lines = String::new();
    let grants = access.counts.read_grants;
    if grants > 0 {
        let what = counted(grants, "program permission", "program permissions");
        lines += &format!("\n  {what}: ck auth grants{folder}");
    }
    let enrollments = access.counts.enrollments.unwrap_or(0);
    if enrollments > 0 {
        let what = counted(enrollments, "connected plugin", "connected plugins");
        lines += &format!("\n  {what}: ck auth enroll list{folder}");
    }
    let keys = &access.keys_with_handles;
    if !keys.is_empty() {
        let what = counted(
            access.counts.live_handles,
            "access handle",
            "access handles",
        );
        let named = keys.len().min(NAMED_HANDLE_KEYS);
        let mut names = keys[..named].join(", ");
        if keys.len() > named {
            names += &format!(" and {} more", keys.len() - named);
        }
        lines += &format!(
            "\n  {what} for {names}. To end the handles of a key: \
             ck auth revoke-all-handles --id <id>{folder}"
        );
    }
    (!lines.is_empty()).then(|| {
        format!(
            "If this vault comes from a backup, access that you took away after the backup \
             counts again. Check:{lines}"
        )
    })
}

/// The option that makes the other commands look at this vault, if it isn't the usual one.
fn folder_option(data_dir: &Path) -> String {
    match resolve_data_dir(&ParsedOptions::default()) {
        Ok((usual, _)) if usual == data_dir => String::new(),
        _ => format!(" --data-dir {}", resolver::shell_quoted(data_dir)),
    }
}

fn complete_recover(
    verified: AuthenticatedRecovery,
    custody: RecoveryCustody,
    install_current: impl FnOnce(
        &RecoveryCustody,
        &super::MasterKey,
    ) -> Result<(), RecoveryCustodyError>,
    mut stdout: impl Write,
) -> Result<(), CliError> {
    let master_id = verified.key_id().to_hex();
    let notice = copied_access_notice(
        verified.access.as_ref(),
        &folder_option(&custody.config.data_dir),
    );
    let finish = |stdout: &mut dyn Write, outcome: &str| {
        writeln!(stdout, "{outcome} {master_id}").map_err(output_failed)?;
        if let Some(notice) = &notice {
            eprintln!("{notice}");
        }
        Ok(())
    };
    if custody.current_matches
        && verified.confirmed_matches
        && !verified.pending_exists
        && verified.opened_with_own_wrap()
    {
        if custody.is_scoped() {
            verified
                .verify_scoped_current(&custody)
                .map_err(|error| custody_error(error, &custody))?;
        }
        custody
            .replace_source_record()
            .map_err(CliError::MasterKey)?;
        drop(verified);
        if custody.config.source == super::KeySource::Password {
            // The computer keeps an opened key until it restarts, also when the vault stops.
            let unchanged = if custody.is_scoped() {
                "."
            } else {
                ", so nothing was changed."
            };
            eprintln!(
                "This vault is open{unchanged} If you forgot its password, \
                 restart this computer, then run this command again."
            );
        }
        return finish(&mut stdout, "already_recovered");
    }

    let (store, master_key, adoption) = verified.commit().map_err(recover_error)?;
    if let Some(adoption) = adoption {
        eprintln!("recovery key id {} is now kept by this vault", adoption.id);
        if adoption.replaced_earlier {
            eprintln!(
                "these words were replaced earlier; they now protect future copies too; \
                run ck auth recovery-key create --replace if they may be exposed"
            );
        }
    }
    install_current(&custody, &master_key).map_err(|error| custody_error(error, &custody))?;
    custody
        .replace_source_record()
        .map_err(CliError::MasterKey)?;
    drop(store);
    finish(&mut stdout, "recovered")
}

fn preflight_recover(
    globals: &ParsedOptions,
    options: &ParsedOptions,
    prompt: impl FnOnce(Option<ExportFile>) -> Result<RecoveryKey, CliError>,
    inspect_custody: impl FnOnce(
        &Path,
        Option<&Path>,
        credentials_core::KeyId,
        &Custody,
    ) -> Result<RecoveryCustody, RecoveryCustodyError>,
) -> Result<(AuthenticatedRecovery, RecoveryCustody), CliError> {
    let named_dir = globals.optional("--data-dir").map(PathBuf::from);
    let key_path = globals.optional("--key-path").map(PathBuf::from);
    let (data_dir, records) = recovery_destination(
        globals,
        key_path.as_deref(),
        options.has_flag("--set-aside"),
        false,
    )?;
    if let Some(path) = key_path.as_deref() {
        check_key_path(&data_dir, path)?;
    }
    let words_stdin = options.has_flag("--words-stdin");
    let entered = if words_stdin || options.has_flag("--passkey-secret-stdin") {
        Entered::ByProgram
    } else if options.values.contains_key("--recovery-file") {
        Entered::File
    } else {
        Entered::Words
    };
    preflight_recover_at(
        &data_dir,
        key_path.as_deref(),
        records,
        entered,
        || {
            let unreadable = |_| CliError::Io("could not read recovery words from stdin".into());
            if words_stdin && options.has_flag(super::password_cli::STDIN_FLAG) {
                read_piped_words_and_password(unreadable)
            } else if words_stdin {
                read_piped_recovery_input(None, unreadable).map(|key| (key, None))
            } else {
                read_recovery_key_with_prompt(options, prompt).map(|key| (key, None))
            }
        },
        inspect_custody,
        || {
            make_room::occupied(&Place {
                data_dir: &data_dir,
                key_path: key_path.as_deref(),
                globals,
                options,
            })
        },
    )
    .map_err(|error| match error {
        CliError::DaemonRunning { .. } => CliError::RecoverWhileRunning(named_dir),
        error => error,
    })
}

pub(super) fn recovery_destination(
    globals: &ParsedOptions,
    key_path: Option<&Path>,
    move_aside: bool,
    from_backup: bool,
) -> Result<(PathBuf, Custody), CliError> {
    let (requested, explicit) = crate::requested_data_dir(globals);
    let data_dir =
        std::path::absolute(&requested).map_err(|_| RecoveryRefusal::RecoveryStoreUnreadable)?;
    // On Windows, check for a vault left in Roaming only after custody refusals.
    let records = recovery_records(&data_dir, key_path, move_aside, from_backup)?;
    crate::check_roaming_data_dir(globals, &requested, explicit)?;
    Ok((data_dir, records))
}

/// Check custody, move flags and store state before taking a lease or asking for input.
fn recovery_records(
    data_dir: &Path,
    key_path: Option<&Path>,
    move_aside: bool,
    from_backup: bool,
) -> Result<Custody, CliError> {
    let records = crate::custody_for(data_dir);
    crate::guard_scoped_move(&records, move_aside)?;
    records
        .validate_recovery(
            key_path.is_some() || crate::non_empty_env("CK_MASTER_KEY_PATH").is_some(),
        )
        .map_err(CliError::MasterKey)?;
    if records.scope().is_some() {
        if from_backup {
            return Err(RecoveryRefusal::BackupVaultExists
                .with_detail("recover the backup into another empty folder"));
        }
        RecoveryPreflight::check_scoped_store(&records).map_err(recover_error)?;
    }
    Ok(records)
}

pub(super) fn scoped_custody_error(error: RecoveryCustodyError) -> CliError {
    match error {
        RecoveryCustodyError::Unavailable => make_room::key_store_unavailable(None),
        RecoveryCustodyError::Occupied => RecoveryRefusal::KeyStoreOccupied.with_detail(
            "this vault's place for its key holds a different key; recover into another empty folder",
        ),
        RecoveryCustodyError::CustodyChanged => CliError::MasterKey(
            credentials_core::resolver::MasterKeyError::KeySourceInvalid(
                "the vault's key custody changed during the operation; try again".into(),
            ),
        ),
    }
}

fn custody_error(error: RecoveryCustodyError, custody: &RecoveryCustody) -> CliError {
    if custody.is_scoped() || error == RecoveryCustodyError::CustodyChanged {
        scoped_custody_error(error)
    } else {
        make_room::key_store_unavailable(recovery_key_path(custody))
    }
}

fn recovery_key_path(custody: &RecoveryCustody) -> Option<&Path> {
    match &custody.config.source {
        resolver::KeySource::OperatorPath { path } => Some(path),
        _ => None,
    }
}

pub(super) fn read_recovery_key(options: &ParsedOptions) -> Result<RecoveryKey, CliError> {
    read_recovery_key_with_prompt(options, prompt_recovery_input)
}

fn read_recovery_key_with_prompt(
    options: &ParsedOptions,
    prompt: impl FnOnce(Option<ExportFile>) -> Result<RecoveryKey, CliError>,
) -> Result<RecoveryKey, CliError> {
    match recovery_input(options)? {
        RecoveryInput::WordsOrPassword(file) => prompt(file),
        RecoveryInput::Passkey(file) => open_passkey_input(&file),
    }
}

/// How the recovery key came in, so that a refusal can name it.
#[derive(Clone, Copy)]
enum Entered {
    Words,
    File,
    /// Program input on stdin; report only the refusal code.
    ByProgram,
}

/// Open the existing store before asking for the key. The caller must have
/// checked any operator key path with `check_key_path` before taking the lease.
/// `input` can bring a new vault password, for a computer that has no other place for the
/// key; without one, a person at the terminal is asked for it.
fn preflight_recover_at(
    data_dir: &Path,
    key_path: Option<&Path>,
    records: Custody,
    entered: Entered,
    input: impl FnOnce() -> Result<(RecoveryKey, Option<VaultPassword>), CliError>,
    inspect_custody: impl FnOnce(
        &Path,
        Option<&Path>,
        credentials_core::KeyId,
        &Custody,
    ) -> Result<RecoveryCustody, RecoveryCustodyError>,
    occupied: impl FnOnce() -> CliError,
) -> Result<(AuthenticatedRecovery, RecoveryCustody), CliError> {
    require_existing_store(data_dir)?;
    let descriptor = descriptor_for(data_dir);
    let preflight = if records.scope().is_some() {
        RecoveryPreflight::open_scoped(&descriptor)
    } else {
        RecoveryPreflight::open(&descriptor)
    }
    .map_err(recover_error)?;
    records.recheck(data_dir).map_err(CliError::MasterKey)?;
    let (key, new_password) = input()?;
    let can_get_password = new_password.is_some() || io::stdin().is_terminal();
    let verified = preflight.authenticate(key).map_err(|error| match error {
        PreflightError::WrongKey(wrong) => wrong_key(&wrong, entered),
        error => recover_error(error),
    })?;
    records.recheck(data_dir).map_err(CliError::MasterKey)?;
    if records.scope().is_some() {
        let mut custody = verified
            .scoped_custody(&records)
            .map_err(scoped_custody_error)?;
        if custody.needs_new_password() {
            if !can_get_password {
                return Err(make_room::key_store_unavailable(None));
            }
            super::password_cli::set_recovery_password(&mut custody, new_password)?;
        }
        return Ok((verified, custody));
    }
    let mut custody = match inspect_custody(data_dir, key_path, verified.key_id(), &records) {
        // This Linux computer has no store for the key, so only a person's password is left.
        Err(RecoveryCustodyError::Unavailable)
            if cfg!(target_os = "linux") && key_path.is_none() && can_get_password =>
        {
            super::password_cli::recovery_custody(data_dir, new_password)?
        }
        result => result.map_err(|error| match error {
            RecoveryCustodyError::Occupied => occupied(),
            RecoveryCustodyError::Unavailable => make_room::key_store_unavailable(key_path),
            RecoveryCustodyError::CustodyChanged => scoped_custody_error(error),
        })?,
    };
    custody
        .bind_legacy_custody(records)
        .map_err(CliError::MasterKey)?;
    Ok((verified, custody))
}

/// Say which recovery key the vault needs. The ids are public: they stand in the store and
/// on the person's paper.
fn wrong_key(wrong: &WrongRecoveryKey, entered: Entered) -> CliError {
    let (what, where_it_stands) = match entered {
        Entered::Words => (
            "These words belong",
            ", which stands on your paper as Key ID",
        ),
        Entered::File => ("This file belongs", ""),
        Entered::ByProgram => return RecoveryRefusal::RecoveryInputInvalid.into(),
    };
    RecoveryRefusal::RecoveryInputInvalid.with_detail(match &wrong.listed {
        Some(listed) if *listed == wrong.entered => format!(
            "The vault lists this recovery key ({listed}), but its key was last locked with \
             another one. If you made a newer recovery key, use that one."
        ),
        Some(listed) => format!(
            "{what} to another recovery key. This vault needs the one with the ID \
             {listed}{where_it_stands}."
        ),
        None => format!("{what} to another recovery key than this vault's."),
    })
}

fn recover_error(error: PreflightError) -> CliError {
    match error {
        PreflightError::DaemonRunning => {
            return CliError::DaemonRunning {
                route_path_exists: false,
            }
        }
        PreflightError::FolderNotWritable(reason) => return CliError::FolderNotWritable(reason),
        PreflightError::StoreUnreadable => RecoveryRefusal::RecoveryStoreUnreadable,
        PreflightError::StoreNeverKeyed => return RecoveryRefusal::RecoveryStoreUnreadable.with_detail(
            "finish setup with `ck auth bootstrap`, or put the backup's files into this folder and run `ck auth recover`",
        ),
        PreflightError::WrapMissing => RecoveryRefusal::RecoveryWrapMissing,
        PreflightError::WrapUnreadable => RecoveryRefusal::RecoveryWrapUnreadable,
        PreflightError::WrongKey(_) => RecoveryRefusal::RecoveryInputInvalid,
        PreflightError::WrapStale => RecoveryRefusal::RecoveryWrapStale,
    }
    .into()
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

/// Refuse key records that this command can't use. If a vault is running, say that instead:
/// it is asked, and it judges its own records.
fn validate_for_offline_load(
    custody: &resolver::Custody,
    data_dir: &Path,
    key_path: Option<&Path>,
) -> Result<(), CliError> {
    let Err(error) = custody.validate_for_load(key_path) else {
        return Ok(());
    };
    if store_path_in(data_dir).is_file() {
        let _lease = acquire_store_lease(&descriptor_for(data_dir)).map_err(offline_open_error)?;
    }
    Err(CliError::MasterKey(error))
}

/// Take the lease and open the keyed store for create, import and export. Recover
/// instead needs a lease without a write-open, since it has no master key yet.
fn open_offline(
    custody: &resolver::Custody,
    data_dir: &Path,
    key_path: Option<&Path>,
) -> Result<EncryptedStore, CliError> {
    validate_for_offline_load(custody, data_dir, key_path)?;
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
    let db_key = EncryptedStore::recovery_store_key_id(&sqlite).map_err(|_| {
        RecoveryRefusal::RecoveryStoreUnreadable.with_detail(
            "if the store needs migration, start the vault once, then stop it and retry",
        )
    })?;
    let source = custody
        .select_source(key_path)
        .map_err(|error| match error {
            MasterKeyError::KeySourceInvalid(_) if custody.recheck(data_dir).is_err() => {
                CliError::MasterKey(error)
            }
            _ => RecoveryRefusal::RecoveryStoreUnreadable.into(),
        })?;
    let config = ResolverConfig {
        data_dir: data_dir.into(),
        source,
    };
    let key = custody
        .resolve_read_only(&config, Some(db_key))
        .map_err(CliError::MasterKey)?;
    let store = EncryptedStore::open_for_recovery(sqlite, key)
        .map_err(|_| RecoveryRefusal::RecoveryStoreUnreadable)?;
    store.refresh_key_name_record(custody);
    heal(data_dir, &store);
    Ok(store)
}

fn offline_open_error(error: StoreError) -> CliError {
    match CliError::opening(error, false) {
        CliError::StoreOpen(_) => RecoveryRefusal::RecoveryStoreUnreadable.into(),
        error => error,
    }
}

pub(super) fn heal(data_dir: &Path, store: &EncryptedStore) {
    if let Err(error) = store.heal_recovery(data_dir, RecoveryChangeActor::OfflineCli) {
        eprintln!("{error}");
    }
}

fn open_change_store(globals: &ParsedOptions) -> Result<(PathBuf, EncryptedStore), CliError> {
    let (data_dir, _) = resolve_data_dir(globals)?;
    let store = open_with_key_path(&data_dir, globals)?;
    Ok((data_dir, store))
}

fn open_with_key_path(
    data_dir: &Path,
    globals: &ParsedOptions,
) -> Result<EncryptedStore, CliError> {
    let key_path = globals.optional("--key-path").map(PathBuf::from);
    let custody = crate::custody_for(data_dir);
    validate_for_offline_load(&custody, data_dir, key_path.as_deref())?;
    let env_path = std::env::var_os("CK_MASTER_KEY_PATH").map(PathBuf::from);
    for path in key_path.iter().chain(env_path.iter()) {
        check_key_path(data_dir, path)?;
    }
    open_offline(&custody, data_dir, key_path.as_deref())
}

/// Said to a person whose vault already has a recovery key.
const KEY_EXISTS: &str = "This vault already has a recovery key. If you lost the words, make a new one:\n    ck auth recovery-key create --replace";

fn cmd_create(globals: &ParsedOptions, options: &ParsedOptions) -> Result<(), CliError> {
    match create_key(globals, options) {
        Err(CliError::Recovery {
            code: RecoveryRefusal::RecoveryKeyExists,
            ..
        }) if options.optional("--format").is_none() && !options.has_flag("--json") => {
            Err(RecoveryRefusal::RecoveryKeyExists.with_detail(KEY_EXISTS))
        }
        result => result,
    }
}

fn create_key(globals: &ParsedOptions, options: &ParsedOptions) -> Result<(), CliError> {
    let path = options.optional("--to").map(PathBuf::from);
    let stdout = io::stdout();
    if path.is_none() && !stdout.is_terminal() {
        return Err(RecoveryRefusal::NeedsTerminal.into());
    }
    let replace = options.has_flag("--replace");
    let discard = options.has_flag("--discard-pending");
    // guard_args accepts no --format value other than lines.
    let form = if options.optional("--format").is_some() {
        CreateForm::Lines
    } else {
        CreateForm::Person
    };

    let output = CreateOutput { replace, form };
    let (data_dir, explicit) = resolve_data_dir(globals)?;
    let store = match open_with_key_path(&data_dir, globals) {
        Err(CliError::DaemonRunning { .. }) if discard => {
            return Err(RecoveryRefusal::DiscardPendingNeedsStoppedVault
                .with_detail("stop the vault before discarding an unfinished recovery change"));
        }
        Err(CliError::DaemonRunning { .. }) => {
            // The vault refuses this, too, but only after the command has said that it
            // waits for the person. A store that can't be read here is the vault's to judge.
            let kept = open_store_read_only(&store_path_in(&data_dir))
                .ok()
                .and_then(|conn| recovery::has_recovery_key(&conn).ok());
            if !replace && kept == Some(true) {
                return Err(RecoveryRefusal::RecoveryKeyExists.into());
            }
            let vault = online::Vault::resolve(data_dir, explicit, globals)?;
            return vault.create(path.as_deref(), options.has_flag("--json"), output);
        }
        result => result?,
    };
    let change = preflight_change(&data_dir, replace, discard)?;
    if let Some(path) = path {
        return complete_create_to(
            &data_dir,
            &store,
            change,
            &path,
            replace,
            options.has_flag("--json"),
        );
    }
    complete_create(
        &data_dir,
        &store,
        change,
        output,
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
    let (key, id) = match recovery_input(options)? {
        RecoveryInput::WordsOrPassword(file) => {
            let key = if options.has_flag("--words-stdin") || options.has_flag("--password-stdin") {
                read_piped_recovery_input(file, |_| RecoveryRefusal::RecoveryInputInvalid.into())?
            } else {
                prompt_recovery_input(file)?
            };
            let id = recovery::recovery_key_id(&key);
            if !id.eq_ignore_ascii_case(&expected_id) {
                return Err(RecoveryRefusal::RecoveryKeyMismatch.into());
            }
            (key, id)
        }
        RecoveryInput::Passkey(file) => {
            let id = file.header_id();
            if !id.eq_ignore_ascii_case(&expected_id) {
                return Err(RecoveryRefusal::RecoveryKeyMismatch.into());
            }
            (open_passkey_input(&file)?, id)
        }
    };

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

fn cmd_export(globals: &ParsedOptions, options: &ParsedOptions) -> Result<(), CliError> {
    let (data_dir, explicit) = resolve_data_dir(globals)?;
    let path = export_destination(&data_dir, Path::new(&options.required("--to")?))?;
    let json = options.has_flag("--json");
    let store = match open_with_key_path(&data_dir, globals) {
        Err(CliError::DaemonRunning { .. }) => {
            return online::Vault::resolve(data_dir, explicit, globals)?.export(&path, json);
        }
        result => result?,
    };
    let key = preflight_export(&data_dir, &store, &path)?;
    let password = prompt_export_password()?;
    finalize_export(&store, &key, &password, &path, |_| Ok(()))?;
    write_receipt(
        FileAction::Export,
        &recovery::recovery_key_id(&key),
        &path,
        json,
    )
}

fn new_export_destination(data_dir: &Path, path: &Path) -> Result<PathBuf, CliError> {
    let path = export_destination(data_dir, path)?;
    require_new_export_path(&path)?;
    Ok(path)
}

fn export_destination(data_dir: &Path, path: &Path) -> Result<PathBuf, CliError> {
    let invalid = RecoveryRefusal::ExportDestinationInvalid;
    let path = std::path::absolute(path).map_err(|_| invalid)?;
    let parent = path.parent().ok_or(invalid)?;
    let parent = parent.canonicalize().map_err(|_| invalid)?;
    if !parent.is_dir() {
        return Err(invalid.into());
    }
    // Use the canonical parent for the write as well as preflight. Retargeting the
    // original symlink while the password is entered must not redirect the export.
    let path = match path.file_name() {
        Some(name) => parent.join(name),
        None => path.canonicalize().map_err(|_| invalid)?,
    };
    let outside = |path| {
        resolver::ensure_outside_data_dir(path, data_dir).map_err(|error| match error {
            MasterKeyError::KeyPathUnderDataDir { .. } => RecoveryRefusal::ExportDestinationInVault,
            _ => invalid,
        })
    };
    outside(&path)?;
    // An existing symlink pointing out of the vault could disappear before create-new.
    // Its parent must also be outside, since that is where the new name would be made.
    if parent.parent().is_some() {
        outside(&parent)?;
    }
    Ok(path)
}

fn preflight_export(
    data_dir: &Path,
    store: &EncryptedStore,
    path: &Path,
) -> Result<RecoveryKey, CliError> {
    let unreadable = RecoveryRefusal::RecoveryStoreUnreadable;
    let conn = open_store_read_only(&store_path_in(data_dir)).map_err(|_| unreadable)?;
    if recovery::has_pending_recovery_key(&conn).map_err(|_| unreadable)? {
        return Err(RecoveryRefusal::RecoveryChangeUnfinished.into());
    }
    if !recovery::has_recovery_key(&conn).map_err(|_| unreadable)? {
        return Err(RecoveryRefusal::NoRecoveryKey.into());
    }
    require_new_export_path(path)?;
    store
        .read_confirmed_recovery_key()
        .map_err(|error| match error {
            RecoveryRowError::Unreadable => RecoveryRefusal::RecoveryKeyUnreadable,
            _ => unreadable,
        })?
        .ok_or_else(|| RecoveryRefusal::NoRecoveryKey.into())
}

fn require_new_export_path(path: &Path) -> Result<(), CliError> {
    match path.symlink_metadata() {
        Ok(_) => Err(RecoveryRefusal::ExportDestinationExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(RecoveryRefusal::ExportWriteFailed.into()),
    }
}

fn finalize_export(
    store: &EncryptedStore,
    key: &RecoveryKey,
    password: &Secret<String>,
    path: &Path,
    before: impl FnMut(ExportPhase) -> io::Result<()>,
) -> Result<(), CliError> {
    let sealed = recovery::seal_export_file(key, password)
        .map_err(|_| CliError::Io("could not seal the recovery key export".into()))?;
    store
        .append_recovery_audit(RecoveryAudit::Exported {
            key,
            actor: RecoveryChangeActor::OfflineCli,
        })
        .map_err(|_| CliError::Io("could not audit the recovery key export".into()))?;
    publish_export(path, &sealed, before)
}

fn create_file_write_failed() -> CliError {
    RecoveryRefusal::ExportWriteFailed
        .with_detail("could not write the file; no new recovery key was kept")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExportPhase {
    Create,
    Write,
    SyncFile,
    #[cfg(unix)]
    SyncParent,
}

fn publish_export(
    path: &Path,
    sealed: &[u8],
    mut before: impl FnMut(ExportPhase) -> io::Result<()>,
) -> Result<(), CliError> {
    let write_failed = RecoveryRefusal::ExportWriteFailed;
    let mut file = before(ExportPhase::Create)
        .and_then(|()| create_private_export(path))
        .map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => RecoveryRefusal::ExportDestinationExists,
            _ => write_failed,
        })?;

    let written = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        before(ExportPhase::Write)?;
        file.write_all(sealed)?;
        before(ExportPhase::SyncFile)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            before(ExportPhase::SyncParent)?;
            sync_export_parent(path)?;
        }
        Ok::<(), io::Error>(())
    })();
    drop(file);
    if written.is_err() {
        // Never unlink on a failed create-new: the existing name is not ours.
        let _ = fs::remove_file(path);
        return Err(write_failed.into());
    }
    Ok(())
}

#[cfg(unix)]
fn create_private_export(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
fn create_private_export(path: &Path) -> io::Result<File> {
    subc_os::windows_acl::create_private_file(path)
}

#[cfg(not(any(unix, windows)))]
fn create_private_export(_path: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "private file creation unavailable",
    ))
}

#[cfg(unix)]
fn sync_export_parent(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    File::open(parent)?.sync_all()
}

fn write_import_receipt(outcome: &str, id: &str) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{outcome} {id}")
        .and_then(|()| stdout.flush())
        .map_err(output_failed)
}

enum RecoveryInput {
    WordsOrPassword(Option<ExportFile>),
    Passkey(PasskeyFile),
}

fn recovery_input(options: &ParsedOptions) -> Result<RecoveryInput, CliError> {
    let Some(path) = options.optional("--recovery-file") else {
        return Ok(RecoveryInput::WordsOrPassword(None));
    };
    let path = Path::new(&path);
    let invalid = RecoveryRefusal::RecoveryFileInvalid;
    if !path.metadata().map_err(|_| invalid)?.is_file() {
        return Err(invalid.into());
    }
    let mut bytes = Vec::with_capacity(PASSKEY_FILE_READ_CAP_BYTES);
    File::open(path)
        .map_err(|_| invalid)?
        .take(PASSKEY_FILE_READ_CAP_BYTES as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid)?;

    let passkey_stdin = options.has_flag("--passkey-secret-stdin");
    if bytes.starts_with(ExportFile::EXPORT_FILE_TAG) {
        let file = ExportFile::from_bytes(bytes).map_err(|_| invalid)?;
        if passkey_stdin {
            return Err(RecoveryRefusal::PasskeySecretUnexpected.into());
        }
        Ok(RecoveryInput::WordsOrPassword(Some(file)))
    } else if bytes.starts_with(PASSKEY_FILE_TAG) {
        let file = PasskeyFile::from_bytes(bytes).map_err(|_| invalid)?;
        if !passkey_stdin {
            return Err(RecoveryRefusal::PasskeySecretRequired.into());
        }
        Ok(RecoveryInput::Passkey(file))
    } else {
        Err(invalid.into())
    }
}

fn read_recovery_stdin(input: &mut [u8]) -> io::Result<&[u8]> {
    // Use the unbuffered handle so stdin does not read ahead of the cap or keep
    // a copy of the secret in its global buffer.
    let stdin = io::stdin();
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&stdin).try_clone_to_owned();
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&stdin).try_clone_to_owned();
    let mut stdin = File::from(handle?);

    let mut len = 0;
    while len < input.len() {
        match stdin.read(&mut input[len..]) {
            Ok(0) => break,
            Ok(count) => len += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(&input[..len])
}

/// The recovery words on the first line and a new vault password on the second.
fn read_piped_words_and_password(
    unreadable: impl FnOnce(io::Error) -> CliError,
) -> Result<(RecoveryKey, Option<VaultPassword>), CliError> {
    // Room for two full lines with their endings and one byte more, which detects longer input.
    let mut buffer = Secret::new(
        [0; MAX_RECOVERY_STDIN_BYTES + super::password_cli::MAX_PASSWORD_LINE_BYTES + 3],
    )
    .into_inner();
    words_and_password(read_recovery_stdin(&mut buffer[..]).map_err(unreadable)?)
}

fn words_and_password(input: &[u8]) -> Result<(RecoveryKey, Option<VaultPassword>), CliError> {
    let Some(end) = input.iter().position(|byte| *byte == b'\n') else {
        return Err(CliError::Usage("a password line is missing".into()));
    };
    let (words, password) = input.split_at(end + 1);
    if words.len() > MAX_RECOVERY_STDIN_BYTES {
        return Err(RecoveryRefusal::RecoveryInputInvalid.into());
    }
    let password = super::password_cli::new_password_line(password)?;
    Ok((piped_words(words)?, Some(password)))
}

fn piped_words(input: &[u8]) -> Result<RecoveryKey, CliError> {
    let invalid = RecoveryRefusal::RecoveryInputInvalid;
    let text = std::str::from_utf8(crate::line_end::cut_bytes(input)).map_err(|_| invalid)?;
    // Give the parser the full input at once so it checks for extra words
    // even after a line that already contains all 24 recovery words.
    let mut phrase = Some(text);
    recovery::read_words(|line| {
        if let Some(text) = phrase.take() {
            line.push_str(text);
        }
        Ok(line.len())
    })
    .map_err(|_| invalid.into())
}

fn read_piped_recovery_input(
    file: Option<ExportFile>,
    unreadable: impl FnOnce(io::Error) -> CliError,
) -> Result<RecoveryKey, CliError> {
    let invalid = RecoveryRefusal::RecoveryInputInvalid;
    // Reserve one extra byte to detect over-limit input before stripping or parsing.
    let mut buffer = Secret::new([0; MAX_RECOVERY_STDIN_BYTES + 1]).into_inner();
    let input = read_recovery_stdin(&mut buffer[..]).map_err(unreadable)?;
    if input.is_empty() || input.len() > MAX_RECOVERY_STDIN_BYTES {
        return Err(invalid.into());
    }
    let Some(file) = file else {
        return piped_words(input);
    };
    let text = std::str::from_utf8(crate::line_end::cut_bytes(input)).map_err(|_| invalid)?;
    file.open(&Secret::new(text.to_owned()))
        .map_err(|_| invalid.into())
}

fn open_passkey_input(file: &PasskeyFile) -> Result<RecoveryKey, CliError> {
    const ENCODED_BYTES: usize = 43;
    // The longest valid input ends in CRLF; one more byte detects a trailing byte.
    let mut input = Secret::new([0; ENCODED_BYTES + 3]).into_inner();
    let invalid = RecoveryRefusal::RecoveryInputInvalid;
    let encoded =
        crate::line_end::cut_bytes(read_recovery_stdin(&mut input[..]).map_err(|_| invalid)?);
    let mut decoded = Secret::new([0; 32]).into_inner();
    if encoded.len() != ENCODED_BYTES
        || URL_SAFE_NO_PAD.decode_slice(encoded, decoded.as_mut_slice()) != Ok(decoded.len())
    {
        return Err(invalid.into());
    }
    file.open(&recovery::PrfOutput::new(*decoded))
        .map_err(|_| invalid.into())
}

/// Said to a person at the terminal. Neither says which word is wrong, because that would put
/// a part of the secret on the screen.
const NOT_RECOVERY_WORDS: &str =
    "These aren't 24 valid recovery words. Check the spelling and the order of the words.";
const FILE_DOES_NOT_OPEN: &str =
    "This isn't the password of the recovery file, or the file is damaged.";

fn prompt_recovery_input(file: Option<ExportFile>) -> Result<RecoveryKey, CliError> {
    let invalid = RecoveryRefusal::RecoveryInputInvalid;
    let mut hidden = HiddenRecoveryInput::begin(invalid)?;
    match file {
        Some(file) => {
            let password = hidden.password("Recovery file password (hidden)", invalid)?;
            file.open(&password)
                .map_err(|_| invalid.with_detail(FILE_DOES_NOT_OPEN))
        }
        None => recovery::read_words(|line| hidden.read_line("Recovery words (hidden)", line))
            .map_err(|_| invalid.with_detail(NOT_RECOVERY_WORDS)),
    }
}

fn prompt_export_password() -> Result<Secret<String>, CliError> {
    let rejected = RecoveryRefusal::PasswordRejected;
    let mut hidden = HiddenRecoveryInput::begin(rejected)?;
    let password = hidden.password("Recovery export password (hidden)", rejected)?;
    let confirmation = hidden.password("Confirm recovery export password (hidden)", rejected)?;
    if password.expose().chars().count() < MIN_EXPORT_PASSWORD_SCALARS
        || password.expose() != confirmation.expose()
        || password.expose().len() > MAX_EXPORT_PASSWORD_BYTES
    {
        return Err(rejected.into());
    }
    Ok(password)
}

/// Read one line at the terminal without echo.
pub(super) fn hidden_line(prompt: &str) -> Result<Secret<String>, CliError> {
    let unreadable = RecoveryRefusal::PasswordRejected;
    HiddenRecoveryInput::begin(unreadable)?.password(prompt, unreadable)
}

struct HiddenRecoveryInput {
    #[cfg(unix)]
    stdin: io::StdinLock<'static>,
    #[cfg(unix)]
    _echo: super::browser_login::HiddenPaste,
}

impl HiddenRecoveryInput {
    fn begin(unreadable: RecoveryRefusal) -> Result<Self, CliError> {
        let stdin = io::stdin();
        if !stdin.is_terminal() {
            return Err(RecoveryRefusal::NeedsTerminal.into());
        }
        #[cfg(unix)]
        {
            let _echo = super::browser_login::HiddenPaste::begin().map_err(|_| unreadable)?;
            Ok(Self {
                stdin: stdin.lock(),
                _echo,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = unreadable;
            crate::console_input::output().map_err(|_| RecoveryRefusal::NeedsTerminal)?;
            Ok(Self {})
        }
    }

    fn read_line(&mut self, prompt: &str, line: &mut String) -> io::Result<usize> {
        let mut stderr = io::stderr().lock();
        write!(stderr, "{prompt}: ")?;
        stderr.flush()?;
        #[cfg(unix)]
        let bytes = io::BufRead::read_line(&mut self.stdin, line)?;
        #[cfg(not(unix))]
        let bytes = {
            crate::console_input::read_hidden_line(line)?;
            // The reader leaves out the line ending; an empty line is not EOF.
            line.len() + 1
        };
        writeln!(stderr)?;
        Ok(bytes)
    }

    fn password(
        &mut self,
        prompt: &str,
        unreadable: RecoveryRefusal,
    ) -> Result<Secret<String>, CliError> {
        let mut password = Secret::new(String::new()).into_inner();
        if self
            .read_line(prompt, &mut password)
            .map_err(|_| unreadable)?
            == 0
        {
            return Err(unreadable.into());
        }
        let len = crate::line_end::cut(&password).len();
        password.truncate(len);
        Ok(Secret::new(std::mem::take(&mut *password)))
    }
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

/// How `recovery-key create` shows a new key. Both forms are only ever written to a
/// terminal, and in both the words appear before the change is committed: they count
/// only once the commit is confirmed on screen.
#[derive(Clone, Copy)]
enum CreateForm {
    /// Numbered words, the key id and plain sentences for a person at the terminal.
    Person,
    /// The words on one line, `recovery key id <id>`, then `done <id>` after the commit,
    /// for scripts that drive a terminal (`--format lines`).
    Lines,
}

#[derive(Clone, Copy)]
struct CreateOutput {
    replace: bool,
    form: CreateForm,
}

/// The person form lays the 24 words out in this many columns, numbered down each
/// column.
const WORD_COLUMNS: usize = 4;
/// Pad each word to the longest English BIP39 word so the columns stay aligned.
const WORD_WIDTH: usize = 8;

fn prepare_offline_change(
    data_dir: &Path,
    store: &EncryptedStore,
    change: ChangePreflight,
) -> Result<(RecoveryChange, RecoveryKey), CliError> {
    if change.repair_pending {
        store
            .repair_pending_recovery_change(data_dir)
            .map_err(|_| {
                CliError::Io("could not repair the unfinished recovery key change".into())
            })?;
    }
    let key = recovery::generate_recovery_key()
        .map_err(|_| CliError::Io("could not generate a recovery key".into()))?;
    let op = if change.confirmed {
        RecoveryChange::Replaced
    } else {
        RecoveryChange::Created
    };
    Ok((op, key))
}

fn complete_create_to(
    data_dir: &Path,
    store: &EncryptedStore,
    change: ChangePreflight,
    destination: &Path,
    replace: bool,
    json_output: bool,
) -> Result<(), CliError> {
    let path = new_export_destination(data_dir, destination)?;
    let password = prompt_export_password()?;
    let (op, key) = prepare_offline_change(data_dir, store, change)?;
    let id = recovery::recovery_key_id(&key);
    let sealed = recovery::seal_export_file(&key, &password)
        .map_err(|_| CliError::Io("could not seal the recovery key export".into()))?;
    drop(password);
    // A failed file write must leave the vault as it was after any pending repair.
    publish_export(&path, &sealed, |_| Ok(())).map_err(|_| create_file_write_failed())?;
    stage_change(store, op, &key)
        .and_then(|()| publish_wrap(data_dir, store, &key))
        .and_then(|()| confirm_change(store, &[RecoveryFileKind::Password]))
        .or_else(|error| settle_offline_keep(data_dir, &id, Some(&path), error))?;
    if replace {
        finish_replacement(data_dir, store, &mut io::stderr().lock())?;
    }
    write_receipt(FileAction::Create, &id, &path, json_output)
}

fn complete_create(
    data_dir: &Path,
    store: &EncryptedStore,
    change: ChangePreflight,
    output: CreateOutput,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let (op, key) = prepare_offline_change(data_dir, store, change)?;
    let id = recovery::recovery_key_id(&key);
    stage_change(store, op, &key)?;

    match output.form {
        CreateForm::Lines => {
            show_lines(&key, &id, stdout, stderr)?;
            publish_change(data_dir, store, &key)?;
            if output.replace {
                finish_replacement(data_dir, store, stderr)?;
            }
            writeln!(stdout, "done {id}")
                .and_then(|()| stdout.flush())
                .map_err(output_failed)
        }
        CreateForm::Person => {
            let not_saved = |error| CliError::RecoveryNotSaved(Box::new(error));
            show_for_person(&key, &id, output.replace, stdout, stderr)
                .map_err(output_failed)
                .map_err(not_saved)?;
            let kept = match publish_wrap(data_dir, store, &key) {
                Ok(()) => confirm_change(store, &[]),
                Err(error) => {
                    // Syncing the folder that holds the wrap can fail after the wrap is renamed.
                    // Only a conclusive read that the new key does not open the wrap
                    // makes the words disposable.
                    match recovery::read_own_wrap_file(data_dir, store.key_id()) {
                        Ok(WrapRead::Absent | WrapRead::Invalid) => return Err(not_saved(error)),
                        Ok(WrapRead::Present(wrap)) if wrap.open(&key).is_err() => {
                            return Err(not_saved(error));
                        }
                        _ => Err(error),
                    }
                }
            };
            kept.or_else(|error| settle_offline_keep(data_dir, &id, None, error))?;
            let saved = if output.replace {
                "Saved. These words replace your old recovery key."
            } else {
                "Saved. These words now recover this vault's key."
            };
            writeln!(stdout, "{saved}")
                .and_then(|()| stdout.flush())
                .map_err(output_failed)?;
            if output.replace {
                finish_replacement(data_dir, store, stderr)?;
            }
            Ok(())
        }
    }
}

fn show_lines(
    key: &RecoveryKey,
    id: &str,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    // Flush the only copy of the words shown to the operator before publishing the wrap.
    writeln!(
        stderr,
        "If done does not appear, keep these words only if ck auth status shows\n\
                      their id after the vault next opens."
    )
    .map_err(output_failed)?;
    {
        let words = recovery::encode_words(key);
        writeln!(stdout, "{}", words.expose()).map_err(output_failed)?;
    }
    writeln!(stdout, "recovery key id {id}").map_err(output_failed)?;
    stdout.flush().map_err(output_failed)
}

/// Show the words numbered down four columns, then the key id and what to do next.
/// Everything is flushed before the caller publishes the wrap.
fn show_for_person(
    key: &RecoveryKey,
    id: &str,
    replace: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> io::Result<()> {
    let encoded = recovery::encode_words(key);
    let words: Vec<&str> = encoded.expose().split(' ').collect();
    let heading = if replace {
        "Your new recovery key"
    } else {
        "Your recovery key"
    };
    writeln!(stdout, "{heading}: {} words\n", words.len())?;
    let rows = words.len().div_ceil(WORD_COLUMNS);
    for row in 0..rows {
        let mut index = row;
        let mut separator = "  ";
        while let Some(word) = words.get(index) {
            write!(stdout, "{separator}{:>2} ", index + 1)?;
            index += rows;
            if index < words.len() {
                write!(stdout, "{word:<WORD_WIDTH$}")?;
            } else {
                write!(stdout, "{word}")?;
            }
            separator = "   ";
        }
        writeln!(stdout)?;
    }
    writeln!(stdout, "\nKey ID: {id}")?;
    stdout.flush()?;
    writeln!(
        stderr,
        "Write these words on paper and keep them somewhere safe. Anyone who has \
         them can open your vault, and they won't be shown again."
    )?;
    stderr.flush()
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
    publish_wrap(data_dir, store, key)?;
    confirm_change(store, &[])
}

fn publish_wrap(
    data_dir: &Path,
    store: &EncryptedStore,
    key: &RecoveryKey,
) -> Result<(), CliError> {
    store
        .publish_recovery_wrap(data_dir, key)
        .map_err(|_| CliError::Io("could not publish the master key wrap".into()))
}

fn confirm_change(store: &EncryptedStore, files: &[RecoveryFileKind]) -> Result<(), CliError> {
    store
        .confirm_recovery_key_with_files(RecoveryChangeActor::OfflineCli, files)
        .map_err(|_| CliError::Io("could not confirm the recovery key change".into()))
}

fn settle_offline_keep(
    data_dir: &Path,
    id: &str,
    path: Option<&Path>,
    error: CliError,
) -> Result<(), CliError> {
    match recovery::read_status(data_dir) {
        Ok(status) if !status.unreadable => {
            if status.key_id.as_deref() == Some(id) {
                return Ok(());
            }
            if !status.change_pending {
                return Err(copy_not_kept(error, path));
            }
        }
        _ => {}
    }
    Err(keep_copy(id, path))
}

fn keep_copy(id: &str, path: Option<&Path>) -> CliError {
    let what = match path {
        Some(path) => format!("the file at {}", path.display()),
        None => "these words".into(),
    };
    RecoveryRefusal::RecoveryOutcomeUnknown.with_detail(format!(
        "Keep {what} (recovery key {id}). Stop the vault and wait for it to exit, \
         start it again, then run `ck auth status`. Discard this copy only if status is \
         readable, no change is pending, and the vault keeps no key or a different key."
    ))
}

fn copy_not_kept(error: CliError, path: Option<&Path>) -> CliError {
    let hint = match path {
        Some(path) => format!(
            "{} opens a key this vault does not keep and can be deleted.",
            path.display()
        ),
        None => "Discard these words: they open a key this vault does not keep.".into(),
    };
    error.with_hint(hint)
}

#[derive(Clone, Copy)]
enum FileAction {
    Create,
    Export,
}

fn write_receipt(
    action: FileAction,
    id: &str,
    path: &Path,
    json_output: bool,
) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    if json_output {
        #[derive(serde::Serialize)]
        struct Receipt<'a> {
            recovery_key_id: &'a str,
            path: &'a Path,
        }
        serde_json::to_writer(
            &mut stdout,
            &Receipt {
                recovery_key_id: id,
                path,
            },
        )
        .map_err(|error| output_failed(error.into()))?;
        writeln!(stdout).map_err(output_failed)?;
    } else {
        match action {
            FileAction::Create => writeln!(stdout, "created {id}\nsaved {}", path.display()),
            FileAction::Export => writeln!(stdout, "exported {id}"),
        }
        .map_err(output_failed)?;
    }
    stdout.flush().map_err(output_failed)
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
    writeln!(stderr, "{OLD_WORDS_NOTE}").map_err(output_failed)
}

fn output_failed(_: io::Error) -> CliError {
    CliError::Io("could not write recovery key output".into())
}

#[cfg(test)]
#[path = "recovery_cli_guard_tests.rs"]
mod guard_tests;

#[cfg(test)]
mod tests {
    use super::{CliError, MasterKeyError, RecoveryRefusal::*};
    use std::process::ExitCode;

    #[test]
    fn piped_words_and_password_are_two_lines_of_at_most_4096_bytes() {
        use super::{recovery, words_and_password};

        let key = recovery::RecoveryKey::new([0x42; 32]);
        let words = recovery::encode_words(&key);
        let input = |words_len: usize, password_len: usize| {
            format!(
                "{:<width$}\n{}\r\n",
                words.expose(),
                "a".repeat(password_len),
                width = words_len - 1
            )
        };
        let (read, password) = words_and_password(input(4096, 4096).as_bytes()).unwrap();
        assert_eq!(
            recovery::recovery_key_id(&read),
            recovery::recovery_key_id(&key)
        );
        assert!(password.is_some());
        for (words_len, password_len, says) in [
            (4097, 12, "recovery_input_invalid"),
            (4096, 4097, "too long"),
            (4096, 11, "12 characters"),
        ] {
            let Err(error) = words_and_password(input(words_len, password_len).as_bytes()) else {
                panic!("{words_len} {password_len}");
            };
            assert!(error.to_string().contains(says), "{error}");
        }
    }

    #[test]
    fn recover_preflight_does_not_consult_custody_before_hidden_input() {
        use super::{
            descriptor_for, fs, preflight_recover, recovery, EncryptedStore, ParsedOptions,
        };
        use credentials_core::{recovery::WrapFileFault, test_support::TestTempDir, MasterKey};

        let root = TestTempDir::new(format!("recover-cli-input-order-{}", std::process::id()));
        let data_dir = root.canonicalize().unwrap().join("vault");
        let descriptor = descriptor_for(&data_dir);
        let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
        let master = MasterKey::from_bytes([0x61; 32]);
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        let key = recovery::RecoveryKey::new([0x43; 32]);
        store.publish_recovery_wrap(&data_dir, &key).unwrap();
        drop(store);

        let mut globals = ParsedOptions::default();
        globals
            .values
            .insert("--data-dir".into(), data_dir.to_str().unwrap().into());
        let mut options = ParsedOptions::default();
        let no_slot_reads =
            |_: &std::path::Path, _: Option<&std::path::Path>, _, _: &super::Custody| {
                panic!("recover inspected custody before authenticating the wrap and audit key")
            };

        let fault = recovery::inject_wrap_file_fault(&data_dir, WrapFileFault::Read);
        let outcome = preflight_recover(
            &globals,
            &options,
            |_| panic!("an inconclusive wrap read must not prompt"),
            no_slot_reads,
        );
        assert!(matches!(
            outcome,
            Err(CliError::Recovery {
                code: RecoveryWrapUnreadable,
                ..
            })
        ));
        drop(fault);

        let export = root.join("malformed-export");
        fs::write(&export, b"not an export file").unwrap();
        options
            .values
            .insert("--recovery-file".into(), export.to_str().unwrap().into());
        let outcome = preflight_recover(
            &globals,
            &options,
            |_| panic!("a malformed export file must not prompt or derive a key"),
            no_slot_reads,
        );
        assert!(matches!(
            outcome,
            Err(CliError::Recovery {
                code: RecoveryFileInvalid,
                ..
            })
        ));

        let outcome = preflight_recover(
            &globals,
            &ParsedOptions::default(),
            |_| Err(NeedsTerminal.into()),
            no_slot_reads,
        );
        assert!(matches!(
            outcome,
            Err(CliError::Recovery {
                code: NeedsTerminal,
                ..
            })
        ));
    }

    #[test]
    fn access_that_was_not_read_is_reported_and_a_count_of_zero_is_not() {
        use super::{copied_access_notice, CopiedAccess};
        use credentials_core::store::RestoreResurrection;

        let access = |read_grants, enrollments| CopiedAccess {
            counts: RestoreResurrection {
                live_handles: 0,
                open_intents: 0,
                fence_epoch: None,
                read_grants,
                enrollments: Some(enrollments),
            },
            keys_with_handles: Vec::new(),
        };
        let folder = " --data-dir '/copy'";
        assert_eq!(copied_access_notice(Some(&access(0, 0)), folder), None);
        let counted = copied_access_notice(Some(&access(2, 0)), folder).unwrap();
        assert!(
            counted.ends_with("\n  2 program permissions: ck auth grants --data-dir '/copy'"),
            "{counted}"
        );
        let unread = copied_access_notice(None, folder).unwrap();
        assert!(unread.contains("couldn't be checked"), "{unread}");
        for command in ["ck auth grants", "ck auth enroll list"] {
            assert!(unread.contains(&format!("{command}{folder}")), "{unread}");
        }
    }

    #[test]
    fn recover_refuses_wrong_current_readback_before_key_source_or_stdout() {
        use super::{
            complete_recover, descriptor_for, fs, preflight_recover, recovery, resolver,
            EncryptedStore, ParsedOptions,
        };
        use credentials_core::{
            resolver::{KeySlot, MasterKeyStore},
            test_support::TestTempDir,
            KeyId, MasterKey,
        };
        use std::{cell::RefCell, path::Path};

        struct WrongReadback {
            expected: KeyId,
            calls: RefCell<Vec<&'static str>>,
        }

        impl MasterKeyStore for WrongReadback {
            fn store_slot(
                &self,
                _: &Path,
                slot: KeySlot,
                key: &MasterKey,
            ) -> Result<(), MasterKeyError> {
                assert_eq!(slot, KeySlot::Current);
                assert_eq!(key.key_id(), self.expected);
                self.calls.borrow_mut().push("store");
                Ok(())
            }

            fn load_slot(
                &self,
                _: &Path,
                slot: KeySlot,
            ) -> Result<Option<MasterKey>, MasterKeyError> {
                assert_eq!(slot, KeySlot::Current);
                let mut calls = self.calls.borrow_mut();
                assert_eq!(*calls, ["store"], "read-back must follow the store");
                calls.push("read");
                Ok(Some(MasterKey::from_bytes([0x62; 32])))
            }

            fn clear_slot(&self, _: &Path, _: KeySlot) -> Result<(), MasterKeyError> {
                panic!("recover must not clear custody slots")
            }
        }

        let root = TestTempDir::new(format!("recover-cli-wrong-readback-{}", std::process::id()));
        let root = root.canonicalize().unwrap();
        let data_dir = root.join("vault");
        let sqlite =
            credentials_core::test_support::open_ready_sqlite(&descriptor_for(&data_dir)).unwrap();
        let master = MasterKey::from_bytes([0x61; 32]);
        let expected = master.key_id();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        let key = recovery::RecoveryKey::new([0x43; 32]);
        store.publish_recovery_wrap(&data_dir, &key).unwrap();
        drop(store);

        let record = data_dir.join("key-source");
        let original = b"version:1\nfile:/nonexistent/old\n";
        fs::write(&record, original).unwrap();
        let mut globals = ParsedOptions::default();
        globals
            .values
            .insert("--data-dir".into(), data_dir.to_str().unwrap().into());
        globals.values.insert(
            "--key-path".into(),
            root.join("master.key").to_str().unwrap().into(),
        );
        let (verified, custody) = preflight_recover(
            &globals,
            &ParsedOptions::default(),
            |_| Ok(key),
            |dir, path, id, _| resolver::preflight_recovery_custody(dir, path, id),
        )
        .unwrap();
        assert!(!custody.current_matches);

        let backend = WrongReadback {
            expected,
            calls: RefCell::new(Vec::new()),
        };
        let mut stdout = Vec::new();
        let outcome = complete_recover(
            verified,
            custody,
            |custody, key| custody.install_current_for_test(key, &backend),
            &mut stdout,
        );
        assert_eq!(*backend.calls.borrow(), ["store", "read"]);
        let error = outcome.expect_err("a different Current key must refuse key_store_unavailable");
        assert_eq!(error.exit_code(), ExitCode::from(21));
        assert!(error
            .to_string()
            .starts_with("refused: key_store_unavailable\nthe key can't be stored in '"));
        assert_eq!(
            fs::read(record).unwrap(),
            original,
            "recover replaced key-source after failed read-back"
        );
        assert!(
            stdout.is_empty(),
            "recover reported success after failed read-back"
        );
    }

    #[test]
    fn recovery_write_retries_after_install_without_a_second_used_row() {
        use super::{
            complete_recover, descriptor_for, fs, preflight_recover, publish_change, recovery,
            resolver, stage_change, EncryptedStore, ParsedOptions, RecoveryChange, RecoveryCustody,
        };
        use credentials_core::{
            record::{CredentialKind, VaultRecord},
            resolver::{KeySlot, KeySource},
            store::{read_audit_read_only, verify_audit_chain_read_only},
            test_support::{open_ready_sqlite, TestTempDir},
            MasterKey,
        };

        let root = TestTempDir::new(format!("recover-cli-install-cut-{}", std::process::id()));
        let root = root.canonicalize().unwrap();
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        let descriptor = descriptor_for(&data_dir);
        let sqlite = open_ready_sqlite(&descriptor).unwrap();
        let master = MasterKey::from_bytes([0x61; 32]);
        let key_id = master.key_id();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        let credential_id = "apikey:recover-test";
        let payload = b"recovery round-trip test payload";
        let original =
            VaultRecord::new_static(CredentialKind::ApiKey, "operator", payload.to_vec(), None);
        store.create(credential_id, &original).unwrap();
        let recovery_key = || recovery::RecoveryKey::new([0x43; 32]);
        stage_change(&store, RecoveryChange::Created, &recovery_key()).unwrap();
        publish_change(&data_dir, &store, &recovery_key()).unwrap();
        drop(store);

        let mut globals = ParsedOptions::default();
        for (flag, path) in [("--data-dir", &data_dir), ("--key-path", &key_path)] {
            globals
                .values
                .insert(flag.into(), path.to_str().unwrap().into());
        }
        let preflight = || {
            preflight_recover(
                &globals,
                &ParsedOptions::default(),
                |_| Ok(recovery_key()),
                |dir, path, id, _| resolver::preflight_recovery_custody(dir, path, id),
            )
            .unwrap()
        };
        let source = KeySource::OperatorPath { path: key_path };
        let current = || {
            source
                .backend()
                .load_slot(&data_dir, KeySlot::Current)
                .unwrap()
        };
        let used_count = || {
            read_audit_read_only(&data_dir.join("store.db"), None)
                .unwrap()
                .iter()
                .filter(|entry| entry.op == "recovery_used")
                .count()
        };
        let record = data_dir.join("key-source");
        let mut stdout = Vec::new();
        assert!(current().is_none());
        let (verified, custody) = preflight();
        let failed = complete_recover(
            verified,
            custody,
            |custody, key| {
                custody.install_current(key)?;
                // Make publication fail only after Current has been installed and read back.
                fs::create_dir(&record).unwrap();
                Ok(())
            },
            &mut stdout,
        );
        assert!(matches!(
            failed,
            Err(CliError::MasterKey(MasterKeyError::KeySourceInvalid(_)))
        ));
        assert!(stdout.is_empty());
        assert_eq!(current().unwrap().key_id(), key_id);
        assert_eq!(used_count(), 1);
        assert!(!fs::read_dir(&data_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".key-source.")
        }));

        fs::remove_dir(&record).unwrap();
        let (verified, custody) = preflight();
        assert!(custody.current_matches);
        complete_recover(
            verified,
            custody,
            |_: &RecoveryCustody, _| panic!("a retry must not install a second key"),
            &mut stdout,
        )
        .unwrap();
        assert_eq!(
            stdout,
            format!("already_recovered {}\n", key_id.to_hex()).as_bytes()
        );
        assert_eq!(used_count(), 1);
        assert_eq!(
            resolver::read_key_source(&data_dir).unwrap(),
            Some(source.clone())
        );
        let key = current().unwrap();
        assert_eq!(
            verify_audit_chain_read_only(&data_dir.join("store.db"), &key).unwrap(),
            None
        );
        let sqlite = super::open_sqlite(&descriptor).unwrap();
        let reopened = EncryptedStore::open_for_recovery(sqlite, key).unwrap();
        assert!(reopened.get(credential_id).unwrap().payload.expose() == payload);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_recovery_retries_publication_without_installing_or_auditing_twice() {
        use super::{
            complete_recover, descriptor_for, fs, recovery, EncryptedStore, RecoveryPreflight,
        };
        use credentials_core::{
            record::{CredentialKind, VaultRecord},
            resolver::{
                encode_key_source_v2, Custody, KeyNameRecord, KeyScope, KeySlot, KeySource,
                RecoveryCustodyError, VaultPassword,
            },
            secret::Secret,
            store::read_audit_read_only,
            test_support::{open_ready_sqlite, TestTempDir},
            MasterKey,
        };

        for (case, record_kind, directory) in [
            ("pending", 0, true),
            ("absent", 1, false),
            ("wrong", 2, false),
        ] {
            let fixture = TestTempDir::new(format!("recover-scoped-cut-{case}"));
            let home = fixture.canonicalize().unwrap();
            let data = home.join("cortexkit/claustrum");
            let descriptor = descriptor_for(&data);
            let sqlite = open_ready_sqlite(&descriptor).unwrap();
            let master = MasterKey::from_bytes([0x61; 32]);
            let id = master.key_id();
            EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
            let store = EncryptedStore::open(sqlite, master).unwrap();
            let payload = b"scoped recovery retained this synthetic payload";
            let record_id = "apikey:scoped-recover";
            store
                .create(
                    record_id,
                    &VaultRecord::new_static(
                        CredentialKind::ApiKey,
                        "operator",
                        payload.to_vec(),
                        None,
                    ),
                )
                .unwrap();
            let words = || recovery::RecoveryKey::new([0x43; 32]);
            store
                .stage_recovery_key(recovery::RecoveryChange::Created, &words())
                .unwrap();
            store.publish_recovery_wrap(&data, &words()).unwrap();
            store
                .confirm_recovery_key(recovery::RecoveryChangeActor::OfflineCli)
                .unwrap();
            drop(store);

            let scope = KeyScope::from_bytes([0x78; 16]);
            let machine_id = "0123456789abcdef0123456789abcdef";
            fs::write(data.with_file_name("machine-id"), machine_id).unwrap();
            let name = data.with_file_name("vault-key-name");
            fs::write(
                &name,
                KeyNameRecord {
                    scope,
                    machine_id: machine_id.parse().unwrap(),
                }
                .encode(),
            )
            .unwrap();
            cortexkit_lease::protect_file(&name).unwrap();
            let marker = data.join("key-source");
            let selected = encode_key_source_v2(scope, Some(&KeySource::Password)).unwrap();
            let original = match record_kind {
                0 => Some(encode_key_source_v2(scope, None).unwrap()),
                1 => None,
                _ => Some(b"version:2\nmalformed but repairable\n".to_vec()),
            };
            let restore_original = || match &original {
                Some(bytes) => fs::write(&marker, bytes).unwrap(),
                None if marker.exists() => fs::remove_file(&marker).unwrap(),
                None => {}
            };
            let preflight = || {
                let custody = Custody::read(&data, &home);
                let verified = RecoveryPreflight::open_scoped(&descriptor)
                    .unwrap()
                    .authenticate(words())
                    .unwrap();
                let plan = verified.scoped_password_custody_for_test(&custody);
                (verified, plan)
            };
            let used = || {
                read_audit_read_only(&data.join("store.db"), None)
                    .unwrap()
                    .iter()
                    .filter(|row| row.op == "recovery_used")
                    .count()
            };
            restore_original();
            let (verified, plan) = preflight();
            let mut plan = plan.unwrap();
            assert!(!plan.current_matches);
            plan.set_new_password(
                &VaultPassword::new(&Secret::new("synthetic scoped recovery password".into()))
                    .unwrap(),
            )
            .unwrap();
            let mut stdout = Vec::new();
            let failed = complete_recover(
                verified,
                plan,
                |plan, key| {
                    plan.install_current(key)?;
                    if directory {
                        fs::remove_file(&marker).unwrap();
                        fs::create_dir(&marker).unwrap();
                    } else {
                        fs::write(&marker, b"version:9\n").unwrap();
                    }
                    Ok(())
                },
                &mut stdout,
            );
            assert!(matches!(
                failed,
                Err(CliError::MasterKey(MasterKeyError::KeySourceInvalid(_)))
            ));
            assert!(stdout.is_empty());
            assert_eq!(used(), 1);
            assert!(fs::read_dir(&data).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".key-source.")));
            if directory {
                assert!(marker.is_dir());
                fs::remove_dir(&marker).unwrap();
            } else {
                assert_eq!(fs::read(&marker).unwrap(), b"version:9\n");
            }

            fs::write(&marker, &selected).unwrap();
            let backend = || {
                Custody::read(&data, &home)
                    .backend(&KeySource::Password)
                    .unwrap()
            };
            assert_eq!(
                backend()
                    .load_slot(&data, KeySlot::Current)
                    .unwrap()
                    .unwrap()
                    .key_id(),
                id
            );
            backend()
                .store_slot(&data, KeySlot::Next, &MasterKey::from_bytes([0x62; 32]))
                .unwrap();
            restore_original();
            let (verified, plan) = preflight();
            assert!(matches!(plan, Err(RecoveryCustodyError::Occupied)));
            assert_eq!(used(), 1);
            drop(verified);
            fs::write(&marker, &selected).unwrap();
            backend().clear_slot(&data, KeySlot::Next).unwrap();
            restore_original();

            let file = data
                .with_file_name("claustrum-key")
                .join(format!("sealed-key-{scope}.json"));
            let installed = fs::read(&file).unwrap();
            let modified = fs::metadata(&file).unwrap().modified().unwrap();
            let (verified, plan) = preflight();
            let plan = plan.unwrap();
            assert!(plan.current_matches);
            complete_recover(
                verified,
                plan,
                |_, _| panic!("a scoped retry must not call install"),
                &mut stdout,
            )
            .unwrap();
            assert_eq!(
                stdout,
                format!("already_recovered {}\n", id.to_hex()).as_bytes()
            );
            assert_eq!(used(), 1);
            assert!(fs::read(&file).unwrap() == installed);
            assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(), modified);
            assert_eq!(fs::read(&marker).unwrap(), selected);
            assert!(!file.with_file_name("sealed-key.json").exists());
            let key = backend()
                .load_slot(&data, KeySlot::Current)
                .unwrap()
                .unwrap();
            let reopened =
                EncryptedStore::open_for_recovery(super::open_sqlite(&descriptor).unwrap(), key)
                    .unwrap();
            assert!(reopened.get(record_id).unwrap().payload.expose() == payload);
        }
    }

    #[cfg(unix)]
    mod export_publication {
        use super::super::{
            complete_create, finalize_export, fs, io, recovery, ChangePreflight, CliError,
            CreateForm, CreateOutput, EncryptedStore, ExportPhase, RecoveryKey, RecoveryRefusal,
            Secret,
        };
        use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
        use credentials_core::{
            audit::AuditOp,
            contract::{MODULE_ID, STORAGE_NAMESPACE},
            recovery::recovery_key_id,
            store::read_audit_read_only,
            test_support::TestTempDir,
            MasterKey,
        };
        use std::path::PathBuf;

        struct ExportFixture {
            store: EncryptedStore,
            db: PathBuf,
            folder: PathBuf,
            _root: TestTempDir,
        }

        impl ExportFixture {
            fn new(label: &str) -> Self {
                let root = TestTempDir::new(format!(
                    "recovery-export-publication-{label}-{}",
                    std::process::id()
                ));
                let db = root.join("store.db");
                let folder = root.join("publication");
                fs::create_dir(&folder).unwrap();
                let sqlite =
                    credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
                        module_id: MODULE_ID.into(),
                        storage_namespace: STORAGE_NAMESPACE.into(),
                        isolation: Isolation::Module,
                        backend: StorageBackend::Sqlite {
                            path: db.to_str().unwrap().into(),
                        },
                    })
                    .unwrap();
                let key = MasterKey::from_bytes([0x61; 32]);
                EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
                let store = EncryptedStore::open(sqlite, key).unwrap();
                Self {
                    store,
                    db,
                    folder,
                    _root: root,
                }
            }

            fn assert_audit(&self, key: &RecoveryKey, count: usize) {
                let rows = read_audit_read_only(&self.db, None).unwrap();
                assert_eq!(rows.len(), count);
                let id = recovery_key_id(key);
                for row in rows {
                    assert_eq!(row.op, AuditOp::RecoveryKeyExported.as_str());
                    assert_eq!(row.payload_hash.as_deref(), Some(id.as_str()));
                }
            }
        }

        #[test]
        fn recovery_create_output_failure_before_publication_preserves_each_forms_error() {
            struct BrokenOutput;

            impl io::Write for BrokenOutput {
                fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                    Err(io::ErrorKind::BrokenPipe.into())
                }

                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }

            for (label, form) in [("person", CreateForm::Person), ("lines", CreateForm::Lines)] {
                let fixture = ExportFixture::new(label);
                let data_dir = fixture.db.parent().unwrap();
                let result = complete_create(
                    data_dir,
                    &fixture.store,
                    ChangePreflight {
                        confirmed: false,
                        repair_pending: false,
                    },
                    CreateOutput {
                        replace: false,
                        form,
                    },
                    &mut BrokenOutput,
                    &mut io::sink(),
                );
                let error = result.unwrap_err();
                let error = match (form, error) {
                    (CreateForm::Person, CliError::RecoveryNotSaved(cause)) => *cause,
                    (CreateForm::Lines, direct @ CliError::Io(_)) => direct,
                    _ => panic!("wrong error for {label} output failure"),
                };
                assert!(
                    matches!(error, CliError::Io(reason) if reason == "could not write recovery key output")
                );
                assert!(!data_dir.join("recovery").exists());
                assert!(read_audit_read_only(&fixture.db, None).unwrap().is_empty());
            }
        }

        #[test]
        fn recovery_create_person_form_keeps_words_if_publish_failed_after_rename() {
            let fixture = ExportFixture::new("after-rename");
            let data_dir = fixture.db.parent().unwrap();
            let _fault = recovery::inject_wrap_file_fault(
                data_dir,
                recovery::WrapFileFault::ParentSyncAfterRename,
            );
            let result = complete_create(
                data_dir,
                &fixture.store,
                ChangePreflight {
                    confirmed: false,
                    repair_pending: false,
                },
                CreateOutput {
                    replace: false,
                    form: CreateForm::Person,
                },
                &mut io::sink(),
                &mut io::sink(),
            );
            assert!(matches!(
                result,
                Err(CliError::Recovery {
                    code: RecoveryRefusal::RecoveryOutcomeUnknown,
                    ..
                })
            ));
            let status = recovery::read_status(data_dir).unwrap();
            assert!(status.change_pending);
            assert!(status.key_id.is_none());
        }

        #[test]
        fn recovery_export_write_and_sync_failures_remove_only_the_created_file_and_keep_audit() {
            let fixture = ExportFixture::new("write-sync");
            let dest = fixture.folder.join("export");
            let other = fixture.folder.join("other");
            fs::write(&other, b"unrelated").unwrap();
            let key = RecoveryKey::new([0x62; 32]);
            let password = Secret::new("test-only passphrase".into());
            for (index, fault) in [
                ExportPhase::Write,
                ExportPhase::SyncFile,
                ExportPhase::SyncParent,
            ]
            .into_iter()
            .enumerate()
            {
                let mut reached = false;
                let result = finalize_export(&fixture.store, &key, &password, &dest, |phase| {
                    if phase != fault {
                        return Ok(());
                    }
                    reached = true;
                    let size = fs::metadata(&dest).unwrap().len();
                    assert_eq!(size, if fault == ExportPhase::Write { 0 } else { 123 });
                    fixture.assert_audit(&key, index + 1);
                    Err(io::Error::other("injected publication failure"))
                });
                assert!(reached);
                assert!(matches!(
                    result,
                    Err(CliError::Recovery {
                        code: RecoveryRefusal::ExportWriteFailed,
                        ..
                    })
                ));
                assert!(!dest.exists());
                assert_eq!(fs::read_dir(&fixture.folder).unwrap().count(), 1);
                assert_eq!(fs::read(&other).unwrap(), b"unrelated");
                fixture.assert_audit(&key, index + 1);
            }
        }

        #[test]
        fn recovery_export_create_collision_leaves_the_winner_untouched_and_keeps_audit() {
            let fixture = ExportFixture::new("create-collision");
            let dest = fixture.folder.join("export");
            let key = RecoveryKey::new([0x62; 32]);
            let password = Secret::new("test-only passphrase".into());
            assert!(!dest.exists());
            let result = finalize_export(&fixture.store, &key, &password, &dest, |phase| {
                assert!(phase == ExportPhase::Create);
                fixture.assert_audit(&key, 1);
                fs::write(&dest, b"another process's bytes")
            });
            assert!(matches!(
                result,
                Err(CliError::Recovery {
                    code: RecoveryRefusal::ExportDestinationExists,
                    ..
                })
            ));
            assert_eq!(fs::read(&dest).unwrap(), b"another process's bytes");
            assert_eq!(fs::read_dir(&fixture.folder).unwrap().count(), 1);
            fixture.assert_audit(&key, 1);
        }

        #[test]
        fn recovery_export_other_create_failure_keeps_audit() {
            let fixture = ExportFixture::new("create-failure");
            let dest = fixture.folder.join("export");
            let key = RecoveryKey::new([0x62; 32]);
            let password = Secret::new("test-only passphrase".into());
            let result = finalize_export(&fixture.store, &key, &password, &dest, |phase| {
                assert!(phase == ExportPhase::Create);
                fs::remove_dir(&fixture.folder)
            });
            assert!(matches!(
                result,
                Err(CliError::Recovery {
                    code: RecoveryRefusal::ExportWriteFailed,
                    ..
                })
            ));
            assert!(!dest.exists());
            fixture.assert_audit(&key, 1);
        }
    }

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
            (CliError::PhoneFileNotMade(String::new()), 40),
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
            (PasskeySecretRequired, "passkey_secret_required", 29),
            (PasskeySecretUnexpected, "passkey_secret_unexpected", 30),
            (BackupVaultExists, "backup_vault_exists", 32),
            (BackupEngramUnavailable, "backup_engram_unavailable", 33),
            (BackupAccountFileInvalid, "backup_account_file_invalid", 34),
            (BackupDeclined, "backup_declined", 35),
            (BackupOutcomeUnknown, "backup_outcome_unknown", 36),
            (BackupComputerAmbiguous, "backup_computer_ambiguous", 37),
            (BackupVaultNotFound, "backup_vault_not_found", 38),
            (BackupRestoreFailed, "backup_restore_failed", 39),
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
