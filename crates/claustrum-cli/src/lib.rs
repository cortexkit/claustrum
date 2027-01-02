#![forbid(unsafe_code)]

//! The claustrum admin CLI (`ck auth`).
//!
//! This operator write surface is master-key-gated by STRUCTURE, not a
//! separate handshake, via two stacked gates. FIRST, it must RESOLVE the master key
//! (keychain / operator path) to open the encrypted store — and producing a valid
//! sealed record IS the proof of master-key possession (a caller without the key
//! cannot seal a record). SECOND, it takes the single-writer LEASE via
//! `open_sqlite`: if the daemon is running it holds the lease, so the CLI's acquire
//! fails and the operator is told to stop the daemon, making "while the daemon is
//! stopped" a structural precondition rather than an honor-system one. A plain route
//! consumer (transport key only, no master key, no lease) cannot reach these writes;
//! secret reads remain capability-gated on the consumer route.
//!
//! Every write goes through the epoch-fenced path and appends an audit-chain entry
//! (flagged as an admin write) atomically with the mutation. Bootstrap (first run)
//! mints a master key from the operating system's secure random generator into the
//! configured store.
//!
//! Commands:
//!
//! ```text
//!   bootstrap                                  provision a new master key
//!   unlock                                     open a vault behind a password
//!   key password                               set or change that password
//!   put       --id <id> [--payload-file <path|-> | --generate-hex <n>]
//!             [--kind api_key|dsn|opaque] [--expires-ms N] [--category <name>]... [--replace]
//!             cookie:<domain> records are always `CredentialKind::Cookie`, preserve
//!             `--payload-file` bytes exactly, and do not accept `--expires-ms`.
//!   mint-signing-key --id signing:<provider>[:<generation>] [--replace] [--audit-each-signature] [--operator-sign]
//!   public-key --id <id>
//!   sign --id <id> --payload-file <path|->
//!   import    --source opencode|pi|antigravity --id <id> --json <file>
//!   set-identity <id> --account-id <id> [--email <email>] [--org-name <name>] | --clear
//!   invalidate --id <id>
//!   rotate-master-key
//!   mint-handle --id <id>                      print a fresh handle (once)
//!   revoke-handle --handle <ckh_...> | --hash <hex>
//!   revoke-all-handles --id <id>
//!   grant --principal <id> --selector-kind <exact|category|audience> --selector <value>
//!       --operation <operation>
//!   revoke-grant --principal <id> --selector-kind <exact|category|audience> --selector <value>
//!       --operation <operation>
//!   grants
//!   audit [--limit N] | verify-audit [--store]
//! ```
//!
//! Storage location is resolved the same way the daemon resolves it; for the CLI
//! it is taken from `--data-dir` (the vault directory holding `store.db`).

use std::path::PathBuf;
use std::process::ExitCode;

use claustrum_outbound::{admin_refusal::AdminRefusal, data_home, engram_catalog, login_shared};
use cli_support::report::{self, reportln};
#[path = "cli_support/module_secret_cli.rs"]
mod module_secret_cli;
#[path = "cli_support/provider_cli.rs"]
mod provider_cli;

use provider_cli::{
    cmd_clear_condition, cmd_provider, cmd_provider_report, cmd_set_charge_basis, cmd_set_plan,
    cmd_set_providers, finish_provider_deposit, print_missing_provider_note, provider_set_op,
};

#[cfg(test)]
use provider_cli::parse_plan_since;

#[path = "cli_support/keys_cli.rs"]
mod keys_cli;

use keys_cli::{
    cmd_approve, cmd_bootstrap, cmd_mint_kem_key, cmd_mint_signing_key, cmd_rotate_master_key,
    cmd_sign,
};

#[path = "cli_support/key_cli.rs"]
mod key_cli;

#[path = "cli_support/command_paths.rs"]
mod command_paths;
#[path = "cli_support/credential_cli.rs"]
mod credential_cli;
#[path = "cli_support/help_pages.rs"]
mod help_pages;
#[cfg(test)]
mod printed_commands_tests;

use credential_cli::{
    attach_import_identity, build_import_record, cmd_import, cmd_invalidate, cmd_put,
    cmd_reactivate, cmd_reclassify, cmd_remove, cmd_set_category, cmd_set_identity,
    cmd_this_computer_only, has_gateway_flags, parse_gateway_header, IdentityFlags,
};

#[path = "cli_support/login_cli.rs"]
mod login_cli;

use login_cli::{cmd_login, cmd_logout, login_id_is_valid};

#[path = "cli_support/status_cli.rs"]
mod status_cli;

#[path = "cli_support/login_move_cli.rs"]
mod login_move_cli;

#[path = "cli_support/shared_copy_cli.rs"]
mod shared_copy_cli;

use status_cli::{
    cmd_audit, cmd_events, cmd_list, cmd_status, cmd_usable, cmd_verify_audit,
    cmd_verify_audit_store, format_ts_ms, parse_inventory, print_store_behind_note,
    print_unknown_charge_basis_note, request_admin_status, request_admin_status_with_schema,
};

#[cfg(test)]
use status_cli::{
    attach_inventory_creators, provider_store_behind_note, render_inventory_row, store_behind_note,
};

#[path = "cli_support/handles_cli.rs"]
mod handles_cli;

use handles_cli::{cmd_mint_handle, cmd_revoke_all_handles, cmd_revoke_handle};

#[path = "cli_support/grants_cli.rs"]
mod grants_cli;

use grants_cli::{
    cmd_categories, cmd_grant, cmd_grants, cmd_revoke_grant, parse_grants, print_read_grants,
    render_grant_reach,
};

#[path = "cli_support/enrollment_cli.rs"]
mod enrollment_cli;

use enrollment_cli::{cmd_enroll, live_enrollment_named, missing_pending_request};

#[path = "cli_support/admin_client.rs"]
mod admin_client;
#[path = "cli_support/api_key_login.rs"]
mod api_key_login;
#[path = "cli_support/browser_login.rs"]
mod browser_login;
#[allow(dead_code)]
mod cli_support;
#[cfg(not(unix))]
#[path = "cli_support/console_input.rs"]
mod console_input;
#[path = "cli_support/github_app_cli.rs"]
mod github_app_cli;
#[path = "cli_support/github_apps.rs"]
mod github_apps;
#[path = "cli_support/google_login.rs"]
mod google_login;
#[path = "cli_support/import_picker.rs"]
mod import_picker;
#[path = "cli_support/line_end.rs"]
mod line_end;
#[path = "cli_support/login_harness.rs"]
mod login_harness;
#[path = "cli_support/login_listener.rs"]
mod login_listener;
#[cfg(test)]
#[path = "cli_support/login_wire.rs"]
mod login_wire;
#[path = "cli_support/media_choice.rs"]
mod media_choice;
#[path = "cli_support/password_cli.rs"]
mod password_cli;
#[path = "cli_support/provider_login.rs"]
mod provider_login;
#[path = "cli_support/put_prompt.rs"]
mod put_prompt;
#[path = "cli_support/recovery_cli.rs"]
mod recovery_cli;
mod recovery_transfer;
#[path = "cli_support/route_client.rs"]
mod route_client;

use cortexkit_lease::LeaseError;
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor, StoreError};
use credentials_core::admin_ops::{
    AdminAuditOp, AdminOpBody, StoreMode, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2,
    ADMIN_OP_SCHEMA_V3,
};
use credentials_core::catalog::{
    default_provider_ids as catalog_default_provider_ids, login_provider, DeviceKind, LoginProvider,
};
use credentials_core::contract::{MODULE_ID, STORAGE_NAMESPACE};
use credentials_core::credential_id::{default_refresh_adapter, parse_credential_id, AuthMethod};
use credentials_core::http::ensure_tls_provider;
use credentials_core::key::MasterKey;
use credentials_core::record::{CredentialKind, RecordIdentity, VaultRecord};
use credentials_core::recovery::RecoveryRotationError;
use credentials_core::resolver::{
    self, Custody, CustodyOperation, KeySource, MasterKeyError, ResolverConfig,
};
use credentials_core::store::{
    EncryptedStore, GrantOperation, SelectorKind, SetCategoryMode, SetProvidersMode, StoreOpError,
};
use login_shared::{store_op, DepositError, ReservedDefaultProviderId};
use recovery_cli::RecoveryRefusal;
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;

/// Run the command with this process's arguments. `version` is what `--version` prints.
/// Protecting the process comes first, before any argument or file is read.
pub fn main(version: &'static str) -> ExitCode {
    ensure_tls_provider();
    if let Err(error) = credentials_core::harden_process() {
        return finish(Err(CliError::Io(format!(
            "process hardening failed: {error}"
        ))));
    }
    finish(run(version))
}

fn finish(result: Result<(), CliError>) -> ExitCode {
    finish_with(result, &mut |line| eprintln!("{line}"))
}

fn finish_with(result: Result<(), CliError>, print: &mut impl FnMut(&str)) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::SecretSwitchNotReady) => ExitCode::FAILURE,
        Err(CliError::Reported(code)) => code,
        Err(CliError::WithHint { error, hint }) => {
            let status = finish_with(Err(*error), print);
            print(&hint);
            status
        }
        Err(e) => {
            if matches!(
                e,
                CliError::Recovery { .. }
                    | CliError::RecoveryNotSaved(_)
                    | CliError::Approval(_)
                    | CliError::PhoneRequest(_)
                    | CliError::PhoneFileNotMade(_)
                    | CliError::PhoneRequestIndeterminate
                    | CliError::PhoneWaitInterrupted
            ) {
                print(&e.to_string());
            } else {
                print(&format!("error: {e}"));
            }
            // RESTATE A USAGE REFUSAL AFTER THE HELP PAGE, because the help page is
            // longer than the refusal and buries it.
            //
            // A usage error prints `error: <what was wrong>` and then the verb's whole
            // help text, so the LAST thing on screen is a global-flags footer that looks
            // like ordinary help output. Transcripts are routinely captured with `tail`,
            // and a reader seeing only the tail cannot tell a refusal from a successful
            // run followed by a hint.
            //
            // The exit code alone does not settle it: a wrong flag shape exits 1 with the
            // error on stderr and nothing on stdout, so the CLI fails closed, but a reader
            // of a tailed transcript sees only the help footer and cannot tell whether the
            // command ran.
            //
            // So the exit code was always honest and the rendering was not. One line at
            // the end costs nothing and makes a tailed transcript self-describing.
            // ONLY WHEN SOMETHING CAME BETWEEN. An unconditional restatement would print
            // a one-line refusal twice with a blank line between:
            //
            //     error: --id is required
            //
            //     error: --id is required — nothing ran, nothing changed.
            //
            // The reasoning above is about a refusal BURIED by a help page. When the error
            // body is a single line there is nothing to bury it, the reader has the first
            // line in view, and the echo reads as a second, different failure. Every verb
            // with a required flag renders this way, so the noise would be the common case
            // and the case the restatement is for is the rare one.
            if let CliError::Usage(m) = &e {
                let mut lines = m.lines();
                let first = lines.next().unwrap_or("invalid usage");
                if lines.next().is_some() {
                    print(&format!("\nerror: {first} — nothing ran, nothing changed."));
                }
            }
            e.exit_code()
        }
    }
}

/// A CLI error with a meaningful process exit code so scripting can distinguish
/// "daemon is running" (try again later) from a usage/IO error.
#[derive(Debug)]
enum CliError {
    /// A secrets switch dry run found the vault not ready; its report is already printed.
    SecretSwitchNotReady,
    /// A command with independent results already printed each one.
    Reported(ExitCode),
    Usage(String),
    OwnClient(credentials_core::own_client::Error),
    /// The daemon holds the lease. The payload says whether a route path EXISTS for
    /// the refused verb, because the remedy differs and a wrong one is worse than
    /// none: an operator told to retry with `--subc` on a verb that has no admin op
    /// gets the identical error again and reasonably concludes the vault is broken.
    /// For `rotate-master-key` that happens during a key compromise, which is the
    /// worst possible moment to be sent through a door that is not there.
    DaemonRunning {
        route_path_exists: bool,
    },
    /// The vault's writer lock can't be taken because its folder can't be written to: the disk
    /// is full or read-only. It holds the system's reason.
    FolderNotWritable(String),
    /// The vault module is restarting or starting. Exit 3, like DaemonRunning:
    /// the daemon is up and still holds the lease, so scripts already key off
    /// that code — only the message changes, from "stop the daemon" to the
    /// try-again wording carried here.
    VaultRestarting(String),
    /// The running vault is closed because its key is missing or its password wasn't
    /// entered. Exit 4, as for a stopped vault whose key can't be read.
    VaultClosed(String),
    /// `recover` needs the vault stopped. The sentence repeats the folder that the person
    /// named with `--data-dir`. Exit 3, like DaemonRunning.
    RecoverWhileRunning(Option<PathBuf>),
    KeyPasswordWhileRunning,
    /// The master key could not be resolved (locked / absent / wrong).
    MasterKey(MasterKeyError),
    /// Nothing on this computer keeps a key safe without a password. Nothing was written.
    PasswordNeeded,
    /// `bootstrap --replace-empty` found a vault that isn't provably empty.
    VaultNotEmpty,
    ScopedVaultMove,
    VaultInRoaming(PathBuf),
    Recovery {
        code: RecoveryRefusal,
        detail: Option<std::borrow::Cow<'static, str>>,
    },
    /// `recovery-key create` showed words to a person and then could not commit them.
    /// It renders as one sentence telling them to discard the words, and keeps the
    /// exit code of the failure it wraps.
    RecoveryNotSaved(Box<CliError>),
    PhoneRequest(String),
    PhoneFileNotMade(String),
    PhoneRequestIndeterminate,
    PhoneWaitInterrupted,
    Store(StoreOpError),
    StoreOpen(StoreError),
    Io(String),
    /// The running module refused an admin op (auth/gate/store error). Terminal.
    RouteRefused(String),
    /// A status report (from the running module or from this CLI's own lease-free read)
    /// failed this CLI's shape or ordering check. Nobody refused anything: the report
    /// arrived and this side would not trust it, so the wording must not blame the module.
    StatusReportInvalid(String),
    /// THIS CLIENT could not prepare the op: nothing was dispatched, and the module
    /// was never asked. Terminal for the same reason as `RouteRefused` (the offline
    /// path needs the same master key), but the operator's next move is local.
    LocalFailure(String),
    /// An admin op was dispatched to the running module but its outcome is unknown
    /// (connection dropped after send). The op may have committed.
    RouteIndeterminate(String),
    /// A revoke found nothing live to revoke. It changed nothing, so a script must not
    /// carry on as if access had been removed: a mistyped value leaves the handle it
    /// meant serving. It has its own exit code so a script that revokes the same value
    /// twice on purpose can accept exactly this case.
    NothingRevoked(String),
    Approval(ApprovalRefusal),
    WithHint {
        error: Box<CliError>,
        hint: String,
    },
}

#[derive(Debug)]
enum ApprovalRefusal {
    Declined,
    /// Nobody was asked this time, because the last question was a moment ago. Holds how many
    /// milliseconds to wait, if the vault knows it.
    AskedTooSoon(Option<u64>),
    WrongPassword,
    Unavailable(String),
    Stale,
    RequiresVault,
}

#[cfg(test)]
#[test]
fn cli_error_hint_follows_the_original_refusal_and_preserves_its_exit_code() {
    let daemon_running = CliError::DaemonRunning {
        route_path_exists: false,
    };
    let daemon_message = format!("error: {daemon_running}");
    for (error, message, status) in [
        (
            RecoveryRefusal::BackupRestoreFailed.with_detail("could not restore"),
            "refused: backup_restore_failed\ncould not restore".to_owned(),
            39,
        ),
        (daemon_running, daemon_message, 3),
    ] {
        let hint = "use ck auth recover --data-dir '/vault'";
        let mut lines = Vec::new();
        let result = finish_with(Err(error.with_hint(hint.into())), &mut |line| {
            lines.push(line.to_owned());
        });
        assert_eq!(lines, [message, hint.into()]);
        assert_eq!(result, ExitCode::from(status));
    }
}

#[cfg(test)]
#[test]
fn only_a_held_lock_says_that_the_vault_is_running() {
    let held = || LeaseError::Held {
        key: cortexkit_lease::LeaseKey::new("claustrum", "sqlite", "default"),
    };
    for route in [false, true] {
        assert!(matches!(
            CliError::opening(StoreError::Lease(held()), route),
            CliError::DaemonRunning { route_path_exists } if route_path_exists == route
        ));
        // Taking the lock writes a counter, which a full disk refuses.
        let full = std::io::Error::from(std::io::ErrorKind::StorageFull);
        let reason = full.to_string();
        let error = CliError::opening(StoreError::Lease(LeaseError::Io(full)), route);
        assert_eq!(
            error.to_string(),
            format!(
                "The vault's folder can't be written to: {reason}. Check that the disk isn't \
                 full or read-only, and run the command again."
            )
        );
        assert_eq!(error.exit_code(), ExitCode::FAILURE);
    }
}

#[cfg(test)]
#[test]
fn cli_approval_unavailable_does_not_render_malformed_reason_details() {
    for (reason, shown) in [
        ("a".repeat(32), "a".repeat(32)),
        ("a".repeat(33), "provider_error".into()),
        (
            "provider_error\nmore details".into(),
            "provider_error".into(),
        ),
        (String::new(), "provider_error".into()),
    ] {
        let error =
            CliError::route_refused(format!("approval_unavailable/transient: reason={reason}"));
        assert_eq!(
            error.to_string(),
            format!("refused: approval_unavailable ({shown})")
        );
        assert_eq!(error.exit_code(), ExitCode::from(8));
    }
}

#[cfg(test)]
#[test]
fn a_question_that_was_not_asked_again_says_when_to_try_again() {
    for (detail, again) in [
        (", retry_after_ms=0", "Try again in 1 second."),
        (", retry_after_ms=1000", "Try again in 1 second."),
        (", retry_after_ms=1001", "Try again in 2 seconds."),
        (", retry_after_ms=90000", "Try again in 90 seconds."),
        (", retry_after_ms=90001", "Try again in 2 minutes."),
        (", retry_after_ms=600000", "Try again in 10 minutes."),
        ("", "Wait a few minutes, then try again."),
        (
            ", retry_after_ms=soon",
            "Wait a few minutes, then try again.",
        ),
    ] {
        let error = CliError::route_refused(format!(
            "approval_declined/permanent: reason=backoff{detail}"
        ));
        assert_eq!(
            error.to_string(),
            format!(
                "refused: approval_declined\n\
                 This computer asked you a moment ago, so it didn't ask again. {again}"
            ),
            "{detail}"
        );
        assert_eq!(error.exit_code(), ExitCode::from(7));
    }
    let wrong =
        CliError::route_refused("approval_declined/permanent: reason=not_authenticated".into());
    assert_eq!(
        wrong.to_string(),
        "refused: approval_declined\n\
         That password was wrong, so nothing was changed. Run the command again to be asked again."
    );
    assert_eq!(wrong.exit_code(), ExitCode::from(7));
    let declined = CliError::route_refused("approval_declined/permanent: reason=person".into());
    assert_eq!(declined.to_string(), "refused: approval_declined");
}

#[cfg(test)]
#[test]
fn cli_approval_unavailable_says_how_to_set_the_check_up() {
    let shown = |reason: &str| {
        CliError::route_refused(format!("approval_unavailable/transient: reason={reason}"))
            .to_string()
    };
    assert_eq!(
        shown("operator_prompt_setup_required"),
        "refused: approval_unavailable (operator_prompt_setup_required)\n\
         Verify it's you isn't set up on this computer; run `ck setup operator-prompt`."
    );
    assert_eq!(shown("timeout"), "refused: approval_unavailable (timeout)");
}

#[cfg(test)]
#[test]
fn vault_restarting_refuses_with_the_try_again_message_and_the_stopped_daemon_exit() {
    let error =
        CliError::VaultRestarting("the vault is restarting; try again in a few seconds".into());
    assert_eq!(error.exit_code(), ExitCode::from(3));
    assert_eq!(
        error.to_string(),
        "the vault is restarting; try again in a few seconds"
    );
}

impl CliError {
    /// Why the vault couldn't be opened for writing. Only a held lease means that it runs.
    fn opening(error: StoreError, route_path_exists: bool) -> Self {
        match error {
            StoreError::Lease(LeaseError::Held { .. }) => Self::DaemonRunning { route_path_exists },
            StoreError::Lease(LeaseError::Io(reason)) => {
                Self::FolderNotWritable(reason.to_string())
            }
            other => Self::StoreOpen(other),
        }
    }

    fn with_hint(self, hint: String) -> Self {
        Self::WithHint {
            error: Box::new(self),
            hint,
        }
    }

    fn route_refused(message: String) -> Self {
        if message == "id_in_use/permanent" {
            return Self::Store(StoreOpError::McpIdInUse);
        }
        Self::route_approval_refusal(&message).unwrap_or(Self::RouteRefused(message))
    }

    fn route_approval_refusal(message: &str) -> Option<Self> {
        let refusal = match message {
            "approval_declined/permanent" | "approval_declined/permanent: reason=person" => {
                ApprovalRefusal::Declined
            }
            "approval_declined/permanent: reason=not_authenticated" => {
                ApprovalRefusal::WrongPassword
            }
            "approval_stale/transient" => ApprovalRefusal::Stale,
            "approval_unavailable/transient" => {
                ApprovalRefusal::Unavailable("provider_error".into())
            }
            message => {
                if let Some(wait) =
                    message.strip_prefix("approval_declined/permanent: reason=backoff")
                {
                    let wait = wait.strip_prefix(", retry_after_ms=");
                    return Some(Self::Approval(ApprovalRefusal::AskedTooSoon(
                        wait.and_then(|wait| wait.parse().ok()),
                    )));
                }
                let reason = message.strip_prefix("approval_unavailable/transient: ")?;
                let reason = reason.strip_prefix("reason=").filter(|reason| {
                    (1..=32).contains(&reason.len())
                        && reason
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                });
                ApprovalRefusal::Unavailable(reason.unwrap_or("provider_error").into())
            }
        };
        Some(Self::Approval(refusal))
    }

    fn offline_admin_error(error: StoreOpError) -> Self {
        match error {
            StoreOpError::ApprovalRequiresVault => Self::Approval(ApprovalRefusal::RequiresVault),
            error => Self::Store(error),
        }
    }

    /// Why the admin op was refused, the same whether the running vault or this command
    /// itself applied it. `None` when nothing refused the op, or when no reader singles
    /// this store error out.
    fn admin_refusal(&self) -> Option<AdminRefusal> {
        match self {
            Self::Store(error) => AdminRefusal::of_store(error),
            Self::RouteRefused(message) => Some(AdminRefusal::read(message)),
            _ => None,
        }
    }

    fn is_already_exists(&self) -> bool {
        self.admin_refusal() == Some(AdminRefusal::AlreadyExists)
    }

    fn exit_code(&self) -> ExitCode {
        match self {
            CliError::Reported(code) => *code,
            CliError::WithHint { error, .. } | CliError::RecoveryNotSaved(error) => {
                error.exit_code()
            }
            CliError::DaemonRunning { .. } => ExitCode::from(3),
            // A restarting vault holds the lease like a running one, so the
            // code stays 3 — only the message changes to "try again".
            CliError::VaultRestarting(_)
            | CliError::RecoverWhileRunning(_)
            | CliError::KeyPasswordWhileRunning => ExitCode::from(3),
            CliError::MasterKey(MasterKeyError::PasswordTooShort) => ExitCode::from(51),
            CliError::MasterKey(MasterKeyError::WrongPassword(_)) => ExitCode::from(52),
            CliError::MasterKey(_) | CliError::VaultClosed(_) => ExitCode::from(4),
            CliError::PasswordNeeded => ExitCode::from(50),
            CliError::VaultNotEmpty => ExitCode::from(53),
            CliError::ScopedVaultMove => ExitCode::from(54),
            CliError::VaultInRoaming(_) => ExitCode::from(41),
            // A dispatched-but-unknown outcome gets its own code so a script does not
            // treat it as a clean failure and blindly retry a possibly-committed op.
            CliError::RouteIndeterminate(_) | CliError::PhoneRequestIndeterminate => {
                ExitCode::from(5)
            }
            CliError::NothingRevoked(_) => ExitCode::from(6),
            CliError::Recovery { code, .. } => ExitCode::from(*code as u8),
            CliError::PhoneFileNotMade(_) => ExitCode::from(40),
            CliError::PhoneWaitInterrupted => ExitCode::from(130),
            CliError::Approval(
                ApprovalRefusal::Declined
                | ApprovalRefusal::AskedTooSoon(_)
                | ApprovalRefusal::WrongPassword,
            ) => ExitCode::from(7),
            CliError::Approval(ApprovalRefusal::Unavailable(_) | ApprovalRefusal::Stale) => {
                ExitCode::from(8)
            }
            CliError::Approval(ApprovalRefusal::RequiresVault) => ExitCode::from(9),
            _ => ExitCode::FAILURE,
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::SecretSwitchNotReady => {
                f.write_str("this vault is not ready to switch secret permissions")
            }
            CliError::Reported(_) => f.write_str("a reported check failed"),
            CliError::WithHint { error, hint } => write!(f, "{error}\n{hint}"),
            CliError::Usage(m) => write!(f, "{m}"),
            CliError::OwnClient(error) => write!(f, "{error}"),
            // NAME THE FIX, not just the cause. This refusal is the one moment a
            // caller is guaranteed to be reading, and the old text offered only
            // "stop the daemon" -- which is the WORSE of the two remedies and the
            // only one it mentioned. Routing through the running module needs no
            // downtime and is what an operator almost always wants; it was documented
            // under `help overrides`, i.e. exactly where someone who does not yet know
            // the flag exists will not look.
            CliError::DaemonRunning {
                route_path_exists: true,
            } => f.write_str(
                "the credentials daemon is running (holds the single-writer lease). \
                 Either commit through it with --subc <connection-file> (no downtime), \
                 or stop the daemon to use the offline path.",
            ),
            CliError::DaemonRunning {
                route_path_exists: false,
            } => f.write_str(
                "the credentials daemon is running (holds the single-writer lease), and \
                 this verb has no route path — it can only run offline. Stop the daemon \
                 (ck module stop claustrum), run it, then start the daemon again. \
                 --subc will NOT help here.",
            ),
            CliError::FolderNotWritable(reason) => write!(
                f,
                "The vault's folder can't be written to: {reason}. Check that the disk isn't \
                 full or read-only, and run the command again."
            ),
            // A restarting vault holds the lease too, but "stop the daemon" is the
            // wrong remedy for a daemon that is already on its way back.
            CliError::VaultRestarting(m) | CliError::VaultClosed(m) => f.write_str(m),
            CliError::KeyPasswordWhileRunning => f.write_str(
                "Stop the vault first: ck module stop claustrum. Then run ck auth key password \
                 again, and start it with ck module start claustrum.",
            ),
            CliError::RecoverWhileRunning(folder) => {
                f.write_str("Stop the vault first: ck module stop claustrum. Then run ck auth recover")?;
                if let Some(folder) = folder {
                    write!(f, " --data-dir {}", resolver::shell_quoted(folder))?;
                }
                f.write_str(" again, and start it with ck module start claustrum.")
            }
            CliError::MasterKey(MasterKeyError::NotBootstrapped) => write!(
                f,
                "master key: no master key has been provisioned; run `ck auth bootstrap` for a \
                 new vault, or `ck auth key status` to see where the key of this one should be. \
                 If you use a key file, check the path in --key-path"
            ),
            // Whole sentences for a person; "master key" would only add a word to look up.
            CliError::MasterKey(
                e @ (MasterKeyError::PasswordNeeded
                | MasterKeyError::PasswordTooShort
                | MasterKeyError::WrongPassword(_)),
            ) => write!(f, "{e}"),
            // Also how a sandbox that closes the vault's folder shows itself.
            CliError::MasterKey(MasterKeyError::Io(e))
                if e.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                write!(
                    f,
                    "this command isn't allowed to read the vault's folder or its key ({e}). \
                     Run it in your own terminal, as the account that the vault belongs to. \
                     `ck auth` doesn't work in a Fonso's sandbox: the Fonso needs your \
                     permission to run it outside"
                )
            }
            CliError::MasterKey(e) => write!(f, "master key: {e}"),
            CliError::PasswordNeeded => f.write_str(
                "this computer can't keep the vault's key safe by itself, so the vault needs \
                 a password, which `ck setup claustrum` asks you for (nothing was written)",
            ),
            CliError::VaultNotEmpty => f.write_str(
                "This vault isn't empty, so it was left as it is. If its password is lost, use \
                 your recovery key: ck auth recover.",
            ),
            CliError::ScopedVaultMove => f.write_str(
                "this vault and its key cannot be moved aside; recover into another empty folder instead",
            ),
            CliError::VaultInRoaming(path) => write!(
                f,
                "the Windows vault is still in the Roaming folder ({}). \
                 For steps to move it to Local, run `{}`",
                path.display(),
                data_home::ROAMING_HELP
            ),
            CliError::Recovery { code, detail } => {
                write!(f, "refused: {}", code.name())?;
                if let Some(detail) = detail {
                    write!(f, "\n{detail}")?;
                }
                Ok(())
            }
            CliError::RecoveryNotSaved(error) => write!(
                f,
                "Not saved: {error}. Throw these words away and run the command again."
            ),
            CliError::PhoneRequest(m) | CliError::PhoneFileNotMade(m) => f.write_str(m),
            CliError::PhoneRequestIndeterminate => f.write_str(
                "The request may have reached the vault; check your phone before running the command again",
            ),
            CliError::PhoneWaitInterrupted => {
                f.write_str("Stopped waiting; the card stays on the phone")
            }
            CliError::Store(StoreOpError::ConditionHomeOwned) => {
                f.write_str("condition_home_owned/permanent")
            }
            CliError::Store(e) => write!(f, "{e}"),
            CliError::StoreOpen(e) => write!(f, "{e}"),
            CliError::Io(m) => write!(f, "{m}"),
            CliError::RouteRefused(m) => {
                // This refusal is a text for the person; the code before it is for programs.
                match m.strip_prefix("credential_id_is_remote/permanent: ") {
                    Some(text) => f.write_str(text),
                    None => write!(f, "the vault refused this: {m}"),
                }
            }
            CliError::StatusReportInvalid(m) => {
                write!(f, "the status report failed this CLI's check: {m}")
            }
            // NAMES THIS SIDE, because the operator's next move depends on which machine
            // is at fault and the old wording sent them to the wrong one. Nothing was
            // dispatched, so there is no module state to inspect and no wire error to
            // look up -- the fix is here.
            CliError::LocalFailure(m) => write!(
                f,
                "could not prepare the op on this side (nothing was sent): {m}"
            ),
            CliError::RouteIndeterminate(m) => write!(f, "{m}"),
            CliError::NothingRevoked(m) => write!(f, "{m}"),
            CliError::Approval(ApprovalRefusal::Declined) => f.write_str("refused: approval_declined"),
            CliError::Approval(ApprovalRefusal::AskedTooSoon(wait)) => {
                write!(f, "refused: approval_declined\n{}", asked_too_soon(*wait))
            }
            CliError::Approval(ApprovalRefusal::WrongPassword) => {
                write!(f, "refused: approval_declined\n{WRONG_PASSWORD}")
            }
            CliError::Approval(ApprovalRefusal::Unavailable(reason)) => {
                write!(f, "refused: approval_unavailable ({reason})")?;
                match verify_refusal_sentence(reason) {
                    Some(sentence) => write!(f, "\n{sentence}"),
                    None => Ok(()),
                }
            }
            CliError::Approval(ApprovalRefusal::Stale) => f.write_str("refused: approval_stale"),
            CliError::Approval(ApprovalRefusal::RequiresVault) => f.write_str(
                "refused: approval_requires_vault: this change gives something new access and needs \
                 you to verify it's you; start the vault module and run the command again",
            ),
        }
    }
}

/// Linux asks for this computer's password.
const WRONG_PASSWORD: &str =
    "That password was wrong, so nothing was changed. Run the command again to be asked again.";

/// The service had asked a moment before without a yes, and asks again only after a wait.
pub(crate) fn asked_too_soon(retry_after_ms: Option<u64>) -> String {
    let again = match retry_after_ms.map(|wait| wait.div_ceil(1000).max(1)) {
        Some(1) => "Try again in 1 second.".into(),
        Some(seconds @ 2..=90) => format!("Try again in {seconds} seconds."),
        Some(seconds) => format!("Try again in {} minutes.", seconds.div_ceil(60)),
        None => "Wait a few minutes, then try again.".into(),
    };
    format!("This computer asked you a moment ago, so it didn't ask again. {again}")
}

/// What to do when nobody could be asked "Verify it's you", as a whole sentence. `None` for a
/// reason that says nothing about how this computer is set up.
fn verify_refusal_sentence(reason: &str) -> Option<String> {
    // The service gives this reason at one safety level only, so its name can be said.
    if reason == "app_only" {
        return Some(
            "At the safety level Locked, only the Alfonso app can make this change. If \
             Alfonso doesn't offer it, lower the safety level there first."
                .into(),
        );
    }
    let sentence = subc_control::operator_prompt::refusal_sentence(reason)?;
    let mut rest = sentence.chars();
    let first = rest.next()?;
    Some(format!("{}{}.", first.to_uppercase(), rest.as_str()))
}

impl std::error::Error for CliError {}

impl From<RecoveryRotationError> for CliError {
    fn from(error: RecoveryRotationError) -> Self {
        match error {
            RecoveryRotationError::KeyUnreadable { pending } => {
                RecoveryRefusal::RecoveryKeyUnreadable.with_detail(if pending {
                    recovery_cli::UNFINISHED_REPAIR
                } else {
                    "the kept recovery key is unreadable: run ck auth recovery-key create --replace"
                })
            }
            RecoveryRotationError::Custody(error) => Self::MasterKey(error),
            RecoveryRotationError::Store(error) => Self::Store(error),
            other => Self::Io(other.to_string()),
        }
    }
}

#[cfg(test)]
#[test]
fn rotation_recovery_refusal_names_the_repair_and_exits_19() {
    for (pending, repair) in [
        (false, "ck auth recovery-key create --replace"),
        (
            true,
            "ck auth recovery-key create --replace --discard-pending",
        ),
    ] {
        let error = CliError::from(RecoveryRotationError::KeyUnreadable { pending });
        assert_eq!(error.exit_code(), ExitCode::from(19));
        let message = error.to_string();
        assert_eq!(
            message.lines().next(),
            Some("refused: recovery_key_unreadable")
        );
        assert_eq!(message.split_once(": run ").unwrap().1, repair);
    }
}

struct GlobalArgs {
    data_dir: PathBuf,
    key_source: KeySource,
    custody: Custody,
    /// The subc connection file, from `--subc`. When present, an admin WRITE is
    /// committed through the RUNNING module over the route plane (zero-downtime,
    /// master-key challenge-response); when absent, writes take the offline lease
    /// path (daemon must be stopped). Read commands ignore it.
    subc_conn: Option<PathBuf>,
}

fn run(version: &'static str) -> Result<(), CliError> {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| CliError::Usage("arguments must be valid UTF-8".into()))
        })
        .collect::<Result<_, _>>()?;
    run_args(args, version)
}

fn run_args(args: Vec<String>, version: &str) -> Result<(), CliError> {
    report::begin_invocation();
    // Bare `ck auth` prints the short verb table to stdout and exits 0 — showing
    // usage is not an error (no `error:` prefix, no stderr).
    if args.is_empty() {
        return reportln!("{}", usage_short());
    }
    // THE `ck` DISPATCHER'S OPT-IN PROBE. Until this answers, `ck auth …` refuses as
    // "not a command" and this binary is absent from `ck --help`.
    //
    // Opting in is needed because `ck setup` places module programs in the same PATH
    // directory: a dispatcher that exec'd ANY `ck-*` would run, say, a module program
    // that starts in stdio mode and waits on a pipe. Opting in is the right
    // shape — a binary that happens to be named `ck-something` is not thereby a command.
    //
    // CONTRACT, and every clause is load-bearing because the dispatcher enforces it:
    // exit 0, within 2 seconds, EXACTLY ONE non-empty line on stdout. Answered here as
    // the very first thing `run` does, before argument parsing, config or any file
    // touch, so the deadline cannot be missed on a slow or misconfigured host — a
    // headline that needed the vault to be readable would fail the probe on exactly the
    // machines where an operator most needs `ck auth` to exist.
    if args.as_slice() == ["--ck-domain"] {
        return report::required(b"provider-credential vault: login, list, put, grants\n");
    }
    if args.as_slice() == ["--causes"] {
        return report::required(include_bytes!("../../../causes-claustrum.json"));
    }
    if args.as_slice() == ["--version"] || args.as_slice() == ["-V"] {
        // The package version alone cannot identify a build -- it is a constant that
        // has not moved in the project's lifetime. The revision is what answers "which
        // ck-auth", and it is `unknown` unless this came from the release script.
        cortexkit_cli_output::outln!(
            "ck-auth {} ({})",
            version,
            credentials_core::contract::BUILD_REV
        );
        return Ok(());
    }
    if let Some(page) = requested_help(&args) {
        return reportln!("{}", page?);
    }

    let Invocation {
        command,
        args,
        globals,
        options,
    } = parse_invocation(args)?;

    if command == "help" {
        return reportln!("{}", explicit_help_page(&args)?);
    }

    if command == "recovery-key" {
        return recovery_cli::cmd_recovery_key(&args, &globals, &options);
    }
    if command == "recover" {
        if options.has_flag("--from-backup") {
            return cli_support::backup_recover::cmd_recover(&globals, &options);
        }
        return recovery_cli::cmd_recover(&globals, &options);
    }
    if command == "verify-audit" && options.has_flag("--store") {
        return cmd_verify_audit_store(&globals);
    }
    if command == "bootstrap" {
        return if options.has_flag(password_cli::STDIN_FLAG) {
            password_cli::cmd_bootstrap(&globals, &options)
        } else {
            cmd_bootstrap(&globals, &options)
        };
    }
    if command == "key" && args.first().is_some_and(|what| what == "status") {
        return key_cli::cmd_key(&globals, &args, &options);
    }
    let global = match resolve_globals(&globals) {
        Err(error) if command == "github-app" => {
            return Err(github_app_cli::could_not_start(&args, error));
        }
        global => global?,
    };

    match command.as_str() {
        "unlock" => password_cli::cmd_unlock(&global, &options),
        "key" => password_cli::cmd_key_password(&global, &options),
        "put" => cmd_put(&global, &args, options),
        "mint-signing-key" => cmd_mint_signing_key(&global, &args),
        "public-key" => keys_cli::cmd_public_key(&global, &args),
        "ssh-key" => cli_support::ssh_key::cmd_ssh_key(&global, &args),
        "sign" => cmd_sign(&global, &args, options.has_flag("--audit-seq")),
        "mint-kem-key" => cmd_mint_kem_key(&global, &args),
        "import" => cmd_import(&global, &args),
        "set-identity" => cmd_set_identity(&global, &args),
        "set-category" => cmd_set_category(&global, &args),
        "set-providers" => cmd_set_providers(&global, &args),
        "provider" => cmd_provider(&global, &args, options),
        "set-plan" => cmd_set_plan(&global, &args),
        "set-charge-basis" => cmd_set_charge_basis(&global, &args),
        "this-computer-only" => cmd_this_computer_only(&global, options),
        "clear-condition" => cmd_clear_condition(&global, &args),
        "reclassify" => cmd_reclassify(&global, &args),
        "login" => {
            if let Some(id) = cmd_login(&global, &args)? {
                login_harness::offer(&global, &args, &id);
            }
            Ok(())
        }
        "invalidate" => cmd_invalidate(&global, &args),
        "reactivate" => cmd_reactivate(&global, &args),
        "logout" => cmd_logout(&global, &args),
        "remove" => cmd_remove(&global, &args),
        "status" => cmd_status(&global, &args),
        "relay-key" => cli_support::relay_key_cli::cmd(&global, &args),
        "sync" => cli_support::sync_cli::cmd(&global, &args, &options),
        "rotate-master-key" => cmd_rotate_master_key(&global),
        "mint-handle" => cmd_mint_handle(&global, &args),
        "revoke-handle" => cmd_revoke_handle(&global, &args),
        "revoke-all-handles" => cmd_revoke_all_handles(&global, &args),
        "grant" => cmd_grant(&global, &args),
        "revoke-grant" => cmd_revoke_grant(&global, &args),
        "approve" => cmd_approve(&global, &args),
        "list" => cmd_list(&global, &args),
        "provider-report" => cmd_provider_report(&global, options),
        "grants" => cmd_grants(&global, &args),
        "categories" => cmd_categories(&global),
        "enroll" => cmd_enroll(&global, &args),
        "audit" => cmd_audit(&global, &args),
        "events" => cmd_events(&global, &args),
        "usable" => cmd_usable(&global),
        "verify-audit" => cmd_verify_audit(&global),
        "verify-github-apps" => github_apps::cmd_verify(&global),
        "github-app" => github_app_cli::cmd(&global, &args),
        "move" => login_move_cli::cmd_move(&global, &args),
        "transfer" => cli_support::federation_cli::cmd_transfer(&global, &args),
        "remote" => cli_support::federation_cli::cmd_remote(&global, &args),
        "member" => cli_support::federation_cli::cmd_member(&global, &args),
        "federation" => cli_support::federation_cli::cmd_federation(&global, &args),
        "secret" => cli_support::secret_cli::cmd_secret(&global, &args),
        "module-secret" => module_secret_cli::cmd_module_secret(&global, &args),
        "policy-root" => keys_cli::cmd_policy_root(&global, &args),
        other => Err(unknown_verb(other)),
    }
}

/// Move any global flags that appear BEFORE the verb to after it, so both orders work.
///
/// Each global flag takes a value, so the flag and the token following it move
/// together. Stops at the first token that is not a leading global flag, which is the
/// verb -- so flags written after the verb are untouched, and a bare `--data-dir` with
/// no value is left in place to be reported by the normal flag parser rather than
/// silently swallowed here.
#[derive(Debug, Default)]
struct ParsedOptions {
    values: std::collections::BTreeMap<String, String>,
    bools: std::collections::BTreeSet<String>,
}

impl ParsedOptions {
    fn optional(&self, flag: &str) -> Option<String> {
        self.values.get(flag).cloned()
    }

    fn required(&self, flag: &str) -> Result<String, CliError> {
        self.optional(flag)
            .ok_or_else(|| CliError::Usage(format!("{flag} is required")))
    }

    fn has_flag(&self, flag: &str) -> bool {
        self.bools.contains(flag)
    }
}

type FlagSpec = (&'static [&'static str], &'static [&'static str]);

fn verb_flags(command: &str, subcommand: &str) -> FlagSpec {
    match command {
        "recovery-key" => return recovery_cli::flag_spec(subcommand),
        "sync" => return cli_support::sync_cli::flag_spec(subcommand),
        "key" => return key_cli::flag_spec(subcommand),
        "github-app" => return github_app_cli::flag_spec(subcommand),
        "module-secret" => {
            return (
                module_secret_cli::value_flags(subcommand).unwrap_or(&[]),
                module_secret_cli::bool_flags(subcommand),
            )
        }
        "secret" => {
            return (
                cli_support::secret_cli::flag_spec(subcommand)
                    .map_or(&[][..], |(values, _)| values),
                cli_support::secret_cli::bool_flags(subcommand),
            )
        }
        "ssh-key" if subcommand == "allow" => return (&["--target"], &[]),
        _ => (),
    }
    let value_flags: &[&str] = match command {
        "put" => &[
            "--id",
            "--payload-file",
            "--generate-hex",
            "--category",
            "--kind",
            "--expires-ms",
            "--expected-hash",
            // github_app deposits only: the App JWT issuer. A flag handled in cmd_put
            // but missing HERE is rejected before cmd_put ever runs, so this list and
            // that handler have to move together.
            "--client-id",
            "--provider-id",
            "--gateway-base-url",
            "--gateway-auth-header",
            "--gateway-auth-scheme",
            "--gateway-header",
        ],
        "provider" => &[
            "--service",
            "--category",
            "--provider-id",
            "--host",
            "--auth-header",
            "--auth-scheme",
            "--fusiform-id",
        ],
        "mint-signing-key" | "mint-kem-key" | "public-key" => &["--id"],
        "sign" => &["--id", "--payload-file"],
        "import" => &[
            "--source",
            "--provider",
            "--id",
            "--json",
            "--adapter",
            "--account-id",
            "--email",
            "--org-name",
        ],
        "set-identity" => &["--account-id", "--email", "--org-name"],
        "set-category" => &["--set", "--add", "--remove"],
        "set-providers" => &["--id"],
        "set-plan" => &["--id", "--tier", "--since"],
        "set-charge-basis" => &["--id", "--basis", "--allowance", "--unit"],
        "this-computer-only" => &["--id"],
        "clear-condition" => &["--id"],
        "login" => &[
            "--provider",
            "--resource",
            "--approve-on",
            "--browser",
            "--id",
            "--client-id",
            "--client-secret-file",
            "--scope",
            "--payload-file",
            "--account",
            "--account-id",
            "--provider-id",
        ],
        "invalidate" | "reactivate" | "mint-handle" | "revoke-all-handles" | "remove" => &["--id"],
        "logout" => &["--provider", "--id"],
        "revoke-handle" => &["--handle", "--hash"],
        "enroll" => &["--request-id", "--name", "--display-name"],
        "approve" => &["--id", "--file", "--approver"],
        // `--prefix` stays in this table DELIBERATELY although it is refused. Removing it
        // would make an operator who types the old flag hit the generic
        // unknown-argument error, which says nothing about what replaced it. Listed
        // here, it reaches `parse_grant_selector`'s refusal, which names the successor
        // and explains why a former prefix is a category rather than an exact selector.
        "grant" | "revoke-grant" => &[
            "--principal",
            "--prefix",
            "--selector-kind",
            "--selector",
            "--operation",
        ],
        "audit" => &["--limit"],
        "events" => &["--limit"],
        "recover" => &["--recovery-file", "--account-file", "--computer"],
        "move" => &["--id", "--to"],
        "transfer" => &["--self", "--id", "--to", "--resume", "--from"],
        "remote" => &["--id", "--home"],
        "member" => &["--member", "--operation", "--id", "--category"],
        _ => &[],
    };
    // Boolean (valueless) flags accepted per command.
    let bool_flags: &[&str] = match command {
        "unlock" => &["--password-stdin", "--json"],
        "set-providers" => &["--set", "--add", "--remove"],
        "put" => &["--replace", "--this-computer-only"],
        "this-computer-only" => &["--off"],
        "mint-signing-key" => &["--replace", "--audit-each-signature", "--operator-sign"],
        "sign" => &["--audit-seq"],
        "mint-kem-key" => &["--replace"],
        "import" => &["--replace", "--clear-identity", "--replace-account"],
        "set-identity" | "set-plan" | "set-charge-basis" => &["--clear"],
        "reclassify" => &["--from-registry", "--force"],
        "login" => &[
            "--replace",
            "--no-listener",
            "--no-browser",
            "--device",
            "--json",
            "--replace-account",
        ],
        "transfer" => &["--replace"],
        "move" => &["--all", "--cancel", "--drop-handles", "--json"],
        "list" | "status" | "relay-key" => &["--json"],
        "verify-audit" => &["--store"],
        "grants" => &["--declared"],
        "provider-report" => &["--missing"],
        "enroll" => &[
            "--keep-grants",
            "--clear",
            "--grant-requested",
            "--no-grants",
        ],
        "bootstrap" => &["--check", "--json", "--password-stdin", "--replace-empty"],
        "recover" => &[
            "--passkey-secret-stdin",
            "--from-backup",
            "--set-aside",
            "--words-stdin",
            "--password-stdin",
        ],
        _ => &[],
    };
    (value_flags, bool_flags)
}

fn is_repeatable_value_flag(command: &str, subcommand: &str, flag: &str) -> bool {
    matches!(
        (command, subcommand, flag),
        (
            "put",
            _,
            "--category" | "--provider-id" | "--gateway-header"
        ) | ("provider", "set", "--category" | "--provider-id" | "--host")
            | ("login", _, "--provider-id" | "--scope")
            | ("ssh-key", "allow", "--target")
            | ("secret", "put", "--rule" | "--origin" | "--target")
            | (
                "secret",
                "edit",
                "--add-host" | "--remove-host" | "--add-origin" | "--remove-origin"
            )
            | ("secret", "switch", "--confirm-reader")
    )
}

const GLOBAL_FLAGS: &[&str] = &["--data-dir", "--subc", "--key-path"];
const HELP_FLAGS: &[&str] = &["--help", "-h"];

// Select help before checking values or duplicates: even a partially typed
// command must be able to explain itself without resolving any configuration.
fn requested_help(args: &[String]) -> Option<Result<String, CliError>> {
    if !args.iter().any(|arg| HELP_FLAGS.contains(&arg.as_str())) {
        return None;
    }
    let mut args = args.iter().map(String::as_str).peekable();
    let mut path = String::new();
    let mut explicit_help = false;
    let mut help = false;
    let mut reading_path = true;
    while let Some(arg) = args.next() {
        if HELP_FLAGS.contains(&arg) {
            help = true;
            continue;
        }
        if GLOBAL_FLAGS.contains(&arg) {
            if args.peek().is_some_and(|value| !value.starts_with('-')) {
                args.next();
            }
        } else if path.is_empty() {
            if arg == "help" && !explicit_help {
                explicit_help = true;
            } else if !arg.starts_with('-') {
                if explicit_help && arg == "windows-roaming" {
                    return Some(Ok(WINDOWS_ROAMING_HELP.into()));
                }
                if let Err(error) = check_verb(arg) {
                    return Some(Err(error));
                }
                path.push_str(arg);
            }
        } else if !explicit_help && path == "put" && arg == "--payload-file" {
            // This option takes a literal filename, even if it is named --help.
            args.next();
            reading_path = false;
        } else if reading_path {
            reading_path = append_subcommand(&mut path, arg);
        }
    }
    if !help {
        return None;
    }
    Some(Ok(match path.as_str() {
        "" if explicit_help => help_verb("help"),
        "" => usage_short(),
        _ => help_verb(&path),
    }))
}

fn explicit_help_page(args: &[String]) -> Result<String, CliError> {
    Ok(match args {
        [] => usage_short(),
        [verb] if verb == "overrides" => usage_short(),
        [topic] if topic == "windows-roaming" => WINDOWS_ROAMING_HELP.into(),
        [flag, ..] if flag.starts_with('-') => return Err(unexpected_arg("help", flag)),
        [verb, rest @ ..] => {
            check_verb(verb)?;
            let mut path = verb.clone();
            for arg in rest {
                if !append_subcommand(&mut path, arg) {
                    return Err(unexpected_arg(&path, arg));
                }
            }
            help_verb(&path)
        }
    })
}

fn append_subcommand(path: &mut String, word: &str) -> bool {
    if !command_paths::children(path).contains(&word) {
        return false;
    }
    path.push(' ');
    path.push_str(word);
    true
}

fn check_verb(verb: &str) -> Result<(), CliError> {
    let listed = ["\nverbs:\n", "\nsupport verbs:\n"]
        .into_iter()
        .any(|heading| {
            USAGE_SHORT
                .split_once(heading)
                .expect("usage includes both verb tables")
                .1
                .lines()
                .take_while(|line| !line.is_empty())
                .any(|line| line.split_whitespace().next() == Some(verb))
        });
    if listed || verb == "help" {
        Ok(())
    } else {
        Err(unknown_verb(verb))
    }
}

fn unknown_verb(verb: &str) -> CliError {
    let kind = if verb.starts_with('-') {
        "option"
    } else {
        "verb"
    };
    CliError::Usage(format!(
        "unknown {kind} '{}'; see `ck auth --help`",
        verb.escape_debug()
    ))
}

fn unexpected_arg(path: &str, arg: &str) -> CliError {
    let takes = path
        .strip_prefix("secret ")
        .and_then(|subpath| subpath.split_whitespace().next())
        .and_then(cli_support::secret_cli::flag_spec)
        .map_or_else(String::new, |(flags, _)| {
            if flags.is_empty() {
                "; it takes no flags".into()
            } else {
                format!("; it takes only {}", flags.join(", "))
            }
        });
    CliError::Usage(format!(
        "unexpected argument '{}' for '{path}'{takes}; see `ck auth {path} --help`\n\n{}",
        arg.escape_debug(),
        help_verb(path)
    ))
}

#[derive(Debug)]
struct Invocation {
    command: String,
    args: Vec<String>,
    globals: ParsedOptions,
    options: ParsedOptions,
}

fn parse_invocation(args: Vec<String>) -> Result<Invocation, CliError> {
    let mut args = args.into_iter();
    let mut globals = ParsedOptions::default();
    let command = loop {
        let arg = args
            .next()
            .ok_or_else(|| CliError::Usage("a command is required".into()))?;
        if !GLOBAL_FLAGS.contains(&arg.as_str()) {
            break arg;
        }
        let value = flag_value(&arg, &mut args, |next| {
            next.starts_with("--") || HELP_FLAGS.contains(&next)
        })?;
        insert_global(&mut globals, arg, value)?;
    };
    check_verb(&command)?;
    scan_verb_args(command, args, globals)
}

fn flag_value(
    flag: &str,
    args: &mut impl Iterator<Item = String>,
    is_flag: impl FnOnce(&str) -> bool,
) -> Result<String, CliError> {
    args.next()
        .filter(|value| !is_flag(value))
        .ok_or_else(|| CliError::Usage(format!("{flag} requires a value")))
}

fn insert_global(globals: &mut ParsedOptions, flag: String, value: String) -> Result<(), CliError> {
    if globals.values.contains_key(&flag) {
        return Err(CliError::Usage(format!(
            "unexpected repeated argument '{flag}'"
        )));
    }
    globals.values.insert(flag, value);
    Ok(())
}

fn scan_verb_args(
    command: String,
    mut input: impl Iterator<Item = String>,
    mut globals: ParsedOptions,
) -> Result<Invocation, CliError> {
    let mut options = ParsedOptions::default();
    let mut args = Vec::<String>::new();
    let help_command = command == "help";
    let mut path = command.clone();
    let mut depth = 0;
    let mut positional = false;
    while let Some(arg) = input.next() {
        if command == "recover" && arg.starts_with("--words-stdin=") {
            return Err(CliError::Usage("--words-stdin takes no value".into()));
        }
        let subcommand = args.first().map(String::as_str).unwrap_or_default();
        let (value_flags, bool_flags) = cli_support::secret_switch_cli::flag_spec(&path)
            .or_else(|| (path == "secret program list").then_some((&[][..], &["--json"][..])))
            .unwrap_or_else(|| verb_flags(&command, subcommand));
        if GLOBAL_FLAGS.contains(&arg.as_str()) {
            let value = flag_value(&arg, &mut input, |next| {
                next.starts_with("--") || HELP_FLAGS.contains(&next)
            })?;
            insert_global(&mut globals, arg, value)?;
            continue;
        }
        if value_flags.contains(&arg.as_str()) {
            if options.values.contains_key(&arg)
                && !is_repeatable_value_flag(&command, subcommand, &arg)
            {
                return Err(CliError::Usage(format!("{arg} given more than once")));
            }
            // A put payload path is documented to accept a literal flag-shaped filename.
            let literal_path = command == "put" && arg == "--payload-file";
            let value = flag_value(&arg, &mut input, |next| {
                !literal_path
                    && (GLOBAL_FLAGS.contains(&next)
                        || HELP_FLAGS.contains(&next)
                        || value_flags.contains(&next)
                        || bool_flags.contains(&next))
            })?;
            options
                .values
                .entry(arg.clone())
                .or_insert_with(|| value.clone());
            args.extend([arg, value]);
            continue;
        }
        if bool_flags.contains(&arg.as_str()) {
            options.bools.insert(arg.clone());
        } else if !help_command {
            let wants_child = !command_paths::children(&path).is_empty() && args.len() == depth;
            if wants_child && append_subcommand(&mut path, &arg) {
                depth += 1;
                args.push(arg);
                continue;
            }
            let allows_operand = match path.as_str() {
                "set-providers" => true,
                "relay-key" => true,
                "set-identity" | "set-category" => args.is_empty(),
                "transfer accept" | "transfer reject" | "federation self" | "ssh-key allow"
                | "ssh-key deny" | "secret home set" => !positional,
                // Let the secret parser check these operands without echoing any
                // text the operator may have pasted in place of secret input.
                "secret put" | "secret delete" | "secret edit" => true,
                "secret program list"
                | "secret program add"
                | "secret program confirm"
                | "secret program remove" => true,
                _ => false,
            };
            if wants_child || arg.starts_with("--") || !allows_operand {
                if path == "secret edit" {
                    let message = if arg.starts_with("--new-value=") {
                        "--new-value takes no argument; enter the value at the prompt"
                    } else {
                        "unexpected argument; see `ck auth secret edit --help`"
                    };
                    return Err(CliError::Usage(message.into()));
                }
                // Report unknown options by name, but never echo misplaced recovery words.
                if (matches!(command.as_str(), "recovery-key" | "recover" | "sync")
                    && !arg.starts_with('-'))
                    || (command == "secret" && depth != 0 && !arg.starts_with("--") && !wants_child)
                {
                    return Err(CliError::Usage(format!(
                        "unexpected argument at position {}; see `ck auth {path} --help`",
                        args.len() - depth + 1
                    )));
                }
                if command == "put" && (arg == "--payload" || arg.starts_with("--payload=")) {
                    return Err(CliError::Usage("--payload is no longer accepted: use --payload-file <path> or omit it for the hidden interactive prompt; see `ck auth put --help`".into()));
                }
                return Err(unexpected_arg(&path, &arg));
            }
            positional = true;
        }
        args.push(arg);
    }
    if !help_command {
        match command.as_str() {
            "module-secret" => module_secret_cli::guard_args(&args)?,
            "relay-key" => cli_support::relay_key_cli::guard_args(&args)?,
            "ssh-key" => {
                parse_ssh_key_op(&args)?;
            }
            "policy-root" => keys_cli::guard_policy_root_args(&args)?,
            "key" => key_cli::guard_args(&args)?,
            "bootstrap"
                if options.has_flag("--check") && options.has_flag(password_cli::STDIN_FLAG) =>
            {
                return Err(CliError::Usage(
                    "--check only looks; leave --password-stdin out".into(),
                ));
            }
            "bootstrap"
                if options.has_flag("--check")
                    && options.has_flag(keys_cli::REPLACE_EMPTY_FLAG) =>
            {
                return Err(CliError::Usage(
                    "--check only looks; leave --replace-empty out".into(),
                ));
            }
            "bootstrap" if options.has_flag("--json") && !options.has_flag("--check") => {
                return Err(CliError::Usage(
                    "--json requires --check; see `ck auth bootstrap --help`".into(),
                ));
            }
            "secret" => cli_support::secret_cli::guard_args(&args)?,
            "recovery-key" => recovery_cli::guard_args(&args, &options)?,
            "sync" => cli_support::sync_cli::guard_args(&args, &options)?,
            "recover" if options.has_flag("--words-stdin") => {
                let allowed = ["--words-stdin", password_cli::STDIN_FLAG];
                if args.len() > 1 + usize::from(options.has_flag(password_cli::STDIN_FLAG))
                    || args.iter().any(|arg| !allowed.contains(&arg.as_str()))
                    || !globals.values.is_empty()
                {
                    return Err(CliError::Usage(
                        "--words-stdin must be used alone with `ck auth recover`, or with \
                         --password-stdin"
                            .into(),
                    ));
                }
            }
            "recover" if options.has_flag(password_cli::STDIN_FLAG) => {
                return Err(CliError::Usage(
                    "--password-stdin needs --words-stdin with `ck auth recover`".into(),
                ));
            }
            "recover" if !options.has_flag("--from-backup") => {
                for flag in ["--account-file", "--computer"] {
                    if options.values.contains_key(flag) {
                        return Err(CliError::Usage(format!("{flag} requires --from-backup")));
                    }
                }
                recovery_cli::guard_input_flags(&options)?;
            }
            _ => (),
        }
    }
    Ok(Invocation {
        command,
        args,
        globals,
        options,
    })
}

#[cfg(test)]
fn reject_unknown_args(command: &str, args: &[String]) -> Result<ParsedOptions, CliError> {
    scan_verb_args(
        command.to_owned(),
        args.iter().cloned(),
        ParsedOptions::default(),
    )
    .map(|invocation| invocation.options)
}

/// The short verb table shown for bare `ck auth`, `ck auth help`, and an unknown
/// verb. Matches the `ck` dispatcher house style (compact verb + one-line
/// description); per-verb flags and semantics live in `help_verb`, reached via
/// `ck auth help <verb>`, so a bare invocation never dumps the full man page.
fn usage_short() -> String {
    USAGE_SHORT.to_string()
}

const USAGE_SHORT: &str = "ck auth — CortexKit provider-credential vault\n\
     \n\
     usage: ck auth <verb> [flags]\n\
     \n\
     verbs:\n\
           login               OAuth incl. MCP/Slack, keys; picker also enrolls gateways\n\
       logout              stop serving (picker with no flags at a terminal)\n\
        remove              delete a credential on every computer that syncs it\n\
         status              vault health, applied settings, recovery and inventory\n\
        list                credential inventory, token ends and gateway settings\n\
       provider-report     compare routing ids or list uncovered providers\n\
       provider            list, set or remove operator provider defaults\n\
       grants [--declared]  hand-made or declared grants (no secrets)\n\
       enroll              approve, label, list or revoke consumer enrollments\n\
       categories          which categories exist and what they cover\n\
       approve             record a master-key approval before a signing window\n\
         policy-root         show an existing policy signing root\n\
            put                 store or generate a secret; enroll gateway keys\n\
           mint-signing-key    generate and custody a new Ed25519 signing key\n\
           public-key          show an existing Ed25519 signing key's public half\n\
            ssh-key             allow or deny Fonsos' SSH use of a signing key\n\
           sign                sign payload bytes (use --audit-seq to include row seq)\n\
          mint-kem-key        generate and custody a new X25519 recipient key\n\
         import              import from opencode/pi/gemini-cli/antigravity\n\
         set-identity        attach non-secret account metadata to one credential\n\
         set-category        replace/add/remove authorization categories\n\
           set-providers       replace/add/remove catalog provider ids\n\
           set-plan            edit plan tier and start date (syncs for synced keys)\n\
           set-charge-basis    edit charge basis and monthly free allowance (syncs)\n\
           this-computer-only  keep a saved key off your other computers\n\
           clear-condition     clear a provider login condition\n\
          reclassify          apply registry category defaults atomically\n\
        mint-handle         mint a capability handle for a credential\n\
        revoke-handle       revoke one capability handle\n\
        revoke-all-handles  revoke every handle for a credential\n\
        grant               grant a module or consumer an explicit selector\n\
        revoke-grant        revoke an exact/category/audience grant\n\
       invalidate          mark a credential needs-reauth\n\
       reactivate          clear needs-reauth without replacing the secret\n\
       audit               print the audit chain\n\
       events              why credentials failed to authenticate\n\
       usable              check which credentials can serve or refresh\n\
       verify-audit        verify the audit chain (and SQLite with --store)\n\
       verify-github-apps  check GitHub App record ids against GitHub's slugs\n\
         github-app          create Apps for Fonsos or manage their webhooks\n\
       transfer            send, receive, accept or reject a sealed key transfer\n\
       remote              add or remove a login homed in another vault\n\
       move                hand a sign-in to another of your computers\n\
       member              grant another vault remote reads or deliveries\n\
       sync                show sync health or choose between duplicate keys\n\
         federation          member setup and config-file sharing status\n\
           secret              Fonso secrets; phone, multi-host, basic-auth gates\n\
           module-secret       manage module-owned secrets and device identities\n\
        rotate-master-key   rotate the master key and report corrupt rows (offline)\n\
         recover             recover a local vault (including piped words) or a backup\n\
         recovery-key        manage a recovery key or request a phone passkey file\n\
       bootstrap           set up a new vault, including after Keep both (offline)\n\
       unlock              open a vault with its password after a restart (Linux)\n\
       key                 show where the vault keeps its key, or set its password\n\
     \n\
     support verbs:\n\
       relay-key           check or replace this computer's GitHub relay key\n\
     \n\
     See login, put and import help for when new keys ask about voice and media.\n\
     \n\
     GLOBAL FLAGS\n\
     \x20 --data-dir <dir>   vault location (default: <data_home>/cortexkit/claustrum)\n\
     \x20 --subc <file>      connection file; auto-discovered on a standard install\n\
     \x20 --key-path <file>  operator key file instead of the OS keychain\n\
     \n\
     STANDALONE\n\
     \x20 --help, -h         show usage for this command and exit\n\
     \x20 ck auth --version (or -V)  print the build version and exit\n\
     \x20 ck auth --causes           print the list of causes as JSON and exit\n\
     \n\
      NOTES\n\
      On a standard install commands need no flags — the vault location and the\n\
      running daemon auto-discover. Run 'ck auth help <verb>' for flags and details.\n\
      On Windows, see 'ck auth help windows-roaming' to move an older vault.\n\
     \n\
     Global flags are rarely needed and apply to any verb. An explicit vault\n\
     directory targets THAT vault and stays offline unless a connection file is\n\
     also given. With a connection file, writes commit through the running module\n\
     (zero downtime); absent/no daemon, they take the offline single-writer lease\n\
      (daemon must be stopped). rotate-master-key, recover and bootstrap run offline.\n\
       Recovery-key create and export can use the running vault; import runs offline.\n\
       Recovery-key passkey-file requires a running vault.";

const WINDOWS_ROAMING_HELP: &str = r#"ck auth help windows-roaming

Since subc-daemon 0.54.8 (28 Nov), the vault uses Local instead of Roaming.
Do not bootstrap a new vault. Move the entire old folder, not just store.db.
If the Local vault folder already contains data, stop; do not merge folders.

1. Stop the vault: ck module stop claustrum
2. Create and keep the recovery words using the command for your shell:
   PowerShell:
   ck auth --data-dir "$env:APPDATA\cortexkit\claustrum" recovery-key create
   cmd:
   ck auth --data-dir "%APPDATA%\cortexkit\claustrum" recovery-key create
3. Move %APPDATA%\cortexkit\claustrum to %LOCALAPPDATA%\cortexkit\claustrum.
4. Recover the master key at the new location. Enter the words when prompted.
   ck auth recover
5. Start the vault: ck module start claustrum"#;

/// Per-verb detail page for `ck auth help <verb>` (and `ck auth <verb> --help`).
/// This is where the long-form semantics live — login listener fallback,
/// multi-account labeled ids, logout-vs-remove, import sources, offline-lease
/// overrides — so they stay discoverable without dumping on every invocation.
/// An unknown verb falls back to the short table.
fn help_verb(verb: &str) -> String {
    if let Some(page) = help_pages::subcommand_help(verb) {
        return page;
    }
    if matches!(
        verb,
        "recover"
            | "recovery-key"
            | "recovery-key create"
            | "recovery-key cover"
            | "recovery-key export"
            | "recovery-key import"
            | "recovery-key passkey-file"
    ) {
        return recovery_cli::help_text(verb).into();
    }
    if verb == "github-app" || verb.starts_with("github-app ") {
        return github_app_cli::help(verb).into();
    }
    if verb == "module-secret" || verb.starts_with("module-secret ") {
        return module_secret_cli::help_text(verb.strip_prefix("module-secret "));
    }
    if verb == "key" || verb.starts_with("key ") {
        return key_cli::help_text(verb).into();
    }
    if verb == "policy-root" || verb.starts_with("policy-root ") {
        return keys_cli::policy_root_help(verb).to_string();
    }
    let body = match verb {
        "relay-key" => cli_support::relay_key_cli::HELP,
        "ssh-key" => {
            "ck auth ssh-key <allow|deny> [flags]\n\
             ck auth ssh-key allow <id> --target [user@]host[:port]...\n\
             ck auth ssh-key deny <id>\n\
             \n\
             \x20 --target <target>  allowed destination (allow; repeatable)\n\
             \n\
             NOTES\n\
             allow replaces the whole target set and requires local-programs on.\n\
             Repeat --target for each destination. Bracket IPv6 even without a port:\n\
             [2001:db8::1] or user@[2001:db8::1]:22.\n\
             deny clears enrollment and works even with local-programs off.\n\
             Both print the resulting targets; changed enrollment revokes old grants."
        }
        "provider" => {
            "ck auth provider <list|set|remove> [flags]\n\
             ck auth provider list\n\
             ck auth provider set --service <name> [--category <c>]...\n\
             \x20                    [--provider-id <id>]...\n\
             \x20                    [--host <host>]...\n\
             \x20                    [--auth-header <header> --auth-scheme <scheme>]\n\
             \x20                    [--fusiform-id <id>]\n\
             ck auth provider remove --service <name>\n\
             \n\
             \x20 --service <name>    API-key service name (set and remove)\n\
             \x20 --category <c>      default group for future keys (set; repeatable)\n\
             \x20 --provider-id <id>  default routing id (set; repeatable)\n\
             \x20 --host <host>       allowed key destination (set; repeatable)\n\
             \x20 --auth-header <h>   key header, for example authorization (set)\n\
             \x20 --auth-scheme <s>   bearer or raw (set)\n\
             \x20 --fusiform-id <id>  provider id in the embedded Fusiform list (set)\n\
             \n\
             NOTES\n\
             list makes no changes and works while the daemon is running.\n\
             set states the whole registration; omitted optional settings are cleared.\n\
             Groups and routing ids are defaults for future keys. Hosts and auth\n\
             describe every key for this service, including existing keys.\n\
             Choose groups from ck auth categories; no groups or routing ids is valid.\n\
             A fixed catalog service cannot be registered. Repeating a set is a no-op.\n\
             Use set-category or set-providers to edit existing keys' groups or ids.\n\
             Routing ids tell routing which models a key\n\
             may serve; a wrong id sends work to a key that refuses it. Empty is safe."
        }
        "provider list" => {
            "ck auth provider list\n\
             \n\
             NOTES\n\
             Columns: SERVICE, GROUPS, PROVIDER IDS, HOSTS, AUTH, FUSIFORM ID.\n\
             All but SERVICE are JSON: arrays, an auth object or null, an id or null.\n\
             List saved provider defaults without a master key or changes to the vault."
        }
        "provider set" => {
            "ck auth provider set --service <name> [--category <c>]...\n\
             \x20                    [--provider-id <id>]...\n\
             \x20                    [--host <host>]...\n\
             \x20                    [--auth-header <header> --auth-scheme <scheme>]\n\
             \x20                    [--fusiform-id <id>]\n\
             \n\
             \x20 --service <name>    API-key service absent from the fixed catalog\n\
             \x20 --category <c>      default group for future keys (repeatable)\n\
             \x20 --provider-id <id>  default routing id (repeatable)\n\
             \x20 --host <host>       allowed key destination (repeatable; commas OK)\n\
             \x20 --auth-header <h>   key header, for example authorization\n\
             \x20 --auth-scheme <s>   bearer (Bearer <key>) or raw (the key alone)\n\
             \x20 --fusiform-id <id>  provider id in the embedded Fusiform list\n\
             \n\
             NOTES\n\
             No groups or routing ids is valid. Groups are from ck auth categories.\n\
             set states the whole registration; omitted optional settings are cleared.\n\
             Give hosts and auth together, or neither. Hosts are exact names only,\n\
             with no scheme, port, path or pattern (at most 8). Hosts and the header\n\
             are lowercased; hosts are trimmed, sorted and deduplicated.\n\
             Groups and routing ids apply to future keys only. Hosts and auth also\n\
             describe existing keys; an identical set writes nothing.\n\
             Routing ids tell routing which models a key may serve. A wrong id sends\n\
             work to a key that refuses it; empty is the safe answer."
        }
        "provider remove" => {
            "ck auth provider remove --service <name>\n\
             \n\
             \x20 --service <name>    registered API-key service to forget\n\
             \n\
             NOTES\n\
             Remove future defaults only; existing records keep their groups and ids.\n\
             The next interactive put for this service asks again."
        }
        "provider-report" => {
            "ck auth provider-report [--missing]\n\
             \n\
             \x20 --missing    list uncovered embedded provider ids, then reviewed skips\n\
             \n\
             NOTES\n\
             List catalog-matched credentials whose stored routing provider ids differ\n\
             from the table, with ID, STORED and TABLE columns (JSON arrays of ids).\n\
             Unmapped rows with no stored ids are not differences. Unknown services\n\
             are not compared. Read-only and lease-free: no records are changed.\n\
             With --missing, no vault or key is needed. Print ids in provider-id order\n\
             when no API-key row carries them and no reviewed skip holds them, then\n\
             print skipped ids and reasons under 'Skipped:'."
        }
        "secret" => cli_support::secret_cli::help_text(),
        "set-plan" => {
            "ck auth set-plan --id <credential-id> (--tier <id> [--since <date>] | --clear)\n\
             \n\
             \x20 --id <credential-id>  credential whose subscription tier is edited\n\
             \x20 --tier <id>           operator assertion of the plan tier\n\
             \x20 --since <date>        effective start: YYYY-MM-DD, RFC 3339 or epoch ms\n\
             \x20 --clear               remove the override (detected tier reappears)\n\
             \n\
             NOTES\n\
             Choose exactly one of --tier and --clear. Tiers start with a lowercase\n\
             letter, contain only lowercase ASCII letters, digits and _, and are\n\
             1-32 characters. Pricing owns the override vocabulary. Automatic detection\n\
             cannot verify an operator override; clear it to use the detected tier.\n\
             A bare date means midnight UTC. The start must be positive and not future.\n\
             --since requires --tier; omitting it clears any previous start date.\n\
             For a synced key, the edit reaches every computer."
        }
        "set-charge-basis" => {
            "ck auth set-charge-basis --id <credential-id>\n\
             \x20   (--basis <value> [--allowance <amount> --unit <unit>] | --clear)\n\
             \n\
             \x20 --id <credential-id>  API key or gateway whose charge basis is edited\n\
             \x20 --basis <value>       metered_api or subscription_included\n\
             \x20 --allowance <amount>  positive decimal; cents allowed for usd only\n\
             \x20 --unit <unit>         usd or a catalog unit such as request\n\
             \x20 --clear               remove both the override and its allowance\n\
             \n\
             NOTES\n\
             Choose exactly one of --basis and --clear. Use --allowance and --unit\n\
             together, only with --basis metered_api. Setting a basis without those\n\
             flags removes any allowance. Only API keys and gateways can have an\n\
             override. At Careful and Locked, setting subscription_included, adding or\n\
             raising an allowance, or changing its unit requires confirmation.\n\
             For a synced key, the edit reaches every computer."
        }
        "this-computer-only" => help_pages::THIS_COMPUTER_ONLY,
        "clear-condition" => {
            "ck auth clear-condition --id <credential-id>\n\
             \n\
             \x20 --id <credential-id>  login whose condition is cleared\n\
             \n\
             Prints cleared=true if a condition was removed, or cleared=false if none\n\
             was set. Clear a shared copy's condition at its home vault."
        }
        "set-providers" => {
            "ck auth set-providers --id <credential-id> (--add | --remove | --set)\n\
             \x20                     <provider-id>...\n\
             \n\
             \x20 --id <credential-id>  credential whose provider ids are edited\n\
             \x20 --add                 union ids with the stored set\n\
             \x20 --remove              remove ids from the stored set\n\
             \x20 --set                 replace the set; no ids clears it\n\
             \n\
             NOTES\n\
              Choose exactly one mode. --add and --remove need at least one id.\n\
              Updates to a synced key reach all computers. Resolve conflicts first.\n\
              Provider ids are lowercase catalog ids, not authorization categories."
        }
        "login" => {
            "ck auth login [--provider <name>] [--id <id>] [--account <id>] [--replace]\n\
             \x20             [--no-listener] [--no-browser] [--device] [--payload-file <path>]\n\
             \x20             [--account-id <id>] [--approve-on this|other]\n\
             \x20             [--browser open|copy|show] [--resource <server-url>]\n\
             \x20             [--client-id <id>] [--client-secret-file <path|->]\n\
             \x20             [--scope <scope>]... [--json] [--replace-account]\n\
             \n\
             \x20 --provider <name>      pick a provider; omit for an interactive picker of\n\
             \x20                        every provider\n\
             \x20 --id <id>              use the provider default id or a labeled id; must\n\
             \x20                        match any id chosen in the interactive picker\n\
             \x20 --account <id>         required for Snowflake (id oauth:snowflake:<account>)\n\
             \x20 --provider-id <id>     add a catalog provider id after deposit (repeatable)\n\
             \x20 --client-id <id>       your Google Workspace or Slack OAuth client id\n\
             \x20 --client-secret-file <path|->  read that client secret from file or stdin (-)\n\
             \x20 --scope <scope>        Google Workspace or Slack: request an OAuth scope\n\
             \x20                        (repeatable); re-sign-in keeps existing scopes.\n\
             \x20                        mcp, only with --replace: add this scope to the\n\
             \x20                        sign-in; it stays as it was if one gets lost\n\
             \x20 --json                 Google Workspace or Slack: JSON outcome on stdout\n\
             \x20 --replace              swap an existing credential (keeps its handle)\n\
             \x20 --replace-account      with --replace: let another account take the place of\n\
             \x20                        the saved one. Without it, a terminal asks first\n\
             \x20 --resource <server-url>  required for --provider mcp, refused otherwise\n\
             \x20 --approve-on this|other  choose where to approve a browser OAuth login;\n\
             \x20                        default: this, or other on Linux with no display\n\
             \x20 --browser open|copy|show  open the browser, copy the link, or just show it;\n\
             \x20                        default without a terminal: show\n\
             \x20 --no-listener          disable the loopback listener and paste the callback\n\
             \x20 --no-browser           skip the browser action picker and just show the URL\n\
             \x20 --device               select headless device authorization for openai/xai\n\
             \x20 --payload-file <path>  api-key logins: read the key from a file instead of\n\
             \x20                        prompting; - reads stdin, up to 512 KiB\n\
             \x20 --account-id <id>      cloudflare-workers-ai only: the Cloudflare account id\n\
             \x20                        (32 lowercase hex characters) instead of prompting\n\
             \n\
             NOTES\n\
             Vault-native first-party login — mints an INDEPENDENT credential the vault\n\
              solely custodies (no dual-custody rotation race).\n\
              \n\
              For --provider mcp, the vault uses the CortexKit client document when\n\
              the server advertises support for client documents. Otherwise it uses\n\
              dynamic registration if the server offers it.\n\
             \n\
             Anthropic, OpenAI, xAI and Google-family browser OAuth ask where you will\n\
             approve before showing the URL. On this computer, a CLI-local loopback\n\
             listener and pasted input work at the same time. On another device, paste\n\
             the result here immediately; no listener is bound. Cursor, Devin, Snowflake\n\
             and DigitalOcean keep their provider-specific callback or polling flow.\n\
             No browser login opens a browser unless you choose it. Without a terminal,\n\
             pass --provider and optionally --approve-on and --browser; nothing is\n\
             prompted. github-copilot and kimi always use device authorization.\n\
             \n\
             Google Workspace and Slack prompt for their own OAuth client on first\n\
             sign-in unless you give both flags. CLI re-consent while the daemon is\n\
             running needs both flags. Desktop re-consent reuses the saved\n\
             client. With --client-secret-file -, use a local loopback listener.\n\
             api-key providers prompt for a key, validated before\n\
             storing where the provider offers a check; otherwise login says the key\n\
              was stored unchecked, and why.\n\
               When you replace a key, its automations keep using the new key.\n\
             At the ask setting, new keys that would join the media group ask first\n\
             (default No). Without a terminal, skip the group.\n\
             If chats on this sign-in need a program that is missing, asks to install it.\n\
             After API-key providers, Company AI gateway enrolls a LiteLLM, Portkey,\n\
             Cloudflare or custom gateway. It asks for settings and a hidden key,\n\
             never replaces, and confirms with default No. It does not check the key.\n\
             Gateway enrollment is picker-only; scripts use ck auth put with\n\
             --gateway-base-url, --gateway-auth-header and --gateway-auth-scheme.\n\
             The picker ends with Other API key provider… for a named API key.\n\
             Enter a provider name or provider:label; existing ids ask Replace it?\n\
             with default No before provider settings or the hidden key prompt.\n\
             Unknown providers reuse the groups and routing ids chosen on first use.\n\
               Catalog API-key and OAuth logins store their table's routing\n\
              provider ids when no --provider-id is given. An explicit\n\
             --provider-id replaces the default; --replace keeps an existing\n\
             set and only fills a credential that holds none.\n\
             Provider ids containing -gw- are reserved for gateway creation. If a\n\
             registered default contains it, login refuses before storing; repair\n\
             the default with ck auth provider set --service <service>.\n\
             \n\
             Providers: anthropic, openai, xai, google, antigravity, github-copilot,\n\
               kimi, meta, cursor, devin, snowflake, digitalocean, google-workspace,\n\
               slack, notion, linear, atlassian, canva, stripe, vercel, figma,\n\
               supabase, mcp, plus API keys\n\
             (zai, openrouter, deepseek, groq, cloudflare-workers-ai, ...) and web-search\n\
             keys (tavily, kagi, exa, parallel, brave, firecrawl, jina, tinyfish, searxng).\n\
             SearXNG keys are optional: store one only if your instance requires an API key.\n\
             cloudflare-workers-ai also asks for the account id; use an API token scoped to\n\
             Workers AI (Read and Edit), never the Global API Key.\n\
             \n\
             MULTIPLE ACCOUNTS per provider — give each its own labeled id: ck auth login\n\
             --provider anthropic --id oauth:anthropic:work (label freely chosen; each\n\
             labeled id is an independent credential with its own refresh chain and handles).\n\
             \n\
             A login that lives on another of your computers can't be signed in to here.\n\
             The picker shows it with that computer's name, and login names the command\n\
             to run there. Another account can be added here under its own labeled id."
        }
        "logout" => {
            "ck auth logout [--provider <p> | --id <id>]\n\
             \n\
             \x20 --provider <p>  select the provider credential to stop serving\n\
             \x20 --id <id>       select an explicit credential id instead\n\
             \n\
             NOTES\n\
             With no flags at a terminal, pick one active or needs_reauth credential,\n\
             then confirm (default No). Retired, corrupt, signing and KEM keys are\n\
             excluded from the picker. Use --id to log out a vault-held key.\n\
             --id or --provider never prompts; one is required without a terminal.\n\
             Stop serving now: retire the credential and revoke all its capability\n\
             handles, keeping the record and audit chain. `ck auth reactivate --id <id>`\n\
             or logging in again restores the credential, but revoked handles stay\n\
             revoked. Never a delete — use `remove` for that."
        }
        "remove" => {
            "ck auth remove --id <id>\n\
             \n\
             \x20 --id <id>  credential to permanently delete\n\
             \n\
             NOTES\n\
             PERMANENTLY delete a credential row and revoke its handles (audited; the audit\n\
              chain keeps the history). For retiring an account or cleaning up a mistaken id.\n\
              A synced value is removed on all your computers. Resolve conflicts first.\n\
             An id that `ck auth status` lists only because its computer is gone\n\
             leaves that list.\n\
             For a temporary stop use `logout` instead."
        }
        "status" => {
            "ck auth status [--json]\n\
             \n\
             \x20 --json  print the status as one JSON object for scripts\n\
             \n\
             NOTES\n\
             Vault health + per-credential inventory (no secrets) — run this when the health\n\
             table says degraded. Shows provider login conditions and links when set.\n\
              Local logins that the vault can't renew show when the token ends (UTC).\n\
              Once it has ended, the row names the command to sign in again.\n\
              Names a login of another of your computers that needs a new sign-in, and\n\
              for 90 days the logins that went with a computer you removed.\n\
              Says when another computer has a login of the same name as one here, which\n\
              isn't used here, unless both are the same account and the one here works.\n\
               Shows the safety settings recorded in the store, not the settings file.\n\
               Says when the sync of saved keys is off, or stopped because login sharing\n\
               is off. JSON has secrets_sync: false only when its own setting is off.\n\
               Reads the running daemon when one is up, otherwise the offline store.\n\
               Offline JSON: fleet recovery key id is null, conflict is false."
        }
        "list" => {
            "ck auth list [--json]\n\
             \n\
             \x20 --json               print a stable JSON inventory for scripts\n\
             \n\
             NOTES\n\
             Print each credential's id + lifecycle state + version (no secrets), e.g. to\n\
             find which credential a health probe flagged needs_reauth. The human table\n\
             is not a stable format; scripts must use --json. --json prints one JSON\n\
              document on stdout: {\"v\":1,\"credentials\":[...]} with rows sorted by id.\n\
               A synced row includes sync.items, with IDs, versions and owners, no values.\n\
               The mark this_computer_only: true appears only for keys kept local.\n\
             Each row carries id, state, record_version, categories,\n\
              provider_ids, auth_method, plan_tier, plan_tier_source and creator.\n\
              Rows also carry provider (service name), incarnation and\n\
              plan_tier_observed_at_ms and plan_tier_since_ms (null when unknown).\n\
             JSON lists local rows only. A login with a condition also carries\n\
             condition: an object with reason, since_ms and, when there is one,\n\
             action_url; other rows omit it. The human table also shows conditions\n\
             on shared copies.\n\
             A local login that the vault can't renew carries token_ends_at_ms\n\
             in JSON. The human table prints the token's end date in UTC.\n\
             auth_method is apikey, chatgpt, antigravity, oauth or gateway, and null when the\n\
             credential has no subscription or API plane. plan_tier and plan_tier_source\n\
             are null when unset; creator is null when none. No payloads, tokens,\n\
             handles or emails are ever printed. Gateway rows also carry base_url and\n\
             headers (a name-to-value object, empty when unset). The human table shows\n\
             gateway's base URL and header names only, never header values."
        }
        "grants" => {
            "ck auth grants [--declared]\n\
             \n\
             \x20 --declared  show last-seen declaration and settings grants\n\
             \n\
             NOTES\n\
             Print every principal-scoped grant as one stable row: principal kind, principal\n\
             id, selector kind (exact, category or audience), selector, operation, reach,\n\
             and creation time. Read-only; it uses the authenticated admin.status\n\
             path when the daemon is available, otherwise a lease-free, read-only\n\
             local metadata read. An empty grant table prints `no grants`.\n\
             Plain output stays hand-made only; stderr points to --declared when needed.\n\
             --declared shows what each module last presented, not live route authority.\n\
             Empty inventory prints nothing. For settings grants, remove the key from\n\
             the module's approved setting. For declared grants, change the module's\n\
             approved declaration in the daemon configuration, then restart the module\n\
             so it re-binds; a route bound earlier may still hold an older set."
        }
        "categories" => {
            "ck auth categories\n\
             \n\
             NOTES\n\
             Print every category that exists, how many credentials carry it, and which\n\
             principals hold a grant naming it. Read-only; it takes no lease and uses the\n\
             same authenticated admin.status path as `grants`.\n\
             A category NAMED BY A GRANT but carried by no credential is listed at zero\n\
             rather than omitted: that row is why a grant reaches nothing, and hiding it\n\
             would leave the operator with a correct-looking grant and no explanation.\n\
             `(uncategorized)` counts credentials carrying no category at all. Some are\n\
             deliberate, so the count is information rather than an error."
        }
        "approve" => {
            "ck auth approve --id <signing-credential-id> --file <path> --approver <name>\n\
             \n\
             \x20 --id <id>                     signing credential the window will use\n\
             \x20 --file <path>                 artifact being approved; its sha256 is recorded\n\
             \x20 --approver <name>             who is approving, recorded in the chain\n\
             \n\
             NOTES\n\
             Record a master-key approval in the audit chain before opening a signing\n\
             window. The chain entry binds the approver, the artifact's exact sha256, and\n\
             the signing credential, so a later reader can prove WHICH bytes were approved\n\
             rather than that an approval happened.\n\
             It signs nothing. Approval and signature are separate acts on purpose: a\n\
             recorded approval that is never exercised leaves a chain entry with no\n\
             signature beside it, which is the state an auditor needs to be able to see."
        }
        "enroll" => {
            "ck auth enroll <subcommand> [flags]\n\
             ck auth enroll list\n\
             \x20             approve --request-id <id> [--name <name>] [--keep-grants]\n\
             \x20                     [--grant-requested | --no-grants]\n\
             \x20                     [--display-name <text>]\n\
             \x20             label --name <name> (--display-name <text> | --clear)\n\
             \x20             deny --request-id <id>\n\
             \x20             revoke --name <name>\n\
             \x20             reissue --name <name>\n\
             \n\
             \x20 --request-id <id>             pending request, from `enroll list`\n\
             \x20 --name <name>                 consumer name to admit or manage\n\
             \x20 --display-name <text>         set or replace the display name\n\
             \x20 --clear                       clear an approved label (label only)\n\
             \x20 --keep-grants                 explicitly inherit existing name grants\n\
             \x20 --grant-requested             approve with the stored requested grants\n\
             \x20 --no-grants                   approve without the requested grants\n\
             \n\
             NOTES\n\
             The operator half of consumer enrollment. A consumer proposes a name over the\n\
             read plane and waits; only the master key can admit it.\n\
             approve admits a NAME and mints no token: the consumer's own poll mints it,\n\
             authenticated by the request secret it generated, so neither an operator nor a\n\
             squatter can collect a token for a name they do not hold. --name overrides the\n\
             proposed spelling, which is a stranger's claim rather than a fact.\n\
             list shows proposed display names; approve prints the approved name.\n\
             --display-name replaces the proposal: trimmed, 1-40 Unicode characters,\n\
             no controls, separators, bidi controls or zero-width characters; never cut.\n\
             Empty labels refuse. Rotation keeps the label; revocation removes it.\n\
             label changes an approved name without changing grants or tokens. Choose\n\
             exactly one of --display-name or --clear. An identical label is a no-op.\n\
             Requests are short-lived and stay on the vault on the computer\n\
             where the consumer ran setup. Approve there; `enroll list` shows pending ones.\n\
             `enroll revoke` ends all the consumer's grants. It lists each revoked grant\n\
             and records it in the audit log.\n\
             approve lists existing grants on an unused name and refuses unless you revoke\n\
             them first or pass --keep-grants to explicitly give them to the new consumer.\n\
             Token rotation keeps the same consumer and preserves its grants.\n\
             reissue prints the new token on stdout alone; protect the destination file\n\
             before redirecting it. The previous token stops working immediately.\n\
             A consumer whose token got lost on the way can collect a new one itself for\n\
             10 minutes after it first collected. Use reissue after that.\n\
             list is read-only and takes no lease. awaiting-poll means admitted but never\n\
             collected, which is a stalled handover rather than a live consumer."
        }
        "transfer" => {
            "ck auth transfer <subcommand> [flags]\n\
             ck auth transfer init --self <member> | --replace\n\
             \x20             send --id <credential> --to <member> | --resume <transfer-id>\n\
             \x20             receive\n\
             \x20             accept <transfer-id> --from <member> [--replace]\n\
             \x20             reject <transfer-id> --from <member>\n\
             \n\
             \x20 --self <member>      this vault's own member id (fed-computer:<32 hex>)\n\
             \x20 --replace            init: recover an inactive transfer key;\n\
             \x20                      accept: replace an existing record of the same kind\n\
             \x20 --id <credential>    the static key to send\n\
             \x20 --to <member>        the receiving member\n\
             \x20 --resume <id>        deliver a stored transfer again, byte for byte,\n\
             \x20                      unless its key was deleted or replaced here\n\
             \x20 --from <member>      the sending member (transfer ids are per sender)\n\
             \n\
             NOTES\n\
             Moves an api key, DSN, cookie or opaque secret to another member's vault,\n\
             sealed to a key only that vault holds. Rotating logins never move this way.\n\
             init --self creates the transfer key and sets this vault's member id. The\n\
             daemon checks that the id belongs to this computer. send, --resume, accept\n\
             and init --self need the running daemon. init --replace can recover offline:\n\
             the existing key must be off active (out of service). Recovery\n\
             rejects pending incoming transfers and abandons outgoing transfers.\n\
             A send that cannot be delivered is kept for\n\
             --resume. Nothing is created on the receiver until its operator accepts."
        }
        "move" => {
            "ck auth move --to <computer> (--id <id> | --all) [--drop-handles] [--json]\n\
             ck auth move --cancel (--id <id> | --all) [--json]\n\
             \n\
             \x20 --to <computer>      its name in Connected Devices, or its member id\n\
             \x20 --id <id>            the sign-in\n\
             \x20 --all                every sign-in that this computer holds\n\
             \x20 --drop-handles       go on although programs read it with a handle; those\n\
             \x20                      handles stop working\n\
             \x20 --cancel             stop it, unless the other computer has it already\n\
             \x20 --json               one JSON document instead of text\n\
             \n\
             NOTES\n\
             The other computer holds the sign-in from then on, and renews it if it can be\n\
             renewed. It works there while this computer is off. This one keeps a copy that\n\
             asks the other computer, and programs on both go on without signing in again.\n\
             To move it back, run the same command on the other computer.\n\
             Both computers must be on, connected in Connected Devices, and share their\n\
             sign-ins with each other. The running daemon does the move and keeps trying\n\
             when the other computer doesn't answer. ck auth status names a sign-in that is\n\
             on its way. If the other computer is gone for good, sign in again here with\n\
             ck auth login --replace.\n\
             A sign-in that can't be renewed moves, too, with its end date: a one-year\n\
             Claude token, Devin or DigitalOcean. One that has ended needs a new sign-in\n\
             first. Saved keys sync, and a GitHub App moves with its Fonso."
        }
        "remote" => {
            "ck auth remote <add|remove|list> [flags]\n\
             ck auth remote add --id <credential> --home <member>\n\
             \x20           remove --id <credential>\n\
             \x20           list\n\
             \n\
             \x20 --id <credential>    the login's id, the same on both vaults\n\
             \x20 --home <member>      the member whose vault holds the login\n\
             \n\
             NOTES\n\
             A remote record serves a rotating login held by another member's vault: this\n\
             vault fetches short-lived access tokens from it and never stores a token.\n\
             add fetches once from the home (it needs the running daemon) and copies the\n\
             account identity, adapter and plan. It refuses an id held by a local record.\n\
             Re-homing is remove, then add."
        }
        "member" => {
            "ck auth member <grant|revoke|list> [flags]\n\
             ck auth member grant|revoke --member <member> --operation remote_read\n\
             \x20                    (--id <credential> | --category <name>)\n\
             \x20 member grant|revoke --member <member> --operation transfer_deliver|secret_use\n\
             \x20 member list\n\
             \n\
             \x20 --member <member>    the other member (fed-computer:<32 hex>)\n\
             \x20 --operation <op>     remote_read (fetch access tokens for a login homed\n\
             \x20                      here), transfer_deliver (send transfers here) or\n\
             \x20                      secret_use (forward Fonso secret calls here)\n\
             \x20 --id <credential>    remote_read on one credential\n\
             \x20 --category <name>    remote_read on every credential in a category\n\
             \n\
             NOTES\n\
             A grant records the member's current pairing id and counts only while that\n\
             pairing lasts: if the member pairs again, grant again. grant needs the\n\
             running daemon to verify the pairing. revoke does not check the pairing."
        }
        "federation" => {
            "ck auth federation <self|mapping|sharing> [args]\n\
             ck auth federation self <member>\n\
             \x20 federation mapping on|off\n\
             \x20 federation sharing status\n\
             \n\
             NOTES\n\
             self changes this vault's member id. The running daemon checks that the id\n\
             belongs to this computer. mapping lets your paired computers and phone use\n\
             this vault. It is on unless you turn it off, and a change takes effect\n\
             without a restart.\n\
             sharing status reads claustrum.jsonc without a daemon; edit that file to\n\
             change login_sharing. Run ck auth help federation sharing status for details."
        }
        "federation sharing status" => {
            "ck auth federation sharing status\n\
             \n\
             Read-only; no daemon or vault key needed. Prints path, on/off/invalid and\n\
             source (default, file or invalid reason). Edit the JSONC file to change it:\n\
             <config home>/cortexkit/claustrum.jsonc\n\
             {\"login_sharing\": false}\n\
             Missing file or field defaults on. The daemon polls every 2 seconds.\n\
             Invalid config never turns sharing on: startup applies off, and an invalid\n\
             edit keeps the applied value. There are no sharing on/off commands."
        }
        "mint-kem-key" => {
            "ck auth mint-kem-key --id kem:<name> [--replace]\n\
             \n\
             \x20 --id <id>   KEM credential id to create\n\
             \x20 --replace   explicitly replace an existing id\n\
             \n\
             NOTES\n\
             Generate a fresh X25519 recipient key and store its private half in the vault.\n\
             Only the created id, public_key_hex and key_id are printed."
        }
        "mint-signing-key" => {
            "ck auth mint-signing-key --id signing:<provider>[:<generation>] [--replace]\n\
              \x20                        [--audit-each-signature] [--operator-sign]\n\
             \n\
             \x20 --id <id>  signing:<provider>[:<generation>] credential to create\n\
              \x20 --replace  explicit destructive rotation of an existing id; keeps its handles\n\
               \x20 --audit-each-signature  require a chained payload-hash audit before signing\n\
               \x20 --operator-sign         allow ck auth sign; implies --audit-each-signature\n\
             \n\
             NOTES\n\
             Generate a fresh Ed25519 key pair in this process and seal its PKCS#8 private\n\
             half directly into the vault. The private key is never written to a file, argv,\n\
             environment variable, or command output. Prints the public key hex and its\n\
             derived key_id for handoff to verifiers.\n\
             \n\
              Create-only by default: use a new generation id for normal rotation.\n\
              Signature auditing is off by default. Opt in for publish keys whose complete\n\
              signing history must survive compromise; the audit chain cannot be trimmed.\n\
               A replacement is a fresh key: pass the policy flags again to keep them.\n\
                Operator signing lets any operator script sign any bytes with this key, and\n\
                each signature is audited. Don't enable it on a key whose signatures need a\n\
                separate approval, such as the GitHub permissions root\n\
                signing:gh-manifest-root:1; it would then sign without that approval."
        }
        "public-key" => {
            "ck auth public-key --id <id>\n\
             \n\
             \x20 --id <id>  existing Ed25519 signing credential\n\
             \n\
             NOTES\n\
             Print public_key_hex and key_id, exactly as mint-signing-key prints them.\n\
             Uses authenticated admin access online; reads without a writer lease offline.\n\
             Does not change the vault or append an audit row. KEM keys are not accepted."
        }
        "sign" => {
            "ck auth sign --id <id> --payload-file <path> [--audit-seq]\n\
             \n\
             \x20 --id <id>              signing key minted with --operator-sign\n\
             \x20 --payload-file <path>  exact payload bytes to sign; - reads stdin\n\
             \x20 --audit-seq            include audit_seq, the seq of the sign audit row\n\
             \n\
             NOTES\n\
             Uses authenticated operator admin access, not a capability or grant.\n\
             Every signature commits the payload's plain SHA-256 before signing.\n\
             Signed bytes are published with the signature, so anyone can check the row.\n\
             Payloads are limited to 64 KiB. By default, prints one JSON line with only\n\
             key_id, public_key_hex and signature_hex (lowercase hex), in that order.\n\
             With --audit-seq, audit_seq is the first field.\n\
             Use it only with keys minted with --operator-sign; a key whose signatures\n\
             need a separate approval, such as signing:gh-manifest-root:1, must not\n\
             carry that mark."
        }
        "verify-github-apps" => {
            "ck auth verify-github-apps\n\
             \n\
             NOTES\n\
             Check every github_app: record against GitHub's installations list.\n\
             Prints id, observed slug (or -), and ok, mismatch, not installed,\n\
             several installations, or unreachable. Exit 0 only if every App is ok.\n\
             \n\
             Requires the operator master key and network access to GitHub. Opens\n\
             the store read-only, without a lease; works while the daemon runs.\n\
             Never stores, refreshes, or prints keys, JWTs, or installation tokens."
        }
        "put" => {
            "ck auth put [--id <id>] [--payload-file <path> | --generate-hex <n>]\n\
             \x20           [--kind <api_key|dsn|opaque>] [--expires-ms <N>]\n\
             \x20           [--category <name>]... [--this-computer-only]\n\
             \x20           [--replace | --expected-hash <hex>] [--client-id <id>]\n\
             \x20           [--gateway-base-url <url> --gateway-auth-header <name>\n\
             \x20            --gateway-auth-scheme <bearer|raw> --provider-id <id>]\n\
             \x20           [--gateway-header <name=value>]...\n\
             \n\
             \x20 --id <id>                    vault credential id to create or rotate\n\
             \x20 --payload-file <path>        keep the secret out of argv; - reads stdin;\n\
             \x20                              cookie bytes are preserved exactly, up to\n\
             \x20                              512 KiB; every other kind loses surrounding\n\
             \x20                              whitespace (newlines, CR, spaces, tabs)\n\
             \x20 --generate-hex <n>           generate 16 to 256 random bytes and store\n\
             \x20                              them as lowercase hex without printing them\n\
             \x20 --category <name>            set a category at creation (repeatable);\n\
             \x20                              the given set replaces catalog defaults\n\
             \x20 --kind <api_key|dsn|opaque>  record kind; defaults to api_key; refused for\n\
             \x20                              cookie ids\n\
             \x20 --expires-ms <N>             expiry timestamp in milliseconds; refused for\n\
             \x20                              cookie ids\n\
             \x20 --replace                    rotate unconditionally; bumps record_version so\n\
             \x20                              consumers re-fetch, keeping handles\n\
              \x20 --expected-hash <hex>        concurrency-safe CAS overwrite\n\
              \x20 --this-computer-only         keep this key off your other computers\n\
             \x20 --client-id <id>             required App JWT issuer for a github_app: deposit\n\
             \x20 --provider-id <id>           add a catalog provider id after deposit\n\
             \x20                              (repeatable)\n\
             \x20 --gateway-base-url <url>     company AI gateway API root, not /messages\n\
             \x20 --gateway-auth-header <name> header carrying the gateway key\n\
             \x20 --gateway-auth-scheme <s>    bearer or raw\n\
             \x20 --gateway-header <name=value>  fixed non-secret header (repeatable)\n\
             \n\
             NOTES\n\
             Ingest a non-OAuth secret (an api_key, dsn, or opaque blob). Create-only by\n\
              default. A cookie:<domain> id always creates a session-cookie record.\n\
              Catalog ids store the table's routing provider ids by default. Explicit\n\
               --provider-id wins; --replace keeps a stored set, as login does.\n\
               Without gateway flags, provider ids containing -gw- refuse before\n\
               storing. Repair a registered default with ck auth provider set.\n\
               If the id's service contains -gw-, no defaults are inherited and\n\
               --provider-id is a usage error; use ck auth set-providers instead.\n\
               Use ck auth login to add a provider key, with a check where available.\n\
                When you replace a key, its automations keep using the new key.\n\
               Replacing a synced key changes it on all your computers. Resolve different\n\
                live values first. The CLI reads the latest set without an extra flag.\n\
                --this-computer-only marks the key in the same write. On a synced\n\
                key it keeps the value here and deletes it from your other computers.\n\
                Replacing a key keeps any existing mark.\n\
              Chat bots: apikey:telegram-bot[:<label>], apikey:discord-bot[:<label>]\n\
              and apikey:slack-bot[:<label>] take the service's tokens and check their\n\
              form. Slack has three; without a terminal, give them as one JSON object.\n\
              Unknown API-key providers ask once for groups and routing ids before\n\
              reading the value. No groups or routing ids is valid; confirmation\n\
              defaults to No. Later keys reuse the answer. Without a terminal, put\n\
              stores the key and names ck auth provider set for future defaults.\n\
              Use ck auth set-category to change one key's groups afterwards.\n\
             \n\
             --generate-hex needs --id and never replaces or asks for a value. Use it\n\
             only for api_key or opaque records, without --payload-file, --replace,\n\
             --expected-hash or gateway flags. Cookie and github_app: ids are refused.\n\
             \n\
             --category is create-only; use ck auth set-category for existing records.\n\
             Names match ^[a-z][a-z0-9-]{1,31}$. Do not combine with --replace,\n\
             --expected-hash, gateway flags, cookie ids, or github_app: deposits.\n\
             At the ask setting, new keys that would join the media group ask first\n\
             (default No). Without a terminal, skip the group. Naming categories or\n\
             choosing the media group in this run already answers the question.\n\
             \n\
             Gateway creation needs all three settings flags and exactly one routing\n\
             id, matching the service in apikey:<vendor>-gw-<name>[:<label>].\n\
             URL scheme, host and header names are lowercased; trailing URL slashes\n\
             and surrounding header-value whitespace are stripped. Fixed headers are\n\
             sorted by name; repeated names refuse. Values must not contain secrets.\n\
             Gateway flags cannot be used with --replace or --expected-hash. Settings\n\
             are fixed: replace without gateway flags rotates only the key; remove\n\
             and re-create to change settings. Existing gateway ids never prompt to\n\
             replace when gateway flags are present.\n\
             When online creation proves Model Catalog has no model for the vendor's\n\
             gateway plane, put prints a Note on stderr that the key has no effect\n\
             until the model list supports it; offline or unknown answers stay quiet.\n\
             \n\
             At a terminal, omit flags to pick API key, cookie, DSN or opaque secret,\n\
             then name it and paste a hidden value. API keys use apikey:<provider>\n\
             or apikey:<provider>:<label>; cookies use cookie:<domain>:<account>.\n\
             DSN and opaque ids have no required prefix. An explicit --id skips naming\n\
             and kind selection; without --kind it keeps the api_key default (except\n\
             cookie ids). Existing ids ask Replace it? with default No unless --replace\n\
             or --expected-hash is given. The hidden value is trimmed at both ends,\n\
             must not be empty, and never enters argv or a temporary file.\n\
             Known API-key providers suggest ck auth login --provider <name> instead\n\
             of storing unchecked; declining unchecked storage writes nothing.\n\
              Without a terminal, --id and a payload source are required.\n\
             Generated keys: ck auth mint-signing-key / ck auth mint-kem-key.\n\
             OAuth logins: ck auth login.\n\
             GitHub App ids must be github_app:<GitHub slug>. The App JWT checks\n\
             the slug with GitHub before storing; an unavailable check refuses.\n\
             \n\
             Unlike shell command substitution, non-cookie file and stdin input also\n\
             loses leading and trailing spaces and tabs. A value that must start or end\n\
             in whitespace cannot come from a file or stdin; cookie: ids take file and\n\
             stdin bytes verbatim. File and stdin payloads are limited to 512 KiB."
        }
        "import" => {
            "ck auth import --source <opencode|pi|gemini-cli|antigravity> --id <id>\n\
             ck auth import  pick detected accounts to import (no flags)\n\
             \x20              --json <file> [--provider <entry>] [--adapter <adapter>]\n\
             \x20              [--replace [--replace-account]]\n\
             \x20              [--account-id <id>] [--email <email>] [--org-name <name>]\n\
             \x20              [--clear-identity]\n\
             \n\
             \x20 --source <source>    which harness to read\n\
             \x20 --id <id>            vault credential id to create\n\
             \x20 --json <file>        required in the flag form: source file to read\n\
             \x20 --provider <entry>   opencode/pi: pick one auth.json entry; antigravity: pick\n\
             \x20                      an account by email or index; not used for gemini-cli\n\
             \x20 --adapter <adapter>  override the refresh adapter the method implies\n\
             \x20 --replace            overwrite an existing id, keeping its handles; keeps\n\
             \x20                      prior identity only when the incoming token belongs to\n\
             \x20                      the same account\n\
             \x20 --replace-account    with --replace: let another account take the place of\n\
             \x20                      the saved one. Without it, a terminal asks first\n\
             \x20 --account-id <id>    attach non-secret account metadata; required with email\n\
             \x20                      or org-name\n\
             \x20 --email <email>      account email metadata\n\
             \x20 --org-name <name>    account organization metadata\n\
             \x20 --clear-identity     remove non-secret account metadata\n\
             \n\
             SOURCES\n\
             \x20 opencode, pi    auth.json. An apikey:<p> id imports a {type:api,key}\n\
             \x20                 entry as a static key; an oauth id imports tokens.\n\
             \x20 gemini-cli      ~/.gemini/oauth_creds.json, one credential\n\
             \x20 antigravity     antigravity-accounts.json, defaults to activeIndex\n\
             \n\
             NOTES\n\
             After you import a login, the other program must stop using it. OpenAI,\n\
             Anthropic and Antigravity replace a login's token at each renewal and end the\n\
             login when two programs renew it. Use `ck auth login` instead: it gives the\n\
             vault its own login. API keys can be shared.\n\
             An imported Claude login ends after about four weeks. `ck auth login` gets\n\
             one for a year.\n\
             If the login belongs to another account than the saved one, --replace asks\n\
             first. Without a terminal it changes nothing until you add --replace-account.\n\
             When media defaults are set to ask, each new key that would join the\n\
             group asks once (default No); without a terminal, skip the group."
        }
        "set-identity" => {
            "ck auth set-identity <credential-id> --account-id <id> [--email <email>]\n\
             \x20                    [--org-name <name>] | --clear\n\
             \n\
             \x20 --account-id <id>  account identity to attach, instead of clearing metadata\n\
             \x20 --email <email>    account email; requires account-id\n\
             \x20 --org-name <name>  account organization; requires account-id\n\
             \x20 --clear            remove the account metadata instead of setting it\n\
             \n\
             NOTES\n\
             Update only non-secret account metadata. The vault decrypts and re-seals the\n\
             existing record without replacing token material, keeps its lifecycle state, and\n\
             bumps record_version because the encrypted envelope changed. Works for any\n\
             decryptable record, including needs-reauth or retired records."
        }
        "set-category" => {
            "ck auth set-category <credential-id>\n\
             \x20             (--set <csv> | --add <csv> | --remove <csv>)\n\
             \n\
             \x20 --set <csv>     replace the category set; an empty value clears it\n\
             \x20 --add <csv>     add normalized category names\n\
             \x20 --remove <csv>  remove category names\n\
             \n\
             NOTES\n\
             Names match ^[a-z][a-z0-9-]{1,31}$. A transition appends one set_category\n\
              audit row; a no-op is silent. Updates to a synced key reach all computers."
        }
        "reclassify" => {
            "ck auth reclassify --from-registry [--force]\n\
             \n\
             \x20 --from-registry  required acknowledgement of the catalog source\n\
             \x20 --force          replace non-empty differing sets; without it only empty\n\
             \x20                  sets are refilled. REFUSES if it would remove a\n\
             \x20                  category an active grant selects on: --force puts\n\
             \x20                  back the REGISTRY set, so a hand-assigned or\n\
             \x20                  migration-assigned category is dropped and that\n\
             \x20                  grant reaches fewer credentials, or none\n\
             \n\
             NOTES\n\
              Enumeration and all category transitions use one fenced transaction.\n\
              Prints how many synced names it would update on all your computers.\n\
              If any of those names has different live values, nothing is changed."
        }
        "mint-handle" => {
            "ck auth mint-handle --id <id>\n\
             \n\
             \x20 --id <id>  credential for which to mint a capability handle\n\
             \n\
             NOTES\n\
             Mint an unguessable capability handle for a credential — the token a consumer\n\
             presents to `credential.get`. A credential can have many handles."
        }
        "revoke-handle" => {
            "ck auth revoke-handle --handle <raw> | --hash <hex>\n\
             \n\
             \x20 --handle <raw>  the raw ckh_ bearer token\n\
             \x20 --hash <hex>    64 lowercase hex; when the raw value is gone, use the\n\
             \x20                 handle_hash column. Mint rows carry it too from the\n\
             \x20                 2026-09-19 build on; older mints name only the\n\
             \x20                 credential and the time (ck auth audit)\n\
             \n\
             NOTES\n\
             Revoke one capability handle (audited). The credential and its other handles\n\
             keep serving. Supply exactly one form. When no live handle matches (a\n\
             mistyped value, or one already revoked), nothing changes and the command\n\
             exits 6."
        }
        "revoke-all-handles" => {
            "ck auth revoke-all-handles --id <id>\n\
             \n\
             \x20 --id <id>  credential whose capability handles should all be revoked\n\
             \n\
             NOTES\n\
             Revoke every capability handle for a credential in one audited step. The record\n\
             itself is untouched (still refreshable; mint new handles later)."
        }
        "grant" => {
            "ck auth grant --principal <id|reserved:id|enrolled:name>\n\
             \x20             --selector-kind <exact|category|audience> --selector <value>\n\
             \x20             --operation <operation>\n\
             \n\
             \x20 --principal <principal>       reserved module or enrolled consumer name\n\
             \x20 --selector-kind <kind>        required: exact, category or audience\n\
             \x20 --selector <value>            credential id, category name or audience string\n\
             \x20 --operation <operation>        grant authority (no `--op` alias)\n\
             \n\
             NOTES\n\
             exact matches one credential id byte for byte. category matches every\n\
             credential carrying that category, so the set moves as categories are\n\
             assigned. Both are stored as bare text; neither carries a kind marker.\n\
             --prefix is gone: its reach changed whenever someone named a new\n\
             credential. A former prefix that named a family is a category now.\n\
             Each operation is a separate authority; none implies another.\n\
             read: fetch the token (get_scoped), status, public_key, report_auth_failure.\n\
             sign: sign with a signing key. open: open with a KEM key.\n\
             list: see the row in list_scoped with its identity and refresh adapter,\n\
             and nothing else. It never returns a token or exercises a key.\n\
             deposit: cerebellum-style module write access for cookie: records only.\n\
             Requires a reserved principal and category browser-session selector; it\n\
             grants no read access. A module can replace only rows it created.\n\
             account_token: exchange a machine proof for one audience's worker token.\n\
             account_identity: read the account this computer is signed into, no token.\n\
             Both require selector-kind audience; account_identity requires selector\n\
             cortexkit-account. Only a reserved module can use the identity read.\n\
             REACHES shows token or account, not a credential count, for these grants.\n\
             seal: seal messages in HPKE auth mode under one KEM key, which recipients\n\
             then attribute to that key. Exact selector only: a category grant would\n\
             extend that to keys added later. Every seal is audited. It grants no read,\n\
             open, sign or list access, and no other grant implies it.\n\
             policy_token: get a GitHub token limited to what the person allowed one\n\
             GitHub App bot. Exact selector only; it grants no read access.\n\
             installation_token: get a read-only token to clone one GitHub repository.\n\
             Only reserved:entorhinal can use it, with exact opaque:cortexkit-github.\n\
             On success a second line says how many credentials the grant reaches\n\
             now (`reaches N credentials`), counted as `ck auth grants` counts it. A\n\
             grant that reaches nothing still succeeds, with a warning on stderr\n\
             listing the categories that exist and the fix (deposit grants are not\n\
             warned). A category grant also names uncategorized credentials whose\n\
             registry defaults include it, and points at\n\
             `ck auth reclassify --from-registry`.\n\
             An enrolled name with no live enrollment still gets the grant, with a\n\
             warning: nothing can use it now; whoever is later approved under exactly\n\
             that name gets it. Revoke the grant if granting ahead was a mistake."
        }
        "revoke-grant" => {
            "ck auth revoke-grant --principal <id|reserved:id|enrolled:name>\n\
             \x20             --selector-kind <exact|category|audience> --selector <value>\n\
             \x20                    --operation <operation>\n\
             \n\
             \x20 --principal <id|reserved:id|enrolled:name>\n\
             \x20                               module or enrolled consumer principal\n\
             \x20 --selector-kind <kind>        required: exact, category or audience\n\
             \x20 --selector <value>            credential id, category name or audience string\n\
             \x20 --operation <operation>        revoke authority (no `--op` alias)\n\
             \n\
             NOTES\n\
             Revocation is exact over principal, selector kind, selector, and operation.\n\
             Revoking list leaves any read grant on the same selector in place.\n\
             Operations: read, sign, open, list, deposit, account_token, seal,\n\
             policy_token, installation_token, account_identity. seal, policy_token and\n\
             installation_token require exact selectors. account_identity requires\n\
             selector-kind audience and selector cortexkit-account."
        }
        "reactivate" => {
            "ck auth reactivate --id <id>\n\
             \n\
             \x20 --id <id>  credential to clear from needs-reauth\n\
             \n\
             NOTES\n\
             Clear needs-reauth WITHOUT replacing the secret: the operator asserting the\n\
             credential was marked dead in error (a consumer can misreport a provider's\n\
             refusal). The stored material is untouched, so this is not a re-login.\n\
             \n\
             Self-correcting: the next use verifies it, and a credential that really is dead\n\
             returns to needs-reauth on its own. Refused for `corrupt` records — those failed\n\
             our own integrity check and only a re-deposit fixes them. An App Store Connect\n\
             key comes back from any state as long as its stored fields still open."
        }
        "invalidate" => {
            "ck auth invalidate --id <id>\n\
             \n\
             \x20 --id <id>  credential to mark needs-reauth\n\
             \n\
             NOTES\n\
             Mark a credential needs-reauth (stops serving until re-login) and revoke all\n\
             handles. `logout` is the usual operator verb; this is the lower-level primitive."
        }
        "audit" => {
            "ck auth audit [--limit <N>]\n\
             \n\
             \x20 --limit <N>  maximum audit entries to print; defaults to all entries\n\
             \n\
             NOTES\n\
             Print the tamper-evident HMAC audit chain. Reads LEASE-FREE, so it is safe\n\
             against a running daemon -- do not stop the vault for this.\n\
             Each row prints seq, op, credential, actor, any alarm, and the\n\
             payload hash when the row carries one (sign rows carry the plain\n\
             SHA-256 of the signed bytes). Rows without a hash print as before.\n\
             \n\
             This is where a refresh that worked appears, as refresh_commit. 'ck auth events'\n\
             doesn't show those, so look here to see whether a credential is refreshed."
        }
        "events" => {
            "ck auth events [--limit <N>]\n\
             \n\
             \x20 --limit <N>  print at most this many events, at least 1; defaults to 20\n\
             \n\
             NOTES\n\
             Print recent authentication events: why a credential stopped working. Records a\n\
             consumer's reported provider status (401 vs 403) and refresh failures, neither\n\
             of which the audit chain can carry. A scoped_first_use row is no error: a\n\
             program used its permission for a credential for the first time. The row doesn't\n\
             say whether the program then got what it asked for.\n\
             \n\
             `applied` says whether the event changed the credential. A report naming a\n\
             record_version the vault had already replaced is a deliberate no-op -- shown\n\
             here as applied=no, because a consumer acting on stale state is worth seeing and\n\
             leaves no other trace.\n\
             \n\
             Reads the store read-only and takes no lease, so it works against a RUNNING\n\
             vault. These rows are diagnostics, not evidence: unlike the audit chain they are\n\
             not tamper-evident and may be pruned. For what authoritatively happened, use\n\
             `audit`."
        }
        "usable" => {
            "ck auth usable\n\
             \n\
             NOTES\n\
             Open every credential's envelope and report what its contents imply.\n\
             \n\
             The only command that decrypts. 'status' and 'list' read plaintext metadata, so\n\
             neither can see a record that decrypts to nothing usable.\n\
             \n\
             STRANDED means neither a usable access token nor refresh material remains.\n\
             Expiry alone is normal for an active record that can refresh on the next read.\n\
             If a record needs a refresh but its adapter cannot use the stored material,\n\
             the report says 'unsupported refresh configuration'.\n\
             A login that can't be renewed shows its end date and the command to sign\n\
             in again. A signed-out or damaged one is shown as not in use.\n\
             \n\
             Safe while the daemon runs: read-only, takes no lease, writes nothing.\n\
             \n\
             'stranded: 0' is the expected reading."
        }
        "verify-audit" => {
            "ck auth verify-audit [--store]\n\
             \n\
             \x20 --store  also check the database itself with SQLite quick_check\n\
             \n\
             NOTES\n\
             Verify the audit chain for edited, reordered or inserted entries. Safe\n\
             while the daemon runs: takes no writer lease.\n\
             With --store, both checks read the same snapshot and are reported\n\
             separately; the command exits nonzero if either fails. quick_check does\n\
             not compare every index with its table.\n\
             \n\
             Neither form detects entries cut from the end without an independent\n\
             record of the last entry (auditSeq/auditTipMac). See the operator runbook:\n\
             docs/operator-runbook.md#detecting-a-truncated-chain"
        }
        "rotate-master-key" => {
            "ck auth rotate-master-key\n\
             \n\
             NOTES\n\
             Rotate the vault master key using two crash-safe slots. Stop the daemon first.\n\
             Re-seal readable rows under the new key. Rows newly marked corrupt are listed\n\
             separately from rows already marked corrupt before rotation."
        }
        "unlock" => password_cli::UNLOCK_HELP,
        "bootstrap" => {
            "ck auth bootstrap [--check [--json]] [--password-stdin] [--replace-empty]\n\
             \n\
             \x20 --check  try how this computer can keep the vault's key; change nothing\n\
             \x20 --json   print the answer of --check as JSON\n\
             \x20 --password-stdin  Linux: put the key behind a password, read as one line\n\
             \x20                   from a pipe\n\
             \x20 --replace-empty   start again if the vault that is here was never used\n\
             \n\
             NOTES\n\
             Set up a new vault: make its master key. Stop the vault first. A vault that\n\
             has a key is left as it is, so running this again does no harm.\n\
             \n\
             The master key never lies on the disk in plain text. On macOS it is in your\n\
             login keychain, on Windows in Credential Manager. On Linux this command\n\
             takes the first way that really works:\n\
             \x20 1. the keyring, if one is open (a desktop you are signed in to)\n\
             \x20 2. a key file that systemd 256 or newer encrypts for this computer and\n\
             \x20    your account; it opens by itself after a restart\n\
             \x20 3. a password. If only that is left, nothing is written and the exit\n\
             \x20    status is 50.\n\
             \n\
             With --password-stdin, the vault is locked after each restart of the computer\n\
             until you run ck auth unlock. The password needs at least 12 characters (exit\n\
             51 if it is shorter). Nobody can recover it for you: make a recovery key as\n\
             well, with ck auth recovery-key create.\n\
             \n\
             If you lost the password of a vault that never held anything, start again with\n\
             --replace-empty. The old vault and its key move to a folder named\n\
             <vault folder>.aside-<date> beside it, and a new vault takes its place. A\n\
             vault that holds something stays as it is (exit 53): use ck auth recover.\n\
             \n\
             A vault that Keep both set up keeps its key under a name of its own. It\n\
             refuses --key-path and CK_MASTER_KEY_PATH, and --replace-empty exits 54\n\
             without moving the vault or its key.\n\
             \n\
             A folder that came back from a backup already has its key: use\n\
             ck auth recover, not this command."
        }
        "overrides" => return usage_short(),
        _ => return format!("no help for '{verb}'\n\n{}", usage_short()),
    };
    body.to_string()
}

/// Commit one admin op, choosing the backend by `--subc`:
///
/// - `--subc <connection-file>` present: commit through the RUNNING module over the
///   route plane (admin.challenge → master-key message authentication code (MAC) →
///   admin.op). Zero downtime; the
///   module is the single writer, serializing the op against live refreshes. If no
///   live module is reachable, fall back to the offline path (nothing was
///   dispatched, so the fallback cannot double-execute).
/// - absent: use a lease-free reader for signing public keys. Other operations
///   on this path take the offline writer lease (daemon must be stopped).
///
/// A REFUSAL from a live module is terminal (never falls back — the module is alive
/// and said no); a DISPATCHED op with a lost response is indeterminate (never falls
/// back or retries — it may have committed; the operator verifies first).
fn commit_admin(
    global: &GlobalArgs,
    op: credentials_core::admin_ops::AdminOpBody,
) -> Result<serde_json::Value, CliError> {
    let not_found = match &op {
        AdminOpBody::EnrollApprove { request_id, .. }
        | AdminOpBody::EnrollDeny { request_id, .. } => Some(missing_pending_request(request_id)),
        AdminOpBody::EnrollRevoke { name, .. }
        | AdminOpBody::EnrollLabel { name, .. }
        | AdminOpBody::EnrollReissue { name, .. } => Some(format!(
            "no live enrollment named {name} (list them with `ck auth enroll list`)"
        )),
        _ => None,
    };
    commit_admin_over(global, op, None, admin_client::commit)
        .map_err(|error| enrollment_admin_error(error, not_found))
        .inspect(print_flow_pin_replacement)
}

fn flow_pin_replacement_line(reply: &serde_json::Value) -> Option<String> {
    let count = |field: &str| {
        reply
            .get(field)
            .and_then(serde_json::Value::as_u64)
            .filter(|n| *n > 0)
    };
    if let Some(n) = count("automations_kept") {
        let subject = if n == 1 {
            "automation now uses"
        } else {
            "automations now use"
        };
        return Some(format!("{n} {subject} the new key."));
    }
    count("automations_waiting").map(|n| {
        let subject = if n == 1 {
            "automation waits"
        } else {
            "automations wait"
        };
        format!("{n} {subject} for a fresh approval.")
    })
}

fn print_flow_pin_replacement(reply: &serde_json::Value) {
    if let Some(line) = flow_pin_replacement_line(reply) {
        println!("{line}");
    }
}

#[test]
fn flow_pin_replacement_cli_receipt_describes_kept_waiting_and_absent_counts() {
    use serde_json::json;
    assert_eq!(
        flow_pin_replacement_line(&json!({"automations_kept": 3})).as_deref(),
        Some("3 automations now use the new key.")
    );
    assert_eq!(
        flow_pin_replacement_line(&json!({"automations_waiting": 1})).as_deref(),
        Some("1 automation waits for a fresh approval.")
    );
    assert_eq!(flow_pin_replacement_line(&json!({"stored":true})), None);
}

fn enrollment_admin_error(error: CliError, not_found: Option<String>) -> CliError {
    // The route carries NotFound as its existing display text, not a typed error code.
    // Limit the translation to enrollment ops so other missing records keep their meaning.
    let missing = matches!(&error, CliError::Store(StoreOpError::NotFound))
        || matches!(&error, CliError::RouteRefused(reason) if reason == &StoreOpError::NotFound.to_string());
    match not_found {
        Some(message) if missing => CliError::Usage(message),
        _ => error,
    }
}

fn commit_login_admin(
    global: &GlobalArgs,
    op: AdminOpBody,
    preflighted_key: MasterKey,
    args: &[String],
) -> Result<serde_json::Value, CliError> {
    let explicit = provider_id_flags(args)?;
    let id = match &op {
        AdminOpBody::Store { id, .. }
        | AdminOpBody::StoreWithIdentityPolicy { id, .. }
        | AdminOpBody::StoreWithMediaChoice { id, .. } => id.clone(),
        _ => return Err(CliError::Usage("login requires a deposit op".into())),
    };
    let mode = if !explicit.is_empty()
        && matches!(
            &op,
            AdminOpBody::Store {
                mode: StoreMode::Create,
                ..
            } | AdminOpBody::StoreWithMediaChoice {
                mode: StoreMode::Create,
                ..
            }
        ) {
        SetProvidersMode::Set
    } else {
        SetProvidersMode::Add
    };
    let ids = deposit_provider_ids(global, &id, explicit)?;
    let result = commit_login_deposit(
        global,
        op,
        preflighted_key,
        LoginProviderDeposit {
            id: &id,
            mode,
            ids: &ids,
        },
        AccountSwitch::from_args(args),
    )?;
    if !has_flag(args, "--json") {
        print_flow_pin_replacement(&result);
    }
    if ids.is_empty() {
        print_missing_provider_note(global, &id);
    }
    Ok(result)
}

fn check_deposit_provider_flags(id: Option<&str>, ids: &[String]) -> Result<(), CliError> {
    if !ids.is_empty() && id.is_some_and(|id| parse_credential_id(id).provider.contains("-gw-")) {
        return Err(CliError::Usage(
            "without gateway flags, an id whose service contains -gw- cannot take --provider-id; use ck auth set-providers instead".into(),
        ));
    }
    if let Some(value) = ids.iter().find(|id| id.contains("-gw-")) {
        return Err(CliError::Usage(
            StoreOpError::InvalidProviderId {
                rule: credentials_core::provider_ids::ProviderIdRule::Reserved,
                value: value.clone(),
            }
            .to_string(),
        ));
    }
    Ok(())
}

fn deposit_provider_ids(
    global: &GlobalArgs,
    id: &str,
    explicit: Vec<String>,
) -> Result<Vec<String>, CliError> {
    check_deposit_provider_flags(Some(id), &explicit)?;
    login_shared::deposit_provider_ids(
        id,
        explicit,
        || {
            credentials_core::store::registered_providers_read_only(&store_path(global))
                .unwrap_or_default()
        },
        || !stored_login_provider_ids(global, id).is_empty(),
    )
    .map_err(|ReservedDefaultProviderId(value)| {
        let service = parse_credential_id(id).provider;
        let error = StoreOpError::InvalidProviderId {
            rule: credentials_core::provider_ids::ProviderIdRule::Reserved,
            value,
        };
        CliError::Usage(format!(
            "{error}; registered service {service} has a reserved default provider id; repair it with ck auth provider set --service {service} before depositing"
        ))
    })
}

/// The provider ids already stored for `id`, without a lease or a master key.
/// A read failure or a missing row reads as none, so a fresh credential gets
/// its catalog default; a replace that already carries ids keeps them.
fn stored_login_provider_ids(global: &GlobalArgs, id: &str) -> Vec<String> {
    let path = store_path(global);
    if !path.exists() {
        return Vec::new();
    }
    match credentials_core::store::list_meta_read_only(&path) {
        Ok(rows) => rows
            .into_iter()
            .find(|(stored_id, _)| stored_id == id)
            .map(|(_, meta)| meta.provider_ids)
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// How a running vault begins its refusal of a login for another account. The rest is the
/// text for the person.
const ACCOUNT_CHANGED: &str = "account_changed/permanent: ";

/// What to do when the person signed in with another account than the saved one.
#[derive(Clone, Copy)]
enum AccountSwitch {
    Replace,
    Ask,
    Refuse,
}

impl AccountSwitch {
    fn from_args(args: &[String]) -> Self {
        if has_flag(args, "--replace-account") {
            Self::Replace
        } else if has_flag(args, "--json") {
            Self::Refuse
        } else {
            Self::on_a_terminal()
        }
    }

    /// The same for `ck auth import`, whose `--json` names a file.
    fn for_import(args: &[String]) -> Self {
        if has_flag(args, "--replace-account") {
            Self::Replace
        } else {
            Self::on_a_terminal()
        }
    }

    fn on_a_terminal() -> Self {
        use std::io::IsTerminal as _;
        if browser_login::stdin_is_terminal() && std::io::stdout().is_terminal() {
            Self::Ask
        } else {
            Self::Refuse
        }
    }

    /// Whether to send a refused sign-in once more, now allowed to replace the account.
    /// `refusal` names both accounts. The refused try changed nothing.
    fn replaces_after(self, refusal: &str) -> Result<bool, CliError> {
        if !matches!(self, Self::Ask) {
            return Ok(false);
        }
        let accounts = refusal
            .rsplit_once(" Nothing was saved.")
            .map_or(refusal, |(accounts, _)| accounts);
        println!("{accounts}");
        let replace = browser_login::confirm("Replace it?")
            .map_err(|e| CliError::Io(format!("reading the answer: {e}")))?;
        if replace {
            Ok(true)
        } else {
            Err(CliError::Usage("Nothing was saved.".into()))
        }
    }
}

/// Replace a saved login with an imported one. If they belong to different accounts, the
/// vault refuses first, and the login is sent once more after a yes.
fn commit_import_replacement(
    global: &GlobalArgs,
    mut op: AdminOpBody,
    accounts: AccountSwitch,
) -> Result<serde_json::Value, CliError> {
    if matches!(accounts, AccountSwitch::Replace) {
        login_shared::replace_account(&mut op);
    }
    let refused = match commit_admin(global, op.clone()) {
        Err(refused) => refused,
        stored => return stored,
    };
    let refusal = match &refused {
        CliError::Store(refusal @ StoreOpError::AccountChanged(_)) => refusal.to_string(),
        CliError::RouteRefused(message) => match message.strip_prefix(ACCOUNT_CHANGED) {
            Some(refusal) => refusal.to_owned(),
            None => return Err(refused),
        },
        _ => return Err(refused),
    };
    if !accounts.replaces_after(&refusal)? {
        return Err(refused);
    }
    login_shared::replace_account(&mut op);
    commit_admin(global, op)
}

struct LoginProviderDeposit<'a> {
    id: &'a str,
    mode: SetProvidersMode,
    ids: &'a [String],
}

/// Keep the preflighted key and offline lease for both writes: a successful login
/// must not ask for the master key again merely to attach non-secret metadata.
fn commit_login_deposit(
    global: &GlobalArgs,
    mut op: AdminOpBody,
    key: MasterKey,
    providers: LoginProviderDeposit<'_>,
    accounts: AccountSwitch,
) -> Result<serde_json::Value, CliError> {
    let LoginProviderDeposit { id, mode, ids } = providers;
    if matches!(accounts, AccountSwitch::Replace) {
        login_shared::replace_account(&mut op);
    }
    let mut warned = false;
    if let Some(conn) = &global.subc_conn {
        use admin_client::RouteCommit;

        enum RouteDepositFailure {
            NoLiveModule(String, Box<AdminOpBody>),
            Other(CliError),
        }

        // Keep both writes on the same route. Falling back after the deposit
        // would attempt to acquire the running daemon's writer lease.
        let result = login_shared::commit_deposit(op, id, mode, ids, |mut op| {
            attach_cli_sync_review(&mut op, &mut warned, |domain, id| {
                let db = store_path(global);
                if db.exists() {
                    EncryptedStore::sync_items_read_only(&db, &key, domain, id)
                        .map_err(CliError::Store)
                } else {
                    Ok(None)
                }
            })
            .map_err(RouteDepositFailure::Other)?;
            let send = |op: &AdminOpBody| {
                admin_client::commit_sign_in(
                    &global.data_dir,
                    &resolver_config(global),
                    &global.custody,
                    conn,
                    op,
                    Some(&key),
                )
            };
            let mut outcome = send(&op);
            if let RouteCommit::Refused(refusal) = &outcome {
                if let Some(refusal) = refusal.strip_prefix(ACCOUNT_CHANGED) {
                    if accounts
                        .replaces_after(refusal)
                        .map_err(RouteDepositFailure::Other)?
                    {
                        login_shared::replace_account(&mut op);
                        outcome = send(&op);
                    }
                }
            }
            match outcome {
                RouteCommit::NoLiveModule(message) => {
                    Err(RouteDepositFailure::NoLiveModule(message, Box::new(op)))
                }
                outcome => provider_route_result(outcome).map_err(RouteDepositFailure::Other),
            }
        });
        return match result {
            Ok(result) => Ok(result),
            Err(DepositError::Store(RouteDepositFailure::NoLiveModule(m, op))) => {
                if non_empty_env("SUBC_CONNECTION_FILE")
                    .map(PathBuf::from)
                    .as_ref()
                    == Some(conn)
                {
                    return Err(CliError::LocalFailure(m));
                }
                eprintln!("(no live module: {m}; using the offline lease path)");
                commit_offline_login_deposit(global, key, *op, providers, warned, accounts)
            }
            Err(DepositError::Store(RouteDepositFailure::Other(error))) => Err(error),
            Err(DepositError::SetProviders(error)) => {
                let error = match error {
                    RouteDepositFailure::NoLiveModule(message, _) => {
                        CliError::LocalFailure(message)
                    }
                    RouteDepositFailure::Other(error) => error,
                };
                Err(provider_deposit_error(id, mode, ids, error))
            }
        };
    }
    commit_offline_login_deposit(global, key, op, providers, warned, accounts)
}

fn commit_offline_login_deposit(
    global: &GlobalArgs,
    key: MasterKey,
    op: AdminOpBody,
    LoginProviderDeposit { id, mode, ids }: LoginProviderDeposit<'_>,
    mut warned: bool,
    accounts: AccountSwitch,
) -> Result<serde_json::Value, CliError> {
    let store = open_for_admin_with_key(global, true, Some(key))?;
    login_shared::commit_deposit(op, id, mode, ids, |mut op| {
        attach_cli_sync_review(&mut op, &mut warned, |domain, id| {
            store.sync_items_for(domain, id).map_err(CliError::Store)
        })?;
        let send = |op: AdminOpBody| {
            credentials_core::admin_ops::apply(
                &store,
                op,
                "offline-cli",
                credentials_core::admin_approval::ApprovalContext::Offline,
            )
        };
        let result = match send(op.clone()) {
            Err(refusal @ StoreOpError::AccountChanged(_))
                if accounts.replaces_after(&refusal.to_string())? =>
            {
                login_shared::replace_account(&mut op);
                send(op)
            }
            result => result,
        };
        result.map_err(CliError::offline_admin_error)
    })
    .map_err(|error| match error {
        DepositError::Store(error) => error,
        DepositError::SetProviders(error) => provider_deposit_error(id, mode, ids, error),
    })
}

fn provider_route_result(
    outcome: admin_client::RouteCommit,
) -> Result<serde_json::Value, CliError> {
    match outcome {
        admin_client::RouteCommit::Committed(result) => Ok(result),
        admin_client::RouteCommit::Refused(m) => Err(CliError::route_refused(m)),
        admin_client::RouteCommit::Indeterminate(m) => Err(CliError::RouteIndeterminate(m)),
        admin_client::RouteCommit::VaultRestarting(m) => Err(CliError::VaultRestarting(m)),
        admin_client::RouteCommit::VaultClosed(m) => Err(CliError::VaultClosed(m)),
        admin_client::RouteCommit::LocalFailure(m) | admin_client::RouteCommit::NoLiveModule(m) => {
            Err(CliError::LocalFailure(m))
        }
    }
}

fn provider_deposit_error(
    id: &str,
    mode: SetProvidersMode,
    ids: &[String],
    error: CliError,
) -> CliError {
    for line in provider_deposit_error_lines(id, mode, ids, &error) {
        eprintln!("{line}");
    }
    error
}

fn provider_deposit_error_lines(
    id: &str,
    mode: SetProvidersMode,
    ids: &[String],
    error: &CliError,
) -> [String; 2] {
    let flag = match mode {
        SetProvidersMode::Set => "--set",
        SetProvidersMode::Add => "--add",
        SetProvidersMode::Remove => "--remove",
    };
    [
        format!("note: deposit of {id} stood; provider ids were not confirmed: {error}"),
        format!(
            "retry: ck auth set-providers --id {id} {flag} {}",
            ids.join(" ")
        ),
    ]
}

fn set_providers_op(id: &str, mode: SetProvidersMode, ids: &[String]) -> AdminOpBody {
    AdminOpBody::SetProviders {
        items: None,
        v: ADMIN_OP_SCHEMA_V2,
        credential_id: id.into(),
        mode,
        provider_ids: ids.to_vec(),
    }
}

fn check_cli_provider_ids(ids: &[String], cap: bool) -> Result<(), CliError> {
    credentials_core::provider_ids::check_provider_ids(ids).map_err(CliError::Store)?;
    let max = credentials_core::provider_ids::MAX_PROVIDER_IDS_PER_CREDENTIAL;
    if cap && ids.len() > max {
        return Err(CliError::Store(StoreOpError::InvalidProviderId {
            rule: credentials_core::provider_ids::ProviderIdRule::Count,
            value: ids[max].clone(),
        }));
    }
    Ok(())
}

fn provider_id_flags(args: &[String]) -> Result<Vec<String>, CliError> {
    let ids = provider_id_values(args)?;
    check_cli_provider_ids(&ids, true)?;
    Ok(ids)
}

fn provider_id_values(args: &[String]) -> Result<Vec<String>, CliError> {
    let mut ids = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--provider-id" {
            let value = args
                .get(i + 1)
                .filter(|s| !s.starts_with("--"))
                .ok_or_else(|| CliError::Usage("--provider-id needs a value".into()))?;
            ids.push(value.clone());
            i += 2;
        } else if matches!(
            args[i].as_str(),
            "--id"
                | "--payload-file"
                | "--generate-hex"
                | "--category"
                | "--kind"
                | "--expires-ms"
                | "--expected-hash"
                | "--client-id"
                | "--client-secret-file"
                | "--scope"
                | "--gateway-base-url"
                | "--gateway-auth-header"
                | "--gateway-auth-scheme"
                | "--gateway-header"
                | "--provider"
                | "--account"
        ) {
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(ids)
}

/// `route` sends one op to the running vault: at once, or patiently for a sign-in.
fn commit_admin_over(
    global: &GlobalArgs,
    mut op: credentials_core::admin_ops::AdminOpBody,
    mut preflighted_key: Option<MasterKey>,
    route: fn(
        &std::path::Path,
        &credentials_core::resolver::ResolverConfig,
        &Custody,
        &std::path::Path,
        &AdminOpBody,
        Option<&MasterKey>,
    ) -> admin_client::RouteCommit,
) -> Result<serde_json::Value, CliError> {
    if let AdminOpBody::Reclassify { force, .. } = &op {
        let db = store_path(global);
        if db.exists()
            && EncryptedStore::sync_box_configured_read_only(&db).map_err(CliError::Store)?
        {
            if preflighted_key.is_none() {
                preflighted_key = Some(resolve_store_key(global)?);
            }
            let count = EncryptedStore::reclassify_sync_count_read_only(
                &db,
                preflighted_key.as_ref().expect("resolved key"),
                *force,
            )
            .map_err(CliError::Store)?;
            eprintln!("Reclassify will update {count} synced name(s) on all your computers.");
        }
    }
    attach_cli_sync_review(&mut op, &mut false, |domain, id| {
        let db = store_path(global);
        if db.exists()
            && EncryptedStore::sync_box_configured_read_only(&db).map_err(CliError::Store)?
        {
            if preflighted_key.is_none() {
                preflighted_key = Some(resolve_store_key(global)?);
            }
            EncryptedStore::sync_items_read_only(
                &db,
                preflighted_key.as_ref().expect("resolved key"),
                domain,
                id,
            )
            .map_err(CliError::Store)
        } else {
            Ok(None)
        }
    })?;
    if let Some(conn_path) = &global.subc_conn {
        match route(
            &global.data_dir,
            &resolver_config(global),
            &global.custody,
            conn_path,
            &op,
            preflighted_key.as_ref(),
        ) {
            admin_client::RouteCommit::Committed(v) => return Ok(v),
            admin_client::RouteCommit::Refused(m) => return Err(CliError::route_refused(m)),
            admin_client::RouteCommit::LocalFailure(m) => return Err(CliError::LocalFailure(m)),
            admin_client::RouteCommit::Indeterminate(m) => {
                return Err(CliError::RouteIndeterminate(m))
            }
            // A restarting vault still holds the lease, so the offline path
            // below cannot write either. Refuse without falling back.
            admin_client::RouteCommit::VaultRestarting(m) => {
                return Err(CliError::VaultRestarting(m));
            }
            admin_client::RouteCommit::VaultClosed(m) => return Err(CliError::VaultClosed(m)),
            admin_client::RouteCommit::NoLiveModule(m) => {
                if non_empty_env("SUBC_CONNECTION_FILE")
                    .map(PathBuf::from)
                    .as_ref()
                    == Some(conn_path)
                {
                    return Err(CliError::LocalFailure(m));
                }
                // Nothing was dispatched; the offline path below is safe.
                let path = if matches!(op, AdminOpBody::SigningPublicKey { .. }) {
                    "offline read-only path"
                } else {
                    "offline lease path"
                };
                eprintln!("(no live module: {m}; using the {path})");
            }
        }
    }
    if let AdminOpBody::SigningPublicKey { id, .. } = op {
        return keys_cli::read_signing_public_key_offline(global, &id);
    }
    let store = open_for_admin_with_key(global, true, preflighted_key.take())?;
    #[cfg(all(windows, debug_assertions, feature = "windows-runtime-test-seam"))]
    credentials_core::test_support::windows_runtime_pause("writer")
        .map_err(|e| CliError::Io(e.to_string()))?;
    credentials_core::admin_ops::apply_terminal(
        &store,
        op,
        "offline-cli",
        credentials_core::admin_approval::ApprovalContext::Offline,
        None,
    )
    .map_err(CliError::offline_admin_error)
}

fn attach_cli_sync_review(
    op: &mut AdminOpBody,
    warned: &mut bool,
    read: impl FnOnce(
        &str,
        &str,
    )
        -> Result<Option<Vec<credentials_core::store::SyncResolveCandidate>>, CliError>,
) -> Result<(), CliError> {
    let removes = matches!(
        op,
        AdminOpBody::Remove { .. } | AdminOpBody::SecretDelete { .. }
    );
    let keeps_only_here = op.keeps_only_here().is_some() || op.keeps_secret_only_here().is_some();
    if let Some((domain, id, items)) = op.sync_change_target() {
        if items.is_none() {
            *items = read(domain, id)?;
            if items.is_some() && !*warned {
                if keeps_only_here {
                    eprintln!(
                        "This change keeps the value on this computer and deletes it from your other computers."
                    );
                } else {
                    let action = if removes { "removes" } else { "replaces" };
                    eprintln!("This change {action} the value on all your computers.");
                }
                *warned = true;
            }
        }
    }
    Ok(())
}

/// Open the vault for an admin write: resolve the master key (proof of possession)
/// and take the single-writer lease (proof the daemon is stopped). Either failing
/// is a clean, typed refusal.
/// `route_path_exists` is the CALLER's answer, not this function's: the same lease
/// failure means different things to its two callers. A mutation can be committed
/// through the running daemon, so `--subc` is a real remedy; `rotate-master-key` has no
/// admin op and can only run offline, so the same advice sends an operator through a
/// door that is not there -- during a key compromise, when they can least afford it.
#[cfg(test)]
fn open_for_admin(
    global: &GlobalArgs,
    route_path_exists: bool,
) -> Result<EncryptedStore, CliError> {
    open_for_admin_with_key(global, route_path_exists, None)
}

fn open_for_admin_with_key(
    global: &GlobalArgs,
    route_path_exists: bool,
    preflighted_key: Option<MasterKey>,
) -> Result<EncryptedStore, CliError> {
    let store = open_admin_store(global, route_path_exists, preflighted_key)?;
    recovery_cli::heal(&global.data_dir, &store);
    Ok(store)
}

fn open_admin_store(
    global: &GlobalArgs,
    route_path_exists: bool,
    preflighted_key: Option<MasterKey>,
) -> Result<EncryptedStore, CliError> {
    global
        .custody
        .recheck(&global.data_dir)
        .map_err(CliError::MasterKey)?;
    // The writer open can create a vault. For a missing store, prove possession
    // before taking that path; for an existing store, keep the lease-first order.
    let store_was_missing = !store_path(global).exists();
    let preflighted_key = match preflighted_key {
        None if store_was_missing => Some(resolve_store_key(global)?),
        key => key,
    };
    // A held lease means the daemon is up — the structural "while stopped" gate.
    let store = open_sqlite(&descriptor(global))
        .map_err(|error| CliError::opening(error, route_path_exists))?;
    // Crash-safe resolve happens before migration because migration 10 must decrypt
    // the existing audit-chain key before it writes category assignments.
    let db_key_id = EncryptedStore::read_db_key_id(&store).map_err(CliError::StoreOpen)?;
    let key = match (db_key_id, preflighted_key) {
        (Some(db_key_id), Some(key)) if key.key_id() == db_key_id => key,
        (Some(db_key_id), _) => global
            .custody
            .resolve(&resolver_config(global), Some(db_key_id))
            .map_err(CliError::MasterKey)?,
        (None, Some(key)) => key,
        (None, None) => global
            .custody
            .resolve(&resolver_config(global), None)
            .map_err(CliError::MasterKey)?,
    };
    if store_was_missing {
        global
            .custody
            .record_resolved_key_source(&resolver_config(global))
            .map_err(CliError::MasterKey)?;
    }
    global
        .custody
        .recheck(&global.data_dir)
        .map_err(CliError::MasterKey)?;
    EncryptedStore::migrate_with_key(&store, &key).map_err(CliError::StoreOpen)?;
    let store = EncryptedStore::open(store, key).map_err(CliError::Store)?;
    store.refresh_key_name_record(&global.custody);
    Ok(store)
}

/// Resolve the key for the destination store before an interactive flow opens a prompt.
/// A missing store uses the configured current key, while an existing store selects the
/// key whose fingerprint the database records.
fn resolve_store_key(global: &GlobalArgs) -> Result<MasterKey, CliError> {
    global
        .custody
        .recheck(&global.data_dir)
        .map_err(CliError::MasterKey)?;
    let path = store_path(global);
    let db_key_id = if path.exists() {
        let conn = credentials_core::usable::open_store_read_only(&path)
            .map_err(|error| CliError::Io(error.to_string()))?;
        credentials_core::usable::read_db_key_id_read_only(&conn)
    } else {
        None
    };
    global
        .custody
        .resolve(&resolver_config(global), db_key_id)
        .map_err(CliError::MasterKey)
}

enum LoginMethod {
    ProviderSignIn,
    StaticKey,
}

/// Refuse login failures that are knowable before an authorization code or device
/// code is spent. The read-only probes take no writer lease, so this stays compatible
/// with both the online commit path and the daemon-stopped fallback.
fn preflight_login(
    global: &GlobalArgs,
    method: LoginMethod,
    id: &str,
    replace: bool,
    already_exists_message: String,
) -> Result<MasterKey, CliError> {
    preflight_login_with_resource(global, method, id, replace, already_exists_message, None)
}

fn preflight_login_with_resource(
    global: &GlobalArgs,
    method: LoginMethod,
    id: &str,
    replace: bool,
    already_exists_message: String,
    resource: Option<&str>,
) -> Result<MasterKey, CliError> {
    shared_copy_cli::refuse(global, id)?;
    let path = store_path(global);
    let key = resolve_store_key(global)?;

    let exists = if path.exists() {
        // The version-aware reader, so the CLI has ONE lease-free metadata reader rather
        // than two that could drift. This caller only needs existence, so the version is
        // discarded here; the verbs that render a reduced view are the ones that use it.
        match credentials_core::store::list_meta_read_only_with_schema(&path) {
            Ok((rows, _)) => match rows.iter().find(|(stored_id, _)| stored_id == id) {
                Some((_, meta)) if resource.is_some() && meta.resource.as_deref() != resource => {
                    return Err(CliError::Store(StoreOpError::McpIdInUse));
                }
                Some(_) => true,
                None => false,
            },
            Err(StoreOpError::NotFound) => false,
            Err(error) => return Err(CliError::Store(error)),
        }
    } else {
        false
    };
    match (replace, exists) {
        (false, true) => Err(CliError::Usage(already_exists_message)),
        (true, false) => Err(CliError::Store(StoreOpError::NotFound)),
        _ => {
            if matches!(method, LoginMethod::ProviderSignIn) {
                credentials_core::store::check_provider_sign_in_start_read_only(&path)
                    .map_err(CliError::Store)?;
            }
            Ok(key)
        }
    }
}

fn parse_ssh_key_op(args: &[String]) -> Result<AdminOpBody, CliError> {
    let usage =
        || CliError::Usage("ssh-key allow <id> --target <target>... | ssh-key deny <id>".into());
    let verb = args.first().ok_or_else(usage)?;
    let id = args
        .get(1)
        .filter(|id| !id.starts_with('-'))
        .ok_or_else(usage)?;
    if !id.starts_with("signing:") {
        return Err(CliError::Usage(
            "ssh-key requires a signing: credential id".into(),
        ));
    }
    match verb.as_str() {
        "deny" if args.len() == 2 => Ok(AdminOpBody::SshKeyAgentDeny {
            v: ADMIN_OP_SCHEMA_V2,
            id: id.clone(),
        }),
        "allow" => {
            let mut targets = Vec::new();
            let (pairs, remainder) = args[2..].as_chunks::<2>();
            for pair in pairs {
                if pair[0] != "--target" {
                    return Err(usage());
                }
                targets.push(parse_ssh_key_target(&pair[1])?);
            }
            if !remainder.is_empty() {
                return Err(usage());
            }
            let enrollment = credentials_core::record::AgentSsh { targets }
                .canonicalized()
                .map_err(|_| usage())?;
            Ok(AdminOpBody::SshKeyAgentAllow {
                v: ADMIN_OP_SCHEMA_V2,
                id: id.clone(),
                targets: enrollment.targets,
            })
        }
        _ => Err(usage()),
    }
}

fn parse_ssh_key_target(input: &str) -> Result<credentials_core::record::AgentSshTarget, CliError> {
    let invalid = || {
        CliError::Usage("invalid SSH target; bracket IPv6 hosts, including without a port".into())
    };
    let (user, address) = match input.split_once('@') {
        Some((user, address)) => (Some(user.to_owned()), address),
        None => (None, input),
    };
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or_else(invalid)?;
        host.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(invalid)?)
        };
        (host, port)
    } else {
        if address.matches(':').count() > 1 {
            return Err(invalid());
        }
        match address.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (address, None),
        }
    };
    let port = port
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            p.parse::<u16>().map_err(|_| invalid())
        })
        .transpose()?;
    let target = credentials_core::record::AgentSshTarget {
        user,
        host: host.to_owned(),
        port,
    };
    target.validate().map_err(|_| invalid())?;
    Ok(target)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The note `put` and `import` print on stderr after creating a credential that no
/// grant covers yet.
///
/// It points at `ck auth grant`, because modules and enrolled consumers read under a
/// grant. It does not suggest a capability handle: a handle is bearer material that
/// has to be copied to its reader, while a grant names the reader and needs nothing
/// copied. It states the gap as a fact and does not urge a grant: depositing
/// ahead of any consumer is legitimate, and a grant made before a reader exists only
/// widens access early.
///
/// Only print it where `created_id_is_already_reachable` returned false, so the
/// "no covering grant" claim has been checked against the vault's grant set.
fn no_covering_grant_note(id: &str) -> String {
    format!(
        "(no grant covers this credential yet, so no consumer can read it. When a module \
         or an enrolled consumer needs it, grant access with `ck auth grant --principal \
         <principal> --selector-kind exact --selector {id} --operation read`.)"
    )
}

/// `status` = the one command for "why does the health table say degraded": the
/// no-decrypt credential inventory + the same fail-closed health ladder the live
/// probe computes. An authenticated admin READ — with --subc it reads the RUNNING
/// module (master-key challenge-response, works exactly when the probe shows
/// degraded); offline it takes the lease like `list`.
/// Can any consumer reach a NEWLY CREATED `id`, by capability handle or covering grant?
///
/// *** SOUND ONLY ON THE CREATE ARM, AND THAT IS A PROPERTY OF THE CALLER RATHER THAN
/// OF THIS FUNCTION. *** It reads the grant set and does NOT read handles: it concludes
/// "no handle" structurally, because `StoreMode::Create` refuses an existing id, so a
/// freshly created row cannot carry one from a previous deposit.
///
/// Call it from a replace arm and the handle half is silently wrong in the expensive
/// direction: a credential WITH a live handle would be reported unreachable, and the
/// caller would print exactly the false hint the fail-open design below exists to
/// prevent -- telling an operator to mint and place a handle for a credential that is
/// already reachable. Hence the name says CREATED, and the create-only precondition is
/// stated rather than implied by where it happens to be called from today.
///
/// FAILS OPEN, DELIBERATELY: every uncertain path returns `true` ("assume reachable"),
/// so the caller stays silent. This function exists only to decide whether to print an
/// advisory line, and the two errors are not symmetric — a missing hint costs an
/// operator one puzzled minute, while a WRONG hint tells them to mint a handle for a
/// credential that a grant already covers, which is a real instruction to widen access
/// for no reason.
///
/// So an old daemon, an absent field, a refused read, or a shape this build does not
/// understand all resolve to silence rather than to a claim.
///
/// `admin.status` carries the grant set with each grant's covered credential ids
/// already computed by the store, so the grant half is a lookup rather than a
/// re-implementation of prefix matching here — the store's own answer, not a second
/// opinion that could drift from it.
fn created_id_is_already_reachable(global: &GlobalArgs, id: &str) -> bool {
    let Ok(status) = request_admin_status(global) else {
        return true; // unreadable: say nothing
    };
    let Some(grants) = status["read_grants"].as_array() else {
        return true; // field absent on this daemon: say nothing
    };
    let covered_by_grant = grants.iter().any(|g| {
        g["covered_credential_ids"]
            .as_array()
            .map(|ids| ids.iter().any(|c| c.as_str() == Some(id)))
            .unwrap_or(false)
    });
    if covered_by_grant {
        return true;
    }
    // A freshly CREATED id cannot carry a handle from a previous deposit: `Create`
    // refuses an existing id. Status does not publish per-credential handle counts, and
    // this is the one call site where their absence costs nothing, because the create
    // arm has already established the answer structurally.
    false
}

// ---- arg parsing helpers -------------------------------------------------

fn resolve_data_dir(options: &ParsedOptions) -> Result<(PathBuf, bool), CliError> {
    let (data_dir, explicit) = requested_data_dir(options);
    check_roaming_data_dir(options, &data_dir, explicit)?;
    Ok((data_dir, explicit))
}

fn requested_data_dir(options: &ParsedOptions) -> (PathBuf, bool) {
    // ZERO-FLAG default: on a standard install every flag below is derivable, so a
    // top-level command (`ck auth login --provider xai --replace`, `ck auth status`)
    // works with no path arguments at all. Flags are OVERRIDES for non-standard
    // installs, never requirements.
    if let Some(dir) = options.optional("--data-dir") {
        return (PathBuf::from(dir), true);
    }
    // The supervisor serves this same default, unless the operator overrides it.
    (default_data_home().join("cortexkit").join(MODULE_ID), false)
}

fn check_roaming_data_dir(
    options: &ParsedOptions,
    data_dir: &std::path::Path,
    explicit: bool,
) -> Result<(), CliError> {
    if explicit {
        return Ok(());
    }
    let explicit_override = options.optional("--subc").is_some()
        || options.optional("--key-path").is_some()
        || non_empty_env("CK_MASTER_KEY_PATH").is_some();
    if let Some(roaming) = data_home::vault_still_in_roaming(
        cfg!(windows),
        |name| std::env::var_os(name),
        &data_dir.join("store.db"),
        MODULE_ID,
        explicit_override,
    ) {
        return Err(CliError::VaultInRoaming(roaming));
    }
    Ok(())
}

fn resolve_globals(options: &ParsedOptions) -> Result<GlobalArgs, CliError> {
    let (data_dir, data_dir_explicit) = resolve_data_dir(options)?;
    let key_path = options.optional("--key-path").map(PathBuf::from);
    let custody = custody_for(&data_dir);
    let key_source = custody
        .select_source(key_path.as_deref())
        .map_err(CliError::MasterKey)?;
    Ok(GlobalArgs {
        data_dir,
        key_source,
        custody,
        subc_conn: resolve_subc_connection(options, data_dir_explicit),
    })
}

fn custody_for(data_dir: &std::path::Path) -> Custody {
    Custody::read(data_dir, &default_data_home())
}

fn guard_scoped_move(custody: &Custody, requested: bool) -> Result<(), CliError> {
    if requested && custody.scope().is_some() {
        return Err(CliError::ScopedVaultMove);
    }
    Ok(())
}

fn guard_custody(
    data_dir: &std::path::Path,
    key_path: Option<&std::path::Path>,
    operation: CustodyOperation,
) -> Result<(), MasterKeyError> {
    resolver::require_unscoped_custody(
        data_dir,
        &default_data_home(),
        key_path.is_some() || non_empty_env("CK_MASTER_KEY_PATH").is_some(),
        operation,
    )
}

fn resolve_subc_connection(options: &ParsedOptions, data_dir_explicit: bool) -> Option<PathBuf> {
    // --subc resolution:
    // - explicit --subc: use it verbatim (the operator named a specific daemon).
    // - no --subc AND default data-dir: DISCOVER the connection file the way `ck`
    //   does, so the standard-install zero-flag path routes through the running
    //   daemon automatically.
    // - no --subc AND EXPLICIT --data-dir: do NOT auto-discover. An explicit vault
    //   dir means "this specific vault"; the discovered daemon may serve a
    //   DIFFERENT vault, so silently routing there would be wrong. Use --subc
    //   with an explicit data directory to route deliberately.
    match options.optional("--subc") {
        Some(path) => Some(PathBuf::from(path)),
        None if data_dir_explicit => None,
        None => discover_subc_connection_file(),
    }
}

/// Platform data home, matching subc's `default_data_home` byte-for-byte so the
/// derived vault directory is exactly the one the supervised daemon serves:
/// `$XDG_DATA_HOME`, else on Windows `%LOCALAPPDATA%` (or `%USERPROFILE%\AppData\Local`),
/// else `~/.local/share`. The roaming `%APPDATA%` is never used: the daemon stopped using
/// it in subc-daemon 0.54.8, and a CLI that kept it would bootstrap a vault in a folder
/// the daemon never opens.
///
/// THAT BYTE-FOR-BYTE CLAIM IS TESTED. It spans two repositories, so no test's
/// natural scope reaches it -- the exact shape that survives review because it reads
/// as reasoning rather than as a property. The
/// daemon publishes a golden fixture for its own rule; this repo vendors it and
/// asserts against it (see `tests/fixtures/data_home` and the test below).
///
/// Why a duplicate at all, rather than calling a shared crate: `cortexkit-store-types`
/// offers `resolve_data_home()`, but THE SHARED IMPLEMENTATION IS NOT AUTOMATICALLY
/// THE AUTHORITATIVE ONE, and its rules have differed from the daemon's (no Windows
/// branch, relative `XDG_DATA_HOME` rejected). What matters is tracking whoever
/// actually builds the storage descriptor, which is the daemon.
fn default_data_home() -> PathBuf {
    resolve_data_home_from(
        non_empty_env("XDG_DATA_HOME"),
        non_empty_env("LOCALAPPDATA"),
        non_empty_env("USERPROFILE"),
        non_empty_env("HOME"),
    )
}

use data_home::resolve_data_home_from;

/// Discover the subc connection file the way the `ck` dispatcher does:
/// `$XDG_RUNTIME_DIR/subc-connection.json`, else the production location
/// `~/.local/share/cortexkit/run/subc-connection.json`. Only an EXISTING file is
/// returned — no daemon means the offline lease path, which is the correct
/// fallback, not an error.
/// The vault store's path under a data directory.
///
/// One site rather than five identical `join("store.db")` calls. The filename is not
/// this CLI's to choose -- the daemon opens it through `cortexkit-store` from the same
/// data dir -- so a literal repeated per read verb is five places for a rename to land
/// in four. Unlike the connection-file rung above, there is no second authority here
/// that would make the duplication correct.
fn store_path(global: &GlobalArgs) -> PathBuf {
    store_path_in(&global.data_dir)
}

fn store_path_in(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("store.db")
}

fn discover_subc_connection_file() -> Option<PathBuf> {
    const CONNECTION_FILE_NAME: &str = "subc-connection.json";

    // SUBC_CONNECTION_FILE NAMES THE DAEMON THE CALLER MEANS, SO IT IS EXCLUSIVE RATHER
    // THAN FIRST-IN-A-LIST -- matching `ck`'s own reader, subc-core's
    // `connection_file_candidates_with` in bin/ck.rs.
    //
    // This ladder is a COPY of that one and cannot be a call: subc-core exposes the
    // WRITER's helper, which resolves to the temp fallback rather than searching, so
    // calling it would answer about a path the daemon would write rather than the one it
    // wrote. A copied ladder diverges SILENTLY -- nothing links the two, no test can
    // compare them, and the failure is that this CLI looks where `ck` does not.
    //
    // WITHOUT THIS ARM, an operator who sets SUBC_CONNECTION_FILE to name a rig falls
    // through to discovery and reaches whichever daemon is found -- in practice
    // production. For a read verb that is a true answer
    // about the wrong machine; for `put`, `login` or `invalidate` it is a credential
    // written into the wrong vault, with both stores looking healthy afterwards.
    //
    // Exclusive, not first-tried, for the reason subc gives: a value that is set and
    // wrong must FAIL rather than fall back, or honouring it is indistinguishable from
    // ignoring it. Returning it unconditionally keeps the existing not-found path, which
    // names the file it could not read.
    if let Some(named) = non_empty_env("SUBC_CONNECTION_FILE") {
        return Some(PathBuf::from(named));
    }

    if let Some(runtime_dir) = non_empty_env("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(runtime_dir).join(CONNECTION_FILE_NAME);
        if p.is_file() {
            return Some(p);
        }
    }
    // *** THIS REBUILDS THE PREFIX `default_data_home()` DERIVES TWELVE LINES ABOVE, AND
    // THAT DUPLICATION IS CORRECT. DO NOT COLLAPSE THEM. ***
    //
    // They look like one behaviour written twice and they answer different questions:
    //
    //   default_data_home()   where THIS MODULE's data lives -- XDG_DATA_HOME first,
    //                         then the Windows AppData rungs, then HOME/.local/share
    //   this rung             where `ck` LOOKS for a connection file -- HOME only,
    //                         matching subc-core's PROD_CONNECTION_RELATIVE_PATH
    //
    // `ck`'s reader consults HOME and does NOT consult XDG_DATA_HOME for this rung
    // (bin/ck.rs, `connection_file_candidates_with`).
    // So routing this through `default_data_home()` would make the CLI look somewhere
    // `ck` never looks the moment an operator sets XDG_DATA_HOME -- reintroducing the
    // looks-where-ck-does-not class that the SUBC_CONNECTION_FILE rung above was added
    // to close, in the same function, by way of tidying.
    //
    // A tool that flags duplicated values will flag this pair, and the obvious remedy is
    // the defect. A flagged duplicate is a candidate until it is resolved
    // against the other side's authority; these two have different authorities.
    if let Some(home) = non_empty_env("HOME") {
        let p = PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("cortexkit")
            .join("run")
            .join(CONNECTION_FILE_NAME);
        if p.is_file() {
            return Some(p);
        }
    }
    temp_dir_connection_file()
}

/// The daemon's LAST-RESORT location: when `XDG_RUNTIME_DIR` is unset, subc writes
/// `<temp>/subc-<user-token>.connection.json` (bootstrap.rs `connection_file_path`).
///
/// This arm exists because a CLI that misses it does not fail loudly -- it silently
/// concludes no daemon is running, takes the offline path, hits the single-writer
/// lease, and tells the operator to STOP THE DAEMON. The remedy it names is the one
/// thing they should not do, and the `--subc` route that would have worked is never
/// mentioned. STOCK MACOS sets no `XDG_RUNTIME_DIR`, so this is the default there
/// rather than an edge case.
///
/// It GLOBS rather than recomputing the name. The token comes from
/// `user_connection_token()`, whose unix arm derives a uid by WRITING A PROBE FILE --
/// side-effecting, several fallbacks deep, and silently wrong if reimplemented a
/// little differently. Asking the filesystem what exists needs none of that and
/// survives any future change to the naming scheme.
///
/// Only this account's own files count (see `is_connection_file_of`). If it has several,
/// REFUSE rather than guess: picking one could point an admin op at the wrong daemon.
fn temp_dir_connection_file() -> Option<PathBuf> {
    temp_dir_connection_file_in(std::env::temp_dir(), current_account())
}

/// The rule itself, with the directory passed in.
///
/// SPLIT OUT BECAUSE DRIVING IT THROUGH `TMPDIR` RACES EVERY OTHER TEST IN THE BINARY.
/// The Rust harness runs tests as threads in ONE process, so while one test points
/// TMPDIR/TMP/TEMP at a scratch root, any concurrent test calling `env::temp_dir()`
/// reads that root, creates a directory inside it, and then has it deleted underneath
/// by the first test's cleanup.
///
/// THE VICTIMS touch no environment variable at all (the manifest-lock tests, for
/// example) and have no way to know. That is why a mutex over the MUTATORS -- which
/// is how the `SUBC_CONNECTION_FILE` tests are serialised -- does not solve this one: it
/// protects mutators from each other and leaves every innocent reader exposed. The only
/// fix that covers a reader that does not participate is not to mutate the variable.
///
/// Both error codes such a race produces fall out of one cause, which makes it hard to
/// read: ENOENT (no such file) when the scratch root was already deleted, and EINVAL
/// (invalid argument) from a torn `getenv` during a concurrent `setenv` (the reason
/// `set_var` is unsafe in edition 2024). Two different-looking failures, two different
/// tests, one race.
///
/// The pattern is already in this file: `resolve_data_home_from` takes its inputs as
/// parameters for exactly this reason, two hundred lines away.
fn temp_dir_connection_file_in(dir: PathBuf, account: u32) -> Option<PathBuf> {
    // THE EXACT PATH FIRST, FROM THE SIBLING'S OWN DERIVATION. `user_connection_token`
    // is the token the daemon uses when it writes this file (subc-transport 0.6.0), so
    // calling it names the file rather than searching for something shaped like it.
    // This rung is a CALL and therefore needs no date: if subc changes the token, this
    // stops compiling or stops matching loudly rather than quietly finding the wrong
    // file.
    let exact = dir.join(format!(
        "subc-{}.connection.json",
        subc_transport::user_connection_token()
    ));
    if is_connection_file_of(&exact, account) {
        return Some(exact);
    }

    // THE GLOB STAYS AS A FALLBACK, AND IT IS NOT REDUNDANT. It exists for the states
    // an exact lookup cannot describe: an unreadable temp directory, and MORE THAN ONE
    // connection file, where guessing picks a daemon at random. Without it, a CLI that
    // concludes "no daemon" from an I/O error takes the offline path and tells the
    // operator to stop a daemon that is serving. An exact miss is
    // silent by construction, so dropping this would trade a diagnostic for a shrug.
    match connection_file_in(&dir, account) {
        ConnectionSearch::Found(p) => Some(p),
        // The ordinary answer: no daemon, take the offline path silently.
        ConnectionSearch::NotPresent => None,
        ConnectionSearch::Unreadable(e) => {
            eprintln!(
                "note: could not read {} while looking for a running daemon ({e}). \
                 Proceeding as if none is running; if one IS running, pass \
                 --subc <connection-file> rather than stopping it.",
                dir.display()
            );
            None
        }
        ConnectionSearch::Ambiguous(found) => {
            eprintln!(
                "note: {} subc connection files in {} -- not guessing which daemon is \
                 yours. Pass --subc <connection-file> to choose:",
                found.len(),
                dir.display()
            );
            for p in &found {
                eprintln!("  {}", p.display());
            }
            None
        }
    }
}

/// What a search of one directory found. An ENUM rather than `Option` because the
/// three outcomes need different operator responses and `None` erases the difference:
/// "nothing here" is the ordinary no-daemon case, while "could not look" and "several
/// candidates" both mean a running daemon may be reachable and the offline path is
/// about to give bad advice.
///
/// The distinction lives in the TYPE, not in an eprintln: with both arms returning
/// `None`, a test asserting `None` passes whether the error is reported or discarded.
/// A difference only visible on stderr is a difference no test can hold.
#[derive(Debug, PartialEq)]
enum ConnectionSearch {
    Found(PathBuf),
    /// Directory readable, no candidate present. The ordinary "no daemon" answer.
    NotPresent,
    /// The directory could not be read. NOT the same as absent: an inability to get
    /// an answer is not an answer, and treating it as one sends the caller offline
    /// into a lease refusal whose advice is to stop a daemon that may be serving.
    Unreadable(String),
    /// Several candidates. The per-user token exists so different OS users do not
    /// collide, so more than one means they belong to different users and picking
    /// one could point an admin op at someone else's daemon.
    Ambiguous(Vec<PathBuf>),
}

/// The account whose connection files count: the user id on Unix. Windows gives every
/// account a temp folder of its own, so there is nothing to tell apart.
fn current_account() -> u32 {
    #[cfg(unix)]
    return rustix::process::geteuid().as_raw();
    #[cfg(not(unix))]
    0
}

/// Whether `path` is a connection file that `account` wrote itself.
///
/// On Linux all accounts share `/tmp`, so a file there can belong to another person's
/// service. `subc-transport` refuses to open such a file. Without this check, a person who
/// has no running service would get that refusal instead of the offline path.
#[cfg_attr(not(unix), allow(unused_variables))]
fn is_connection_file_of(path: &std::path::Path, account: u32) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != account {
            return false;
        }
    }
    metadata.is_file()
}

/// The searchable half, split out so every arm can be TESTED.
///
/// Driving this through the CLI cannot reach it: auto-discovery is gated on
/// `--data-dir` being defaulted, so any invocation that pins a data dir -- which a
/// test must, to avoid touching the operator's vault -- skips discovery entirely.
fn connection_file_in(dir: &std::path::Path, account: u32) -> ConnectionSearch {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return ConnectionSearch::Unreadable(e.to_string()),
    };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("subc-") && n.ends_with(".connection.json"))
                && is_connection_file_of(p, account)
        })
        .collect();
    match found.len() {
        1 => ConnectionSearch::Found(found.pop().expect("len checked")),
        0 => ConnectionSearch::NotPresent,
        _ => {
            found.sort();
            ConnectionSearch::Ambiguous(found)
        }
    }
}

#[cfg(test)]
mod discovery_tests {
    /// SERIALISES THE TESTS THAT MUTATE PROCESS-GLOBAL ENVIRONMENT.
    ///
    /// `set_var`/`remove_var` are process-wide and cargo runs unit tests on parallel
    /// threads, so two tests in this module touching `SUBC_CONNECTION_FILE` interleave:
    /// one clears the variable the other just set, the cleared side falls through to
    /// discovery, and it fails claiming a fallback happened. The failure is TRUE about
    /// what the function did and FALSE about why, which is what makes it expensive --
    /// it reads as a defect in the exclusivity rung rather than as a racing neighbour.
    ///
    /// A race like this can make one commit pass on one run and fail on the next, which
    /// is the signature of a race rather than a platform difference.
    ///
    /// A mutex rather than `--test-threads=1`: the flag is invisible at the call site and
    /// a future runner without it silently reintroduces the race.
    static ENV_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Take the environment guard, surviving a poisoned lock.
    ///
    /// A panicking test poisons the mutex; without this, every later test in the module
    /// fails on the poison rather than on its own subject, turning one real failure into
    /// a wall of misattributed ones.
    pub(super) fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        ENV_GUARD.lock().unwrap_or_else(|e| e.into_inner())
    }

    use super::{
        connection_file_in, current_account, discover_subc_connection_file,
        temp_dir_connection_file_in, ConnectionSearch,
    };

    /// An unreadable directory must not read as "no daemon is running".
    ///
    /// The failure this guards against: a real I/O error discarded (`.ok()?`) and
    /// returned as the same `None` an empty directory produces, so the caller takes the
    /// offline path, hits the single-writer lease, and tells the operator to STOP THE
    /// DAEMON.
    ///
    /// This assertion discriminates because the outcomes are different VARIANTS:
    /// collapsing the error arm back to a not-present result reds this by name, which
    /// an `Option`-returning version of this test could not do.
    #[test]
    fn an_unreadable_search_dir_is_not_reported_as_absent() {
        let missing = std::path::Path::new("/definitely/not/a/real/dir/ckcred-probe");
        assert!(
            !missing.exists(),
            "probe path must not exist or this proves nothing"
        );
        assert!(
            matches!(
                connection_file_in(missing, current_account()),
                ConnectionSearch::Unreadable(_)
            ),
            "an unreadable directory must be distinguishable from an empty one"
        );
    }

    /// The temp rung names the daemon's file rather than searching for its shape.
    ///
    /// TWO matching files, deliberately. With one file this test PASSES WITH THE EXACT
    /// RUNG DELETED, because the glob below finds the same path -- the silent success
    /// the rung exists to avoid, pointed at its own test. With two, the glob refuses as
    /// Ambiguous rather than guessing a daemon, so only subc's own derivation can answer
    /// and the assertion is about the CALL.
    #[test]
    fn the_temp_rung_finds_subcs_derived_name_where_the_glob_cannot() {
        let _env = env_guard();
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "ck-tmprung-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).expect("root");

        let derived = root.join(format!(
            "subc-{}.connection.json",
            subc_transport::user_connection_token()
        ));
        std::fs::write(&derived, "{}").expect("the daemon-shaped file");
        // A second daemon's file: same shape, different token. The glob sees two.
        std::fs::write(root.join("subc-otheruser.connection.json"), "{}").expect("second");

        // THE DIRECTORY IS PASSED IN, NOT SET IN THE ENVIRONMENT.
        //
        // Setting TMPDIR/TMP/TEMP to `root` and restoring them afterwards would BREAK
        // OTHER TESTS: the harness runs tests as threads in one process, so during that
        // window any concurrent test calling `env::temp_dir()` -- such as the
        // manifest-lock suite, which touches no environment variable and has no way to
        // know -- would read this scratch root, create a directory in it, and have it
        // deleted underneath by the cleanup below.
        //
        // That presents as two unrelated flakes with different error codes: ENOENT
        // where the root was already gone, EINVAL from a torn `getenv` racing a
        // `setenv`. One cause, two symptoms, neither in this file.
        //
        // A mutex over the mutators would NOT fix it, which is the part worth keeping:
        // it protects mutators from each other (that is how the `SUBC_CONNECTION_FILE`
        // tests are serialised) while leaving every innocent reader exposed. The only
        // fix that reaches a victim who does not participate is to stop mutating the
        // variable.
        let got = temp_dir_connection_file_in(root.clone(), current_account());
        let _ = std::fs::remove_dir_all(&root);

        assert_eq!(
            got.as_deref(),
            Some(derived.as_path()),
            "with two candidates the glob refuses, so only subc's derived name can answer; \
             a miss means the token derivation drifted"
        );
    }

    /// `SUBC_CONNECTION_FILE` must be EXCLUSIVE, matching `ck`'s own reader.
    ///
    /// The hazard is not that the variable is ignored -- it is that ignoring it looks
    /// like honouring it. A caller who names a rig and silently reaches production gets
    /// a true answer about the wrong machine, and for a write verb a credential in the
    /// wrong vault. So the assertion is that the named path is returned even when it
    /// does NOT exist and a discoverable file DOES: falling back on a set-and-wrong
    /// value is the defect, not a convenience.
    #[test]
    fn subc_connection_file_is_exclusive_and_does_not_fall_back() {
        let _env = env_guard();
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "ck-conn-excl-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let runtime = root.join("runtime");
        std::fs::create_dir_all(&runtime).expect("runtime dir");
        let discoverable = runtime.join("subc-connection.json");
        std::fs::write(&discoverable, "{}").expect("discoverable file");

        let named = root.join("rig").join("subc-connection.json");

        let prev_named = std::env::var_os("SUBC_CONNECTION_FILE");
        let prev_runtime = std::env::var_os("XDG_RUNTIME_DIR");
        std::env::set_var("SUBC_CONNECTION_FILE", &named);
        std::env::set_var("XDG_RUNTIME_DIR", &runtime);

        let got = discover_subc_connection_file();

        match prev_named {
            Some(v) => std::env::set_var("SUBC_CONNECTION_FILE", v),
            None => std::env::remove_var("SUBC_CONNECTION_FILE"),
        }
        match prev_runtime {
            Some(v) => std::env::set_var("XDG_RUNTIME_DIR", v),
            None => std::env::remove_var("XDG_RUNTIME_DIR"),
        }
        let _ = std::fs::remove_dir_all(&root);

        assert_eq!(
            got.as_deref(),
            Some(named.as_path()),
            "a named connection file must win outright; falling back to the discoverable \
             one at {} would answer about a different daemon",
            discoverable.display()
        );
    }

    /// Accounts share `/tmp` on Linux. Another person's connection file, or a link, is no
    /// sign that this person has a running service.
    #[cfg(unix)]
    #[test]
    fn a_foreign_or_linked_connection_file_does_not_count() {
        let dir = credentials_core::test_support::TestTempDir::new("own-connection-file");
        let mine = dir.path().join("subc-1.connection.json");
        std::fs::write(&mine, "{}").unwrap();
        let account = current_account();
        assert_eq!(
            connection_file_in(dir.path(), account),
            ConnectionSearch::Found(mine.clone())
        );
        assert_eq!(
            connection_file_in(dir.path(), account.wrapping_add(1)),
            ConnectionSearch::NotPresent
        );

        // The same for the name that the service itself would use.
        let exact = dir.path().join(format!(
            "subc-{}.connection.json",
            subc_transport::user_connection_token()
        ));
        if exact != mine {
            std::fs::remove_file(&mine).unwrap();
            std::fs::write(&exact, "{}").unwrap();
        }
        let search = |account| temp_dir_connection_file_in(dir.path().to_owned(), account);
        assert_eq!(search(account), Some(exact.clone()));
        assert_eq!(search(account.wrapping_add(1)), None);

        let target = dir.path().join("elsewhere.json");
        std::fs::write(&target, "{}").unwrap();
        std::fs::remove_file(&exact).unwrap();
        std::os::unix::fs::symlink(&target, &exact).unwrap();
        assert_eq!(search(account), None);
    }

    /// POSITIVE CONTROL for the test above: a readable directory with no candidates
    /// must be NotPresent, so the Unreadable assertion cannot pass by everything
    /// returning the same variant.
    #[test]
    fn a_readable_dir_without_candidates_is_not_present() {
        let empty = std::env::temp_dir().join(format!("ckcred-empty-{}", std::process::id()));
        std::fs::create_dir_all(&empty).unwrap();
        let got = connection_file_in(&empty, current_account());
        let _ = std::fs::remove_dir_all(&empty);
        assert_eq!(got, ConnectionSearch::NotPresent);
    }
}

fn non_empty_env(key: &str) -> Option<std::ffi::OsString> {
    let v = std::env::var_os(key)?;
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

fn required(args: &[String], flag: &str) -> Result<String, CliError> {
    optional(args, flag).ok_or_else(|| CliError::Usage(format!("{flag} is required")))
}

fn optional(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos + 1).cloned()
}

/// Whether a boolean (valueless) flag is present.
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Run one async CLI flow to completion on a current-thread runtime.
fn tokio_block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building a current-thread runtime never fails")
        .block_on(fut)
}

/// True on Linux when no graphical session is present (neither `DISPLAY` nor
/// `WAYLAND_DISPLAY` is set), as on a headless server or a plain SSH login. No
/// browser is likely to work there, and another device cannot reach this machine's
/// loopback listener. A browser login then defaults to approving on another device.
fn no_local_display() -> bool {
    no_local_display_from(
        cfg!(target_os = "linux"),
        std::env::var_os("DISPLAY"),
        std::env::var_os("WAYLAND_DISPLAY"),
    )
}

fn no_local_display_from(
    linux: bool,
    display: Option<std::ffi::OsString>,
    wayland: Option<std::ffi::OsString>,
) -> bool {
    let unset = |v: Option<std::ffi::OsString>| v.is_none_or(|v| v.is_empty());
    linux && unset(display) && unset(wayland)
}

/// Open only after an explicit browser action has been selected.
/// Never passes the URL through a shell (no injection surface).
fn open_in_browser(action: browser_login::BrowserAction, url: &str) -> std::io::Result<()> {
    if action != browser_login::BrowserAction::Open {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = windows_browser_command(url);
    spawn_browser(&mut cmd).map(|_| ())
}

#[cfg(any(windows, test))]
fn windows_browser_command(url: &str) -> std::process::Command {
    let mut command = std::process::Command::new("rundll32");
    command.args(["url.dll,FileProtocolHandler", url]);
    command
}

fn spawn_browser(command: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
}

fn decode_hash(hex: &str) -> Result<[u8; 32], CliError> {
    if hex.len() != 64 {
        return Err(CliError::Usage(
            "--expected-hash must be 64 hex chars".to_string(),
        ));
    }
    let mut out = [0u8; 32];
    // `as_chunks` over `chunks_exact` so the pair is a `[u8; 2]`. The remainder is
    // provably empty: the length guard above requires exactly 64 bytes.
    let (pairs, _remainder) = hex.as_bytes().as_chunks::<2>();
    for (i, chunk) in pairs.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| CliError::Usage("bad hex".into()))?;
        out[i] = u8::from_str_radix(s, 16).map_err(|_| CliError::Usage("bad hex".into()))?;
    }
    Ok(out)
}

fn descriptor(global: &GlobalArgs) -> StorageDescriptor {
    descriptor_for(&global.data_dir)
}

fn descriptor_for(data_dir: &std::path::Path) -> StorageDescriptor {
    let path = store_path_in(data_dir);
    StorageDescriptor {
        module_id: MODULE_ID.to_string(),
        storage_namespace: STORAGE_NAMESPACE.to_string(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    }
}

fn resolver_config(global: &GlobalArgs) -> ResolverConfig {
    ResolverConfig {
        data_dir: global.data_dir.clone(),
        source: global.key_source.clone(),
    }
}

#[cfg(test)]
mod tests {

    /// People and scripts copy these names into `--provider`, so the list must match
    /// the sign-ins the vault offers.
    #[test]
    fn a_closed_vault_folder_is_told_in_a_sentence_and_other_faults_keep_theirs() {
        let told = |kind: std::io::ErrorKind| {
            CliError::MasterKey(MasterKeyError::Io(kind.into())).to_string()
        };
        let closed = told(std::io::ErrorKind::PermissionDenied);
        assert!(
            closed.contains("isn't allowed to read the vault's folder"),
            "{closed}"
        );
        assert!(closed.contains("in your own terminal"), "{closed}");
        assert!(!told(std::io::ErrorKind::NotFound).contains("terminal"));
    }

    #[test]
    fn login_help_lists_every_sign_in_provider_and_no_other() {
        let help = super::help_verb("login");
        let (_, list) = help.split_once("Providers: ").unwrap();
        let (list, _) = list.split_once(", plus API keys").unwrap();
        let mut listed: Vec<_> = list.split(',').map(str::trim).collect();
        let mut offered: Vec<_> = credentials_core::catalog::LOGIN_PROVIDERS
            .iter()
            .map(|entry| entry.key)
            .collect();
        listed.sort_unstable();
        offered.sort_unstable();
        assert_eq!(listed, offered);
    }

    #[test]
    fn no_browser_flag_refuses_the_platform_browser_spawn() {
        assert_eq!(
            super::browser_login::browser_action(
                &["--no-browser".to_string()],
                super::browser_login::ApproveOn::This,
            )
            .unwrap(),
            super::browser_login::BrowserAction::Show,
        );
    }

    #[test]
    fn only_linux_without_any_display_counts_as_headless() {
        use super::no_local_display_from as headless;
        let set = |v: &str| Some(std::ffi::OsString::from(v));
        assert!(headless(true, None, None));
        assert!(headless(true, set(""), set("")));
        assert!(!headless(true, set(":0"), None));
        assert!(!headless(true, None, set("wayland-0")));
        // macOS and Windows always have a way to open a browser for the signed-in user.
        assert!(!headless(false, None, None));
    }

    /// A client-side failure must not speak in the module's voice.
    ///
    /// DRIVES THE PRODUCTION DECISION, not a hand-built variant. A test that constructed
    /// `CliError::LocalFailure` itself and asserted its Display would verify only the
    /// test's own copy of the classification, and would stay green with the
    /// key-resolution failure put back on `RouteCommit::Refused`, the exact defect.
    ///
    /// So it calls `resolve_signing_key` with a key path that cannot resolve, which is
    /// the real arm an operator hits when the login keychain is locked.
    ///
    /// BOTH DIRECTIONS. A change making every refusal sound local would pass a one-armed
    /// test and lose the distinction the other way, so a genuine module refusal must
    /// still name the module.
    #[test]
    fn a_local_failure_does_not_claim_the_module_refused_and_a_real_refusal_still_does() {
        let config = credentials_core::resolver::ResolverConfig {
            source: credentials_core::resolver::KeySource::OperatorPath {
                path: std::path::PathBuf::from("/nonexistent/claustrum-test/master.key"),
            },
            data_dir: std::path::PathBuf::from("/nonexistent/claustrum-test"),
        };
        let key_id = credentials_core::key::KeyId::from_hex("0123456789abcdef")
            .expect("a well-formed key id");

        let rendered = match admin_client::resolve_signing_key(
            &config,
            &custody_for(&config.data_dir),
            key_id,
        ) {
            Err(admin_client::RouteCommit::LocalFailure(m)) => {
                CliError::LocalFailure(m).to_string()
            }
            Err(other) => panic!(
                "an unresolvable key is a LOCAL failure; classifying it as anything else \
                 puts words in the daemon's mouth (got {})",
                match other {
                    admin_client::RouteCommit::Refused(m) => format!("Refused({m})"),
                    admin_client::RouteCommit::NoLiveModule(m) => format!("NoLiveModule({m})"),
                    admin_client::RouteCommit::Indeterminate(m) => format!("Indeterminate({m})"),
                    _ => "Committed".to_string(),
                }
            ),
            Ok(_) => panic!("a key path that does not exist must not resolve"),
        };
        assert!(
            !rendered.contains("vault refused"),
            "a failure that never left this machine must not blame the daemon: {rendered}"
        );
        assert!(
            rendered.contains("nothing was sent"),
            "and it must say the op was never dispatched, since that decides whether \
             there is any module state to inspect: {rendered}"
        );

        let remote = CliError::RouteRefused("gate 1: principal is not direct".into()).to_string();
        assert!(
            remote.contains("vault refused"),
            "a real refusal must still name the module, or the distinction is lost the \
             other way: {remote}"
        );
    }

    /// This CLI's data-home rule conforms to the daemon's own golden fixture.
    ///
    /// The doc comment on `default_data_home` claims byte-for-byte equivalence with
    /// subc's resolver. The claim spans two repositories, so no test's natural scope
    /// contains it, and untested it would go on reading as true for as long as nobody
    /// re-derived it. If it were ever false
    /// the CLI would compute a different vault directory than the daemon serves --
    /// and because that directory derives the keychain service name and the admin
    /// transcript id, the visible symptom is `vault_locked` on an intact store, not
    /// a wrong path.
    ///
    /// The fixture is AUTHORED BY THE DAEMON and vendored here (see
    /// `tests/fixtures/data_home/VENDORED.md`). A conformance fixture written on this
    /// side would agree with whatever this side expects, so it could never catch a
    /// mismatch.
    ///
    /// Platform rows are split by `cfg` rather than parameterised: that keeps the test
    /// on the REAL production path with real `PathBuf` join semantics, and CI runs
    /// both Ubuntu and Windows on every push, so every row executes on every push.
    /// Refuses on an empty selection, because a filter that silently matches nothing
    /// passes exactly like a conforming implementation.
    #[test]
    fn the_data_home_rule_conforms_to_the_daemons_golden_fixture() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-module"
            ))
            .join("tests/fixtures/data_home/data_home_resolution.json"),
        )
        .expect("vendored golden fixture");
        let doc: serde_json::Value = serde_json::from_str(&raw).expect("fixture parses");

        let mut ran = 0usize;
        for case in doc["cases"].as_array().expect("cases array") {
            let platform = case["platform"].as_str().expect("platform");
            let applies = match platform {
                "any" => true,
                "windows" => cfg!(windows),
                "unix" => !cfg!(windows),
                other => panic!("unknown platform in fixture: {other}"),
            };
            if !applies {
                continue;
            }
            ran += 1;

            let env = &case["env"];
            let var = |k: &str| {
                env.get(k)
                    .and_then(|v| v.as_str())
                    .map(std::ffi::OsString::from)
            };

            let got = super::resolve_data_home_from(
                var("XDG_DATA_HOME"),
                var("LOCALAPPDATA"),
                var("USERPROFILE"),
                var("HOME"),
            );
            assert_eq!(
                got.to_string_lossy(),
                case["expect"].as_str().expect("expect"),
                "case {}: this CLI diverges from the daemon's rule, which means it \
                 would derive a different vault directory than the daemon serves",
                case["name"].as_str().unwrap_or("?")
            );
        }

        assert!(
            ran > 0,
            "no fixture rows applied to this platform -- a conformance test that \
             matches nothing passes exactly like a conforming implementation"
        );
    }

    use super::*;

    #[test]
    fn deposit_already_exists_requires_the_exact_store_error() {
        assert!(CliError::Store(StoreOpError::AlreadyExists).is_already_exists());
        // The body of the error frame a running vault sends for a create that lost to
        // another one.
        let frame = br#"{"code":"admin_refused","message":"credential already exists"}"#;
        let message = route_client::error_reason(frame);
        assert!(CliError::route_refused(message.clone()).is_already_exists());
        assert!(!CliError::route_refused(format!("invalid label: {message}")).is_already_exists());
        assert!(!CliError::RouteIndeterminate(message).is_already_exists());
    }

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn recover_words_stdin_parses_only_on_its_own() {
        let invocation = parse_invocation(v(&["recover", "--words-stdin"])).unwrap();
        assert!(invocation.options.has_flag("--words-stdin"));
        for extra in [
            &["--from-backup"][..],
            &["--account-file", "account"],
            &["--computer", "computer"],
            &["--recovery-file", "file"],
            &["--passkey-secret-stdin"],
            &["--data-dir", "vault"],
            &["--key-path", "key"],
            &["--subc", "connection"],
            &["--set-aside"],
            &["--words-stdin"],
            &["operand"],
            &["--password-stdin", "operand"],
            &["--password-stdin", "--password-stdin"],
            &["--password-stdin", "--data-dir", "vault"],
        ] {
            let mut args = v(&["recover", "--words-stdin"]);
            args.extend(v(extra));
            assert!(matches!(parse_invocation(args), Err(CliError::Usage(_))));
        }
        assert!(matches!(
            parse_invocation(v(&["--data-dir", "vault", "recover", "--words-stdin"])),
            Err(CliError::Usage(_))
        ));
        let inline = parse_invocation(v(&["recover", "--words-stdin=operand"]));
        assert!(
            matches!(inline, Err(CliError::Usage(message)) if message == "--words-stdin takes no value")
        );
        // A new vault password can come with the words, but not by itself.
        for both in [
            ["--words-stdin", "--password-stdin"],
            ["--password-stdin", "--words-stdin"],
        ] {
            let options = parse_invocation(v(&[&["recover"][..], &both].concat()))
                .unwrap()
                .options;
            assert!(options.has_flag("--words-stdin") && options.has_flag("--password-stdin"));
        }
        assert!(matches!(
            parse_invocation(v(&["recover", "--password-stdin"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn recover_words_stdin_is_documented_by_both_help_forms() {
        let page = explicit_help_page(&v(&["recover"])).unwrap();
        let flag_help = requested_help(&v(&["recover", "--words-stdin", "--help"]));
        assert_eq!(flag_help.unwrap().unwrap(), page);
        assert!(page
            .lines()
            .any(|line| line == "ck auth recover --words-stdin [--password-stdin]"));
        assert!(page.lines().all(|line| line.chars().count() <= 80));
    }

    #[test]
    fn a_global_flag_before_the_verb_lands_where_one_after_it_would() {
        for args in [
            ["--data-dir", "/tmp/v", "--key-path", "/tmp/k", "status"],
            ["status", "--data-dir", "/tmp/v", "--key-path", "/tmp/k"],
            ["--data-dir", "/tmp/v", "status", "--key-path", "/tmp/k"],
        ] {
            let parsed = parse_invocation(v(&args)).unwrap();
            assert_eq!(parsed.command, "status");
            assert!(parsed.args.is_empty());
            assert_eq!(
                parsed.globals.optional("--data-dir").as_deref(),
                Some("/tmp/v")
            );
            assert_eq!(
                parsed.globals.optional("--key-path").as_deref(),
                Some("/tmp/k")
            );
        }
        assert!(
            matches!(parse_invocation(v(&["--data-dir"])), Err(CliError::Usage(message)) if message == "--data-dir requires a value")
        );
    }

    #[test]
    fn accepts_known_flags_with_values() {
        // import's real flags (global --data-dir/--key-path are already pulled before
        // this runs, so they are not in the slice here).
        assert!(reject_unknown_args(
            "import",
            &v(&[
                "--source",
                "opencode",
                "--provider",
                "google",
                "--id",
                "opencode:google",
                "--json",
                "/p/auth.json"
            ])
        )
        .is_ok());
        // A flag value that happens to look like a flag name is still a value, not a
        // leftover (consumed by the preceding flag).
        assert!(reject_unknown_args("invalidate", &v(&["--id", "--weird-but-valid-id"])).is_ok());
        // Commands that take no per-command flags accept an empty arg slice.
        assert!(reject_unknown_args("bootstrap", &v(&[])).is_ok());
        assert!(reject_unknown_args("verify-audit", &v(&[])).is_ok());
        assert!(reject_unknown_args("verify-audit", &v(&["--store"]))
            .unwrap()
            .has_flag("--store"));
        assert!(reject_unknown_args("verify-audit", &v(&["--store=true"])).is_err());
        assert!(reject_unknown_args("verify-audit", &v(&["--limit", "1"])).is_err());
        assert!(reject_unknown_args("login", &v(&["--provider", "xai", "--device"])).is_ok());
        assert!(reject_unknown_args(
            "grant",
            &v(&[
                "--principal",
                "prefrontal-core",
                "--prefix",
                "github_app:",
                "--operation",
                "read",
            ])
        )
        .is_ok());
        assert!(reject_unknown_args(
            "revoke-grant",
            &v(&[
                "--principal",
                "prefrontal-core",
                "--prefix",
                "github_app:",
                "--operation",
                "sign",
            ])
        )
        .is_ok());
    }

    #[test]
    fn rejects_unknown_and_typoed_flags() {
        // A stray unknown flag is a hard error (not silently ignored).
        assert!(reject_unknown_args("mint-handle", &v(&["--id", "x", "--bogus"])).is_err());
        // A typo'd flag name (--it for --id) is rejected — without this it would be
        // dropped and the command would run with a MISSING id.
        assert!(reject_unknown_args("invalidate", &v(&["--it", "opencode:anthropic"])).is_err());
        // A bare positional (no leading flag) is rejected for a no-flag command — this
        // is the `bootstrap somearg` / `bootstrap --help` class that previously RAN.
        assert!(reject_unknown_args("bootstrap", &v(&["--help"])).is_err());
        assert!(reject_unknown_args("bootstrap", &v(&["stray"])).is_err());
        assert!(reject_unknown_args(
            "grant",
            &v(&[
                "--principal",
                "prefrontal-core",
                "--prefix",
                "github_app:",
                "--op",
                "read"
            ])
        )
        .is_err());
    }

    /// `remove` takes --id and is registered in the arg-rejection table (a typo'd
    /// flag cannot silently target the wrong credential for a PERMANENT delete).
    #[test]
    fn remove_flags_are_validated() {
        assert!(reject_unknown_args("remove", &v(&["--id", "oauth:anthropic:old"])).is_ok());
        assert!(reject_unknown_args("remove", &v(&["--provider", "anthropic"])).is_err());
    }

    #[test]
    fn remove_rejects_duplicate_ids_before_dispatch() {
        let err = parse_invocation(v(&["remove", "--id", "dummy-a", "--id", "dummy-b"]))
            .expect_err("the parser must refuse duplicate remove IDs before dispatch");
        assert!(matches!(err, CliError::Usage(message) if message == "--id given more than once"));
    }

    #[test]
    fn put_keeps_all_repeatable_category_values() {
        let args = v(&["--category", "first", "--category", "second"]);
        let invocation = parse_invocation([v(&["put"]), args.clone()].concat())
            .expect("put accepts more than one category");
        assert_eq!(invocation.args, args);
    }
}

#[cfg(all(test, debug_assertions))]
#[path = "cli_support/login_replacement_tests.rs"]
mod login_replacement_tests;

#[cfg(test)]
#[path = "../../credentials-module/tests/support/isolated_home.rs"]
mod isolated_home;

#[cfg(test)]
mod deposit_cli_tests {
    use super::*;
    use std::process::{Command, Output};

    // A child test process runs the production argv parser and exit/stderr handler,
    // so CLI tests can live beside the binary without requiring a prebuilt artifact.
    #[test]
    #[ignore = "subprocess argv-parser helper; invoked by deposit CLI tests"]
    fn cli_child() {
        let raw = std::env::var("CK_AUTH_TEST_ARGV").expect("child helper needs CK_AUTH_TEST_ARGV");
        let args: Vec<String> = serde_json::from_str(&raw).unwrap();
        let code = finish(run_args(args, "test"));
        let value = (0..=255u8)
            .find(|value| ExitCode::from(*value) == code)
            .unwrap();
        std::process::exit(i32::from(value));
    }

    pub(super) fn command(root: &std::path::Path, args: &[&str]) -> Command {
        let mut argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        argv.extend([
            "--data-dir".into(),
            root.join("vault").display().to_string(),
            "--key-path".into(),
            root.join("master.key").display().to_string(),
        ]);
        let mut command = Command::new(std::env::current_exe().unwrap());
        isolated_home::isolate_in(&mut command, &root.join("cli-home"));
        command
            .args([
                "--ignored",
                "--exact",
                "deposit_cli_tests::cli_child",
                "--nocapture",
            ])
            .env("CK_AUTH_TEST_ARGV", serde_json::to_string(&argv).unwrap());
        command
    }

    #[test]
    fn child_commands_cannot_discover_the_real_vault() {
        let root = credentials_core::test_support::TestTempDir::new("deposit-child-isolation");
        let command = command(&root, &["status"]);
        let home = root.join("cli-home");
        for key in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "XDG_DATA_HOME",
            "TMPDIR",
        ] {
            let path = command
                .get_envs()
                .find(|(k, _)| *k == key)
                .unwrap()
                .1
                .unwrap();
            assert!(std::path::Path::new(path).starts_with(&home), "{key}");
        }
        for key in ["CK_MASTER_KEY_PATH", "SUBC_CONNECTION_FILE"] {
            assert!(
                command
                    .get_envs()
                    .any(|(k, value)| k == key && value.is_none()),
                "{key}"
            );
        }
    }

    fn invoke(root: &std::path::Path, args: &[&str]) -> Output {
        command(root, args).output().unwrap()
    }

    fn success(root: &std::path::Path, args: &[&str]) -> String {
        let output = invoke(root, args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn root(label: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("ck-auth-{label}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        success(&root, &["bootstrap"]);
        root
    }

    pub(super) fn global(root: &std::path::Path) -> GlobalArgs {
        GlobalArgs {
            custody: custody_for(&root.join("vault")),
            data_dir: root.join("vault"),
            key_source: KeySource::OperatorPath {
                path: root.join("master.key"),
            },
            subc_conn: None,
        }
    }

    #[test]
    fn secret_program_terminal_offline_never_confirms_or_removes_another_computers_place() {
        use base64::Engine as _;
        use credentials_core::admin_ops::SecretPutBody;
        use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
        use credentials_core::audit::{AuditCtx, AuditOp};
        use credentials_core::store::secret_program_places::{
            SecretProgramFile, SecretProgramPlaceOwner,
        };
        use credentials_core::test_support::absolute_program_test_path;

        const HERE: &str = "0123456789abcdef0123456789abcdef";
        const AWAY: &str = "abcdef0123456789abcdef0123456789";
        let root = root("secret-programs");
        let config = global(&root);
        let id_path = root.join("cli-home/share/cortexkit/machine-id");
        std::fs::create_dir_all(id_path.parent().unwrap()).unwrap();
        std::fs::write(&id_path, format!("{HERE}\n")).unwrap();
        let store = open_for_admin(&config, false).unwrap();
        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let key = SecretPutBody::programs_only(
            "fixture".into(),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
                deposit_plaintext(&SecretMaterial::ApiKey(b"test-only".to_vec().into())).expose(),
            ),
            None,
        );
        let created = credentials_core::admin_ops::apply_terminal(
            &store,
            AdminOpBody::SecretPut(key),
            "offline-cli",
            credentials_core::admin_approval::ApprovalContext::Offline,
            None,
        )
        .unwrap();
        let incarnation = created["incarnation"].as_str().unwrap();
        let owner = |id| SecretProgramPlaceOwner {
            machine_id: Some(id),
            name: "fixture",
            incarnation,
        };
        let place = |machine, path: &str| {
            store
                .add_secret_program_place(
                    owner(machine),
                    path,
                    &SecretProgramFile {
                        file: path.into(),
                        size: 2,
                        sha256: "1a".repeat(32),
                    },
                    42,
                )
                .unwrap()
                .place
        };
        let home = place(HERE, &absolute_program_test_path("/local-backup-tool"));
        let away = place(
            AWAY,
            &absolute_program_test_path("/other-computers-backup-tool"),
        );
        let before = store.audit_tip().unwrap();
        drop(store);

        let list = success(&root, &["secret", "program", "list", "--json"]);
        assert!(list.contains(&home.body().to_string()));
        assert!(!list.contains(&away.place_id));
        assert!(success(&root, &["secret", "program", "list", "fixture"])
            .contains(&format!("{}: ready", home.path)));
        let other_path = absolute_program_test_path("/another-tool");
        for (verb, target) in [
            ("add", other_path.as_str()),
            ("confirm", home.path.as_str()),
        ] {
            let stopped = invoke(&root, &["secret", "program", verb, "fixture", target]);
            assert_eq!(stopped.status.code(), Some(9));
            assert!(String::from_utf8_lossy(&stopped.stderr).contains("approval_requires_vault"));
        }
        assert!(success(
            &root,
            &["secret", "program", "remove", "fixture", &away.place_id]
        )
        .contains("No such program."));
        std::fs::remove_file(&id_path).unwrap();
        let missing = invoke(&root, &["secret", "program", "list"]);
        assert!(missing.status.success());
        assert!(
            String::from_utf8_lossy(&missing.stderr).contains("This computer's id can't be read")
        );
        let missing = invoke(
            &root,
            &["secret", "program", "remove", "fixture", &home.place_id],
        );
        assert!(!missing.status.success());
        assert!(String::from_utf8_lossy(&missing.stderr).contains("secret_setup_incomplete"));
        let store = open_for_admin(&config, false).unwrap();
        assert_eq!(store.audit_tip().unwrap(), before);
        assert_eq!(
            store.list_secret_program_places(owner(HERE)).unwrap(),
            vec![home.clone()]
        );
        assert_eq!(
            store.list_secret_program_places(owner(AWAY)).unwrap(),
            vec![away.clone()]
        );
        drop(store);

        std::fs::write(&id_path, HERE).unwrap();
        assert!(success(
            &root,
            &["secret", "program", "remove", "fixture", &home.path]
        )
        .contains("Removed."));
        let store = open_for_admin(&config, false).unwrap();
        assert_ne!(store.audit_tip().unwrap(), before);
        assert!(store
            .list_secret_program_places(owner(HERE))
            .unwrap()
            .is_empty());
        assert_eq!(
            store.list_secret_program_places(owner(AWAY)).unwrap(),
            vec![away]
        );
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn policy_root_cli_prints_the_public_identity_and_protects_mint_and_put() {
        use base64::Engine as _;
        use credentials_core::audit::{AuditCtx, AuditOp};

        let root = root("policy-root-cli");
        let global = global(&root);
        let absent = invoke(&root, &["policy-root", "show"]);
        assert!(!absent.status.success());
        assert!(String::from_utf8_lossy(&absent.stderr).contains("policy_root_absent/permanent:"));
        let id = credentials_core::store::GH_MANIFEST_ROOT_KEY_ID;
        let store = open_for_admin(&global, false).unwrap();
        let fixture =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(fixture.as_ref())
        );
        let record =
            VaultRecord::new_static(CredentialKind::SigningKey, "test", pem.into_bytes(), None);
        store
            .put_policy_root_for_tests(id, &record, AuditCtx::admin(AuditOp::Put))
            .unwrap();
        let tip = store.audit_tip().unwrap();
        drop(store);
        let shown = success(&root, &["policy-root", "show"]);
        let public = credentials_core::signing::public_key_ed25519(
            std::str::from_utf8(record.payload.expose()).unwrap(),
        )
        .unwrap();
        let raw = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&public.public_key_hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let digest = ring::digest::digest(&ring::digest::SHA256, &raw);
        let fingerprint = digest.as_ref()[..16]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|group| format!("{:02x}{:02x}", group[0], group[1]))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(shown.ends_with(&format!(
            "credential_id {id}\nkey_id {}\npublic_key_hex {}\nfingerprint {fingerprint}\n",
            public.key_id, public.public_key_hex,
        )));
        for id in [id, "signing:policy-root:foo"] {
            for replace in [false, true] {
                let mut args = vec!["mint-signing-key", "--id", id];
                if replace {
                    args.push("--replace");
                }
                let mint = invoke(&root, &args);
                assert!(!mint.status.success());
                assert!(String::from_utf8_lossy(&mint.stderr)
                    .contains("policy_root_protected/permanent:"));
            }
        }
        let put = invoke(&root, &["put", "--id", id, "--kind", "opaque"]);
        assert!(!put.status.success());
        assert!(String::from_utf8_lossy(&put.stderr)
            .contains("signing keys must be generated with mint-signing-key, not put"));
        assert_eq!(
            open_for_admin(&global, false).unwrap().audit_tip().unwrap(),
            tip
        );
        let help = success(&root, &["help", "policy-root", "show"]);
        assert!(help.contains("ck auth policy-root show"));
        assert!(help.lines().all(|line| line.len() <= 80));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn signed_file_commands_are_unknown_verbs() {
        let root = root("old-signed-file-verbs");
        for verb in ["manifest", "policy", "github"] {
            let actual = invoke(&root, &[verb]);
            let unknown = invoke(&root, &["never-a-verb"]);
            assert_eq!(actual.status, unknown.status);
            assert_eq!(actual.stdout, unknown.stdout);
            assert_eq!(
                String::from_utf8(actual.stderr)
                    .unwrap()
                    .replace(verb, "never-a-verb"),
                String::from_utf8(unknown.stderr).unwrap()
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn secret_switch_verbs_parse_only_their_documented_flags() {
        let parse =
            |args: &[&str]| parse_invocation(args.iter().map(|arg| (*arg).into()).collect());
        let reader = "secret-vocabulary-v1";
        for args in [
            &["secret", "switch", "dry-run"][..],
            &["secret", "switch", "dry-run", "--json"],
            &["secret", "switch", "status"],
            &["secret", "switch", "status", "--json"],
            &["secret", "switch", "start"],
            &[
                "secret",
                "switch",
                "start",
                "--confirm-reader",
                reader,
                "--yes",
                "--json",
            ],
        ] {
            assert!(parse(args).is_ok(), "{args:?}");
        }
        let invocation = parse(&[
            "secret",
            "switch",
            "dry-run",
            "--confirm-reader",
            reader,
            "--confirm-reader",
            "cingulate-grant-0.4.0",
        ])
        .unwrap();
        assert_eq!(
            invocation.args,
            [
                "switch",
                "dry-run",
                "--confirm-reader",
                reader,
                "--confirm-reader",
                "cingulate-grant-0.4.0"
            ]
        );
        for args in [
            &["secret", "switch"][..],
            &["secret", "switch", "unknown"],
            &["secret", "switch", "--json", "dry-run"],
            &["secret", "switch", "dry-run", "extra"],
            &["secret", "switch", "dry-run", "--yes"],
            &["secret", "switch", "dry-run", "--json", "--json"],
            &["secret", "switch", "dry-run", "--confirm-reader"],
            &[
                "secret",
                "switch",
                "dry-run",
                "--confirm-reader",
                "unknown-reader",
            ],
            &[
                "secret",
                "switch",
                "dry-run",
                "--confirm-reader",
                "cingulate-grant-0.3.0",
            ],
            &["secret", "switch", "status", "--confirm-reader", reader],
            &["secret", "switch", "status", "--yes"],
            &["secret", "switch", "start", "--yes", "--yes"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
        for path in [
            "secret switch",
            "secret switch dry-run",
            "secret switch status",
            "secret switch start",
        ] {
            let help = help_verb(path);
            assert!(help.starts_with(&format!("ck auth {path}")), "{help}");
            assert!(
                help.lines().all(|line| line.chars().count() <= 80),
                "{help}"
            );
        }
        assert!(help_verb("secret switch start").contains("--yes"));
        assert!(help_verb("secret switch start").contains("cannot be undone"));
        assert!(help_verb("secret switch dry-run").contains("cingulate-grant-0.4.0"));
        assert_eq!(
            finish_with(Err(CliError::SecretSwitchNotReady), &mut |_| panic!(
                "report is already printed"
            )),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn account_token_cli_grant_pairs_and_inventory() {
        let root = root("account-token-grants");
        let args = [
            "grant",
            "--principal",
            "reserved:ck-motor",
            "--selector-kind",
            "audience",
            "--selector",
            "cortexkit-runners",
            "--operation",
            "account_token",
        ];
        success(&root, &args);
        let table = success(&root, &["grants"]);
        assert!(
            table.lines().any(|row| row.contains("ck-motor")
                && row.contains("audience")
                && row.contains("cortexkit-runners")
                && row.contains("account_token")),
            "{table}"
        );
        for (kind, operation) in [
            ("exact", "account_token"),
            ("category", "account_token"),
            ("audience", "read"),
            ("audience", "sign"),
            ("audience", "open"),
            ("audience", "list"),
            ("audience", "deposit"),
        ] {
            let args: Vec<String> = [
                "--principal",
                "reserved:ck-motor",
                "--selector-kind",
                kind,
                "--selector",
                "cortexkit-runners",
                "--operation",
                operation,
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            assert!(
                matches!(cmd_grant(&global(&root), &args), Err(CliError::Usage(_))),
                "{kind}/{operation} grant must refuse before touching the store"
            );
            assert!(
                matches!(
                    cmd_revoke_grant(&global(&root), &args),
                    Err(CliError::Usage(_))
                ),
                "{kind}/{operation} revoke must refuse before touching the store"
            );
        }
        let mut revoke = args;
        revoke[0] = "revoke-grant";
        success(&root, &revoke);
        assert!(success(&root, &["grants"]).contains("no grants"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn account_identity_cli_grants_require_the_fixed_audience_and_are_revocable() {
        let root = root("account-identity-grants");
        assert!(help_verb("grant").contains("account_identity"));
        assert!(help_verb("revoke-grant").contains("account_identity"));
        let mut args = [
            "grant",
            "--principal",
            "reserved:wernicke",
            "--selector-kind",
            "audience",
            "--selector",
            "cortexkit-account",
            "--operation",
            "account_identity",
        ];
        let granted = success(&root, &args);
        assert!(granted.contains("reads the CortexKit account this computer is signed into"));
        assert!(success(&root, &["grants"]).lines().any(|row| {
            row.contains("wernicke")
                && row.contains("audience")
                && row.contains("cortexkit-account")
                && row.split_whitespace().nth(5) == Some("account")
        }));
        for (kind, selector) in [
            ("exact", "cortexkit-account"),
            ("category", "cortexkit-account"),
            ("audience", "cortexkit-runners"),
        ] {
            let mut invalid = args;
            invalid[4] = kind;
            invalid[6] = selector;
            for verb in ["grant", "revoke-grant"] {
                invalid[0] = verb;
                let output = invoke(&root, &invalid);
                assert!(!output.status.success(), "{verb} {kind}:{selector}");
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("account_identity require")
                );
            }
        }
        args[0] = "revoke-grant";
        success(&root, &args);
        assert!(success(&root, &["grants"]).contains("no grants"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn policy_token_cli_grants_require_an_exact_selector() {
        let root = root("policy-token-grants");
        for (kind, selector, reason) in [
            (
                "category",
                "github-app-native",
                "policy_token requires selector-kind exact",
            ),
            (
                "audience",
                "cortexkit-runners",
                "audience permits only those operations",
            ),
        ] {
            for verb in ["grant", "revoke-grant"] {
                let output = invoke(
                    &root,
                    &[
                        verb,
                        "--principal",
                        "reserved:aft",
                        "--selector-kind",
                        kind,
                        "--selector",
                        selector,
                        "--operation",
                        "policy_token",
                    ],
                );
                let stderr = String::from_utf8(output.stderr).unwrap();
                assert!(
                    !output.status.success() && stderr.contains(reason),
                    "{verb} {kind}: {stderr}"
                );
            }
        }
        assert!(success(&root, &["grants"]).contains("no grants"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn seal_cli_grants_are_exact_only_listed_and_revocable() {
        let root = root("seal-grants");
        let grant = [
            "grant",
            "--principal",
            "reserved:prefrontal-core",
            "--selector-kind",
            "exact",
            "--selector",
            "kem:push",
            "--operation",
            "seal",
        ];
        let granted = success(&root, &grant);
        assert!(
            granted.contains("granted reserved:prefrontal-core seal exact:kem:push"),
            "{granted}"
        );
        // Match the grant row, never a bare word: the child's stdout also carries
        // libtest's own lines.
        let has_row = |table: &str| {
            table.lines().any(|line| {
                line.contains("prefrontal-core")
                    && line.contains("exact")
                    && line.contains("kem:push")
                    && line.contains("seal")
            })
        };
        let table = success(&root, &["grants"]);
        assert!(has_row(&table), "granted row missing:\n{table}");
        for kind in ["category", "audience"] {
            for verb in ["grant", "revoke-grant"] {
                let output = invoke(
                    &root,
                    &[
                        verb,
                        "--principal",
                        "reserved:prefrontal-core",
                        "--selector-kind",
                        kind,
                        "--selector",
                        "push-keys",
                        "--operation",
                        "seal",
                    ],
                );
                assert!(!output.status.success(), "{verb} {kind}");
                let stderr = String::from_utf8(output.stderr).unwrap();
                let expected = if kind == "audience" {
                    "error: account_token and account_identity require selector-kind audience, and audience permits only those operations\n"
                } else {
                    "error: seal requires selector-kind exact: it names one KEM key, never a category\n"
                };
                assert_eq!(stderr, expected, "{verb} {kind}");
            }
        }
        assert!(
            has_row(&success(&root, &["grants"])),
            "a refused verb changed nothing"
        );
        let mut revoke = grant;
        revoke[0] = "revoke-grant";
        success(&root, &revoke);
        let after = success(&root, &["grants"]);
        assert!(!has_row(&after), "row still listed after revoke:\n{after}");
        assert!(after.contains("no grants"), "{after}");
        assert!(
            help_verb("grant").contains("seal: seal messages in HPKE auth mode under one KEM key")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deposit_grant_round_trip_and_invalid_deposit_grant_stderr_are_pinned() {
        let root = root("deposit-grants");
        let grant = [
            "grant",
            "--principal",
            "reserved:cerebellum",
            "--selector-kind",
            "category",
            "--selector",
            "browser-session",
            "--operation",
            "deposit",
        ];
        // Match the grant row, never a bare word: the child is this test binary, so its
        // stdout also carries libtest's own lines. Run single-threaded, libtest prints
        // `test deposit_cli_tests::cli_child ...` before the child exits, and a check
        // for "deposit" alone matched that line in both directions.
        let has_row = |table: &str| {
            table.lines().any(|line| {
                line.contains("cerebellum")
                    && line.contains("browser-session")
                    && line.contains("deposit")
            })
        };
        success(&root, &grant);
        let table = success(&root, &["grants"]);
        assert!(has_row(&table), "granted row missing:\n{table}");
        let mut revoke = grant;
        revoke[0] = "revoke-grant";
        success(&root, &revoke);
        let after = success(&root, &["grants"]);
        assert!(!has_row(&after), "row still listed after revoke:\n{after}");
        assert!(after.contains("no grants"), "{after}");
        for (principal, kind, selector) in [
            ("reserved:cerebellum", "exact", "cookie:example.com:me"),
            ("reserved:cerebellum", "category", "llm-provider"),
            ("enrolled:consumer", "category", "browser-session"),
        ] {
            let output = invoke(
                &root,
                &[
                    "grant",
                    "--principal",
                    principal,
                    "--selector-kind",
                    kind,
                    "--selector",
                    selector,
                    "--operation",
                    "deposit",
                ],
            );
            assert!(!output.status.success());
            assert_eq!(String::from_utf8(output.stderr).unwrap(), "error: deposit requires a reserved principal and category browser-session selector\n");
        }
        for verb in ["grant", "revoke-grant"] {
            let help = help_verb(verb);
            assert!(help.contains("--operation <operation>"));
            for operation in [
                "read",
                "sign",
                "open",
                "list",
                "deposit",
                "account_token",
                "seal",
                "policy_token",
                "installation_token",
            ] {
                assert!(help.contains(operation), "{verb} omits {operation}");
            }
        }
        assert!(help_verb("grant")
            .contains("cerebellum-style module write access for cookie: records only"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cookie_put_categories_and_list_creator_display_cover_operator_null_and_schema_13() {
        let root = root("cookie-list");
        let payload = root.join("payload.txt");
        std::fs::write(&payload, "session=operator").unwrap();
        success(
            &root,
            &[
                "put",
                "--id",
                "cookie:example.com:me",
                "--payload-file",
                payload.to_str().unwrap(),
            ],
        );
        let cfg = global(&root);
        {
            let store = open_for_admin(&cfg, false).unwrap();
            let meta = store.meta("cookie:example.com:me").unwrap();
            assert_eq!(meta.categories, ["browser-session"]);
            assert_eq!(meta.created_by.as_deref(), Some("operator"));
            store
                .deposit_cookie(
                    "cookie:example.com:module",
                    &credentials_core::secret::Secret::new("session=module".to_string()),
                    "consent-1",
                    None,
                    "reserved:cerebellum",
                )
                .unwrap();
            store
                .create(
                    "cookie:example.com:legacy",
                    &VaultRecord::new_cookie("operator", b"legacy".to_vec()),
                )
                .unwrap();
            let conn = rusqlite::Connection::open(root.join("vault/store.db")).unwrap();
            conn.execute("UPDATE credentials SET created_by = NULL WHERE credential_id = 'cookie:example.com:legacy'", []).unwrap();
            let text = success(&root, &["list"]);
            let module = text
                .lines()
                .find(|line| line.contains("cookie:example.com:module"))
                .unwrap();
            assert!(module.contains("by=reserved:cerebellum"), "{text}");
            for id in ["cookie:example.com:me", "cookie:example.com:legacy"] {
                assert!(
                    !text
                        .lines()
                        .find(|line| line.contains(id))
                        .unwrap()
                        .contains("by="),
                    "{text}"
                );
            }
            assert!(success(&root, &["categories"]).contains("browser-session"));
        }
        std::fs::remove_dir_all(root).unwrap();

        let root = root_schema_13();
        let cfg = global(&root);
        // Hold the writer lease throughout both child reads to prove they are lease-free.
        let _lease = open_sqlite(&descriptor(&cfg)).unwrap();
        let text = success(&root, &["list"]);
        assert!(text.contains("cookie:example.com:old"), "{text}");
        assert!(!text.contains("by="), "{text}");
        assert_eq!(
            credentials_core::store::list_meta_read_only_with_schema(&root.join("vault/store.db"))
                .unwrap()
                .1,
            13
        );
        let usable = success(&root, &["usable"]);
        assert!(usable.contains("serviceable: 1"), "{usable}");
        drop(_lease);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_or_malformed_creator_metadata_never_hides_inventory() {
        let mut report = serde_json::json!({"credentials": [
            {"id": "cookie:example.com:one", "state": "active", "record_version": 1, "created_by": 17},
            {"id": "cookie:example.com:two", "state": "active", "record_version": 1}
        ]});
        let rows = parse_inventory(&report).unwrap();
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert!(!render_inventory_row(row, &report).contains("by="));
        }
        attach_inventory_creators(&mut report, &[]);
        assert_eq!(parse_inventory(&report).unwrap(), rows);
    }

    fn root_schema_13() -> PathBuf {
        let root = root("schema-13");
        let cfg = global(&root);
        let sqlite = open_sqlite(&descriptor(&cfg)).unwrap();
        credentials_core::store::migrate_through_for_test(&sqlite, 13).unwrap();
        let key = resolve_store_key(&cfg).unwrap();
        let key_id = key.key_id().to_hex();
        let record = VaultRecord::new_cookie("operator", b"session=old".to_vec());
        let envelope = credentials_core::envelope::seal(
            &key,
            &serde_json::to_vec(&record).unwrap(),
            &credentials_core::envelope::RecordBinding {
                credential_id: "cookie:example.com:old",
                record_version: 1,
            },
        )
        .unwrap();
        sqlite.with_conn(|conn| {
            conn.execute("INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms, created_at_ms) VALUES ('cookie:example.com:old', 1, ?1, 'active', ?2, 7, 7)", rusqlite::params![key_id, envelope])?;
            Ok(())
        }).unwrap();
        drop(sqlite);
        root
    }
}

#[cfg(test)]
mod explicit_route_regressions {
    use super::*;

    #[test]
    fn a_wrong_named_connection_refuses_instead_of_opening_offline_store() {
        let _env = discovery_tests::env_guard();
        let root = std::env::temp_dir().join(format!("ck-named-refusal-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let named = root.join("missing-connection.json");
        let previous = std::env::var_os("SUBC_CONNECTION_FILE");
        std::env::set_var("SUBC_CONNECTION_FILE", &named);
        let global = GlobalArgs {
            custody: custody_for(&root),
            data_dir: root.clone(),
            key_source: KeySource::OperatorPath {
                path: root.join("missing.key"),
            },
            subc_conn: Some(named),
        };
        let result = commit_admin(
            &global,
            AdminOpBody::Status {
                v: ADMIN_OP_SCHEMA_V1,
            },
        );
        match previous {
            Some(value) => std::env::set_var("SUBC_CONNECTION_FILE", value),
            None => std::env::remove_var("SUBC_CONNECTION_FILE"),
        }
        assert!(matches!(result, Err(CliError::LocalFailure(_))));
        assert!(!root.join("store.db").exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
