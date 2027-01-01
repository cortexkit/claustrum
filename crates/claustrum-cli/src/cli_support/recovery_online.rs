//! Recovery files and words from an authenticated running vault.

use super::{
    admin_client, copy_not_kept, create_file_write_failed, keep_copy, new_export_destination,
    output_failed, prompt_export_password, publish_export, recovery, require_new_export_path,
    resolve_subc_connection, resolver, show_for_person, show_lines, write_receipt, AdminOpBody,
    CliError, CreateForm, CreateOutput, ExportFile, FileAction as Action, ParsedOptions,
    RecoveryRefusal, ResolverConfig, RouteCommit, Secret, ADMIN_OP_SCHEMA_V2, OLD_WORDS_NOTE,
    URL_SAFE_NO_PAD,
};
use crate::{ApprovalRefusal, ADMIN_OP_SCHEMA_V1};
use base64::Engine as _;
use claustrum_outbound::admin_refusal::{AdminRefusal, RecoveryReason};
use serde_json::Value;
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

const WAITING: &str = "waiting for you to verify it's you";
const STOP_HINT: &str = "Stop the vault and run the command again.";
const TIMEOUT_HINT: &str = "Nobody answered in time. Run the command again.";
const PREPARE: &str = "recovery.key_create_prepare";
const FILE: &str = "recovery.password_file_create";
const CONFIRM: &str = "recovery.key_create_confirm";

impl Action {
    fn unusable(self) -> CliError {
        CliError::Io(
            match self {
                Self::Create => "the vault's reply could not be used; no new recovery key was kept",
                Self::Export => "the vault's reply could not be used; no file was written",
            }
            .into(),
        )
    }

    fn unknown_before_output(self) -> CliError {
        RecoveryRefusal::RecoveryOutcomeUnknown.with_detail(match self {
            Self::Create => "The create outcome is unknown, but no new recovery key was kept by this command and no file was written.",
            Self::Export => "The export outcome is unknown. The kept key was not changed and no file was written, but a RecoveryKeyExported audit row may have been recorded.",
        })
    }
}

pub(super) struct Vault {
    conn: PathBuf,
    config: ResolverConfig,
    custody: resolver::Custody,
}

impl Vault {
    pub(super) fn resolve(
        data_dir: PathBuf,
        explicit: bool,
        globals: &ParsedOptions,
    ) -> Result<Self, CliError> {
        let conn = resolve_subc_connection(globals, explicit).ok_or(CliError::DaemonRunning {
            route_path_exists: true,
        })?;
        Self::with_connection(data_dir, globals, conn)
    }

    fn with_connection(
        data_dir: PathBuf,
        globals: &ParsedOptions,
        conn: PathBuf,
    ) -> Result<Self, CliError> {
        let key_path = globals.optional("--key-path").map(PathBuf::from);
        let custody = crate::custody_for(&data_dir);
        let source = custody
            .select_source_without_store(key_path.as_deref())
            .map_err(CliError::MasterKey)?;
        Ok(Self {
            conn,
            config: ResolverConfig { data_dir, source },
            custody,
        })
    }

    pub(super) fn cover(
        data_dir: PathBuf,
        explicit: bool,
        globals: &ParsedOptions,
    ) -> Result<(), CliError> {
        let conn = resolve_subc_connection(globals, explicit).ok_or_else(cover_needs_vault)?;
        let vault = Self::with_connection(data_dir, globals, conn)?;
        let status = cover_reply(vault.send(&AdminOpBody::Status {
            v: ADMIN_OP_SCHEMA_V1,
        }))?;
        let Some(pair) = status.get("recovery_lock_waiting") else {
            return Err(CliError::LocalFailure(
                "No recovery key is waiting for your approval.".into(),
            ));
        };
        let id = checked_id(&pair["recovery_key_id"]).ok_or_else(cover_invalid_reply)?;
        let digest = pair["entry_sha256"]
            .as_str()
            .filter(|digest| credentials_core::federation::is_lower_hex_sha256(digest))
            .ok_or_else(cover_invalid_reply)?;
        let done = cover_reply(admin_client::confirm_recovery_lock(
            &vault.config,
            &vault.custody,
            &vault.conn,
            id,
            digest,
        ))?;
        if checked_id(&done["recovery_key_id"]) != Some(id) {
            return Err(cover_invalid_reply());
        }
        // What opened the backup before the yes, without the key that this computer keeps.
        let own = status["recovery_key_id"].as_str();
        let before = status["recovery_opens_with"].as_array();
        let replaced = before
            .into_iter()
            .flatten()
            .filter_map(|key| checked_id(key));
        let too = if own.is_some() { ", too" } else { "" };
        println!("Your account's recovery key ({id}) now opens this computer's backup{too}.");
        for key in replaced.filter(|key| *key != id && Some(*key) != own) {
            println!("Recovery key {key} no longer opens it.");
        }
        Ok(())
    }

    fn send(&self, op: &AdminOpBody) -> RouteCommit {
        admin_client::commit(
            &self.config.data_dir,
            &self.config,
            &self.custody,
            &self.conn,
            op,
            None,
        )
    }

    pub(super) fn create(
        &self,
        destination: Option<&Path>,
        json_output: bool,
        output: CreateOutput,
    ) -> Result<(), CliError> {
        let action = Action::Create;
        let destination = destination
            .map(|path| new_export_destination(&self.config.data_dir, path))
            .transpose()?;
        // Scripts read the lines and the JSON, so they get no question.
        let person =
            matches!(output.form, CreateForm::Person) && !json_output && io::stdin().is_terminal();
        let fleet_key = if person && !output.replace {
            self.fleet_key()
        } else {
            None
        };
        if let Some(fleet) = &fleet_key {
            if !wants_second_key(fleet).map_err(output_failed)? {
                return Err(CliError::Reported(ExitCode::FAILURE));
            }
        }
        let file = destination
            .map(|path| Ok::<_, CliError>((path, prompt_export_password()?)))
            .transpose()?;

        eprintln!("{WAITING}");
        let mut reply = committed(
            self.send(&AdminOpBody::RecoveryKeyCreatePrepare {
                v: ADMIN_OP_SCHEMA_V2,
                replace: output.replace,
            }),
            action,
            PREPARE,
        )?;
        let words = take_secret(&mut reply, "words");
        let request_id = checked_id(&reply["request_id"]).ok_or_else(|| action.unusable())?;
        let id = checked_id(&reply["recovery_key_id"]).ok_or_else(|| action.unusable())?;

        let path = match file {
            Some((path, password)) => {
                drop(words);
                self.write_file(&path, &password, Some((request_id, id)))?;
                Some(path)
            }
            None => {
                let words = words.ok_or_else(|| action.unusable())?;
                let key = recovery::read_words(|line| {
                    line.push_str(words.expose());
                    Ok(line.len())
                })
                .map_err(|_| action.unusable())?;
                if recovery::recovery_key_id(&key) != id {
                    return Err(action.unusable());
                }
                let mut stdout = io::stdout().lock();
                let mut stderr = io::stderr().lock();
                match output.form {
                    CreateForm::Lines => show_lines(&key, id, &mut stdout, &mut stderr)?,
                    CreateForm::Person => {
                        show_for_person(&key, id, output.replace, &mut stdout, &mut stderr)
                            .map_err(output_failed)
                            .map_err(|error| CliError::RecoveryNotSaved(Box::new(error)))?
                    }
                }
                None
            }
        };

        self.confirm(request_id, id, path.as_deref())?;
        let saved = if let Some(path) = path {
            write_receipt(action, id, &path, json_output)
        } else {
            let mut stdout = io::stdout().lock();
            match output.form {
                CreateForm::Lines => writeln!(stdout, "done {id}"),
                CreateForm::Person if output.replace => {
                    writeln!(stdout, "Saved. These words replace your old recovery key.")
                        .and_then(|()| writeln!(io::stderr(), "{OLD_WORDS_NOTE}"))
                }
                CreateForm::Person => {
                    writeln!(stdout, "Saved. These words now recover this vault's key.")
                }
            }
            .and_then(|()| stdout.flush())
            .map_err(output_failed)
        };
        saved?;
        // Whoever answered the question knows it already.
        if let Some(fleet) = checked_id(&reply["fleet_recovery_key_id"])
            .filter(|fleet| *fleet != id && fleet_key.is_none())
        {
            // The key is saved, so a closed stderr must not turn this into a failure.
            let _ = writeln!(
                io::stderr(),
                "{}",
                other_key_note(output.replace, fleet, id)
            );
        }
        Ok(())
    }

    /// The recovery key that the person's other computers agree on, as the vault knows it.
    /// A vault that gives no answer here says why when it is asked for the new key.
    fn fleet_key(&self) -> Option<String> {
        match self.send(&AdminOpBody::Status {
            v: ADMIN_OP_SCHEMA_V1,
        }) {
            RouteCommit::Committed(status) => {
                checked_id(&status["fleet_recovery_key_id"]).map(str::to_owned)
            }
            _ => None,
        }
    }

    pub(super) fn export(&self, path: &Path, json_output: bool) -> Result<(), CliError> {
        require_new_export_path(path)?;
        let password = prompt_export_password()?;
        eprintln!("{WAITING}");
        let id = self.write_file(path, &password, None)?;
        write_receipt(Action::Export, &id, path, json_output)
    }

    fn write_file(
        &self,
        path: &Path,
        password: &Secret<String>,
        create: Option<(&str, &str)>,
    ) -> Result<String, CliError> {
        let action = if create.is_some() {
            Action::Create
        } else {
            Action::Export
        };
        let mut reply = committed(
            admin_client::commit_recovery_password_file(
                &self.config.data_dir,
                &self.config,
                &self.custody,
                &self.conn,
                password,
                create.map(|(request_id, _)| request_id.to_owned()),
            ),
            action,
            FILE,
        )?;
        let encoded = take_secret(&mut reply, "file_b64url").ok_or_else(|| action.unusable())?;
        let id = checked_id(&reply["recovery_key_id"]).ok_or_else(|| action.unusable())?;
        if create.is_some_and(|(_, expected)| id != expected) {
            return Err(action.unusable());
        }
        let bytes = Secret::new(
            URL_SAFE_NO_PAD
                .decode(encoded.expose())
                .map_err(|_| action.unusable())?,
        );
        let file = ExportFile::from_bytes(bytes.expose().clone()).map_err(|_| action.unusable())?;
        let key = file.open(password).map_err(|_| action.unusable())?;
        if recovery::recovery_key_id(&key) != id {
            return Err(action.unusable());
        }
        publish_export(path, bytes.expose(), |_| Ok(())).map_err(|_| {
            if create.is_some() {
                create_file_write_failed()
            } else {
                RecoveryRefusal::ExportWriteFailed.into()
            }
        })?;
        Ok(id.to_owned())
    }

    fn confirm(&self, request_id: &str, id: &str, path: Option<&Path>) -> Result<(), CliError> {
        match self.send(&AdminOpBody::RecoveryKeyCreateConfirm {
            v: ADMIN_OP_SCHEMA_V2,
            request_id: request_id.into(),
            recovery_key_id: id.into(),
        }) {
            RouteCommit::Committed(value) if value["recovery_key_id"].as_str() == Some(id) => {
                Ok(())
            }
            RouteCommit::Refused(message) => {
                self.settle_confirm(id, path, Some(refusal(CONFIRM, message)))
            }
            // Never settle a confirm the vault never saw: without the Status
            // round trip there is nothing to keep or discard yet.
            RouteCommit::VaultRestarting(message) => Err(CliError::VaultRestarting(message)),
            RouteCommit::VaultClosed(message) => Err(CliError::VaultClosed(message)),
            _ => self.settle_confirm(id, path, None),
        }
    }

    fn settle_confirm(
        &self,
        id: &str,
        path: Option<&Path>,
        refused: Option<CliError>,
    ) -> Result<(), CliError> {
        // Never repeat confirm: a worker may keep the key after its reply is lost.
        // Ask the vault that received the confirm; a local read might be stale.
        let RouteCommit::Committed(status) = self.send(&AdminOpBody::Status {
            v: ADMIN_OP_SCHEMA_V1,
        }) else {
            return Err(keep_copy(id, path));
        };
        if status["recovery_key_unreadable"].as_bool() != Some(false) {
            return Err(keep_copy(id, path));
        }
        let pending = status["recovery_change_pending"]
            .as_bool()
            .ok_or_else(|| keep_copy(id, path))?;
        let kept = match status.get("recovery_key_id") {
            Some(Value::Null) => None,
            Some(value) => Some(checked_id(value).ok_or_else(|| keep_copy(id, path))?),
            None => return Err(keep_copy(id, path)),
        };
        if kept == Some(id) {
            return Ok(());
        }
        if pending {
            return Err(keep_copy(id, path));
        }
        let error = refused.ok_or_else(|| keep_copy(id, path))?;
        Err(copy_not_kept(error, path))
    }
}

fn cover_needs_vault() -> CliError {
    CliError::LocalFailure("Start the vault module before running this command.".into())
}

fn cover_invalid_reply() -> CliError {
    CliError::Io("The vault sent a reply this command could not read. Run ck auth status.".into())
}

fn cover_reply(outcome: RouteCommit) -> Result<Value, CliError> {
    match outcome {
        RouteCommit::Committed(body) if !body.is_object() => Err(cover_invalid_reply()),
        RouteCommit::Committed(body) if body.get("error").is_none() => Ok(body),
        RouteCommit::Committed(body) => {
            let error = &body["error"];
            let message = match error["code"].as_str() {
                Some("lock_entry_changed") => "The request changed. Run ck auth status.",
                Some("account_unknown") => "Sign in to your account, then run this command again.",
                Some("recovery_change_unfinished") => {
                    return Err(RecoveryRefusal::RecoveryChangeUnfinished.into())
                }
                Some("store_error") => "The vault could not save the change. Run ck auth status.",
                Some("approval_declined") => {
                    return Err(CliError::route_refused(
                        "approval_declined/permanent".into(),
                    ))
                }
                Some("approval_unavailable") => {
                    return Err(CliError::route_refused(
                        "approval_unavailable/transient".into(),
                    ))
                }
                _ => "The vault did not accept the request. Run ck auth status.",
            };
            Err(CliError::LocalFailure(message.into()))
        }
        RouteCommit::Refused(message) => Err(CliError::route_refused(message)),
        RouteCommit::NoLiveModule(_) => Err(cover_needs_vault()),
        RouteCommit::VaultRestarting(message) => Err(CliError::VaultRestarting(message)),
        RouteCommit::VaultClosed(message) => Err(CliError::VaultClosed(message)),
        RouteCommit::LocalFailure(message) => Err(CliError::LocalFailure(message)),
        RouteCommit::Indeterminate(_) => Err(CliError::LocalFailure(
            "The vault did not confirm the change. Run ck auth status before trying again.".into(),
        )),
    }
}

/// Ask before making a key beside the one of the other computers. No answer counts as "use
/// the same key": a second key is a second paper to keep, and nothing is lost by waiting.
fn wants_second_key(fleet: &str) -> io::Result<bool> {
    let mut stderr = io::stderr().lock();
    write!(
        stderr,
        "Your other computers have a recovery key (ID {fleet}).\n\
         With the same key here, one paper opens all your computers.\n\
         With a second key you have two papers, and you need to keep both.\n\
         Use the same key? [Y/n] "
    )?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "n" | "no") {
        return Ok(true);
    }
    writeln!(
        stderr,
        "No new key was made. Get the paper with this ID, then run:\n    \
         ck module stop claustrum\n    \
         ck auth recovery-key import --expect-id {fleet}\n    \
         ck module start claustrum"
    )?;
    Ok(false)
}

/// Said after a new key was saved while the other computers keep a different one.
fn other_key_note(replaced: bool, fleet: &str, new: &str) -> String {
    if replaced {
        format!(
            "Your other computers still keep the recovery key with the ID {fleet}.\n\
             To give them the new one, stop the vault on each of them and run:\n    \
             ck auth recovery-key import --replace --expect-id {new}\n\
             Until then, keep both keys."
        )
    } else {
        format!(
            "Your other computers have another recovery key (ID {fleet}).\n\
             You have two keys now. Keep both.\n\
             To use the other one here, too, stop the vault and run:\n    \
             ck auth recovery-key import --replace --expect-id {fleet}"
        )
    }
}

fn take_secret(reply: &mut Value, member: &str) -> Option<Secret<String>> {
    match reply.as_object_mut()?.remove(member)? {
        Value::String(value) => Some(Secret::new(value)),
        _ => None,
    }
}

fn checked_id(value: &Value) -> Option<&str> {
    let id = value.as_str()?;
    (id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(id)
}

fn committed(outcome: RouteCommit, action: Action, method: &str) -> Result<Value, CliError> {
    match outcome {
        RouteCommit::Committed(value) => Ok(value),
        RouteCommit::Refused(message) => Err(refusal(method, message)),
        RouteCommit::NoLiveModule(_) => Err(CliError::DaemonRunning {
            route_path_exists: true,
        }),
        RouteCommit::VaultRestarting(message) => Err(CliError::VaultRestarting(message)),
        RouteCommit::VaultClosed(message) => Err(CliError::VaultClosed(message)),
        RouteCommit::LocalFailure(message) => Err(CliError::LocalFailure(message)),
        RouteCommit::Indeterminate(_) => Err(action.unknown_before_output()),
    }
}

fn refusal(method: &str, message: String) -> CliError {
    if let Some(error) = CliError::route_approval_refusal(&message) {
        return match &error {
            CliError::Approval(ApprovalRefusal::Unavailable(reason)) => {
                // Without the vault nothing has to be asked. That helps when asking is
                // impossible, not when somebody was only too slow.
                let hint = match reason.as_str() {
                    "timeout" => TIMEOUT_HINT,
                    // The person chose that only the app may do this. The error says so,
                    // and a stopped vault would be a way around it.
                    "app_only" => return error,
                    _ => STOP_HINT,
                };
                error.with_hint(hint.into())
            }
            _ => error,
        };
    }
    let refusal = AdminRefusal::read(&message);
    if refusal.unknown_op() == Some(method) {
        return RecoveryRefusal::VaultTooOld.into();
    }
    let AdminRefusal::Recovery(reason) = refusal else {
        return CliError::RouteRefused(message);
    };
    match reason {
        RecoveryReason::KeyExists => RecoveryRefusal::RecoveryKeyExists,
        RecoveryReason::NoKey => RecoveryRefusal::NoRecoveryKey,
        RecoveryReason::KeyUnreadable => RecoveryRefusal::RecoveryKeyUnreadable,
        RecoveryReason::KeyMismatch => RecoveryRefusal::RecoveryKeyMismatch,
        RecoveryReason::KeyChanged => RecoveryRefusal::RecoveryKeyChanged,
        RecoveryReason::PasswordRejected => RecoveryRefusal::PasswordRejected,
        RecoveryReason::ChangeUnfinished => RecoveryRefusal::RecoveryChangeUnfinished,
        RecoveryReason::Busy => RecoveryRefusal::RecoveryBusy,
        RecoveryReason::RequestUnknown => RecoveryRefusal::RequestUnknown,
        RecoveryReason::FileLimitReached => RecoveryRefusal::FileLimitReached,
    }
    .into()
}
