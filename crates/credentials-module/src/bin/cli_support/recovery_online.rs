//! Recovery files and words from an authenticated running vault.

use super::{
    admin_client, export_destination, output_failed, prompt_export_password, publish_export,
    recovery, require_new_export_path, resolve_subc_connection, resolver, show_for_person,
    show_lines, AdminOpBody, CliError, CreateForm, CreateOutput, ExportFile, ParsedOptions,
    RecoveryRefusal, ResolverConfig, RouteCommit, Secret, ADMIN_OP_SCHEMA_V2, URL_SAFE_NO_PAD,
};
use crate::{ApprovalRefusal, ADMIN_OP_SCHEMA_V1};
use base64::Engine as _;
use serde_json::Value;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

const MAX_EXPORT_PASSWORD_BYTES: usize = 1_024;
const WAITING: &str = "waiting for this computer's check";
const STOP_HINT: &str = "Stop the vault and run the command again.";
const PREPARE: &str = "recovery.key_create_prepare";
const FILE: &str = "recovery.password_file_create";
const CONFIRM: &str = "recovery.key_create_confirm";

#[derive(Clone, Copy)]
enum Action {
    Create,
    Export,
}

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
        let key_path = globals.optional("--key-path").map(PathBuf::from);
        let source = resolver::key_source_without_store(&data_dir, key_path.as_deref())
            .map_err(CliError::MasterKey)?;
        Ok(Self {
            conn,
            config: ResolverConfig { data_dir, source },
        })
    }

    fn send(&self, op: &AdminOpBody) -> RouteCommit {
        admin_client::commit(&self.config.data_dir, &self.config, &self.conn, op, None)
    }

    pub(super) fn create(
        &self,
        destination: Option<&Path>,
        json_output: bool,
        output: CreateOutput,
    ) -> Result<(), CliError> {
        let action = Action::Create;
        let file = destination
            .map(|path| {
                let path = export_destination(&self.config.data_dir, path)?;
                require_new_export_path(&path)?;
                Ok::<_, CliError>((path, prompt_password()?))
            })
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
        if let Some(path) = path {
            write_receipt(action, id, &path, json_output)
        } else {
            let mut stdout = io::stdout().lock();
            match output.form {
                CreateForm::Lines => writeln!(stdout, "done {id}"),
                CreateForm::Person if output.replace => {
                    writeln!(stdout, "Saved. These words replace your old recovery key.")
                }
                CreateForm::Person => {
                    writeln!(stdout, "Saved. These words now recover this vault's key.")
                }
            }
            .and_then(|()| stdout.flush())
            .map_err(output_failed)
        }
    }

    pub(super) fn export(&self, path: &Path, json_output: bool) -> Result<(), CliError> {
        require_new_export_path(path)?;
        let password = prompt_password()?;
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
                RecoveryRefusal::ExportWriteFailed
                    .with_detail("could not write the file; no new recovery key was kept")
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
        let hint = match path {
            Some(path) => format!(
                "{} opens a key this vault does not keep and can be deleted.",
                path.display()
            ),
            None => "Discard these words: they open a key this vault does not keep.".into(),
        };
        Err(error.with_hint(hint))
    }
}

fn prompt_password() -> Result<Secret<String>, CliError> {
    let password = prompt_export_password()?;
    if password.expose().len() > MAX_EXPORT_PASSWORD_BYTES {
        return Err(RecoveryRefusal::PasswordRejected.into());
    }
    Ok(password)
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
        RouteCommit::LocalFailure(message) => Err(CliError::LocalFailure(message)),
        RouteCommit::Indeterminate(_) => Err(action.unknown_before_output()),
    }
}

fn refusal(method: &str, message: String) -> CliError {
    if let Some(error) = CliError::route_approval_refusal(&message) {
        return if matches!(error, CliError::Approval(ApprovalRefusal::Unavailable(_))) {
            error.with_hint(STOP_HINT.into())
        } else {
            error
        };
    }
    if message
        .strip_prefix("admin op body not decodable: unknown variant `")
        .and_then(|tail| tail.split_once('`'))
        .is_some_and(|(unknown, _)| unknown == method)
    {
        return RecoveryRefusal::VaultTooOld.into();
    }
    use RecoveryRefusal::*;
    match message.split_once('/').map(|(code, _)| code) {
        Some("recovery_key_exists") => RecoveryKeyExists,
        Some("no_recovery_key") => NoRecoveryKey,
        Some("recovery_key_unreadable") => RecoveryKeyUnreadable,
        Some("recovery_key_mismatch") => RecoveryKeyMismatch,
        Some("password_rejected") => PasswordRejected,
        Some("recovery_change_unfinished") => RecoveryChangeUnfinished,
        Some("recovery_busy") => RecoveryBusy,
        Some("request_unknown") => RequestUnknown,
        Some("file_limit_reached") => FileLimitReached,
        Some("recovery_key_changed") => RecoveryKeyChanged,
        _ => return CliError::RouteRefused(message),
    }
    .into()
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

fn write_receipt(action: Action, id: &str, path: &Path, json_output: bool) -> Result<(), CliError> {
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
            Action::Create => writeln!(stdout, "created {id}\nsaved {}", path.display()),
            Action::Export => writeln!(stdout, "exported {id}"),
        }
        .map_err(output_failed)?;
    }
    stdout.flush().map_err(output_failed)
}
