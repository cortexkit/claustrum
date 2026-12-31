//! Arguments for the supervisor connection and the vault key source.

use std::{ffi::OsString, path::PathBuf};

use credentials_core::recovery::restore_context::RestoreRunId;

use super::{refuse_launch, ModuleError};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RestoreKeyArgs<'a> {
    Stdin { run: Option<&'a str> },
    Skip { run: &'a str },
}

pub(super) fn restore_key_args(args: &[OsString]) -> Option<RestoreKeyArgs<'_>> {
    let mut args = args.iter();
    let mut skip = None;
    let mut run = None;
    while let Some(arg) = args.next() {
        match arg.to_str()? {
            mode @ ("--stdin" | "--skip") if skip.is_none() => skip = Some(mode == "--skip"),
            "--run" if run.is_none() => {
                let id = args.next()?.to_str()?;
                if id.starts_with('-') || RestoreRunId::new(id).is_err() {
                    return None;
                }
                run = Some(id);
            }
            _ => return None,
        }
    }
    match skip? {
        false => Some(RestoreKeyArgs::Stdin { run }),
        true => Some(RestoreKeyArgs::Skip { run: run? }),
    }
}

/// The key file that `--key-path` names.
pub(super) fn key_path_from_args(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<Option<PathBuf>, ModuleError> {
    let mut args = args.into_iter();
    let mut key_path = None;
    while let Some(arg) = args.next() {
        let value = if arg == "--key-path" {
            Some(
                args.next()
                    .ok_or_else(|| ModuleError::Message("--key-path requires a value".into()))?,
            )
        } else {
            arg.to_str()
                .and_then(|s| s.strip_prefix("--key-path="))
                .map(Into::into)
        };
        if let Some(value) = value {
            if value.is_empty() || key_path.is_some() {
                return Err(ModuleError::Message(
                    "--key-path requires one non-empty value".into(),
                ));
            }
            key_path = Some(PathBuf::from(value));
        }
    }
    Ok(key_path)
}

pub(super) fn parse_launch_args(args: &[std::ffi::OsString]) -> PathBuf {
    if args.is_empty() {
        refuse_launch("--subc <connection-file> is required");
    }
    let mut first: Option<PathBuf> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--version"
            || arg == "--manifest"
            || arg == "--causes"
            || arg == "--help"
            || arg == "-h"
        {
            refuse_launch(&format!("unexpected argument '{}'", arg.to_string_lossy()));
        } else if arg == "--subc" {
            let value: &std::ffi::OsString = match args.get(index + 1) {
                Some(value) => value,
                None => refuse_launch("--subc requires a value"),
            };
            if value.is_empty() || value.to_string_lossy().trim().is_empty() {
                refuse_launch("--subc requires a value");
            }
            if value.to_string_lossy().starts_with('-') {
                refuse_launch(&format!(
                    "unexpected argument '{}'",
                    value.to_string_lossy()
                ));
            }
            if first.is_none() {
                first = Some(PathBuf::from(value));
            }
            index += 2;
            continue;
        } else if let Some(raw) = arg.to_str().and_then(|a| a.strip_prefix("--subc=")) {
            if raw.is_empty() {
                refuse_launch("--subc= requires a value");
            }
            if raw.starts_with('-') {
                refuse_launch(&format!("unexpected argument '{}'", arg.to_string_lossy()));
            }
            if first.is_none() {
                first = Some(PathBuf::from(raw));
            }
            index += 1;
            continue;
        } else {
            refuse_launch(&format!("unexpected argument '{}'", arg.to_string_lossy()));
        }
    }
    match first {
        Some(path) => path,
        None => refuse_launch("--subc <connection-file> is required"),
    }
}
