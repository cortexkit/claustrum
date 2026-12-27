//! Arguments for the supervisor connection and the vault key source.

use std::path::PathBuf;

use credentials_core::resolver::{self, ResolverConfig};

use super::{refuse_launch, ModuleError};

/// Read the master-key backend recorded in `key-source`; file overrides from the
/// flag and environment must agree with it, using the same resolver as `ck auth`.
pub(super) fn resolver_config_from_env(data_dir: PathBuf) -> Result<ResolverConfig, ModuleError> {
    resolver_config_from_args(data_dir, std::env::args_os().skip(1))
}

pub(super) fn resolver_config_from_args(
    data_dir: PathBuf,
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<ResolverConfig, ModuleError> {
    let key_path = key_path_from_args(args)?;
    let source = resolver::key_source(&data_dir, key_path.as_deref())
        .map_err(|e| ModuleError::Message(format!("master key: {e}")))?;
    Ok(ResolverConfig { data_dir, source })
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
