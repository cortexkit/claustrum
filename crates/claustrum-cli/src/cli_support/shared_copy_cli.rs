//! Logins that live on another of the person's computers, as the commands here treat them.
//!
//! Everything is read from the store file: neither the running vault nor its key is needed to
//! know that an id is only a copy.

use credentials_core::shared_copy::SharedCopy;
use credentials_core::store::{shared_copies_read_only, shared_copy_read_only, StoreOpError};

use super::{store_path, CliError, GlobalArgs};
use crate::cli_support::report::reportln;

fn open(global: &GlobalArgs) -> Result<Option<rusqlite::Connection>, CliError> {
    let path = store_path(global);
    if !path.exists() {
        return Ok(None);
    }
    credentials_core::usable::open_store_read_only(&path)
        .map(Some)
        .map_err(|error| CliError::Io(error.to_string()))
}

/// Refuse to save anything under the id of a login that lives on another computer. Every
/// command that saves one calls this before it opens a browser or asks for a code or a key.
pub(super) fn refuse(global: &GlobalArgs, id: &str) -> Result<(), CliError> {
    let copy = match open(global)? {
        Some(db) => shared_copy_read_only(&db, id).map_err(CliError::Store)?,
        None => None,
    };
    match copy {
        Some(copy) => Err(CliError::Store(StoreOpError::CredentialIdIsRemote(Some(
            Box::new(copy),
        )))),
        None => Ok(()),
    }
}

/// The logins that live on other computers, for a list that only informs: a store that can't
/// be read shows none.
pub(super) fn listed(global: &GlobalArgs) -> Vec<SharedCopy> {
    open(global)
        .ok()
        .flatten()
        .and_then(|db| shared_copies_read_only(&db).ok())
        .unwrap_or_default()
}

/// Whether `error` is the refusal of [`refuse`].
pub(super) fn is_refusal(error: &CliError) -> bool {
    matches!(
        error,
        CliError::Store(StoreOpError::CredentialIdIsRemote(_))
    )
}

/// Print one line for each login that ended on the computer it lives on.
pub(super) fn print_ended(global: &GlobalArgs) -> Result<(), CliError> {
    let lines: Vec<_> = listed(global)
        .iter()
        .filter_map(SharedCopy::status_line)
        .collect();
    if !lines.is_empty() {
        reportln!()?;
    }
    for line in lines {
        reportln!("{line}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The running vault puts its code before the text, for programs. A person gets the same
    /// text as from this command itself.
    #[test]
    fn the_running_vaults_refusal_reads_like_this_commands_own() {
        let text = "The login oauth:anthropic lives on Mac Studio.";
        let refused = CliError::route_refused(format!("credential_id_is_remote/permanent: {text}"));
        assert_eq!(refused.to_string(), text);
        let other = CliError::route_refused("credential_id_is_local/permanent: x".into());
        assert_eq!(
            other.to_string(),
            "the running module refused the op: credential_id_is_local/permanent: x"
        );
    }
}
