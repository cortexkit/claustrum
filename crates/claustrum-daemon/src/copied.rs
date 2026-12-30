//! Offline commands for a copied computer. Checking whether the vault opens may
//! ask for Keychain access on macOS; preparing a separate vault never opens a key.

use credentials_core::{contract::MODULE_ID, resolver};
use serde_json::{json, Value};
use std::{env, ffi::OsString, io::Write, path::PathBuf, process::ExitCode};

#[path = "copied_separate.rs"]
mod separate;

pub(super) fn run(args: &[OsString]) -> ExitCode {
    let separate = match args {
        [check, json] if check == "--check" && json == "--json" => None,
        [separate, folder, record, file, machine_id, id, json]
            if separate == "--separate"
                && record == "--record"
                && machine_id == "--machine-id"
                && json == "--json" =>
        {
            Some((folder, file, id))
        }
        _ => return ExitCode::from(2),
    };
    if subc_os::protect_current_thread().is_err() || credentials_core::harden_process().is_err() {
        return ExitCode::FAILURE;
    }
    if let Some((folder, file, id)) = separate {
        return separate::run(folder, file, id);
    }
    let home = effective_data_home();
    if !home.is_absolute() {
        return ExitCode::FAILURE;
    }
    let dir = home.join("cortexkit").join(MODULE_ID);
    let Ok(result) = resolver::Custody::read(&dir, &home).check_copied_vault() else {
        // A missing or unreadable store is not evidence that the vault just needs a key.
        return ExitCode::FAILURE;
    };
    let answer = report(result);
    let mut output = std::io::stdout().lock();
    match writeln!(output, "{answer}").and_then(|()| output.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

pub(super) fn effective_data_home() -> PathBuf {
    crate::data_home::resolve_data_home_from(
        env::var_os("XDG_DATA_HOME"),
        env::var_os("LOCALAPPDATA"),
        env::var_os("USERPROFILE"),
        env::var_os("HOME"),
    )
}

/// Recovery options on the wire are independent of how the vault stores its key.
#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryOption {
    RecoveryKey,
    Password,
}

fn report(result: resolver::CopiedVault) -> Value {
    match result {
        resolver::CopiedVault::Opens => json!({"opens": true}),
        resolver::CopiedVault::Closed {
            state,
            recovery_key,
        } => {
            let mut ways = Vec::new();
            if recovery_key {
                ways.push(RecoveryOption::RecoveryKey);
            }
            if state == resolver::ClosedState::PasswordNeeded {
                ways.push(RecoveryOption::Password);
            }
            json!({"opens": false, "reason": state.code(), "ways": ways})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use resolver::{ClosedState::*, CopiedVault};

    #[test]
    fn a_password_is_offered_only_when_the_vault_can_try_one() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/copied-check-v1/cases.json"
        ))
        .unwrap();
        for (state, recovery_key, name) in [
            (KeyMissing, false, "key_missing"),
            (KeyMissing, true, "key_missing_with_recovery"),
            (KeyStoreUnavailable, false, "key_store_unavailable"),
            (
                KeyStoreUnavailable,
                true,
                "key_store_unavailable_with_recovery",
            ),
            (PasswordNeeded, false, "password_needed"),
            (PasswordNeeded, true, "password_needed_with_recovery"),
        ] {
            let case = cases.iter().find(|case| case["name"] == name).unwrap();
            let answer = report(CopiedVault::Closed {
                state,
                recovery_key,
            });
            assert_eq!(case["stdout"], format!("{answer}\n"), "{name}");
        }
    }
}
