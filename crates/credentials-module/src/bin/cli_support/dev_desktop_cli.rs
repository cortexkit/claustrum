//! Switches for confirmed and development desktop approvals.
use crate::{commit_admin, store_path, CliError, GlobalArgs};
use credentials_core::{
    admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2},
    store::EncryptedStore,
};

pub fn setting(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    set(global, args, "dev-desktop-approvals", false)
}

pub fn confirm_setting(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    set(global, args, "desktop-confirm", true)
}

fn set(global: &GlobalArgs, args: &[String], name: &str, confirmed: bool) -> Result<(), CliError> {
    let usage = || CliError::Usage(format!("secret {name} takes on, off or status"));
    let [action] = args else {
        return Err(usage());
    };
    if action == "status" {
        let path = store_path(global);
        let status = if confirmed {
            EncryptedStore::secret_desktop_confirm_status_read_only(&path)
        } else {
            EncryptedStore::secret_dev_desktop_approvals_status_read_only(&path)
        }
        .map_err(|_| CliError::Usage(format!("cannot read {name} setting")))?;
        println!("{name} setting {status}");
        return Ok(());
    }
    let enabled = match action.as_str() {
        "on" => true,
        "off" => false,
        _ => return Err(usage()),
    };
    let op = if confirmed {
        AdminOpBody::SecretDesktopConfirmSet {
            v: ADMIN_OP_SCHEMA_V2,
            enabled,
        }
    } else {
        AdminOpBody::SecretDevDesktopApprovalsSet {
            v: ADMIN_OP_SCHEMA_V2,
            enabled,
        }
    };
    commit_admin(global, op)?;
    println!("{name} setting {action}");
    Ok(())
}
