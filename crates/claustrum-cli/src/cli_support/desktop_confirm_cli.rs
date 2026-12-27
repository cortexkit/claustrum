//! `ck auth secret desktop-confirm`, the switch for approvals confirmed on this computer.
use super::report::reportln;
use crate::{commit_admin, store_path, CliError, GlobalArgs};
use credentials_core::{
    admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2},
    store::EncryptedStore,
};

pub fn setting(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let usage = || CliError::Usage("secret desktop-confirm takes on, off or status".into());
    let [action] = args else {
        return Err(usage());
    };
    if action == "status" {
        let status = EncryptedStore::secret_desktop_confirm_status_read_only(&store_path(global))
            .map_err(|_| CliError::Usage("cannot read desktop-confirm setting".into()))?;
        reportln!("desktop-confirm setting {status}")?;
        return Ok(());
    }
    let enabled = match action.as_str() {
        "on" => true,
        "off" => false,
        _ => return Err(usage()),
    };
    commit_admin(
        global,
        AdminOpBody::SecretDesktopConfirmSet {
            v: ADMIN_OP_SCHEMA_V2,
            enabled,
        },
    )?;
    println!("desktop-confirm setting {action}");
    Ok(())
}
