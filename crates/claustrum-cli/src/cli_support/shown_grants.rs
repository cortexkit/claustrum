use crate::{admin_client, resolver_config, CliError, GlobalArgs};
use credentials_core::admin_ops::{AdminOpBody, SecretRevokeGrantRequest, ADMIN_OP_SCHEMA_V2};
use credentials_core::federation::MEMBER_ID_PREFIX;
use credentials_core::store::ShownRevokeRequest;
use std::collections::BTreeMap;

const PREFIX: &str = "shown:";
pub(super) const INCOMPLETE: &str = "Some revocations may still be waiting for another computer.";

pub(super) fn computer_with_name(
    computer: &str,
    names: &BTreeMap<String, String>,
    escape: bool,
) -> String {
    match names.get(computer) {
        Some(name) if escape => format!("{computer} ({})", name.escape_debug()),
        Some(name) => format!("{computer} ({name})"),
        None => computer.to_owned(),
    }
}

pub(super) fn computer_label<'a>(
    computer: &'a str,
    names: &'a BTreeMap<String, String>,
) -> &'a str {
    names.get(computer).map_or(computer, String::as_str)
}

pub(super) fn waiting_label(computer: &str, since_ms: i64) -> String {
    let since = chrono::DateTime::from_timestamp_millis(since_ms).map_or_else(
        || format!("{since_ms} ms since epoch"),
        |date| date.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    );
    format!("Revoking… waiting for {computer} (since {since})")
}

pub(super) fn reference(computer: &str, grant_id: &str, record_digest: &str) -> Option<String> {
    let fingerprint = computer.strip_prefix(MEMBER_ID_PREFIX)?;
    let request = ShownRevokeRequest {
        computer: computer.to_owned(),
        grant_id: grant_id.to_owned(),
        record_digest: record_digest.to_owned(),
    };
    request
        .is_valid()
        .then(|| format!("{PREFIX}{fingerprint}:{grant_id}:{record_digest}"))
}

pub(super) fn revoke(global: &GlobalArgs, shown: ShownRevokeRequest) -> Result<(), CliError> {
    use admin_client::RouteCommit;

    let needs_vault = || {
        CliError::NothingRevoked(
            "A running vault is required for a shown grant. Removal did not start.".into(),
        )
    };
    let connection = global.subc_conn.as_deref().ok_or_else(needs_vault)?;
    // The offline writer cannot collect fresh status or pairing evidence.
    let computer = shown.computer.clone();
    let outcome = admin_client::commit(
        &global.data_dir,
        &resolver_config(global),
        &global.custody,
        connection,
        &AdminOpBody::SecretRevokeGrant {
            v: ADMIN_OP_SCHEMA_V2,
            request: SecretRevokeGrantRequest::Shown { shown },
        },
        None,
    );
    match outcome {
        RouteCommit::Committed(body) => match body["outcome"].as_str() {
            Some("revoked") => {
                let names = super::secret_cli::computer_names(&crate::store_path(global))
                    .unwrap_or_default();
                let label = names.get(&computer).map_or("the other computer", String::as_str).escape_debug();
                println!("Revocation has started. Access may still work on {label}.");
                Ok(())
            }
            Some("not_found") => Err(CliError::NothingRevoked(
                "Removal did not start: the shown grant was not found or is no longer revocable. Check the list again.".into(),
            )),
            _ => Err(CliError::RouteIndeterminate(
                "The vault did not report the outcome. Removal may have started; check the list or audit before retrying.".into(),
            )),
        },
        RouteCommit::Refused(message) if message == "callosum_unavailable/transient" => {
            Err(CliError::NothingRevoked(
                "Removal did not start: could not check the shown grant (callosum_unavailable/transient).".into(),
            ))
        }
        RouteCommit::Refused(message) => Err(CliError::route_refused(message.escape_debug().to_string())),
        RouteCommit::Indeterminate(_) => Err(CliError::RouteIndeterminate(
            "The vault did not return a readable reply. Revocation may have started. Check `ck auth secret grants` before retrying.".into(),
        )),
        RouteCommit::NoLiveModule(_) => Err(needs_vault()),
        RouteCommit::VaultRestarting(message) => Err(CliError::VaultRestarting(message.escape_debug().to_string())),
        RouteCommit::VaultClosed(message) => Err(CliError::VaultClosed(message.escape_debug().to_string())),
        RouteCommit::LocalFailure(message) => Err(CliError::LocalFailure(message.escape_debug().to_string())),
    }
}

pub(super) fn parse_reference(input: &str) -> Result<Option<ShownRevokeRequest>, CliError> {
    let Some(value) = input.strip_prefix(PREFIX) else {
        return Ok(None);
    };
    let invalid = || {
        CliError::Usage(
            "Invalid shown grant reference. Copy the full shown: reference from the list.".into(),
        )
    };
    let (fingerprint, rest) = value.split_once(':').ok_or_else(invalid)?;
    let (grant_id, record_digest) = rest.split_once(':').ok_or_else(invalid)?;
    let request = ShownRevokeRequest {
        computer: format!("{MEMBER_ID_PREFIX}{fingerprint}"),
        grant_id: grant_id.to_owned(),
        record_digest: record_digest.to_owned(),
    };
    if request.is_valid() {
        Ok(Some(request))
    } else {
        Err(invalid())
    }
}
