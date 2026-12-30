//! `permissions.list` rows for this computer's accepted fleet secret grants, once this vault
//! has switched to fleet permissions. Each row is shaped like a bot fleet-grant row (`id`
//! `fleet:<row_key>` and the `fleet` member) but keeps today's secret scope and scope label.
//! Every field is decoded from the stored grant and its stored row, never from the row key.

use std::collections::{BTreeMap, BTreeSet};

use cortexkit_fleet_records::Computers;
use serde_json::{json, Value};

use super::{
    fleet_permission_id, secret_delivery::signed_sign_in, secret_preparation::signs_in,
    secret_release::signed_scope, secret_removal::live_own_grants,
};
use crate::agent_secret::{
    refused_address_label, shown_address, sign_in_label, SecretRule, SecretScope,
};
use crate::store::fleet_records::{AcceptedGrant, FleetRecordTransaction, GrantRow};
use crate::store::secret_coverage::ListedCoverage;
use cingulate_grant::{Row, SecretDestination, SecretKind, SubjectKind};

/// One row per row key among this computer's live fleet secret grants, sorted by id.
/// Inert copies of grants for other computers are not accepted grants and never appear.
/// Before the switch this lists nothing, so a forwarded vault's reply is unchanged.
///
/// When several live grants carry the same row key (for example a one-hour and a
/// permanent permission for the same agent and secret), the latest accepted grant is
/// primary and the greatest grant id breaks ties, as for bot rows. Removing the row
/// removes every one of them. If one of them also covers pressing a website's sign-in button,
/// the row says so, because a use is then served from that one.
///
/// `agent_id` keeps agent-held rows whose head is that agent and drops flow rows, which
/// belong to an installed flow version rather than to an agent.
pub(crate) fn fleet_secret_permission_rows(
    tx: &FleetRecordTransaction<'_, '_>,
    agent_id: Option<&str>,
    now: u64,
) -> rusqlite::Result<Vec<Value>> {
    let fleet = tx.current_fleet()?;
    if fleet.is_empty() || !tx.permission_mode_is_fleet()? {
        return Ok(Vec::new());
    }
    let live = live_own_grants(tx, &fleet, now)?;
    let mut primaries = BTreeMap::<&str, (&AcceptedGrant, &GrantRow)>::new();
    let mut signing_in = BTreeSet::<&str>::new();
    for (grant, row_keys) in &live {
        if grant.before_strict_start(tx, now)? {
            continue;
        }
        for row in grant
            .rows
            .iter()
            .filter(|row| row_keys.contains(&row.row_key))
        {
            if signs_in(row) {
                signing_in.insert(&row.row_key);
            }
            let primary = primaries
                .entry(row.row_key.as_str())
                .or_insert((grant, row));
            if (grant.accepted_at_ms, &grant.key.id) > (primary.0.accepted_at_ms, &primary.0.key.id)
            {
                *primary = (grant, row);
            }
        }
    }
    let mut rows = Vec::new();
    for (grant, row) in primaries.into_values() {
        let sign_in = signing_in.contains(row.row_key.as_str());
        if let Some(rendered) = render(tx, grant, row, sign_in, agent_id)? {
            rows.push(rendered);
        }
    }
    Ok(rows)
}

fn text<'a>(value: &'a Value, key: &str) -> rusqlite::Result<&'a str> {
    value[key].as_str().ok_or(rusqlite::Error::InvalidQuery)
}

/// The listed holder and, for an agent-held row, the head's agent id; a flow row has none.
fn holder(stored: &Value) -> rusqlite::Result<(Value, Option<&str>)> {
    match text(stored, "kind")? {
        "agent" => {
            let agent_id = text(stored, "agent_id")?;
            // Every accepted secret row names its coverage: false is the head alone, true
            // also covers the head's workers.
            let workers = stored["workers"]
                .as_bool()
                .ok_or(rusqlite::Error::InvalidQuery)?;
            Ok((
                json!({"kind": "agent", "agent_id": agent_id, "workers": workers}),
                Some(agent_id),
            ))
        }
        "flow" => {
            let version = stored["version"]
                .as_u64()
                .ok_or(rusqlite::Error::InvalidQuery)?;
            Ok((
                json!({
                    "kind": "flow",
                    "flow_id": text(stored, "flow_id")?,
                    "flow_version": version,
                    "flow_install_id": text(stored, "install_id")?,
                }),
                None,
            ))
        }
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

fn destination(row: &GrantRow) -> rusqlite::Result<SecretDestination> {
    let stored = &row.subject["destination"];
    let kind = match text(stored, "kind")? {
        "agent_api_key" => SecretKind::AgentApiKey,
        "site_login" => SecretKind::SiteLogin,
        "local_program" => SecretKind::LocalProgram,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(SecretDestination {
        kind,
        r#use: stored["use"].clone(),
        machine_id: stored["machine_id"].as_str().map(str::to_owned),
    })
}

/// Today's secret-row scope label for a secret's signed destination.
pub(crate) fn secret_scope_label(name: &str, scope: &SecretScope) -> Option<String> {
    Some(match scope {
        SecretScope::ApiKey {
            host, path_prefix, ..
        } => format!(
            "use {name} on {}",
            shown_address(host, None, path_prefix.as_deref())
        ),
        SecretScope::ApiKeyRules { rules, .. } => {
            let targets = rules
                .iter()
                .map(SecretRule::shown)
                .collect::<Vec<_>>()
                .join(", ");
            format!("use {name} on {targets}")
        }
        SecretScope::SiteLogin { origin } => format!("fill {name} on {origin}"),
        SecretScope::SiteLoginOrigins { origins } => {
            format!("fill {name} on {}", origins.join(", "))
        }
        SecretScope::ProgramsOnly | SecretScope::LocalProgram { .. } => return None,
    })
}

fn secret_destination_label(
    name: &str,
    destination: &SecretDestination,
    sign_in: bool,
) -> Option<String> {
    match signed_scope(destination) {
        Some(scope) if sign_in && scope.is_site_login() => Some(sign_in_label(name, scope.sites())),
        Some(scope) => secret_scope_label(name, &scope),
        // The permission stays listed, so the person can still remove it.
        None if destination.kind == SecretKind::AgentApiKey
            && SecretScope::use_names_refused_address("agent_api_key", &destination.r#use) =>
        {
            Some(refused_address_label(name))
        }
        None => None,
    }
}

fn credential_destination_label(
    name: &str,
    destination: &SecretDestination,
) -> rusqlite::Result<String> {
    let target = &destination.r#use;
    Ok(format!(
        "use {name} on {}{}",
        text(target, "host")?,
        target["path_prefix"].as_str().unwrap_or("")
    ))
}

/// A checked or shown remote record is not in this computer's permissions list. Use
/// the same holder and destination wording, but never include the computer or signer.
pub(super) fn remote_removal_row(
    id: &str,
    row: &Row,
    issued_at_ms: u64,
    expires_at_ms: Option<i64>,
) -> Option<Value> {
    let subject = row.subject();
    let destination = subject.destination.as_ref();
    let scope = destination.map(|destination| match destination.kind {
        SecretKind::AgentApiKey => "api_key",
        SecretKind::SiteLogin => "site_login",
        SecretKind::LocalProgram => "local_program",
    });
    let sign_in = signed_sign_in(row);
    let (name, label) = match subject.kind {
        SubjectKind::Secret => {
            let name = subject.id.as_str();
            let label = destination
                .and_then(|destination| secret_destination_label(name, destination, sign_in))
                .unwrap_or_else(|| match (scope, sign_in) {
                    (Some("site_login"), true) => format!("sign in with {name}"),
                    (Some("site_login"), false) => format!("fill {name}"),
                    _ => format!("use {name}"),
                });
            (name, label)
        }
        SubjectKind::Credential => {
            let name = subject.id.strip_prefix("credential:")?;
            (
                name,
                destination
                    .and_then(|destination| credential_destination_label(name, destination).ok())
                    .unwrap_or_else(|| format!("use {name}")),
            )
        }
        _ => return None,
    };
    let stored_holder = serde_json::to_value(row.holder()).ok()?;
    let (holder, agent_id) = holder(&stored_holder).ok()?;
    let mut listed = json!({
        "module":"claustrum", "id":id, "holder":holder, "subject_label":name,
        "scope_label":format!("{label} on another computer"), "granted_at_ms":issued_at_ms,
    });
    if let Some(scope) = scope {
        listed["scope"] = json!(scope);
    }
    if let Some(agent_id) = agent_id {
        listed["agent_id"] = json!(agent_id);
    }
    if let Some(end) = expires_at_ms {
        listed["expires_at_ms"] = json!(end);
    }
    if let Some(methods) = row.methods() {
        listed["methods"] = json!(methods);
    }
    Some(listed)
}

fn render(
    tx: &FleetRecordTransaction<'_, '_>,
    grant: &AcceptedGrant,
    row: &GrantRow,
    sign_in: bool,
    filter: Option<&str>,
) -> rusqlite::Result<Option<Value>> {
    let destination = destination(row)?;
    // A local-program destination is never listed here. No such fleet grant can be
    // accepted: preparation refuses a local-program scope, delivery finalizes a record
    // signing one as `not_prepared`, and a local-program card offers only the local `once`
    // and `session` choices, which are listed as local secret grants instead.
    if destination.kind == SecretKind::LocalProgram {
        return Ok(None);
    }
    let (holder, agent_id) = holder(&row.holder)?;
    match (filter, agent_id) {
        (Some(wanted), Some(head)) if wanted != head => return Ok(None),
        (Some(_), None) => return Ok(None),
        _ => {}
    }
    let api_key = destination.kind == SecretKind::AgentApiKey;
    let subject_id = text(&row.subject, "id")?;
    let mut covers = None;
    let (subject_label, scope_label) = match text(&row.subject, "kind")? {
        "secret" => {
            let mut effective = None;
            if let Some(usage) = tx.listed_secret_use(&grant.key.id, &row.row_key)? {
                if let crate::store::fleet_records::secrets::SecretPin::Secret(incarnation) =
                    &usage.pin
                {
                    if let Some((current, scope)) = tx.current_secret_scope(subject_id)? {
                        let view = if current == *incarnation && !usage.destination_changed {
                            tx.listed_secret_coverage(
                                incarnation,
                                &scope,
                                &usage.destination,
                                usage.covered.as_deref(),
                            )?
                        } else {
                            ListedCoverage::default()
                        };
                        covers = view.covers(
                            &scope,
                            usage
                                .methods
                                .as_ref()
                                .map(|methods| json!(methods))
                                .as_ref(),
                        );
                        effective = view.scope();
                    }
                }
            }
            let label = match effective {
                Some(scope) if sign_in && scope.is_site_login() => {
                    sign_in_label(subject_id, scope.sites())
                }
                Some(scope) => {
                    secret_scope_label(subject_id, &scope).ok_or(rusqlite::Error::InvalidQuery)?
                }
                None => secret_destination_label(subject_id, &destination, sign_in)
                    .ok_or(rusqlite::Error::InvalidQuery)?,
            };
            (subject_id, label)
        }
        // An automation's saved key: the subject names the key id, and the destination is
        // the reviewed API host and path.
        "credential" if api_key => {
            let key_id = subject_id
                .strip_prefix("credential:")
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let label = credential_destination_label(key_id, &destination)?;
            (key_id, label)
        }
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let Computers::Listed(computers) = &grant.computers else {
        return Err(rusqlite::Error::InvalidQuery);
    };
    let mut computers = computers.clone();
    computers.sort_unstable();
    let mut listed = json!({
        "module": "claustrum",
        "id": fleet_permission_id(&row.row_key),
        "holder": holder,
        "subject_label": subject_label,
        "scope": if api_key { "api_key" } else { "site_login" },
        "scope_label": scope_label,
        "granted_at_ms": grant.accepted_at_ms,
        "fleet": {
            "grant_id": grant.key.id,
            "record_digest": grant.key.digest,
            "row_key": row.row_key,
            "computers": computers,
        },
    });
    if let Some(agent_id) = agent_id {
        listed["agent_id"] = json!(agent_id);
    }
    if let Some(expires_at_ms) = grant.expires_at_ms {
        listed["expires_at_ms"] = json!(expires_at_ms);
    }
    if let Some(covers) = covers {
        listed["covers"] = covers;
    }
    // As on today's flow rows, `methods` limits how a flow may use an API key; agent rows
    // and site logins sign no method list.
    if api_key && agent_id.is_none() {
        if let Some(methods) = tx.accepted_secret_methods(&grant.key.id, &row.row_key)? {
            listed["methods"] = json!(methods);
        }
    }
    Ok(Some(listed))
}
