//! What this computer's accepted fleet secret grants look like on the Secrets page and in a
//! `federation.secret_grant_states` answer: each surviving row with its typed holder, its
//! signed end time and whether it serves here. Nothing here changes record state.

use cingulate_grant::Holder;
use serde_json::{json, Value};

use super::{
    effect,
    secret_preparation::{action_survives, is_checked_use, matches_machine, signs_in},
};
use crate::store::fleet_records::{secrets::SecretPin, FleetRecordTransaction, RecordKey};
use crate::store::secret_coverage::ListedCoverage;

/// The serving state of one of this computer's own accepted grant rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnGrantState {
    /// The row serves a matching call here.
    Live,
    /// The row is accepted but waits: the hour specified in its signed grant has not
    /// started, its secret changed incarnation or destination, the fleet is paused,
    /// or this computer was removed from the person's account.
    Held,
    /// A removal started on this computer and its signed revoke has not come back yet.
    Removed,
}

impl OwnGrantState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Held => "held",
            Self::Removed => "removed",
        }
    }
}

/// One accepted secret grant row that targets this computer and has not ended.
pub(crate) struct OwnSecretGrant {
    /// The secret name the grant was reviewed for.
    pub name: String,
    /// The incarnation of the secret that the grant was reviewed for.
    pub incarnation: String,
    pub key: RecordKey,
    /// The validated holder as `cingulate-grant` serialized it.
    pub holder: Value,
    pub expires_at_ms: Option<u64>,
    pub methods: Option<Vec<String>>,
    pub covers: Option<Value>,
    pub last_use_ms: Option<i64>,
    pub state: OwnGrantState,
    /// Whether it also covers pressing the website's sign-in button.
    pub sign_in: bool,
}

/// This computer's accepted secret grant rows: not replaced, not expired, not cancelled by
/// a signed revoke, and listing exactly `machine`. A row narrowed by a removal started here
/// is still listed, as removed, until its signed revoke returns. Saved-key (credential)
/// rows belong to another page and are left out. Empty outside fleet permission mode.
pub(crate) fn own_secret_grants(
    tx: &FleetRecordTransaction<'_, '_>,
    machine: &str,
    now: u64,
) -> rusqlite::Result<Vec<OwnSecretGrant>> {
    if !tx.permission_mode_is_fleet()? {
        return Ok(Vec::new());
    }
    let fleet = tx.current_fleet()?;
    if fleet.is_empty() {
        return Ok(Vec::new());
    }
    let grants = tx.accepted_grants(&fleet)?;
    let replacements = effect::replacements(&grants);
    // `surviving` still holds rows a local removal narrowed; `serving` does not.
    let surviving = effect::surviving_actions(tx, &fleet, &grants, now)?;
    let mut serving = effect::surviving_actions(tx, &fleet, &grants, now)?;
    effect::subtract_local_removals(tx, &fleet, &mut serving)?;
    let waits = tx.fleet_is_paused(&fleet)? || tx.computer_was_removed()?;
    let mut listed = Vec::new();
    for grant in &grants {
        if !matches_machine(grant, machine) || replacements.contains_key(grant.key.id.as_str()) {
            continue;
        }
        // A clock rollback can pause an accepted hour. Reporting it absent would let a
        // paired computer mistake that pause for confirmation of a pending removal.
        let before_start = grant.before_strict_start(tx, now)?;
        if !before_start && grant.outside_clock_window(now) {
            continue;
        }
        for row in &grant.rows {
            let in_set = |set| action_survives(set, &grant.key.id, row);
            if row.subject["kind"] != "secret" || !is_checked_use(row) || !in_set(&surviving) {
                continue;
            }
            let Some(usage) = tx.listed_secret_use(&grant.key.id, &row.row_key)? else {
                continue;
            };
            let SecretPin::Secret(incarnation) = &usage.pin else {
                continue;
            };
            if row.subject["id"] != usage.binding_name.as_str() {
                continue;
            }
            let mut covered = false;
            let mut covers = None;
            if let Some((current, scope)) = tx.current_secret_scope(&usage.binding_name)? {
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
                covered = view.any();
                covers = view.covers(
                    &scope,
                    usage
                        .methods
                        .as_ref()
                        .map(|methods| json!(methods))
                        .as_ref(),
                );
            }
            let state = if !in_set(&serving) {
                OwnGrantState::Removed
            } else if before_start || waits || !covered {
                OwnGrantState::Held
            } else {
                OwnGrantState::Live
            };
            listed.push(OwnSecretGrant {
                name: usage.binding_name,
                incarnation: incarnation.clone(),
                key: grant.key.clone(),
                holder: row.holder.clone(),
                expires_at_ms: grant.expires_at_ms,
                methods: usage.methods,
                covers,
                last_use_ms: usage.last_use_ms,
                state,
                sign_in: signs_in(row),
            });
        }
    }
    Ok(listed)
}

/// The Secrets page holder: `{kind: "agent", agent_id, workers}` or
/// `{kind: "flow", flow_id, version, install_id}`. The flow's computer and code hash are
/// left out. `None` for a holder a secret grant cannot have.
pub(crate) fn listed_holder(holder: &Value) -> Option<Value> {
    match holder["kind"].as_str()? {
        "agent" => Some(json!({
            "kind": "agent",
            "agent_id": holder["agent_id"].as_str()?,
            "workers": holder["workers"].as_bool()?,
        })),
        "flow" => Some(json!({
            "kind": "flow",
            "flow_id": holder["flow_id"].as_str()?,
            "version": holder["version"].as_u64()?,
            "install_id": holder["install_id"].as_str()?,
        })),
        _ => None,
    }
}

/// [`listed_holder`] for a holder decoded from a signed payload.
pub(crate) fn listed_payload_holder(holder: &Holder) -> Option<Value> {
    listed_holder(&serde_json::to_value(holder).ok()?)
}

/// A record-backed grant's duration: a flow grant lasts for its version, an agent grant
/// with an end time for an hour, and one without for good.
pub(crate) fn record_duration(holder: &Value, expires_at_ms: Option<u64>) -> &'static str {
    match (holder["kind"].as_str(), expires_at_ms) {
        (Some("flow"), _) => "version",
        (_, Some(_)) => "hour",
        (_, None) => "permanent",
    }
}
