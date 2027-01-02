//! `secret.list` once this vault uses fleet permissions. The reply keeps every member the
//! forwarded reply has (with `grants` and `flow_grants` always empty, since the switch
//! retires those rows) and adds `mode`, `catch_up`, each secret's `fleet_grants`,
//! `ssh_keys[].fleet_grants` and `other_computers`. It never carries a secret value, a key
//! payload or a digest of either; `record_digest` is the hash of a signed record, which
//! holds no secret value.

use std::collections::{BTreeMap, BTreeSet};

use cingulate_grant::SubjectKind;
use serde_json::{json, Value};

use super::{listing_local_use, rusqlite_err, EncryptedStore};
use crate::fleet_record_guard::{
    list_inert_secret_copies, listed_holder, listed_payload_holder, own_secret_grants,
    record_duration, signed_scope, InertSecretCopy, OwnGrantState, OwnSecretGrant,
};
use crate::store::fleet_records::{
    secrets::{grant_sign_in_column, secret_scope},
    CopyKey, FleetRecordTransaction, GrantStateReport, GrantStateReports, RecordKey,
    ReportedGrantState, SecretCatchUpStatus, ShownGroup, ShownStatus,
};
use crate::store::secret_coverage;
use crate::store::OtherComputerSecret;

/// What the fleet-mode Secrets page needs from the daemon. The default (neither) lists no
/// record-backed grant as this computer's own and every copy as `unconfirmed`.
#[derive(Clone, Copy, Default)]
pub struct FleetPageInputs<'a> {
    /// This computer's machine id, which decides which accepted grants serve here.
    pub machine: Option<&'a str>,
    /// The targets' latest grant-state reports for the copies this vault keeps.
    pub reports: Option<&'a GrantStateReports>,
    /// Machine id to pairing fingerprint of the computers paired now.
    pub paired: Option<&'a BTreeMap<String, String>>,
    /// Verified grant ends relayed by Connected Devices for this page only.
    pub relayed_ends: Option<&'a BTreeSet<CopyKey>>,
    /// The complete candidate groups whose status batches passed validation for this page.
    pub shown_groups: &'a [ShownGroup],
    /// Fresh outcomes for those exact groups, never cached or read as permission state.
    pub shown_statuses: Option<&'a BTreeMap<RecordKey, ShownStatus>>,
}

/// A listed grant with the key it sorts by: grant id, then record digest (empty for a
/// local grant, which has none).
type Sorted = ((String, String), Value);

pub(super) fn fleet_list(
    store: &EncryptedStore,
    tx: &rusqlite::Transaction<'_>,
    page: FleetPageInputs<'_>,
    now: i64,
    mut secrets: Vec<Value>,
    hide_expired_local: bool,
) -> rusqlite::Result<Value> {
    let records = FleetRecordTransaction::for_read(tx, store);
    // Before the catch-up completes this vault may not yet hold every grant that serves
    // here or elsewhere, so it lists none rather than a partial set.
    let complete = records.secret_catch_up_status()? == SecretCatchUpStatus::Complete;
    let removed = records.computer_was_removed()?;
    let own = match (complete, page.machine) {
        (true, Some(machine)) => {
            own_secret_grants(&records, machine, u64::try_from(now).unwrap_or_default())?
        }
        _ => Vec::new(),
    };
    let sign_in = grant_sign_in_column(tx)?;
    let mut local = tx.prepare(&format!(
        "SELECT grant_id, duration, expires_at_ms, last_use_ms, agent_id, local_use, {sign_in},
                settlement_destination, covered
         FROM secret_grants WHERE secret_name = ?1 AND incarnation = ?2
           AND asking_member_id = '' AND duration IN ('once', 'session')
           AND (NOT ?4 OR expires_at_ms > ?3)"
    ))?;
    for secret in &mut secrets {
        let name = secret["name"].as_str().expect("secret name").to_owned();
        let incarnation = secret["incarnation"]
            .as_str()
            .expect("secret incarnation")
            .to_owned();
        let mut listed: Vec<Sorted> = Vec::new();
        let (mut permissions, mut automations) = (0, 0);
        if complete {
            // A removed grant is listed until its signed revoke comes back. If the secret it
            // was for is gone, it says nothing about a new secret of the same name.
            let own = own.iter().filter(|grant| {
                grant.name == name
                    && (grant.state != OwnGrantState::Removed || grant.incarnation == incarnation)
            });
            for grant in own {
                if grant.state == OwnGrantState::Live && grant.incarnation == incarnation {
                    match grant.holder["kind"].as_str() {
                        Some("agent") => permissions += 1,
                        Some("flow") => automations += 1,
                        _ => {}
                    }
                }
                listed.extend(own_grant(grant));
            }
            let live = records.current_secret_scope(&name)?.map(|(_, scope)| scope);
            let rows = local.query_map(
                rusqlite::params![name, incarnation, now, hide_expired_local],
                |r| {
                    let mut grant = local_grant(r, removed)?;
                    if let Some(live) = &live {
                        let destination: Option<String> = r.get(7)?;
                        let covered = secret_coverage::covered_column(r, 8)?;
                        let view = secret_coverage::listed_local(
                            tx,
                            &incarnation,
                            live,
                            destination.as_deref(),
                            covered.as_deref(),
                        )?;
                        if let Some(covers) = view.covers(live, None) {
                            grant.1["covers"] = covers;
                        }
                        permissions +=
                            usize::from(view.any() && !removed && r.get::<_, i64>(2)? > now);
                    }
                    Ok(grant)
                },
            )?;
            for row in rows {
                listed.push(row?);
            }
        }
        secret["grants"] = json!([]);
        secret["flow_grants"] = json!([]);
        secret["fleet_grants"] = sorted(listed);
        secret["edit_keeps"] = json!({"permissions": permissions, "automations": automations});
    }
    let other = if complete {
        let fleet = records.current_fleet()?;
        if fleet.is_empty() {
            Vec::new()
        } else {
            let copies = list_inert_secret_copies(&records, &fleet)?;
            other_computers(tx, &copies, &secrets, page, now)?
        }
    } else {
        Vec::new()
    };
    let mut reply = json!({
        "mode": "fleet",
        "catch_up": {"complete": complete},
        "secrets": secrets,
    });
    if !complete {
        return Ok(reply);
    }
    let ssh_keys = ssh_keys(tx, removed, now, hide_expired_local)?;
    if !ssh_keys.is_empty() {
        reply["ssh_keys"] = json!(ssh_keys);
    }
    if !other.is_empty() {
        reply["other_computers"] = json!(other);
    }
    Ok(reply)
}

/// The `programs_elsewhere` entries: the secrets for local programs that belong to other
/// computers, by computer and then by name. This vault holds these copies itself, so their
/// `sync` is what a change of them here has to name, whatever that computer reported.
/// Local program approvals stay on their own computer. A signed permission of the same
/// name in `other_computers` does not belong to this password.
pub(super) fn programs_elsewhere(
    secrets: Vec<OtherComputerSecret>,
    page: FleetPageInputs<'_>,
) -> Vec<Value> {
    let mut computers = BTreeMap::<String, BTreeMap<String, Value>>::new();
    for secret in secrets {
        let computer = crate::store::local_programs::listed_computer_id(
            &secret.machine,
            &secret.computer,
            page.paired,
        );
        let mut entry = json!({
            "name": secret.name,
            "kind": secret.scope.kind(),
            "sync": secret.sync,
        });
        if let Value::Object(fields) = secret.scope.use_fields() {
            for (key, field) in fields {
                entry[key] = field;
            }
        }
        if let Some(conflict) = secret.sync_conflict {
            entry["sync_conflict"] = json!(conflict);
        }
        computers
            .entry(computer)
            .or_default()
            .insert(secret.name, entry);
    }
    computers
        .into_iter()
        .map(|(computer, secrets)| {
            json!({"computer": computer, "secrets": secrets.into_values().collect::<Vec<_>>()})
        })
        .collect()
}

fn sorted(mut listed: Vec<Sorted>) -> Value {
    listed.sort_by(|a, b| a.0.cmp(&b.0));
    Value::Array(listed.into_iter().map(|(_, grant)| grant).collect())
}

/// One of this computer's own record-backed grants. A holder the page cannot show (no
/// secret grant has one) leaves the row out rather than failing the whole page.
fn own_grant(grant: &OwnSecretGrant) -> Option<Sorted> {
    let holder = listed_holder(&grant.holder)?;
    let mut value = json!({
        "grant_id": grant.key.id,
        "holder": holder,
        "duration": record_duration(&holder, grant.expires_at_ms),
        "record_digest": grant.key.digest,
        "state": grant.state.as_str(),
    });
    if let Some(expires_at_ms) = grant.expires_at_ms {
        value["expires_at_ms"] = json!(expires_at_ms);
    }
    if let Some(methods) = &grant.methods {
        value["methods"] = json!(methods);
    }
    if let Some(covers) = &grant.covers {
        value["covers"] = covers.clone();
    }
    if let Some(last_use_ms) = grant.last_use_ms {
        value["last_use_ms"] = json!(last_use_ms);
    }
    if grant.sign_in {
        value["sign_in"] = json!(true);
    }
    Some(((grant.key.id.clone(), grant.key.digest.clone()), value))
}

/// A local `once` or `session` grant serves only here and pauses when this computer
/// leaves the account. It covers only the asking agent, never its workers.
/// `agent_id` stays present (null) when the grant names no agent, as in the
/// forwarded listing. Column 6 is whether it also covers signing in to a website.
fn local_grant(r: &rusqlite::Row<'_>, removed: bool) -> rusqlite::Result<Sorted> {
    let id: String = r.get(0)?;
    let mut value = json!({
        "grant_id": id,
        "holder": {"kind": "agent", "agent_id": r.get::<_, Option<String>>(4)?, "workers": false},
        "duration": r.get::<_, String>(1)?,
        "expires_at_ms": r.get::<_, i64>(2)?,
        "state": if removed { "held" } else { "live" },
    });
    if let Some(last) = r.get::<_, Option<i64>>(3)? {
        value["last_use_ms"] = json!(last);
    }
    if let Some(raw) = r.get::<_, Option<String>>(5)? {
        value["local_use"] = listing_local_use(&raw)?;
    }
    if r.get(6)? {
        value["sign_in"] = json!(true);
    }
    Ok(((id, String::new()), value))
}

/// SSH keys with the local `once` or `session` signing grants settled here, by key.
fn ssh_keys(
    tx: &rusqlite::Transaction<'_>,
    removed: bool,
    now: i64,
    hide_expired_local: bool,
) -> rusqlite::Result<Vec<Value>> {
    let mut stmt = tx.prepare(
        "SELECT grant_id, duration, expires_at_ms, last_use_ms, agent_id, local_use, 0 + 0,
                secret_name, incarnation
         FROM secret_grants WHERE secret_name GLOB 'signing:*' AND local_use IS NOT NULL
           AND asking_member_id = '' AND duration IN ('once', 'session')
           AND (NOT ?2 OR expires_at_ms > ?1)
         ORDER BY secret_name, grant_id",
    )?;
    let rows = stmt.query_map(rusqlite::params![now, hide_expired_local], |r| {
        let raw: String = r.get(5)?;
        let local: Value =
            serde_json::from_str(&raw).map_err(|_| rusqlite_err("invalid stored local use"))?;
        let fingerprint = local["key"]["fingerprint"]
            .as_str()
            .ok_or_else(|| rusqlite_err("missing SSH grant fingerprint"))?
            .to_owned();
        Ok((
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?,
            fingerprint,
            local_grant(r, removed)?.1,
        ))
    })?;
    let mut keys: Vec<Value> = Vec::new();
    for row in rows {
        let (id, incarnation, fingerprint, grant) = row?;
        if keys.last().is_none_or(|key| key["credential_id"] != id) {
            keys.push(json!({
                "credential_id": id, "incarnation": incarnation, "fingerprint": fingerprint,
                "grants": [], "fleet_grants": [],
            }));
        }
        keys.last_mut().expect("SSH key group")["fleet_grants"]
            .as_array_mut()
            .expect("fleet grants array")
            .push(grant);
    }
    Ok(keys)
}

/// The copies this vault keeps of grants that serve on other computers, by computer and
/// then by secret name. A copy's state is what its target last reported, and without a fresh
/// report it is `unconfirmed`, never `live`. A removed grant is `removed` only once its
/// target reports that it no longer holds it. A direct absence does not age. A relayed end
/// counts for this page only and never supplies the name's `sync` or `local` metadata.
/// Until then it carries `removing: true` beside its state: the target may still serve it.
/// Expired copies and saved-key (credential) rows are left out. So is a copy whose computer
/// answered that it doesn't have it, if the same holder has a live one for the name there:
/// that computer refused it, or the live one replaced it, and two lines would look like two
/// permissions. Without a live one it stays, because it may still be on its way.
fn other_computers(
    conn: &rusqlite::Connection,
    copies: &[InertSecretCopy],
    secrets: &[Value],
    page: FleetPageInputs<'_>,
    now: i64,
) -> rusqlite::Result<Vec<Value>> {
    #[derive(Default)]
    struct Entry<'a> {
        /// With each grant, whether its computer doesn't have it.
        grants: Vec<(Sorted, bool)>,
        latest: Option<&'a GrantStateReport>,
    }
    let mut computers = BTreeMap::<String, BTreeMap<String, Entry<'_>>>::new();
    for copy in copies {
        if copy.expires_at_ms.is_some_and(|end| end <= now) {
            continue;
        }
        let key = CopyKey {
            computer: copy.target_computer_id.clone(),
            key: copy.key.clone(),
        };
        let last = page.reports.and_then(|reports| reports.get(&key));
        let report = last.filter(|report| report.fresh_at(now));
        let gone = last.is_some_and(|report| report.state == ReportedGrantState::Absent)
            || (copy.removed
                && report.is_none()
                && page.relayed_ends.is_some_and(|ends| ends.contains(&key)));
        // A record names its computer by machine id, but `fed-computer:` ids are pairing
        // fingerprints. A computer that isn't paired here has none, and its machine id
        // then matches no computer that a reader knows.
        let member = format!(
            "{}{}",
            crate::federation::MEMBER_ID_PREFIX,
            page.paired
                .and_then(|paired| paired.get(&copy.target_computer_id))
                .unwrap_or(&copy.target_computer_id)
        );
        for row in &copy.rows {
            if row.subject_kind != SubjectKind::Secret {
                continue;
            }
            let Some(holder) = listed_payload_holder(&row.holder) else {
                continue;
            };
            let expires = copy.expires_at_ms.and_then(|end| u64::try_from(end).ok());
            let state = if row.removed && gone {
                "removed"
            } else {
                match report.map(|report| report.state) {
                    Some(ReportedGrantState::Live) => "live",
                    Some(ReportedGrantState::Held) => "held",
                    Some(ReportedGrantState::Absent) | None => "unconfirmed",
                }
            };
            let mut value = json!({
                "grant_id": copy.key.id,
                "holder": holder,
                "duration": record_duration(&holder, expires),
                "record_digest": copy.key.digest,
                "state": state,
            });
            if row.removed && !gone {
                value["removing"] = json!(true);
            }
            if let Some(expires_at_ms) = copy.expires_at_ms {
                value["expires_at_ms"] = json!(expires_at_ms);
            }
            if let Some(methods) = &row.methods {
                value["methods"] = json!(methods);
            }
            let signed = row
                .destination
                .as_ref()
                .filter(|dest| dest.machine_id.is_none())
                .and_then(signed_scope);
            if let (Some(signed), Some(remote_sync)) =
                (signed, report.and_then(|report| report.sync.as_ref()))
            {
                let matching_item = secrets.iter().any(|secret| {
                    secret["name"] == row.subject_id
                        && same_served_item(&secret["sync"], remote_sync)
                });
                if matching_item {
                    if let Some((incarnation, live)) = secret_scope(conn, &row.subject_id)? {
                        if let Some(covers) = secret_coverage::listed_remote(
                            conn,
                            &incarnation,
                            &live,
                            &signed,
                            value.get("methods"),
                        )? {
                            value["covers"] = covers;
                        }
                    }
                }
            }
            if row.sign_in {
                value["sign_in"] = json!(true);
            }
            let entry = computers
                .entry(member.clone())
                .or_default()
                .entry(row.subject_id.clone())
                .or_default();
            let absent = gone && !row.removed;
            let sort_key = (copy.key.id.clone(), copy.key.digest.clone());
            entry.grants.push(((sort_key, value), absent));
            if let Some(report) = report {
                if entry
                    .latest
                    .is_none_or(|latest| report.received_at_ms > latest.received_at_ms)
                {
                    entry.latest = Some(report);
                }
            }
        }
    }
    Ok(computers
        .into_iter()
        .map(|(computer, names)| {
            let secrets: Vec<Value> = names
                .into_iter()
                .map(|(name, entry)| {
                    let mut value = json!({"name": name});
                    // What the target last reported about this name, fresh reports only.
                    // Without one the entry says nothing, and a reader must not take it
                    // for the same secret as a local one of that name.
                    if let Some(report) = entry.latest {
                        if let Some(sync) = &report.sync {
                            value["sync"] = sync.clone();
                        } else if report.local {
                            value["local"] = json!(true);
                        }
                    }
                    let served: Vec<Value> = entry
                        .grants
                        .iter()
                        .filter(|((_, grant), _)| grant["state"] == "live")
                        .map(|((_, grant), _)| who(grant))
                        .collect();
                    let shown = entry
                        .grants
                        .into_iter()
                        .filter(|((_, grant), absent)| !absent || !served.contains(&who(grant)))
                        .map(|(grant, _)| grant)
                        .collect();
                    value["fleet_grants"] = sorted(shown);
                    value
                })
                .collect();
            json!({"computer": computer, "secrets": secrets})
        })
        .collect())
}

/// The holder without `workers`: two permissions of one Fonso can differ in whether its workers
/// may use them, too.
fn who(grant: &Value) -> Value {
    let mut holder = grant["holder"].clone();
    if let Some(holder) = holder.as_object_mut() {
        holder.remove("workers");
    }
    holder
}

fn same_served_item(here: &Value, there: &Value) -> bool {
    fn served_id(sync: &Value) -> Option<&str> {
        sync["items"]
            .as_array()?
            .iter()
            .find(|item| item["in_use"] == true)?["item_id"]
            .as_str()
    }
    served_id(here).is_some_and(|id| served_id(there) == Some(id))
}
