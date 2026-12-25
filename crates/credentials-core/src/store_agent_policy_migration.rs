use std::collections::{BTreeMap, BTreeSet};

use cingulate_grant::{
    Decision, GrantInput, GrantPayload, Group, Holder, Resource, ResourceKind, RowInput, Subject,
    SubjectKind,
};
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde::Serialize;
use serde_json::{json, Value};

use super::agent_policy::{agent_policy_fleet_conn, AgentPolicySummary};
use super::fleet_records::FleetRecordTransaction;
use super::gh_admin::sql;
use super::policy_token::bot_grant_row_key;
use super::{now_ms, EncryptedStore, StoreOpError};
use crate::agent_policy::github_vocabulary::{release_kind, DEFAULT_GITHUB_VOCABULARY};
use crate::agent_policy::{AgentPolicy, Approval, Kind, RuleSet};
use crate::fleet_record_guard::fleet_inventory_for;

#[path = "store_agent_policy_migration/lifecycle.rs"]
mod lifecycle;
#[cfg(test)]
#[path = "store_agent_policy_migration_tests.rs"]
mod tests;
pub(super) use lifecycle::{check_migration_batch, switch_migration_batch};
pub use lifecycle::{
    grant_card_record_id, MigrationCardAnswer, MigrationFiling, MigrationFilingOutcome,
    MigrationStart, MigrationStatus, MigrationWithdrawal, MigrationWithdrawalRetry,
    MigrationWithdrawalStatus, MIGRATION_DELIVERY_WINDOW_MS,
};
pub(super) use lifecycle::{
    migration_card_answer, policy_edit_refusal, prune_migration_cards, refuse_in_grants_mode,
    require_policy_editable, TOMBSTONE_RETENTION_MS,
};

const PREVIEW_GRANT_ID: &str = "00000000000000000000000000000000";
const MAX_GRANT_ROWS: usize = 64;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Reason {
    PolicyRolloutPending,
    PolicyNotConverged,
    OnceKind {
        policy_kind: String,
    },
    PermissionMap {
        policy_kind: String,
        policy: BTreeMap<String, String>,
        release: Option<BTreeMap<String, String>>,
    },
    BotMissing {
        credential_id: String,
    },
    NoHolder {
        credential_id: String,
    },
    HolderMismatch {
        credential_id: String,
        expected: String,
        found: String,
    },
    BotNotActive {
        credential_id: String,
    },
    NoCurrentFleet,
    NoMachineId {
        remedy: &'static str,
    },
    InventoryNotEmpty {
        grant_id: String,
        row_key: String,
        remedy: &'static str,
    },
    Difference,
    NoGroup {
        credential_id: String,
    },
    RowsZero,
    RowsOverLimit {
        limit: usize,
    },
    RowDuplicate {
        row_key: String,
    },
    BytesOverLimit,
    PayloadUndecodable {
        code: &'static str,
        field: String,
    },
}

impl Reason {
    fn code(&self) -> &'static str {
        match self {
            Self::PolicyRolloutPending => "policy_rollout_pending",
            Self::PolicyNotConverged => "policy_not_converged",
            _ => "policy_not_representable",
        }
    }
}

#[derive(Debug, Serialize)]
struct PreviewRow {
    row_key: Option<String>,
    credential_id: String,
    agent: String,
    subject: Option<String>,
    resource: String,
    groups: Vec<Group>,
}

impl PreviewRow {
    fn input(&self) -> Option<RowInput> {
        Some(RowInput {
            holder: Holder::Agent {
                agent_id: self.agent.clone(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Bot,
                id: self.subject.clone()?,
                destination: None,
            },
            resource: Some(Resource {
                kind: ResourceKind::Repository,
                key: self.resource.clone(),
                label: self.resource.strip_prefix("github:")?.into(),
            }),
            actions: Vec::new(),
            methods: None,
            groups: self.groups.clone(),
        })
    }
}

#[derive(Debug, Serialize)]
struct ExcludedGroup {
    group: Group,
    kinds: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(untagged)]
enum Uncovered {
    Kind {
        kind: String,
    },
    Action {
        action: String,
        definition_digest: String,
    },
}

#[derive(Debug, Serialize)]
struct Difference<'a> {
    row_key: &'a Option<String>,
    credential_id: &'a str,
    resource: &'a str,
    #[serde(flatten)]
    uncovered: &'a Uncovered,
}

struct Coverage {
    groups: Vec<Group>,
    excluded_groups: Vec<ExcludedGroup>,
    uncovered: BTreeSet<Uncovered>,
}

impl EncryptedStore {
    pub(crate) fn agent_policy_migrate_dry_run_admin(
        &self,
        machine: Option<&str>,
    ) -> Result<Value, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let report = refuse_in_grants_mode(&tx)
                    .and_then(|()| build_report(self, &tx, machine, now_ms(), PREVIEW_GRANT_ID))
                    .map(|preview| preview.report);
                tx.commit()?;
                Ok(report)
            })
            .map_err(|_| StoreOpError::PolicyMigrationStoreUnavailable)?
            .map_err(|error| match error {
                StoreOpError::Store(_) => StoreOpError::PolicyMigrationStoreUnavailable,
                other => other,
            })
    }
}

struct Preview {
    report: Value,
    policy: AgentPolicySummary,
    fleet: String,
    payload: Option<GrantPayload>,
    credential_ids: BTreeSet<String>,
    failure: Option<Reason>,
}

fn policy_head(conn: &Connection) -> rusqlite::Result<Option<AgentPolicySummary>> {
    conn.query_row(
        "SELECT version, policy_sha256 FROM agent_policies ORDER BY version DESC LIMIT 1",
        [],
        |row| {
            Ok(AgentPolicySummary {
                version: row.get(0)?,
                policy_sha256: row.get(1)?,
            })
        },
    )
    .optional()
}

fn build_report(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    machine: Option<&str>,
    now: i64,
    grant_id: &str,
) -> Result<Preview, StoreOpError> {
    let head = policy_head(tx).map_err(sql)?.ok_or_else(|| {
        StoreOpError::Encode("policy_not_converged: no stored Fonso policy".into())
    })?;
    let fleet_policy = agent_policy_fleet_conn(tx).map_err(sql)?;
    let ready = fleet_policy.ready.as_ref();
    let mut failures = Vec::new();
    let pairs = fleet_policy.covering_policies(tx).map_err(sql)?;
    if pairs.is_some() && ready != Some(&head) {
        // A signed pair that does not match the ready policy is still rolling out.
        // A newer manifest without a signed pair is instead a convergence failure.
        failures.push(Reason::PolicyRolloutPending);
    }
    if !pairs.is_some_and(|pairs| pairs.iter().all(|pair| Some(pair) == ready)) {
        failures.push(Reason::PolicyNotConverged);
    }
    let ready = ready.unwrap_or(&head);
    let policy = stored_policy(tx, ready.version).map_err(sql)?;
    let coverage = coverage(policy.rule_sets.get("github"), &mut failures)?;
    let rows = rows(tx, &policy, &coverage.groups, &mut failures).map_err(sql)?;

    let records = FleetRecordTransaction::for_read(tx, store);
    let fleet = records.current_fleet().map_err(sql)?;
    if fleet.is_empty() || records.computer_was_removed().map_err(sql)? {
        failures.push(Reason::NoCurrentFleet);
    }
    if machine.is_none() {
        failures.push(Reason::NoMachineId {
            remedy: "Restart the module.",
        });
    }
    let now_unsigned =
        u64::try_from(now).map_err(|error| StoreOpError::Store(error.to_string()))?;
    for pair in fleet_inventory_for(&records, &fleet, now_unsigned).map_err(sql)? {
        if pair.row.subject["kind"] == "bot" {
            failures.push(Reason::InventoryNotEmpty {
                grant_id: pair.key.id,
                row_key: pair.row.row_key,
                remedy: "Revoke this row on this computer first.",
            });
        }
    }

    let differences: Vec<_> = rows
        .iter()
        .flat_map(|row| {
            coverage.uncovered.iter().map(|uncovered| Difference {
                row_key: &row.row_key,
                credential_id: &row.credential_id,
                resource: &row.resource,
                uncovered,
            })
        })
        .collect();
    if !differences.is_empty() {
        failures.push(Reason::Difference);
    }
    let payload = build_payload(&rows, machine, now, grant_id, &mut failures);
    // Reason variants are declared in refusal precedence order; details break ties.
    failures.sort();
    let mut report = json!({
        "ready": failures.is_empty(),
        "policy_version": ready.version,
        "policy_sha256": ready.policy_sha256,
        "row_count": rows.len(),
        "byte_size": payload.as_ref().map(|p| p.canonical_bytes().len()),
        "preview_digest": payload.as_ref().map(GrantPayload::payload_digest),
        "rows": rows,
        "differences": differences,
        "excluded_groups": coverage.excluded_groups,
        "failures": failures,
    });
    if let Some(first) = failures.first() {
        report["code"] = json!(first.code());
        report["class"] = json!("permanent");
        report["reason"] = json!(first);
    }
    Ok(Preview {
        report,
        policy: ready.clone(),
        fleet,
        payload,
        credential_ids: rows.into_iter().map(|row| row.credential_id).collect(),
        failure: failures.into_iter().next(),
    })
}

fn stored_policy(conn: &Connection, version: i64) -> rusqlite::Result<AgentPolicy> {
    let bytes: Vec<u8> = conn.query_row(
        "SELECT policy_bytes FROM agent_policies WHERE version = ?1",
        [version],
        |row| row.get(0),
    )?;
    AgentPolicy::parse_canonical(&bytes).map_err(|error| {
        rusqlite::Error::ToSqlConversionFailure(
            format!("stored Fonso policy is invalid: {error}").into(),
        )
    })
}

fn coverage(rules: Option<&RuleSet>, failures: &mut Vec<Reason>) -> Result<Coverage, StoreOpError> {
    let vocabulary = &*DEFAULT_GITHUB_VOCABULARY;
    let kinds = rules.into_iter().flat_map(|rules| &rules.kinds);
    let once: BTreeSet<_> = kinds
        .clone()
        .filter(|kind| kind.approval == Approval::Once)
        .map(|kind| kind.kind.as_str())
        .collect();
    let mut allowed_kinds = BTreeSet::new();
    for kind in kinds.filter(|kind| kind.approval != Approval::Once) {
        let Some(policy) = kind.agent_permissions() else {
            continue;
        };
        allowed_kinds.insert(kind.kind.as_str());
        let release = release_kind(&kind.kind).and_then(Kind::agent_permissions);
        if Some(policy) != release {
            failures.push(Reason::PermissionMap {
                policy_kind: kind.kind.clone(),
                policy: policy.clone(),
                release: release.cloned(),
            });
        }
    }

    let mut coverage = Coverage {
        groups: Vec::new(),
        excluded_groups: Vec::new(),
        uncovered: BTreeSet::new(),
    };
    let mut covered_kinds = BTreeSet::new();
    let mut covered_actions = BTreeSet::new();
    let mut allowed_actions = BTreeSet::new();
    let mut once_members = BTreeSet::new();
    for group in vocabulary.migration_groups() {
        let mut group_kinds = BTreeSet::new();
        let mut group_actions = BTreeSet::new();
        for member in &group.members {
            let member_kinds = vocabulary.member_kinds(member).ok_or_else(|| {
                StoreOpError::Store("carried GitHub group has an unknown member".into())
            })?;
            once_members.extend(member_kinds.intersection(&once).copied());
            let pair = (member.id, member.definition_digest.as_str());
            group_kinds.extend(member_kinds);
            group_actions.insert(pair);
            if member_kinds.is_subset(&allowed_kinds) {
                allowed_actions.insert(pair);
            }
        }
        let excluded: BTreeSet<String> = group_kinds
            .difference(&allowed_kinds)
            .map(|kind| (*kind).into())
            .collect();
        let group = group.grant_group();
        if excluded.is_empty() {
            covered_kinds.extend(group_kinds);
            covered_actions.extend(group_actions);
            coverage.groups.push(group);
        } else {
            coverage.excluded_groups.push(ExcludedGroup {
                group,
                kinds: excluded,
            });
        }
    }
    failures.extend(once_members.into_iter().map(|kind| Reason::OnceKind {
        policy_kind: kind.into(),
    }));
    coverage
        .uncovered
        .extend(
            allowed_kinds
                .difference(&covered_kinds)
                .map(|kind| Uncovered::Kind {
                    kind: (*kind).into(),
                }),
        );
    // A group can cover a read used by another action without covering that read's
    // own action id and digest. Readers can request either pair.
    coverage.uncovered.extend(
        allowed_actions
            .difference(&covered_actions)
            .map(|(id, digest)| Uncovered::Action {
                action: (*id).into(),
                definition_digest: (*digest).into(),
            }),
    );
    Ok(coverage)
}

fn rows(
    tx: &Transaction<'_>,
    policy: &AgentPolicy,
    groups: &[Group],
    failures: &mut Vec<Reason>,
) -> rusqlite::Result<Vec<PreviewRow>> {
    let mut rows = Vec::new();
    let mut bot = tx.prepare_cached(
        "SELECT github_app_id, github_app_agent, state = 'active' AND 1 = (
            SELECT COUNT(*) FROM credentials AS same_app
            WHERE same_app.github_app_id = bot.github_app_id AND same_app.state = 'active'
         ) FROM credentials AS bot WHERE credential_id = ?1 AND github_app_id IS NOT NULL",
    )?;
    for binding in policy
        .bindings
        .iter()
        .filter(|binding| binding.service == "github")
    {
        let id = &binding.identity;
        let app = bot
            .query_row([id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            })
            .optional()?;
        let app_id = match app {
            None => {
                failures.push(Reason::BotMissing {
                    credential_id: id.clone(),
                });
                None
            }
            Some((app_id, holder, active)) => {
                match holder {
                    None => failures.push(Reason::NoHolder {
                        credential_id: id.clone(),
                    }),
                    Some(holder) if holder != binding.agent => {
                        failures.push(Reason::HolderMismatch {
                            credential_id: id.clone(),
                            expected: binding.agent.clone(),
                            found: holder,
                        })
                    }
                    Some(_) => {}
                }
                if !active {
                    failures.push(Reason::BotNotActive {
                        credential_id: id.clone(),
                    });
                }
                Some(app_id)
            }
        };
        if groups.is_empty() {
            failures.push(Reason::NoGroup {
                credential_id: id.clone(),
            });
        }
        rows.extend(binding.resources.iter().map(|repo| {
            PreviewRow {
                row_key: app_id
                    .as_ref()
                    .map(|app_id| bot_grant_row_key(&binding.agent, app_id, repo)),
                credential_id: id.clone(),
                agent: binding.agent.clone(),
                subject: app_id.as_ref().map(|app| format!("github_app:{app}")),
                resource: format!("github:{}", repo.to_ascii_lowercase()),
                groups: groups.to_vec(),
            }
        }));
    }
    rows.sort_by(|a, b| {
        (&a.row_key, &a.credential_id, &a.resource).cmp(&(
            &b.row_key,
            &b.credential_id,
            &b.resource,
        ))
    });
    Ok(rows)
}

#[cfg(test)]
fn preview_payload(
    rows: &[PreviewRow],
    machine: Option<&str>,
    now: i64,
    failures: &mut Vec<Reason>,
) -> Option<GrantPayload> {
    build_payload(rows, machine, now, PREVIEW_GRANT_ID, failures)
}

fn build_payload(
    rows: &[PreviewRow],
    machine: Option<&str>,
    now: i64,
    grant_id: &str,
    failures: &mut Vec<Reason>,
) -> Option<GrantPayload> {
    let mut invalid_rows = rows.iter().any(|row| row.groups.is_empty());
    if rows.is_empty() {
        failures.push(Reason::RowsZero);
        invalid_rows = true;
    }
    if rows.len() > MAX_GRANT_ROWS {
        failures.push(Reason::RowsOverLimit {
            limit: MAX_GRANT_ROWS,
        });
        invalid_rows = true;
    }
    let mut keys = BTreeSet::new();
    for key in rows.iter().filter_map(|row| row.row_key.as_ref()) {
        if !keys.insert(key) {
            failures.push(Reason::RowDuplicate {
                row_key: key.clone(),
            });
            invalid_rows = true;
        }
    }
    // A placeholder target lets offline runs diagnose payload limits without printing
    // a digest for bytes that could not be addressed to this computer.
    let input = GrantInput {
        grant_id: grant_id.into(),
        issuer: "claustrum".into(),
        decision: Decision::KeepExisting,
        rows: rows.iter().map(PreviewRow::input).collect::<Option<_>>()?,
        computers: vec![machine.unwrap_or(PREVIEW_GRANT_ID).into()],
        expires_at_ms: None,
        replaces: Vec::new(),
    };
    match GrantPayload::encode(input, now) {
        Err(error) if error.code == "payload_too_large" => failures.push(Reason::BytesOverLimit),
        Err(error) if !invalid_rows => failures.push(Reason::PayloadUndecodable {
            code: error.code,
            field: error.field,
        }),
        Ok(payload) if !invalid_rows => {
            if !payload
                .rows()
                .iter()
                .map(|row| Some(row.row_key()))
                .eq(rows.iter().map(|row| row.row_key.as_deref()))
            {
                failures.push(Reason::PayloadUndecodable {
                    code: "row_key_mismatch",
                    field: "rows".into(),
                });
            } else if machine.is_some() {
                return Some(payload);
            }
        }
        _ => {}
    }
    None
}
