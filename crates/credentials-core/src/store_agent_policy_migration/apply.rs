use super::*;
use crate::agent_policy::github_vocabulary::CarriedGithubVocabulary;
use crate::audit::{AgentPolicyAudit, GhManifestAudit};
use crate::store::{append_audit_tx, broker_action::withdraw_pending_bot_actions};

pub(in crate::store) fn check_migration_batch(
    tx: &Transaction<'_>,
    key: &RecordKey,
    raw: &[u8],
    payload: &GrantPayload,
    machine: &str,
    vocabulary: &CarriedGithubVocabulary,
) -> rusqlite::Result<Option<&'static str>> {
    let batch = active_batch(tx)?
        .filter(|batch| batch.phase == "frozen" && batch.grant_id == key.id)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    if matches!(batch.card_state.as_str(), "declined" | "withdrawn") {
        return Ok(Some("card_closed"));
    }
    if payload.canonical_bytes() != batch.payload_bytes {
        return Ok(Some("payload_bytes"));
    }
    if raw != batch.record_bytes {
        return Ok(Some("record_bytes"));
    }

    let frozen = AgentPolicySummary {
        version: batch.policy_version,
        policy_sha256: batch.policy_sha256,
    };
    let fleet_policy = agent_policy_fleet_conn(tx)?;
    if fleet_policy.ready.as_ref() != Some(&frozen)
        || policy_head(tx)?.as_ref() != Some(&frozen)
        || !fleet_policy
            .covering_policies(tx)?
            .is_some_and(|pairs| pairs.iter().all(|pair| pair == &frozen))
    {
        return Ok(Some("policy_changed"));
    }

    let bot_changed = tx.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM agent_policy_migration_bots AS frozen
            WHERE frozen.grant_id = ?1 AND NOT EXISTS (
                SELECT 1 FROM credentials AS bot
                WHERE bot.credential_id = frozen.credential_id
                  AND bot.incarnation = frozen.incarnation
                  AND bot.github_app_id = frozen.github_app_id
                  AND bot.github_app_agent = frozen.github_app_agent
                  AND bot.state = 'active'
                  AND 1 = (SELECT COUNT(*) FROM credentials AS same_app
                           WHERE same_app.github_app_id = bot.github_app_id
                             AND same_app.state = 'active')
            )
        )",
        [&key.id],
        |r| r.get::<_, bool>(0),
    )?;
    if bot_changed {
        return Ok(Some("bot_changed"));
    }

    let policy = stored_policy(tx, frozen.version)?;
    let mut failures = Vec::new();
    let coverage = coverage(policy.rule_sets.get("github"), &mut failures)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    let rows = rows(tx, &policy, &coverage.groups, &mut failures)?;
    let Record::Grant(record) = Record::decode(raw).map_err(|_| rusqlite::Error::InvalidQuery)?
    else {
        return Err(rusqlite::Error::InvalidQuery);
    };
    let rebuilt = build_payload(
        &rows,
        Some(machine),
        crate::store::sql_i64(record.issued_at_ms)?,
        &key.id,
        &mut failures,
    );
    if !failures.is_empty()
        || !coverage.uncovered.is_empty()
        || !rebuilt.is_some_and(|p| p.canonical_bytes() == batch.payload_bytes)
        || payload
            .rows()
            .iter()
            .flat_map(|row| row.groups())
            .any(|g| vocabulary.group_actions(&g.id, &g.digest).is_none())
    {
        return Ok(Some("drift"));
    }
    Ok(None)
}

pub(in crate::store) fn switch_migration_batch(
    tx: &Transaction<'_>,
    audit_key: &[u8; 32],
    grant_id: &str,
    row_count: usize,
    now: i64,
) -> rusqlite::Result<()> {
    let version: i64 = tx.query_row(
        "UPDATE agent_policy_migration
         SET phase = 'switched', card_state = 'answered', switched_at_ms = ?2
         WHERE grant_id = ?1 AND phase = 'frozen' RETURNING policy_version",
        params![grant_id, now],
        |row| row.get(0),
    )?;
    tx.execute(
        "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, 'grants', ?2)
         ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms",
        params![crate::store::policy_token::AUTHORIZATION_MODE_SETTING, now],
    )?;
    tx.execute(
        "DELETE FROM agent_policy_migration_refusals WHERE grant_id = ?1 AND record_digest = (
            SELECT record_digest FROM fleet_accepted_grants WHERE grant_id = ?1
         )",
        [grant_id],
    )?;

    let proposals = tx
        .prepare(
            "SELECT proposal_id FROM gh_manifest_proposals WHERE state = 'pending' ORDER BY proposal_id",
        )?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for proposal_id in proposals {
        tx.execute(
            "UPDATE gh_manifest_proposals SET state = 'superseded' WHERE proposal_id = ?1",
            [&proposal_id],
        )?;
        append_audit_tx(
            tx,
            audit_key,
            &GhManifestAudit::ProposalState {
                proposal_id: &proposal_id,
                from: "pending",
                to: "superseded",
            }
            .record("vault", None),
        )?;
    }
    withdraw_pending_bot_actions(tx, audit_key, now)?;
    append_audit_tx(
        tx,
        audit_key,
        &AgentPolicyAudit::Switch {
            version,
            grant_id,
            row_count,
        }
        .record("vault", None),
    )?;
    Ok(())
}
