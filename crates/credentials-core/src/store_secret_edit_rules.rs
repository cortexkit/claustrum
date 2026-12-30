use super::{canonical_rules, mint_rule_id, rusqlite_err, EncryptedStore, SecretScope};
use crate::store::fleet_records::FleetRecordTransaction;
use crate::store::secret_card_reset::RuleRemoval;
use crate::store::secret_coverage::{covered_column, decode_set};
use rusqlite::{params, Transaction};
use std::collections::{BTreeMap, BTreeSet};

/// Keep the identities of unchanged rules. An absent scope discards every rule before
/// renewal; the new incarnation then gets creation rules rather than edit-added rules.
pub(in crate::store) fn change(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    incarnation: &str,
    scope: Option<&SecretScope>,
    now: i64,
) -> rusqlite::Result<()> {
    reconcile(store, tx, incarnation, scope, None, now).map(|_| ())
}

/// A received rule keeps its local identity only when both the text and the
/// sync identity stayed. Local edits match by text and mint their own sync IDs.
pub(in crate::store) fn reconcile(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    incarnation: &str,
    scope: Option<&SecretScope>,
    incoming: Option<&[Option<String>]>,
    now: i64,
) -> rusqlite::Result<bool> {
    let old = {
        let mut stmt = tx.prepare(
            "SELECT rule, local_id, sync_id FROM agent_secret_rules WHERE incarnation=?1",
        )?;
        let rows = stmt.query_map([incarnation], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?;
        rows.collect::<rusqlite::Result<BTreeMap<String, (String, Option<String>)>>>()?
    };
    let wanted = scope.map(canonical_rules).transpose()?.unwrap_or_default();
    let wanted: BTreeMap<_, _> = wanted
        .into_iter()
        .enumerate()
        .map(|(index, rule)| (rule, incoming.and_then(|ids| ids[index].as_deref())))
        .collect();
    let stays = |rule: &str, old: &Option<String>| {
        wanted
            .get(rule)
            .is_some_and(|id| incoming.is_none() || *id == old.as_deref())
    };
    let removed: BTreeSet<_> = old
        .iter()
        .filter(|(rule, (_, id))| !stays(rule, id))
        .map(|(_, (local, _))| local.clone())
        .collect();
    let mut changed = !removed.is_empty();
    if !removed.is_empty() {
        reduce_reviews(store, tx, incarnation, scope, &removed, now)?;
        for id in removed {
            tx.execute("DELETE FROM agent_secret_rules WHERE local_id=?1", [id])?;
        }
    }
    for (rule, sync_id) in &wanted {
        if old.get(rule).is_some_and(|(_, id)| stays(rule, id)) {
            continue;
        }
        let sync_id = if incoming.is_some() {
            sync_id.map(str::to_owned)
        } else {
            Some(mint_rule_id()?)
        };
        tx.execute(
            "INSERT INTO agent_secret_rules (incarnation, local_id, rule, sync_id) VALUES (?1, ?2, ?3, ?4)",
            params![incarnation, mint_rule_id()?, rule, sync_id],
        )?;
        changed = true;
    }
    Ok(changed)
}

pub(in crate::store) fn reduce_reviews(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    incarnation: &str,
    scope: Option<&SecretScope>,
    removed: &BTreeSet<String>,
    now: i64,
) -> rusqlite::Result<()> {
    for table in [
        "secret_grants",
        "secret_flow_grants",
        "retired_secret_grants",
        "retired_secret_flow_grants",
    ] {
        for rowid in reduce(tx, table, "incarnation=?1", incarnation, removed)?.emptied {
            tx.execute(&format!("DELETE FROM {table} WHERE rowid=?1"), [rowid])?;
        }
    }
    // Reduce dependent copies before cancelling preparations or queuing revokes.
    let switch = reduce(tx, "secret_switch_run_records", "record_id IN (
           SELECT record_id FROM secret_prepared_records WHERE incarnation=?1 AND credential_id IS NULL)",
           incarnation, removed)?;
    let join = reduce(
        tx,
        "fleet_join_keep",
        "kind='secret' AND EXISTS (
           SELECT 1 FROM fleet_secret_covered c WHERE c.incarnation=?1
           AND c.grant_id=fleet_join_keep.grant_id AND c.row_key=fleet_join_keep.row_key)",
        incarnation,
        removed,
    )?;

    let mut ended = BTreeSet::new();
    for rowid in reduce(
        tx,
        "fleet_secret_covered",
        "incarnation=?1",
        incarnation,
        removed,
    )?
    .emptied
    {
        ended.insert(tx.query_row(
            "SELECT grant_id FROM fleet_secret_covered WHERE rowid=?1",
            [rowid],
            |r| r.get::<_, String>(0),
        )?);
    }
    for id in &ended {
        cancel_preparation(tx, id, now)?;
    }
    crate::fleet_record_guard::remove_emptied_secret_grants(
        &FleetRecordTransaction::for_read(tx, store),
        incarnation,
        &ended,
        u64::try_from(now).unwrap_or_default(),
    )?;

    let prepared = reduce(
        tx,
        "secret_prepared_records",
        "incarnation=?1 AND credential_id IS NULL",
        incarnation,
        removed,
    )?;
    for rowid in &prepared.emptied {
        let id: String = tx.query_row(
            "SELECT record_id FROM secret_prepared_records WHERE rowid=?1",
            [rowid],
            |r| r.get(0),
        )?;
        cancel_preparation(tx, &id, now)?;
    }
    let mut requests = BTreeSet::new();
    for (table, open) in [
        ("secret_pending_requests", "consumed=0"),
        ("secret_agent_cards", "active=1"),
    ] {
        for rowid in reduce(tx, table, "incarnation=?1", incarnation, removed)?.changed {
            let (id, open): (String, bool) = tx.query_row(
                &format!("SELECT request_id, {open} FROM {table} WHERE rowid=?1"),
                [rowid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if open {
                requests.insert(id);
            }
        }
    }
    for id in requests {
        super::super::secret_edit_init::end_request(tx, &id, now)?;
    }
    for rowid in prepared.changed {
        use rusqlite::OptionalExtension;
        // A stand-alone approval can be held by its requester without a vault card.
        // A keep card's preparations are handled as a group when the card is replaced.
        let id: Option<String> = tx.query_row(
            "SELECT record_id FROM secret_prepared_records p WHERE rowid=?1 AND active=1
             AND NOT EXISTS (SELECT 1 FROM secret_switch_run_records s WHERE s.record_id=p.record_id)
             AND NOT EXISTS (SELECT 1 FROM fleet_join_card_records j WHERE j.record_id=p.record_id)",
            [rowid], |r| r.get(0),
        ).optional()?;
        if let Some(id) = id {
            cancel_preparation(tx, &id, now)?;
        }
    }
    let change = RuleRemoval {
        incarnation,
        scope,
        now,
    };
    change.switch(tx, &switch.changed)?;
    change.join(tx, &join.changed)?;
    Ok(())
}

#[derive(Default)]
struct Reduced {
    changed: Vec<i64>,
    emptied: Vec<i64>,
}

/// Update only a readable set that actually lost an ID. Missing and malformed sets
/// refuse use but are not evidence that a grant should be ended.
fn reduce(
    tx: &Transaction<'_>,
    table: &str,
    subject: &str,
    incarnation: &str,
    removed: &BTreeSet<String>,
) -> rusqlite::Result<Reduced> {
    let mut stmt = tx.prepare(&format!(
        "SELECT rowid, covered FROM {table} WHERE {subject} AND covered IS NOT NULL"
    ))?;
    let rows = stmt
        .query_map([incarnation], |r| {
            Ok((r.get::<_, i64>(0)?, covered_column(r, 1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut reduced = Reduced::default();
    let mut update = tx.prepare(&format!("UPDATE {table} SET covered=?2 WHERE rowid=?1"))?;
    for (rowid, covered) in rows {
        let Some(mut set) = decode_set(covered.as_deref()) else {
            continue;
        };
        let before = set.len();
        set.retain(|id| !removed.contains(id));
        if set.len() != before {
            let json = serde_json::to_string(&set)
                .map_err(|_| rusqlite_err("website review encoding failed"))?;
            update.execute(params![rowid, json])?;
            reduced.changed.push(rowid);
            if set.is_empty() {
                reduced.emptied.push(rowid);
            }
        }
    }
    Ok(reduced)
}

fn cancel_preparation(tx: &Transaction<'_>, id: &str, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
                SELECT record_id, ?2 FROM secret_prepared_records WHERE record_id=?1",
        params![id, now],
    )?;
    tx.execute(
        "UPDATE secret_prepared_records SET active=0 WHERE record_id=?1 AND active=1",
        [id],
    )?;
    Ok(())
}

pub(super) fn cancel_incarnation_preparations(
    tx: &Transaction<'_>,
    incarnation: &str,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute("INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
                SELECT record_id, ?2 FROM secret_prepared_records WHERE incarnation=?1 AND credential_id IS NULL",
                params![incarnation, now])?;
    Ok(())
}
