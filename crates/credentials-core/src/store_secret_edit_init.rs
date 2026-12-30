//! Capture the review of website permissions that predate stable rule IDs.

use super::fleet_records::secrets::{expected_destination, parse_destination, secret_scope};
use super::sync::edit_backfill::LegacyBackings;
use super::{now_ms, read_schema_version, rusqlite_err, sql_i64, EncryptedStore, StoreOpError};
use crate::agent_secret::{SecretRule, SecretScope};
use crate::fleet_record_guard::signed_scope;
use rusqlite::{params, Connection, Transaction};
use std::collections::BTreeMap;

#[cfg(test)]
#[path = "store_secret_edit_init_tests.rs"]
mod tests;

pub(super) fn initialized(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_edit_initialization)",
        [],
        |row| row.get(0),
    )
}

impl EncryptedStore {
    pub(super) fn initialize_secret_edit_store(&self) -> Result<(), StoreOpError> {
        if self.store.with_conn(|conn| {
            // Stores before this migration have neither editable rows nor stored rule reviews.
            Ok(
                read_schema_version(conn)? < super::SECRET_EDIT_SCHEMA_VERSION
                    || initialized(conn)?,
            )
        })? {
            return Ok(());
        }
        self.epoch_fenced_transaction(|tx| {
            if initialized(tx)? {
                return Ok(());
            }
            let rules = initialize_rows(self, tx)?;
            initialize_local_reviews(tx, &rules)?;
            initialize_shared_reviews(tx, &rules, now_ms())?;
            tx.execute(
                "INSERT INTO secret_edit_initialization (singleton) VALUES (1)",
                [],
            )?;
            Ok(())
        })?;
        Ok(())
    }
}

fn encode(value: &impl serde::Serialize) -> rusqlite::Result<String> {
    serde_json::to_string(value).map_err(|_| rusqlite_err("secret rule metadata encoding failed"))
}

/// A rule is a JSON object for an API key, or a JSON string containing a login origin.
pub(super) fn canonical_rules(scope: &SecretScope) -> rusqlite::Result<Vec<String>> {
    match scope {
        SecretScope::ApiKey {
            host, path_prefix, ..
        } => Ok(vec![encode(&SecretRule {
            host: host.clone(),
            path_prefix: path_prefix.clone(),
            port: None,
        })?]),
        SecretScope::ApiKeyRules { rules, .. } => rules.iter().map(encode).collect(),
        _ => scope.sites().iter().map(encode).collect(),
    }
}

pub(super) fn mint_rule_id() -> rusqlite::Result<String> {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| rusqlite_err("secret rule id generation failed"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

struct Rules {
    incarnation: String,
    scope: SecretScope,
    ids: BTreeMap<String, String>,
}

impl Rules {
    fn covered(&self, reviewed: Option<&SecretScope>) -> rusqlite::Result<String> {
        let Some(reviewed) = reviewed else {
            return encode(&Vec::<String>::new());
        };
        let keys = canonical_rules(reviewed)?;
        encode(
            &keys
                .iter()
                .filter_map(|rule| self.ids.get(rule))
                .collect::<Vec<_>>(),
        )
    }

    fn unsigned(&self, flow: bool) -> rusqlite::Result<String> {
        if flow {
            self.covered(self.scope.for_unrecorded_automation().as_ref())
        } else {
            self.covered(Some(&self.scope))
        }
    }

    fn signed(&self, destination: &str, flow: bool) -> rusqlite::Result<Option<String>> {
        let Some(destination) = serde_json::from_str(destination)
            .ok()
            .and_then(|value| parse_destination(&value).ok())
        else {
            return Ok(None);
        };
        if expected_destination(&self.scope, &destination, flow).as_ref() != Some(&destination) {
            return Ok(None);
        }
        signed_scope(&destination)
            .map(|scope| self.covered(Some(&scope)))
            .transpose()
    }

    fn local_review(
        &self,
        destination: Option<&str>,
        flow: bool,
    ) -> rusqlite::Result<Option<String>> {
        match destination {
            None => self.unsigned(flow).map(Some),
            Some(destination) if encode(&self.scope.use_fields())? == destination => {
                self.covered(Some(&self.scope)).map(Some)
            }
            Some(_) => Ok(None),
        }
    }
}

fn initialize_rows(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
) -> rusqlite::Result<BTreeMap<String, Rules>> {
    let mut stmt = tx.prepare(
        "SELECT name, incarnation, envelope FROM agent_secrets
                               WHERE kind IN ('agent_api_key', 'site_login')",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.is_empty() {
        return Ok(BTreeMap::new());
    }
    let backings = LegacyBackings::load(tx, &store.key)?;
    let mut all_rules = BTreeMap::new();
    for (name, incarnation, envelope) in rows {
        let scope = secret_scope(tx, &name)?.map(|(_, scope)| scope);
        let backing = backings.of(
            tx,
            &store.key,
            &name,
            &incarnation,
            scope.as_ref().map(|scope| (scope, envelope.as_slice())),
        )?;
        tx.execute("UPDATE agent_secrets SET held_item = ?1, held_version = ?2, unproven = ?3 WHERE incarnation = ?4",
            params![backing.item.map(|(id, _)| id), backing.item.map(|(_, version)| sql_i64(version)).transpose()?, backing.unproven, incarnation])?;
        let Some(scope) = scope else { continue };
        let mut ids = BTreeMap::new();
        for rule in canonical_rules(&scope)? {
            // A key that names a site twice must not keep the vault from opening.
            if ids.contains_key(&rule) {
                continue;
            }
            let local_id = mint_rule_id()?;
            tx.execute(
                "INSERT INTO agent_secret_rules (incarnation, local_id, rule) VALUES (?1, ?2, ?3)",
                params![incarnation, local_id, rule],
            )?;
            ids.insert(rule, local_id);
        }
        all_rules.insert(
            name,
            Rules {
                incarnation,
                scope,
                ids,
            },
        );
    }
    Ok(all_rules)
}

struct Review {
    id: String,
    name: String,
    incarnation: String,
    destination: Option<String>,
    flow: bool,
    related_id: Option<String>,
}

fn reviews(tx: &Transaction<'_>, query: &str) -> rusqlite::Result<Vec<Review>> {
    let mut stmt = tx.prepare(query)?;
    let rows = stmt.query_map([], |row| {
        Ok(Review {
            id: row.get(0)?,
            name: row.get(1)?,
            incarnation: row.get(2)?,
            destination: row.get(3)?,
            flow: row.get(4)?,
            related_id: row.get(5)?,
        })
    })?;
    rows.collect()
}

fn initialize_local_reviews(
    tx: &Transaction<'_>,
    all_rules: &BTreeMap<String, Rules>,
) -> rusqlite::Result<()> {
    for (query, update, open_request) in [
        (
            "SELECT grant_id, secret_name, incarnation, settlement_destination, 0, NULL FROM secret_grants",
            "UPDATE secret_grants SET covered = ?1 WHERE grant_id = ?2",
            false,
        ),
        (
            "SELECT grant_id, secret_name, incarnation, NULL, 1, NULL FROM secret_flow_grants",
            "UPDATE secret_flow_grants SET covered = ?1 WHERE grant_id = ?2",
            false,
        ),
        (
            "SELECT p.request_id, p.secret_name, p.incarnation, f.filing_destination,
                    p.flow_install_id IS NOT NULL, NULL
             FROM secret_pending_requests p LEFT JOIN secret_filed_requests f USING (request_id)
             WHERE p.request_kind = 'approve' AND p.consumed = 0",
            "UPDATE secret_pending_requests SET covered = ?1 WHERE request_id = ?2",
            true,
        ),
        (
            "SELECT c.request_id, c.secret_name, c.incarnation, f.filing_destination, 0, NULL
             FROM secret_agent_cards c JOIN secret_filed_requests f USING (request_id)
             WHERE c.active = 1 AND c.local_program = 0",
            "UPDATE secret_agent_cards SET covered = ?1 WHERE request_id = ?2",
            true,
        ),
    ] {
        for review in reviews(tx, query)? {
            let Some(rules) = all_rules.get(&review.name).filter(|rules| rules.incarnation == review.incarnation) else {
                continue;
            };
            if let Some(covered) = rules.local_review(review.destination.as_deref(), review.flow)? {
                tx.execute(update, params![covered, review.id])?;
            } else if open_request {
                end_request(tx, &review.id, now_ms())?;
            }
        }
    }
    Ok(())
}

pub(super) fn end_request(tx: &Transaction<'_>, id: &str, now: i64) -> rusqlite::Result<()> {
    tx.execute("INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
                SELECT record_id, ?2 FROM secret_prepared_records WHERE request_id = ?1 AND active = 1",
        params![id, now])?;
    tx.execute(
        "UPDATE secret_prepared_records SET active = 0 WHERE request_id = ?1 AND active = 1",
        [id],
    )?;
    tx.execute(
        "UPDATE secret_agent_cards SET active = 0 WHERE request_id = ?1 AND active = 1",
        [id],
    )?;
    tx.execute(
        "UPDATE secret_pending_requests SET consumed = 1 WHERE request_id = ?1 AND consumed = 0",
        [id],
    )?;
    Ok(())
}

fn initialize_shared_reviews(
    tx: &Transaction<'_>,
    all_rules: &BTreeMap<String, Rules>,
    now: i64,
) -> rusqlite::Result<()> {
    for review in reviews(tx,
        "SELECT grant_id, binding_name, incarnation, destination, substr(row_key, 1, 5) = 'flow:', row_key
         FROM fleet_secret_grant_use WHERE credential_id IS NULL AND destination_changed = 0",
    )? {
        let Some(rules) = all_rules.get(&review.name).filter(|rules| rules.incarnation == review.incarnation) else {
            continue;
        };
        if let Some(covered) = rules.signed(review.destination.as_deref().unwrap_or_default(), review.flow)? {
            tx.execute("INSERT INTO fleet_secret_covered (grant_id, row_key, incarnation, covered)
                        VALUES (?1, ?2, ?3, ?4) ON CONFLICT (grant_id, row_key) DO NOTHING",
                params![review.id, review.related_id, review.incarnation, covered])?;
        } else {
            tx.execute("UPDATE fleet_secret_grant_use SET destination_changed = 1 WHERE grant_id = ?1 AND row_key = ?2",
                params![review.id, review.related_id])?;
        }
    }
    for review in reviews(tx,
        "SELECT record_id, binding_name, incarnation, destination, flow_install_id IS NOT NULL, request_id
         FROM secret_prepared_records WHERE active = 1 AND credential_id IS NULL",
    )? {
        let Some(rules) = all_rules.get(&review.name) else { continue };
        let covered = if rules.incarnation == review.incarnation {
            rules.signed(review.destination.as_deref().unwrap_or_default(), review.flow)?
        } else {
            None
        };
        if let Some(covered) = covered {
            tx.execute("UPDATE secret_prepared_records SET covered = ?1 WHERE record_id = ?2 AND active = 1",
                params![covered, review.id])?;
        } else {
            tx.execute("INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms) VALUES (?1, ?2)",
                params![review.id, now])?;
            tx.execute("UPDATE secret_prepared_records SET active = 0 WHERE record_id = ?1", [&review.id])?;
            if let Some(request) = review.related_id {
                end_request(tx, &request, now)?;
            }
        }
    }
    tx.execute_batch(
        "UPDATE secret_switch_run_records AS entry SET covered = (
             SELECT covered FROM secret_prepared_records p WHERE p.record_id = entry.record_id AND p.active = 1
         ) WHERE EXISTS (SELECT 1 FROM secret_switch_runs r WHERE r.run_id = entry.run_id AND r.committed_at_ms IS NULL);
         UPDATE fleet_join_keep AS entry SET covered = (
             SELECT covered FROM fleet_secret_covered c WHERE c.grant_id = entry.grant_id AND c.row_key = entry.row_key
         ) WHERE kind = 'secret' AND refused = 0;",
    )?;
    Ok(())
}
