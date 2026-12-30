//! Lineage and rule identities that travel with a synced website secret.

use super::{
    apply::{Domain, Item, ItemName},
    live, *,
};
use crate::{agent_secret::SecretScope, federation::is_lower_hex_16_bytes};
use rusqlite::{params, Connection, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) fn schema_ready(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= SECRET_EDIT_SCHEMA_VERSION)
}

#[cfg(test)]
#[path = "store_sync_secret_members_tests.rs"]
mod tests;

#[derive(Serialize)]
pub(in crate::store) struct SecretMembers {
    pub(super) lineage: String,
    pub(super) rule_ids: Vec<Option<String>>,
}

fn rule_count(scope: &SecretScope) -> Option<usize> {
    match scope {
        SecretScope::ApiKey { .. } | SecretScope::SiteLogin { .. } => Some(1),
        SecretScope::ApiKeyRules { rules, .. } => Some(rules.len()),
        SecretScope::SiteLoginOrigins { origins } => Some(origins.len()),
        SecretScope::LocalProgram { .. } | SecretScope::ProgramsOnly => None,
    }
}

pub(super) fn valid_lineage(lineage: &str) -> bool {
    is_lower_hex_16_bytes(lineage)
        || lineage.split_once('@').is_some_and(|(id, version)| {
            is_lower_hex_16_bytes(id)
                && version.parse::<u64>().is_ok_and(|number| {
                    (1..=MAX_ITEM_VERSION).contains(&number) && number.to_string() == version
                })
        })
}

impl SecretMembers {
    fn valid_for(&self, scope: &SecretScope) -> bool {
        let mut seen = BTreeSet::new();
        valid_lineage(&self.lineage)
            && rule_count(scope) == Some(self.rule_ids.len())
            && self
                .rule_ids
                .iter()
                .flatten()
                .all(|id| is_lower_hex_16_bytes(id) && seen.insert(id))
    }

    /// `None` outside the result means the item, not the list, is unreadable.
    pub(super) fn read(scope: &SecretScope, value: &Value) -> Option<Option<Self>> {
        match (value.get("lineage"), value.get("rule_ids")) {
            (None, None) => Some(None),
            (Some(lineage), Some(rule_ids)) => {
                let members = Self {
                    lineage: lineage.as_str()?.to_owned(),
                    rule_ids: Vec::deserialize(rule_ids).ok()?,
                };
                members.valid_for(scope).then_some(Some(members))
            }
            _ => None,
        }
    }

    /// Before edits, an item version has only creation rules. The anchor must be
    /// identical wherever this same version is opened, including after a retry.
    fn legacy(item_id: &str, version: u64, scope: &SecretScope) -> Option<Self> {
        Some(Self {
            lineage: format!("{item_id}@{version}"),
            rule_ids: vec![None; rule_count(scope)?],
        })
    }

    pub(super) fn insert_into(self, value: &mut Value) {
        value["lineage"] = self.lineage.into();
        value["rule_ids"] = self.rule_ids.into();
    }

    pub(in crate::store) fn from_row(
        conn: &Connection,
        incarnation: &str,
        scope: &SecretScope,
    ) -> rusqlite::Result<Option<Self>> {
        if rule_count(scope).is_none() || !schema_ready(conn)? {
            return Ok(None);
        }
        let lineage: Option<String> = conn.query_row(
            "SELECT lineage FROM agent_secrets WHERE incarnation = ?1",
            [incarnation],
            |r| r.get(0),
        )?;
        let Some(lineage) = lineage else {
            return Ok(None);
        };
        let mut stmt = conn.prepare_cached(
            "SELECT sync_id FROM agent_secret_rules WHERE incarnation = ?1 AND rule = ?2",
        )?;
        let rule_ids = super::super::secret_edit_init::canonical_rules(scope)?
            .into_iter()
            .map(|rule| stmt.query_row(params![incarnation, rule], |r| r.get(0)))
            .collect::<rusqlite::Result<_>>()?;
        let members = Self { lineage, rule_ids };
        if !members.valid_for(scope) {
            return Err(rusqlite_err("invalid stored secret sync identities"));
        }
        Ok(Some(members))
    }

    /// Choosing or handing over an unproven row must not publish the identity
    /// of rules that may have been removed while this vault was not watching.
    pub(super) fn renew_for_ownership(
        conn: &Connection,
        name: &ItemName,
        value: &live::SyncValue,
    ) -> rusqlite::Result<Option<Self>> {
        let live::SyncValue::Secret(scope, _, _) = value else {
            return Ok(None);
        };
        let Some(count) = rule_count(scope) else {
            return Ok(None);
        };
        if !unproven(conn, name)? {
            return Ok(None);
        }
        Ok(Some(Self {
            lineage: mint_sync_id()?,
            rule_ids: vec![None; count],
        }))
    }
}

pub(super) fn unproven(conn: &Connection, name: &ItemName) -> rusqlite::Result<bool> {
    if name.domain != Domain::Secret || !schema_ready(conn)? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE name=?1 AND unproven=1)",
        [&name.id],
        |r| r.get(0),
    )
}

/// A new website row gets a lineage even if sync is off or its name is local only.
pub(in crate::store) fn start_lineage(
    tx: &Transaction<'_>,
    incarnation: &str,
    scope: &SecretScope,
) -> rusqlite::Result<()> {
    if rule_count(scope).is_some() && schema_ready(tx)? {
        tx.execute(
            "UPDATE agent_secrets SET lineage = ?2 WHERE incarnation = ?1 AND lineage IS NULL",
            params![incarnation, mint_sync_id()?],
        )?;
    }
    Ok(())
}

pub(super) fn install(
    tx: &Transaction<'_>,
    incarnation: &str,
    scope: &SecretScope,
    item_id: &str,
    version: u64,
    members: Option<&SecretMembers>,
) -> rusqlite::Result<()> {
    if rule_count(scope).is_none() || !schema_ready(tx)? {
        return Ok(());
    }
    hold(tx, incarnation, item_id, version, members)?;
    if let Some(members) = members {
        for (rule, sync_id) in super::super::secret_edit_init::canonical_rules(scope)?
            .into_iter()
            .zip(&members.rule_ids)
        {
            tx.execute(
                "UPDATE agent_secret_rules SET sync_id = ?3 WHERE incarnation = ?1 AND rule = ?2",
                params![incarnation, rule, sync_id],
            )?;
        }
    }
    Ok(())
}

pub(super) fn hold(
    tx: &Transaction<'_>,
    incarnation: &str,
    item_id: &str,
    version: u64,
    members: Option<&SecretMembers>,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE agent_secrets SET held_item = ?2, held_version = ?3, lineage = ?4, unproven = 0
         WHERE incarnation = ?1 AND (held_item IS NOT ?2 OR held_version IS NOT ?3
            OR lineage IS NOT ?4 OR unproven != 0)",
        params![
            incarnation,
            item_id,
            sql_i64(version)?,
            members.map(|m| &m.lineage)
        ],
    )?;
    Ok(())
}

pub(in crate::store) fn record_owned_backing(
    tx: &Transaction<'_>,
    name: SyncName<'_>,
) -> rusqlite::Result<()> {
    if let SyncName::Secret(name) = name {
        if !schema_ready(tx)? {
            return Ok(());
        }
        tx.execute(
            "UPDATE agent_secrets SET (held_item, held_version) = (
                 SELECT i.item_id, i.version FROM sync_owned_items i
                 JOIN sync_name_backing b USING (domain, name, item_id)
                 WHERE i.domain = 'secret' AND i.name = ?1
             ) WHERE name = ?1 AND kind IN ('agent_api_key', 'site_login') AND unproven = 0",
            [name],
        )?;
    }
    Ok(())
}

pub(super) enum Projection {
    Unchanged,
    Enriched,
    Withheld,
}

/// Both the writer and the read-only delivery check hash this recipient's projection.
pub(super) fn project(item: &mut Item, decoded: &live::SyncValue, capable: bool) -> Projection {
    if item
        .name
        .as_ref()
        .is_none_or(|name| name.domain != Domain::Secret)
    {
        return Projection::Unchanged;
    }
    match (decoded, capable) {
        (live::SyncValue::Secret(scope, _, None), true) => {
            let Some(members) = SecretMembers::legacy(&item.item_id, item.version, scope) else {
                return Projection::Unchanged;
            };
            members.insert_into(&mut item.value);
            Projection::Enriched
        }
        (live::SyncValue::Secret(_, _, Some(_)), false) => {
            if let Some(fields) = item.value.as_object_mut() {
                fields.remove("lineage");
                fields.remove("rule_ids");
            }
            Projection::Unchanged
        }
        (_, false)
            if item.value.get("lineage").is_some() || item.value.get("rule_ids").is_some() =>
        {
            // Stripping a malformed pair could turn an unreadable value into a usable key.
            Projection::Withheld
        }
        _ => Projection::Unchanged,
    }
}

pub(super) fn persist_projection(
    tx: &Transaction<'_>,
    key: &MasterKey,
    item: &Item,
) -> rusqlite::Result<()> {
    let Some(name) = item.name.as_ref() else {
        return Ok(());
    };
    let version = sql_i64(item.version)?;
    let value = Zeroizing::new(
        serde_json::to_vec(&item.value)
            .map_err(|_| rusqlite_err("sync secret identity encoding failed"))?,
    );
    let blob = seal_owned_value(key, name.as_name(), &item.item_id, item.version, &value)?;
    let written = tx.execute(
        "UPDATE sync_owned_items SET envelope = ?3 WHERE item_id = ?1 AND version = ?2",
        params![item.item_id, version, blob],
    )?;
    let can_fix_row = written != 0
        && schema_ready(tx)?
        && tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_secrets
          WHERE name = ?1 AND held_item = ?2 AND held_version = ?3 AND unproven = 0
            AND state = 'active' AND lineage IS NULL AND NOT EXISTS (
                SELECT 1 FROM agent_secret_rules r
                WHERE r.incarnation = agent_secrets.incarnation AND r.sync_id IS NOT NULL
            ))",
            params![name.id, item.item_id, version],
            |r| r.get::<_, bool>(0),
        )?;
    // Even a matching held reference is not proof if the row no longer opens to this value.
    if can_fix_row
        && live::eligible_value(name, &sync_local::row_value(tx, key, name.as_name())?)
            .is_some_and(|row| row.equal_group(&item.decode()))
    {
        tx.execute(
            "UPDATE agent_secrets SET lineage = ?4
             WHERE name = ?1 AND held_item = ?2 AND held_version = ?3",
            params![
                name.id,
                item.item_id,
                version,
                item.value["lineage"].as_str()
            ],
        )?;
    }
    Ok(())
}
