//! What the other computers' vaults declare they can read, and what is held back from
//! those that don't.

use super::{apply::Item, *};
use crate::{
    agent_secret::{SecretScope, PORT_RULE_CAPABILITY},
    sync_seal::{LOCAL_PROGRAM_CAPABILITY, PROGRAM_INPUT_CAPABILITY},
};
use rusqlite::Connection;
use serde_json::Value;

/// `[fingerprint, stream_key, [capability, ...]]` for every computer that currently takes
/// part in sync and whose key verified. The list is empty for a vault that declares
/// nothing, which is what one from before the declaration looks like.
const PEER_FEATURES: &str = "sync.peer_features";

/// One computer's declaration, as [`EncryptedStore::record_sync_peer_features`] takes it.
type SyncPeerFeatures = (String, String, Vec<String>);

fn read(conn: &Connection) -> rusqlite::Result<Vec<SyncPeerFeatures>> {
    // The setting only repeats what the hub holds, and the next round writes it again.
    Ok(federation_store::read_setting(conn, PEER_FEATURES)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default())
}

/// Whether this computer's vault declared the capability.
pub(super) fn declares(
    conn: &Connection,
    fingerprint: &str,
    stream_key: &str,
    capability: &str,
) -> rusqlite::Result<bool> {
    Ok(read(conn)?.iter().any(|(fp, stream, capabilities)| {
        fp == fingerprint
            && stream == stream_key
            && capabilities.iter().any(|name| name == capability)
    }))
}

/// Whether a synced secret value is one that vaults without the capability can't read. Some
/// of them refuse a whole list that holds one. This looks at the raw members, because the value may
/// also be one that this build can't read.
fn needs_port_rules(value: &Value) -> bool {
    let scope = &value["scope"];
    let known = |fields: &Value, members: &[&str]| {
        fields
            .as_object()
            .is_some_and(|fields| fields.keys().all(|key| members.contains(&key.as_str())))
    };
    let named_host = |rule: &Value| {
        rule["host"]
            .as_str()
            .is_none_or(|host| host.parse::<std::net::IpAddr>().is_err())
    };
    let rules_known = scope["rules"].as_array().is_none_or(|rules| {
        rules
            .iter()
            .all(|rule| known(rule, &["host", "path_prefix"]) && named_host(rule))
    });
    !(known(
        scope,
        &[
            "host",
            "path_prefix",
            "location",
            "rules",
            "origin",
            "origins",
        ],
    ) && named_host(scope)
        && rules_known)
}

/// The capability that a vault must declare before it gets this item.
fn needed_capability(item: &Item) -> Option<&'static str> {
    let name = item.name.as_ref()?;
    if name.domain != apply::Domain::Secret {
        return None;
    }
    // A vault without this one would hold the item back, and say that it needs an update
    // for a secret that it could never use.
    if name.id.contains('@') || item.value["kind"] == "local_program" {
        return Some(LOCAL_PROGRAM_CAPABILITY);
    }
    if item.value["kind"]
        .as_str()
        .is_some_and(|kind| live::is_program_only_scope(kind, &item.value["scope"]))
    {
        return Some(PROGRAM_INPUT_CAPABILITY);
    }
    needs_port_rules(&item.value).then_some(PORT_RULE_CAPABILITY)
}

/// Leave out what the recipient's vault can't read. An item it already holds stays in the
/// list, because leaving that out would delete it there.
pub(super) fn hold_back_unreadable(
    conn: &Connection,
    key: &MasterKey,
    fingerprint: &str,
    stream_key: &str,
    items: &mut Vec<Item>,
) -> rusqlite::Result<()> {
    let mut undeclared = items
        .iter()
        .filter_map(needed_capability)
        .collect::<BTreeSet<_>>();
    if undeclared.is_empty() {
        return Ok(());
    }
    for (fp, stream, capabilities) in read(conn)? {
        if fp == fingerprint && stream == stream_key {
            undeclared.retain(|needed| !capabilities.iter().any(|name| name == needed));
        }
    }
    if undeclared.is_empty() {
        return Ok(());
    }
    let retained = apply::load_retained(conn, key)?;
    let feedback = retained
        .iter()
        .find(|peer| peer.fingerprint == fingerprint && peer.stream_key == stream_key)
        .and_then(|peer| peer.list.as_ref())
        .map(|list| &list.for_you);
    items.retain(|item| {
        needed_capability(item).is_none_or(|needed| !undeclared.contains(needed))
            || feedback.is_some_and(|feedback| feedback.shows(&item.item_id))
    });
    Ok(())
}

/// The computers, as member ids, that don't have a secret of this vault yet because their
/// vault hasn't declared that it reads the scope, by secret name.
pub(in crate::store) fn waiting_computers(
    conn: &Connection,
    key: &MasterKey,
) -> rusqlite::Result<BTreeMap<String, Vec<String>>> {
    let mut waiting = BTreeMap::new();
    if !sync_schema_present(conn)? || !transport::can_exchange(conn)? {
        return Ok(waiting);
    }
    let peers = read(conn)?;
    if peers.is_empty() {
        return Ok(waiting);
    }
    let local_only = this_computer_only::secret_names(conn)?;
    let mut stmt = conn.prepare("SELECT name FROM agent_secrets WHERE state = 'active'")?;
    let mut names = Vec::new();
    for name in stmt.query_map([], |row| row.get::<_, String>(0))? {
        let name = name?;
        if local_only.contains(&name) {
            continue;
        }
        let Some((_, scope)) = fleet_records::secrets::secret_scope(conn, &name)? else {
            continue;
        };
        let needed = match scope {
            SecretScope::ProgramsOnly => PROGRAM_INPUT_CAPABILITY,
            scope if scope.names_port_or_address() => PORT_RULE_CAPABILITY,
            _ => continue,
        };
        if peers
            .iter()
            .any(|(_, _, capabilities)| !capabilities.iter().any(|name| name == needed))
        {
            names.push((name, needed));
        }
    }
    if names.is_empty() {
        return Ok(waiting);
    }
    let retained = apply::load_retained(conn, key)?;
    let mut own =
        conn.prepare("SELECT item_id FROM sync_owned_items WHERE domain = 'secret' AND name = ?1")?;
    for (name, needed) in names {
        let items = own
            .query_map([&name], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut computers = Vec::new();
        for (fingerprint, stream_key, capabilities) in &peers {
            if capabilities.iter().any(|name| name == needed) {
                continue;
            }
            let list = retained
                .iter()
                .find(|peer| &peer.fingerprint == fingerprint && &peer.stream_key == stream_key)
                .and_then(|peer| peer.list.as_ref());
            let has_it = list.is_some_and(|list| {
                items.iter().any(|id| list.for_you.shows(id))
                    || list
                        .items
                        .iter()
                        .any(|item| item.is_named(apply::Domain::Secret, &name))
            });
            if !has_it {
                computers.push(format!(
                    "{}{fingerprint}",
                    crate::federation::MEMBER_ID_PREFIX
                ));
            }
        }
        computers.sort_unstable();
        computers.dedup();
        if !computers.is_empty() {
            waiting.insert(name, computers);
        }
    }
    Ok(waiting)
}

/// Edit metadata describes the row being served, not another candidate of its name.
pub(in crate::store) fn attach_edit_sync_status(
    conn: &Connection,
    key: &MasterKey,
    paired: Option<&BTreeMap<String, String>>,
    rows: &mut [Value],
) -> rusqlite::Result<()> {
    if rows.is_empty() || !sync_schema_present(conn)? {
        return Ok(());
    }
    let names = shared_copies::computer_names_conn(conn)?;
    let computer = |machine: &str, fallback: &str| {
        let id = local_programs::listed_computer_id(machine, fallback, paired);
        let mut value = serde_json::json!({"computer": id});
        if let Some(name) = names.get(&id) {
            value["name"] = serde_json::json!(name);
        }
        (id, value)
    };
    // A replacement stream's first list can arrive before outbound sync closes the
    // previous target. Use that computer's retained stream rather than reporting twice.
    let peers = conn.prepare(
        "SELECT p.fingerprint, p.stream_key, p.box FROM sync_peers p WHERE p.removed=0
           AND NOT EXISTS (
               SELECT 1 FROM sync_retained_lists r JOIN sync_peers retained_peer USING (fingerprint, stream_key)
               WHERE retained_peer.removed=0 AND r.fingerprint=p.fingerprint AND r.stream_key<>p.stream_key
           ) ORDER BY p.fingerprint, p.stream_key",
    )?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let own_box = own_box(conn)?;
    let mut retained = None;
    let mut state = conn.prepare_cached(
        "SELECT a.unproven, o.item_id, o.version FROM agent_secrets a
         LEFT JOIN sync_owned_items o ON o.item_id=a.held_item AND o.version=a.held_version
         WHERE a.incarnation=?1",
    )?;
    for row in rows {
        let name = row["name"].as_str().expect("secret name");
        let waiting = replacement::waiting_owner(conn, name)?;
        let (unproven, item, version): (bool, Option<String>, Option<u64>) = state.query_row(
            [row["incarnation"].as_str().expect("secret incarnation")],
            |r| Ok((r.get(0)?, r.get(1)?, get_sql_optional_uint(r, 2)?)),
        )?;
        if unproven {
            row["edit_keeps"] = serde_json::json!({"permissions": 0, "automations": 0});
        }
        let synced = (item.is_some() && !peers.is_empty())
            || row["sync"]["items"].as_array().is_some_and(|items| {
                items
                    .iter()
                    .any(|item| !peers.is_empty() || item["owner"].as_str() != own_box.as_deref())
            });
        if waiting.is_some() || (row["this_computer_only"] != true && synced) {
            row["edit_keeps"]["at_least"] = serde_json::json!(true);
        }
        if let Some(owner) = waiting {
            let fallback = local_programs::member_id(conn, &owner)?;
            row["awaits"] = computer(&owner, &fallback).1;
        }
        if let (Some(item), Some(version), false) = (item, version, peers.is_empty()) {
            if retained.is_none() {
                retained = Some(apply::load_retained(conn, key)?);
            }
            let retained = retained.as_deref().unwrap_or_default();
            let behind: BTreeMap<_, _> = peers
                .iter()
                .filter(|(fingerprint, stream, _)| {
                    !retained
                        .iter()
                        .find(|peer| &peer.fingerprint == fingerprint && &peer.stream_key == stream)
                        .and_then(|peer| peer.list.as_ref())
                        .is_some_and(|list| list.for_you.holds(&item, version))
                })
                .map(|(fingerprint, _, machine)| {
                    computer(
                        machine,
                        &format!("{}{fingerprint}", crate::federation::MEMBER_ID_PREFIX),
                    )
                })
                .collect();
            if !behind.is_empty() {
                row["behind"] = serde_json::json!(behind.into_values().collect::<Vec<_>>());
            }
        }
    }
    Ok(())
}

impl EncryptedStore {
    /// Record what every computer that currently takes part in sync declares it can read.
    /// The list replaces the earlier one, so a computer that was unpaired drops out.
    ///
    /// `still_current` runs once the write fence is held and before anything is written;
    /// returning false records nothing. It must not access the store.
    pub fn record_sync_peer_features(
        &self,
        mut peers: Vec<SyncPeerFeatures>,
        still_current: impl FnOnce() -> bool,
    ) -> Result<(), StoreOpError> {
        peers.sort_unstable();
        // Every write wakes the next sync round, so an unchanged list must not be written.
        if self.store.with_conn(read)? == peers {
            return Ok(());
        }
        let encoded = serde_json::to_string(&peers)
            .map_err(|_| StoreOpError::Encode("could not encode sync peer features".into()))?;
        Ok(self.fenced_write(|tx| {
            if still_current() {
                federation_store::write_setting_tx(tx, PEER_FEATURES, &encoded)?;
            }
            Ok(())
        })?)
    }
}

#[cfg(test)]
#[path = "store_sync_features_tests.rs"]
mod tests;
