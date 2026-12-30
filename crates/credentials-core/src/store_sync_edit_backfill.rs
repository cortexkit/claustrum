//! Find the item versions represented by website rows before startup applies any lists.

use super::{apply, features, live, this_computer_only, MasterKey};
use crate::agent_secret::{self, SecretScope};
use rusqlite::Connection;
use std::collections::BTreeMap;

#[cfg(test)]
#[path = "store_sync_edit_backfill_tests.rs"]
mod tests;

pub(in crate::store) const SECRET_EDIT_CAPABILITY: &str = "secret-edit/v1";

#[derive(Default)]
pub(in crate::store) struct LegacyBacking<'a> {
    pub item: Option<(&'a str, u64)>,
    pub unproven: bool,
}

pub(in crate::store) struct LegacyBackings {
    own: BTreeMap<String, (String, u64)>,
    backed_by: BTreeMap<apply::ItemName, String>,
    retained: Vec<apply::Retained>,
}

impl LegacyBackings {
    pub(in crate::store) fn load(conn: &Connection, key: &MasterKey) -> rusqlite::Result<Self> {
        Ok(Self {
            own: live::live_owned_items(conn, &|_, _| false)?
                .into_iter()
                .filter(|item| item.name.domain == apply::Domain::Secret)
                .map(|item| (item.name.id, (item.id, item.version)))
                .collect(),
            backed_by: live::backings(conn)?,
            retained: apply::load_retained(conn, key)?,
        })
    }

    pub(in crate::store) fn of<'a>(
        &'a self,
        conn: &Connection,
        key: &MasterKey,
        name: &str,
        incarnation: &str,
        readable: Option<(&SecretScope, &[u8])>,
    ) -> rusqlite::Result<LegacyBacking<'a>> {
        if let Some((id, version)) = self.own.get(name) {
            return Ok(LegacyBacking {
                item: Some((id, *version)),
                unproven: false,
            });
        }
        if this_computer_only::secret_marked(conn, name)? {
            return Ok(LegacyBacking::default());
        }
        let name_key = apply::ItemName {
            domain: apply::Domain::Secret,
            id: name.to_owned(),
        };
        let Some(backing) = self.backed_by.get(&name_key) else {
            return Ok(LegacyBacking::default());
        };
        let kept = self.retained.iter().find_map(|peer| {
            let list = peer.list.as_ref()?;
            let item = list
                .kept_items()
                .find(|item| item.item_id == *backing && item.name.as_ref() == Some(&name_key))?;
            Some((peer, item))
        });
        let Some((peer, item)) = kept else {
            return Ok(LegacyBacking::default());
        };
        let equal = readable.is_some_and(|(scope, envelope)| {
            matches!(item.decode(), live::SyncValue::Secret(kept_scope, kept_material, _)
                if *scope == kept_scope && agent_secret::open(key, incarnation, name, scope, envelope)
                    .is_ok_and(|material| material == kept_material))
        });
        Ok(LegacyBacking {
            item: equal.then_some((item.item_id.as_str(), item.version)),
            unproven: item.value.get("lineage").is_none()
                && item.value.get("rule_ids").is_none()
                && features::declares(
                    conn,
                    &peer.fingerprint,
                    &peer.stream_key,
                    SECRET_EDIT_CAPABILITY,
                )?,
        })
    }
}
