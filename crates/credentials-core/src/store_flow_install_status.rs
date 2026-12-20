use std::collections::{btree_map::Entry, BTreeMap};

use rusqlite::{params, Row};
use serde::Serialize;

use super::{sql_i64, EncryptedStore, FleetRecordTransaction};
use crate::{
    agent_secret::SecretError,
    catalog::PROVIDER_CATALOG,
    fleet_record_guard::applied_flow_rows,
    store::{
        flow_entries::{connect_binding, EntryPin},
        flow_entry_release::flow_release_provider,
    },
};

const MAX_FLOW_INSTALL_STATUS_ITEMS: usize = 64;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Connect,
    Credential,
    Grant,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Ended,
    Pending,
    Granted,
}

#[derive(Serialize)]
struct Item {
    kind: Kind,
    name: String,
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
}

impl Item {
    fn id(&self) -> Option<&str> {
        self.record_id.as_deref().or(self.request_id.as_deref())
    }
}

#[derive(Default)]
struct Items(BTreeMap<(Kind, String), Item>);

impl Items {
    fn add(&mut self, item: Item) -> Result<(), SecretError> {
        let at_limit = self.0.len() >= MAX_FLOW_INSTALL_STATUS_ITEMS;
        match self.0.entry((item.kind, item.name.clone())) {
            Entry::Vacant(_) if at_limit => return Err(SecretError::LimitExceeded),
            Entry::Vacant(slot) => {
                slot.insert(item);
            }
            Entry::Occupied(mut slot) => {
                let old = slot.get();
                if item.state > old.state || (item.state == old.state && item.id() < old.id()) {
                    slot.insert(item);
                }
            }
        }
        Ok(())
    }
}

impl EncryptedStore {
    /// Read the status of the locally stored parts of a flow install in one snapshot.
    pub fn flow_install_status(
        &self,
        install: &str,
        version: u64,
        code_hash: &str,
        clock: impl FnOnce() -> i64,
    ) -> Result<serde_json::Value, SecretError> {
        self.with_fleet_record_read(|tx| status(tx, install, version, code_hash, clock()))
            .map_err(|_| SecretError::StoreError)?
    }
}

fn status(
    tx: &FleetRecordTransaction<'_, '_>,
    install: &str,
    version: u64,
    code_hash: &str,
    now: i64,
) -> rusqlite::Result<Result<serde_json::Value, SecretError>> {
    let version_sql = sql_i64(version)?;
    let mut items = Items::default();
    let mut prepared = tx.tx.prepare(
        "SELECT p.record_id, p.binding_name,
                p.active = 1 AND p.deliver_until_ms >= ?4 AND NOT EXISTS (
                    SELECT 1 FROM secret_prepared_cancellations c WHERE c.record_id = p.record_id
                )
         FROM secret_prepared_records p
         WHERE p.flow_install_id = ?1 AND p.flow_version = ?2
           AND json_extract(CAST(p.payload AS TEXT), '$.rows[0].holder.code_hash') = ?3",
    )?;
    let mut rows = prepared.query(params![install, version_sql, code_hash, now])?;
    while let Some(row) = rows.next()? {
        if let Err(error) = items.add(Item {
            kind: Kind::Grant,
            name: row.get(1)?,
            state: if row.get(2)? {
                State::Pending
            } else {
                State::Ended
            },
            record_id: Some(row.get(0)?),
            request_id: None,
        }) {
            return Ok(Err(error));
        }
    }

    let now_unsigned = u64::try_from(now).map_err(|_| rusqlite::Error::InvalidQuery)?;
    for grant in applied_flow_rows(tx, None, Some(install), now_unsigned)? {
        if grant.flow.version == version && grant.flow.code_hash == code_hash {
            if let Err(error) = items.add(Item {
                kind: Kind::Grant,
                name: grant.binding_name,
                state: State::Granted,
                record_id: Some(grant.record_id),
                request_id: None,
            }) {
                return Ok(Err(error));
            }
        }
    }

    let mut entries = tx.tx.prepare(
        "SELECT name, connect_ref IS NOT NULL, request_id, consumed = 0 AND request_expires_at_ms > ?4
         FROM flow_entry_requests
         WHERE flow_install_id = ?1 AND flow_version = ?2 AND flow_code_hash = ?3",
    )?;
    let mut rows = entries.query(params![install, version_sql, code_hash, now])?;
    while let Some(row) = rows.next()? {
        if let Err(error) = items.add(Item {
            kind: if row.get(1)? {
                Kind::Connect
            } else {
                Kind::Credential
            },
            name: row.get(0)?,
            state: if row.get(3)? {
                State::Pending
            } else {
                State::Ended
            },
            record_id: None,
            request_id: Some(row.get(2)?),
        }) {
            return Ok(Err(error));
        }
    }

    let mut grants = tx.tx.prepare(
        "SELECT name, connect_ref, provider, host, location, credential_id, incarnation, fingerprint, replaced
         FROM flow_entry_grants
         WHERE flow_install_id = ?1 AND flow_version = ?2 AND flow_code_hash = ?3",
    )?;
    let mut rows = grants.query(params![install, version_sql, code_hash])?;
    while let Some(row) = rows.next()? {
        let (kind, state) = match row.get::<_, Option<String>>(1)? {
            Some(reference) => (
                Kind::Connect,
                if connect_grant_has_usable_key(tx, row, &reference)? {
                    State::Granted
                } else {
                    State::Pending
                },
            ),
            None => (Kind::Credential, State::Granted),
        };
        if let Err(error) = items.add(Item {
            kind,
            name: row.get(0)?,
            state,
            record_id: None,
            request_id: None,
        }) {
            return Ok(Err(error));
        }
    }

    let mut items: Vec<_> = items.0.into_values().collect();
    items.sort_unstable_by(|a, b| (a.kind, a.id(), &a.name).cmp(&(b.kind, b.id(), &b.name)));
    Ok(Ok(serde_json::json!({"items": items})))
}

fn connect_grant_has_usable_key(
    tx: &FleetRecordTransaction<'_, '_>,
    grant: &Row<'_>,
    reference: &str,
) -> rusqlite::Result<bool> {
    let Some(pin) = EntryPin::read_optional(grant, 5)? else {
        return Ok(false);
    };
    let provider_key: String = grant.get(2)?;
    if connect_binding(tx.tx, &provider_key, reference)?.as_ref() != Some(&pin) {
        return Ok(false);
    }
    let Some(provider) = flow_release_provider(PROVIDER_CATALOG, &provider_key, Some(&pin)) else {
        return Ok(false);
    };
    let host: String = grant.get(3)?;
    let location: String = grant.get(4)?;
    Ok(provider.allows_signed_use(&host, &location)
        && tx
            .store
            .flow_release_entry(tx.tx, &pin, provider.kind)?
            .is_ok())
}
