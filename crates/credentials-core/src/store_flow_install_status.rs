use std::collections::{btree_map::Entry, BTreeMap};

use rusqlite::{params, Row};
use serde::Serialize;
use serde_json::Value;

use super::{sql_i64, EncryptedStore, FleetRecordTransaction};
use crate::{
    agent_secret::SecretError,
    catalog::PROVIDER_CATALOG,
    fleet_record_guard::{applied_flow_rows, signed_scope},
    store::{
        flow_entries::{EntryFlowError, EntryPin},
        flow_entry_release::{flow_release_provider, local_grant_serves},
        secret_coverage::{self, ListedCoverage},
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
    bound: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    covers: Option<Value>,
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
    let mut prepared = tx.tx.prepare(concat!(
        "SELECT p.record_id, p.binding_name,
                p.active = 1 AND (p.deliver_until_ms >= ?4 OR ",
        prepared_record_waits!("p"),
        ") AND NOT EXISTS (
                    SELECT 1 FROM secret_prepared_cancellations c WHERE c.record_id = p.record_id
                 ), p.incarnation, p.credential_id, p.destination, p.covered,
                 json_extract(CAST(p.payload AS TEXT), '$.rows[0].methods')
         FROM secret_prepared_records p
         WHERE p.flow_install_id = ?1 AND p.flow_version = ?2
           AND json_extract(CAST(p.payload AS TEXT), '$.rows[0].holder.code_hash') = ?3",
    ))?;
    let mut rows = prepared.query(params![install, version_sql, code_hash, now])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        let pending: bool = row.get(2)?;
        let (covered, covers) = if pending && row.get::<_, Option<String>>(4)?.is_none() {
            let incarnation: String = row.get(3)?;
            let destination = crate::store::fleet_records::secrets::decode_destination(row, 5)?;
            let covered = secret_coverage::covered_column(row, 6)?;
            let methods: Option<String> = row.get(7)?;
            let methods = methods
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            website_coverage(
                tx,
                &name,
                &incarnation,
                &destination,
                covered.as_deref(),
                methods.as_ref(),
            )?
        } else {
            (true, None)
        };
        if let Err(error) = items.add(Item {
            kind: Kind::Grant,
            name,
            state: if pending && covered {
                State::Pending
            } else {
                State::Ended
            },
            bound: None,
            record_id: Some(row.get(0)?),
            request_id: None,
            covers,
        }) {
            return Ok(Err(error));
        }
    }

    let now_unsigned = u64::try_from(now).map_err(|_| rusqlite::Error::InvalidQuery)?;
    for grant in applied_flow_rows(tx, None, Some(install), now_unsigned)? {
        if grant.flow.version == version && grant.flow.code_hash == code_hash {
            // The record stays accepted when its key is replaced, but every use is refused
            // until the person approves the new key.
            let replaced = tx.accepted_key_is_replaced(&grant.record_id, &grant.row_key)?;
            let (covered, covers) = if let Some(usage) =
                tx.listed_secret_use(&grant.record_id, &grant.row_key)?
            {
                match &usage.pin {
                    crate::store::fleet_records::secrets::SecretPin::Secret(incarnation) => {
                        website_coverage(
                            tx,
                            &grant.binding_name,
                            incarnation,
                            &usage.destination,
                            usage
                                .covered
                                .as_deref()
                                .filter(|_| !usage.destination_changed),
                            usage
                                .methods
                                .as_ref()
                                .map(|methods| serde_json::json!(methods))
                                .as_ref(),
                        )?
                    }
                    crate::store::fleet_records::secrets::SecretPin::Credential(_) => (true, None),
                }
            } else {
                (false, None)
            };
            if let Err(error) = items.add(Item {
                kind: Kind::Grant,
                name: grant.binding_name,
                state: if replaced || !covered {
                    State::Ended
                } else {
                    State::Granted
                },
                bound: None,
                record_id: Some(grant.record_id),
                request_id: None,
                covers,
            }) {
                return Ok(Err(error));
            }
        }
    }

    let fleet = tx.permission_mode_is_fleet()?;
    let mut entries = tx.tx.prepare(
        "SELECT name, connect_ref IS NOT NULL, request_id, consumed = 0 AND request_expires_at_ms > ?4,
                connect_ref IS NOT NULL OR bound_connect_ref IS NOT NULL,
                credential_id, incarnation, fingerprint, replaced
         FROM flow_entry_requests
         WHERE flow_install_id = ?1 AND flow_version = ?2 AND flow_code_hash = ?3",
    )?;
    let mut rows = entries.query(params![install, version_sql, code_hash, now])?;
    while let Some(row) = rows.next()? {
        // A yes to a request for a key that was replaced since is refused.
        let pending = row.get(3)?
            && tx.store.entry_is_alive(
                tx.tx,
                fleet,
                row.get(4)?,
                EntryPin::read_optional(row, 5)?.as_ref(),
            )?;
        if let Err(error) = items.add(Item {
            kind: if row.get(1)? {
                Kind::Connect
            } else {
                Kind::Credential
            },
            name: row.get(0)?,
            state: if pending {
                State::Pending
            } else {
                State::Ended
            },
            bound: None,
            record_id: None,
            request_id: Some(row.get(2)?),
            covers: None,
        }) {
            return Ok(Err(error));
        }
    }

    let mut grants = tx.tx.prepare(
        "SELECT name, connect_ref IS NOT NULL, provider, host, location, credential_id, incarnation, fingerprint, replaced,
                bound_at_request
         FROM flow_entry_grants
         WHERE flow_install_id = ?1 AND flow_version = ?2 AND flow_code_hash = ?3",
    )?;
    let mut rows = grants.query(params![install, version_sql, code_hash])?;
    while let Some(row) = rows.next()? {
        let has_reference: bool = row.get(1)?;
        // The reader waits for the kind of statement that the person approved. A connection
        // that had its key when it was asked for was approved as a credential.
        let connect = has_reference && !row.get::<_, bool>(9)?;
        // The reference can now name a different key. Consent still names this grant's key.
        let (state, bound) = match EntryPin::read_optional(row, 5)? {
            _ if !local_grant_serves(fleet, has_reference) => (State::Ended, None),
            None => (State::Pending, None),
            Some(pin) => (pinned_grant_state(tx, row, &pin)?, connect.then_some(true)),
        };
        if let Err(error) = items.add(Item {
            kind: if connect {
                Kind::Connect
            } else {
                Kind::Credential
            },
            name: row.get(0)?,
            state,
            bound,
            record_id: None,
            request_id: None,
            covers: None,
        }) {
            return Ok(Err(error));
        }
    }

    let mut items: Vec<_> = items.0.into_values().collect();
    items.sort_unstable_by(|a, b| (a.kind, a.id(), &a.name).cmp(&(b.kind, b.id(), &b.name)));
    Ok(Ok(serde_json::json!({"items": items})))
}

fn website_coverage(
    tx: &FleetRecordTransaction<'_, '_>,
    name: &str,
    incarnation: &str,
    destination: &cingulate_grant::SecretDestination,
    covered: Option<&str>,
    methods: Option<&Value>,
) -> rusqlite::Result<(bool, Option<Value>)> {
    let Some(reviewed) = signed_scope(destination).filter(|_| destination.machine_id.is_none())
    else {
        return Ok((false, None));
    };
    let view = match tx.current_secret_scope(name)? {
        Some((current, scope)) if current == incarnation => {
            secret_coverage::listed(tx.tx, incarnation, &scope, Some(&reviewed), covered)?
        }
        _ => ListedCoverage::default(),
    };
    Ok((view.any(), view.covers(&reviewed, methods)))
}

/// The state of a grant that names a key, from the same checks that release makes.
fn pinned_grant_state(
    tx: &FleetRecordTransaction<'_, '_>,
    grant: &Row<'_>,
    pin: &EntryPin,
) -> rusqlite::Result<State> {
    let provider_key: String = grant.get(2)?;
    let Some(provider) = flow_release_provider(PROVIDER_CATALOG, &provider_key, Some(pin)) else {
        // A catalog mismatch still rules out release, but does not by itself end the pin.
        return Ok(if tx.store.flow_pin_is_replaced(tx.tx, pin)? {
            State::Ended
        } else {
            State::Pending
        });
    };
    let host: String = grant.get(3)?;
    let location: String = grant.get(4)?;
    Ok(
        match tx.store.flow_release_entry(tx.tx, pin, provider.kind)? {
            Ok(_) if provider.allows_signed_use(&host, &location) => State::Granted,
            Ok(_) | Err(EntryFlowError::CredentialUnavailable) => State::Pending,
            Err(EntryFlowError::CredentialReplaced) => State::Ended,
            Err(_) => return Err(rusqlite::Error::InvalidQuery),
        },
    )
}
