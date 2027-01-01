//! Read-only evidence from one peer, and its intersection with today's inventory.

use super::*;
use crate::{
    agent_secret::SecretError,
    federation::{ApproverDevice, ApproverPairing},
};
use rusqlite::{params, Connection};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub enum CopiesListCaller<'a> {
    Desktop,
    Terminal,
    Phone(ApproverDevice<'a>, Option<&'a ApproverPairing>),
}

pub struct CopiesListAccess<'a> {
    pub caller: CopiesListCaller<'a>,
    pub has_machine: bool,
    pub before_deadline: &'a dyn Fn() -> bool,
}

/// Keep only row identities, never values. A password for another computer's program
/// has no local database row, so the sync item that supplies it identifies the entry.
#[derive(Default)]
pub struct CopiesEvidence(Vec<Pin>);

enum Pin {
    Credential { id: String, incarnation: String },
    Secret { name: String, incarnation: String },
    OtherComputer { address: String, item: String },
}

pub enum CopiesItem {
    Credential {
        id: String,
        kind: &'static str,
        provider_ids: Vec<String>,
        provider: Option<String>,
        has_gateway: bool,
    },
    Secret {
        name: String,
        kind: String,
        computer: Option<String>,
        here: bool,
    },
}

impl EncryptedStore {
    pub fn copies_list_admission(
        &self,
        access: &CopiesListAccess<'_>,
    ) -> Result<(), serde_json::Value> {
        self.store
            .with_read(|conn| admit(conn, access))
            .unwrap_or_else(|_| Err(SecretError::StoreError.body()))
    }

    /// `None` means that no readable list belongs to the selected current stream.
    pub fn capture_copies_evidence(
        &self,
        fingerprint: &str,
        stream: &str,
        writer: &str,
        access: &CopiesListAccess<'_>,
    ) -> Result<Result<Option<CopiesEvidence>, serde_json::Value>, StoreOpError> {
        self.store
            .with_read(|conn| {
                if let Err(refusal) = admit(conn, access)? {
                    return Ok(Err(refusal));
                }
                self.capture_copies_from(conn, fingerprint, stream, writer)
                    .map(Ok)
            })
            .map_err(StoreOpError::from)
    }

    fn capture_copies_from(
        &self,
        conn: &Connection,
        fingerprint: &str,
        stream: &str,
        writer: &str,
    ) -> rusqlite::Result<Option<CopiesEvidence>> {
        let current = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_peers
             WHERE fingerprint = ?1 AND stream_key = ?2 AND box = ?3 AND removed = 0)",
            params![fingerprint, stream, writer],
            |r| r.get::<_, bool>(0),
        )?;
        if !current {
            return Ok(None);
        }
        let Some(list) = apply::load_retained_peer(conn, &self.key, fingerprint, stream)
            .ok()
            .flatten()
            .and_then(|retained| retained.list)
        else {
            return Ok(None);
        };
        let published: BTreeMap<_, _> = list
            .items
            .iter()
            .filter(|item| item.owner == writer)
            .map(|item| (item.item_id.as_str(), item.version))
            .collect();
        let local_only = this_computer_only::local_only(conn)?;
        let runtime = store_agent_secrets::credential_permissions::runtime_ids(conn)?;
        let mut stmt = conn.prepare(
            "SELECT b.domain, b.name, b.item_id, o.item_id, o.from_owner, o.from_item_id, o.from_version
             FROM sync_name_backing b LEFT JOIN sync_owned_items o
               ON (o.domain, o.name, o.item_id) = (b.domain, b.name, b.item_id)
               AND NOT EXISTS (SELECT 1 FROM sync_retired_items r WHERE r.item_id = o.item_id)",
        )?;
        let mut rows = stmt.query([])?;
        let mut pins = Vec::new();
        while let Some(row) = rows.next()? {
            let domain = apply::Domain::from_db(&row.get::<_, String>(0)?)?;
            let name: String = row.get(1)?;
            let backing: String = row.get(2)?;
            // Writes normally discard local-only names from sync backing and retained lists.
            if local_only.contains(domain, &name)
                || name.starts_with("signing:")
                || name.starts_with("kem:")
                || handles::vault_managed_credential_id(&name)
                || (domain == apply::Domain::Credential && runtime.contains(&name))
            {
                continue;
            }
            let owned: Option<String> = row.get(3)?;
            let source_owner: Option<String> = row.get(4)?;
            let source_id: Option<String> = row.get(5)?;
            // The schema requires a known version whenever a source owner is recorded.
            let source_version = row
                .get::<_, Option<i64>>(6)?
                .and_then(|v| u64::try_from(v).ok());
            let published_here = match owned {
                Some(ref id) => {
                    list.for_you.shows(id)
                        || (source_owner.as_deref() == Some(writer)
                            && source_id
                                .as_deref()
                                .and_then(|id| published.get(id))
                                .copied()
                                == source_version
                            && source_version.is_some())
                }
                None => published.contains_key(backing.as_str()),
            };
            if !published_here {
                continue;
            }
            match domain {
                apply::Domain::Credential => {
                    if let Some(incarnation) = credential_incarnation(conn, &name)? {
                        pins.push(Pin::Credential {
                            id: name,
                            incarnation,
                        });
                    }
                }
                apply::Domain::Secret => match local_programs::row_name(conn, &name)? {
                    Some(row_name) => {
                        if let Some((incarnation, _)) = secret_row(conn, row_name)? {
                            pins.push(Pin::Secret {
                                name: row_name.to_owned(),
                                incarnation,
                            });
                        }
                    }
                    None => pins.push(Pin::OtherComputer {
                        address: name,
                        item: backing,
                    }),
                },
            }
        }
        Ok(Some(CopiesEvidence(pins)))
    }

    /// List only rows identified by the evidence. Unlike the full page, this read does
    /// not delete expired grants or update the phone's last observed pairing.
    pub fn list_copies_evidence(
        &self,
        evidence: &CopiesEvidence,
        access: &CopiesListAccess<'_>,
    ) -> Result<Result<Vec<CopiesItem>, serde_json::Value>, StoreOpError> {
        self.store
            .with_read(|conn| {
                if let Err(refusal) = admit(conn, access)? {
                    return Ok(Err(refusal));
                }
                let mut items = Vec::new();
                let mut elsewhere = None;
                let computers = local_programs::row_computers(conn)?;
                let own = local_programs::own_computer(conn)?;
                let runtime = store_agent_secrets::credential_permissions::runtime_ids(conn)?;
                let providers = registered_providers::from_conn(conn)?;
                let terminal = matches!(access.caller, CopiesListCaller::Terminal);
                for pin in &evidence.0 {
                    match pin {
                        Pin::Credential { id, incarnation } => {
                            // Every vault makes this entry itself. It holds only the relay's public
                            // address, so a lost computer gives nobody a reason to change it.
                            if id != CORTEXKIT_GITHUB_RECORD_ID && !runtime.contains(id) {
                                items.extend(self.copies_credential(
                                    conn,
                                    id,
                                    incarnation,
                                    terminal,
                                    &providers,
                                )?);
                            }
                        }
                        Pin::Secret { name, incarnation } => {
                            if let Some((current, kind)) = secret_row(conn, name)? {
                                if &current == incarnation
                                    && matches!(
                                        kind.as_str(),
                                        "agent_api_key" | "site_login" | "local_program"
                                    )
                                {
                                    let computer = computers
                                        .get(incarnation)
                                        .map(|machine| local_programs::member_id(conn, machine))
                                        .transpose()?;
                                    let here = computers
                                        .get(incarnation)
                                        .is_some_and(|machine| Some(machine) == own.as_ref());
                                    items.push(CopiesItem::Secret {
                                        name: name.clone(),
                                        kind,
                                        computer,
                                        here,
                                    });
                                }
                            }
                        }
                        Pin::OtherComputer { address, item } => {
                            if !same_virtual_row(conn, address, item)? {
                                continue;
                            }
                            if elsewhere.is_none() {
                                // The ordinary list opens sealed sync records only to decide
                                // which passwords it can show. Keep only the list metadata.
                                elsewhere = Some(
                                    local_program_items::elsewhere_from_snapshot(conn, &self.key)?
                                        .into_iter()
                                        .map(|secret| {
                                            (
                                                local_programs::address(
                                                    &secret.name,
                                                    &secret.machine,
                                                ),
                                                secret,
                                            )
                                        })
                                        .collect::<BTreeMap<_, _>>(),
                                );
                            }
                            if let Some(secret) =
                                elsewhere.as_ref().and_then(|rows| rows.get(address))
                            {
                                items.push(CopiesItem::Secret {
                                    name: secret.name.clone(),
                                    kind: secret.scope.kind().to_owned(),
                                    computer: Some(secret.computer.clone()),
                                    here: false,
                                });
                            }
                        }
                    }
                }
                Ok(Ok(items))
            })
            .map_err(StoreOpError::from)
    }

    fn copies_credential(
        &self,
        conn: &Connection,
        id: &str,
        incarnation: &str,
        terminal: bool,
        providers: &[RegisteredProvider],
    ) -> rusqlite::Result<Option<CopiesItem>> {
        let schema = read_schema_version(conn)?;
        let pending = github_app_store::install_pending_column(schema);
        let stored = conn
            .query_row(
                &format!(
                    "SELECT record_version, envelope FROM credentials
                     WHERE credential_id = ?1 AND incarnation = ?2 AND {pending} = 0"
                ),
                params![id, incarnation],
                |r| Ok((get_sql_uint(r, 0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        let Some((record_version, envelope)) = stored else {
            return Ok(None);
        };
        let kind = envelope::open(
            &self.key,
            &envelope,
            &RecordBinding {
                credential_id: id,
                record_version,
            },
        )
        .ok()
        .and_then(|value| VaultRecord::decode(&value).ok())
        .and_then(|record| {
            store_agent_secrets::credential_permissions::connector_kind(&record).or({
                // The terminal inventory also lists these saved credentials by id.
                match (terminal, record.kind) {
                    (true, CredentialKind::Dsn) => Some("dsn"),
                    (true, CredentialKind::Opaque) => Some("opaque"),
                    _ => None,
                }
            })
        });
        let Some(kind) = kind else {
            return Ok(None);
        };
        let has_gateway = gateway::has_settings(conn, id)?;
        let provider = if terminal {
            RegisteredProvider::service_for_id(providers, id)
        } else if kind != "token_key" && !has_gateway {
            let catalog = crate::catalog::inventory_provider(id, None);
            let registered = (!catalog.catalogued)
                .then(|| RegisteredProvider::for_uncatalogued_id(providers, id))
                .flatten();
            RegisteredProvider::fusiform_inventory_id(&catalog, registered)
        } else {
            None
        };
        Ok(Some(CopiesItem::Credential {
            id: id.to_owned(),
            kind,
            provider_ids: metadata::provider_ids_from_conn(conn, id, schema)?,
            provider: provider.map(str::to_owned),
            has_gateway,
        }))
    }
}

fn same_virtual_row(conn: &Connection, address: &str, item: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_name_backing b LEFT JOIN sync_owned_items o
           ON (o.domain, o.name, o.item_id) = (b.domain, b.name, b.item_id)
         WHERE b.domain = 'secret' AND b.name = ?1 AND (b.item_id = ?2 OR o.from_item_id = ?2))",
        params![address, item],
        |r| r.get(0),
    )
}

fn credential_incarnation(conn: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT incarnation FROM credentials WHERE credential_id = ?1",
        [id],
        |r| r.get(0),
    )
    .optional()
}

fn secret_row(conn: &Connection, name: &str) -> rusqlite::Result<Option<(String, String)>> {
    conn.query_row(
        "SELECT incarnation, kind FROM agent_secrets WHERE name = ?1",
        [name],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

fn admit(
    conn: &Connection,
    access: &CopiesListAccess<'_>,
) -> rusqlite::Result<Result<(), serde_json::Value>> {
    if !(access.before_deadline)() {
        return Ok(Err(SecretError::PairingUnavailable.body()));
    }
    if matches!(access.caller, CopiesListCaller::Phone(_, None)) {
        return Ok(Err(SecretError::PhoneNotRegistered.body()));
    }
    if let Some(refusal) = store_agent_secrets::serving_home_role_conn(conn).phone_deposit_refusal()
    {
        return Ok(Err(refusal.unwrap_or_else(|error| error.body())));
    }
    if matches!(access.caller, CopiesListCaller::Terminal)
        && !access.has_machine
        && fleet_records::secrets::permission_mode_is_fleet(conn)?
    {
        return Ok(Err(SecretError::StoreError.body()));
    }
    if let CopiesListCaller::Phone(device, Some(pairing)) = access.caller {
        if store_agent_secrets::phone::stored_keys(conn, device.fingerprint, &pairing.id)?.is_none()
        {
            return Ok(Err(SecretError::PhoneNotRegistered.body()));
        }
    }
    Ok(Ok(()))
}
