use std::collections::BTreeSet;

use cingulate_grant::{GrantPayload, SecretDestination, SecretKind};
use claustrum_providers::catalog::ProviderCatalog;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use super::{
    decode, encode, sql_i64, AcceptedGrant, FleetRecordTransaction, RecordAnswer, RecordKey,
};
use crate::agent_secret::{FlowIdentity, SecretScope, UseTarget};
use crate::fleet_record_guard::{
    secret_permission::secret_destination, signed_scope, BuiltSecretPermission,
};
use crate::store::flow_entries::{EntryPin, FlowProvider};
use crate::store::secret_coverage::{self, covered_column, Coverage};
use crate::store::{
    read_schema_version, SECRET_GRANT_SIGN_IN_SCHEMA_VERSION, SECRET_PERMISSION_SCHEMA_VERSION,
};

/// Whether the store has the secret permission tables. A binary must still read,
/// serve and remove on a store one migration behind; such a store holds no
/// preparations or accepted fleet secret grants and is in forwarded mode, so callers
/// skip those tables instead of failing on them.
pub(in crate::store) fn secret_permission_schema_present(
    conn: &Connection,
) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= SECRET_PERMISSION_SCHEMA_VERSION)
}

/// Whether the store records which local grants also cover signing in. On a store from before
/// that, none does.
pub(in crate::store) fn grant_sign_in_present(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= SECRET_GRANT_SIGN_IN_SCHEMA_VERSION)
}

/// The SQL expression for a `secret_grants` row's mark that it covers signing in.
pub(in crate::store) fn grant_sign_in_column(conn: &Connection) -> rusqlite::Result<&'static str> {
    Ok(if grant_sign_in_present(conn)? {
        "sign_in"
    } else {
        "0 + 0"
    })
}

pub(in crate::store) fn invalidate_secret_incarnation(
    conn: &Connection,
    name: &str,
    incarnation: &str,
) -> rusqlite::Result<()> {
    if !secret_permission_schema_present(conn)? {
        return Ok(());
    }
    conn.execute(
        "UPDATE secret_prepared_records SET active = 0
         WHERE active = 1 AND credential_id IS NULL AND binding_name = ?1 AND incarnation = ?2",
        params![name, incarnation],
    )?;
    Ok(())
}

pub(in crate::store) fn invalidate_credential_pin(
    conn: &Connection,
    id: &str,
) -> rusqlite::Result<()> {
    if !secret_permission_schema_present(conn)? {
        return Ok(());
    }
    conn.execute(
        "UPDATE secret_prepared_records SET active = 0 WHERE active = 1 AND credential_id = ?1",
        [id],
    )?;
    conn.execute(
        "UPDATE fleet_secret_grant_use SET entry_replaced = 1 WHERE credential_id = ?1 AND entry_replaced = 0", [id],
    )?;
    Ok(())
}

/// Move the pin of these accepted rows, each a grant id and a row key, to the new material of
/// the key they already name. The signed record names the key by its id only, so it stays as
/// the person signed it and says nothing about the material.
///
/// The preparation behind each row moves too. After a recovery the vault accepts the same
/// record again from its preparation, and an old pin there would refuse it.
pub(in crate::store) fn carry_credential_pin(
    conn: &Connection,
    rows: &[(String, String)],
    pin: &EntryPin,
) -> rusqlite::Result<()> {
    for (grant, row) in rows {
        let moved = conn.execute(
            "UPDATE fleet_secret_grant_use
             SET incarnation = ?4, entry_fingerprint = ?5, entry_replaced = 0
             WHERE grant_id = ?1 AND row_key = ?2 AND credential_id = ?3",
            params![grant, row, pin.id, pin.incarnation, pin.fingerprint],
        )?;
        if moved != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        conn.execute(
            "UPDATE secret_prepared_records SET incarnation = ?3, entry_fingerprint = ?4
             WHERE record_id = ?1 AND credential_id = ?2",
            params![grant, pin.id, pin.incarnation, pin.fingerprint],
        )?;
    }
    Ok(())
}

pub(in crate::store) fn cancel_flow_preparations(
    conn: &Connection,
    install: &str,
    version: Option<i64>,
    now: i64,
) -> rusqlite::Result<()> {
    if !secret_permission_schema_present(conn)? {
        return Ok(());
    }
    super::join::end_flow(conn, install, version)?;
    conn.execute(
        "INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
         SELECT record_id, ?3 FROM secret_prepared_records
         WHERE active = 1 AND flow_install_id = ?1 AND (?2 IS NULL OR flow_version = ?2)",
        params![install, version, now],
    )?;
    conn.execute(
        "UPDATE secret_prepared_records SET active = 0
         WHERE active = 1 AND flow_install_id = ?1 AND (?2 IS NULL OR flow_version = ?2)",
        params![install, version],
    )?;
    Ok(())
}

pub(in crate::store) fn invalidate_connection_fence(
    conn: &Connection,
    flow: &FlowIdentity,
    name: &str,
    provider: &str,
) -> rusqlite::Result<()> {
    if !secret_permission_schema_present(conn)? {
        return Ok(());
    }
    conn.execute(
        "UPDATE secret_prepared_records SET active = 0 WHERE active = 1 AND flow_install_id = ?1
         AND (binding_name = ?2 OR (resolved_provider = ?3 AND flow_version = ?4
             AND json_extract(CAST(payload AS TEXT), '$.rows[0].holder.flow_id') = ?5
             AND json_extract(CAST(payload AS TEXT), '$.rows[0].holder.code_hash') = ?6))",
        params![
            flow.install_id,
            name,
            provider,
            sql_i64(flow.version)?,
            flow.flow_id,
            flow.code_hash
        ],
    )?;
    Ok(())
}

pub(crate) struct PreparedSecret {
    pub answer_request_id: Option<String>,
    pub binding_name: String,
    pub subject: SecretPin,
    pub destination: SecretDestination,
    pub resolved_provider: Option<String>,
    pub covered: Option<String>,
}

/// The destination a new record would sign today in place of `signed`. For an automation the
/// address that `signed` shows, if any, counts as the one it asked for.
pub(crate) fn expected_destination(
    scope: &SecretScope,
    signed: &SecretDestination,
    flow: bool,
) -> Option<SecretDestination> {
    if !flow {
        return secret_destination(scope).ok();
    }
    let shown = signed_scope(signed);
    let address = shown.as_ref().and_then(SecretScope::address);
    secret_destination(&scope.for_automation(address)?).ok()
}

pub(crate) enum PreparationReview<'a> {
    New,
    Copied(Option<&'a str>),
}

pub(crate) struct AcceptedSecretUse {
    pub binding: PreparedSecret,
    pub methods: Option<Vec<String>>,
    pub first_released: bool,
}

/// What the Secrets page shows about one accepted row's use here, whether or not it can
/// serve: the reviewed binding, its last served call and whether its destination drifted.
pub(crate) struct ListedSecretUse {
    pub binding_name: String,
    pub pin: SecretPin,
    pub destination: SecretDestination,
    pub methods: Option<Vec<String>>,
    pub last_use_ms: Option<i64>,
    pub destination_changed: bool,
    pub covered: Option<String>,
}

pub(in crate::store) fn permission_mode_is_fleet(conn: &Connection) -> rusqlite::Result<bool> {
    if !secret_permission_schema_present(conn)? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT mode = 'fleet' FROM secret_permission_state WHERE singleton = 1",
        [],
        |r| r.get(0),
    )
}

pub(in crate::store) fn decode_destination(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<SecretDestination> {
    let value: Value = decode(row, column)?;
    parse_destination(&value)
}

pub(in crate::store) fn parse_destination(value: &Value) -> rusqlite::Result<SecretDestination> {
    let kind = match value["kind"].as_str() {
        Some("agent_api_key") => SecretKind::AgentApiKey,
        Some("site_login") => SecretKind::SiteLogin,
        Some("local_program") => SecretKind::LocalProgram,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(SecretDestination {
        kind,
        r#use: value["use"].clone(),
        machine_id: value["machine_id"].as_str().map(str::to_owned),
    })
}

fn credential_destination_provider(
    catalog: ProviderCatalog<'_>,
    provider: Option<&str>,
    destination: &SecretDestination,
) -> Option<FlowProvider> {
    let provider = FlowProvider::by_key(catalog, provider?)?;
    let target = &destination.r#use;
    let host = target["host"].as_str()?;
    let location = target["location"].as_str()?;
    provider
        .allows_signed_use(host, location)
        .then_some(provider)
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum SecretPin {
    Secret(String),
    Credential(EntryPin),
}

impl SecretPin {
    fn read(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<Self> {
        Ok(match EntryPin::read_optional(row, first)? {
            Some(pin) => Self::Credential(pin),
            None => Self::Secret(row.get(first + 1)?),
        })
    }
}

#[derive(PartialEq, Eq)]
pub(crate) enum SubjectStatus {
    Current,
    Missing,
    Changed,
    DestinationChanged,
    CoverageUnavailable,
}

pub(crate) fn secret_scope(
    conn: &Connection,
    name: &str,
) -> rusqlite::Result<Option<(String, SecretScope)>> {
    conn.query_row(
        "SELECT incarnation, kind, host, path_prefix, location, origin, scope_json
         FROM agent_secrets WHERE name = ?1 AND state = 'active'",
        [name],
        |r| {
            let scope = SecretScope::from_columns(
                &r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?.as_deref(),
                r.get::<_, Option<String>>(3)?.as_deref(),
                r.get::<_, Option<String>>(4)?.as_deref(),
                r.get::<_, Option<String>>(5)?.as_deref(),
                r.get::<_, Option<String>>(6)?.as_deref(),
            );
            let incarnation: String = r.get(0)?;
            Ok(scope.ok().map(|scope| (incarnation, scope)))
        },
    )
    .optional()?
    .flatten()
    // No card and no permission may name the password of another computer.
    .map(|(incarnation, scope)| {
        let usable = !matches!(scope, SecretScope::LocalProgram { .. })
            || crate::store::local_programs::usable_here(conn, &incarnation)?;
        Ok(usable.then_some((incarnation, scope)))
    })
    .transpose()
    .map(Option::flatten)
}

impl FleetRecordTransaction<'_, '_> {
    /// [`EncryptedStore::port_rule_unsupported`] in this transaction.
    pub(crate) fn port_rule_unsupported(&self, scope: &SecretScope) -> rusqlite::Result<bool> {
        self.store.port_rule_unsupported(self.tx, scope)
    }

    /// [`EncryptedStore::takes_port_rules`] in this transaction.
    pub(crate) fn takes_port_rules(&self) -> rusqlite::Result<bool> {
        self.store.takes_port_rules(self.tx)
    }

    /// An hour chosen on a Fonso's approval card has a strict start if the card reserved its
    /// id under `grant.hour`. After cleanup, the kept preparation still points to a card but
    /// cannot distinguish an hour timed at the press from an older, pre-timed option. Treat
    /// either as strict so cleanup cannot make a press-timed hour serve before it starts.
    pub(super) fn has_strict_secret_grant_start(&self, key: &RecordKey) -> rusqlite::Result<bool> {
        if !secret_permission_schema_present(self.tx)? {
            return Ok(false);
        }
        Ok(self
            .tx
            .query_row(
                "SELECT c.request_id IS NULL OR COALESCE(
                      json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.grant_id') = p.record_id, 0)
                 FROM secret_prepared_records p LEFT JOIN secret_agent_cards c USING (request_id)
                 WHERE p.record_id = ?1 AND p.record_digest = ?2 AND p.request_id IS NOT NULL
                   AND p.generation IS NOT NULL AND p.flow_install_id IS NULL",
                params![key.id, key.digest],
                |row| row.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    /// The preparation behind a delivered record, which must match it byte for byte. A
    /// preparation counts only while it is active and in its delivery window, except for a
    /// record this vault had `accepted_before` a recovery: accepting it the first time used
    /// up its preparation and its card's answer.
    pub(crate) fn prepared_secret(
        &self,
        key: &RecordKey,
        record: &[u8],
        payload_digest: &str,
        payload: &[u8],
        now: u64,
        accepted_before: bool,
    ) -> rusqlite::Result<Option<PreparedSecret>> {
        self.tx
            .query_row(
                "SELECT CASE WHEN flow_install_id IS NULL AND NOT ?7 THEN request_id END, binding_name,
                        credential_id, incarnation, entry_fingerprint, entry_replaced, destination, resolved_provider,
                        covered
             FROM secret_prepared_records WHERE record_id = ?1 AND record_digest = ?2
                AND payload_digest = ?3 AND record = ?4 AND payload = ?5
                AND (?7 OR (active = 1 AND deliver_until_ms >= ?6))
                AND NOT EXISTS (SELECT 1 FROM secret_prepared_cancellations WHERE record_id = ?1)",
                params![
                    key.id,
                    key.digest,
                    payload_digest,
                    record,
                    payload,
                    sql_i64(now)?,
                    accepted_before
                ],
                |row| {
                    Ok(PreparedSecret {
                        answer_request_id: row.get(0)?,
                        binding_name: row.get(1)?,
                        subject: SecretPin::read(row, 2)?,
                        destination: decode_destination(row, 6)?,
                        resolved_provider: row.get(7)?,
                        covered: covered_column(row, 8)?,
                    })
                },
            )
            .optional()
    }

    pub(crate) fn permission_mode_is_fleet(&self) -> rusqlite::Result<bool> {
        permission_mode_is_fleet(self.tx)
    }

    pub(crate) fn current_secret_scope(
        &self,
        name: &str,
    ) -> rusqlite::Result<Option<(String, SecretScope)>> {
        secret_scope(self.tx, name)
    }

    pub(crate) fn current_credential_pin(
        &self,
        id: &str,
        provider: FlowProvider,
        catalog: ProviderCatalog<'_>,
        active_only: bool,
    ) -> rusqlite::Result<Option<EntryPin>> {
        Ok(self
            .store
            .local_flow_entry(self.tx, id, active_only)?
            .filter(|(_, kind)| {
                FlowProvider::for_entry(catalog, id, *kind)
                    .is_some_and(|resolved| resolved.key == provider.key)
            })
            .map(|(pin, _)| pin))
    }

    pub(crate) fn subject_status(
        &self,
        prepared: &PreparedSecret,
        catalog: ProviderCatalog<'_>,
        active_only: bool,
    ) -> rusqlite::Result<SubjectStatus> {
        let destination_matches = match &prepared.subject {
            SecretPin::Secret(incarnation) => {
                let Some((current, scope)) = self.current_secret_scope(&prepared.binding_name)?
                else {
                    return Ok(SubjectStatus::Missing);
                };
                if current != *incarnation {
                    return Ok(SubjectStatus::Changed);
                }
                return Ok(
                    match self.secret_coverage(
                        incarnation,
                        &scope,
                        &prepared.destination,
                        prepared.covered.as_deref(),
                        None,
                    )? {
                        Coverage::Available { .. } => SubjectStatus::Current,
                        Coverage::Changed => SubjectStatus::DestinationChanged,
                        Coverage::Unavailable => SubjectStatus::CoverageUnavailable,
                    },
                );
            }
            SecretPin::Credential(pin) => {
                let Some(provider) = prepared
                    .resolved_provider
                    .as_deref()
                    .and_then(|key| FlowProvider::by_key(catalog, key))
                else {
                    return Ok(SubjectStatus::Changed);
                };
                let Some((current, kind)) =
                    self.store.local_flow_entry(self.tx, &pin.id, active_only)?
                else {
                    return Ok(SubjectStatus::Missing);
                };
                if current != *pin
                    || FlowProvider::for_entry(catalog, &pin.id, kind)
                        .is_none_or(|resolved| resolved.key != provider.key)
                {
                    return Ok(SubjectStatus::Changed);
                }
                credential_destination_provider(catalog, Some(provider.key), &prepared.destination)
                    .is_some()
            }
        };
        Ok(if destination_matches {
            SubjectStatus::Current
        } else {
            SubjectStatus::DestinationChanged
        })
    }

    pub(crate) fn secret_coverage(
        &self,
        incarnation: &str,
        live: &SecretScope,
        signed: &SecretDestination,
        covered: Option<&str>,
        target: Option<&UseTarget>,
    ) -> rusqlite::Result<Coverage> {
        if !secret_coverage::has_set(covered) {
            return Ok(Coverage::Unavailable);
        }
        let Some(reviewed) = signed_scope(signed).filter(|_| signed.machine_id.is_none()) else {
            return Ok(Coverage::Changed);
        };
        secret_coverage::check(self.tx, incarnation, live, Some(&reviewed), covered, target)
    }

    pub(crate) fn listed_secret_coverage(
        &self,
        incarnation: &str,
        live: &SecretScope,
        destination: &SecretDestination,
        covered: Option<&str>,
    ) -> rusqlite::Result<secret_coverage::ListedCoverage> {
        let Some(reviewed) = signed_scope(destination).filter(|_| destination.machine_id.is_none())
        else {
            return Ok(secret_coverage::ListedCoverage::default());
        };
        secret_coverage::listed(self.tx, incarnation, live, Some(&reviewed), covered)
    }

    pub(crate) fn accepted_secret_covered(
        &self,
        id: &str,
        row: &str,
        incarnation: &str,
    ) -> rusqlite::Result<Option<String>> {
        self.tx.query_row(
            "SELECT covered FROM fleet_secret_covered WHERE grant_id = ?1 AND row_key = ?2 AND incarnation = ?3",
            params![id, row, incarnation], |row| covered_column(row, 0),
        ).optional().map(Option::flatten)
    }

    pub(crate) fn effective_secret_scope(
        &self,
        incarnation: &str,
        live: &SecretScope,
        reviewed: Option<&SecretScope>,
        covered: Option<&str>,
    ) -> rusqlite::Result<Option<SecretScope>> {
        secret_coverage::effective_scope(self.tx, incarnation, live, reviewed, covered)
    }

    /// Remember observed drift even when there is no verified container or use call yet.
    pub(crate) fn hold_changed_secret_destinations(
        &self,
        fleet: &str,
        now: u64,
        catalog: ProviderCatalog<'_>,
    ) -> rusqlite::Result<()> {
        let mut stmt = self.tx.prepare(concat!(
            "SELECT record_id, NULL, binding_name, credential_id, incarnation, entry_fingerprint,
                    entry_replaced, destination, resolved_provider, covered
             FROM secret_prepared_records WHERE active = 1 AND (deliver_until_ms >= ?1 OR ",
            prepared_record_waits!("secret_prepared_records"),
            ")
             UNION ALL
             SELECT u.grant_id, u.row_key, u.binding_name, u.credential_id, u.incarnation,
                     u.entry_fingerprint, u.entry_replaced, u.destination, u.resolved_provider, c.covered
             FROM fleet_secret_grant_use u JOIN fleet_accepted_grants g ON g.grant_id = u.grant_id
              LEFT JOIN fleet_secret_covered c USING (grant_id, row_key, incarnation)
             WHERE g.fleet_id = ?2 AND u.destination_changed = 0 AND (g.expires_at_ms IS NULL OR g.expires_at_ms > ?1)",
        ))?;
        let rows = stmt
            .query_map(params![sql_i64(now)?, fleet], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    SecretPin::read(r, 3)?,
                    decode_destination(r, 7)?,
                    r.get::<_, Option<String>>(8)?,
                    covered_column(r, 9)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (id, row, name, pin, destination, provider, covered) in rows {
            let changed = match pin {
                SecretPin::Credential(pin) => {
                    let signed_use_unavailable =
                        credential_destination_provider(catalog, provider.as_deref(), &destination)
                            .is_none();
                    if !signed_use_unavailable || row.is_none() {
                        signed_use_unavailable
                    } else if let Some(provider) = provider
                        .as_deref()
                        .and_then(|key| FlowProvider::by_key(catalog, key))
                    {
                        // Missing providers, broken associations, and stale pins are not drift.
                        self.current_credential_pin(&pin.id, provider, catalog, true)?
                            .as_ref()
                            == Some(&pin)
                    } else {
                        false
                    }
                }
                SecretPin::Secret(incarnation) => {
                    if let Some((current, scope)) = self.current_secret_scope(&name)? {
                        current == incarnation
                            && self.secret_coverage(
                                &incarnation,
                                &scope,
                                &destination,
                                covered.as_deref(),
                                None,
                            )? == Coverage::Changed
                    } else {
                        false
                    }
                }
            };
            if changed {
                if let Some(row) = row {
                    self.hold_changed_secret_use(&id, &row)?;
                } else {
                    self.deactivate_preparation(&id)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn deactivate_preparation(&self, record_id: &str) -> rusqlite::Result<()> {
        self.tx.execute(
            "UPDATE secret_prepared_records SET active = 0 WHERE record_id = ?1 AND active = 1",
            [record_id],
        )?;
        Ok(())
    }

    pub(crate) fn save_secret_preparation(
        &self,
        record: &BuiltSecretPermission,
        pin: &SecretPin,
        binding_name: &str,
        provider: Option<&str>,
        flow: Option<&FlowIdentity>,
        request: Option<(&str, u64)>,
    ) -> rusqlite::Result<()> {
        self.save_secret_preparation_with_review(
            record,
            pin,
            binding_name,
            provider,
            flow,
            request,
            PreparationReview::New,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn save_secret_preparation_with_review(
        &self,
        record: &BuiltSecretPermission,
        pin: &SecretPin,
        binding_name: &str,
        provider: Option<&str>,
        flow: Option<&FlowIdentity>,
        request: Option<(&str, u64)>,
        review: PreparationReview<'_>,
    ) -> rusqlite::Result<()> {
        let (incarnation, credential) = match pin {
            SecretPin::Secret(incarnation) => (incarnation, None),
            SecretPin::Credential(pin) => (&pin.incarnation, Some(pin)),
        };
        let covered = match review {
            PreparationReview::Copied(covered) => covered.map(str::to_owned),
            PreparationReview::New if credential.is_none() => {
                let Some((current, scope)) = self.current_secret_scope(binding_name)? else {
                    return Err(rusqlite::Error::InvalidQuery);
                };
                let Some(reviewed) =
                    signed_scope(&record.destination).filter(|_| current == *incarnation)
                else {
                    return Err(rusqlite::Error::InvalidQuery);
                };
                secret_coverage::snapshot(self.tx, incarnation, &scope, Some(&reviewed))?
            }
            PreparationReview::New => None,
        };
        self.tx.execute(
            "INSERT INTO secret_prepared_records
             (record_id, record_digest, payload_digest, record, payload, deliver_until_ms,
              request_id, generation, incarnation, credential_id, entry_fingerprint, entry_replaced,
               binding_name, destination, resolved_provider, flow_install_id, flow_version, covered)
              VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                record.record_id,
                record.record_digest,
                record.payload_digest,
                record.record_bytes,
                record.payload_bytes,
                record.deliver_until_ms,
                request.map(|r| r.0),
                request.map(|r| sql_i64(r.1)).transpose()?,
                incarnation,
                credential.map(|p| &p.id),
                credential.map(|p| &p.fingerprint),
                credential.map(|p| p.replaced),
                binding_name,
                encode(&record.destination)?,
                provider,
                flow.map(|f| &f.install_id),
                flow.map(|f| sql_i64(f.version)).transpose()?,
                covered,
            ],
        )?;
        Ok(())
    }

    /// The request id a flow preparation's reply names, assigned the first time a reply is
    /// built for it, so a repeat request returns the same id while the preparation is
    /// active. `None` when `record_id` is not a flow preparation.
    pub(crate) fn flow_preparation_request_id(
        &self,
        record_id: &str,
        fresh: impl FnOnce() -> Option<String>,
    ) -> rusqlite::Result<Option<String>> {
        let current: Option<Option<String>> = self
            .tx
            .query_row(
                "SELECT request_id FROM secret_prepared_records
                 WHERE record_id = ?1 AND flow_install_id IS NOT NULL",
                [record_id],
                |r| r.get(0),
            )
            .optional()?;
        match current {
            None => Ok(None),
            Some(Some(id)) => Ok(Some(id)),
            Some(None) => {
                let Some(id) = fresh() else {
                    return Err(rusqlite::Error::InvalidQuery);
                };
                self.tx.execute(
                    "UPDATE secret_prepared_records SET request_id = ?2
                     WHERE record_id = ?1 AND flow_install_id IS NOT NULL AND request_id IS NULL",
                    params![record_id, id],
                )?;
                Ok(Some(id))
            }
        }
    }

    /// The reviewed destination of the preparation with this record id, whatever its digest
    /// or state.
    pub(crate) fn prepared_destination(
        &self,
        record_id: &str,
    ) -> rusqlite::Result<Option<SecretDestination>> {
        self.tx
            .query_row(
                "SELECT destination FROM secret_prepared_records WHERE record_id = ?1",
                [record_id],
                |r| decode_destination(r, 0),
            )
            .optional()
    }

    pub(crate) fn previous_flow_preparation(
        &self,
        install_id: &str,
        name: &str,
    ) -> rusqlite::Result<Option<(u64, BuiltSecretPermission)>> {
        self.tx.query_row(
            "SELECT flow_version, record_id, record_digest, payload_digest, record, payload,
                    deliver_until_ms, destination
             FROM secret_prepared_records WHERE flow_install_id = ?1 AND binding_name = ?2 AND active = 1
               AND NOT EXISTS (SELECT 1 FROM secret_prepared_cancellations WHERE record_id = secret_prepared_records.record_id)",
            params![install_id, name], |r| Ok((super::get_sql_uint(r, 0)?, BuiltSecretPermission {
                record_id: r.get(1)?, record_digest: r.get(2)?, payload_digest: r.get(3)?,
                record_bytes: r.get(4)?, payload_bytes: r.get(5)?, deliver_until_ms: r.get(6)?,
                expires_at_ms: None, destination: decode_destination(r, 7)?,
            })),
        ).optional()
    }

    pub(crate) fn deactivate_older_agent_preparations(
        &self,
        agent: &str,
        name: &str,
        incarnation: &str,
        request_id: &str,
        generation: u64,
    ) -> rusqlite::Result<bool> {
        let generation = sql_i64(generation)?;
        let newer: bool = self.tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM secret_prepared_records
              WHERE binding_name = ?1 AND generation > ?2 AND incarnation = ?4
                AND flow_install_id IS NULL
                AND json_extract(CAST(payload AS TEXT), '$.rows[0].holder.agent_id') = ?3)",
            params![name, generation, agent, incarnation],
            |r| r.get(0),
        )?;
        if newer {
            return Ok(false);
        }
        self.tx.execute(
            "UPDATE secret_prepared_records SET active = 0
             WHERE active = 1 AND binding_name = ?1 AND generation <= ?2 AND flow_install_id IS NULL AND incarnation = ?5
               AND (generation < ?2 OR request_id IS NOT ?4)
               AND json_extract(CAST(payload AS TEXT), '$.rows[0].holder.agent_id') = ?3",
            params![name, generation, agent, request_id, incarnation],
        )?;
        Ok(true)
    }

    /// Whether a local connection of this flow holds the name or the provider: a grant, or with
    /// `pending_at` also a request that waits for its approval at that time. A request for a key
    /// that was replaced since can't be approved, so it holds nothing.
    pub(crate) fn connection_holds_fence(
        &self,
        flow: &FlowIdentity,
        name: &str,
        provider: Option<&str>,
        pending_at: Option<i64>,
    ) -> rusqlite::Result<bool> {
        let version = sql_i64(flow.version)?;
        let granted: bool = self.tx.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM flow_entry_grants WHERE connect_ref IS NOT NULL AND flow_install_id = ?1
                   AND (name = ?2 OR (provider = ?3 AND flow_id = ?4 AND flow_version = ?5 AND flow_code_hash = ?6))
             )", params![flow.install_id, name, provider, flow.flow_id, version, flow.code_hash],
            |r| r.get(0),
        )?;
        let Some(now) = pending_at.filter(|_| !granted) else {
            return Ok(granted);
        };
        let mut requests = self.tx.prepare(
            "SELECT credential_id, incarnation, fingerprint, replaced FROM flow_entry_requests
               WHERE (connect_ref IS NOT NULL OR bound_connect_ref IS NOT NULL) AND flow_install_id = ?1
               AND consumed = 0 AND request_expires_at_ms > ?7
               AND (name = ?2 OR (provider = ?3 AND flow_id = ?4 AND flow_version = ?5 AND flow_code_hash = ?6))",
        )?;
        let mut rows = requests.query(params![
            flow.install_id,
            name,
            provider,
            flow.flow_id,
            version,
            flow.code_hash,
            now
        ])?;
        while let Some(row) = rows.next()? {
            let replaced = match EntryPin::read_optional(row, 0)? {
                Some(pin) => self.store.flow_pin_is_replaced(self.tx, &pin)?,
                None => false,
            };
            if !replaced {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The ids of the accepted grants that were reviewed for exactly this saved secret. A
    /// grant for a credential keeps the credential's own pin and never counts.
    pub(crate) fn grants_of_secret(&self, incarnation: &str) -> rusqlite::Result<BTreeSet<String>> {
        let mut stmt = self.tx.prepare(
            "SELECT grant_id FROM fleet_secret_grant_use
             WHERE incarnation = ?1 AND credential_id IS NULL",
        )?;
        let ids = stmt.query_map([incarnation], |row| row.get(0))?;
        ids.collect()
    }

    /// The ids of the accepted grants for this key under Sign-ins & keys, whichever of its
    /// values they were reviewed for.
    pub(crate) fn grants_of_credential(&self, id: &str) -> rusqlite::Result<BTreeSet<String>> {
        let mut stmt = self
            .tx
            .prepare("SELECT grant_id FROM fleet_secret_grant_use WHERE credential_id = ?1")?;
        let ids = stmt.query_map([id], |row| row.get(0))?;
        ids.collect()
    }

    /// The accepted rows, each a grant id and a row key, that hold exactly this pin and that
    /// neither a replacement of the key nor a change of the destination has stopped.
    pub(crate) fn uses_with_pin(
        &self,
        pin: &EntryPin,
    ) -> rusqlite::Result<BTreeSet<(String, String)>> {
        let mut stmt = self.tx.prepare(
            "SELECT grant_id, row_key FROM fleet_secret_grant_use
             WHERE credential_id = ?1 AND incarnation = ?2 AND entry_fingerprint = ?3
               AND entry_replaced = 0 AND destination_changed = 0",
        )?;
        let rows = stmt.query_map(params![pin.id, pin.incarnation, pin.fingerprint], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        rows.collect()
    }

    /// Whether an accepted row is for a key under Sign-ins & keys that was replaced or removed
    /// since, so that a use is refused until the person approves the new key.
    pub(in crate::store) fn accepted_key_is_replaced(
        &self,
        id: &str,
        row: &str,
    ) -> rusqlite::Result<bool> {
        let pin = self
            .tx
            .query_row(
                "SELECT credential_id, incarnation, entry_fingerprint, entry_replaced
                 FROM fleet_secret_grant_use WHERE grant_id = ?1 AND row_key = ?2",
                params![id, row],
                |r| EntryPin::read_optional(r, 0),
            )
            .optional()?
            .flatten();
        match pin {
            Some(pin) => self.store.flow_pin_is_replaced(self.tx, &pin),
            None => Ok(false),
        }
    }

    /// The ids of the accepted grants whose saved secret, or whose key under Sign-ins & keys, is
    /// gone. A damaged one still counts as there. So does a key that was replaced: its grant
    /// stays listed until a person approves the new key or removes the grant.
    pub(crate) fn grants_of_missing_secrets(&self) -> rusqlite::Result<BTreeSet<String>> {
        let mut stmt = self.tx.prepare(
            "SELECT u.grant_id FROM fleet_secret_grant_use u
             WHERE (u.credential_id IS NULL
                    AND NOT EXISTS (SELECT 1 FROM agent_secrets s WHERE s.incarnation = u.incarnation))
                OR (u.credential_id IS NOT NULL
                    AND NOT EXISTS (SELECT 1 FROM credentials c WHERE c.credential_id = u.credential_id))",
        )?;
        let ids = stmt.query_map([], |row| row.get(0))?;
        ids.collect()
    }

    pub(crate) fn accepted_secret_use(
        &self,
        id: &str,
        row: &str,
    ) -> rusqlite::Result<Option<AcceptedSecretUse>> {
        self.tx.query_row(
            "SELECT binding_name, credential_id, incarnation, entry_fingerprint, entry_replaced,
                    destination, resolved_provider, methods, first_released, c.covered
             FROM fleet_secret_grant_use u LEFT JOIN fleet_secret_covered c USING (grant_id, row_key, incarnation)
             WHERE grant_id = ?1 AND row_key = ?2 AND destination_changed = 0",
            params![id, row], |r| Ok(AcceptedSecretUse {
                binding: PreparedSecret {
                    answer_request_id: None, binding_name: r.get(0)?, subject: SecretPin::read(r, 1)?,
                    destination: decode_destination(r, 5)?, resolved_provider: r.get(6)?,
                    covered: covered_column(r, 9)?,
                },
                 methods: if r.get::<_, Option<String>>(7)?.is_some() { Some(decode(r, 7)?) } else { None },
                 first_released: r.get(8)?,
            }),
        ).optional()
    }

    /// The methods the accepted signed row allows, as stored at acceptance; `None` when the
    /// row signs no method list. Unlike [`Self::accepted_secret_use`] this also reads a row
    /// held for a changed destination, since such a row is still listed and removable.
    pub(crate) fn accepted_secret_methods(
        &self,
        id: &str,
        row: &str,
    ) -> rusqlite::Result<Option<Vec<String>>> {
        let stored: Option<Option<String>> = self
            .tx
            .query_row(
                "SELECT methods FROM fleet_secret_grant_use WHERE grant_id = ?1 AND row_key = ?2",
                params![id, row],
                |r| r.get(0),
            )
            .optional()?;
        stored
            .flatten()
            .map(|text| {
                serde_json::from_str(&text).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })
            })
            .transpose()
    }

    pub(crate) fn hold_changed_secret_use(&self, id: &str, row: &str) -> rusqlite::Result<()> {
        self.tx.execute(
            "UPDATE fleet_secret_grant_use SET destination_changed = 1
             WHERE grant_id = ?1 AND row_key = ?2 AND destination_changed = 0",
            params![id, row],
        )?;
        Ok(())
    }

    pub(crate) fn mark_secret_use(&self, id: &str, row: &str, now: i64) -> rusqlite::Result<()> {
        if self.tx.execute(
            "UPDATE fleet_secret_grant_use SET first_released=1, last_use_ms=?3
             WHERE grant_id=?1 AND row_key=?2 AND destination_changed=0",
            params![id, row, now],
        )? != 1
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(())
    }

    /// The use row of an accepted grant row for the Secrets page, including one held
    /// because its destination changed.
    pub(crate) fn listed_secret_use(
        &self,
        id: &str,
        row: &str,
    ) -> rusqlite::Result<Option<ListedSecretUse>> {
        self.tx
            .query_row(
                "SELECT binding_name, credential_id, incarnation, entry_fingerprint, entry_replaced,
                         destination, methods, last_use_ms, destination_changed, c.covered
                  FROM fleet_secret_grant_use u LEFT JOIN fleet_secret_covered c USING (grant_id, row_key, incarnation)
                  WHERE grant_id = ?1 AND row_key = ?2",
                params![id, row],
                |r| {
                    Ok(ListedSecretUse {
                        binding_name: r.get(0)?,
                        pin: SecretPin::read(r, 1)?,
                        destination: decode_destination(r, 5)?,
                        methods: if r.get::<_, Option<String>>(6)?.is_some() {
                            Some(decode(r, 6)?)
                        } else {
                            None
                        },
                        last_use_ms: r.get(7)?,
                        destination_changed: r.get(8)?,
                        covered: covered_column(r, 9)?,
                    })
                },
            )
            .optional()
    }

    /// Decline, settle locally, or withdraw a request generation without deleting its history.
    pub fn invalidate_secret_request_preparations(&self, request_id: &str) -> rusqlite::Result<()> {
        self.tx.execute(
            "UPDATE secret_prepared_records SET active = 0 WHERE request_id = ?1 AND active = 1",
            [request_id],
        )?;
        Ok(())
    }

    /// The containers that this card's answer named. An answer goes at the card's deadline,
    /// unless its container is held until it can be checked.
    pub(crate) fn pending_secret_answer_hashes(
        &self,
        request_id: &str,
    ) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.tx.prepare(
            "SELECT container_hash FROM secret_pending_answers
             WHERE request_id = ?1 AND container_hash IS NOT NULL",
        )?;
        let rows = stmt.query_map([request_id], |row| row.get(0))?;
        rows.collect()
    }

    /// Void the preparation tied to the exact rejected answer. The answer producer owns
    /// consuming the pending answer and advancing or replacing its request generation.
    pub(crate) fn invalidate_rejected_secret_answer(
        &self,
        key: &RecordKey,
        hash: &str,
    ) -> rusqlite::Result<()> {
        self.void_pinned_card_answer(key, Some(hash))?;
        self.tx.execute(
            "UPDATE secret_prepared_records SET active = 0
             WHERE record_id = ?1 AND record_digest = ?2 AND active = 1 AND flow_install_id IS NULL
               AND EXISTS (SELECT 1 FROM secret_pending_answers a
                           WHERE a.request_id = secret_prepared_records.request_id
                             AND a.container_hash = ?3)",
            params![key.id, key.digest, hash],
        )?;
        Ok(())
    }

    /// Accept the grant with the reviewed use its preparation keeps. `accepted_before` is as
    /// for [`Self::prepared_secret`].
    pub(crate) fn accept_secret_grant(
        &self,
        grant: &AcceptedGrant,
        payload: &GrantPayload,
        hash: &str,
        answer: &RecordAnswer,
        accepted_before: bool,
    ) -> rusqlite::Result<bool> {
        if !self.insert_accepted_grant(grant, hash, answer, crate::store::GrantProvenance::Card)? {
            return Ok(false);
        }
        for row in payload.rows() {
            let methods = row.methods().map(|methods| encode(&methods)).transpose()?;
            if self.tx.execute(
                "INSERT INTO fleet_secret_grant_use
                    (grant_id, row_key, destination, methods, incarnation, credential_id,
                     entry_fingerprint, entry_replaced, binding_name, resolved_provider)
                 SELECT record_id, ?2, destination, ?3, incarnation, credential_id,
                        entry_fingerprint, entry_replaced, binding_name, resolved_provider
                  FROM secret_prepared_records WHERE record_id = ?1 AND record_digest = ?4 AND (active = 1 OR ?5)",
                 params![grant.key.id, row.row_key(), methods, grant.key.digest, accepted_before],
            )? != 1
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
            if !accepted_before {
                self.tx.execute(
                    "INSERT INTO fleet_secret_covered (grant_id, row_key, incarnation, covered)
                     SELECT record_id, ?2, incarnation, covered FROM secret_prepared_records
                     WHERE record_id = ?1 AND credential_id IS NULL AND covered IS NOT NULL
                     ON CONFLICT (grant_id, row_key) DO NOTHING",
                    params![grant.key.id, row.row_key()],
                )?;
            }
        }
        self.tx.execute(
            "UPDATE secret_prepared_records SET active = 0 WHERE active = 1 AND (record_id = ?1 OR
              (flow_install_id IS NULL AND request_id = (SELECT request_id FROM secret_prepared_records
                WHERE record_id = ?1 AND flow_install_id IS NULL)))", [&grant.key.id],
        )?;
        self.discard_other_digests(&grant.key)?;
        self.suppress_accepted_grant(grant)?;
        Ok(true)
    }
}
