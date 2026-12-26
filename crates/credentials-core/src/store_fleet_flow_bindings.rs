//! Store reads for automation grant bindings. A binding is one manifest entry of one install:
//! (`install_id`, entry `name`). These reads list the binding's active preparations and the
//! name and provider an accepted row was prepared under, so the guard can decide which record
//! a new preparation replaces and which other sources hold the same selector.

use rusqlite::params;
use serde_json::Value;

use super::{sql_i64, FleetRecordTransaction};
use crate::agent_secret::FlowIdentity;

/// A flow preparation that can still be delivered: active, not cancelled, and inside its
/// delivery window, or delivered in time and still waiting for its check.
pub(crate) struct ActiveFlowPreparation {
    pub record_id: String,
    pub binding_name: String,
    pub provider: Option<String>,
    /// The flow holder the single prepared row signs.
    pub flow: FlowIdentity,
    /// The record ids the payload's `replaces` names.
    pub replaces: Vec<String>,
}

/// The flow holder of a payload row, as signed.
pub(crate) fn holder_flow(holder: &Value) -> Option<FlowIdentity> {
    if holder["kind"] != "flow" {
        return None;
    }
    Some(FlowIdentity {
        flow_id: holder["flow_id"].as_str()?.to_owned(),
        install_id: holder["install_id"].as_str()?.to_owned(),
        version: holder["version"].as_u64()?,
        code_hash: holder["code_hash"].as_str()?.to_owned(),
    })
}

impl FleetRecordTransaction<'_, '_> {
    /// Whether the store has the secret permission tables. A store one migration behind has
    /// no preparations or accepted secret grants, so binding checks find nothing there.
    pub(crate) fn secret_permission_tables_present(&self) -> rusqlite::Result<bool> {
        Ok(crate::store::read_schema_version(self.tx)?
            >= crate::store::SECRET_PERMISSION_SCHEMA_VERSION)
    }

    /// Every flow preparation, of `install_id` or of every install, that a delivery could
    /// still apply at `now`.
    pub(crate) fn active_flow_preparations(
        &self,
        install_id: Option<&str>,
        now: u64,
    ) -> rusqlite::Result<Vec<ActiveFlowPreparation>> {
        let mut stmt = self.tx.prepare(concat!(
            "SELECT record_id, binding_name, resolved_provider, payload FROM secret_prepared_records p
             WHERE active = 1 AND flow_install_id IS NOT NULL
               AND (?1 IS NULL OR flow_install_id = ?1) AND (deliver_until_ms >= ?2 OR ",
            prepared_record_waits!("p"),
            ")
               AND NOT EXISTS (SELECT 1 FROM secret_prepared_cancellations c
                               WHERE c.record_id = p.record_id)
             ORDER BY record_id",
        ))?;
        let rows = stmt
            .query_map(params![install_id, sql_i64(now)?], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|(record_id, binding_name, provider, payload)| {
                let payload: Value = serde_json::from_slice(&payload)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                // Flow preparations are minted with exactly one flow-held row.
                let flow = match payload["rows"].as_array().map(Vec::as_slice) {
                    Some([row]) => holder_flow(&row["holder"]),
                    _ => None,
                }
                .ok_or(rusqlite::Error::InvalidQuery)?;
                let replaces = payload["replaces"]
                    .as_array()
                    .map(|ids| {
                        ids.iter()
                            .map(|id| id.as_str().map(str::to_owned))
                            .collect::<Option<Vec<_>>>()
                    })
                    .unwrap_or(Some(Vec::new()))
                    .ok_or(rusqlite::Error::InvalidQuery)?;
                Ok(ActiveFlowPreparation {
                    record_id,
                    binding_name,
                    provider,
                    flow,
                    replaces,
                })
            })
            .collect()
    }

    /// The binding name and resolved provider an accepted row was prepared under. They stay
    /// with the accepted row, so they outlive the preparation.
    pub(crate) fn accepted_secret_binding(
        &self,
        id: &str,
        row: &str,
    ) -> rusqlite::Result<Option<(String, Option<String>)>> {
        use rusqlite::OptionalExtension;
        self.tx
            .query_row(
                "SELECT binding_name, resolved_provider FROM fleet_secret_grant_use
                 WHERE grant_id = ?1 AND row_key = ?2",
                params![id, row],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }
}
