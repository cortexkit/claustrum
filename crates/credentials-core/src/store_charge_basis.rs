use super::*;
use crate::charge_basis::{CatalogCopy, ChargeAllowance, ChargeBasis, ResolvedChargeBasis};
use rusqlite::{Connection, Transaction};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct SyncChargeBasis {
    pub(super) basis: ChargeBasis,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) allowance: Option<ChargeAllowance>,
}

struct ChargeOverride {
    incarnation: String,
    basis: ChargeBasis,
    allowance: Option<ChargeAllowance>,
}

#[derive(Default)]
pub struct ChargeBasisInventory {
    pub catalog: Option<CatalogCopy>,
    overrides: BTreeMap<String, ChargeOverride>,
}

impl ChargeBasisInventory {
    pub fn override_for(&self, id: &str, incarnation: &str) -> Option<ChargeBasis> {
        self.overrides
            .get(id)
            .filter(|entry| entry.incarnation == incarnation)
            .map(|entry| entry.basis)
    }

    pub fn allowance_for(&self, id: &str, incarnation: &str) -> Option<&ChargeAllowance> {
        self.overrides
            .get(id)
            .filter(|entry| {
                entry.incarnation == incarnation && entry.basis == ChargeBasis::MeteredApi
            })?
            .allowance
            .as_ref()
    }

    pub fn resolve_row(
        &self,
        id: &str,
        incarnation: &str,
        provider_id: Option<&str>,
        tier: Option<&str>,
        method: Option<crate::ListAuthMethod>,
        now_ms: u64,
    ) -> Option<ResolvedChargeBasis> {
        crate::charge_basis::resolve(
            self.override_for(id, incarnation),
            self.catalog.as_ref().map(|copy| &copy.timelines),
            provider_id,
            tier,
            method,
            now_ms,
        )
    }
}

fn catalog_copy(conn: &rusqlite::Connection) -> rusqlite::Result<Option<CatalogCopy>> {
    conn.query_row(
        "SELECT rates_version, fetched_at_ms, timelines_json FROM catalog_charge_basis_copy WHERE singleton = 1",
        [],
        |row| {
            let json: String = row.get(2)?;
            let timelines = serde_json::from_str(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(error))
            })?;
            Ok(CatalogCopy { rates_version: get_sql_uint(row, 0)?, fetched_at_ms: get_sql_uint(row, 1)?, timelines })
        },
    ).optional()
}

pub(super) fn charge_basis_inventory(
    conn: &rusqlite::Connection,
    schema: u32,
) -> rusqlite::Result<ChargeBasisInventory> {
    if schema < CHARGE_BASIS_SCHEMA_VERSION {
        return Ok(ChargeBasisInventory::default());
    }
    let mut stmt = conn.prepare(if schema < CHARGE_ALLOWANCE_SCHEMA_VERSION {
        "SELECT credential_id, incarnation, basis, NULL, NULL FROM credential_charge_basis"
    } else {
        "SELECT credential_id, incarnation, basis, allowance_amount, allowance_unit FROM credential_charge_basis"
    })?;
    let mut overrides = BTreeMap::new();
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get::<_, String>(2)?,
            read_allowance(row, 3)?,
        ))
    })?;
    for row in rows {
        let (id, incarnation, basis, allowance) = row?;
        if let Some(basis) = ChargeBasis::from_wire(&basis) {
            overrides.insert(
                id,
                ChargeOverride {
                    incarnation,
                    basis,
                    allowance,
                },
            );
        }
    }
    Ok(ChargeBasisInventory {
        catalog: catalog_copy(conn)?,
        overrides,
    })
}

fn read_allowance(
    row: &rusqlite::Row<'_>,
    col: usize,
) -> rusqlite::Result<Option<ChargeAllowance>> {
    let Some(amount) = row.get::<_, Option<String>>(col)? else {
        return Ok(None);
    };
    ChargeAllowance::new(amount, row.get(col + 1)?)
        .map(Some)
        .map_err(|why| {
            rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Text, why.into())
        })
}

pub(super) fn previous_allowance(
    conn: &rusqlite::Connection,
    id: &str,
    expected: Option<&str>,
) -> rusqlite::Result<Option<ChargeAllowance>> {
    Ok(conn.query_row(
        "SELECT b.allowance_amount, b.allowance_unit FROM credential_charge_basis b \
         JOIN credentials c ON c.credential_id = b.credential_id AND c.incarnation = b.incarnation \
         WHERE b.credential_id = ?1 AND (?2 IS NULL OR b.incarnation = ?2) AND b.basis = 'metered_api'",
        rusqlite::params![id, expected], |row| read_allowance(row, 0),
    ).optional()?.flatten())
}

pub(super) fn sync_charge_setting(
    conn: &Connection,
    id: &str,
) -> rusqlite::Result<Option<SyncChargeBasis>> {
    let columns = if read_schema_version(conn)? >= CHARGE_ALLOWANCE_SCHEMA_VERSION {
        "b.allowance_amount, b.allowance_unit"
    } else {
        "NULL, NULL"
    };
    conn.query_row(
        &format!(
            "SELECT b.basis, {columns} FROM credential_charge_basis b
          JOIN credentials c ON c.credential_id = b.credential_id AND c.incarnation = b.incarnation
          WHERE b.credential_id = ?1"
        ),
        [id],
        |row| {
            let basis = ChargeBasis::from_wire(&row.get::<_, String>(0)?)
                .ok_or_else(|| rusqlite_err("invalid stored charge basis"))?;
            Ok(SyncChargeBasis {
                basis,
                allowance: read_allowance(row, 1)?,
            })
        },
    )
    .optional()
}

pub(super) fn write_charge_setting_tx(
    tx: &Transaction<'_>,
    id: &str,
    basis: Option<ChargeBasis>,
    allowance: Option<&ChargeAllowance>,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM credential_charge_basis WHERE credential_id = ?1",
        [id],
    )?;
    if let Some(basis) = basis {
        tx.execute(
            "INSERT INTO credential_charge_basis (credential_id, incarnation, basis, allowance_amount, allowance_unit)
             SELECT credential_id, incarnation, ?2, ?3, ?4 FROM credentials WHERE credential_id = ?1",
            rusqlite::params![id, basis.as_str(), allowance.map(ChargeAllowance::amount), allowance.map(ChargeAllowance::unit)],
        )?;
    }
    Ok(())
}

fn audit_setting(basis: Option<&str>, allowance: Option<&ChargeAllowance>) -> String {
    match (basis, allowance) {
        (Some(basis), Some(allowance)) => {
            format!("{basis}:{}:{}", allowance.amount(), allowance.unit())
        }
        (basis, _) => basis.unwrap_or_default().into(),
    }
}

pub fn charge_basis_inventory_read_only(
    path: &std::path::Path,
) -> Result<ChargeBasisInventory, StoreOpError> {
    let map = |error: rusqlite::Error| StoreOpError::from(StoreError::Backend(error.to_string()));
    let mut conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(map)?;
    let tx = conn.transaction().map_err(map)?;
    charge_basis_inventory(&tx, read_schema_version(&tx).map_err(map)?).map_err(map)
}

fn charge_basis_target(
    conn: &rusqlite::Connection,
    key: &MasterKey,
    id: &str,
    expected: Option<&str>,
) -> rusqlite::Result<Result<String, StoreOpError>> {
    let local = conn.query_row(
        "SELECT incarnation, record_version, envelope FROM credentials WHERE credential_id = ?1",
        [id], |row| Ok((row.get::<_, String>(0)?, get_sql_uint(row, 1)?, row.get::<_, Vec<u8>>(2)?)),
    ).optional()?;
    let Some((incarnation, version, sealed)) = local else {
        let remote = matches!(metadata_tables_for(conn, id)?, Some(MetadataTables::Remote))
            && match expected {
                None => true,
                Some(expected) => conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM remote_records WHERE credential_id = ?1 AND incarnation = ?2)",
                    [id, expected],
                    |row| row.get::<_, bool>(0),
                )?,
            };
        return Ok(Err(if remote {
            StoreOpError::ChargeBasisOverrideNotAllowed
        } else {
            StoreOpError::NotFound
        }));
    };
    if expected.is_some_and(|expected| expected != incarnation) {
        return Ok(Err(StoreOpError::NotFound));
    }
    if gateway::has_settings(conn, id)? {
        return Ok(Ok(incarnation));
    }
    let accepted = open_credential_envelope(
        key,
        &sealed,
        &RecordBinding {
            credential_id: id,
            record_version: version,
        },
    )
    .ok()
    .and_then(|plain| VaultRecord::decode(&plain).ok())
    .is_some_and(|record| record.kind == CredentialKind::ApiKey);
    Ok(if accepted {
        Ok(incarnation)
    } else {
        Err(StoreOpError::ChargeBasisOverrideNotAllowed)
    })
}

impl EncryptedStore {
    pub fn validate_charge_basis_target(
        &self,
        id: &str,
        expected: Option<&str>,
    ) -> Result<(), StoreOpError> {
        self.store
            .with_read(|conn| charge_basis_target(conn, &self.key, id, expected))?
            .map(|_| ())
    }
    pub fn confirm_catalog_copy(&self, rates_version: u64, now_ms: u64) {
        let mut confirmation = self
            .catalog_copy_confirmation
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((version, last)) = *confirmation {
            if version == rates_version && last > now_ms {
                return;
            }
        }
        *confirmation = Some((rates_version, now_ms));
    }

    pub fn catalog_copy_confirmed_at_ms(&self, copy: &CatalogCopy) -> u64 {
        let confirmation = self
            .catalog_copy_confirmation
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        copy.fetched_at_ms.max(
            confirmation
                .filter(|(version, _)| *version == copy.rates_version)
                .map_or(0, |(_, confirmed)| confirmed),
        )
    }

    pub fn charge_basis_inventory(&self) -> Result<ChargeBasisInventory, StoreOpError> {
        self.store
            .with_read(|conn| charge_basis_inventory(conn, read_schema_version(conn)?))
            .map_err(StoreOpError::from)
    }

    /// Read the version and fetch time together, without decoding the saved claims.
    pub fn catalog_copy_stamp(&self) -> Result<Option<(u64, u64)>, StoreOpError> {
        self.store
            .with_read(|conn| {
                conn.query_row(
                    "SELECT rates_version, fetched_at_ms FROM catalog_charge_basis_copy WHERE singleton = 1",
                    [],
                    |row| Ok((get_sql_uint(row, 0)?, get_sql_uint(row, 1)?)),
                )
                .optional()
            })
            .map_err(StoreOpError::from)
    }

    pub fn catalog_copy(&self) -> Result<Option<CatalogCopy>, StoreOpError> {
        self.store
            .with_read(catalog_copy)
            .map_err(StoreOpError::from)
    }

    pub fn save_catalog_copy(&self, copy: &CatalogCopy) -> Result<(), StoreOpError> {
        let body = serde_json::to_string(&copy.timelines)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let rates_version = i64::try_from(copy.rates_version)
            .map_err(|error| StoreOpError::Encode(error.to_string()))?;
        let fetched_at_ms = i64::try_from(copy.fetched_at_ms)
            .map_err(|error| StoreOpError::Encode(error.to_string()))?;
        self.fenced_write(|tx| {
            tx.execute(
                "INSERT INTO catalog_charge_basis_copy VALUES (1, ?1, ?2, ?3) \
                 ON CONFLICT(singleton) DO UPDATE SET rates_version = excluded.rates_version, \
                 fetched_at_ms = excluded.fetched_at_ms, timelines_json = excluded.timelines_json",
                rusqlite::params![rates_version, fetched_at_ms, body],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn set_charge_basis_approved(
        &self,
        id: &str,
        expected: Option<&str>,
        setting: (Option<ChargeBasis>, Option<&ChargeAllowance>),
        ctx: AuditCtx<'_>,
        approval: admin_approval::ApprovalGuard<'_>,
        (review, fence): (SyncChangeReview<'_>, IncarnationFence<'_>),
    ) -> Result<(), StoreOpError> {
        let (basis, allowance) = setting;
        self.fenced_write_or_refuse(|tx| {
            if let Err(error) = fence.check(tx, id)? {
                return Ok(Err(error));
            }
            if let Err(error) = review.prepare(self, tx, SyncName::Credential(id))? {
                return Ok(Err(error));
            }
            // A key can be replaced while the person is answering the prompt.
            let incarnation = match charge_basis_target(tx, &self.key, id, expected)? {
                Ok(incarnation) => incarnation,
                Err(error) => return Ok(Err(error)),
            };
            // An ineligible row must refuse even when no approver is reachable.
            if let Err(error) = approval.check(self, tx)? {
                return Ok(Err(error));
            }
            let old = tx.query_row(
                "SELECT basis, allowance_amount, allowance_unit FROM credential_charge_basis WHERE credential_id = ?1 AND incarnation = ?2",
                rusqlite::params![id, incarnation], |row| Ok((row.get::<_, String>(0)?, read_allowance(row, 1)?)),
            ).optional()?;
            let (old_basis, old_allowance) = old.as_ref().map_or((None, None), |(basis, allowance)| (Some(basis.as_str()), allowance.as_ref()));
            if old_basis == basis.map(ChargeBasis::as_str) && old_allowance == allowance {
                return Ok(Ok(()));
            }
            let sync = self.sync_local_before_tx(tx, SyncName::Credential(id))?;
            write_charge_setting_tx(tx, id, basis, allowance)?;
            let old = audit_setting(old_basis, old_allowance);
            let new = audit_setting(basis.map(ChargeBasis::as_str), allowance);
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op: AuditOp::SetChargeBasis,
                credential_id: Some(format!("charge_basis:{id}|{old}|{new}")),
                payload_hash: None,
                actor: ctx.actor.to_owned(),
                alarm: ctx.alarm,
            })?;
            self.sync_local_finish_tx(tx, sync)?;
            Ok(Ok(()))
        })
    }
}
