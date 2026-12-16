use super::*;
use crate::charge_basis::{CatalogCopy, ChargeBasis, ResolvedChargeBasis};

#[derive(Default)]
pub struct ChargeBasisInventory {
    pub catalog: Option<CatalogCopy>,
    overrides: BTreeMap<String, (String, ChargeBasis)>,
}

impl ChargeBasisInventory {
    pub fn override_for(&self, id: &str, incarnation: &str) -> Option<ChargeBasis> {
        self.overrides
            .get(id)
            .filter(|(stored, _)| stored == incarnation)
            .map(|(_, basis)| *basis)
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
    let mut stmt =
        conn.prepare("SELECT credential_id, incarnation, basis FROM credential_charge_basis")?;
    let mut overrides = BTreeMap::new();
    let rows = stmt.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get::<_, String>(2)?))
    })?;
    for row in rows {
        let (id, incarnation, basis) = row?;
        if let Some(basis) = ChargeBasis::from_wire(&basis) {
            overrides.insert(id, (incarnation, basis));
        }
    }
    Ok(ChargeBasisInventory {
        catalog: catalog_copy(conn)?,
        overrides,
    })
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
        basis: Option<ChargeBasis>,
        ctx: AuditCtx<'_>,
        approval: admin_approval::ApprovalGuard<'_>,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            // A key can be replaced while the person is answering the prompt.
            let incarnation = match charge_basis_target(tx, &self.key, id, expected)? {
                Ok(incarnation) => incarnation,
                Err(error) => return Ok(Err(error)),
            };
            // An ineligible row must refuse even when no approver is reachable.
            if let Err(error) = approval.check(self, tx)? {
                return Ok(Err(error));
            }
            let old: Option<String> = tx.query_row(
                "SELECT basis FROM credential_charge_basis WHERE credential_id = ?1 AND incarnation = ?2",
                rusqlite::params![id, incarnation], |row| row.get(0),
            ).optional()?;
            let basis = basis.map(ChargeBasis::as_str);
            if old.as_deref() == basis {
                return Ok(Ok(()));
            }
            tx.execute("DELETE FROM credential_charge_basis WHERE credential_id = ?1", [id])?;
            if let Some(basis) = basis {
                tx.execute("INSERT INTO credential_charge_basis VALUES (?1, ?2, ?3)", rusqlite::params![id, incarnation, basis])?;
            }
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op: AuditOp::SetChargeBasis,
                credential_id: Some(format!("charge_basis:{id}|{}|{}", old.as_deref().unwrap_or(""), basis.unwrap_or(""))),
                payload_hash: None,
                actor: ctx.actor.to_owned(),
                alarm: ctx.alarm,
            })?;
            Ok(Ok(()))
        })
    }
}
