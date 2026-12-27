use super::*;
use crate::catalog_trust::{CatalogTrustGate, TrustFile};
use crate::charge_basis::{
    CatalogCopy, CatalogTimelines, ChargeAllowance, ChargeBasis, ResolvedChargeBasis,
};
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

/// The saved claims with the trust period they were read under, in one JSON value.
/// Copies saved before trust periods existed have no `trust_id`.
#[derive(Deserialize)]
struct SavedCatalog {
    #[serde(flatten)]
    timelines: CatalogTimelines,
    trust_id: Option<String>,
    trust_state: Option<String>,
}

#[derive(Serialize)]
struct SavedCatalogRef<'a> {
    #[serde(flatten)]
    timelines: &'a CatalogTimelines,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_state: Option<&'a str>,
}

/// `trust_state` holds the trust state seen while the row was stored; a row that has
/// none was only ever used with a Model Catalog without trust periods. A withdrawal
/// leaves a row with no claims, so that a restart still knows about it.
const VERIFIED: &str = "verified";
const WITHDRAWN: &str = "withdrawn";

/// What identifies the saved copy, read without decoding its claims.
#[derive(Debug, PartialEq, Eq)]
pub struct CatalogCopyStamp {
    pub rates_version: u64,
    pub fetched_at_ms: u64,
    /// The trust period of the copy, or the one a recorded withdrawal ended.
    pub trust_id: Option<String>,
    /// The trust state recorded with this row, if any.
    pub trust_state: Option<String>,
}

impl CatalogCopyStamp {
    /// The row holds no copy, only the record that the last one was withdrawn.
    pub fn withdrawn(&self) -> bool {
        self.trust_state.as_deref() == Some(WITHDRAWN)
    }
}

/// When this process last confirmed one copy. An equal rates version read under
/// another trust period is a different copy.
pub(super) struct CatalogConfirmation {
    rates_version: u64,
    trust_id: Option<String>,
    confirmed_at_ms: u64,
}

impl CatalogConfirmation {
    fn names(&self, rates_version: u64, trust_id: Option<&str>) -> bool {
        self.rates_version == rates_version && self.trust_id.as_deref() == trust_id
    }
}

fn catalog_copy(conn: &rusqlite::Connection) -> rusqlite::Result<Option<CatalogCopy>> {
    conn.query_row(
        "SELECT rates_version, fetched_at_ms, timelines_json FROM catalog_charge_basis_copy WHERE singleton = 1",
        [],
        |row| {
            let json: String = row.get(2)?;
            let saved: SavedCatalog = serde_json::from_str(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(error))
            })?;
            if saved.trust_state.as_deref() == Some(WITHDRAWN) {
                return Ok(None);
            }
            Ok(Some(CatalogCopy {
                rates_version: get_sql_uint(row, 0)?,
                trust_id: saved.trust_id,
                fetched_at_ms: get_sql_uint(row, 1)?,
                timelines: saved.timelines,
            }))
        },
    ).optional().map(Option::flatten)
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
            let basis = ChargeBasis::from_wire(&row.get::<_, String>(0)?).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    "invalid stored charge basis".into(),
                )
            })?;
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

/// Read the inventory without the daemon. Without a trust file there is no proof that
/// the saved catalog claims may still be used, so only overrides are returned.
pub fn charge_basis_inventory_read_only(
    path: &std::path::Path,
) -> Result<ChargeBasisInventory, StoreOpError> {
    let map = |error: rusqlite::Error| StoreOpError::from(StoreError::Backend(error.to_string()));
    let mut inventory = {
        let mut conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(map)?;
        let tx = conn.transaction().map_err(map)?;
        charge_basis_inventory(&tx, read_schema_version(&tx).map_err(map)?).map_err(map)?
    };
    let vault_dir = path.parent().unwrap_or(std::path::Path::new(""));
    inventory
        .catalog
        .take_if(|copy| !TrustFile::read(vault_dir).permits(copy.trust_id.as_deref()));
    Ok(inventory)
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
    pub fn catalog_trust(&self) -> &CatalogTrustGate {
        &self.catalog_trust
    }

    /// Wake inventory watches when trust in the saved copy changed without a write.
    pub fn wake_catalog_readers(&self) {
        self.writes.send_replace(());
    }

    /// Whether a copy read under `held` may be used now. A withdrawal found here is
    /// stored before this returns, because the file may be gone after a restart. Reads
    /// the trust file and may write, so call it after the store's read has ended.
    fn may_use_catalog(&self, held: Option<&str>) -> bool {
        let permitted = self.catalog_trust.permits(held);
        // The copy is withheld even if this fails; the next reader or poll tries again.
        let _ = self.record_catalog_withdrawal();
        permitted
    }

    /// Drop catalog claims that may not be used now. Call it after the store's read has
    /// ended.
    pub(super) fn withhold_untrusted_catalog(&self, inventory: &mut ChargeBasisInventory) {
        inventory
            .catalog
            .take_if(|copy| !self.may_use_catalog(copy.trust_id.as_deref()));
    }

    /// Read the trust file now, and store a withdrawal found there before returning.
    /// See [`CatalogTrustGate::recheck`] for the result.
    pub fn recheck_catalog_trust(&self) -> (TrustFile, u64) {
        let checked = self.catalog_trust.recheck();
        let _ = self.record_catalog_withdrawal();
        checked
    }

    pub fn confirm_catalog_copy(&self, rates_version: u64, trust_id: Option<&str>, now_ms: u64) {
        let mut confirmation = self
            .catalog_copy_confirmation
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if confirmation.as_ref().is_some_and(|last| {
            last.names(rates_version, trust_id) && last.confirmed_at_ms > now_ms
        }) {
            return;
        }
        *confirmation = Some(CatalogConfirmation {
            rates_version,
            trust_id: trust_id.map(str::to_owned),
            confirmed_at_ms: now_ms,
        });
    }

    pub fn catalog_copy_confirmed_at_ms(&self, copy: &CatalogCopy) -> u64 {
        let confirmation = self
            .catalog_copy_confirmation
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        copy.fetched_at_ms.max(
            confirmation
                .as_ref()
                .filter(|last| last.names(copy.rates_version, copy.trust_id.as_deref()))
                .map_or(0, |last| last.confirmed_at_ms),
        )
    }

    pub fn charge_basis_inventory(&self) -> Result<ChargeBasisInventory, StoreOpError> {
        let mut inventory = self
            .store
            .with_read(|conn| charge_basis_inventory(conn, read_schema_version(conn)?))
            .map_err(StoreOpError::from)?;
        self.withhold_untrusted_catalog(&mut inventory);
        Ok(inventory)
    }

    pub fn catalog_copy_stamp(&self) -> Result<Option<CatalogCopyStamp>, StoreOpError> {
        self.store
            .with_read(|conn| {
                conn.query_row(
                    "SELECT rates_version, fetched_at_ms, json_extract(timelines_json, '$.trust_id'), \
                     json_extract(timelines_json, '$.trust_state') \
                     FROM catalog_charge_basis_copy WHERE singleton = 1",
                    [],
                    |row| {
                        Ok(CatalogCopyStamp {
                            rates_version: get_sql_uint(row, 0)?,
                            fetched_at_ms: get_sql_uint(row, 1)?,
                            trust_id: row.get(2)?,
                            trust_state: row.get(3)?,
                        })
                    },
                )
                .optional()
            })
            .map_err(StoreOpError::from)
    }

    /// The stored copy, whether or not it may be used now.
    pub fn catalog_copy(&self) -> Result<Option<CatalogCopy>, StoreOpError> {
        self.store
            .with_read(catalog_copy)
            .map_err(StoreOpError::from)
    }

    /// The stored copy if it may be used now. Reads the trust file and stores a
    /// withdrawal found there.
    pub fn trusted_catalog_copy(&self) -> Result<Option<CatalogCopy>, StoreOpError> {
        Ok(self
            .catalog_copy()?
            .filter(|copy| self.may_use_catalog(copy.trust_id.as_deref())))
    }

    fn lock_catalog_writes(&self) -> std::sync::MutexGuard<'_, ()> {
        self.catalog_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Withdraw the stored copy because a reply said so.
    pub fn withdraw_catalog_copy(&self) -> Result<(), StoreOpError> {
        self.catalog_trust.withdraw();
        self.record_catalog_withdrawal()
    }

    /// If a withdrawal has been seen but not stored yet, replace the saved copy with a
    /// record of it, so that neither a restored trust file nor a restart can bring the
    /// copy back. Writes once per withdrawal.
    pub fn record_catalog_withdrawal(&self) -> Result<(), StoreOpError> {
        if self.catalog_trust.unrecorded_withdrawal().is_none() {
            return Ok(());
        }
        let _writes = self.lock_catalog_writes();
        // Another caller may have stored it, or saved newer prices, while this one waited.
        let Some(withdrawal) = self.catalog_trust.unrecorded_withdrawal() else {
            return Ok(());
        };
        self.fenced_write(|tx| {
            if !withdrawal.in_force {
                tx.execute("DELETE FROM catalog_charge_basis_copy", [])?;
                return Ok(());
            }
            let (state, old_id): (Option<String>, Option<String>) = tx
                .query_row(
                    "SELECT json_extract(timelines_json, '$.trust_state'), \
                     json_extract(timelines_json, '$.trust_id') \
                     FROM catalog_charge_basis_copy WHERE singleton = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
                .unwrap_or_default();
            let trust_id = withdrawal.trust_id.as_ref().or(old_id.as_ref());
            if state.as_deref() == Some(WITHDRAWN) && trust_id == old_id.as_ref() {
                return Ok(());
            }
            let row = serde_json::json!({
                "plans": [], "methods": [], "trust_id": trust_id, "trust_state": WITHDRAWN,
            });
            tx.execute(
                "INSERT INTO catalog_charge_basis_copy VALUES (1, 0, 0, ?1) \
                 ON CONFLICT(singleton) DO UPDATE SET rates_version = 0, fetched_at_ms = 0, \
                 timelines_json = excluded.timelines_json",
                [row.to_string()],
            )?;
            Ok(())
        })?;
        self.catalog_trust.withdrawal_recorded(&withdrawal);
        Ok(())
    }

    /// Record a trust period seen in `generation` with the stored row, for the next
    /// process. A verified one also ends an earlier withdrawal. Prices must still be
    /// fetched before anything is used.
    pub fn record_catalog_trust(
        &self,
        verified: bool,
        generation: u64,
    ) -> Result<(), StoreOpError> {
        let _writes = self.lock_catalog_writes();
        self.fenced_write(|tx| {
            if self.catalog_trust.generation() != generation {
                return Ok(());
            }
            if verified && !self.catalog_trust.revoked() {
                tx.execute(
                    "DELETE FROM catalog_charge_basis_copy \
                     WHERE json_extract(timelines_json, '$.trust_state') = ?1",
                    [WITHDRAWN],
                )?;
            }
            tx.execute(
                "UPDATE catalog_charge_basis_copy \
                 SET timelines_json = json_set(timelines_json, '$.trust_state', ?1) \
                 WHERE json_extract(timelines_json, '$.trust_state') IS NULL",
                [if verified { VERIFIED } else { "unverified" }],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn save_catalog_copy(&self, copy: &CatalogCopy) -> Result<(), StoreOpError> {
        self.save_catalog_copy_for(copy, self.catalog_trust.generation())
            .map(|_| ())
    }

    /// Save prices requested in `generation`. Returns false, writing nothing, if trust
    /// changed after the request in a way that makes the reply unusable.
    pub fn save_catalog_copy_for(
        &self,
        copy: &CatalogCopy,
        generation: u64,
    ) -> Result<bool, StoreOpError> {
        let trust_id = copy.trust_id.as_deref();
        let body = serde_json::to_string(&SavedCatalogRef {
            timelines: &copy.timelines,
            trust_id,
            trust_state: trust_id.map(|_| VERIFIED),
        })
        .map_err(|error| StoreError::Backend(error.to_string()))?;
        let rates_version = i64::try_from(copy.rates_version)
            .map_err(|error| StoreOpError::Encode(error.to_string()))?;
        let fetched_at_ms = i64::try_from(copy.fetched_at_ms)
            .map_err(|error| StoreOpError::Encode(error.to_string()))?;
        let _writes = self.lock_catalog_writes();
        let saved = self.fenced_write(|tx| {
            if self.catalog_trust.generation() != generation {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO catalog_charge_basis_copy VALUES (1, ?1, ?2, ?3) \
                 ON CONFLICT(singleton) DO UPDATE SET rates_version = excluded.rates_version, \
                 fetched_at_ms = excluded.fetched_at_ms, timelines_json = excluded.timelines_json",
                rusqlite::params![rates_version, fetched_at_ms, body],
            )?;
            Ok(true)
        })?;
        if saved {
            // A confirmation from after this fetch was made while the clock was wrong. The
            // fetch confirms the version by itself.
            let mut confirmation = self
                .catalog_copy_confirmation
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            confirmation.take_if(|last| last.confirmed_at_ms > copy.fetched_at_ms);
        }
        if saved && self.catalog_trust.accept_saved_copy(trust_id, generation) {
            self.wake_catalog_readers();
        }
        Ok(saved)
    }

    /// Whether `id` already has exactly this charge setting, so that setting it would write
    /// nothing.
    pub(crate) fn has_charge_setting(
        &self,
        id: &str,
        basis: Option<ChargeBasis>,
        allowance: Option<&ChargeAllowance>,
    ) -> Result<bool, StoreOpError> {
        let stored = self.store.with_read(|conn| sync_charge_setting(conn, id))?;
        let (stored_basis, stored_allowance) = stored.map_or((None, None), |stored| {
            (Some(stored.basis), stored.allowance)
        });
        Ok(stored_basis == basis && stored_allowance.as_ref() == allowance)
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
