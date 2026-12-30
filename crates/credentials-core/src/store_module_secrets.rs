//! Private, value-sealed storage that is deliberately separate from credential rows.

use super::*;
use crate::secret::Secret;
use sha2::{Digest, Sha256};

#[cfg(test)]
#[path = "store_module_secret_tests.rs"]
mod tests;

pub const MODULE_SECRET_MAX_ITEMS: usize = 64;
pub const MODULE_SECRET_MAX_VALUE_BYTES: usize = 65_536;
pub const MODULE_SECRET_MAX_NAME_BYTES: usize = 64;
pub const MODULE_SECRET_MAX_MODULE_ID_BYTES: usize = MODULE_SECRET_MAX_NAME_BYTES;

// Name the only items for which a module can ask the vault to make room for a new identity.
const SET_ASIDE_ITEMS: &[(&str, &str)] = &[("callosum", "identity")];

fn archive_base_name(owner: &ModuleSecretOwner, name: &str) -> Option<&'static str> {
    let (base, number) = name.rsplit_once(".before-")?;
    let (first, rest) = number.as_bytes().split_first()?;
    if !matches!(first, b'1'..=b'9') || !rest.iter().all(u8::is_ascii_digit) {
        return None;
    }
    SET_ASIDE_ITEMS
        .iter()
        .find_map(|&(module, item)| (module == owner.as_str() && item == base).then_some(item))
}

/// A module identity validated before it can select a private storage namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleSecretOwner(String);

impl ModuleSecretOwner {
    pub fn new(module_id: &str) -> Result<Self, ModuleSecretError> {
        validate_module_secret_name(module_id)?;
        Ok(Self(module_id.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn actor(&self) -> String {
        format!("reserved:{}", self.0)
    }
}

/// Names and module ids exclude `|`, the separator in their authenticated encryption binding.
pub fn validate_module_secret_name(name: &str) -> Result<(), ModuleSecretError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MODULE_SECRET_MAX_NAME_BYTES
        || !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit()
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte))
    {
        return Err(ModuleSecretError::InvalidParams);
    }
    Ok(())
}

/// Store refusals contain no underlying SQL, envelope or plaintext diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleSecretError {
    Protected,
    VersionConflict,
    Limit,
    InvalidParams,
    NotFound,
    Corrupt,
    VaultLocked,
    Store,
}

impl ModuleSecretError {
    /// The error code sent on the wire, the same for a module calling `module_secret.*`
    /// and for the operator's `ck auth module-secret` commands.
    pub fn code(self) -> &'static str {
        match self {
            Self::Protected => "module_secret_protected",
            Self::VersionConflict => "module_secret_version_conflict",
            Self::Limit => "module_secret_limit",
            Self::InvalidParams => "invalid_params",
            Self::NotFound => "not_found",
            Self::Corrupt => "corrupt",
            Self::VaultLocked => "vault_locked",
            Self::Store => "store_error",
        }
    }

    /// A locked vault or a store failure may pass on retry; every other refusal won't.
    pub fn class(self) -> &'static str {
        match self {
            Self::VaultLocked | Self::Store => "transient",
            Self::Protected
            | Self::VersionConflict
            | Self::Limit
            | Self::InvalidParams
            | Self::NotFound
            | Self::Corrupt => "permanent",
        }
    }
}

impl std::fmt::Display for ModuleSecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Protected => "module secret is protected",
            Self::VersionConflict => "module secret version conflict",
            Self::Limit => "module secret limit reached",
            Self::InvalidParams => "invalid module secret parameters",
            Self::NotFound => "module secret not found",
            Self::Corrupt => "module secret is corrupt",
            Self::VaultLocked => "vault is locked",
            Self::Store => "module secret store error",
        })
    }
}

impl std::error::Error for ModuleSecretError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleSecretState {
    Active,
    Corrupt,
}

impl ModuleSecretState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Corrupt => "corrupt",
        }
    }

    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        match row.get_ref("state")?.as_str() {
            Ok("active") => Ok(Self::Active),
            Ok("corrupt") => Ok(Self::Corrupt),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleSecretWritten {
    pub name: String,
    pub version: u64,
    pub created: bool,
}

pub struct ModuleSecretSetAside {
    pub set_aside: Option<String>,
}

pub struct ModuleSecretSetAsideCheck {
    owner: ModuleSecretOwner,
    name: String,
    expected_version: Option<u64>,
    revision: Option<ModuleSecretRevision>,
}

/// A compare token for a row that can be removed and re-created at the same version.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ModuleSecretRevision {
    version: u64,
    created_at_ms: i64,
    sealed_hash: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleSecretSetAsideRevision(ModuleSecretRevision);

impl std::fmt::Debug for ModuleSecretSetAsideRevision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModuleSecretSetAsideRevision(..)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleSecretPutBackRevision {
    source: Option<ModuleSecretRevision>,
    current: Option<ModuleSecretRevision>,
}

impl std::fmt::Debug for ModuleSecretPutBackRevision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModuleSecretPutBackRevision(..)")
    }
}

#[derive(Clone, Debug)]
pub struct ModuleSecret {
    pub name: String,
    pub version: u64,
    pub value: Secret<Vec<u8>>,
    pub protected: bool,
}

/// Metadata only: operator listings include the owner, but never an envelope or value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleSecretSummary {
    pub module_id: String,
    pub name: String,
    pub version: u64,
    pub protected: bool,
    pub state: ModuleSecretState,
    pub updated_at_ms: i64,
}

impl ModuleSecretSummary {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let version: i64 = row.get("version")?;
        Ok(Self {
            module_id: row.get("module_id")?,
            name: row.get("name")?,
            version: u64::try_from(version).map_err(|_| rusqlite::Error::InvalidQuery)?,
            protected: row.get("protected")?,
            state: ModuleSecretState::from_row(row)?,
            updated_at_ms: row.get("updated_at_ms")?,
        })
    }
}

fn binding_id(module_id: &str, name: &str) -> String {
    format!("module-secret|{module_id}|{name}")
}

impl From<rusqlite::Error> for ModuleSecretError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Store
    }
}

struct StoredModuleSecret {
    module_id: String,
    name: String,
    version: u64,
    protected: bool,
    state: ModuleSecretState,
    envelope: Vec<u8>,
    created_at_ms: i64,
}

impl StoredModuleSecret {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let version: i64 = row.get("version")?;
        Ok(Self {
            module_id: row.get("module_id")?,
            name: row.get("name")?,
            version: u64::try_from(version).map_err(|_| rusqlite::Error::InvalidQuery)?,
            protected: row.get("protected")?,
            state: ModuleSecretState::from_row(row)?,
            envelope: row.get("envelope")?,
            created_at_ms: row.get("created_at_ms")?,
        })
    }

    fn open(&self, key: &MasterKey) -> Result<Zeroizing<Vec<u8>>, ModuleSecretError> {
        if self.state == ModuleSecretState::Corrupt {
            return Err(ModuleSecretError::Corrupt);
        }
        open_module_secret_read_only(
            key,
            &self.module_id,
            &self.name,
            self.version,
            &self.envelope,
        )
    }

    fn revision(&self) -> ModuleSecretRevision {
        ModuleSecretRevision {
            version: self.version,
            created_at_ms: self.created_at_ms,
            sealed_hash: Sha256::digest(&self.envelope).into(),
        }
    }
}

pub(super) fn open_module_secret_read_only(
    key: &MasterKey,
    module_id: &str,
    name: &str,
    version: u64,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ModuleSecretError> {
    let id = binding_id(module_id, name);
    envelope::open(
        key,
        envelope,
        &RecordBinding {
            credential_id: &id,
            record_version: version,
        },
    )
    .map_err(|error| match error {
        EnvelopeError::KeyMismatch { .. } => ModuleSecretError::VaultLocked,
        _ => ModuleSecretError::Corrupt,
    })
}

pub(super) fn validate_module_secret_value(value: &[u8]) -> Result<(), ModuleSecretError> {
    if value.is_empty() || value.len() > MODULE_SECRET_MAX_VALUE_BYTES {
        return Err(ModuleSecretError::InvalidParams);
    }
    Ok(())
}

pub(super) fn module_secret_count(
    conn: &rusqlite::Connection,
    owner: &ModuleSecretOwner,
) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT count(*) FROM module_secrets WHERE module_id = ?1",
        [owner.as_str()],
        |r| r.get(0),
    )
}

fn read_item(
    conn: &rusqlite::Connection,
    owner: &ModuleSecretOwner,
    name: &str,
) -> rusqlite::Result<Option<StoredModuleSecret>> {
    conn.query_row(
        "SELECT * FROM module_secrets WHERE module_id = ?1 AND name = ?2",
        rusqlite::params![owner.as_str(), name],
        StoredModuleSecret::from_row,
    )
    .optional()
}

fn validate_expected_version(version: Option<u64>) -> Result<(), ModuleSecretError> {
    if version == Some(0) {
        return Err(ModuleSecretError::InvalidParams);
    }
    Ok(())
}

fn check_set_aside(
    conn: &rusqlite::Connection,
    owner: &ModuleSecretOwner,
    name: &str,
    expected_version: Option<u64>,
) -> Result<Option<StoredModuleSecret>, ModuleSecretError> {
    validate_module_secret_name(name)?;
    validate_expected_version(expected_version)?;
    if !SET_ASIDE_ITEMS.contains(&(owner.as_str(), name)) {
        return Err(ModuleSecretError::Protected);
    }
    let item = read_item(conn, owner, name)?;
    let version = item.as_ref().map(|row| row.version);
    if version != expected_version {
        return Err(ModuleSecretError::VersionConflict);
    }
    Ok(item)
}

fn check_archive_capacity(
    conn: &rusqlite::Connection,
    owner: &ModuleSecretOwner,
    item_present: bool,
) -> Result<(), ModuleSecretError> {
    if item_present && module_secret_count(conn, owner)? >= MODULE_SECRET_MAX_ITEMS as i64 {
        return Err(ModuleSecretError::Limit);
    }
    Ok(())
}

pub(super) fn check_module_secret_set_aside_in_conn(
    conn: &rusqlite::Connection,
    owner: &ModuleSecretOwner,
    name: &str,
    expected_version: Option<u64>,
) -> Result<ModuleSecretSetAsideCheck, ModuleSecretError> {
    let row = check_set_aside(conn, owner, name, expected_version)?;
    check_archive_capacity(conn, owner, row.is_some())?;
    Ok(ModuleSecretSetAsideCheck {
        owner: owner.clone(),
        name: name.to_owned(),
        expected_version,
        revision: row.map(|row| row.revision()),
    })
}

impl ModuleSecretSetAsideCheck {
    pub(super) fn revision(&self) -> Option<ModuleSecretSetAsideRevision> {
        self.revision.map(ModuleSecretSetAsideRevision)
    }
}

pub(super) fn module_secret_put_back_revision(
    conn: &rusqlite::Connection,
    module: &str,
    name: &str,
) -> rusqlite::Result<Option<ModuleSecretPutBackRevision>> {
    let Ok(owner) = ModuleSecretOwner::new(module) else {
        return Ok(None);
    };
    let Some(base) = archive_base_name(&owner, name) else {
        return Ok(None);
    };
    Ok(Some(ModuleSecretPutBackRevision {
        source: read_item(conn, &owner, name)?.map(|row| row.revision()),
        current: read_item(conn, &owner, base)?.map(|row| row.revision()),
    }))
}

fn free_archive_name(
    tx: &rusqlite::Transaction<'_>,
    owner: &ModuleSecretOwner,
    name: &str,
) -> Result<String, ModuleSecretError> {
    // The row being archived itself takes a slot, so at least one of these names is free.
    for n in 1..=MODULE_SECRET_MAX_ITEMS {
        let candidate = format!("{name}.before-{n}");
        let taken: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM module_secrets WHERE module_id = ?1 AND name = ?2)",
            rusqlite::params![owner.as_str(), candidate],
            |r| r.get(0),
        )?;
        if !taken {
            return Ok(candidate);
        }
    }
    Err(ModuleSecretError::Limit)
}

struct ModuleSecretWrite<'a> {
    owner: &'a ModuleSecretOwner,
    name: &'a str,
    value: &'a [u8],
    version: u64,
    protected: bool,
    created_at_ms: i64,
    created: bool,
}

impl EncryptedStore {
    // Convert domain refusals into rollback, not a successful no-op commit. Neither
    // SQL diagnostics nor cryptographic errors become part of the public error.
    fn module_secret_write<T>(
        &self,
        work: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, ModuleSecretError>,
    ) -> Result<T, ModuleSecretError> {
        let mut refusal = None;
        let result = self.fenced_write(|tx| {
            work(tx).map_err(|error| {
                refusal = Some(error);
                rusqlite::Error::InvalidQuery
            })
        });
        result.map_err(|_| refusal.unwrap_or(ModuleSecretError::Store))
    }

    pub fn put_module_secret(
        &self,
        owner: &ModuleSecretOwner,
        name: &str,
        value: &[u8],
        expected_version: Option<u64>,
        protected: Option<bool>,
    ) -> Result<ModuleSecretWritten, ModuleSecretError> {
        validate_module_secret_name(name)?;
        validate_expected_version(expected_version)?;
        validate_module_secret_value(value)?;
        if archive_base_name(owner, name).is_some() {
            return Err(ModuleSecretError::Protected);
        }
        self.module_secret_write(|tx| {
            let existing = read_item(tx, owner, name)?;
            let (version, protected, created_at_ms, created) = match existing {
                Some(row) => {
                    if row.protected {
                        return Err(ModuleSecretError::Protected);
                    }
                    if expected_version.is_some_and(|expected| expected != row.version) {
                        return Err(ModuleSecretError::VersionConflict);
                    }
                    if protected == Some(true) {
                        return Err(ModuleSecretError::InvalidParams);
                    }
                    let version = row
                        .version
                        .checked_add(1)
                        .filter(|v| *v <= i64::MAX as u64)
                        .ok_or(ModuleSecretError::Store)?;
                    (version, row.protected, row.created_at_ms, false)
                }
                None => {
                    if expected_version.is_some() {
                        return Err(ModuleSecretError::VersionConflict);
                    }
                    let count = module_secret_count(tx, owner)?;
                    if count >= MODULE_SECRET_MAX_ITEMS as i64 {
                        return Err(ModuleSecretError::Limit);
                    }
                    (1, protected.unwrap_or(false), now_ms(), true)
                }
            };
            let actor = owner.actor();
            let op = if created {
                AuditOp::ModuleSecretCreate
            } else {
                AuditOp::ModuleSecretReplace
            };
            self.write_module_secret_tx(
                tx,
                ModuleSecretWrite {
                    owner,
                    name,
                    value,
                    version,
                    protected,
                    created_at_ms,
                    created,
                },
                AuditCtx {
                    actor: &actor,
                    ..AuditCtx::vault(op)
                },
            )?;
            Ok(ModuleSecretWritten {
                name: name.to_owned(),
                version,
                created,
            })
        })
    }

    /// Create-only after the restore classifier has validated the item and reserved a place.
    pub(super) fn insert_prepared_module_secret_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        owner: &ModuleSecretOwner,
        name: &str,
        value: &[u8],
        ctx: AuditCtx<'_>,
    ) -> Result<(), ModuleSecretError> {
        self.write_module_secret_tx(
            tx,
            ModuleSecretWrite {
                owner,
                name,
                value,
                version: 1,
                protected: false,
                created_at_ms: now_ms(),
                created: true,
            },
            ctx,
        )
    }

    fn write_module_secret_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        row: ModuleSecretWrite<'_>,
        ctx: AuditCtx<'_>,
    ) -> Result<(), ModuleSecretError> {
        let ModuleSecretWrite {
            owner,
            name,
            value,
            version,
            protected,
            created_at_ms,
            created,
        } = row;
        let id = binding_id(owner.as_str(), name);
        let sealed = envelope::seal(
            &self.key,
            value,
            &RecordBinding {
                credential_id: &id,
                record_version: version,
            },
        )
        .map_err(|_| ModuleSecretError::Store)?;
        let changed = tx.execute(
            "INSERT INTO module_secrets
             (module_id, name, version, protected, state, key_id, envelope, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?7, ?8)
             ON CONFLICT(module_id, name) DO UPDATE SET
              version = excluded.version, state = 'active', key_id = excluded.key_id,
              envelope = excluded.envelope, updated_at_ms = excluded.updated_at_ms WHERE NOT ?9",
            rusqlite::params![owner.as_str(), name, version as i64, protected,
                self.key_id.to_hex(), sealed, created_at_ms, now_ms(), created],
        )?;
        if changed != 1 {
            return Err(ModuleSecretError::Store);
        }
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(id),
                payload_hash: Some(hex32(&audit::payload_fingerprint(&self.audit_key, value))),
                actor: ctx.actor.to_owned(),
                alarm: ctx.alarm,
            },
        )?;
        Ok(())
    }

    pub fn get_module_secret(
        &self,
        owner: &ModuleSecretOwner,
        name: &str,
    ) -> Result<ModuleSecret, ModuleSecretError> {
        validate_module_secret_name(name)?;
        let row = self
            .store
            .with_conn(|conn| read_item(conn, owner, name))
            .map_err(|_| ModuleSecretError::Store)?
            .ok_or(ModuleSecretError::NotFound)?;
        match row.open(&self.key) {
            Ok(value) => Ok(ModuleSecret {
                name: row.name,
                version: row.version,
                value: Secret::new(value.to_vec()),
                protected: row.protected,
            }),
            Err(ModuleSecretError::Corrupt) if row.state == ModuleSecretState::Active => {
                self.quarantine_module_secret(&row)?;
                Err(ModuleSecretError::Corrupt)
            }
            Err(error) => Err(error),
        }
    }

    fn quarantine_module_secret(&self, row: &StoredModuleSecret) -> Result<(), ModuleSecretError> {
        self.module_secret_write(|tx| {
            tx.execute(
                "UPDATE module_secrets SET state = 'corrupt'
                 WHERE module_id = ?1 AND name = ?2 AND version = ?3
                 AND envelope = ?4 AND state = 'active'",
                rusqlite::params![row.module_id, row.name, row.version as i64, row.envelope],
            )?;
            Ok(())
        })
    }

    pub fn list_module_secrets(
        &self,
        owner: &ModuleSecretOwner,
    ) -> Result<Vec<ModuleSecretSummary>, ModuleSecretError> {
        self.list_module_secret_metadata(
            "SELECT module_id, name, version, protected, state, updated_at_ms \
             FROM module_secrets WHERE module_id = ?1 ORDER BY name",
            [owner.as_str()],
        )
    }

    pub fn list_all_module_secrets(&self) -> Result<Vec<ModuleSecretSummary>, ModuleSecretError> {
        self.list_module_secret_metadata(
            "SELECT module_id, name, version, protected, state, updated_at_ms \
             FROM module_secrets ORDER BY module_id, name",
            [],
        )
    }

    fn list_module_secret_metadata(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<ModuleSecretSummary>, ModuleSecretError> {
        self.store
            .with_conn(|conn| {
                let mut stmt = conn.prepare(sql)?;
                let rows = stmt.query_map(params, ModuleSecretSummary::from_row)?;
                let result = rows.collect();
                #[cfg(test)]
                METADATA_FULL_SCAN_STEPS
                    .set(stmt.get_status(rusqlite::StatementStatus::FullscanStep));
                result
            })
            .map_err(|_| ModuleSecretError::Store)
    }

    pub fn delete_module_secret(
        &self,
        owner: &ModuleSecretOwner,
        name: &str,
        expected_version: Option<u64>,
    ) -> Result<(), ModuleSecretError> {
        validate_module_secret_name(name)?;
        validate_expected_version(expected_version)?;
        self.module_secret_write(|tx| {
            let row = read_item(tx, owner, name)?.ok_or(ModuleSecretError::NotFound)?;
            if row.protected || archive_base_name(owner, name).is_some() {
                return Err(ModuleSecretError::Protected);
            }
            if expected_version.is_some_and(|expected| expected != row.version) {
                return Err(ModuleSecretError::VersionConflict);
            }
            self.delete_module_secret_tx(tx, owner, name, &owner.actor(), None)
        })
    }

    pub fn delete_module_secret_as_operator(
        &self,
        owner: &ModuleSecretOwner,
        name: &str,
        ctx: AuditCtx<'_>,
    ) -> Result<(), ModuleSecretError> {
        validate_module_secret_name(name)?;
        self.module_secret_write(|tx| {
            if read_item(tx, owner, name)?.is_none() {
                return Err(ModuleSecretError::NotFound);
            }
            self.delete_module_secret_tx(tx, owner, name, ctx.actor, Some(AlarmReason::AdminWrite))
        })
    }

    fn delete_module_secret_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        owner: &ModuleSecretOwner,
        name: &str,
        actor: &str,
        alarm: Option<AlarmReason>,
    ) -> Result<(), ModuleSecretError> {
        tx.execute(
            "DELETE FROM module_secrets WHERE module_id = ?1 AND name = ?2",
            rusqlite::params![owner.as_str(), name],
        )?;
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::ModuleSecretDelete,
                credential_id: Some(binding_id(owner.as_str(), name)),
                payload_hash: None,
                actor: actor.to_owned(),
                alarm,
            },
        )?;
        Ok(())
    }

    /// Validate the requested comparison without writing or opening the value.
    pub fn check_module_secret_set_aside(
        &self,
        owner: &ModuleSecretOwner,
        name: &str,
        expected_version: Option<u64>,
    ) -> Result<ModuleSecretSetAsideCheck, ModuleSecretError> {
        self.store
            .with_conn(|conn| {
                let snapshot = conn.unchecked_transaction()?;
                Ok(check_module_secret_set_aside_in_conn(
                    &snapshot,
                    owner,
                    name,
                    expected_version,
                ))
            })
            .map_err(|_| ModuleSecretError::Store)?
    }

    /// Recheck the comparison after confirmation. The route guard must remain live
    /// until commit; a closed route is returned as `Ok(None)` and changes nothing.
    pub fn set_aside_module_secret<G>(
        &self,
        checked: &ModuleSecretSetAsideCheck,
        enter_route: impl FnOnce() -> Option<G>,
    ) -> Result<Option<ModuleSecretSetAside>, ModuleSecretError> {
        let mut route_guard = None;
        let result = self
            .fenced_write_or_rollback(|tx| {
                route_guard = enter_route();
                if route_guard.is_none() {
                    return Ok(Err(None));
                }
                Ok(self.set_aside_module_secret_tx(tx, checked).map_err(Some))
            })
            .map_err(|_| ModuleSecretError::Store)?;
        match result {
            Ok(set_aside) => Ok(Some(ModuleSecretSetAside { set_aside })),
            Err(Some(error)) => Err(error),
            Err(None) => Ok(None),
        }
    }

    fn set_aside_module_secret_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        checked: &ModuleSecretSetAsideCheck,
    ) -> Result<Option<String>, ModuleSecretError> {
        let owner = &checked.owner;
        let name = &checked.name;
        let item = check_set_aside(tx, owner, name, checked.expected_version)?;
        if item.as_ref().map(StoredModuleSecret::revision) != checked.revision {
            return Err(ModuleSecretError::VersionConflict);
        }
        check_archive_capacity(tx, owner, item.is_some())?;
        let mut subject = binding_id(owner.as_str(), name);
        let archived = if let Some(item) = item {
            let archived = free_archive_name(tx, owner, name)?;
            self.rename_module_secret_tx(tx, &item, &archived)?;
            subject.push_str(&format!("->{}", binding_id(owner.as_str(), &archived)));
            Some(archived)
        } else {
            None
        };
        self.audit_module_secret_rename(
            tx,
            subject,
            AuditCtx {
                actor: &owner.actor(),
                ..AuditCtx::vault(AuditOp::ModuleSecretSetAside)
            },
        )?;
        Ok(archived)
    }

    fn rename_module_secret_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        row: &StoredModuleSecret,
        name: &str,
    ) -> Result<(), ModuleSecretError> {
        if row.state == ModuleSecretState::Corrupt {
            // Quarantine prevents opening even after the rename. Leave the key ID
            // and envelope untouched; the audit subject records both names.
            tx.execute(
                "UPDATE module_secrets SET name = ?3, protected = 1, updated_at_ms = ?4
                 WHERE module_id = ?1 AND name = ?2",
                rusqlite::params![row.module_id, row.name, name, now_ms()],
            )?;
        } else {
            let value = row.open(&self.key)?;
            let sealed = envelope::seal(
                &self.key,
                &value,
                &RecordBinding {
                    credential_id: &binding_id(&row.module_id, name),
                    record_version: row.version,
                },
            )
            .map_err(|_| ModuleSecretError::Store)?;
            tx.execute(
                "UPDATE module_secrets SET name = ?3, protected = 1, key_id = ?4,
                 envelope = ?5, updated_at_ms = ?6 WHERE module_id = ?1 AND name = ?2",
                rusqlite::params![
                    row.module_id,
                    row.name,
                    name,
                    self.key_id.to_hex(),
                    sealed,
                    now_ms()
                ],
            )?;
        }
        Ok(())
    }

    fn audit_module_secret_rename(
        &self,
        tx: &rusqlite::Transaction<'_>,
        subject: String,
        ctx: AuditCtx<'_>,
    ) -> Result<(), ModuleSecretError> {
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(subject),
                payload_hash: None,
                actor: ctx.actor.to_owned(),
                alarm: ctx.alarm,
            },
        )?;
        Ok(())
    }

    pub(crate) fn put_back_module_secret_approved(
        &self,
        owner: &ModuleSecretOwner,
        name: &str,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<Option<String>, StoreOpError> {
        let put_back = |tx: &rusqlite::Transaction<'_>| -> Result<_, ModuleSecretError> {
            validate_module_secret_name(name)?;
            let base = archive_base_name(owner, name).ok_or(ModuleSecretError::Protected)?;
            let source = read_item(tx, owner, name)?.ok_or(ModuleSecretError::NotFound)?;
            if !source.protected {
                return Err(ModuleSecretError::Protected);
            }
            let base_id = binding_id(owner.as_str(), base);
            let archived = if let Some(current) = read_item(tx, owner, base)? {
                let archived = free_archive_name(tx, owner, base)?;
                self.rename_module_secret_tx(tx, &current, &archived)?;
                Some(archived)
            } else {
                None
            };
            self.rename_module_secret_tx(tx, &source, base)?;
            let mut subject = format!("{}->{base_id}", binding_id(owner.as_str(), name));
            if let Some(archived) = &archived {
                subject.push_str(&format!(
                    ";{base_id}->{}",
                    binding_id(owner.as_str(), archived)
                ));
            }
            self.audit_module_secret_rename(tx, subject, ctx)?;
            Ok(archived)
        };
        self.fenced_write_or_refuse(|tx| {
            // This confirmation is for the archive and current identity that were
            // present when the question opened, even if the safety setting changed.
            use super::admin_widening::WideningEffect;
            let expected = approval.confirmed_effects().and_then(|effects| {
                effects.iter().find_map(|effect| match effect {
                    WideningEffect::ModuleSecretPutBack {
                        module,
                        name: item,
                        revision,
                    } if module == owner.as_str() && item == name => Some(revision),
                    _ => None,
                })
            });
            if let Some(expected) = expected {
                if module_secret_put_back_revision(tx, owner.as_str(), name)? != *expected {
                    return Ok(Err(StoreOpError::ModuleSecret(
                        ModuleSecretError::VersionConflict,
                    )));
                }
            }
            if let Err(refusal) = approval.check(self, tx)? {
                return Ok(Err(refusal));
            }
            Ok(put_back(tx).map_err(StoreOpError::ModuleSecret))
        })
        .map_err(map_approved_module_secret_error)
    }

    pub fn move_module_secrets(
        &self,
        from: &ModuleSecretOwner,
        to: &ModuleSecretOwner,
        ctx: AuditCtx<'_>,
    ) -> Result<usize, ModuleSecretError> {
        self.move_module_secrets_approved(
            from,
            to,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .map_err(|error| match error {
            StoreOpError::ModuleSecret(error) => error,
            _ => ModuleSecretError::Store,
        })
    }

    pub(crate) fn move_module_secrets_approved(
        &self,
        from: &ModuleSecretOwner,
        to: &ModuleSecretOwner,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<usize, StoreOpError> {
        let move_rows = |tx: &rusqlite::Transaction<'_>| -> Result<usize, ModuleSecretError> {
            if from == to {
                return Err(ModuleSecretError::InvalidParams);
            }
            let occupied: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM module_secrets WHERE module_id = ?1)",
                [to.as_str()],
                |r| r.get(0),
            )?;
            if occupied {
                return Err(ModuleSecretError::InvalidParams);
            }
            let rows = {
                let mut stmt =
                    tx.prepare("SELECT * FROM module_secrets WHERE module_id = ?1 ORDER BY name")?;
                let mapped = stmt.query_map([from.as_str()], StoredModuleSecret::from_row)?;
                mapped.collect::<rusqlite::Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                return Err(ModuleSecretError::NotFound);
            }
            for row in &rows {
                if archive_base_name(to, &row.name).is_some() && !row.protected {
                    return Err(ModuleSecretError::Protected);
                }
                let value = row.open(&self.key)?;
                let id = binding_id(to.as_str(), &row.name);
                let sealed = envelope::seal(
                    &self.key,
                    &value,
                    &RecordBinding {
                        credential_id: &id,
                        record_version: row.version,
                    },
                )
                .map_err(|_| ModuleSecretError::Store)?;
                tx.execute(
                    "UPDATE module_secrets SET module_id = ?3, key_id = ?4, envelope = ?5,
                     updated_at_ms = ?6 WHERE module_id = ?1 AND name = ?2",
                    rusqlite::params![
                        from.as_str(),
                        row.name,
                        to.as_str(),
                        self.key_id.to_hex(),
                        sealed,
                        now_ms()
                    ],
                )?;
                append_audit_tx(
                    tx,
                    &self.audit_key,
                    &AuditRecord {
                        op: AuditOp::ModuleSecretMove,
                        credential_id: Some(id),
                        payload_hash: Some(hex32(&audit::payload_fingerprint(
                            &self.audit_key,
                            &value,
                        ))),
                        actor: ctx.actor.to_owned(),
                        alarm: Some(AlarmReason::AdminWrite),
                    },
                )?;
            }
            Ok(rows.len())
        };
        self.fenced_write_or_refuse_approved(approval, |tx| {
            Ok(move_rows(tx).map_err(StoreOpError::ModuleSecret))
        })
        .map_err(map_approved_module_secret_error)
    }
}

fn map_approved_module_secret_error(error: StoreOpError) -> StoreOpError {
    match error {
        StoreOpError::ApprovalStale
        | StoreOpError::ApprovalRequiresVault
        | StoreOpError::ModuleSecret(_) => error,
        _ => StoreOpError::ModuleSecret(ModuleSecretError::Store),
    }
}

#[cfg(test)]
thread_local! {
    static METADATA_FULL_SCAN_STEPS: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
}

/// Called only from master-key rotation, inside the single write transaction that
/// `fenced_write` opens for the whole rotation. That transaction is refused if a newer
/// writer has taken the store's single-writer lease, and the re-sealed rows commit
/// together with the rest of the rotation or not at all.
pub(super) fn rotate_module_secrets_tx(
    tx: &rusqlite::Transaction<'_>,
    old_key: &MasterKey,
    new_key: &MasterKey,
    report: &mut KeyRotationReport,
) -> rusqlite::Result<()> {
    let rows = {
        let mut stmt = tx.prepare("SELECT * FROM module_secrets ORDER BY module_id, name")?;
        let mapped = stmt.query_map([], StoredModuleSecret::from_row)?;
        mapped.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for row in rows {
        let id = binding_id(&row.module_id, &row.name);
        if row.state == ModuleSecretState::Corrupt {
            report.already_corrupt.push(id);
            continue;
        }
        let value = match row.open(old_key) {
            Ok(value) => value,
            Err(_) => {
                tx.execute(
                    "UPDATE module_secrets SET state = 'corrupt' WHERE module_id = ?1 AND name = ?2",
                    rusqlite::params![row.module_id, row.name],
                )?;
                report.newly_quarantined.push(id);
                continue;
            }
        };
        let sealed = envelope::seal(
            new_key,
            &value,
            &RecordBinding {
                credential_id: &id,
                record_version: row.version,
            },
        )
        .map_err(|_| rusqlite_err("module secret re-seal failed"))?;
        tx.execute(
            "UPDATE module_secrets SET envelope = ?3, key_id = ?4 WHERE module_id = ?1 AND name = ?2",
            rusqlite::params![row.module_id, row.name, sealed, new_key.key_id().to_hex()],
        )?;
    }
    Ok(())
}
