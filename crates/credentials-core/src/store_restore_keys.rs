//! Read and prepare portable credential rows from the verified restore snapshot.

use super::{
    restore_items::{decoded_column, RestoreItemReadError},
    restore_source::RestoreSourceSnapshot,
    *,
};
use crate::{
    gateway::GatewaySettings,
    recovery::restore_summary::{RestoreItemType, RestoreOutcome, RestoreReason},
};
use rusqlite::{Connection, Row};
use subtle::ConstantTimeEq;

#[path = "store_restore_sign_ins.rs"]
mod sign_ins;
pub(super) use sign_ins::PreparedRestoreSignIn;

const CHAT_PREFIX: &str = "opaque:broca-deployment:";
const COLUMNS: &str = "SELECT credential_id, state, record_version, envelope, this_computer_only, \
                             incarnation, COALESCE(sign_in_id, incarnation), stale_pending, signed_in_at_ms \
                      FROM credentials";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RestoreKeyKind {
    Static,
    Chat(u64),
}

impl RestoreKeyKind {
    pub(super) fn item_type(self) -> RestoreItemType {
        match self {
            Self::Static => RestoreItemType::StaticKey,
            Self::Chat(_) => RestoreItemType::ChatKey,
        }
    }
}

pub(super) enum RestoreKeyRow<'a> {
    Decided {
        item_type: RestoreItemType,
        outcome: RestoreOutcome,
        reason: RestoreReason,
        chat_number: Option<u64>,
    },
    Candidate(Box<RestoreKeyCandidate<'a>>),
    SignIn(Box<sign_ins::RestoreSignInCandidate<'a>>),
}

pub(super) struct RestoreKeyCandidate<'a> {
    pub(super) id: &'a str,
    pub(super) kind: RestoreKeyKind,
    record: VaultRecord,
    metadata: RestoreKeyMetadata,
}

pub(super) struct RestoreKeyMetadata {
    pub(super) label: Option<String>,
    pub(super) groups: Vec<String>,
    pub(super) provider_ids: Vec<String>,
    pub(super) gateway: Option<GatewaySettings>,
    pub(super) plan: Option<sync::live::SyncPlan>,
    pub(super) payment: Option<charge_basis_store::SyncChargeBasis>,
    pub(super) this_computer_only: bool,
}

pub(super) struct PreparedRestoreKey<'a> {
    pub(super) id: &'a str,
    pub(super) kind: RestoreKeyKind,
    pub(super) record: VaultRecord,
    pub(super) metadata: RestoreKeyMetadata,
}

/// Visit in source position order. The position counts every row, even an excluded one.
pub(super) fn visit_restore_keys<E: From<RestoreItemReadError>>(
    source: &RestoreSourceSnapshot<'_>,
    mut visit: impl FnMut(u64, RestoreKeyRow<'_>) -> Result<(), E>,
) -> Result<(), E> {
    let mut stmt = source
        .conn
        .prepare(&format!("{COLUMNS} ORDER BY credential_id COLLATE BINARY"))
        .map_err(RestoreItemReadError::from)?;
    let mut rows = stmt.query([]).map_err(RestoreItemReadError::from)?;
    let mut position = 0;
    while let Some(row) = rows.next().map_err(RestoreItemReadError::from)? {
        position += 1;
        let id = decoded_column(row.get::<_, String>(0))?;
        let classified = match id.as_deref() {
            Some(id) => classify_key(source, row, id)?,
            None => damaged(None),
        };
        visit(position, classified)?;
    }
    Ok(())
}

/// Reread in the same source snapshot. A missing row is a failed reread, not a skip.
pub(super) fn reread_restore_key<'a>(
    source: &RestoreSourceSnapshot<'_>,
    id: &'a str,
) -> Result<RestoreKeyRow<'a>, RestoreItemReadError> {
    let mut stmt = source
        .conn
        .prepare(&format!("{COLUMNS} WHERE credential_id = ?1"))?;
    let mut rows = stmt.query([id])?;
    classify_key(
        source,
        rows.next()?.ok_or(RestoreItemReadError::Storage)?,
        id,
    )
}

fn chat_number(id: &str) -> Option<u64> {
    let number = id.strip_prefix(CHAT_PREFIX)?;
    if number.is_empty()
        || (number.len() != 1 && number.starts_with('0'))
        || !number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    number.parse().ok()
}

fn excluded_id(id: &str, chat_number: Option<u64>) -> bool {
    handles::vault_managed_credential_id(id)
        || crate::federation::is_fleet_key_id(id)
        || crate::federation::is_bus_key_id(id)
        || id == CORTEXKIT_GITHUB_RECORD_ID
        || ["signing:", "kem:", "github_app:"]
            .iter()
            .any(|prefix| id.starts_with(prefix))
        || (id.starts_with(CHAT_PREFIX) && chat_number.is_none())
}

fn portable_record(id: &str, chat: bool, record: &VaultRecord) -> bool {
    (!chat || record.kind == CredentialKind::Opaque)
        && sync_local::credential_syncs(id, record, false)
}

fn early_type(chat_number: Option<u64>) -> RestoreItemType {
    if chat_number.is_some() {
        RestoreItemType::ChatKey
    } else {
        RestoreItemType::OtherCredential
    }
}

fn not_portable() -> RestoreKeyRow<'static> {
    RestoreKeyRow::Decided {
        item_type: RestoreItemType::OtherCredential,
        outcome: RestoreOutcome::Skipped,
        reason: RestoreReason::NotPortable,
        chat_number: None,
    }
}

fn damaged(chat_number: Option<u64>) -> RestoreKeyRow<'static> {
    RestoreKeyRow::Decided {
        item_type: early_type(chat_number),
        outcome: RestoreOutcome::Damaged,
        reason: RestoreReason::Unreadable,
        chat_number,
    }
}

fn not_active(chat_number: Option<u64>) -> RestoreKeyRow<'static> {
    RestoreKeyRow::Decided {
        item_type: early_type(chat_number),
        outcome: RestoreOutcome::Skipped,
        reason: RestoreReason::NotActive,
        chat_number,
    }
}

fn open_body(row: &Row<'_>, key: &MasterKey, id: &str) -> rusqlite::Result<Option<VaultRecord>> {
    let version: i64 = row.get(2)?;
    let envelope: Vec<u8> = row.get(3)?;
    if version < 0 {
        return Ok(None);
    }
    Ok(
        credentials::open_credential_read_only(key, id, version, &envelope)
            .ok()
            .and_then(|body| VaultRecord::decode(&body).ok()),
    )
}

fn classify_key<'a>(
    source: &RestoreSourceSnapshot<'_>,
    row: &Row<'_>,
    id: &'a str,
) -> Result<RestoreKeyRow<'a>, RestoreItemReadError> {
    let chat_number = chat_number(id);
    if excluded_id(id, chat_number) {
        return Ok(not_portable());
    }
    let active = match decoded_column(row.get::<_, String>(1))?
        .as_deref()
        .map(RecordState::from_str)
    {
        Some(RecordState::Active) => true,
        Some(RecordState::NeedsReauth) => false,
        Some(RecordState::Corrupt) | None => return Ok(damaged(chat_number)),
        Some(RecordState::Retired) => return Ok(not_active(chat_number)),
    };
    let Some(Some(record)) = decoded_column(open_body(row, source.key, id))? else {
        return Ok(damaged(chat_number));
    };
    if record.refresh_adapter.as_deref() == Some(crate::refresh_adapters::github_app::ADAPTER_NAME)
    {
        return Ok(not_portable());
    }
    if chat_number.is_none() && check_movable(&record).is_ok() {
        return sign_ins::classify(source.conn, row, id, record, active);
    }
    if !active {
        return Ok(not_active(chat_number));
    }
    let Some(metadata) =
        decoded_column(read_metadata(source.conn, row, id, chat_number.is_some()))?
    else {
        return Ok(damaged(chat_number));
    };
    if !portable_record(id, chat_number.is_some(), &record) {
        return Ok(not_portable());
    }
    Ok(RestoreKeyRow::Candidate(Box::new(RestoreKeyCandidate {
        id,
        kind: chat_number.map_or(RestoreKeyKind::Static, RestoreKeyKind::Chat),
        record,
        metadata,
    })))
}

fn read_metadata(
    conn: &Connection,
    row: &Row<'_>,
    id: &str,
    chat: bool,
) -> rusqlite::Result<RestoreKeyMetadata> {
    let marked: bool = row.get(4)?;
    Ok(RestoreKeyMetadata {
        label: conn
            .query_row(
                "SELECT label FROM sync_credential_labels WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()?,
        groups: sync_local::credential_categories(conn, id)?,
        provider_ids: provider_ids_from_conn(conn, id, read_schema_version(conn)?)?,
        gateway: gateway::decode_settings_conn(conn, id)?,
        plan: sync_local::credential_plan(conn, id)?,
        payment: charge_basis_store::sync_charge_setting(conn, id)?,
        this_computer_only: marked || chat,
    })
}

impl<'a> RestoreKeyCandidate<'a> {
    /// Call only after a name-taken check. Static keys do not disclose equality.
    pub(super) fn taken_outcome(
        &self,
        conn: &Connection,
        key: &MasterKey,
    ) -> Result<RestoreOutcome, RestoreItemReadError> {
        if matches!(self.kind, RestoreKeyKind::Static) {
            return Ok(RestoreOutcome::AlreadyHere);
        }
        let mut stmt = conn.prepare(&format!("{COLUMNS} WHERE credential_id = ?1"))?;
        let mut rows = stmt.query([self.id])?;
        let conflict = RestoreOutcome::ChatKeyConflict;
        let Some(row) = rows.next()? else {
            return Ok(conflict);
        };
        let state = decoded_column(row.get::<_, String>(1))?;
        if state.as_deref() != Some("active") {
            return Ok(conflict);
        }
        let Some(Some(record)) = decoded_column(open_body(row, key, self.id))? else {
            return Ok(conflict);
        };
        if portable_record(self.id, true, &record)
            && bool::from(record.payload.expose().ct_eq(self.record.payload.expose()))
        {
            Ok(RestoreOutcome::AlreadyHere)
        } else {
            Ok(conflict)
        }
    }

    /// Validate a new key after checking whether its name is taken. Restore accepts
    /// a TokenKey under a tokenkey: id; the ordinary credential deposit refuses it.
    pub(super) fn prepare(self) -> Result<PreparedRestoreKey<'a>, RestoreReason> {
        let Self {
            id,
            kind,
            record,
            metadata,
        } = self;
        let refused = RestoreReason::NotAcceptedHere;
        if !metadata.accepts(id, record.kind) {
            return Err(refused);
        }
        let record = EncryptedStore::prepare_restore_key_record(id, record).map_err(|_| refused)?;
        Ok(PreparedRestoreKey {
            id,
            kind,
            record,
            metadata,
        })
    }
}

impl RestoreKeyMetadata {
    fn accepts(&self, id: &str, kind: CredentialKind) -> bool {
        use crate::provider_ids::{
            check_provider_ids, check_reserved_provider_ids, MAX_PROVIDER_IDS_PER_CREDENTIAL,
        };

        if !self
            .groups
            .iter()
            .all(|group| crate::catalog::valid_category_name(group))
            || self.provider_ids.len() > MAX_PROVIDER_IDS_PER_CREDENTIAL
            || check_provider_ids(&self.provider_ids).is_err()
            || self.plan.as_ref().is_some_and(|plan| {
                !crate::plan_tier::valid_plan_tier(&plan.plan_tier)
                    || plan.since_ms.is_some_and(|since| {
                        !u64::try_from(since).is_ok_and(|since| {
                            crate::plan_tier::valid_plan_tier_since_ms(since, u64::MAX)
                        })
                    })
            })
            || self.payment.as_ref().is_some_and(|setting| {
                kind != CredentialKind::ApiKey
                    || (setting.allowance.is_some()
                        && setting.basis != crate::charge_basis::ChargeBasis::MeteredApi)
            })
        {
            return false;
        }
        match &self.gateway {
            Some(settings) => {
                kind == CredentialKind::ApiKey
                    && self.groups == ["llm-gateway"]
                    && crate::gateway::validate_gateway_settings(id, settings, &self.provider_ids)
                        .is_ok()
            }
            None => check_reserved_provider_ids(&self.provider_ids).is_ok(),
        }
    }
}

#[cfg(test)]
#[path = "store_restore_keys_tests.rs"]
mod tests;
