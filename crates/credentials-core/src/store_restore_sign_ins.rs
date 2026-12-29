use super::{damaged, not_portable, read_metadata, RestoreKeyMetadata, RestoreKeyRow};
use crate::{
    federation::is_lower_hex_16_bytes,
    granted_scopes::{MAX_GRANTED_SCOPES, MAX_GRANTED_SCOPE_BYTES},
    record::{VaultRecord, RECORD_SCHEMA_VERSION},
    recovery::restore_summary::RestoreReason,
    refresh_adapters::{can_restore_sign_in, mcp, record_renewal, Renewal},
    store::{
        restore_items::{decoded_column, RestoreItemReadError},
        EncryptedStore,
    },
};
use rusqlite::{params, Connection, Row};

pub(in crate::store) struct RestoreSignInCandidate<'a> {
    pub(in crate::store) id: &'a str,
    record: VaultRecord,
    metadata: RestoreKeyMetadata,
    incarnation: String,
    sign_in_id: String,
    signed_in_at_ms: Option<i64>,
    paused: bool,
}

pub(in crate::store) struct PreparedRestoreSignIn<'a> {
    pub(in crate::store) id: &'a str,
    pub(in crate::store) record: VaultRecord,
    pub(in crate::store) metadata: RestoreKeyMetadata,
    pub(in crate::store) sign_in_id: String,
    pub(in crate::store) signed_in_at_ms: Option<i64>,
}

pub(super) fn classify<'a>(
    conn: &Connection,
    row: &Row<'_>,
    id: &'a str,
    record: VaultRecord,
    active: bool,
) -> Result<RestoreKeyRow<'a>, RestoreItemReadError> {
    if record.schema_version != RECORD_SCHEMA_VERSION
        || record.record_version != row.get::<_, i64>(2)? as u64
    {
        return Ok(damaged(None));
    }
    let columns = || {
        Ok((
            row.get::<_, String>(5)?,
            row.get(6)?,
            row.get::<_, bool>(7)?,
            row.get(8)?,
        ))
    };
    let Some((incarnation, sign_in_id, stale, signed_in_at_ms)) = decoded_column(columns())? else {
        return Ok(damaged(None));
    };
    let blocked =
        crate::store::replacement::blocked_column(crate::store::REPLACEMENT_SCHEMA_VERSION);
    let (moved, leaving, intent, replaced): (bool, bool, bool, bool) = conn.prepare_cached(&format!(
        "SELECT EXISTS(SELECT 1 FROM login_moves WHERE credential_id = ?1 AND state = 'moved' AND incarnation = ?2),
                EXISTS(SELECT 1 FROM login_moves WHERE credential_id = ?1 AND state = 'leaving'),
                EXISTS(SELECT 1 FROM refresh_intent WHERE credential_id = ?1), {blocked}
                FROM credentials WHERE credential_id = ?1"
    ))?.query_row(params![id, incarnation], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))?;
    // Move rows name a local incarnation. An ended move at a reused name does not
    // prove the current local row is a copy. A leaving move still reserves the name.
    if moved {
        return Ok(not_portable());
    }
    let Some(metadata) = decoded_column(read_metadata(conn, row, id, false))? else {
        return Ok(damaged(None));
    };
    Ok(RestoreKeyRow::SignIn(Box::new(RestoreSignInCandidate {
        id,
        record,
        metadata,
        incarnation,
        sign_in_id,
        signed_in_at_ms,
        paused: !active || stale || leaving || intent || replaced,
    })))
}

impl<'a> RestoreSignInCandidate<'a> {
    // Check the destination name first so an existing login never prompts a new sign-in.
    pub(in crate::store) fn prepare(
        self,
        now: i64,
    ) -> Result<PreparedRestoreSignIn<'a>, RestoreReason> {
        let refused = RestoreReason::NotAcceptedHere;
        if !is_lower_hex_16_bytes(&self.incarnation)
            || !is_lower_hex_16_bytes(&self.sign_in_id)
            || self.signed_in_at_ms.is_some_and(|time| time < 0)
            || self.metadata.this_computer_only
            || !self.metadata.accepts(self.id, self.record.kind)
            || self
                .metadata
                .label
                .as_deref()
                .is_some_and(|label| !crate::display_name::is_displayable(label))
            || !valid_oauth_metadata(&self.record)
        {
            return Err(refused);
        }
        let record = EncryptedStore::prepare_restore_sign_in_record(self.id, self.record)
            .map_err(|_| refused)?;
        if self.paused || !can_restore_sign_in(&record, now) {
            return Err(RestoreReason::SignInAgain);
        }
        Ok(PreparedRestoreSignIn {
            id: self.id,
            record,
            metadata: self.metadata,
            sign_in_id: self.sign_in_id,
            signed_in_at_ms: self.signed_in_at_ms,
        })
    }
}

fn valid_oauth_metadata(record: &VaultRecord) -> bool {
    let Some(oauth) = record.oauth.as_ref() else {
        return false;
    };
    if record.audit_each_signature || record.operator_sign || !valid_scopes(&oauth.scopes) {
        return false;
    }
    let adapter = record.refresh_adapter.as_deref();
    let generic_mcp = adapter == Some(mcp::GENERIC_ADAPTER_NAME);
    let mcp_login = generic_mcp || adapter == Some(mcp::ADAPTER_NAME);
    let resource_valid = |value: &str| mcp::Resource::parse(value.to_owned()).is_ok();
    match (generic_mcp, record.resource.as_deref()) {
        (true, Some(url)) if resource_valid(url) => (),
        (false, None) => (),
        _ => return false,
    }
    if record
        .issuer
        .as_deref()
        .is_some_and(|url| !mcp_login || !resource_valid(url))
        || oauth
            .service_resource
            .as_deref()
            .is_some_and(|url| !generic_mcp || !resource_valid(url))
        || record.granted_scopes.as_ref().is_some_and(|grant| {
            !mcp_login || !valid_scopes(grant) || grant.windows(2).any(|pair| pair[0] >= pair[1])
        })
    {
        return false;
    }
    // A login that can never exchange its credential must have access material to serve.
    !matches!(
        record_renewal(record),
        Some(Renewal::SignInAgainAt(_) | Renewal::UntilReported(_))
    ) || (!oauth.access_token.expose().trim().is_empty() && !record.payload.expose().is_empty())
}

fn valid_scopes(scopes: &[String]) -> bool {
    // RFC 6749 scope tokens may contain printable ASCII except space, quotes and backslash.
    scopes.len() <= MAX_GRANTED_SCOPES
        && scopes.iter().map(String::len).sum::<usize>() <= MAX_GRANTED_SCOPE_BYTES
        && scopes.iter().all(|scope| {
            !scope.is_empty()
                && scope
                    .bytes()
                    .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
        })
}
