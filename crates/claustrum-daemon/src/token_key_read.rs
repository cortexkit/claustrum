//! Admission and wire projection for token-key reads.

use super::*;
use credentials_core::catalog::{CatalogKeyKind, TokenKeyProvider, PROVIDER_CATALOG};
use credentials_core::store::{
    flow_entries::{valid_token_scope_method, TOKEN_SCOPE_MAX_ENTRY_BYTES},
    TokenKeyReadError, TokenKeyReadRequest, TokenKeyReply,
};

// THRESHOLD: a present scope contains at least one request.
const TOKEN_SCOPE_MIN_ENTRIES: usize = 1;
// THRESHOLD: maximum number of requests carried in one narrowed token.
const TOKEN_SCOPE_MAX_ENTRIES: usize = 16;

#[cfg_attr(test, derive(Serialize))]
pub struct Scope(Vec<String>);

impl Scope {
    pub(super) fn deserialize_present<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Self>, D::Error> {
        use serde::de::Error as _;
        let invalid = || D::Error::custom("invalid token scope");
        // Deserialize a list, not an Option: an explicit null isn't an omitted scope.
        let mut entries = Vec::<String>::deserialize(deserializer).map_err(|_| invalid())?;
        if !(TOKEN_SCOPE_MIN_ENTRIES..=TOKEN_SCOPE_MAX_ENTRIES).contains(&entries.len())
            || entries.iter().any(|entry| !valid_scope_entry(entry))
        {
            return Err(invalid());
        }
        entries.sort_unstable();
        if entries.windows(2).any(|entries| entries[0] == entries[1]) {
            return Err(invalid());
        }
        Ok(Some(Self(entries)))
    }
}

fn valid_scope_entry(entry: &str) -> bool {
    entry.len() <= TOKEN_SCOPE_MAX_ENTRY_BYTES
        && entry.split_once(' ').is_some_and(|(method, path)| {
            valid_token_scope_method(method)
                && credentials_core::agent_secret::validate_path(path).is_ok()
        })
}

impl std::fmt::Debug for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scope").field("len", &self.0.len()).finish()
    }
}

impl std::fmt::Debug for GetResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GetResult")
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

pub(super) fn descriptor(row: &TokenKeyProvider) -> Option<ScopedDescriptor> {
    let auth = row.auth?;
    if row.hosts.is_empty() {
        return None;
    }
    Some(ScopedDescriptor::Key(ScopedKeyDescriptor {
        auth: ScopedKeyAuth {
            header: auth.header.into(),
            scheme: auth.scheme.wire_name().into(),
        },
        hosts: row.hosts.iter().map(|host| (*host).into()).collect(),
        invalid_key: None,
        base_url: None,
        headers: None,
    }))
}

pub(super) fn check_remote_scope(params: &GetScopedParams, remote: bool) -> Result<(), ReadError> {
    if params.scope.is_some() && remote {
        Err(ReadError::ScopeUnsupported)
    } else {
        Ok(())
    }
}

fn read_error(code: TokenKeyReadError) -> ReadError {
    match code {
        TokenKeyReadError::NotFound => ReadError::NotFound,
        TokenKeyReadError::NeedsReauth => ReadError::NeedsReauth,
        TokenKeyReadError::Corrupt => ReadError::Corrupt,
        TokenKeyReadError::VaultLocked => ReadError::VaultLocked,
        TokenKeyReadError::Failed => ReadError::RefreshFailed,
        TokenKeyReadError::TtlUnsatisfiable => ReadError::TtlUnsatisfiable,
        TokenKeyReadError::RateLimited => ReadError::RateLimited,
    }
}

fn reply(
    id: &str,
    served: TokenKeyReply,
    scoped_descriptor: Option<ScopedDescriptor>,
) -> GetOutcome {
    GetOutcome::Ok(GetResult {
        payload: served.token.to_vec(),
        expires_at_ms: Some(served.expires_at_ms),
        record_version: served.record_version,
        credential_id: Some(id.to_owned()),
        project_id: None,
        account_id: None,
        person_id: None,
        org_id: None,
        email: None,
        org_name: None,
        scoped_descriptor: scoped_descriptor.map(Box::new),
    })
}

impl ReadSurface {
    pub(super) async fn read_token_key_scoped(
        &self,
        caller: &crate::federation::ingress::ScopedCaller,
        params: &GetScopedParams,
        authorization: &ScopedAuthorization,
        incarnation: &str,
    ) -> Option<GetOutcome> {
        let id = params.credential_id.as_str();
        let (kind, name) = &authorization.principal;
        let actor = if *kind == "enrolled" {
            format!("enrolled:{name}")
        } else {
            name.clone()
        };
        let store = self.engine.store();
        let read = TokenKeyReadRequest {
            id,
            incarnation,
            min_ttl_ms: params.min_ttl_ms,
            scope: params.scope.as_ref().map(|scope| scope.0.as_slice()),
            force_refresh: false,
            settings_only: authorization.settings_read.is_some(),
            actor: &actor,
        };
        let served = match store
            .read_token_key(PROVIDER_CATALOG, read, || self.engine.clock_ms())
            .await
        {
            Ok(Some(served)) => served,
            Ok(None) => {
                return params
                    .scope
                    .as_ref()
                    .map(|_| err(ReadError::ScopeUnsupported))
            }
            Err(code) => return Some(err(read_error(code))),
        };
        // A shared mint can outlive the reader's grant. Never release its result
        // on the strength of the grant or enrollment token checked before the wait.
        match crate::grant_revoke_wait::Deadline::current()
            .recheck(
                store.grant_revoke_barrier(),
                || async {
                    self.authorize_scoped_as(
                        caller,
                        params.enrollment_token.as_deref(),
                        id,
                        GrantOperation::Read,
                        ScopedGrantCheck::Use,
                    )
                },
                |result| matches!(result, Err(ReadError::GrantRevocationsPending)),
            )
            .await
        {
            Ok(current)
                if current.settings_read.is_none()
                    && current.principal == authorization.principal => {}
            Ok(_) => return Some(err(ReadError::NotFound)),
            Err(code) => return Some(err(code)),
        }
        if let Err(code) = self.recheck_token_key(id, incarnation) {
            return Some(err(code));
        }
        let row = PROVIDER_CATALOG
            .inventory_provider(id, None, CatalogKeyKind::TokenKey)
            .token_key;
        Some(reply(
            id,
            served,
            ScopedDescriptor::for_record(id, None, None, &[], row),
        ))
    }

    pub(super) async fn read_token_key_handle(
        &self,
        connection_id: u64,
        params: &GetParams,
        id: &str,
        incarnation: &str,
    ) -> Option<GetOutcome> {
        let store = self.engine.store();
        let read = TokenKeyReadRequest {
            id,
            incarnation,
            min_ttl_ms: params.min_ttl_ms,
            scope: None,
            force_refresh: params.force_refresh,
            settings_only: false,
            actor: &format!("conn-{}", connection_id as u16),
        };
        let served = match store
            .read_token_key(PROVIDER_CATALOG, read, || self.engine.clock_ms())
            .await
        {
            Ok(served) => served?,
            Err(code) => return Some(err(read_error(code))),
        };
        match store.resolve_handle_with_incarnation(&params.handle) {
            Ok((current_id, current)) if current_id == id && current == incarnation => {}
            Ok(_) => return Some(err(ReadError::NotFound)),
            Err(error) => return Some(err(map_store_error(&error))),
        }
        if let Err(code) = self.recheck_token_key(id, incarnation) {
            return Some(err(code));
        }
        Some(reply(id, served, None))
    }

    fn recheck_token_key(&self, id: &str, incarnation: &str) -> Result<(), ReadError> {
        let meta = self
            .engine
            .store()
            .meta(id)
            .map_err(|error| map_store_error(&error))?;
        if meta.incarnation.as_deref() != Some(incarnation) {
            return Err(ReadError::NotFound);
        }
        use credentials_core::store::RecordState;
        match meta.state {
            RecordState::Active => Ok(()),
            RecordState::NeedsReauth | RecordState::Retired => Err(ReadError::NeedsReauth),
            RecordState::Corrupt => Err(ReadError::Corrupt),
        }
    }

    pub(super) fn token_key_denies_settings(&self, id: &str, incarnation: &str) -> bool {
        self.engine
            .store()
            .is_token_key(id, incarnation)
            .unwrap_or(true)
    }

    pub(super) fn report_token_key(
        &self,
        id: &str,
        incarnation: &str,
        params: &ReportAuthFailureParams,
        settings_only: bool,
        observation: credentials_core::store::AuthObservation<'_>,
    ) -> Result<bool, ReadError> {
        if settings_only && self.token_key_denies_settings(id, incarnation) {
            return Err(ReadError::NotFound);
        }
        self.engine
            .store()
            .report_token_key_auth_failure(
                id,
                incarnation,
                params.record_version,
                credentials_core::store::AuthObservation {
                    // The next read makes a new token, as it does for a refreshable login.
                    kind: credentials_core::audit::AuthEventKind::ConsumerReportStale.as_str(),
                    ..observation
                },
            )
            .map_err(read_error)
    }
}
