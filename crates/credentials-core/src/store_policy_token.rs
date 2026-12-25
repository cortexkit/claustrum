//! Local authorization and release checks for narrowed GitHub App tokens.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::{
    agent_policy::{
        github_vocabulary::{release_kind, DEFAULT_GITHUB_VOCABULARY},
        Kind,
    },
    envelope::EnvelopeError,
    fleet_record_guard::{fleet_inventory_for, withhold_uncovered_fallbacks, FleetInventoryPair},
    oauth::OAuthCredential,
    record::RecordState,
};

use super::{
    audit_store::record_scoped_first_use_tx, fleet_records::FleetRecordTransaction,
    sha256_hex_of_bytes, store_agent_secrets::secret_home_role_conn, EncryptedStore,
    GrantOperation, SecretHomeRole, StoreOpError,
};

pub(super) const AUTHORIZATION_MODE_SETTING: &str = "authorization.mode";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTokenRequest {
    pub identity: String,
    pub service: String,
    pub kind: String,
    pub resource: String,
    #[serde(default, deserialize_with = "present_policy_version")]
    pub policy_version: Option<i64>,
    #[serde(default, deserialize_with = "present_value")]
    pub action: Option<Value>,
    #[serde(default, deserialize_with = "present_value")]
    pub action_digest: Option<Value>,
}

fn present_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    // Preserve explicit null and other malformed values until after grant and service checks.
    Value::deserialize(deserializer).map(Some)
}

fn present_policy_version<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i64>, D::Error> {
    i64::deserialize(deserializer).map(Some)
}

impl PolicyTokenRequest {
    fn check_action(&self) -> Result<(), PolicyTokenError> {
        match (&self.action, &self.action_digest) {
            (None, None) => Ok(()),
            (Some(Value::String(action)), Some(Value::String(digest)))
                if DEFAULT_GITHUB_VOCABULARY.supports_kind(action, digest, &self.kind) =>
            {
                Ok(())
            }
            (Some(Value::String(_)), Some(Value::String(_))) => {
                Err(PolicyTokenError::ActionDigestUnsupported)
            }
            _ => Err(PolicyTokenError::InvalidParams),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyTokenError {
    NotFound,
    GrantRevocationsPending,
    StoreError,
    InvalidParams,
    ActionDigestUnsupported,
    ActionRequired,
    GrantNotInEffect,
    GrantPaused,
    ScopeUnavailable,
    NotInstalled,
    NeedsReauth,
    Corrupt,
    VaultLocked,
    InstallationUnusable,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyTokenFailure {
    pub error: PolicyTokenError,
    pub mode: Option<&'static str>,
}

impl PolicyTokenFailure {
    fn new(error: PolicyTokenError, entered_transaction: bool) -> Self {
        let mode = (entered_transaction
            && !matches!(
                error,
                PolicyTokenError::NotFound
                    | PolicyTokenError::InvalidParams
                    | PolicyTokenError::GrantRevocationsPending
            ))
        .then_some("grants");
        Self { error, mode }
    }
}

pub type PolicyTokenDecision<T> = Result<T, PolicyTokenFailure>;

/// The plaintext row identity and a fingerprint of the exact sealed bytes it held.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PolicyTokenRecordKey {
    incarnation: String,
    record_version: u64,
    envelope_digest: String,
}

pub struct PolicyTokenRecord {
    pub key: PolicyTokenRecordKey,
    envelope: Vec<u8>,
}

pub struct PolicyTokenPlan {
    pub record: PolicyTokenRecord,
    pub repositories: Vec<String>,
    pub permissions: BTreeMap<String, String>,
}

/// The exact scope of a cached or newly minted token pending release.
pub struct PolicyTokenCandidate<'a> {
    pub record_key: &'a PolicyTokenRecordKey,
    pub expires_at_ms: i64,
    pub repositories: &'a [String],
    pub permissions: &'a BTreeMap<String, String>,
}

pub enum PolicyTokenHandoff {
    Released,
    RecordChanged(PolicyTokenRecord),
}

impl EncryptedStore {
    /// Set the stored mode (including malformed values for error-path tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_authorization_mode_for_test(&self, value: &str) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0) \
                 ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms",
                rusqlite::params![AUTHORIZATION_MODE_SETTING, value],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Check every local gate in one read snapshot before a caller may use the cache
    /// or contact GitHub. The route has already admitted this reserved principal.
    pub fn prepare_policy_token(
        &self,
        module_id: &str,
        request: Option<&PolicyTokenRequest>,
        clock: impl FnOnce() -> i64,
    ) -> PolicyTokenDecision<PolicyTokenPlan> {
        let mut entered_transaction = false;
        let closed_at_snapshot = self.grant_revoke_barrier().is_closed();
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                entered_transaction = true;
                let result = prepare(&tx, self, module_id, request, clock, closed_at_snapshot)?;
                tx.commit()?;
                Ok(result)
            })
            .map_err(|_| {
                PolicyTokenFailure::new(PolicyTokenError::StoreError, entered_transaction)
            })?
            .map_err(|error| PolicyTokenFailure::new(error, true))
    }

    /// Listing installation metadata needs the exact grant, but no signed binding
    /// or active policy: callers use the listing to discover possible bindings.
    pub fn prepare_installation_repositories(
        &self,
        module_id: &str,
        identity: Option<&str>,
    ) -> Result<PolicyTokenRecord, PolicyTokenError> {
        let closed_at_snapshot = self.grant_revoke_barrier().is_closed();
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let result =
                    read_granted_installation(&tx, self, module_id, identity, closed_at_snapshot)?;
                tx.commit()?;
                Ok(result)
            })
            .map_err(|_| PolicyTokenError::StoreError)?
    }

    /// Recheck the grant and row before releasing data fetched from GitHub. A
    /// replacement row must not inherit the previous installation's listing.
    pub fn handoff_installation_repositories(
        &self,
        module_id: &str,
        identity: &str,
        expected: &PolicyTokenRecordKey,
    ) -> Result<bool, PolicyTokenError> {
        self.fenced_write(|tx| {
            let record =
                match read_granted_installation(tx, self, module_id, Some(identity), false)? {
                    Ok(record) => record,
                    Err(error) => return Ok(Err(error)),
                };
            if &record.key != expected {
                return Ok(Ok(false));
            }
            record_scoped_first_use_tx(
                tx,
                identity,
                "reserved",
                Some(module_id),
                GrantOperation::PolicyToken.as_str(),
            )?;
            Ok(Ok(true))
        })
        .map_err(|_| PolicyTokenError::StoreError)?
    }

    /// Open the bytes already read by the gates. The ordinary credential read can
    /// quarantine the row; a token request must never change its state.
    pub fn open_policy_token_material(
        &self,
        identity: &str,
        record: PolicyTokenRecord,
    ) -> Result<OAuthCredential, PolicyTokenError> {
        self.open_github_app_material(identity, record.key.record_version, &record.envelope)
            .map_err(|error| match error {
                StoreOpError::Decrypt(EnvelopeError::KeyMismatch { .. }) => {
                    PolicyTokenError::VaultLocked
                }
                _ => PolicyTokenError::Corrupt,
            })?
            .ok_or(PolicyTokenError::InstallationUnusable)
    }

    /// Authorize release and commit first use together. No provider request is made
    /// while holding this writer transaction.
    pub fn handoff_policy_token(
        &self,
        module_id: &str,
        request: &PolicyTokenRequest,
        candidate: PolicyTokenCandidate<'_>,
        clock: impl Fn() -> i64,
    ) -> PolicyTokenDecision<PolicyTokenHandoff> {
        self.handoff_policy_token_with_probe(module_id, request, candidate, clock, || {})
    }

    pub(crate) fn handoff_policy_token_with_probe(
        &self,
        module_id: &str,
        request: &PolicyTokenRequest,
        candidate: PolicyTokenCandidate<'_>,
        clock: impl Fn() -> i64,
        after_grant: impl FnOnce(),
    ) -> PolicyTokenDecision<PolicyTokenHandoff> {
        let mut entered_transaction = false;
        self.fenced_write(|tx| {
            entered_transaction = true;
            if let Err(error) = serving_role(tx) {
                return Ok(Err(error));
            }
            if request.service != "github" {
                return Ok(Err(PolicyTokenError::NotFound));
            }
            if let Err(error) = require_exact_grant(
                tx,
                self.grant_revoke_barrier().is_closed(),
                module_id,
                &request.identity,
            )? {
                return Ok(Err(error));
            }
            after_grant();
            handoff_grants(tx, self, module_id, request, candidate, clock)
        })
        .map_err(|_| PolicyTokenFailure::new(PolicyTokenError::StoreError, entered_transaction))?
        .map_err(|error| PolicyTokenFailure::new(error, true))
    }
}

pub(super) fn serving_role(conn: &Connection) -> Result<(), PolicyTokenError> {
    if super::fleet_records::secrets::permission_mode_is_fleet(conn)
        .map_err(|_| PolicyTokenError::StoreError)?
    {
        return Ok(());
    }
    match secret_home_role_conn(conn) {
        SecretHomeRole::Single | SecretHomeRole::Home { .. } => Ok(()),
        SecretHomeRole::Remote { .. } | SecretHomeRole::RemoteSetupIncomplete { .. } => {
            Err(PolicyTokenError::NotFound)
        }
        SecretHomeRole::StoreError => Err(PolicyTokenError::StoreError),
    }
}

pub(super) fn require_exact_grant(
    conn: &Connection,
    closed: bool,
    module_id: &str,
    identity: &str,
) -> rusqlite::Result<Result<(), PolicyTokenError>> {
    use super::grant_revoke_barrier::{reserved_exact_admission, Admission};
    Ok(
        match reserved_exact_admission(
            conn,
            closed,
            module_id,
            identity,
            GrantOperation::PolicyToken,
        )? {
            Admission::Allowed => Ok(()),
            Admission::Absent => Err(PolicyTokenError::NotFound),
            Admission::Pending => Err(PolicyTokenError::GrantRevocationsPending),
        },
    )
}

fn read_granted_installation(
    conn: &Connection,
    store: &EncryptedStore,
    module_id: &str,
    identity: Option<&str>,
    closed_at_snapshot: bool,
) -> rusqlite::Result<Result<PolicyTokenRecord, PolicyTokenError>> {
    if let Err(error) = serving_role(conn) {
        return Ok(Err(error));
    }
    let Some(identity) = identity else {
        return Ok(Err(PolicyTokenError::InvalidParams));
    };
    if !identity.starts_with("github_app:") {
        return Ok(Err(PolicyTokenError::NotFound));
    }
    if let Err(error) = require_exact_grant(
        conn,
        closed_at_snapshot || store.grant_revoke_barrier().is_closed(),
        module_id,
        identity,
    )? {
        return Ok(Err(error));
    }
    read_record(conn, identity)
}

fn prepare(
    conn: &Transaction<'_>,
    store: &EncryptedStore,
    module_id: &str,
    request: Option<&PolicyTokenRequest>,
    clock: impl FnOnce() -> i64,
    closed_at_snapshot: bool,
) -> rusqlite::Result<Result<PolicyTokenPlan, PolicyTokenError>> {
    use PolicyTokenError as Error;
    if let Err(error) = serving_role(conn) {
        return Ok(Err(error));
    }
    let Some(request) = request else {
        return Ok(Err(Error::InvalidParams));
    };
    if request.service != "github" {
        return Ok(Err(Error::NotFound));
    }
    if let Err(error) = require_exact_grant(
        conn,
        closed_at_snapshot || store.grant_revoke_barrier().is_closed(),
        module_id,
        &request.identity,
    )? {
        return Ok(Err(error));
    }
    if let Err(error) = request.check_action() {
        return Ok(Err(error));
    }
    grants_plan(conn, store, request, clock, closed_at_snapshot)
}

fn grants_plan(
    tx: &Transaction<'_>,
    store: &EncryptedStore,
    request: &PolicyTokenRequest,
    clock: impl FnOnce() -> i64,
    closed_at_snapshot: bool,
) -> rusqlite::Result<Result<PolicyTokenPlan, PolicyTokenError>> {
    use PolicyTokenError as Error;
    let (Some(Value::String(action)), Some(Value::String(digest))) =
        (&request.action, &request.action_digest)
    else {
        return Ok(Err(Error::ActionRequired));
    };
    let bot: Option<(Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT github_app_id, github_app_agent FROM credentials WHERE credential_id = ?1",
            [&request.identity],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((Some(app_id), Some(holder))) = bot else {
        return Ok(Err(Error::GrantNotInEffect));
    };
    let row_key = bot_grant_row_key(&holder, &app_id, &request.resource);
    let records = FleetRecordTransaction::for_read(tx, store);
    let fleet = records.current_fleet()?;
    let now = u64::try_from(clock()).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let mut pairs = fleet_inventory_for(&records, &fleet, now)?;
    pairs.retain(|pair| pair.row.row_key == row_key);
    let grants_action = |pair: &FleetInventoryPair| {
        pair.row
            .actions
            .iter()
            .any(|stored| &stored.id == action && &stored.definition_digest == digest)
    };
    if !pairs.iter().any(grants_action) {
        return Ok(Err(Error::GrantNotInEffect));
    }
    // A pause ends by itself, but only the person can bring a removed computer back. So the
    // removal is answered first, and not as something to try again.
    if records.computer_was_removed()? {
        return Ok(Err(Error::GrantNotInEffect));
    }
    // Pause is transient only when the same grant would otherwise authorize this request.
    if records.fleet_is_paused(&fleet)? {
        return Ok(Err(Error::GrantPaused));
    }
    if closed_at_snapshot || store.grant_revoke_barrier().is_closed() {
        let mut open = Vec::new();
        for pair in pairs {
            if !super::grant_revoke_barrier::fleet_grant_is_gated_in_snapshot(tx, true, &pair.key)?
            {
                open.push(pair);
            }
        }
        // A grant that is waiting for revocations cannot supply the reads a fallback needs.
        withhold_uncovered_fallbacks(&mut open, &DEFAULT_GITHUB_VOCABULARY);
        if !open.iter().any(grants_action) {
            return Ok(Err(Error::GrantRevocationsPending));
        }
    }
    let Some(permissions) = release_kind(&request.kind)
        .and_then(Kind::agent_permissions)
        .filter(|permissions| !permissions.is_empty())
    else {
        return Ok(Err(Error::ScopeUnavailable));
    };
    let record = match read_record(tx, &request.identity)? {
        Ok(record) => record,
        Err(error) => return Ok(Err(error)),
    };
    Ok(Ok(PolicyTokenPlan {
        record,
        repositories: vec![request.resource.clone()],
        permissions: permissions.clone(),
    }))
}

pub(super) fn bot_grant_row_key(holder: &str, app_id: &str, resource: &str) -> String {
    let resource = resource.to_ascii_lowercase();
    format!("agent:{holder}|bot:github_app:{app_id}|repository:github:{resource}")
}

fn read_record(
    conn: &Connection,
    identity: &str,
) -> rusqlite::Result<Result<PolicyTokenRecord, PolicyTokenError>> {
    use PolicyTokenError as Error;
    let row = conn
        .query_row(
            "SELECT state, incarnation, record_version, envelope FROM credentials \
             WHERE credential_id = ?1 AND github_app_install_pending = 0",
            [identity],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get(1)?,
                    super::get_sql_uint(r, 2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((state, incarnation, record_version, envelope)) = row else {
        return Ok(Err(Error::NotInstalled));
    };
    let result = match RecordState::from_str(&state) {
        RecordState::Active => Ok(PolicyTokenRecord {
            key: PolicyTokenRecordKey {
                incarnation,
                record_version,
                envelope_digest: sha256_hex_of_bytes(&envelope),
            },
            envelope,
        }),
        RecordState::NeedsReauth | RecordState::Retired => Err(Error::NeedsReauth),
        RecordState::Corrupt => Err(Error::Corrupt),
    };
    Ok(result)
}

fn handoff_grants(
    tx: &Transaction<'_>,
    store: &EncryptedStore,
    module_id: &str,
    request: &PolicyTokenRequest,
    candidate: PolicyTokenCandidate<'_>,
    clock: impl Fn() -> i64,
) -> rusqlite::Result<Result<PolicyTokenHandoff, PolicyTokenError>> {
    use PolicyTokenError as Error;
    if let Err(error) = request.check_action() {
        return Ok(Err(error));
    }
    let plan = match grants_plan(tx, store, request, &clock, false)? {
        Ok(plan) => plan,
        Err(error) => return Ok(Err(error)),
    };
    let same_record = plan.record.key == *candidate.record_key;
    if same_record && candidate.expires_at_ms <= clock() {
        return Ok(Err(Error::Expired));
    }
    if plan.repositories != candidate.repositories || plan.permissions != *candidate.permissions {
        return Ok(Err(Error::ScopeUnavailable));
    }
    if !same_record {
        return Ok(Ok(PolicyTokenHandoff::RecordChanged(plan.record)));
    }
    release_token(tx, module_id, &request.identity)
}

fn release_token(
    tx: &Transaction<'_>,
    module_id: &str,
    identity: &str,
) -> rusqlite::Result<Result<PolicyTokenHandoff, PolicyTokenError>> {
    record_scoped_first_use_tx(
        tx,
        identity,
        "reserved",
        Some(module_id),
        GrantOperation::PolicyToken.as_str(),
    )?;
    Ok(Ok(PolicyTokenHandoff::Released))
}
