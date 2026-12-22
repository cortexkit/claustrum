//! Local authorization and release checks for narrowed GitHub App tokens.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{
    agent_policy::{
        github_vocabulary::{release_kind, DEFAULT_GITHUB_VOCABULARY},
        AgentPolicy, Approval, Binding, Class, Identity, Kind,
    },
    audit::{AuditOp, AuditRecord},
    broker_action::{valid_ulid, BrokerActionLeg},
    envelope::EnvelopeError,
    federation::is_lower_hex_sha256,
    fleet_record_guard::{fleet_inventory_for, withhold_uncovered_fallbacks, FleetInventoryPair},
    oauth::OAuthCredential,
    record::RecordState,
};

use super::{
    agent_policy::{agent_policy_fleet_conn, AgentPolicyFleet, AgentPolicySummary},
    append_audit_tx,
    audit_store::record_scoped_first_use_tx,
    fleet_records::FleetRecordTransaction,
    sha256_hex_of_bytes,
    store_agent_secrets::secret_home_role_conn,
    EncryptedStore, GrantOperation, SecretHomeRole, StoreOpError,
};

const MAX_POLICY_TOKEN_REPOSITORIES: usize = 500;
pub(super) const AUTHORIZATION_MODE_SETTING: &str = "authorization.mode";

// Keep the common case of a ready document and one rollout document warm. A
// snapshot with more reported versions can parse the others on demand.
#[derive(Default)]
pub(super) struct ParsedPolicyMemo(Mutex<[Option<ParsedPolicy>; 2]>);

struct ParsedPolicy {
    version: i64,
    sha256: String,
    policy: Arc<AgentPolicy>,
}

#[cfg(test)]
thread_local! {
    pub(super) static POLICY_TOKEN_POLICY_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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
    #[serde(default, deserialize_with = "present_value")]
    pub approval_request_id: Option<Value>,
    #[serde(default, deserialize_with = "present_value")]
    pub request_sha256: Option<Value>,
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

struct ApprovalProof<'a> {
    request_id: &'a str,
    request_sha256: &'a str,
}

impl PolicyTokenRequest {
    fn checked_approval_proof(&self) -> Result<Option<ApprovalProof<'_>>, PolicyTokenError> {
        let proof = self.approval_proof()?;
        self.check_action()?;
        Ok(proof)
    }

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

    fn approval_proof(&self) -> Result<Option<ApprovalProof<'_>>, PolicyTokenError> {
        match (&self.approval_request_id, &self.request_sha256) {
            (None, None) => Ok(None),
            (Some(Value::String(request_id)), Some(Value::String(request_sha256)))
                if valid_ulid(request_id) && is_lower_hex_sha256(request_sha256) =>
            {
                Ok(Some(ApprovalProof {
                    request_id,
                    request_sha256,
                }))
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
    OnceApprovalUnavailable,
    ActionRequired,
    GrantNotInEffect,
    GrantPaused,
    VersionNotActive,
    ApprovalRequired,
    ApprovalInvalid,
    ApprovalPolicyChanged,
    ScopeUnavailable,
    NotInstalled,
    NeedsReauth,
    Corrupt,
    VaultLocked,
    InstallationUnusable,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationMode {
    Policy,
    Grants,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyTokenFailure {
    pub error: PolicyTokenError,
    pub mode: Option<AuthorizationMode>,
}

impl PolicyTokenFailure {
    fn new(error: PolicyTokenError, mode: Option<AuthorizationMode>) -> Self {
        let mode = match error {
            PolicyTokenError::NotFound
            | PolicyTokenError::InvalidParams
            | PolicyTokenError::GrantRevocationsPending => None,
            _ => mode,
        };
        Self { error, mode }
    }
}

pub type PolicyTokenDecision<T> = Result<(T, AuthorizationMode), PolicyTokenFailure>;

pub(super) fn authorization_mode(conn: &Connection) -> rusqlite::Result<Option<AuthorizationMode>> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE name = ?1",
            [AUTHORIZATION_MODE_SETTING],
            |row| row.get(0),
        )
        .optional()?;
    Ok(match value.as_deref() {
        None | Some("policy") => Some(AuthorizationMode::Policy),
        Some("grants") => Some(AuthorizationMode::Grants),
        Some(_) => None,
    })
}

fn with_authorization_mode<T>(
    tx: &Transaction<'_>,
    observed: &mut Option<AuthorizationMode>,
    decide: impl FnOnce(AuthorizationMode) -> rusqlite::Result<Result<T, PolicyTokenError>>,
) -> rusqlite::Result<PolicyTokenDecision<T>> {
    let Some(mode) = authorization_mode(tx)? else {
        return Ok(Err(PolicyTokenFailure::new(
            PolicyTokenError::StoreError,
            None,
        )));
    };
    // Keep the observed mode even if a later statement or the commit fails.
    *observed = Some(mode);
    Ok(decide(mode)?
        .map(|result| (result, mode))
        .map_err(|error| PolicyTokenFailure::new(error, Some(mode))))
}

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
    attested_agent: Option<String>,
}

pub struct PolicyTokenPlan {
    pub record: PolicyTokenRecord,
    pub repositories: Vec<String>,
    pub permissions: BTreeMap<String, String>,
    pub approval_leg: Option<i64>,
}

/// The exact scope of a cached or newly minted token pending release.
pub struct PolicyTokenCandidate<'a> {
    pub record_key: &'a PolicyTokenRecordKey,
    pub expires_at_ms: i64,
    pub approval_leg: Option<i64>,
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
                params![AUTHORIZATION_MODE_SETTING, value],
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
        let mut mode = None;
        let closed_at_snapshot = self.grant_revoke_barrier().is_closed();
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let result = with_authorization_mode(&tx, &mut mode, |mode| {
                    prepare(
                        &tx,
                        mode,
                        self,
                        module_id,
                        request,
                        clock,
                        closed_at_snapshot,
                    )
                })?;
                tx.commit()?;
                Ok(result)
            })
            .map_err(|_| PolicyTokenFailure::new(PolicyTokenError::StoreError, mode))?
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
        let mut mode = None;
        self.fenced_write(|tx| {
            with_authorization_mode(tx, &mut mode, |mode| {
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
                match mode {
                    AuthorizationMode::Policy => {
                        handoff(tx, self, module_id, request, candidate, clock)
                    }
                    AuthorizationMode::Grants => {
                        handoff_grants(tx, self, module_id, request, candidate, clock)
                    }
                }
            })
        })
        .map_err(|_| PolicyTokenFailure::new(PolicyTokenError::StoreError, mode))?
    }
}

#[cfg(test)]
#[test]
fn policy_token_mode_is_read_inside_both_transactions() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};

    let (_dir, store) = super::taxonomy_tests::rig("policy-token-mode-transactions", 78);
    store.set_authorization_mode_for_test("unknown").unwrap();
    let mode_reads = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&mode_reads);
    store
        .with_raw_writer_mut(|conn| {
            let mut in_transaction = false;
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                match context.action {
                    AuthAction::Transaction { operation } => {
                        in_transaction = operation == TransactionOperation::Begin;
                    }
                    // The mode is intentionally invalid, so no later settings read should run.
                    AuthAction::Read {
                        table_name: "settings",
                        column_name: "value",
                    } => {
                        observed.lock().unwrap().push(in_transaction);
                    }
                    _ => {}
                }
                Authorization::Allow
            }))
        })
        .unwrap();

    let expected = PolicyTokenFailure::new(PolicyTokenError::StoreError, None);
    assert_eq!(
        store.prepare_policy_token("aft", None, || 1).err(),
        Some(expected)
    );
    assert_eq!(*mode_reads.lock().unwrap(), [true], "prepare read");

    let request = PolicyTokenRequest {
        identity: "github_app:agent".into(),
        service: "github".into(),
        kind: "add_issue_comment".into(),
        resource: "org/r".into(),
        policy_version: Some(1),
        action: None,
        action_digest: None,
        approval_request_id: None,
        request_sha256: None,
    };
    let candidate = PolicyTokenCandidate {
        record_key: &PolicyTokenRecordKey {
            incarnation: String::new(),
            record_version: 0,
            envelope_digest: String::new(),
        },
        expires_at_ms: 2,
        approval_leg: None,
        repositories: &[],
        permissions: &BTreeMap::new(),
    };
    assert_eq!(
        store
            .handoff_policy_token("aft", &request, candidate, || 1)
            .err(),
        Some(expected)
    );
    assert_eq!(*mode_reads.lock().unwrap(), [true, true], "handoff read");
}

#[cfg(test)]
#[test]
fn policy_token_grants_never_consults_the_policy_or_approval_tables() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let (_dir, store) = super::taxonomy_tests::rig("policy-token-grants-no-policy", 79);
    let identity = "github_app:agent";
    store.set_authorization_mode_for_test("grants").unwrap();
    store
        .create_read_grant_audited(
            "reserved",
            "aft",
            super::SelectorKind::Exact,
            identity,
            GrantOperation::PolicyToken,
            crate::audit::AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let reads = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&reads);
    store
        .with_raw_writer_mut(|conn| {
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                if let AuthAction::Read {
                    table_name:
                        table @ ("agent_policies"
                        | "gh_manifests"
                        | "gh_manifest_activations"
                        | "broker_action_requests"),
                    ..
                } = context.action
                {
                    observed.lock().unwrap().push(table.to_owned());
                }
                Authorization::Allow
            }))
        })
        .unwrap();

    let vocabulary: Value = serde_json::from_slice(include_bytes!(
        "../../../test-vectors/github-vocabulary-v1/github-vocabulary.json"
    ))
    .unwrap();
    let digest = vocabulary["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|action| action["id"] == "comment")
        .unwrap()["definition_digest"]
        .clone();
    let mut request: PolicyTokenRequest = serde_json::from_value(serde_json::json!({
        "identity":identity,"service":"github","kind":"add_issue_comment","resource":"org/r"
    }))
    .unwrap();
    POLICY_TOKEN_POLICY_PARSES.with(|count| count.set(0));
    for (action, action_digest, proof, error) in [
        (None, None, false, PolicyTokenError::ActionRequired),
        (None, None, true, PolicyTokenError::OnceApprovalUnavailable),
        (
            Some("comment".into()),
            Some("0".repeat(64).into()),
            true,
            PolicyTokenError::ActionDigestUnsupported,
        ),
        (
            Some("comment".into()),
            Some(digest),
            false,
            PolicyTokenError::GrantNotInEffect,
        ),
    ] {
        request.action = action;
        request.action_digest = action_digest;
        request.approval_request_id = proof.then(|| "01ARZ3NDEKTSV4RRFFQ69G5FAV".into());
        request.request_sha256 = proof.then(|| "a".repeat(64).into());
        for version in [None, Some(2)] {
            request.policy_version = version;
            assert_eq!(
                store
                    .prepare_policy_token("aft", Some(&request), || 1)
                    .err(),
                Some(PolicyTokenFailure::new(
                    error,
                    Some(AuthorizationMode::Grants)
                ))
            );
        }
    }
    assert!(
        reads.lock().unwrap().is_empty(),
        "unexpected reads: {reads:?}"
    );
    assert_eq!(POLICY_TOKEN_POLICY_PARSES.with(|count| count.get()), 0);
}

#[cfg(test)]
#[test]
fn policy_token_binding_accepts_500_and_refuses_501() {
    let resources: Vec<_> = (0..501).map(|i| format!("org/r{i:03}")).collect();
    assert_eq!(
        checked_repositories(resources[..500].to_vec()).unwrap(),
        resources[..500]
    );
    assert_eq!(
        checked_repositories(resources),
        Err(PolicyTokenError::ScopeUnavailable)
    );
}

#[cfg(test)]
#[test]
fn policy_token_action_kind_must_belong_to_the_matching_carried_definition() {
    let published_action = |bytes| {
        let vocabulary: Value = serde_json::from_slice(bytes).unwrap();
        vocabulary["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|action| action["id"] == "github.actions.job_log")
            .unwrap()["definition_digest"]
            .clone()
    };
    let mut request = PolicyTokenRequest {
        identity: "agent".into(),
        service: "github".into(),
        kind: "github.actions.job.get".into(),
        resource: "org/repo".into(),
        policy_version: Some(1),
        action: Some("github.actions.job_log".into()),
        action_digest: Some(published_action(include_bytes!(
            "../../../test-vectors/github-vocabulary-v1.1/github-vocabulary.json"
        ))),
        approval_request_id: None,
        request_sha256: None,
    };
    assert_eq!(request.check_action(), Ok(()));
    request.action_digest = Some(published_action(include_bytes!(
        "../../../test-vectors/github-vocabulary-v1/github-vocabulary.json"
    )));
    assert_eq!(
        request.check_action(),
        Err(PolicyTokenError::ActionDigestUnsupported)
    );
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
    mode: AuthorizationMode,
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
    let proof = match request.checked_approval_proof() {
        Ok(proof) => proof,
        Err(error) => return Ok(Err(error)),
    };
    if mode == AuthorizationMode::Grants {
        return grants_plan(conn, store, request, proof, clock, closed_at_snapshot);
    }
    let Some(policy_version) = request.policy_version else {
        return Ok(Err(Error::VersionNotActive));
    };
    let memo = &store.policy_token_memo;
    let fleet = agent_policy_fleet_conn(conn)?;
    let active = fleet.ready.clone();
    let active_version = active.as_ref().map(|policy| policy.version);
    let policy = if let Some(summary) = active.filter(|policy| policy.version == policy_version) {
        let Some(policy) = read_policy(conn, memo, summary)? else {
            return Ok(Err(Error::StoreError));
        };
        Some(policy)
    } else {
        None
    };
    let kind = policy
        .as_ref()
        .and_then(|policy| request_kind(policy, request));
    let approval_leg = if let Some(proof) = proof {
        if kind.is_some_and(|kind| kind.approval != Approval::Once) {
            return Ok(Err(Error::InvalidParams));
        }
        match check_approval(conn, module_id, request, &proof, active_version, clock())? {
            Ok(leg) => Some(leg),
            Err(error) => return Ok(Err(error)),
        }
    } else {
        None
    };
    let Some(policy) = policy.as_ref() else {
        return Ok(Err(Error::VersionNotActive));
    };
    let scope = match authorized_scope(conn, memo, &fleet, request, policy)? {
        Ok(scope) => scope,
        Err(error) => return Ok(Err(error)),
    };
    let record = match read_record(conn, &request.identity)? {
        Ok(record) => record,
        Err(error) => return Ok(Err(error)),
    };
    if record
        .attested_agent
        .as_ref()
        .is_some_and(|agent| agent != scope.agent)
    {
        return Ok(Err(Error::NotFound));
    }
    if scope.approval == Approval::Once && approval_leg.is_none() {
        return Ok(Err(Error::ApprovalRequired));
    }
    Ok(Ok(PolicyTokenPlan {
        record,
        repositories: scope.repositories,
        permissions: scope.permissions,
        approval_leg,
    }))
}

fn grants_plan(
    tx: &Transaction<'_>,
    store: &EncryptedStore,
    request: &PolicyTokenRequest,
    proof: Option<ApprovalProof<'_>>,
    clock: impl FnOnce() -> i64,
    closed_at_snapshot: bool,
) -> rusqlite::Result<Result<PolicyTokenPlan, PolicyTokenError>> {
    use PolicyTokenError as Error;
    if proof.is_some() {
        return Ok(Err(Error::OnceApprovalUnavailable));
    }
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
        .and_then(kind_permissions)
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
        approval_leg: None,
    }))
}

fn read_policy(
    conn: &Connection,
    memo: &ParsedPolicyMemo,
    summary: AgentPolicySummary,
) -> rusqlite::Result<Option<Arc<AgentPolicy>>> {
    let AgentPolicySummary {
        version,
        policy_sha256: sha256,
    } = summary;
    {
        let mut entries = memo.0.lock().unwrap();
        if let Some(index) = entries.iter().position(|entry| {
            entry
                .as_ref()
                .is_some_and(|cached| cached.version == version && cached.sha256 == sha256)
        }) {
            entries.swap(0, index);
            return Ok(Some(Arc::clone(&entries[0].as_ref().unwrap().policy)));
        }
    }
    let bytes: Vec<u8> = conn.query_row(
        "SELECT policy_bytes FROM agent_policies WHERE version = ?1",
        [version],
        |row| row.get(0),
    )?;
    #[cfg(test)]
    POLICY_TOKEN_POLICY_PARSES.with(|count| count.set(count.get() + 1));
    let Ok(policy) = AgentPolicy::parse_canonical(&bytes) else {
        return Ok(None);
    };
    let policy = Arc::new(policy);
    let mut entries = memo.0.lock().unwrap();
    entries.swap(0, 1);
    entries[0] = Some(ParsedPolicy {
        version,
        sha256,
        policy: Arc::clone(&policy),
    });
    Ok(Some(policy))
}

fn request_kind<'a>(policy: &'a AgentPolicy, request: &PolicyTokenRequest) -> Option<&'a Kind> {
    policy
        .rule_sets
        .get(&request.service)?
        .kinds
        .iter()
        .find(|kind| kind.kind == request.kind)
}

fn request_binding<'a>(
    policy: &'a AgentPolicy,
    request: &PolicyTokenRequest,
) -> Option<&'a Binding> {
    policy
        .bindings
        .iter()
        .find(|binding| binding.service == request.service && binding.identity == request.identity)
}

pub(super) fn bot_grant_row_key(holder: &str, app_id: &str, resource: &str) -> String {
    let resource = resource.to_ascii_lowercase();
    format!("agent:{holder}|bot:github_app:{app_id}|repository:github:{resource}")
}

pub(super) fn kind_permissions(kind: &Kind) -> Option<&BTreeMap<String, String>> {
    if kind.class == Class::Denied || kind.identity != Identity::Agent {
        return None;
    }
    Some(&kind.credential.as_ref()?.github_permissions)
}

struct AuthorizedScope<'a> {
    agent: &'a str,
    approval: Approval,
    repositories: Vec<String>,
    permissions: BTreeMap<String, String>,
}

fn authorized_scope<'a>(
    conn: &Connection,
    memo: &ParsedPolicyMemo,
    fleet: &AgentPolicyFleet,
    request: &PolicyTokenRequest,
    ready: &'a AgentPolicy,
) -> rusqlite::Result<Result<AuthorizedScope<'a>, PolicyTokenError>> {
    use PolicyTokenError as Error;
    let Some(covering) = fleet.covering_policies(conn)? else {
        return Ok(Err(Error::VersionNotActive));
    };
    let Some(binding) = request_binding(ready, request) else {
        return Ok(Err(Error::NotFound));
    };
    let Some((kind, permissions)) =
        request_kind(ready, request).and_then(|kind| Some((kind, kind_permissions(kind)?)))
    else {
        return Ok(Err(Error::NotFound));
    };
    let whole_binding = request.resource == "binding" && request.kind == "node_repository";
    let mut repositories = if whole_binding {
        binding.resources.clone()
    } else if binding.resources.binary_search(&request.resource).is_ok() {
        vec![request.resource.clone()]
    } else {
        return Ok(Err(Error::NotFound));
    };
    let mut permissions = permissions.clone();
    let mut approval = kind.approval;
    for summary in covering
        .into_iter()
        .filter(|summary| summary.version != ready.version)
    {
        let Some(policy) = read_policy(conn, memo, summary)? else {
            return Ok(Err(Error::StoreError));
        };
        let Some(other) =
            request_binding(&policy, request).filter(|other| other.agent == binding.agent)
        else {
            return Ok(Err(Error::NotFound));
        };
        let Some((kind, other_permissions)) =
            request_kind(&policy, request).and_then(|kind| Some((kind, kind_permissions(kind)?)))
        else {
            return Ok(Err(Error::NotFound));
        };
        repositories.retain(|repo| other.resources.binary_search(repo).is_ok());
        if !whole_binding && repositories.is_empty() {
            return Ok(Err(Error::NotFound));
        }
        permissions.retain(|name, level| {
            let Some(other_level) = other_permissions.get(name) else {
                return false;
            };
            if permission_rank(other_level) < permission_rank(level) {
                level.clone_from(other_level);
            }
            true
        });
        approval = approval.max(kind.approval);
    }
    let repositories = match checked_repositories(repositories) {
        Ok(repositories) => repositories,
        Err(error) => return Ok(Err(error)),
    };
    if permissions.is_empty() {
        return Ok(Err(Error::ScopeUnavailable));
    }
    Ok(Ok(AuthorizedScope {
        agent: &binding.agent,
        approval,
        repositories,
        permissions,
    }))
}

fn permission_rank(level: &str) -> u8 {
    match level {
        "read" => 0,
        "write" => 1,
        "admin" => 2,
        _ => unreachable!("policy parser validates permission levels"),
    }
}

fn checked_repositories(repositories: Vec<String>) -> Result<Vec<String>, PolicyTokenError> {
    if (1..=MAX_POLICY_TOKEN_REPOSITORIES).contains(&repositories.len()) {
        Ok(repositories)
    } else {
        Err(PolicyTokenError::ScopeUnavailable)
    }
}

fn read_record(
    conn: &Connection,
    identity: &str,
) -> rusqlite::Result<Result<PolicyTokenRecord, PolicyTokenError>> {
    use PolicyTokenError as Error;
    let row = conn
        .query_row(
            "SELECT state, incarnation, record_version, envelope, github_app_agent FROM credentials \
             WHERE credential_id = ?1 AND github_app_install_pending = 0",
            [identity],
            |r| Ok((r.get::<_, String>(0)?, r.get(1)?, super::get_sql_uint(r, 2)?, r.get::<_, Vec<u8>>(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((state, incarnation, record_version, envelope, attested_agent)) = row else {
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
            attested_agent,
        }),
        RecordState::NeedsReauth | RecordState::Retired => Err(Error::NeedsReauth),
        RecordState::Corrupt => Err(Error::Corrupt),
    };
    Ok(result)
}

fn check_approval(
    conn: &Connection,
    module_id: &str,
    request: &PolicyTokenRequest,
    proof: &ApprovalProof<'_>,
    active_version: Option<i64>,
    now: i64,
) -> rusqlite::Result<Result<i64, PolicyTokenError>> {
    use PolicyTokenError as Error;
    let actor = format!("reserved:{module_id}");
    let row = conn
        .query_row(
            "SELECT policy_version, identity, legs_json, issued_legs
             FROM broker_action_requests
             WHERE request_id = ?1 AND approved_at_ms IS NOT NULL
               AND expires_at_ms > ?2 AND principal = ?3",
            params![proof.request_id, now, actor],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((version, identity, legs, issued_legs)) = row else {
        return Ok(Err(Error::ApprovalInvalid));
    };
    if active_version != Some(version) {
        return Ok(Err(Error::ApprovalPolicyChanged));
    }
    let matches_leg = serde_json::from_str::<Vec<BrokerActionLeg>>(&legs)
        .ok()
        .zip(usize::try_from(issued_legs).ok())
        .is_some_and(|(legs, index)| {
            legs.get(index).is_some_and(|leg| {
                leg.kind == request.kind
                    && leg.resource == request.resource
                    && leg.request_sha256 == proof.request_sha256
            })
        });
    if identity != request.identity || !matches_leg {
        return Ok(Err(Error::ApprovalInvalid));
    }
    Ok(Ok(issued_legs))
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
    let proof = match request.checked_approval_proof() {
        Ok(proof) => proof,
        Err(error) => return Ok(Err(error)),
    };
    let plan = match grants_plan(tx, store, request, proof, &clock, false)? {
        Ok(plan) => plan,
        Err(error) => return Ok(Err(error)),
    };
    let same_record = plan.record.key == *candidate.record_key;
    if same_record && candidate.expires_at_ms <= clock() {
        return Ok(Err(Error::Expired));
    }
    // A token prepared in policy mode can carry a wider scope than the grant allows.
    if plan.repositories != candidate.repositories || plan.permissions != *candidate.permissions {
        return Ok(Err(Error::ScopeUnavailable));
    }
    if !same_record {
        return Ok(Ok(PolicyTokenHandoff::RecordChanged(plan.record)));
    }
    release_token(tx, module_id, &request.identity)
}

fn handoff(
    tx: &Transaction<'_>,
    store: &EncryptedStore,
    module_id: &str,
    request: &PolicyTokenRequest,
    candidate: PolicyTokenCandidate<'_>,
    clock: impl Fn() -> i64,
) -> rusqlite::Result<Result<PolicyTokenHandoff, PolicyTokenError>> {
    use PolicyTokenError as Error;
    let fleet = agent_policy_fleet_conn(tx)?;
    let active = fleet.ready.clone();
    let active_version = active.as_ref().map(|policy| policy.version);
    let proof = match request.approval_proof() {
        Ok(proof) => proof,
        Err(error) => return Ok(Err(error)),
    };
    if let Some(proof) = &proof {
        match check_approval(tx, module_id, request, proof, active_version, clock())? {
            // A second waiter cannot spend the next leg just because it has identical facts.
            Ok(leg) if Some(leg) == candidate.approval_leg => {}
            Ok(_) => return Ok(Err(Error::ApprovalInvalid)),
            Err(error) => return Ok(Err(error)),
        }
    }
    let Some(active) = active.filter(|policy| Some(policy.version) == request.policy_version)
    else {
        return Ok(Err(Error::VersionNotActive));
    };
    let record = match read_record(tx, &request.identity)? {
        Ok(record) => record,
        Err(error) => return Ok(Err(error)),
    };
    let same_record = record.key == *candidate.record_key;
    if same_record && candidate.expires_at_ms <= clock() {
        return Ok(Err(Error::Expired));
    }
    let Some(policy) = read_policy(tx, &store.policy_token_memo, active)? else {
        return Ok(Err(Error::StoreError));
    };
    let scope = match authorized_scope(tx, &store.policy_token_memo, &fleet, request, &policy)? {
        Ok(scope) => scope,
        Err(error) => return Ok(Err(error)),
    };
    if record
        .attested_agent
        .as_deref()
        .is_some_and(|agent| agent != scope.agent)
    {
        return Ok(Err(Error::NotFound));
    }
    if scope.approval == Approval::Once && proof.is_none() {
        return Ok(Err(Error::ApprovalRequired));
    }
    if scope.repositories != candidate.repositories || scope.permissions != *candidate.permissions {
        return Ok(Err(Error::ScopeUnavailable));
    }
    if !same_record {
        return Ok(Ok(PolicyTokenHandoff::RecordChanged(record)));
    }
    if let (Some(proof), Some(leg)) = (proof, candidate.approval_leg) {
        let advanced = tx.execute(
            "UPDATE broker_action_requests SET issued_legs = issued_legs + 1
             WHERE request_id = ?1 AND issued_legs = ?2",
            params![proof.request_id, leg],
        )?;
        if advanced != 1 {
            return Ok(Err(Error::ApprovalInvalid));
        }
        append_audit_tx(
            tx,
            &store.audit_key,
            &AuditRecord {
                op: AuditOp::BrokerActionIssue,
                credential_id: Some(request.identity.clone()),
                payload_hash: Some(proof.request_sha256.to_owned()),
                actor: format!("reserved:{module_id}"),
                alarm: None,
            },
        )?;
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
