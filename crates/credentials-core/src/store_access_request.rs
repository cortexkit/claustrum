//! Durable request admission. Filing runs outside the write transaction.

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    append_audit_tx,
    enrollment::decode_requested_grants,
    federation_store,
    grants::{validate_grant_create_v2, validate_read_grant},
    rusqlite_err, store_agent_secrets, EncryptedStore, GrantOperation, SelectorKind, StoreOpError,
};
use crate::agent_secret::SecretError;
use crate::audit::{AuditOp, AuditRecord};
use crate::enrollment::{
    valid_enrollment_name, RequestedGrant, ENROLLMENT_CARD_LIMIT_MS, ENROLLMENT_PENDING_TTL_MS,
};
use crate::federation::{is_lower_hex_sha256, valid_member_id, SELF_MEMBER_SETTING};
use crate::gh_manifest::sha256_hex;
use crate::AdminOpBody;

const MAX_ACCESS_REQUEST_AGE_MS: i64 = 60 * 60 * 1000;
// A person can answer a card for its whole hour, so the plugin must still be asking then.
const _: () = assert!(ENROLLMENT_PENDING_TTL_MS >= MAX_ACCESS_REQUEST_AGE_MS);
const MAX_LIVE_ACCESS_REQUESTS: i64 = 16;
const MIN_ACCESS_REQUEST_KEY_BYTES: usize = 16;
const MAX_ACCESS_REQUEST_KEY_BYTES: usize = 64;
const REQUESTER_ACTOR: &str = "operator_app:alfonso-desktop";
const ACCESS_STATEMENT_VERSION: &str = "ck-vault-access-statement/v1";

// Every query uses the vault's sampled time as ?1, including key replay.
macro_rules! live_access_request {
    () => {
        "state = 'pending' AND expires_at_ms > ?1"
    };
}
pub(super) use live_access_request;

pub enum AccessRequestOutcome {
    /// Return the body without contacting the card service.
    Reply(Value),
    /// File the statement after commit, then return `approval_required` on success.
    File(AccessRequestFiling),
}

pub struct AccessRequestFiling {
    pub request_id: String,
    pub statement_b64url: String,
    pub expires_at_ms: i64,
}

impl AccessRequestFiling {
    pub(super) fn new(request_id: String, statement_bytes: &[u8], expires_at_ms: i64) -> Self {
        Self {
            request_id,
            statement_b64url: BASE64_URL_SAFE_NO_PAD.encode(statement_bytes),
            expires_at_ms,
        }
    }

    pub fn approval_required(&self) -> Value {
        json!({"approval_required": {
            "request_id": self.request_id,
            "statement_b64url": self.statement_b64url,
            "expires_at_ms": self.expires_at_ms,
        }})
    }
}

fn valid_request_key(key: &str) -> bool {
    (MIN_ACCESS_REQUEST_KEY_BYTES..=MAX_ACCESS_REQUEST_KEY_BYTES).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_requestable(op: &AdminOpBody) -> bool {
    matches!(
        op,
        AdminOpBody::EnrollApprove {
            keep_grants: false,
            ..
        } | AdminOpBody::GrantCreateV2 {
            selector_kind: SelectorKind::Category | SelectorKind::Exact,
            operation: GrantOperation::Read | GrantOperation::List,
            ..
        }
    )
}

pub(super) fn refusal(code: &str, class: &str) -> Value {
    json!({"error": {"code": code, "class": class}})
}

fn refused(code: &str, class: &str) -> AccessRequestOutcome {
    AccessRequestOutcome::Reply(refusal(code, class))
}

pub(super) fn json_error(error: serde_json::Error) -> rusqlite::Error {
    rusqlite_err(&format!("access request JSON: {error}"))
}

fn canonical_bytes(value: &impl Serialize) -> rusqlite::Result<Vec<u8>> {
    // The requestable ops and statement have only ASCII keys. Sorting those keys
    // lexicographically is the RFC 8785 order; the typed values omit unset fields.
    let mut value = serde_json::to_value(value).map_err(json_error)?;
    value.sort_all_objects();
    serde_json::to_vec(&value).map_err(json_error)
}

#[derive(Debug)]
pub(super) enum AccessPreflightRefusal {
    Apply(StoreOpError),
    EnrollmentNameInUse,
    PrincipalNotEnrolled,
}

impl AccessPreflightRefusal {
    pub(super) fn reply(&self) -> Value {
        let (code, class) = match self {
            Self::Apply(error) => {
                error
                    .wire_code()
                    .zip(error.wire_class())
                    .unwrap_or(match error {
                        StoreOpError::NotFound => ("not_found", "permanent"),
                        _ => ("store_error", "transient"),
                    })
            }
            Self::EnrollmentNameInUse => ("enrollment_name_in_use", "permanent"),
            Self::PrincipalNotEnrolled => ("principal_not_enrolled", "permanent"),
        };
        refusal(code, class)
    }
}

pub(super) enum AccessTarget<'a> {
    Enroll {
        request_id: &'a str,
        proposed_name: String,
        final_name: &'a str,
        display_name: Option<String>,
        created_at_ms: i64,
        grants: Vec<RequestedGrant>,
    },
    Grant {
        principal_kind: &'a str,
        principal_id: &'a str,
        principal_enrollment_id: Option<String>,
        selector_kind: SelectorKind,
        selector: &'a str,
        operation: GrantOperation,
    },
}

#[derive(Serialize)]
struct StatementGrant<'a> {
    selector_kind: SelectorKind,
    selector: &'a str,
    operation: GrantOperation,
}

#[derive(Serialize)]
struct Statement<'a> {
    v: &'static str,
    request_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    computer: Option<String>,
    op_sha256: &'a str,
    kind: &'static str,
    principal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    proposed_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    final_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<&'a str>,
    grants: Vec<StatementGrant<'a>>,
    issued_at_ms: i64,
    expires_at_ms: i64,
}

/// A statement as an approver reads it back, before the vault signs an approval of it.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccessStatement {
    v: String,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computer: Option<String>,
    op_sha256: String,
    kind: String,
    pub principal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    proposed_name: Option<String>,
    /// The name of the plugin to connect; absent when a connected one gets more access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    pub grants: Vec<AccessStatementGrant>,
    issued_at_ms: i64,
    expires_at_ms: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccessStatementGrant {
    selector_kind: SelectorKind,
    pub selector: String,
    pub operation: GrantOperation,
}

impl AccessStatement {
    /// Accept only the bytes that [`AccessTarget::statement`] writes for these members.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let statement: Self = serde_json::from_slice(bytes).ok()?;
        let shape = match (
            statement.kind.as_str(),
            &statement.proposed_name,
            &statement.final_name,
        ) {
            ("enroll", Some(_), Some(name)) => {
                valid_enrollment_name(name) && statement.principal == format!("enrolled:{name}")
            }
            ("grant", None, None) => {
                statement.display_name.is_none()
                    && statement.grants.len() == 1
                    && statement.principal.contains(':')
            }
            _ => false,
        };
        (shape
            && statement.v == ACCESS_STATEMENT_VERSION
            && is_lower_hex_sha256(&statement.op_sha256)
            && statement.computer.as_deref().is_none_or(valid_member_id)
            && statement.grants.iter().all(|grant| {
                matches!(
                    (grant.selector_kind, grant.operation),
                    (
                        SelectorKind::Category | SelectorKind::Exact,
                        GrantOperation::Read | GrantOperation::List
                    )
                )
            })
            && canonical_bytes(&statement).is_ok_and(|encoded| encoded == bytes))
        .then_some(statement)
    }
}

impl AccessTarget<'_> {
    fn kind(&self) -> &'static str {
        match self {
            Self::Enroll { .. } => "enroll",
            Self::Grant { .. } => "grant",
        }
    }

    pub(super) fn statement(
        &self,
        conn: &Connection,
        request_id: &str,
        op_sha256: &str,
        issued_at_ms: i64,
        expires_at_ms: i64,
    ) -> rusqlite::Result<Vec<u8>> {
        let computer = federation_store::read_setting(conn, SELF_MEMBER_SETTING)?
            .filter(|member| valid_member_id(member));
        let mut statement = Statement {
            v: ACCESS_STATEMENT_VERSION,
            request_id,
            computer,
            op_sha256,
            kind: self.kind(),
            principal: String::new(),
            proposed_name: None,
            final_name: None,
            display_name: None,
            grants: Vec::new(),
            issued_at_ms,
            expires_at_ms,
        };
        match self {
            Self::Enroll {
                proposed_name,
                final_name,
                display_name,
                grants,
                ..
            } => {
                statement.principal = format!("enrolled:{final_name}");
                statement.proposed_name = Some(proposed_name);
                statement.final_name = Some(final_name);
                statement.display_name = display_name.as_deref();
                statement.grants = grants
                    .iter()
                    .map(|grant| {
                        let (selector_kind, selector) = grant.selector.parts();
                        StatementGrant {
                            selector_kind,
                            selector,
                            operation: grant.operation,
                        }
                    })
                    .collect();
            }
            Self::Grant {
                principal_kind,
                principal_id,
                selector_kind,
                selector,
                operation,
                ..
            } => {
                statement.principal = format!("{principal_kind}:{principal_id}");
                statement.grants.push(StatementGrant {
                    selector_kind: *selector_kind,
                    selector,
                    operation: *operation,
                });
            }
        }
        canonical_bytes(&statement)
    }
}

type Preflight<'a> = rusqlite::Result<Result<AccessTarget<'a>, AccessPreflightRefusal>>;

pub(super) fn preflight_access<'a>(
    conn: &Connection,
    op: &'a AdminOpBody,
    now: i64,
) -> Preflight<'a> {
    match op {
        AdminOpBody::EnrollApprove {
            request_id,
            final_name,
            display_name,
            grant_requested,
            ..
        } => preflight_enrollment(
            conn,
            request_id,
            final_name,
            display_name.as_deref(),
            *grant_requested,
            now,
            validate_read_grant,
        ),
        AdminOpBody::GrantCreateV2 {
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            ..
        } => {
            if let Err(error) = validate_grant_create_v2(
                principal_kind,
                principal_id,
                *selector_kind,
                selector,
                *operation,
            ) {
                return Ok(Err(AccessPreflightRefusal::Apply(error)));
            }
            let principal_enrollment_id = if principal_kind == "enrolled" {
                let Some(id) = live_enrollment_id(conn, principal_id)? else {
                    return Ok(Err(AccessPreflightRefusal::PrincipalNotEnrolled));
                };
                Some(id)
            } else {
                None
            };
            Ok(Ok(AccessTarget::Grant {
                principal_kind,
                principal_id,
                principal_enrollment_id,
                selector_kind: *selector_kind,
                selector,
                operation: *operation,
            }))
        }
        _ => Err(rusqlite_err("preflight requires an access request op")),
    }
}

fn live_enrollment_id(conn: &Connection, name: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT enrollment_id FROM enrolled_consumers WHERE name = ?1 AND revoked_at_ms IS NULL",
        [name],
        |row| row.get(0),
    )
    .optional()
}

fn preflight_enrollment<'a>(
    conn: &Connection,
    request_id: &'a str,
    final_name: &'a str,
    display_name: Option<&str>,
    grant_requested: bool,
    now: i64,
    mut validate_grant: impl FnMut(
        &str,
        &str,
        SelectorKind,
        &str,
        GrantOperation,
    ) -> Result<(), StoreOpError>,
) -> Preflight<'a> {
    let apply_refusal = |error| Ok(Err(AccessPreflightRefusal::Apply(error)));
    let Ok(display_name) = display_name
        .map(crate::display_name::validate_display_name)
        .transpose()
    else {
        return apply_refusal(StoreOpError::InvalidDisplayName);
    };
    if !valid_enrollment_name(final_name) {
        return apply_refusal(StoreOpError::InvalidPrincipal);
    }
    let pending = conn.query_row(
        "SELECT proposed_name, created_at_ms, display_name, requested_grants_json \
         FROM pending_enrollments WHERE request_id = ?1 AND state = 'pending' AND expires_at_ms > ?2",
        params![request_id, now],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get::<_, Option<String>>(3)?)),
    ).optional()?;
    let Some((proposed_name, created_at_ms, proposed_display_name, requested_grants_json)) =
        pending
    else {
        return apply_refusal(StoreOpError::NotFound);
    };
    if live_enrollment_id(conn, final_name)?.is_some() {
        return Ok(Err(AccessPreflightRefusal::EnrollmentNameInUse));
    }
    let has_grants = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM read_grants WHERE principal_kind = 'enrolled' AND principal_id = ?1)",
        [final_name], |row| row.get(0),
    )?;
    if has_grants {
        return apply_refusal(StoreOpError::EnrollmentNameHasGrants {
            name: final_name.to_owned(),
        });
    }
    let mut grants = Vec::new();
    if let Some(raw) = requested_grants_json.as_deref().filter(|_| grant_requested) {
        grants = decode_requested_grants(raw)?;
        for grant in &grants {
            let (selector_kind, selector) = grant.selector.parts();
            if let Err(error) = validate_grant(
                "enrolled",
                final_name,
                selector_kind,
                selector,
                grant.operation,
            ) {
                return apply_refusal(error);
            }
        }
    }
    Ok(Ok(AccessTarget::Enroll {
        request_id,
        proposed_name,
        final_name,
        created_at_ms,
        display_name: display_name.or(proposed_display_name),
        grants,
    }))
}

struct PriorRequest {
    request_id: String,
    op_bytes: Vec<u8>,
    statement_bytes: Option<Vec<u8>>,
    reply_json: Option<String>,
    expires_at_ms: i64,
    live: bool,
    unfiled: bool,
}

fn prior_request(conn: &Connection, key: &str, now: i64) -> rusqlite::Result<Option<PriorRequest>> {
    conn.query_row(
        concat!(
            "SELECT request_id, op_bytes, statement_bytes, reply_json, expires_at_ms, ",
            live_access_request!(),
            ", card_state = 'unfiled' FROM access_requests WHERE request_key = ?2",
        ),
        params![now, key],
        |row| {
            Ok(PriorRequest {
                request_id: row.get(0)?,
                op_bytes: row.get(1)?,
                statement_bytes: row.get(2)?,
                reply_json: row.get(3)?,
                expires_at_ms: row.get(4)?,
                live: row.get(5)?,
                unfiled: row.get(6)?,
            })
        },
    )
    .optional()
}

fn has_approver(conn: &Connection) -> rusqlite::Result<bool> {
    let has_key = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_phone_keys)",
        [],
        |row| row.get(0),
    )?;
    Ok(has_key
        || federation_store::read_setting(conn, store_agent_secrets::DESKTOP_CONFIRM_SETTING)?
            .as_deref()
            == Some("true"))
}

/// The role refusal for filing an access request, or `None` when this vault files it.
/// Before the switch to fleet permissions only the vault that holds the secrets files
/// and answers access requests. After it there is no secrets home, so every vault does.
fn filing_role_refusal(conn: &Connection) -> rusqlite::Result<Option<Result<Value, SecretError>>> {
    if super::fleet_records::secrets::permission_mode_is_fleet(conn)? {
        return Ok(None);
    }
    Ok(store_agent_secrets::secret_home_role_conn(conn).phone_deposit_refusal())
}

impl AccessTarget<'_> {
    fn already_granted(&self, tx: &Transaction<'_>) -> rusqlite::Result<Option<Value>> {
        let Self::Grant {
            principal_kind,
            principal_id,
            selector_kind,
            selector,
            operation,
            ..
        } = self
        else {
            return Ok(None);
        };
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM read_grants WHERE principal_kind = ?1 AND principal_id = ?2 \
             AND selector_kind = ?3 AND selector = ?4 AND operation = ?5)",
            params![principal_kind, principal_id, selector_kind.as_str(), selector, operation.as_str()],
            |row| row.get(0),
        )?;
        Ok(exists.then(|| {
            EncryptedStore::grant_create_v2_result_tx(
                tx,
                principal_kind,
                principal_id,
                *selector_kind,
                selector,
                *operation,
                false,
            )
        }))
    }

    fn has_live_request(
        &self,
        conn: &Connection,
        now: i64,
        op_bytes: &[u8],
    ) -> rusqlite::Result<bool> {
        match self {
            Self::Enroll { request_id, .. } => conn.query_row(
                concat!(
                    "SELECT EXISTS(SELECT 1 FROM access_requests WHERE ",
                    live_access_request!(),
                    " AND enrollment_request_id = ?2)"
                ),
                params![now, request_id],
                |row| row.get(0),
            ),
            Self::Grant { .. } => conn.query_row(
                concat!(
                    "SELECT EXISTS(SELECT 1 FROM access_requests WHERE ",
                    live_access_request!(),
                    " AND kind = 'grant' AND op_bytes = ?2)"
                ),
                params![now, op_bytes],
                |row| row.get(0),
            ),
        }
    }
}

type RequestResult = Result<AccessRequestOutcome, SecretError>;

impl EncryptedStore {
    /// Read the current request state without settling an expired row or card.
    pub fn access_request_status(
        &self,
        request_id: &str,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.store
            .with_conn(|conn| access_request_status(conn, request_id, clock()))
            .map_err(|_| SecretError::StoreError)?
            .ok_or(SecretError::NotFound)
    }

    /// Call only after the module has checked the route's `alfonso-desktop` stamp: the
    /// daemon sets it only on a connection from the trusted, code-signed desktop app, so
    /// it establishes who is asking. This stores the request without granting access.
    /// When it returns `File` (only after the transaction commits), the caller files the
    /// approval card: the Cingulate consent card the person approves or declines in an
    /// Alfonso app.
    pub fn request_access(
        &self,
        request_key: &str,
        op: &AdminOpBody,
        clock: impl FnOnce() -> i64,
    ) -> Result<AccessRequestOutcome, SecretError> {
        if !valid_request_key(request_key) {
            return Ok(refused("invalid_params", "permanent"));
        }
        self.fenced_write(|tx| self.request_access_in(tx, request_key, op, clock()))
            .map_err(|_| SecretError::StoreError)?
    }

    fn request_access_in(
        &self,
        tx: &Transaction<'_>,
        key: &str,
        op: &AdminOpBody,
        now: i64,
    ) -> rusqlite::Result<RequestResult> {
        let op_bytes = canonical_bytes(op)?;
        if let Some(prior) = prior_request(tx, key, now)? {
            if prior.op_bytes != op_bytes {
                return Ok(Ok(refused("request_key_reused", "permanent")));
            }
            if let Some(statement) = prior.statement_bytes {
                let filing =
                    AccessRequestFiling::new(prior.request_id, &statement, prior.expires_at_ms);
                if prior.live && prior.unfiled {
                    if let Some(role) = filing_role_refusal(tx)? {
                        return Ok(role.map(AccessRequestOutcome::Reply));
                    }
                    return Ok(Ok(AccessRequestOutcome::File(filing)));
                }
                // Later decisions may overwrite reply_json. Card requests always replay
                // their original reply, which only depends on the stored statement and times.
                return Ok(Ok(AccessRequestOutcome::Reply(filing.approval_required())));
            }
            let reply = prior
                .reply_json
                .ok_or_else(|| rusqlite_err("no-card access request is missing its reply"))?;
            return Ok(Ok(AccessRequestOutcome::Reply(
                serde_json::from_str(&reply).map_err(json_error)?,
            )));
        }
        if let Some(role) = filing_role_refusal(tx)? {
            return Ok(role.map(AccessRequestOutcome::Reply));
        }
        if !is_requestable(op) {
            return Ok(Ok(refused("op_not_requestable", "permanent")));
        }
        if !op.has_valid_schema_version() {
            return Ok(Ok(refused("op_version_unsupported", "permanent")));
        }
        if let Err(error) = op.check_github_app_companion() {
            return Ok(Ok(AccessRequestOutcome::Reply(
                AccessPreflightRefusal::Apply(error).reply(),
            )));
        }
        let target = match preflight_access(tx, op, now)? {
            Ok(target) => target,
            Err(error) => return Ok(Ok(AccessRequestOutcome::Reply(error.reply()))),
        };
        if let AccessTarget::Enroll { created_at_ms, .. } = &target {
            if now >= created_at_ms.saturating_add(ENROLLMENT_CARD_LIMIT_MS) {
                return Ok(Ok(refused("enrollment_hold_exhausted", "permanent")));
            }
        }
        let already_granted = target.already_granted(tx)?;
        if already_granted.is_none() {
            if !has_approver(tx)? {
                return Ok(Ok(refused("no_approver", "transient")));
            }
            if target.has_live_request(tx, now, &op_bytes)? {
                return Ok(Ok(refused("access_request_pending", "permanent")));
            }
            let count: i64 = tx.query_row(
                concat!(
                    "SELECT COUNT(*) FROM access_requests WHERE ",
                    live_access_request!()
                ),
                [now],
                |row| row.get(0),
            )?;
            if count >= MAX_LIVE_ACCESS_REQUESTS {
                return Ok(Ok(refused("too_many_pending", "transient")));
            }
        }
        self.insert_access_request(tx, &target, key, &op_bytes, already_granted, now)
            .map(Ok)
    }

    fn insert_access_request(
        &self,
        tx: &Transaction<'_>,
        target: &AccessTarget<'_>,
        key: &str,
        op_bytes: &[u8],
        already_granted: Option<Value>,
        now: i64,
    ) -> rusqlite::Result<AccessRequestOutcome> {
        let request_id = self
            .mint_access_request_id_for(key)
            .map_err(|_| rusqlite_err("access request id generation failed"))?;
        let expires_at_ms = now.saturating_add(MAX_ACCESS_REQUEST_AGE_MS);
        let op_sha256 = sha256_hex(op_bytes);
        let (enrollment_request_id, principal_enrollment_id) = match target {
            AccessTarget::Enroll { request_id, .. } => (Some(*request_id), None),
            AccessTarget::Grant {
                principal_enrollment_id,
                ..
            } => (None, principal_enrollment_id.as_deref()),
        };
        let reply_json = already_granted
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(json_error)?;
        let (state, card_state, decided_at_ms, statement) = if already_granted.is_some() {
            ("approved", "closed", Some(now), None)
        } else {
            let statement = target.statement(tx, &request_id, &op_sha256, now, expires_at_ms)?;
            ("pending", "unfiled", None, Some(statement))
        };
        let statement_sha256 = statement.as_deref().map(sha256_hex);
        tx.execute(
            "INSERT INTO access_requests (request_id, request_key, op_bytes, op_sha256, kind, \
             enrollment_request_id, principal_enrollment_id, statement_bytes, statement_sha256, state, \
             requester_actor, created_at_ms, expires_at_ms, decided_at_ms, reply_json, card_state) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![request_id, key, op_bytes, op_sha256, target.kind(), enrollment_request_id,
                principal_enrollment_id, statement, statement_sha256, state, REQUESTER_ACTOR, now,
                expires_at_ms, decided_at_ms, reply_json, card_state],
        )?;
        if let Some(enrollment_request_id) = enrollment_request_id {
            // The plugin's request outlives the card. If nobody answers the card, the
            // desktop can ask again while the plugin goes on waiting.
            let held_until_ms = expires_at_ms.saturating_add(ENROLLMENT_PENDING_TTL_MS);
            tx.execute(
                "UPDATE pending_enrollments SET expires_at_ms = MAX(expires_at_ms, ?1) WHERE request_id = ?2",
                params![held_until_ms, enrollment_request_id],
            )?;
        }
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::AccessRequest,
                credential_id: Some(request_id.clone()),
                payload_hash: None,
                actor: REQUESTER_ACTOR.to_owned(),
                alarm: None,
            },
        )?;
        match (statement, already_granted) {
            (Some(statement), None) => Ok(AccessRequestOutcome::File(AccessRequestFiling::new(
                request_id,
                &statement,
                expires_at_ms,
            ))),
            (None, Some(result)) => Ok(AccessRequestOutcome::Reply(result)),
            _ => Err(rusqlite_err(
                "access request requires a statement or an already-granted result",
            )),
        }
    }
}

fn access_request_status(
    conn: &Connection,
    request_id: &str,
    now: i64,
) -> rusqlite::Result<Option<Value>> {
    conn.query_row(
        concat!(
            "SELECT CASE WHEN state = 'pending' AND NOT (", live_access_request!(),
            ") THEN 'expired' ELSE state END, expires_at_ms, reply_json, statement_bytes IS NOT NULL \
             FROM access_requests WHERE request_id = ?2",
        ),
        params![now, request_id],
        |row| {
            let state: String = row.get(0)?;
            let expires_at_ms: i64 = row.get(1)?;
            let mut status = json!({"state": state, "expires_at_ms": expires_at_ms});
            if matches!(state.as_str(), "approved" | "failed") {
                let raw: String = row.get(2)?;
                let reply: Value = serde_json::from_str(&raw).map_err(json_error)?;
                if state == "failed" {
                    status["refusal"] = json!(reply["error"]["code"]
                        .as_str()
                        .ok_or_else(|| rusqlite_err("access request is missing its refusal"))?);
                } else if row.get::<_, bool>(3)? {
                    status["result"] = reply.get("result").cloned().ok_or_else(|| {
                        rusqlite_err("approved access request is missing its result")
                    })?;
                } else {
                    status["result"] = reply;
                }
            }
            Ok(status)
        },
    )
    .optional()
}

#[cfg(test)]
#[path = "store_access_request_tests.rs"]
mod tests;
