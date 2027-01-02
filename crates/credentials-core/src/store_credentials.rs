//! Credential reads, writes, identity updates, and lifecycle transitions.

use super::account_change::account_change;
use super::flow_entries::{FlowPinChange, FlowPinReplacement};
use super::github_app_store::managed_github_app_companion;
use super::*;
use crate::granted_scopes;
use crate::own_client::{self, Provider as OwnClientProvider};
use crate::push_key;
use crate::settings::MediaKeysForNewKeys;

/// What a sign-in may change about the one that it replaces.
#[derive(Clone, Copy, Default)]
pub(crate) struct LoginReplacement {
    /// Refuse the sign-in if it lost a scope that the stored one was granted.
    pub(crate) keep_granted_scopes: bool,
    /// A person said that another account may take the place of the saved one.
    pub(crate) replace_account: bool,
    /// An import asks before it replaces another account, as a sign-in always does. Set for
    /// the import that a person started, not for the vault's own writes.
    pub(crate) import_asks: bool,
}

enum CreateCategories<'a> {
    Defaults(Option<bool>),
    Explicit(&'a [String]),
}
use crate::record::account_ids_match;
use crate::refresh_adapters::anthropic::ADAPTER_NAME as ANTHROPIC_ADAPTER;

pub(super) fn mark_active_needs_reauth_tx(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    version: i64,
    now: i64,
) -> rusqlite::Result<bool> {
    tx.execute(
        "UPDATE credentials SET state = 'needs_reauth', updated_at_ms = ?3 \
         WHERE credential_id = ?1 AND record_version = ?2 AND state = 'active'",
        rusqlite::params![credential_id, version, now],
    )
    .map(|n| n != 0)
}

pub(super) fn finish_invalidation_tx(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    audit_key: &[u8; 32],
    ctx: AuditCtx<'_>,
) -> rusqlite::Result<()> {
    clear_intent_tx(tx, credential_id)?;
    audit_invalidation_tx(tx, credential_id, audit_key, ctx)
}

pub(super) fn audit_invalidation_tx(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    audit_key: &[u8; 32],
    ctx: AuditCtx<'_>,
) -> rusqlite::Result<()> {
    append_audit_tx(
        tx,
        audit_key,
        &AuditRecord {
            op: ctx.op,
            credential_id: Some(credential_id.to_string()),
            payload_hash: None,
            actor: ctx.actor.to_string(),
            alarm: ctx.alarm,
        },
    )
    .map(|_| ())
}

struct CredentialSnapshot {
    record: VaultRecord,
    incarnation: String,
    sign_in_id: String,
    mark: StaleMark,
    has_refresh_intent: bool,
    leaving: bool,
    envelope: Vec<u8>,
}

/// A read-only observation of a credential row, before checking the caller's grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnRecordLife {
    Active,
    Retired,
    Unreadable,
    NotGettable,
}

// Operator public-key reads must not quarantine a broken record. Open it
// without going through the consumer read path, which can write on failure.
pub(super) fn open_credential_read_only(
    key: &MasterKey,
    credential_id: &str,
    version: i64,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreOpError> {
    envelope::open(
        key,
        blob,
        &RecordBinding {
            credential_id,
            record_version: version as u64,
        },
    )
    .map_err(StoreOpError::Decrypt)
}

impl CredentialSnapshot {
    fn with_digest(self) -> StoredRead {
        StoredRead {
            record: self.record,
            incarnation: self.incarnation,
            sign_in_id: self.sign_in_id,
            mark: self.mark,
            has_refresh_intent: self.has_refresh_intent,
            leaving: self.leaving,
            stored_digest_hex: sha256_hex_of_bytes(&self.envelope),
        }
    }
}

/// Refuse a static record whose payload is a short-term Amazon Bedrock API key.
/// Check every path where an operator stores a credential so none can store a
/// key that dies within 12 hours.
pub(super) fn refuse_short_term_bedrock_key(record: &VaultRecord) -> Result<(), StoreOpError> {
    if record.kind == CredentialKind::Oauth {
        return Ok(());
    }
    match crate::bedrock::short_term_bedrock_key(record.payload.expose()) {
        Some(key) => Err(StoreOpError::ShortTermBedrockKey {
            expires_at_ms: key.expires_at_ms,
        }),
        None => Ok(()),
    }
}

pub(super) fn normalize_record_identity(mut record: VaultRecord) -> VaultRecord {
    let identity = record.identity.clone();
    record = record.with_identity(identity);
    record
}

pub(super) fn validate_record_identity(record: &VaultRecord) -> Result<(), StoreOpError> {
    record.identity.validate().map_err(StoreOpError::Encode)
}

pub(super) fn derived_account_id(record: &VaultRecord) -> Option<String> {
    let adapter = record.refresh_adapter.as_deref()?;
    crate::oauth_login::account_id_for_adapter(
        adapter,
        record.oauth.as_ref()?.access_token.expose(),
    )
}

pub(super) fn refuse_incoming_agent_ssh(record: &VaultRecord) -> Result<(), StoreOpError> {
    if record.agent_ssh.is_some() {
        return Err(StoreOpError::InvalidAgentSsh);
    }
    Ok(())
}

pub(super) fn write_mcp_resource(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    record: &VaultRecord,
) -> rusqlite::Result<()> {
    if read_schema_version(tx)? >= MCP_RESOURCE_SCHEMA_VERSION {
        tx.execute(
            "UPDATE credentials SET resource = ?2 WHERE credential_id = ?1 AND resource IS NOT ?2",
            rusqlite::params![
                credential_id,
                crate::refresh_adapters::mcp::generic_record_resource(record)
            ],
        )?;
    }
    Ok(())
}

fn write_own_client_metadata(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    record: &VaultRecord,
) -> rusqlite::Result<()> {
    if read_schema_version(tx)? < OWN_CLIENT_SCHEMA_VERSION {
        return Ok(());
    }
    let scopes = own_client::granted_scopes(record)
        .map(|scopes| serde_json::to_string(&scopes))
        .transpose()
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    let fingerprint = OwnClientProvider::for_record(record)
        .and_then(|provider| provider.credential(record))
        .and_then(|oauth| oauth.client_id.as_deref())
        .map(metadata::own_client_fingerprint);
    tx.execute(
        "UPDATE credentials SET own_client_scopes = ?2, own_client_fingerprint = ?3 \
         WHERE credential_id = ?1 AND (own_client_scopes IS NOT ?2 OR own_client_fingerprint IS NOT ?3)",
        rusqlite::params![id, scopes, fingerprint],
    )?;
    Ok(())
}

/// Copy the sealed grant of an MCP sign-in to its plaintext column, where a terminal
/// without the master key can read what to ask for again.
pub(super) fn write_mcp_granted_scopes(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    record: &VaultRecord,
) -> rusqlite::Result<()> {
    if read_schema_version(tx)? < SIGN_IN_SCHEMA_VERSION {
        return Ok(());
    }
    let scopes = granted_scopes::for_mcp_record(record)
        .map(serde_json::to_string)
        .transpose()
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    tx.execute(
        "UPDATE credentials SET mcp_granted_scopes = ?2 \
         WHERE credential_id = ?1 AND mcp_granted_scopes IS NOT ?2",
        rusqlite::params![id, scopes],
    )?;
    Ok(())
}

/// Record when a person's OAuth sign-in was saved. Call this wherever a whole record
/// is created or replaced, and nowhere else: a refresh and an edit keep the time.
/// `op` tells a sign-in from an import, a transfer or a pasted secret. Those clear the
/// time, since it would describe a sign-in whose tokens are no longer stored.
pub(super) fn write_signed_in_at(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    record: &VaultRecord,
    op: AuditOp,
    now_ms: i64,
) -> rusqlite::Result<()> {
    if read_schema_version(tx)? < SIGN_IN_SCHEMA_VERSION {
        return Ok(());
    }
    let signed_in_at_ms =
        (op == AuditOp::Login && record.kind == CredentialKind::Oauth).then_some(now_ms);
    tx.execute(
        "UPDATE credentials SET signed_in_at_ms = ?2 WHERE credential_id = ?1",
        rusqlite::params![id, signed_in_at_ms],
    )?;
    Ok(())
}

fn merge_own_client_login(
    credential_id: &str,
    incoming: &mut VaultRecord,
    previous: Option<&VaultRecord>,
    replace_account: bool,
    check_inherited_token: impl FnOnce(&VaultRecord) -> Result<(), StoreOpError>,
) -> Result<(), StoreOpError> {
    let Some(provider) = OwnClientProvider::for_record(incoming) else {
        return Ok(());
    };
    if incoming
        .identity
        .account_id
        .as_deref()
        .is_none_or(|subject| subject.trim().is_empty())
    {
        return Err(StoreOpError::OwnClientIdentityMissing);
    }
    let changed = previous
        .and_then(|previous| account_change(credential_id, previous, incoming, false))
        .map(|change| StoreOpError::AccountChanged(Box::new(change)));
    let oauth = incoming
        .oauth
        .as_mut()
        .ok_or(StoreOpError::OwnClientClientMismatch)?;
    if oauth.client_id.as_ref().is_none_or(|s| s.trim().is_empty())
        || oauth
            .client_secret
            .as_ref()
            .is_none_or(|s| s.expose().trim().is_empty())
    {
        return Err(StoreOpError::OwnClientClientMismatch);
    }
    let mut required: Vec<_> = provider
        .identity_scopes()
        .iter()
        .map(|s| (*s).into())
        .collect();
    if let Some(previous) = previous {
        let old = provider
            .credential(previous)
            .ok_or(StoreOpError::OwnClientIdInUse)?;
        if old.client_id != oauth.client_id || old.client_secret != oauth.client_secret {
            return Err(StoreOpError::OwnClientClientMismatch);
        }
        let other_account = changed.is_some();
        if let Some(changed) = changed.filter(|_| !replace_account) {
            return Err(changed);
        }
        required.extend(old.scopes.iter().cloned());
        // Another account can't be renewed with the refresh token of the old one.
        if provider == OwnClientProvider::Workspace
            && !other_account
            && oauth.refresh_token.expose().trim().is_empty()
        {
            if !old.refresh_token.expose().trim().is_empty() {
                check_inherited_token(previous)?;
            }
            oauth.refresh_token = old.refresh_token.clone();
        }
    }
    let missing = provider.missing_scopes(&required, &oauth.scopes);
    if !missing.is_empty() {
        return Err(StoreOpError::OwnClientScopeNotGranted(missing));
    }
    if provider == OwnClientProvider::Workspace && oauth.refresh_token.expose().trim().is_empty() {
        return Err(StoreOpError::OwnClientRefreshTokenMissing);
    }
    Ok(())
}

fn mcp_login_id_in_use(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    record: &VaultRecord,
    op: AuditOp,
) -> rusqlite::Result<bool> {
    let Some(resource) = crate::refresh_adapters::mcp::generic_record_resource(record)
        .filter(|_| op == AuditOp::Login)
    else {
        return Ok(false);
    };
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 AND resource IS NOT ?2)",
        rusqlite::params![credential_id, resource],
        |row| row.get(0),
    )
}

fn check_overwrite_input(credential_id: &str, record: &VaultRecord) -> Result<(), StoreOpError> {
    check_relay_own_mutation(credential_id)?;
    refuse_token_key_deposit(credential_id, record.kind)?;
    check_github_app_companion_id(credential_id)?;
    refuse_incoming_agent_ssh(record)?;
    refuse_short_term_bedrock_key(record)
}

fn validate_overwrite_identity(
    credential_id: &str,
    record: &VaultRecord,
) -> Result<VaultRecord, StoreOpError> {
    let incoming = normalize_record_identity(record.clone());
    if let (Some(supplied), Some(derived)) = (
        incoming.identity.account_id.as_ref(),
        derived_account_id(&incoming),
    ) {
        if supplied != &derived {
            return Err(StoreOpError::SuppliedIdentityContradictsClaim {
                credential_id: credential_id.to_string(),
                supplied_account_id: supplied.clone(),
                derived_account_id: derived,
            });
        }
    }
    validate_record_identity(&incoming)?;
    Ok(incoming)
}

/// Refuse a sign-in that asked for more access and came back with less than the stored
/// one has. Compare with the record read in the same transaction, since a refresh or
/// another sign-in may have changed the grant while the browser was open. An unknown
/// stored grant has nothing to compare; an unknown new one can't prove it kept any.
fn refuse_lost_scopes(previous: &VaultRecord, next: &VaultRecord) -> Result<(), StoreOpError> {
    let granted = granted_scopes::for_mcp_record(previous).unwrap_or_default();
    let missing = granted_scopes::missing(
        granted,
        granted_scopes::for_mcp_record(next).unwrap_or_default(),
        |scope| scope,
    );
    if missing.is_empty() {
        Ok(())
    } else {
        Err(StoreOpError::McpScopeNotGranted(missing))
    }
}

/// Use plaintext row identity, not the old envelope: replacing a damaged key must
/// revoke its authority too. Keep receipt nonces occupied until their normal expiry.
fn clear_agent_ssh_state_tx(tx: &rusqlite::Transaction, id: &str) -> rusqlite::Result<()> {
    if !id.starts_with("signing:") || read_schema_version(tx)? < AGENT_SECRET_SCHEMA_VERSION {
        return Ok(());
    }
    tx.execute("DELETE FROM secret_grants WHERE secret_name=?1", [id])?;
    tx.execute(
        "DELETE FROM secret_pending_requests WHERE secret_name=?1",
        [id],
    )?;
    if read_schema_version(tx)? >= SECRET_RELEASE_RECEIPT_SCHEMA_VERSION {
        tx.execute(
            "UPDATE secret_release_receipts SET aad_sha256='invalidated', enc=X'', ciphertext=X'' \
             WHERE incarnation=(SELECT incarnation FROM credentials WHERE credential_id=?1)",
            [id],
        )?;
    }
    Ok(())
}

pub(super) fn same_record_account(old: &VaultRecord, new: &VaultRecord) -> bool {
    let is_claude = |record: &VaultRecord| {
        record.kind == CredentialKind::Oauth
            && record.refresh_adapter.as_deref() == Some(ANTHROPIC_ADAPTER)
    };
    account_ids_match(
        old.identity.account_id.as_deref(),
        new.identity.account_id.as_deref(),
        is_claude(old) && is_claude(new),
    )
}

pub(super) fn clear_plan_on_account_change_tx(
    tx: &rusqlite::Transaction,
    audit_key: &[u8; 32],
    id: &str,
    old: Option<&VaultRecord>,
    new: &VaultRecord,
    ctx: AuditCtx<'_>,
) -> rusqlite::Result<()> {
    // An unreadable previous envelope cannot prove the account stayed the same.
    // Clearing its assertion is safer than pricing replacement material with a stale tier.
    if old.is_none_or(|old| !same_record_account(old, new)) {
        write_plan_tier_tx(tx, audit_key, id, None, ctx)?;
    }
    Ok(())
}

pub(super) fn retain_detected_plan(incoming: &mut VaultRecord, old: Option<&VaultRecord>) {
    let same_account = old.is_some_and(|old| same_record_account(old, incoming));
    if let Some(old) = old {
        if !same_account && incoming.detected_plan == old.detected_plan {
            // A copied observation does not belong to a different account.
            incoming.detected_plan = None;
        } else if same_account && incoming.detected_plan.is_none() {
            incoming.detected_plan = old.detected_plan.clone();
        }
    }
    incoming.detected_plan_tier_observed_at_ms = incoming.detected_plan.as_ref().and_then(|plan| {
        let tier = plan.tier.as_ref()?;
        match old.filter(|old| {
            same_account && old.detected_plan.as_ref().and_then(|p| p.tier.as_ref()) == Some(tier)
        }) {
            // Preserve unknown for legacy records, even if a refresh sees the same tier.
            Some(old) => old.detected_plan_tier_observed_at_ms,
            None => Some(plan.observed_at_ms),
        }
    });
}

impl EncryptedStore {
    /// Reopen only the client fields needed to sign in again to this provider.
    /// An expired or revoked login still needs its client for operator
    /// repair, so this is not a consumer token read and does not change state.
    pub fn own_client_login_client(
        &self,
        id: &str,
        provider: OwnClientProvider,
    ) -> Result<(String, crate::secret::SecretString), StoreOpError> {
        let row: Option<(i64, Vec<u8>)> = self.store.with_read(|conn| {
            conn.query_row(
                "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
        })?;
        let (version, envelope) = row.ok_or(StoreOpError::NotFound)?;
        let plaintext = open_credential_read_only(&self.key, id, version, &envelope)?;
        let record = VaultRecord::decode(&plaintext).map_err(|_| StoreOpError::Quarantined)?;
        let oauth = provider
            .credential(&record)
            .ok_or(StoreOpError::OwnClientIdInUse)?;
        oauth
            .client_id
            .clone()
            .zip(oauth.client_secret.clone())
            .ok_or(StoreOpError::OwnClientClientMismatch)
    }
    /// Model an out-of-band envelope rewrite while keeping the original row and its identity.
    #[cfg(any(test, feature = "test-support"))]
    pub fn replace_envelope_for_test(&self, id: &str, mut record: VaultRecord) {
        self.fenced_write(|tx| {
            let version: i64 = tx.query_row(
                "SELECT record_version FROM credentials WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )?;
            record.record_version = (version + 1) as u64;
            let envelope = self.seal_record(id, &record).unwrap();
            tx.execute(
                "UPDATE credentials SET record_version = ?2, envelope = ?3 WHERE credential_id = ?1",
                rusqlite::params![id, version + 1, envelope],
            )?;
            write_token_end_tx(tx, id, &record)?;
            Ok(())
        })
        .unwrap();
    }

    /// Check the kind in a stored envelope. For a write, use the envelope read inside
    /// the writer's transaction. If unreadable, let the caller apply its repair policy.
    pub(super) fn check_replacement_kind(
        key: &MasterKey,
        credential_id: &str,
        version: i64,
        envelope: &[u8],
        incoming_kind: CredentialKind,
    ) -> Result<Option<VaultRecord>, StoreOpError> {
        let current = open_credential_read_only(key, credential_id, version, envelope)
            .ok()
            .and_then(|plaintext| VaultRecord::decode(&plaintext).ok());
        if let Some(record) = current
            .as_ref()
            .filter(|record| record.kind != incoming_kind)
        {
            return Err(StoreOpError::KindMismatch {
                credential_id: credential_id.to_string(),
                stored_kind: record.kind,
            });
        }
        Ok(current)
    }

    /// Inject an audit-append failure after the deposit data write, without affecting
    /// other store instances or operator writes.
    #[cfg(any(test, feature = "test-support"))]
    pub fn force_deposit_cookie_audit_append_error_for_test(&self, enabled: bool) {
        self.deposit_cookie_audit_fault
            .store(enabled, Ordering::Relaxed);
    }

    /// Store a cookie for an already-authorized reserved principal. Authorization and
    /// wire grammar checks belong to the route; creator ownership is enforced here.
    /// Mutation, intent clearing and audit append share one fenced transaction.
    pub fn deposit_cookie(
        &self,
        credential_id: &str,
        cookie: &crate::secret::Secret<String>,
        consent_ref: &str,
        email: Option<&str>,
        principal_str: &str,
    ) -> Result<DepositCookieOutcome, StoreOpError> {
        validate_deposit_credential_id(credential_id)?;
        if !crate::deposit_cookie::valid_deposit_cookie_id(credential_id) {
            return Err(StoreOpError::InvalidCredentialId);
        }
        if !principal_str
            .strip_prefix("reserved:")
            .is_some_and(|id| !id.is_empty() && !id.contains('|'))
        {
            return Err(StoreOpError::InvalidPrincipal);
        }
        let mut incoming =
            VaultRecord::new_cookie(principal_str, cookie.expose().as_bytes().to_vec());
        if let Some(email) = email {
            // Identity normalization discards email without an account id. Use the
            // email as both the account label and disclosed email, as imports do.
            incoming.identity.account_id = Some(email.to_owned());
            incoming.identity.email = Some(email.to_owned());
        }
        validate_record_identity(&incoming)?;
        let blob = self.seal_record(credential_id, &incoming)?;
        let key_id_hex = self.key_id.to_hex();
        let now = now_ms();
        let hash = crate::deposit_cookie::deposit_cookie_payload_hash(
            credential_id,
            consent_ref,
            cookie.expose().as_bytes(),
        );
        let hash = hex32(&audit::payload_fingerprint(
            &self.audit_key,
            hash.as_bytes(),
        ));
        self.fenced_write_or_refuse(|tx| {
            let sync = self.sync_local_before_tx(tx, SyncName::Credential(credential_id))?;
            let inserted = tx.execute(
                "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms, created_at_ms, created_by) \
                 VALUES (?1, 1, ?2, 'active', ?3, ?4, ?4, ?5) ON CONFLICT(credential_id) DO NOTHING",
                rusqlite::params![credential_id, key_id_hex, blob, now, principal_str],
            )?;
            let (outcome, op) = if inserted > 0 {
                for category in crate::catalog::category_defaults(credential_id) {
                    tx.execute("INSERT INTO credential_categories (credential_id, category) VALUES (?1, ?2)", rusqlite::params![credential_id, category])?;
                    bump_grants_generation_tx(tx)?;
                }
                (DepositCookieOutcome::Created { record_version: 1 }, AuditOp::DepositCookieCreate)
            } else {
                let (version, creator, existing): (i64, Option<String>, Vec<u8>) = tx.query_row(
                    "SELECT record_version, created_by, envelope FROM credentials WHERE credential_id = ?1",
                    [credential_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
                if creator.as_deref() != Some(principal_str) {
                    return Ok(Err(StoreOpError::DepositCookieNotPermitted));
                }
                let existing_record = match Self::check_replacement_kind(&self.key, credential_id, version, &existing, incoming.kind) {
                    Ok(record) => record,
                    Err(error) => return Ok(Err(error)),
                };
                if existing_record.is_none() {
                    self.backfill_replacement_fingerprints_tx(tx, Some(credential_id))?;
                }
                let existing_identity = existing_record.as_ref()
                  .map(|record| record.identity.clone()).filter(|identity| identity.validate().is_ok())
                  .map(RecordIdentity::normalized);
                if email.is_none() {
                    incoming.identity = existing_identity.clone().unwrap_or_default();
                }
                retain_detected_plan(&mut incoming, existing_record.as_ref());
                let next = version.checked_add(1).ok_or(rusqlite::Error::InvalidQuery)?;
                incoming.record_version = next as u64;
                let blob = self.seal_record(credential_id, &incoming)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                let changed = tx.execute(
                    "UPDATE credentials SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, envelope = ?4, updated_at_ms = ?5 \
                     WHERE credential_id = ?1 AND created_by = ?6 AND record_version = ?7",
                    rusqlite::params![credential_id, next, key_id_hex, blob, now, principal_str, version],
                )?;
                if changed != 1 { return Err(rusqlite::Error::InvalidQuery); }
                self.end_transfers_if_value_changed_tx(tx, credential_id, existing_record.as_ref(), &incoming)?;
                clear_plan_on_account_change_tx(tx, &self.audit_key, credential_id, existing_record.as_ref().filter(|_| existing_identity.is_some()), &incoming, AuditCtx::route_admin(AuditOp::SetPlan, principal_str))?;
                (DepositCookieOutcome::Replaced { record_version: next as u64 }, AuditOp::DepositCookieReplace)
            };
            write_token_end_tx(tx, credential_id, &incoming)?;
            clear_intent_tx(tx, credential_id)?;
            delete_local_condition_tx(tx, credential_id)?;
            self.sync_local_finish_tx(tx, sync)?;
            #[cfg(any(test, feature = "test-support"))]
            if self.deposit_cookie_audit_fault.load(Ordering::Relaxed) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op, credential_id: Some(credential_id.to_owned()), payload_hash: Some(hash),
                actor: principal_str.to_owned(), alarm: None,
            })?;
            Ok(Ok(outcome))
        })
    }

    /// Create a record (CREATE-ONLY) with an explicit audit context: fails
    /// [`StoreOpError::AlreadyExists`] if the id is already present. The record is
    /// sealed at `record_version = 1`, the row is written through the epoch-fenced
    /// path, any dangling refresh intent is cleared, AND an audit entry is appended
    /// — all in ONE transaction, so the mutation and its audit record commit
    /// atomically (the audit chain accounts for the new version, tamper-evidently).
    pub fn create_audited(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        self.create_audited_approved(
            credential_id,
            record,
            ctx,
            super::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub fn create_audited_approved(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
        approval: super::admin_approval::ApprovalGuard<'_>,
    ) -> Result<(), StoreOpError> {
        self.create_audited_with_identity(credential_id, record, ctx, None, approval, false)
            .map(|_| ())
    }

    pub(crate) fn create_audited_with_identity(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
        media: Option<bool>,
        approval: super::admin_approval::ApprovalGuard<'_>,
        this_computer_only: bool,
    ) -> Result<(RecordIdentity, bool), StoreOpError> {
        self.create_audited_with_identity_and_defaults(
            credential_id,
            record,
            ctx,
            media,
            approval,
            this_computer_only,
            false,
        )
    }

    pub(crate) fn create_admin_audited_with_identity(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
        media: Option<bool>,
        approval: super::admin_approval::ApprovalGuard<'_>,
        this_computer_only: bool,
    ) -> Result<(RecordIdentity, bool), StoreOpError> {
        // Imports use only catalog defaults. Put and login can also use the
        // defaults the operator registered for a service.
        self.create_audited_with_identity_and_defaults(
            credential_id,
            record,
            ctx,
            media,
            approval,
            this_computer_only,
            matches!(ctx.op, AuditOp::Put | AuditOp::Login)
                || (ctx.op == AuditOp::Import && crate::catalog::provider(credential_id).is_some()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_audited_with_identity_and_defaults(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
        media: Option<bool>,
        approval: super::admin_approval::ApprovalGuard<'_>,
        this_computer_only: bool,
        provider_defaults: bool,
    ) -> Result<(RecordIdentity, bool), StoreOpError> {
        self.create_with_category_selection_audited(
            credential_id,
            record,
            ctx,
            CreateCategories::Defaults(media),
            approval,
            |tx, identity| {
                if provider_defaults {
                    if let Err(error) =
                        self.set_create_provider_defaults_in_tx(tx, credential_id, ctx)?
                    {
                        return Ok(Err(error));
                    }
                }
                if this_computer_only {
                    if let Err(error) =
                        self.mark_credential_write_tx(tx, credential_id, record, ctx)?
                    {
                        return Ok(Err(error));
                    }
                }
                Ok(Ok(identity))
            },
        )
    }

    /// Create a new record with its registered category and provider-id defaults.
    /// Return the incarnation that identifies this deposit and whether it dropped media.
    pub fn create_with_registered_defaults_audited(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
        media: Option<bool>,
        approval: super::admin_approval::ApprovalGuard<'_>,
    ) -> Result<(String, bool), StoreOpError> {
        self.create_with_category_selection_audited(
            credential_id,
            record,
            ctx,
            CreateCategories::Defaults(media),
            approval,
            |tx, _| {
                if let Err(error) =
                    self.set_create_provider_defaults_in_tx(tx, credential_id, ctx)?
                {
                    return Ok(Err(error));
                }
                let incarnation = tx.query_row(
                    "SELECT incarnation FROM credentials WHERE credential_id = ?1",
                    [credential_id],
                    |row| row.get(0),
                )?;
                Ok(Ok(incarnation))
            },
        )
    }

    /// Deposit a static credential with an explicit category set instead of defaults.
    /// The credential, its categories and provider ids, and the audit rows commit together.
    pub(crate) fn create_with_categories_audited(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        mut categories: Vec<String>,
        actor: &str,
        approval: super::admin_approval::ApprovalGuard<'_>,
        this_computer_only: bool,
    ) -> Result<(), StoreOpError> {
        refuse_token_key_deposit(credential_id, record.kind)?;
        if categories.is_empty()
            || !categories
                .iter()
                .all(|c| crate::catalog::valid_category_name(c))
        {
            return Err(StoreOpError::InvalidCategoryName);
        }
        if !matches!(
            record.kind,
            CredentialKind::ApiKey | CredentialKind::Dsn | CredentialKind::Opaque
        ) || matches!(
            crate::credential_id::parse_credential_id(credential_id).method,
            Some(crate::credential_id::AuthMethod::Cookie)
        ) || credential_id.starts_with("github_app:")
        {
            return Err(StoreOpError::Encode(
                "explicit create categories are only for API keys, DSNs and opaque records, not cookie ids or GitHub App deposits".into(),
            ));
        }
        categories.sort_unstable();
        categories.dedup();
        let ctx = AuditCtx::route_admin(AuditOp::Put, actor);
        self.create_with_category_selection_audited(
            credential_id,
            record,
            ctx,
            CreateCategories::Explicit(&categories),
            approval,
            |tx, _| {
                if let Err(error) =
                    self.set_create_provider_defaults_in_tx(tx, credential_id, ctx)?
                {
                    return Ok(Err(error));
                }
                if this_computer_only {
                    self.mark_credential_write_tx(tx, credential_id, record, ctx)
                } else {
                    Ok(Ok(()))
                }
            },
        )
        .map(|((), _)| ())
    }

    fn set_create_provider_defaults_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let ids = registered_providers::RegisteredProvider::deposit_provider_defaults(id, || {
            registered_providers::from_conn(tx)
        })?;
        if ids.is_empty() {
            return Ok(Ok(()));
        }
        if let Err(error) = crate::provider_ids::check_provider_ids(&ids) {
            return Ok(Err(error));
        }
        self.set_providers_in_tx(
            tx,
            id,
            SetProvidersMode::Add,
            &ids,
            AuditCtx::route_admin(AuditOp::SetProviders, ctx.actor),
        )
        .map(|result| result.map(|_| ()))
    }

    fn create_with_category_selection_audited<T>(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
        categories: CreateCategories<'_>,
        approval: super::admin_approval::ApprovalGuard<'_>,
        finish: impl FnOnce(
            &rusqlite::Transaction<'_>,
            RecordIdentity,
        ) -> rusqlite::Result<Result<T, StoreOpError>>,
    ) -> Result<(T, bool), StoreOpError> {
        check_relay_own_mutation(credential_id)?;
        check_github_app_companion_id(credential_id)?;
        // A retry as create must not bypass the write check for the vault's
        // active transfer key.
        self.check_vault_transfer_key_writable(credential_id)?;
        self.fenced_write_or_refuse_approved(approval, |tx| {
            if super::gh_manifests::policy_root_mutation_protected(tx, credential_id)? {
                return Ok(Err(StoreOpError::PolicyRootProtected));
            }
            match self.create_with_category_selection_in_tx(
                tx,
                credential_id,
                record,
                ctx,
                now_ms(),
                categories,
            )? {
                Ok((identity, media_dropped)) => match finish(tx, identity)? {
                    Ok(value) => {
                        self.sync_local_create_tx(tx, SyncName::Credential(credential_id))?;
                        Ok(Ok((value, media_dropped)))
                    }
                    Err(error) => Ok(Err(error)),
                },
                Err(error) => Ok(Err(error)),
            }
        })
    }

    /// Simulate a policy root left in a test vault by an earlier release.
    #[cfg(any(test, feature = "test-support"))]
    pub fn put_policy_root_for_tests(
        &self,
        id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        assert!(super::is_policy_root_id(id));
        self.fenced_write_or_refuse(|tx| {
            let now = now_ms();
            if let Err(error) = self.create_audited_in_tx(tx, id, record, ctx, now)? {
                return Ok(Err(error));
            }
            tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(name) DO UPDATE SET value=excluded.value, updated_at_ms=excluded.updated_at_ms",
                rusqlite::params![super::gh_manifests::POLICY_ROOT_CREDENTIAL_SETTING, id, now],
            )?;
            Ok(Ok(()))
        })
    }

    fn prepare_create_record(
        credential_id: &str,
        record: &VaultRecord,
    ) -> Result<VaultRecord, StoreOpError> {
        check_relay_own_mutation(credential_id)?;
        refuse_token_key_deposit(credential_id, record.kind)?;
        Self::prepare_create_record_after_token_check(credential_id, record.clone())
    }

    pub(super) fn prepare_restore_key_record(
        credential_id: &str,
        mut record: VaultRecord,
    ) -> Result<VaultRecord, StoreOpError> {
        check_relay_own_mutation(credential_id)?;
        if !token_keys::token_key_kind_matches_id(credential_id, record.kind) {
            return Err(StoreOpError::TokenKeyWriteReserved);
        }
        record.issuer = None;
        record.granted_scopes = None;
        let record = Self::prepare_create_record_after_token_check(credential_id, record)?;
        Self::validate_record_for_sealing(credential_id, &record)?;
        Ok(record)
    }

    pub(super) fn prepare_restore_sign_in_record(
        credential_id: &str,
        record: VaultRecord,
    ) -> Result<VaultRecord, StoreOpError> {
        check_relay_own_mutation(credential_id)?;
        check_github_app_companion_id(credential_id)?;
        refuse_token_key_deposit(credential_id, record.kind)?;
        let record = Self::prepare_create_record_after_token_check(credential_id, record)?;
        Self::validate_record_for_sealing(credential_id, &record)?;
        Ok(record)
    }

    fn prepare_create_record_after_token_check(
        credential_id: &str,
        record: VaultRecord,
    ) -> Result<VaultRecord, StoreOpError> {
        refuse_incoming_agent_ssh(&record)?;
        validate_deposit_credential_id(credential_id)?;
        refuse_short_term_bedrock_key(&record)?;
        let mut record = normalize_record_identity(record);
        if let Some(derived_account_id) = derived_account_id(&record) {
            match record.identity.account_id.as_deref() {
                Some(supplied_account_id) if supplied_account_id != derived_account_id => {
                    return Err(StoreOpError::SuppliedIdentityContradictsClaim {
                        credential_id: credential_id.to_string(),
                        supplied_account_id: supplied_account_id.to_string(),
                        derived_account_id,
                    });
                }
                None => record.identity.account_id = Some(derived_account_id),
                Some(_) => {}
            }
        }
        record.record_version = 1;
        if record.refresh_adapter.as_deref() == Some("openai") {
            let person_id = crate::provider_identity::person_id_for_record(credential_id, &record);
            record.identity.person_id = person_id;
        }
        validate_record_identity(&record)?;
        merge_own_client_login(credential_id, &mut record, None, false, |_| Ok(()))?;
        retain_detected_plan(&mut record, None);
        Ok(record)
    }

    pub(super) fn create_audited_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
        now: i64,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        match self.create_with_category_selection_in_tx(
            tx,
            credential_id,
            record,
            ctx,
            now,
            CreateCategories::Defaults(None),
        )? {
            Ok(_) => {
                self.sync_local_create_tx(tx, SyncName::Credential(credential_id))?;
                Ok(Ok(()))
            }
            Err(error) => Ok(Err(error)),
        }
    }

    /// Create a static key for a daemon login session, binding in the same write.
    /// Return its identity and whether media was dropped. This create-only path
    /// is not available through an admin operation.
    #[allow(clippy::too_many_arguments)]
    pub fn create_login_key_with_connect_ref(
        &self,
        catalog: crate::catalog::ProviderCatalog<'_>,
        id: &str,
        record: &VaultRecord,
        reference: &str,
        actor: &str,
        media: Option<bool>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<(RecordIdentity, bool), StoreOpError> {
        check_github_app_companion_id(id)?;
        self.fenced_write_or_refuse_approved(approval, |tx| {
            if self.new_flow_key_connect_ref_bound(tx, catalog, id, record.kind, reference)? {
                return Ok(Err(StoreOpError::ConnectRefBound));
            }
            let created = match self.create_with_category_selection_in_tx(
                tx,
                id,
                record,
                AuditCtx::route_admin(AuditOp::Put, actor),
                now_ms(),
                CreateCategories::Defaults(media),
            )? {
                Ok(created) => created,
                Err(error) => return Ok(Err(error)),
            };
            self.bind_created_flow_entry_in_tx(tx, catalog, id, reference, actor)?;
            self.sync_local_create_tx(tx, SyncName::Credential(id))?;
            Ok(Ok(created))
        })
    }

    fn create_with_category_selection_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
        now: i64,
        categories: CreateCategories<'_>,
    ) -> rusqlite::Result<Result<(RecordIdentity, bool), StoreOpError>> {
        let mut defaults;
        let (groups, media_dropped) = match categories {
            CreateCategories::Defaults(media) => {
                defaults = registered_providers::category_defaults(tx, credential_id)?;
                let dropped = MediaKeysForNewKeys::filter_defaults(tx, &mut defaults, media)?;
                (defaults.as_slice(), dropped)
            }
            CreateCategories::Explicit(groups) => (groups, false),
        };
        let identity =
            match self.insert_new_record_in_tx(tx, credential_id, record, now, Some(groups))? {
                Ok(identity) => identity,
                Err(StoreOpError::AlreadyExists)
                    if mcp_login_id_in_use(tx, credential_id, record, ctx.op)? =>
                {
                    return Ok(Err(StoreOpError::McpIdInUse));
                }
                Err(error) => return Ok(Err(error)),
            };
        write_signed_in_at(tx, credential_id, record, ctx.op, now)?;
        let payload_hash = hex32(&audit::payload_fingerprint(
            &self.audit_key,
            record.payload.expose(),
        ));
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(credential_id.to_string()),
                payload_hash: Some(payload_hash),
                actor: ctx.actor.to_string(),
                alarm: ctx.alarm,
            },
        )?;
        if let CreateCategories::Explicit(categories) = categories {
            append_audit_tx(
                tx,
                &self.audit_key,
                &AuditRecord {
                    op: AuditOp::SetCategory,
                    credential_id: Some(format!(
                        "category:{credential_id}|{}",
                        categories.join(",")
                    )),
                    payload_hash: None,
                    actor: ctx.actor.to_string(),
                    alarm: None,
                },
            )?;
        }
        Ok(Ok((identity, media_dropped)))
    }

    pub(super) fn insert_new_record_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        record: &VaultRecord,
        now: i64,
        categories: Option<&[String]>,
    ) -> rusqlite::Result<Result<RecordIdentity, StoreOpError>> {
        if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
            return Ok(Err(error));
        }
        let record = match Self::prepare_create_record(credential_id, record) {
            Ok(record) => record,
            Err(error) => return Ok(Err(error)),
        };
        if let Err(error) = self.check_replacement_credential_write_tx(tx, &record, None)? {
            return Ok(Err(error));
        }
        self.insert_prepared_record_in_tx(tx, credential_id, &record, now, categories)
            .map(|result| result.map(|()| record.identity))
    }

    pub(super) fn insert_prepared_record_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        record: &VaultRecord,
        now: i64,
        categories: Option<&[String]>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let blob = match self.seal_record(credential_id, record) {
            Ok(blob) => blob,
            Err(error) => return Ok(Err(error)),
        };
        let key_id_hex = self.key_id.to_hex();
        // Create-only via INSERT ... ON CONFLICT DO NOTHING inside the fenced
        // transaction: an existing id leaves zero rows changed (atomic, no separate
        // existence query, no error-string matching). Zero changed => AlreadyExists.
        let changed = {
            let n = tx.execute(
                // `created_at_ms` is written once, here, and never updated again:
                // every later write path sets `updated_at_ms` instead, so a refresh
                // that rewrites the envelope three times a day leaves the deposit
                // instant intact. Existing rows got theirs from their chain birth
                // entry when the column was added.
                "INSERT INTO credentials \
                 (credential_id, record_version, key_id, state, envelope, updated_at_ms, created_at_ms, created_by) \
                  VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?5, 'operator') \
                  ON CONFLICT(credential_id) DO NOTHING",
                rusqlite::params![
                    credential_id,
                    record.record_version as i64,
                    key_id_hex,
                    blob,
                     now
                ],
            )?;
            // An admin write clears any dangling refresh intent for this id in the
            // SAME transaction: a fresh credential must never inherit a stale intent
            // from a prior id reuse (and on overwrite this is what stops a boot
            // reconciliation from undoing a legitimate re-login).
            //
            // THIS TAIL REPEATS IN THE REPLACE AND OVERWRITE PATHS AND IS NOT WORTH
            // EXTRACTING.
            //
            // The three sit under different write contracts -- unconditional insert,
            // version-guarded replace, unconditional overwrite -- each with its own SQL
            // and its own definition of what `n > 0` means. A shared helper would have
            // to decide, on its callers' behalf, when the intent may be cleared and
            // which audit op to append. Such a helper invites two failures: it enforces
            // an invariant on the way in while some caller writes around it, or a fix
            // constrains a type no reachable writer goes through. Three visible copies
            // under three contracts beat one helper hiding which contract it is serving.
            if n > 0 {
                write_token_end_tx(tx, credential_id, record)?;
                write_mcp_resource(tx, credential_id, record)?;
                write_own_client_metadata(tx, credential_id, record)?;
                write_mcp_granted_scopes(tx, credential_id, record)?;
                let defaults;
                let categories = match categories {
                    Some(categories) => categories,
                    None => {
                        defaults = registered_providers::category_defaults(tx, credential_id)?;
                        &defaults
                    }
                };
                for category in categories {
                    tx.execute(
                        "INSERT INTO credential_categories (credential_id, category) VALUES (?1, ?2)",
                        rusqlite::params![credential_id, category],
                    )?;
                    bump_grants_generation_tx(tx)?;
                }
                clear_intent_tx(tx, credential_id)?;
                delete_local_condition_tx(tx, credential_id)?;
            }
            n
        };
        if changed == 0 {
            return Ok(Err(StoreOpError::AlreadyExists));
        }
        Ok(Ok(()))
    }

    /// Replace or clear the complete SSH enrollment in the same transaction that
    /// revokes grants, pending requests and replayable replies for the old enrollment.
    pub fn set_agent_ssh_audited(
        &self,
        id: &str,
        enrollment: Option<crate::record::AgentSsh>,
        actor: &str,
    ) -> Result<Option<crate::record::AgentSsh>, StoreOpError> {
        self.set_agent_ssh_audited_approved(
            id,
            enrollment,
            actor,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    pub(crate) fn set_agent_ssh_audited_approved(
        &self,
        id: &str,
        enrollment: Option<crate::record::AgentSsh>,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<Option<crate::record::AgentSsh>, StoreOpError> {
        if enrollment.is_some() {
            crate::agent_secret::validate_ssh_card_key_id(id)
                .map_err(|_| StoreOpError::InvalidAgentSsh)?;
        } else {
            // Revoking enrollment must remain possible even for an unreadable card id.
            if !id.starts_with("signing:") {
                return Err(StoreOpError::InvalidAgentSsh);
            }
            validate_deposit_credential_id(id)?;
        }
        let enrollment = enrollment
            .map(crate::record::AgentSsh::canonicalized)
            .transpose()
            .map_err(|_| StoreOpError::InvalidAgentSsh)?;
        self.fenced_write_approved(approval, |tx| {
            if enrollment.is_some() && !store_agent_secrets::local_programs_enabled(tx) {
                return Ok(Err(StoreOpError::SecretLocalProgramsDisabled));
            }
            let row: Option<(i64, Vec<u8>)> = tx.query_row(
                "SELECT record_version, envelope FROM credentials WHERE credential_id=?1",
                [id], |r| Ok((r.get(0)?, r.get(1)?)),
            ).optional()?;
            let Some((version, blob)) = row else {
                return Ok(Err(StoreOpError::NotFound));
            };
            let record = envelope::open(&self.key, &blob, &RecordBinding {
                credential_id: id, record_version: version as u64,
            }).ok().and_then(|bytes| VaultRecord::decode(&bytes).ok());
            let Some(mut record) = record else {
                return Ok(Err(StoreOpError::NotFound));
            };
            if record.kind != CredentialKind::SigningKey
                || std::str::from_utf8(record.payload.expose()).ok()
                    .and_then(|pem| crate::signing::public_key_ed25519(pem).ok()).is_none()
            {
                return Ok(Err(StoreOpError::InvalidAgentSsh));
            }
            if record.agent_ssh == enrollment {
                return Ok(Ok(enrollment));
            }
            record.agent_ssh = enrollment.clone();
            record.record_version = (version as u64).saturating_add(1);
            let blob = self.seal_record(id, &record)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            clear_agent_ssh_state_tx(tx, id)?;
            tx.execute(
                // This path accepts only signing keys, which have no token deadline.
                "UPDATE credentials SET record_version=?2, envelope=?3, updated_at_ms=?4 WHERE credential_id=?1",
                rusqlite::params![id, record.record_version as i64, blob, now_ms()],
            )?;
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op: if enrollment.is_some() { AuditOp::SshKeyAgentAllow } else { AuditOp::SshKeyAgentDeny },
                credential_id: Some(id.to_owned()),
                payload_hash: Some(hex32(&audit::payload_fingerprint(&self.audit_key,
                    &serde_json::to_vec(&enrollment).expect("SSH enrollment JSON")))),
                actor: actor.to_owned(), alarm: None,
            })?;
            Ok(Ok(enrollment))
        })?
    }

    /// Create a record (CREATE-ONLY), auditing it as a vault-owned `Put`. Convenience
    /// wrapper over [`create_audited`] for callers (and tests) that do not need to
    /// specify the op/actor; production admin writes use `create_audited` with an
    /// admin context.
    pub fn create(&self, credential_id: &str, record: &VaultRecord) -> Result<(), StoreOpError> {
        self.create_audited(credential_id, record, AuditCtx::vault(AuditOp::Put))
    }

    /// Overwrite an existing record under a compare-and-set on its current payload
    /// hash, with an explicit audit context. Fails [`StoreOpError::NotFound`] if
    /// absent, [`StoreOpError::CasMismatch`] if `expected_payload_hash` does not
    /// match. On success the new record is sealed at `current_version + 1`, the
    /// dangling intent is cleared, and the audit entry is appended — all in ONE
    /// transaction.
    pub fn overwrite_cas_audited(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        expected_payload_hash: &[u8; 32],
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        self.overwrite_cas_audited_approved(
            credential_id,
            record,
            expected_payload_hash,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
            SyncChangeReview::Internal,
        )
        .map(|_| ())
    }

    pub(crate) fn overwrite_cas_audited_approved(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        expected_payload_hash: &[u8; 32],
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
        review: SyncChangeReview<'_>,
    ) -> Result<FlowPinReplacement, StoreOpError> {
        check_overwrite_input(credential_id, record)?;
        validate_deposit_credential_id(credential_id)?;
        // A CAS replace at the current version is still a replace: the transfer key's
        // active record cannot be overwritten under it.
        self.check_vault_transfer_key_writable(credential_id)?;
        if self.store.with_conn(|conn| {
            super::gh_manifests::policy_root_mutation_protected(conn, credential_id)
        })? {
            return Err(StoreOpError::PolicyRootProtected);
        }
        if matches!(
            review,
            SyncChangeReview::Person(_) | SyncChangeReview::KeepOnlyHere(_)
        ) {
            self.store.with_read(|conn| {
                review.check(self, conn, SyncName::Credential(credential_id))
            })??;
        }
        let incoming = validate_overwrite_identity(credential_id, record)?;
        let key_id_hex = self.key_id.to_hex();
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        let payload_hash_hex = hex32(&audit::payload_fingerprint(
            &audit_key,
            record.payload.expose(),
        ));

        // Check the expected payload and the fence against the same snapshot used for
        // the update. A failed open here must not quarantine the row on a refused write.
        let changed = self.fenced_write_or_refuse_approved(approval, |tx| {
            if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
                return Ok(Err(error));
            }
            if let Err(error) =
                super::login_moves::admit_replacement(tx, credential_id, ctx.op)?
            {
                return Ok(Err(error));
            }
            if let Err(error) = review.prepare(self, tx, SyncName::Credential(credential_id))? {
                return Ok(Err(error));
            }
            if super::gh_manifests::policy_root_mutation_protected(tx, credential_id)? {
                return Ok(Err(StoreOpError::PolicyRootProtected));
            }
            let pending = github_app_store::install_pending_column(read_schema_version(tx)?);
            let existing: Option<(i64, String, String, Vec<u8>)> = tx.query_row(
                &format!("SELECT record_version, incarnation, state, envelope FROM credentials WHERE credential_id = ?1 AND {pending} = 0"),
                [credential_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            ).optional()?;
            let Some((current_version, incarnation, state, existing)) = existing else {
                return Ok(Err(StoreOpError::NotFound));
            };
            // A conditional overwrite cannot recover a sign-in. Refuse an inactive
            // record before opening its envelope, even if the envelope is damaged.
            match RecordState::from_str(&state) {
                RecordState::Corrupt => return Ok(Err(StoreOpError::Quarantined)),
                RecordState::NeedsReauth | RecordState::Retired => return Ok(Err(StoreOpError::NeedsReauth)),
                RecordState::Active => {}
            }
            let existing_record = match open_credential_read_only(&self.key, credential_id, current_version, &existing)
                .and_then(|bytes| VaultRecord::decode(&bytes).map_err(|error| StoreOpError::Corrupt(error.to_string())))
            {
                Ok(record) => record,
                Err(error) => return Ok(Err(error)),
            };
            if &payload_hash(existing_record.payload.expose()) != expected_payload_hash {
                return Ok(Err(StoreOpError::CasMismatch));
            }
            if (incoming.kind != CredentialKind::ApiKey || incoming.refresh_adapter.is_some())
                && gateway::has_settings(tx, credential_id)?
            {
                return Ok(Ok(None));
            }
            if existing_record.kind != incoming.kind {
                return Ok(Err(StoreOpError::KindMismatch {
                    credential_id: credential_id.to_owned(), stored_kind: existing_record.kind,
                }));
            }
            let mut record = incoming;
            retain_detected_plan(&mut record, Some(&existing_record));
            push_key::keep_root_of_same_key(&mut record, &existing_record);
            let next_version = (current_version as u64).saturating_add(1);
            record.record_version = next_version;
            if let Err(error) = self.check_replacement_overwrite_tx(tx, credential_id, Some(&existing_record), &record)? {
                return Ok(Err(error));
            }
            if mcp_login_id_in_use(tx, credential_id, &record, ctx.op)? {
                return Ok(Err(StoreOpError::McpIdInUse));
            }
            let blob = match self.seal_record(credential_id, &record) {
                Ok(blob) => blob,
                Err(error) => return Ok(Err(error)),
            };
            if matches!(review, SyncChangeReview::MarkThisComputerOnly) {
                if let Err(error) = self.mark_credential_write_tx(tx, credential_id, &record, ctx)? {
                    return Ok(Err(error));
                }
            }
            let companion = managed_github_app_companion(tx, credential_id)?;
            let sync = self.sync_local_before_tx(tx, SyncName::Credential(credential_id))?;
            let n = tx.execute(
                "UPDATE credentials \
                  SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, \
                       envelope = ?4, updated_at_ms = ?5, \
                       github_app_id = NULL, github_app_slug = NULL, github_app_created_at_ms = NULL, \
                       github_app_agent = NULL, github_app_relay_slot = NULL, github_app_install_pending = 0 \
                 WHERE credential_id = ?1 AND record_version = ?6",
                rusqlite::params![
                    credential_id,
                    next_version as i64,
                    key_id_hex,
                    blob,
                    now,
                     current_version
                ],
            )?;
            let mut pins = FlowPinReplacement::default();
            if n > 0 {
                let kept = match self.keep_here_if_reviewed_tx(tx, review, credential_id, &record, ctx)? {
                    Ok(kept) => kept,
                    Err(error) => return Ok(Err(error)),
                };
                pins = self.finish_flow_pin_replacement(tx, FlowPinChange {
                    id: credential_id, old_incarnation: &incarnation, new_incarnation: &incarnation,
                    previous: Some(&existing_record), next: &record, actor: ctx.actor,
                })?;
                self.end_transfers_if_value_changed_tx(
                    tx, credential_id, Some(&existing_record), &record,
                )?;
                write_token_end_tx(tx, credential_id, &record)?;
                write_mcp_resource(tx, credential_id, &record)?;
                write_own_client_metadata(tx, credential_id, &record)?;
                write_mcp_granted_scopes(tx, credential_id, &record)?;
                write_signed_in_at(tx, credential_id, &record, ctx.op, now)?;
                if let Err(error) = super::login_moves::note_replaced_login_tx(
                    tx, credential_id, Some(&existing_record), &record, now,
                )? {
                    return Ok(Err(error));
                }
                self.sync_local_finish_tx(tx, sync)?;
                if kept {
                    self.discard_kept_peer_items_tx(tx, credential_id)?;
                }
                clear_plan_on_account_change_tx(
                    tx,
                    &audit_key,
                    credential_id,
                    Some(&existing_record),
                    &record,
                    ctx,
                )?;
                self.finish_overwrite_tx(tx, credential_id, companion, payload_hash_hex, ctx)?;
            }
            Ok(Ok(Some((n, pins))))
        })?;
        match changed {
            None => Err(StoreOpError::GatewayFixed {
                rule: crate::gateway::GatewayFixedRule::Kind,
            }),
            Some((0, _)) => Err(StoreOpError::CasMismatch),
            Some((_, pins)) => Ok(pins),
        }
    }

    /// Overwrite an existing record UNCONDITIONALLY (no CAS), re-sealing it at
    /// `current_version + 1` and resetting its state to `active`, while preserving an
    /// existing identity when the replacement does not provide one. This is the normal
    /// token-rotation path; callers that intentionally clear identity use
    /// [`Self::overwrite_unconditional_with_identity_policy_audited`].
    pub fn overwrite_unconditional_audited(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        self.overwrite_unconditional_with_identity_policy_audited(credential_id, record, true, ctx)
    }

    /// Overwrite an existing record UNCONDITIONALLY (no CAS), re-sealing it at
    /// `current_version + 1` and resetting its state to `active`, with an explicit
    /// audit context. Fails [`StoreOpError::NotFound`] if the id is absent.
    ///
    /// When `preserve_existing_identity` is true and `record` has no identity, carries
    /// the existing identity into the replacement. Identity describes the account rather
    /// than the token, so re-importing rotated tokens must not erase account labelling.
    /// This preservation assumes the incoming token belongs to the SAME ACCOUNT as the
    /// retained label; when the adapter can derive both account ids, a mismatch is refused.
    /// A derivation result of `None` preserves the label: an undecodable token cannot
    /// contradict it, while refusing would block every non-JWT OpenAI credential.
    /// An undecryptable existing envelope is treated as no identity so repair still
    /// replaces corrupted material. Passing false makes an empty incoming identity an
    /// explicit clear.
    ///
    /// Unlike [`overwrite_cas_audited`], this reads the row without `get`'s state
    /// gate, so it works even when the current record needs reauthentication or is
    /// quarantined. An operator can re-import a login whose refresh token is dead.
    /// The handles table is untouched, so existing handles keep resolving to this
    /// id (no re-mint). The version bump + state reset + intent clear + audit entry all
    /// commit in ONE fenced transaction.
    pub fn overwrite_unconditional_with_identity_policy_audited(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        preserve_existing_identity: bool,
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        self.overwrite_audited_with_identity(
            credential_id,
            record,
            preserve_existing_identity,
            ctx,
            super::admin_approval::ApprovalGuard::EXEMPT,
            SyncChangeReview::Internal,
            &[],
            LoginReplacement::default(),
        )
        .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn overwrite_audited_with_identity(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        preserve_existing_identity: bool,
        ctx: AuditCtx<'_>,
        approval: super::admin_approval::ApprovalGuard<'_>,
        review: SyncChangeReview<'_>,
        default_provider_ids: &[String],
        login: LoginReplacement,
    ) -> Result<(RecordIdentity, FlowPinReplacement), StoreOpError> {
        check_overwrite_input(credential_id, record)?;
        self.check_vault_transfer_key_writable(credential_id)?;
        let incoming = validate_overwrite_identity(credential_id, record)?;
        let incoming_account_id = preserve_existing_identity
            .then_some(())
            .filter(|_| incoming.identity.is_empty())
            .and_then(|_| derived_account_id(&incoming));
        let key_id_hex = self.key_id.to_hex();
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        let payload_hash_hex = hex32(&audit::payload_fingerprint(
            &audit_key,
            record.payload.expose(),
        ));

        // Read the current version, seal at version+1, and update — ALL inside the
        // one fenced transaction, gated on `WHERE record_version = <the version we
        // just read>`. On the single writer connection this is atomic: nothing can
        // move the version between the read and the guarded update, so the "+1" can
        // never alias a concurrent refresh's own +1 (the lost-update bug a
        // read-outside-the-txn version + unguarded update would allow). "State-
        // unconditional" (works on needs_reauth/quarantined without requiring a
        // successful decrypt) is preserved; only lost-update tolerance is
        // removed. A CasMismatch here would mean the row vanished mid-txn (a
        // concurrent delete), which cannot happen under the single writer, so the
        // guard is belt-and-suspenders that also documents the invariant.
        let (outcome, identity, pins) = self.fenced_write_or_refuse_approved(approval, |tx| {
            if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
                return Ok(Err(error));
            }
            if let Err(error) =
                super::login_moves::admit_replacement(tx, credential_id, ctx.op)?
            {
                return Ok(Err(error));
            }
            if let Err(error) = review.prepare(self, tx, SyncName::Credential(credential_id))? {
                return Ok(Err(error));
            }
            if super::gh_manifests::policy_root_mutation_protected(tx, credential_id)? {
                return Ok(Err(StoreOpError::PolicyRootProtected));
            }
            let existing: Option<(i64, String, Vec<u8>)> = tx
                .query_row(
                    "SELECT record_version, incarnation, envelope FROM credentials WHERE credential_id = ?1",
                    rusqlite::params![credential_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((current_version, incarnation, existing_envelope)) = existing else {
                return Ok(Ok((IdentityPolicyOverwriteOutcome::NotFound, RecordIdentity::default(), FlowPinReplacement::default())));
            };
            if mcp_login_id_in_use(tx, credential_id, &incoming, ctx.op)? {
                return Ok(Err(StoreOpError::McpIdInUse));
            }
            if (incoming.kind != CredentialKind::ApiKey || incoming.refresh_adapter.is_some())
                && gateway::has_settings(tx, credential_id)?
            {
                return Ok(Ok((IdentityPolicyOverwriteOutcome::GatewayFixedKind, RecordIdentity::default(), FlowPinReplacement::default())));
            }
            let next_version = (current_version as u64).saturating_add(1);

            let existing_record = match Self::check_replacement_kind(
                &self.key, credential_id, current_version, &existing_envelope, incoming.kind,
            ) {
                Ok(record) => record,
                Err(error) => return Ok(Err(error)),
            };
            let existing_identity = existing_record
                .as_ref()
                .map(|existing| existing.identity.clone())
                .filter(|identity| identity.validate().is_ok())
                .map(RecordIdentity::normalized);
            let mut sealed = incoming.clone();
            // Set before anything reads the person, whose warning is given once per version.
            sealed.record_version = next_version;
            if ctx.op == AuditOp::Login && OwnClientProvider::for_record(&sealed).is_some() {
                let Some(previous) = existing_record.as_ref() else {
                    return Ok(Err(StoreOpError::OwnClientIdInUse));
                };
                if let Err(error) = merge_own_client_login(
                    credential_id, &mut sealed, Some(previous), login.replace_account, |previous| {
                        self.check_replacement_token_inheritance_tx(tx, credential_id, previous)
                            .map_err(|error| StoreOpError::Store(error.to_string()))?
                    },
                ) {
                    return Ok(Err(error));
                }
            }
            let imported = ctx.op == AuditOp::Import && login.import_asks;
            let mut account_replaced = false;
            if (ctx.op == AuditOp::Login || imported) && sealed.kind == CredentialKind::Oauth {
                if let Some(change) = existing_record.as_ref().and_then(|previous| {
                    account_change(credential_id, previous, &sealed, imported)
                }) {
                    if !login.replace_account {
                        return Ok(Err(StoreOpError::AccountChanged(Box::new(change))));
                    }
                    account_replaced = true;
                }
            }
            if login.keep_granted_scopes {
                if let Some(previous) = existing_record.as_ref() {
                    if let Err(error) = refuse_lost_scopes(previous, &sealed) {
                        return Ok(Err(error));
                    }
                }
            }
            if preserve_existing_identity && sealed.identity.is_empty() && account_replaced {
                // The person let another account in, so nothing of the old one stays.
                sealed.identity.account_id = derived_account_id(&sealed);
            } else if preserve_existing_identity && sealed.identity.is_empty() {
                if let Some(identity) = existing_identity.clone() {
                    if let (Some(retained_account_id), Some(incoming_account_id)) =
                        (identity.account_id.as_ref(), incoming_account_id.as_ref())
                    {
                        if retained_account_id != incoming_account_id {
                            return Ok(Ok((IdentityPolicyOverwriteOutcome::AccountMismatch {
                                retained_account_id: retained_account_id.clone(),
                                incoming_account_id: incoming_account_id.clone(),
                            }, RecordIdentity::default(), FlowPinReplacement::default())));
                        }
                    }
                    sealed.identity = identity;
                }
            }
            // Derive only after the existing account-preservation decision: adding a
            // person must not make an otherwise identity-empty replacement look as if
            // the operator supplied identity or bypass the account-mismatch guard.
            if sealed.refresh_adapter.as_deref() == Some("openai") {
                sealed.identity.person_id =
                    crate::provider_identity::person_id_for_record(credential_id, &sealed);
                validate_record_identity(&sealed)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
            }
            retain_detected_plan(&mut sealed, existing_record.as_ref());
            if let Some(stored) = existing_record.as_ref() {
                push_key::keep_root_of_same_key(&mut sealed, stored);
            }
            if let Err(error) = self.check_replacement_overwrite_tx(tx, credential_id, existing_record.as_ref(), &sealed)? {
                return Ok(Err(error));
            }
            if matches!(review, SyncChangeReview::MarkThisComputerOnly) {
                if let Err(error) = self.mark_credential_write_tx(tx, credential_id, &sealed, ctx)? {
                    return Ok(Err(error));
                }
            }
            // seal_record is pure crypto (no DB), safe to call inside the txn.
            let blob = self
                .seal_record(credential_id, &sealed)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;

            let companion = managed_github_app_companion(tx, credential_id)?;
            let sync = self.sync_local_before_tx(tx, SyncName::Credential(credential_id))?;
            let n = tx.execute(
                "UPDATE credentials \
                  SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, \
                       envelope = ?4, updated_at_ms = ?5, \
                       github_app_id = NULL, github_app_slug = NULL, github_app_created_at_ms = NULL, \
                       github_app_agent = NULL, github_app_relay_slot = NULL, github_app_install_pending = 0 \
                 WHERE credential_id = ?1 AND record_version = ?6",
                rusqlite::params![
                    credential_id,
                    next_version as i64,
                    key_id_hex,
                    blob,
                    now,
                     current_version
                ],
            )?;
            let mut pins = FlowPinReplacement::default();
            if n > 0 {
                let kept = match self.keep_here_if_reviewed_tx(tx, review, credential_id, &sealed, ctx)? {
                    Ok(kept) => kept,
                    Err(error) => return Ok(Err(error)),
                };
                pins = self.finish_flow_pin_replacement(tx, FlowPinChange {
                    id: credential_id, old_incarnation: &incarnation, new_incarnation: &incarnation,
                    previous: existing_record.as_ref(), next: &sealed, actor: ctx.actor,
                })?;
                self.end_transfers_if_value_changed_tx(
                    tx, credential_id, existing_record.as_ref(), &sealed,
                )?;
                write_token_end_tx(tx, credential_id, &sealed)?;
                write_mcp_resource(tx, credential_id, &sealed)?;
                write_own_client_metadata(tx, credential_id, &sealed)?;
                write_mcp_granted_scopes(tx, credential_id, &sealed)?;
                write_signed_in_at(tx, credential_id, &sealed, ctx.op, now)?;
                if !default_provider_ids.is_empty() && provider_ids_from_conn(tx, credential_id, read_schema_version(tx)?)?.is_empty() {
                    let provider_ctx = AuditCtx::route_admin(AuditOp::SetProviders, ctx.actor);
                    if let Err(error) = self.set_providers_in_tx(tx, credential_id, SetProvidersMode::Set, default_provider_ids, provider_ctx)? {
                        return Ok(Err(error));
                    }
                }
                if let Err(error) = super::login_moves::note_replaced_login_tx(
                    tx, credential_id, existing_record.as_ref(), &sealed, now,
                )? {
                    return Ok(Err(error));
                }
                self.sync_local_finish_tx(tx, sync)?;
                if kept {
                    self.discard_kept_peer_items_tx(tx, credential_id)?;
                }
                self.finish_overwrite_tx(tx, credential_id, companion, payload_hash_hex, ctx)?;
                clear_plan_on_account_change_tx(
                    tx,
                    &audit_key,
                    credential_id,
                    existing_record.as_ref().filter(|_| existing_identity.is_some()),
                    &sealed,
                    ctx,
                )?;
            }
            Ok(Ok((IdentityPolicyOverwriteOutcome::Updated(n), sealed.identity, pins)))
        })?;
        match outcome {
            IdentityPolicyOverwriteOutcome::NotFound => Err(StoreOpError::NotFound),
            IdentityPolicyOverwriteOutcome::GatewayFixedKind => Err(StoreOpError::GatewayFixed {
                rule: crate::gateway::GatewayFixedRule::Kind,
            }),
            IdentityPolicyOverwriteOutcome::AccountMismatch {
                retained_account_id,
                incoming_account_id,
            } => Err(StoreOpError::AccountIdentityMismatch {
                credential_id: credential_id.to_string(),
                retained_account_id,
                incoming_account_id,
            }),
            IdentityPolicyOverwriteOutcome::Updated(0) => Err(StoreOpError::CasMismatch),
            IdentityPolicyOverwriteOutcome::Updated(_) => Ok((identity, pins)),
        }
    }

    fn check_replacement_overwrite_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        previous: Option<&VaultRecord>,
        next: &VaultRecord,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        use super::login_moves::{check_movable, retains_sign_in_id};

        if check_movable(next).is_err() {
            // Even a non-login write can erase the last chance to recover the token
            // of a row that was unreadable at the transition.
            if previous.is_none_or(|record| check_movable(record).is_ok()) {
                self.backfill_replacement_fingerprints_tx(tx, Some(credential_id))?;
            }
            return Ok(Ok(()));
        }
        if previous.is_none_or(|record| check_movable(record).is_ok()) {
            self.require_replacement_capture(tx)?;
        }
        let retained_id = if retains_sign_in_id(previous, next) {
            self.replacement_sign_in_id(tx, credential_id)?
        } else {
            None
        };
        self.check_replacement_credential_write_tx(tx, next, retained_id.as_deref())
    }

    pub fn replace_login_key_reviewed(
        &self,
        id: &str,
        record: &VaultRecord,
        actor: &str,
        items: Option<&[SyncResolveCandidate]>,
        default_provider_ids: &[String],
    ) -> Result<(RecordIdentity, FlowPinReplacement), StoreOpError> {
        validate_deposit_credential_id(id)?;
        refuse_token_key_deposit(id, record.kind)?;
        crate::provider_ids::check_provider_ids(default_provider_ids)?;
        self.overwrite_audited_with_identity(
            id,
            record,
            true,
            AuditCtx::route_admin(AuditOp::Overwrite, actor),
            crate::admin_approval::ApprovalGuard::EXEMPT,
            SyncChangeReview::Person(items),
            default_provider_ids,
            LoginReplacement::default(),
        )
    }

    fn finish_overwrite_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        companion: Option<String>,
        payload_hash_hex: String,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<()> {
        if let Some(companion) = companion {
            tx.execute(
                "DELETE FROM credentials WHERE credential_id = ?1",
                [&companion],
            )?;
            delete_token_end_tx(tx, &companion)?;
        }
        // Reconciliation must not use an intent left over from the previous tokens.
        clear_intent_tx(tx, credential_id)?;
        delete_local_condition_tx(tx, credential_id)?;
        clear_agent_ssh_state_tx(tx, credential_id)?;
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(credential_id.to_string()),
                payload_hash: Some(payload_hash_hex),
                actor: ctx.actor.to_string(),
                alarm: ctx.alarm,
            },
        )?;
        Ok(())
    }

    /// Replace only non-secret account identity, preserving every secret field and the
    /// record's lifecycle state. The envelope must be re-sealed, so `record_version`
    /// advances and lets consumers treat the identity update as fresh record metadata.
    /// This opens the envelope without the normal serving-state gate: identity is safe
    /// to correct on `needs_reauth` or `retired` records unless the sign-in is blocked
    /// by computer replacement. An undecryptable record cannot be labelled because
    /// there is no trustworthy material to preserve.
    pub fn set_identity_audited(
        &self,
        credential_id: &str,
        identity: crate::record::RecordIdentity,
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        let identity = identity.normalized();
        identity.validate().map_err(StoreOpError::Encode)?;
        self.check_vault_transfer_key_writable(credential_id)?;
        let key_id_hex = self.key_id.to_hex();
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        let typed_error = std::cell::RefCell::new(None);
        let outcome = self.fenced_write(|tx| {
            if let Err(error) = super::login_moves::check_not_leaving(tx, credential_id)? {
                *typed_error.borrow_mut() = Some(error);
                return Err(rusqlite::Error::InvalidQuery);
            }
            let existing: Option<(i64, Vec<u8>)> = tx
                .query_row(
                    "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
                    rusqlite::params![credential_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((current_version, envelope)) = existing else {
                return Ok(None);
            };
            let plaintext = match envelope::open(
                &self.key,
                &envelope,
                &RecordBinding {
                    credential_id,
                    record_version: current_version as u64,
                },
            ) {
                Ok(plaintext) => plaintext,
                Err(error) => {
                    *typed_error.borrow_mut() = Some(StoreOpError::Decrypt(error));
                    return Err(rusqlite::Error::InvalidQuery);
                }
            };
            let record = match VaultRecord::decode(&plaintext) {
                Ok(record) => record,
                Err(error) => {
                    *typed_error.borrow_mut() = Some(StoreOpError::Corrupt(error.to_string()));
                    return Err(rusqlite::Error::InvalidQuery);
                }
            };
            let next_version = (current_version as u64).saturating_add(1);
            let mut updated = record.clone().with_identity(identity.clone());
            retain_detected_plan(&mut updated, Some(&record));
            updated.record_version = next_version;
            if super::login_moves::check_movable(&updated).is_ok() {
                let id = self.replacement_sign_in_id(tx, credential_id)?;
                if let Err(error) =
                    self.check_replacement_credential_write_tx(tx, &updated, id.as_deref())?
                {
                    *typed_error.borrow_mut() = Some(error);
                    return Err(rusqlite::Error::InvalidQuery);
                }
            }
            let payload_hash_hex = hex32(&audit::payload_fingerprint(
                &audit_key,
                updated.payload.expose(),
            ));
            let blob = self
                .seal_record(credential_id, &updated)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
            let changed = tx.execute(
                "UPDATE credentials SET record_version = ?2, key_id = ?3, envelope = ?4, \
                     updated_at_ms = ?5 WHERE credential_id = ?1 AND record_version = ?6",
                rusqlite::params![
                    credential_id,
                    next_version as i64,
                    key_id_hex,
                    blob,
                    now,
                    current_version,
                ],
            )?;
            if changed > 0 {
                write_token_end_tx(tx, credential_id, &updated)?;
                clear_plan_on_account_change_tx(
                    tx,
                    &audit_key,
                    credential_id,
                    Some(&record),
                    &updated,
                    ctx,
                )?;
                self.publish_set_account_id_tx(tx, credential_id)?;
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: AuditOp::SetIdentity,
                        credential_id: Some(credential_id.to_string()),
                        payload_hash: Some(payload_hash_hex),
                        actor: ctx.actor.to_string(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            Ok(Some(changed))
        });
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => match typed_error.into_inner() {
                Some(typed) => return Err(typed),
                None => return Err(StoreOpError::from(error)),
            },
        };
        match outcome {
            None => Err(StoreOpError::NotFound),
            Some(0) => Err(StoreOpError::CasMismatch),
            Some(_) => Ok(()),
        }
    }

    /// Overwrite under CAS, auditing as a vault-owned `Overwrite`. Convenience
    /// wrapper for callers/tests that do not specify an audit context.
    pub fn overwrite_cas(
        &self,
        credential_id: &str,
        record: &VaultRecord,
        expected_payload_hash: &[u8; 32],
    ) -> Result<(), StoreOpError> {
        self.overwrite_cas_audited(
            credential_id,
            record,
            expected_payload_hash,
            AuditCtx::vault(AuditOp::Overwrite),
        )
    }

    /// Only the active account machine-key namespace participates in key selection.
    /// The binary primary-key range excludes unrelated credentials and the winning
    /// row's identity and envelope are read in the same transaction.
    pub fn active_account_machine_key(&self) -> Result<AccountMachineKey, StoreOpError> {
        const PREFIX: &str = "signing:ck-account-machine:";
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let id = {
                let mut stmt = tx.prepare(
                    "SELECT credential_id FROM credentials
                     WHERE credential_id >= ?1 AND credential_id < ?2 AND state='active'
                     ORDER BY length(credential_id) DESC, credential_id DESC",
                )?;
                let mut rows = stmt.query([PREFIX, "signing:ck-account-machine;"])?;
                let mut selected = None;
                while let Some(row) = rows.next()? {
                    let id: String = row.get(0)?;
                    if id.strip_prefix(PREFIX).is_some_and(|suffix| {
                        suffix.parse::<u64>().is_ok_and(|n| n > 0 && n.to_string() == suffix)
                    }) {
                        selected = Some(id);
                        break;
                    }
                }
                selected
            };
            let key = id.map(|credential_id| {
                tx.query_row(
                    "SELECT incarnation, record_version, envelope FROM credentials WHERE credential_id=?1",
                    [&credential_id],
                    |row| {
                        let envelope: Vec<u8> = row.get(2)?;
                        Ok(AccountMachineKey {
                            incarnation: row.get(0)?,
                            record_version: super::get_sql_uint(row, 1)?,
                            envelope_digest: sha256_hex_of_bytes(&envelope),
                            credential_id: credential_id.clone(),
                            envelope,
                        })
                    },
                )
            }).transpose()?;
            tx.commit()?;
            Ok(key)
        }).map_err(StoreOpError::from)?.ok_or(StoreOpError::NotFound)
    }

    pub fn open_account_machine_key(
        &self,
        key: &AccountMachineKey,
    ) -> Result<VaultRecord, StoreOpError> {
        self.decode_record_row(
            &key.credential_id,
            (key.record_version as i64, &key.incarnation),
            "active",
            0,
            &key.envelope,
        )
        .map(|(record, _)| record)
    }

    pub(crate) fn signing_public_key(
        &self,
        credential_id: &str,
    ) -> Result<crate::signing::PublicKey, StoreOpError> {
        self.store.with_read(|conn| {
            Ok(Self::signing_public_key_read_only(
                conn,
                &self.key,
                credential_id,
            ))
        })?
    }

    /// Derive a local signing credential's public half without mutating the store.
    /// The offline operator calls this over a read-only connection without a lease.
    pub fn signing_public_key_read_only(
        conn: &rusqlite::Connection,
        key: &MasterKey,
        credential_id: &str,
    ) -> Result<crate::signing::PublicKey, StoreOpError> {
        let (version, state, blob): (i64, String, Vec<u8>) = conn
            .query_row(
                "SELECT record_version, state, envelope FROM credentials WHERE credential_id = ?1",
                [credential_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| match error {
                rusqlite::Error::SqliteFailure(_, Some(ref message))
                    if message == "no such table: credentials" =>
                {
                    StoreOpError::SigningKeyNotFound
                }
                other => StoreOpError::Store(other.to_string()),
            })?
            .ok_or(StoreOpError::SigningKeyNotFound)?;
        if RecordState::from_str(&state) == RecordState::Corrupt {
            return Err(StoreOpError::Quarantined);
        }
        let plaintext = open_credential_read_only(key, credential_id, version, &blob)?;
        // A JSON parse error may include part of the decrypted record.
        let record = VaultRecord::decode(&plaintext)
            .map_err(|_| StoreOpError::Corrupt("invalid credential record".into()))?;
        if record.kind != CredentialKind::SigningKey {
            return Err(StoreOpError::NotSigningKey);
        }
        let corrupt = || StoreOpError::Corrupt("unusable Ed25519 signing key".into());
        let pem = std::str::from_utf8(record.payload.expose()).map_err(|_| corrupt())?;
        crate::signing::public_key_ed25519(pem).map_err(|_| corrupt())
    }

    /// Observe local and remote rows in one snapshot, without refreshing or quarantining.
    pub fn own_record_life(
        &self,
        credential_id: &str,
    ) -> Result<Option<OwnRecordLife>, StoreOpError> {
        let row = self.store.with_read(|conn| {
            conn.query_row(
                "SELECT last_home_state, NULL, NULL FROM remote_records WHERE credential_id = ?1 \
                 UNION ALL \
                 SELECT state, record_version, envelope FROM credentials WHERE credential_id = ?1",
                [credential_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()
        })?;
        let Some((state, version, envelope)) = row else {
            return Ok(None);
        };
        let state = RecordState::from_str(&state);
        Ok(Some(match (version, envelope) {
            (Some(version), Some(envelope)) => {
                self.local_own_record_life(credential_id, state, version, &envelope)
            }
            // Copies have no local envelope. Classify the last authoritative home state.
            (None, None) if state == RecordState::Active => OwnRecordLife::Active,
            (None, None) => OwnRecordLife::Unreadable,
            _ => return Err(StoreOpError::Store("incomplete credential row".into())),
        }))
    }

    fn local_own_record_life(
        &self,
        credential_id: &str,
        state: RecordState,
        version: i64,
        envelope: &[u8],
    ) -> OwnRecordLife {
        // The sealed kind, not the label, decides whether the vault ever serves the value.
        let Ok(plaintext) = open_credential_read_only(&self.key, credential_id, version, envelope)
            .map(crate::secret::Secret::new)
        else {
            return OwnRecordLife::Unreadable;
        };
        let Ok(record) = VaultRecord::decode(plaintext.expose()) else {
            return OwnRecordLife::Unreadable;
        };
        if !record.kind.payload_gettable() {
            return OwnRecordLife::NotGettable;
        }
        if record.payload.expose().is_empty() {
            return OwnRecordLife::Unreadable;
        }
        match state {
            RecordState::Corrupt | RecordState::NeedsReauth => OwnRecordLife::Unreadable,
            RecordState::Retired => OwnRecordLife::Retired,
            RecordState::Active => OwnRecordLife::Active,
        }
    }

    /// Read and decrypt a record. Fails closed: a quarantined (`corrupt`) row is
    /// [`StoreOpError::Quarantined`]; `needs_reauth` and `retired` rows are both
    /// [`StoreOpError::NeedsReauth`] so consumers need no new recovery branch; a row
    /// that fails to decrypt or parse is
    /// QUARANTINED (its state flipped to `corrupt`) and returned as a typed error.
    /// Never panics, never returns plaintext on failure.
    pub fn get(&self, credential_id: &str) -> Result<VaultRecord, StoreOpError> {
        self.get_with_stale_pending(credential_id)
            .map(|(record, _)| record)
    }

    /// Read a record with the local stale marker that was observed beside its state.
    ///
    /// This stays crate-private because `stale_pending` is a refresh instruction for
    /// the engine, not credential metadata for callers to interpret.
    pub(crate) fn get_with_stale_pending(
        &self,
        credential_id: &str,
    ) -> Result<(VaultRecord, StaleMark), StoreOpError> {
        let read = self.read_snapshot(credential_id, None, None, None)?;
        Ok((read.record, read.mark))
    }

    /// Read only the row lifetime admitted earlier. A removed-and-recreated id is
    /// indistinguishable from an unknown id, even if its version number is reused.
    pub fn get_snapshot(
        &self,
        credential_id: &str,
        incarnation: &str,
    ) -> Result<StoredRead, StoreOpError> {
        self.read_snapshot(credential_id, Some(incarnation), None, None)
            .map(CredentialSnapshot::with_digest)
    }

    pub(crate) fn get_pinned_snapshot(
        &self,
        credential_id: &str,
        pin: &SettingsReadPin,
    ) -> Result<StoredRead, StoreOpError> {
        self.read_snapshot(
            credential_id,
            Some(&pin.incarnation),
            Some(pin.record_version),
            None,
        )
        .map(CredentialSnapshot::with_digest)
    }

    /// The same read as [`Self::get_with_stale_pending`], plus the SHA-256 of the exact
    /// encrypted bytes it decrypted.
    ///
    /// The digest is taken from the blob this read already holds, so it describes the
    /// same row the record came from; nothing is read twice and nothing is recomputed
    /// from the decrypted record. A caller that must recognise "these stored bytes"
    /// across a delete and re-create (which restarts `record_version` at 1) can compare
    /// it, and one that records it as evidence names bytes rather than a number another
    /// write could reuse.
    pub(crate) fn get_with_stale_pending_and_digest(
        &self,
        credential_id: &str,
    ) -> Result<StoredRead, StoreOpError> {
        self.read_snapshot(credential_id, None, None, None)
            .map(CredentialSnapshot::with_digest)
    }

    pub(crate) fn get_for_reconciliation(
        &self,
        intent: &RefreshIntent,
    ) -> Result<(VaultRecord, String, String), StoreOpError> {
        self.read_snapshot(
            &intent.credential_id,
            None,
            None,
            Some(intent.record_version),
        )
        .map(|read| (read.record, read.incarnation, read.sign_in_id))
    }

    fn read_snapshot(
        &self,
        credential_id: &str,
        expected_incarnation: Option<&str>,
        expected_version: Option<u64>,
        retained_intent_version: Option<u64>,
    ) -> Result<CredentialSnapshot, StoreOpError> {
        let pending_at_start = self.replacement_pending();
        let (row, replacement_read_error) = self
            .store
            .with_read(|c| {
                let schema = read_schema_version(c)?;
                let pending = github_app_store::install_pending_column(schema);
                let leaving = super::login_moves::leaving_column(schema);
                let sign_in_id = if schema >= LOGIN_MOVES_SCHEMA_VERSION {
                    super::login_moves::SIGN_IN_ID
                } else {
                    "incarnation"
                };
                // Reconciliation checks the durable hold only after checking the intent's
                // token hash. It must still be able to open the record if that check fails.
                let replacement_blocked = if retained_intent_version.is_some() || pending_at_start {
                    "0".into()
                } else {
                    super::replacement::blocked_column(schema)
                };
                let read = |replacement_blocked: &str| c.query_row(
                    &format!("SELECT record_version, state, stale_pending, envelope, updated_at_ms, incarnation, \
                            EXISTS(SELECT 1 FROM refresh_intent WHERE credential_id = ?1), {leaving}, \
                            {replacement_blocked}, {sign_in_id} \
                     FROM credentials WHERE credential_id = ?1 AND {pending} = 0"),
                    rusqlite::params![credential_id],
                    |r| {
                        let version: i64 = r.get(0)?;
                        let state: String = r.get(1)?;
                        let stale_pending: i64 = r.get(2)?;
                        let blob: Vec<u8> = r.get(3)?;
                        let updated_at_ms: i64 = r.get(4)?;
                        let incarnation: String = r.get(5)?;
                        Ok((
                            version,
                            state,
                            stale_pending,
                            blob,
                            updated_at_ms,
                            incarnation,
                            r.get::<_, String>(9)?,
                            (r.get::<_, bool>(6)?, r.get::<_, bool>(7)?, r.get::<_, bool>(8)?),
                        ))
                    },
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                });
                match read(&replacement_blocked) {
                    Err(error) if retained_intent_version.is_none() && !pending_at_start && schema >= REPLACEMENT_SCHEMA_VERSION => {
                        // Recover the row without the replacement projection only on error.
                        // The opened record can distinguish an unaffected key or App from a login.
                        read("0").map(|row| (row, Some(error)))
                    }
                    result => result.map(|row| (row, None)),
                }
            })
            .map_err(StoreOpError::from)?;

        let (
            version,
            state,
            stale_pending,
            blob,
            updated_at_ms,
            incarnation,
            sign_in_id,
            (has_refresh_intent, leaving, replacement_blocked),
        ) = row.ok_or(StoreOpError::NotFound)?;
        if expected_incarnation.is_some_and(|expected| expected != incarnation)
            || expected_version.is_some_and(|expected| expected != version as u64)
        {
            return Err(StoreOpError::NotFound);
        }
        let decode_state = if state == RecordState::NeedsReauth.as_str()
            && has_refresh_intent
            && retained_intent_version == Some(version as u64)
        {
            // Only startup reconciliation may inspect a needs_reauth record with
            // its intent still open; this does not change the serving state.
            RecordState::Active.as_str()
        } else {
            &state
        };
        let (record, pending) = self.decode_record_row(
            credential_id,
            (version, &incarnation),
            decode_state,
            stale_pending,
            &blob,
        )?;
        if super::login_moves::check_movable(&record).is_ok() {
            if replacement_blocked
                || (retained_intent_version.is_none()
                    && (pending_at_start || self.replacement_pending()))
                || (replacement_read_error.is_some() && has_refresh_intent)
            {
                return Err(StoreOpError::NeedsReauth);
            }
            if let Some(error) = replacement_read_error {
                return Err(StoreError::Backend(error.to_string()).into());
            }
        }
        Ok(CredentialSnapshot {
            record,
            incarnation,
            sign_in_id,
            mark: StaleMark {
                pending,
                record_written_at_ms: updated_at_ms,
            },
            has_refresh_intent,
            leaving,
            envelope: blob,
        })
    }

    pub(super) fn decode_record_row(
        &self,
        credential_id: &str,
        identity: (i64, &str),
        state: &str,
        stale_pending: i64,
        blob: &[u8],
    ) -> Result<(VaultRecord, bool), StoreOpError> {
        let (version, incarnation) = identity;
        match RecordState::from_str(state) {
            RecordState::Corrupt => return Err(StoreOpError::Quarantined),
            RecordState::NeedsReauth | RecordState::Retired => {
                return Err(StoreOpError::NeedsReauth)
            }
            RecordState::Active => {}
        }

        let binding = RecordBinding {
            credential_id,
            record_version: version as u64,
        };
        let plaintext = match open_credential_envelope(&self.key, blob, &binding) {
            Ok(pt) => pt,
            Err(e) => {
                // Per-record quarantine: a single undecryptable row is isolated so
                // the rest of the vault keeps serving. Best-effort state flip — a
                // failure to mark must not itself panic the read path.
                if matches!(
                    self.quarantine_in_incarnation(credential_id, version as u64, incarnation),
                    Err(StoreOpError::NotFound)
                ) {
                    return Err(StoreOpError::NotFound);
                }
                return Err(StoreOpError::Decrypt(e));
            }
        };
        match VaultRecord::decode(&plaintext) {
            Ok(record) => Ok((record, stale_pending != 0)),
            Err(e) => {
                if matches!(
                    self.quarantine_in_incarnation(credential_id, version as u64, incarnation),
                    Err(StoreOpError::NotFound)
                ) {
                    return Err(StoreOpError::NotFound);
                }
                Err(StoreOpError::Corrupt(e.to_string()))
            }
        }
    }

    /// Mark a record `needs_reauth` (authoritative revoke / reported auth failure)
    /// and clear any dangling refresh intent for it, with an explicit audit context —
    /// the state flip, the intent clear, and the audit entry all commit atomically.
    /// A no-op (Ok) if the id is absent.
    ///
    /// Clears the intent because an authoritative revoke supersedes any in-flight
    /// refresh: leaving a stale intent would let boot reconciliation reason about a
    /// credential the operator has already invalidated.
    pub fn invalidate_audited(
        &self,
        credential_id: &str,
        ctx: AuditCtx<'_>,
    ) -> Result<(), StoreOpError> {
        self.set_state(credential_id, RecordState::NeedsReauth, true, Some(ctx))
    }

    /// Version-gated invalidate for a consumer-reported auth failure: mark the
    /// credential `needs_reauth` (and clear any dangling intent) ONLY if its current
    /// `record_version` still equals `expected_version` — the version the consumer was
    /// actually served. Returns `true` if it invalidated, `false` (a silent, successful
    /// no-op) if the version has since moved on.
    ///
    /// This closes a false-invalidation race: a consumer reports a 401 for the token it
    /// held at version N, but the vault has meanwhile refreshed to N+1 (a fresh, working
    /// token); the stale report does not invalidate the healthy N+1 credential.
    /// If the report commits first, the credential stays `needs_reauth` and the
    /// in-flight refresh result is discarded with `CasMismatch`. If the refresh
    /// commits first, the changed version makes the report a no-op.
    ///
    /// A no-op (Ok(false)) if the id is absent.
    pub fn invalidate_if_version_audited(
        &self,
        credential_id: &str,
        expected_version: u64,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.invalidate_if_version_reported(credential_id, expected_version, ctx, None)
    }

    /// As [`Self::invalidate_if_version_audited`], additionally recording WHY.
    ///
    /// `observation` describes what the caller saw, and is written to `auth_events`
    /// in the same transaction WHETHER OR NOT the version matched. That is the point:
    /// a report naming a superseded version is deliberately a no-op on the credential,
    /// and previously left nothing behind, so the case where a consumer is acting on
    /// stale state -- the one worth investigating -- was the one with no record. The
    /// row's `applied` column distinguishes the two outcomes.
    pub fn invalidate_if_version_reported(
        &self,
        credential_id: &str,
        expected_version: u64,
        ctx: AuditCtx<'_>,
        observation: Option<AuthObservation<'_>>,
    ) -> Result<bool, StoreOpError> {
        let incarnation = self.credential_incarnation(credential_id)?;
        self.invalidate_in_incarnation(
            credential_id,
            expected_version,
            &incarnation,
            ctx,
            observation,
        )
    }

    /// Apply feedback only to the row lifetime that admitted the request.
    pub fn invalidate_in_incarnation(
        &self,
        credential_id: &str,
        expected_version: u64,
        incarnation: &str,
        ctx: AuditCtx<'_>,
        observation: Option<AuthObservation<'_>>,
    ) -> Result<bool, StoreOpError> {
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        let changed = self.fenced_write_unless_transfer_key_protected(credential_id, |tx| {
            if !credential_incarnation_matches(tx, credential_id, incarnation)? {
                return Ok(Ok(None));
            }
            if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
                if let Some(obs) = observation {
                    record_frozen_app_report(tx, credential_id, expected_version, obs, &error)?;
                }
                return Ok(Err(error));
            }
            // `state = active` makes this a STATE TRANSITION rather than a
            // repeatable write, and that is what bounds the audit chain here.
            //
            // The version guard alone does not: invalidating does not bump
            // record_version, so a consumer reporting the same version twice
            // matched twice, and every match appends to a chain that is
            // append-only by design and must never be trimmed. Measured before
            // this guard existed: eight identical reports produced eight
            // `report_auth_failure` entries, seven of which changed nothing --
            // the credential was already `needs_reauth` after the first.
            //
            // With the clause, a repeat matches zero rows and audits nothing,
            // while the FIRST report still audits exactly as before. The
            // diagnostic record of the repeats is not lost: `auth_events` records
            // every report either way, which is what that table is for, and it is
            // bounded per credential where the chain cannot be.
            let changed =
                mark_active_needs_reauth_tx(tx, credential_id, expected_version as i64, now)?;
            if let Some(obs) = observation {
                append_auth_event_tx(tx, credential_id, &obs, Some(expected_version), changed)?;
            }
            if changed {
                // Same version still current: this is an authoritative revoke, so clear
                // any dangling intent and audit it, exactly like invalidate_audited.
                finish_invalidation_tx(tx, credential_id, &audit_key, ctx)?;
            }
            Ok(Ok(Some(changed)))
        })??;
        let changed = changed.ok_or(StoreOpError::NotFound)?;
        if changed {
            self.prune_token_key_runtime(credential_id);
        }
        Ok(changed)
    }

    /// Mark only the current token stale after a consumer reports it refused.
    ///
    /// The version fence protects a token freshly replaced by a concurrent refresh:
    /// a report for version N cannot set the local marker on version N+1. The marker
    /// deliberately stays outside the envelope and does not advance `record_version`,
    /// because it is a local refresh instruction rather than a changed provider fact.
    pub fn mark_stale_if_version_reported(
        &self,
        credential_id: &str,
        expected_version: u64,
        ctx: AuditCtx<'_>,
        observation: AuthObservation<'_>,
    ) -> Result<bool, StoreOpError> {
        let incarnation = self.credential_incarnation(credential_id)?;
        self.mark_stale_in_incarnation(
            credential_id,
            expected_version,
            &incarnation,
            ctx,
            observation,
        )
    }

    /// Mark stale only within the row lifetime that admitted the request.
    pub fn mark_stale_in_incarnation(
        &self,
        credential_id: &str,
        expected_version: u64,
        incarnation: &str,
        ctx: AuditCtx<'_>,
        observation: AuthObservation<'_>,
    ) -> Result<bool, StoreOpError> {
        let audit_key = self.audit_key.clone();
        let changed = self.fenced_write_unless_transfer_key_protected(credential_id, |tx| {
            if !credential_incarnation_matches(tx, credential_id, incarnation)? {
                return Ok(Ok(None));
            }
            if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
                record_frozen_app_report(tx, credential_id, expected_version, observation, &error)?;
                return Ok(Err(error));
            }
            // A repeated report for the same version has already instructed the
            // next read to refresh. Treat it as no new state transition so the
            // append-only audit chain remains bounded; auth_events still records it.
            let n = tx.execute(
                "UPDATE credentials SET stale_pending = 1 \
                     WHERE credential_id = ?1 AND record_version = ?2 AND stale_pending = 0",
                rusqlite::params![credential_id, expected_version as i64],
            )?;
            append_auth_event_tx(
                tx,
                credential_id,
                &observation,
                Some(expected_version),
                n > 0,
            )?;
            if n > 0 {
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: ctx.op,
                        credential_id: Some(credential_id.to_string()),
                        payload_hash: None,
                        actor: ctx.actor.to_string(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            Ok(Ok(Some(n)))
        })??;
        Ok(changed.ok_or(StoreOpError::NotFound)? > 0)
    }

    /// Invalidate, auditing as a vault-owned `Invalidate`. Convenience wrapper for
    /// callers/tests that do not specify an audit context.
    pub fn invalidate(&self, credential_id: &str) -> Result<(), StoreOpError> {
        self.invalidate_audited(credential_id, AuditCtx::vault(AuditOp::Invalidate))
    }

    /// Retire a credential only from the operator's logout path: mark an `active` or
    /// `needs_reauth` record `retired`, clear any dangling refresh intent, and revoke
    /// every live handle in one fenced transaction.
    ///
    /// A retirement is an operator acknowledgement, not a discovery of bad material.
    /// `Corrupt` is therefore deliberately excluded: clearing its health contribution
    /// would hide a vault-observed integrity failure. `Retired` is likewise a no-op so
    /// repeated logout requests do not grow the untrimmable audit chain.
    pub fn retire_and_revoke_all_audited(
        &self,
        credential_id: &str,
        ctx: AuditCtx<'_>,
    ) -> Result<InvalidateOutcome, StoreOpError> {
        self.retire_and_revoke_all_fenced(credential_id, ctx, IncarnationFence::NONE)
    }

    /// [`Self::retire_and_revoke_all_audited`], refusing inside the transaction when
    /// `fence` names an incarnation this vault no longer holds for the id.
    pub fn retire_and_revoke_all_fenced(
        &self,
        credential_id: &str,
        ctx: AuditCtx<'_>,
        fence: IncarnationFence<'_>,
    ) -> Result<InvalidateOutcome, StoreOpError> {
        check_github_app_companion_id(credential_id)?;
        self.check_vault_transfer_key_writable(credential_id)?;
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        let outcome = self.fenced_write_or_refuse(|tx| {
            if let Err(error) = fence.check(tx, credential_id)? {
                return Ok(Err(error));
            }
            if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
                return Ok(Err(error));
            }
            if let Err(error) = super::login_moves::check_not_leaving(tx, credential_id)? {
                return Ok(Err(error));
            }
            if super::gh_manifests::policy_root_mutation_protected(tx, credential_id)? {
                return Ok(Err(StoreOpError::PolicyRootProtected));
            }
            let state_changed = tx.execute(
                "UPDATE credentials SET state = ?2, updated_at_ms = ?3 \
                 WHERE credential_id = ?1 AND state IN (?4, ?5)",
                rusqlite::params![
                    credential_id,
                    RecordState::Retired.as_str(),
                    now,
                    RecordState::Active.as_str(),
                    RecordState::NeedsReauth.as_str(),
                ],
            )? > 0;
            let intent_cleared = clear_intent_tx(tx, credential_id)? > 0;
            let revoked = tx.execute(
                "UPDATE handles SET revoked = 1 \
                 WHERE credential_id = ?1 AND revoked = 0",
                rusqlite::params![credential_id],
            )?;
            if state_changed || intent_cleared {
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: ctx.op,
                        credential_id: Some(credential_id.to_string()),
                        payload_hash: None,
                        actor: ctx.actor.to_string(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            if revoked > 0 {
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: AuditOp::RevokeHandle,
                        credential_id: Some(credential_id.to_string()),
                        payload_hash: None,
                        actor: ctx.actor.to_string(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            Ok(Ok(InvalidateOutcome {
                state_changed,
                intent_cleared,
                handles_revoked: revoked,
            }))
        })?;
        if outcome.state_changed {
            self.prune_token_key_runtime(credential_id);
        }
        Ok(outcome)
    }

    /// The COMPOUND authoritative invalidate: mark `needs_reauth`, clear any
    /// dangling refresh intent, AND revoke every live handle for the credential —
    /// all in ONE fenced transaction, with both audit entries (`Invalidate` and,
    /// when any handles were live, `RevokeHandle`) inside it.
    ///
    /// This exists because invalidate-then-revoke as two calls is crash-partial: a
    /// crash between them leaves a dead credential still resolvable by handle. The
    /// offline CLI performs the same pair; the online admin surface additionally
    /// must not let a relay reorder or split the two halves, so the compound op is
    /// the only online shape.
    ///
    /// REPORTS WHAT IT ACTUALLY CHANGED, and the state flip is guarded so a repeat
    /// is a true no-op. Without the guard this always "succeeded": running it on an
    /// already-invalidated credential rewrote the same state, revoked nothing, and
    /// appended an `Invalidate` audit entry recording that nothing happened. An
    /// operator seeing an unchanged listing after a success message reasonably
    /// concludes the command is broken — observed live, three consecutive invalidations
    /// against one already-dead credential, three identical successes.
    ///
    /// Suppressing the no-op audit entry matters on its own: the chain is
    /// tamper-evident and therefore UNTRIMMABLE, so an operator (or a script)
    /// repeating an invalidation would grow it without bound with entries that record
    /// no mutation. The same guard was added to the consumer-driven path for the same
    /// reason; this is the operator-driven half of it.
    pub fn invalidate_and_revoke_all_audited(
        &self,
        credential_id: &str,
        ctx: AuditCtx<'_>,
    ) -> Result<InvalidateOutcome, StoreOpError> {
        check_github_app_companion_id(credential_id)?;
        self.check_vault_transfer_key_writable(credential_id)?;
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        let outcome = self.fenced_write_or_refuse(|tx| {
            if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
                return Ok(Err(error));
            }
            if let Err(error) = super::login_moves::check_not_leaving(tx, credential_id)? {
                return Ok(Err(error));
            }
            if super::gh_manifests::policy_root_mutation_protected(tx, credential_id)? {
                return Ok(Err(StoreOpError::PolicyRootProtected));
            }
            // Excluding needs_reauth and corrupt makes this a transition rather than a write: the
            // rows-changed count is then the answer to "did this do anything",
            // which is what both the audit decision and the operator message need.
            let state_changed = tx.execute(
                "UPDATE credentials SET state = ?2, updated_at_ms = ?3 \
                 WHERE credential_id = ?1 AND state NOT IN (?2, 'corrupt')",
                rusqlite::params![credential_id, RecordState::NeedsReauth.as_str(), now],
            )? > 0;
            let intent_cleared = clear_intent_tx(tx, credential_id)? > 0;
            let revoked = tx.execute(
                "UPDATE handles SET revoked = 1 \
                 WHERE credential_id = ?1 AND revoked = 0",
                rusqlite::params![credential_id],
            )?;
            // Audit the mutation, not the request. An invalidation that finds the
            // credential already dead with no live handles mutated nothing, and an audit
            // entry claiming otherwise is a false record in a chain whose
            // whole value is that its entries are true.
            if state_changed || intent_cleared {
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: ctx.op,
                        credential_id: Some(credential_id.to_string()),
                        payload_hash: None,
                        actor: ctx.actor.to_string(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            if revoked > 0 {
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: AuditOp::RevokeHandle,
                        credential_id: Some(credential_id.to_string()),
                        payload_hash: None,
                        actor: ctx.actor.to_string(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            Ok(Ok(InvalidateOutcome {
                state_changed,
                intent_cleared,
                handles_revoked: revoked,
            }))
        })?;
        if outcome.state_changed {
            self.prune_token_key_runtime(credential_id);
        }
        Ok(outcome)
    }

    /// Check whether removal can proceed before asking the operator to confirm.
    /// This reads only existence and protection state, and does not replace the
    /// checks in `remove_audited` after the operator answers.
    pub fn preflight_remove(&self, credential_id: &str) -> Result<(), StoreOpError> {
        check_relay_own_mutation(credential_id)?;
        check_github_app_companion_id(credential_id)?;
        self.check_vault_transfer_key_writable(credential_id)?;
        self.store
            .with_read(|conn| {
                if super::gh_manifests::policy_root_mutation_protected(conn, credential_id)? {
                    return Ok(Err(StoreOpError::PolicyRootProtected));
                }
                if conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1)",
                    [credential_id],
                    |row| row.get::<_, bool>(0),
                )? {
                    Ok(Ok(()))
                } else {
                    Ok(Err(StoreOpError::NotFound))
                }
            })
            .map_err(StoreOpError::from)?
    }

    /// PERMANENTLY remove a credential: delete the row, its refresh intent, and its
    /// handle rows, appending a `Remove` audit entry — all in ONE fenced transaction.
    /// The audit chain keeps the credential's full history (append-only; removal is
    /// itself an entry), so this deletes serving state, never forensics. For retiring
    /// an account or cleaning up a mistaken id; a temporary stop is `logout`
    /// (retire + revoke, reversible). Returns [`StoreOpError::NotFound`] when the
    /// id has no row, so a typo'd remove is loud instead of a silent no-op.
    /// Returns how many live handles were removed, because a consumer holding one
    /// cannot be told by the vault. Handles are bearer capabilities: nothing records
    /// WHO holds one, so removal cannot notify anybody, and a consumer's next fetch
    /// gets `not_found` with no explanation of why. Reporting the count gives the
    /// operator the one fact that says "go check your consumers" at the moment they
    /// can still act on it -- observed live, a removed credential left a stale entry
    /// in a consumer's handle file and blinded its sibling accounts until noticed.
    /// THERE IS NO UN-REMOVE, AND UNLIKE `reactivate` THAT IS IMPOSSIBLE RATHER THAN
    /// DECLINED. The distinction matters to a reader deciding whether to add one.
    ///
    /// `reactivate` exists because `needs_reauth` and `retired` only change a VERDICT
    /// while the sealed material stays on disk, so the verdict can be contradicted. This DELETEs the
    /// credentials row, and the sealed envelope is the only copy of the secret the vault
    /// ever had -- for a `github_app` key, the only copy anywhere, since the PEM is
    /// shredded after deposit by custody rule. After this commits there is nothing left
    /// to restore: the audit chain retains the HISTORY of the credential, never its bytes.
    ///
    /// So the repair for a mistaken `remove` is a fresh deposit of fresh material, which
    /// for a platform-issued key means an operator ceremony. That is the cost of the verb
    /// and it is why `logout` or `invalidate` is the reversible sibling an operator
    /// should reach for first -- stated here because now that ONE inverse exists in this file,
    /// an absent one stops looking deliberate.
    pub fn remove_audited(
        &self,
        credential_id: &str,
        ctx: AuditCtx<'_>,
    ) -> Result<usize, StoreOpError> {
        self.remove_audited_with_review(
            credential_id,
            ctx,
            SyncChangeReview::Internal,
            IncarnationFence::NONE,
        )
    }

    pub(crate) fn remove_audited_with_review(
        &self,
        credential_id: &str,
        ctx: AuditCtx<'_>,
        review: SyncChangeReview<'_>,
        fence: IncarnationFence<'_>,
    ) -> Result<usize, StoreOpError> {
        check_relay_own_mutation(credential_id)?;
        check_github_app_companion_id(credential_id)?;
        self.check_vault_transfer_key_writable(credential_id)?;
        let handles = self.fenced_write_or_refuse(|tx| {
            self.remove_audited_tx(tx, credential_id, ctx, review, fence)
        })?;
        let handles = handles.ok_or(StoreOpError::NotFound)?;
        self.prune_token_key_runtime(credential_id);
        Ok(handles)
    }

    fn remove_audited_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        ctx: AuditCtx<'_>,
        review: SyncChangeReview<'_>,
        fence: IncarnationFence<'_>,
    ) -> rusqlite::Result<Result<Option<usize>, StoreOpError>> {
        if let Err(error) = fence.check(tx, credential_id)? {
            return Ok(Err(error));
        }
        if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
            return Ok(Err(error));
        }
        if let Err(error) = super::login_moves::check_not_leaving(tx, credential_id)? {
            return Ok(Err(error));
        }
        if super::gh_manifests::policy_root_mutation_protected(tx, credential_id)? {
            return Ok(Err(StoreOpError::PolicyRootProtected));
        }
        if let Err(error) = review.prepare(self, tx, SyncName::Credential(credential_id))? {
            return Ok(Err(error));
        }
        let sync = self.sync_local_before_tx(tx, SyncName::Credential(credential_id))?;
        let Some(handles) = remove_credential_rows_tx(self, tx, credential_id)? else {
            return Ok(Ok(None));
        };
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: Some(credential_id.to_string()),
                payload_hash: None,
                actor: ctx.actor.to_string(),
                alarm: ctx.alarm,
            },
        )?;
        self.sync_local_finish_tx(tx, sync)?;
        Ok(Ok(Some(handles)))
    }

    /// Only the daemon's process-local creation receipt can admit this write.
    pub fn take_back_field_key(
        &self,
        id: &str,
        incarnation: &str,
        actor: &str,
        eligible: impl FnOnce() -> bool,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            self.take_back_field_key_tx(tx, id, incarnation, actor, eligible)
        })
    }

    pub(super) fn take_back_field_key_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        incarnation: &str,
        actor: &str,
        eligible: impl FnOnce() -> bool,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        if crate::catalog::field_key_provider_for_credential(id).is_none() || !eligible() {
            return Ok(Err(StoreOpError::NotFound));
        }
        if let Err(error) = self.prepare_key_take_back_sync_change_tx(tx, id)? {
            return Ok(Err(error));
        }
        self.remove_audited_tx(
            tx,
            id,
            AuditCtx::route_admin(AuditOp::Remove, actor),
            SyncChangeReview::Internal,
            IncarnationFence::expect(incarnation),
        )
        .map(|result| result.and_then(|handles| handles.map(|_| ()).ok_or(StoreOpError::NotFound)))
    }
}

enum TokenKeyFields {
    NotATokenKey,
    Open,
    Unreadable,
}

/// Open and parse a token key's stored fields. The id prefix alone doesn't decide the
/// kind: an old record of another kind can sit under a reserved id.
fn token_key_fields(
    key: &MasterKey,
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
) -> rusqlite::Result<TokenKeyFields> {
    if !credential_id.starts_with("tokenkey:") {
        return Ok(TokenKeyFields::NotATokenKey);
    }
    let row: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
            [credential_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((version, envelope)) = row else {
        return Ok(TokenKeyFields::NotATokenKey);
    };
    let Ok(plaintext) = open_credential_read_only(key, credential_id, version, &envelope) else {
        return Ok(TokenKeyFields::Unreadable);
    };
    let Ok(record) = VaultRecord::decode(&plaintext) else {
        return Ok(TokenKeyFields::Unreadable);
    };
    if record.kind != CredentialKind::TokenKey {
        return Ok(TokenKeyFields::NotATokenKey);
    }
    let fields = serde_json::from_slice::<std::collections::BTreeMap<String, String>>(
        record.payload.expose(),
    );
    let Ok(mut fields) = fields else {
        return Ok(TokenKeyFields::Unreadable);
    };
    for field in fields.values_mut() {
        zeroize::Zeroize::zeroize(field);
    }
    Ok(TokenKeyFields::Open)
}

pub(super) fn record_frozen_app_report<'a>(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    version: u64,
    mut observation: AuthObservation<'a>,
    error: &'a StoreOpError,
) -> rusqlite::Result<()> {
    if let StoreOpError::Encode(message) = error {
        observation.detail = Some(message);
        append_auth_event_tx(tx, id, &observation, Some(version), false)?;
    }
    Ok(())
}

/// Delete serving state, and end this computer's fleet permissions and open transfers of the
/// key, without appending an audit entry for the deletion or creating a local sync item. Callers enforce admission and write
/// their own audit entry in the same transaction.
pub(super) fn remove_credential_rows_tx(
    store: &EncryptedStore,
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
) -> rusqlite::Result<Option<usize>> {
    let existing: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
            [credential_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((version, envelope)) = existing {
        let record = open_credential_read_only(&store.key, credential_id, version, &envelope)
            .ok()
            .and_then(|bytes| VaultRecord::decode(&bytes).ok());
        if record
            .as_ref()
            .is_none_or(|record| super::login_moves::check_movable(record).is_ok())
        {
            store.backfill_replacement_fingerprints_tx(tx, Some(credential_id))?;
        }
    }
    // Count before deleting the parent: foreign-key cascades may remove the rows.
    let categories: usize = tx.query_row(
        "SELECT COUNT(*) FROM credential_categories WHERE credential_id = ?1",
        [credential_id],
        |row| super::get_sql_uint(row, 0),
    )?;
    let companion = managed_github_app_companion(tx, credential_id)?;
    clear_agent_ssh_state_tx(tx, credential_id)?;
    let n = tx.execute(
        "DELETE FROM credentials WHERE credential_id = ?1",
        rusqlite::params![credential_id],
    )?;
    if n == 0 {
        return Ok(None);
    }
    super::shared_copies::forget_lost_login_tx(tx, credential_id)?;
    super::fleet_records::secrets::invalidate_credential_pin(tx, credential_id)?;
    store.end_transfers_of_changed_credential_tx(tx, credential_id)?;
    // Not every caller knows this computer's machine id, so the revoke queue adds it before
    // it hands the record over.
    crate::fleet_record_guard::remove_deleted_credential_grants(
        &super::fleet_records::FleetRecordTransaction::for_read(tx, store),
        credential_id,
        None,
        u64::try_from(now_ms()).unwrap_or_default(),
    )?;
    if sync::sync_schema_present(tx)? {
        tx.execute(
            "DELETE FROM sync_credential_labels WHERE credential_id = ?1",
            [credential_id],
        )?;
    }
    if let Some(companion) = companion {
        tx.execute(
            "DELETE FROM credentials WHERE credential_id = ?1",
            [&companion],
        )?;
        delete_token_end_tx(tx, &companion)?;
    }
    clear_intent_tx(tx, credential_id)?;
    // Handle rows are deleted outright (not just revoked): the credential
    // is gone, so retaining hash rows would only grow an unusable table.
    // The mint/revoke history stays in the audit chain.
    let handles = tx.query_row(
        "SELECT COUNT(*) FROM handles WHERE credential_id = ?1 AND revoked = 0",
        [credential_id],
        |row| super::get_sql_uint(row, 0),
    )?;
    tx.execute(
        "DELETE FROM handles WHERE credential_id = ?1",
        rusqlite::params![credential_id],
    )?;
    // Do not depend on connection-level foreign-key enforcement: category
    // rows must not survive an id that can later be deposited again.
    tx.execute(
        "DELETE FROM credential_categories WHERE credential_id = ?1",
        rusqlite::params![credential_id],
    )?;
    for _ in 0..categories {
        bump_grants_generation_tx(tx)?;
    }
    if read_schema_version(tx)? >= 16 {
        tx.execute(
            "DELETE FROM credential_plan_tiers WHERE credential_id = ?1",
            [credential_id],
        )?;
    }
    // The same holds for provider ids: a later deposit of this id must
    // start with none. Removal writes no `set_providers` entry; its own
    // audit row below records the whole credential going.
    if read_schema_version(tx)? >= PROVIDER_ID_SCHEMA_VERSION {
        tx.execute(
            "DELETE FROM credential_provider_ids WHERE credential_id = ?1",
            rusqlite::params![credential_id],
        )?;
    }
    // Explicit cleanup also covers connections with foreign keys disabled.
    delete_token_end_tx(tx, credential_id)?;
    if read_schema_version(tx)? >= GATEWAY_SETTINGS_SCHEMA_VERSION {
        tx.execute(
            "DELETE FROM credential_gateway_settings WHERE credential_id = ?1",
            [credential_id],
        )?;
    }
    delete_local_condition_tx(tx, credential_id)?;
    // Diagnostic events go WITH the credential, and this is the one
    // place they can go.
    //
    // `auth_events` is capped per credential, but the trim runs on
    // insert -- and a removed credential never gets another insert, so
    // without this its rows would be the one thing in the store nothing
    // can ever reclaim. Small per removal and driven by an operator
    // rather than by traffic, so this is tidiness rather than a bound,
    // but it is also the difference between `ck auth events` showing a
    // live vault and showing a graveyard.
    //
    // Nothing forensic is lost: the chain holds this credential's whole
    // history including the removal itself, and it is the chain that is
    // evidence -- these rows are explanation, and there is nothing left
    // to explain once the credential is gone. A removal ordered BECAUSE
    // a credential was failing is the case to think about, and there the
    // events were read before the removal, not after.
    tx.execute(
        "DELETE FROM auth_events WHERE credential_id = ?1",
        rusqlite::params![credential_id],
    )?;
    // The record of which materials were issued to members goes with the
    // material. A later credential under this id restarts at version 1, and
    // its first issue to a member must be audited, not matched against the
    // removed record's rows. The `remote_issue` audit rows themselves stay
    // in the chain. Migration 23 added the table.
    if read_schema_version(tx)? >= 23 {
        tx.execute(
            "DELETE FROM remote_issue_seen WHERE credential_id = ?1",
            rusqlite::params![credential_id],
        )?;
    }
    Ok(Some(handles))
}

impl EncryptedStore {
    /// Quarantine a record (`corrupt`). Used by the read path on a decrypt/parse
    /// failure; idempotent. Does NOT clear a refresh intent or audit — quarantine is
    /// an internal integrity flip, not a recorded mutation, and a corrupt record's
    /// intent (if any) is for reconciliation to resolve, not for this path to discard.
    /// ITS INVERSE EXISTS UNDER A DIFFERENT NAME, which is worth saying because a reader
    /// counting absences will otherwise reach the wrong conclusion in one of two ways.
    ///
    /// There is no un-quarantine, and `reactivate_audited` refuses `Corrupt` on purpose:
    /// this state means the sealed bytes failed their own integrity check, and no
    /// assertion makes an undecryptable envelope decrypt. But the record is NOT lost --
    /// `put --replace` (overwrite-unconditional) writes fresh material into the same id,
    /// clearing the state as a side effect and keeping the credential's audit lineage and
    /// its handles.
    ///
    /// THE EXPENSIVE MISREADING IS THE QUIET ONE. A reader who concludes a corrupt record
    /// is unrecoverable reaches for `remove`, which DELETEs the row and its handles -- so
    /// every consumer holding a handle loses it, and for a platform-issued key the repair
    /// becomes a fresh operator ceremony rather than one command. Replace repairs in
    /// place; remove escalates a fixable state into a ceremony.
    ///
    /// So the three shapes of a missing inverse each need their own note: DECLINED (an
    /// inverse that could be built but is refused on purpose, like the absent un-revoke
    /// for handles), IMPOSSIBLE (`remove` -- the bytes are gone), and RENAMED (this one
    /// -- it exists, under a name that does not look like an inverse).
    pub fn quarantine(&self, credential_id: &str) -> Result<(), StoreOpError> {
        self.set_state(credential_id, RecordState::Corrupt, false, None)
    }

    /// Quarantine only the exact record version the reader inspected. A concurrent
    /// refresh or admin replacement must not let a stale integrity decision poison the
    /// newly-written credential.
    pub fn quarantine_if_version(
        &self,
        credential_id: &str,
        expected_version: u64,
    ) -> Result<bool, StoreOpError> {
        let incarnation = self.credential_incarnation(credential_id)?;
        self.quarantine_in_incarnation(credential_id, expected_version, &incarnation)
    }

    /// Quarantine a snapshot without poisoning a removed-and-recreated credential.
    pub fn quarantine_in_incarnation(
        &self,
        credential_id: &str,
        expected_version: u64,
        incarnation: &str,
    ) -> Result<bool, StoreOpError> {
        let now = now_ms();
        let changed = self.fenced_write_unless_transfer_key_protected(credential_id, |tx| {
            if !credential_incarnation_matches(tx, credential_id, incarnation)? {
                return Ok(None);
            }
            tx.execute(
                "UPDATE credentials SET state = 'corrupt', updated_at_ms = ?1
                 WHERE credential_id = ?2 AND record_version = ?3",
                rusqlite::params![now, credential_id, super::sql_i64(expected_version)?],
            )
            .map(Some)
        })?;
        let changed = changed.ok_or(StoreOpError::NotFound)? == 1;
        if changed {
            self.prune_token_key_runtime(credential_id);
        }
        Ok(changed)
    }

    /// Mark a record `needs_reauth` but RETAIN its refresh intent. Used by
    /// reconciliation when a non-mutating validity check could not be run (transient
    /// network): the record fails closed now, but the surviving intent lets a later
    /// retry re-check and restore the credential without a forced re-login.
    pub fn mark_needs_reauth_retaining_intent(
        &self,
        credential_id: &str,
    ) -> Result<(), StoreOpError> {
        self.set_state(credential_id, RecordState::NeedsReauth, false, None)
    }

    /// Clear `needs_reauth` or `retired` back to active WITHOUT touching the stored
    /// material.
    ///
    /// THE REPAIR PATH FOR A VERDICT THAT WAS WRONG. `needs_reauth` is a claim about the
    /// OUTSIDE WORLD -- a provider rejected us, or a consumer said one did -- and the
    /// outside world can be misreported. On 2026-08-17 a consumer relayed GitHub's 403
    /// ("this token is valid and lacks one permission") as an auth failure, and a
    /// seconds-old, perfectly good App credential went dead.
    ///
    /// Without this verb that state was UNRECOVERABLE for the class it hit hardest.
    /// GitHub App keys are shredded after deposit by the vault's own custody rule, so
    /// the vault holds the only copy: `put --replace` needs a PEM nobody has, and no
    /// login flow exists to re-mint one. Repairing material the vault already held
    /// intact would have required a fresh key from GitHub and an operator at a browser.
    /// A consumer's mistaken report could force a human ceremony.
    ///
    /// ONLY FROM `NeedsReauth` OR `Retired`, never from `Corrupt`, and the distinction is
    /// the whole safety argument. Both allowed states are verdicts about serving, while
    /// Corrupt is a claim about OUR OWN BYTES -- they failed to decrypt,
    /// or the payload was empty -- which this vault verified itself and which clearing
    /// cannot fix; it would only put known-broken bytes back into service. Reactivating a
    /// corrupt record is refused rather than silently ignored. A token key is the
    /// exception: its fields are opened and parsed here, in the same transaction, so the
    /// vault checks its own bytes instead of trusting the old verdict.
    ///
    /// SELF-CORRECTING BY CONSTRUCTION, which is why it is safe to expose. The operator
    /// asserts the material is good; the vault verifies on next use. If the credential
    /// really is dead, a refreshable record's next `get` gets `InvalidGrant` from the
    /// provider and returns to `needs_reauth` on its own, and a static record's consumer
    /// reports again. The cost of a wrong assertion is one failed call, not a bad state
    /// that persists.
    ///
    /// Guarded as a TRANSITION: reactivating an already-active credential changes nothing
    /// and writes nothing, so a retry loop cannot append to the untrimmable audit chain.
    pub fn reactivate_audited(
        &self,
        credential_id: &str,
        ctx: AuditCtx<'_>,
    ) -> Result<bool, StoreOpError> {
        self.reactivate_audited_approved(
            credential_id,
            ctx,
            crate::admin_approval::ApprovalGuard::EXEMPT,
            IncarnationFence::NONE,
        )
    }

    pub(crate) fn reactivate_audited_approved(
        &self,
        credential_id: &str,
        ctx: AuditCtx<'_>,
        approval: crate::admin_approval::ApprovalGuard<'_>,
        fence: IncarnationFence<'_>,
    ) -> Result<bool, StoreOpError> {
        check_relay_own_mutation(credential_id)?;
        // Reactivation is the one state op that would put the transfer key back into
        // service, so it is refused by the fence even when the key is already `Active`
        // and the transition would change nothing: the answer to "reactivate the transfer
        // key" must be the named refusal, not a quiet success an operator could read as
        // their own repair. The off-`Active` recovery is `ck auth transfer init --replace`.
        self.check_vault_transfer_key_writable(credential_id)?;
        if crate::federation::is_vault_transfer_id(credential_id) {
            return Err(StoreOpError::TransferKeyProtected);
        }
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        // The fence answers first: a replaced row is `row_changed`, not a stale approval.
        self.fenced_write_or_refuse(|tx| {
            if let Err(error) = fence.check(tx, credential_id)? {
                return Ok(Err(error));
            }
            if let Err(error) = approval.check(self, tx)? {
                return Ok(Err(error));
            }
            if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
                return Ok(Err(error));
            }
            if let Err(error) = super::login_moves::check_not_leaving(tx, credential_id)? {
                return Ok(Err(error));
            }
            // A token key's stored fields prove themselves: once they open, `corrupt`
            // is a wrong verdict too, and a record that does not open stays as it is.
            let from_corrupt = match token_key_fields(&self.key, tx, credential_id)? {
                TokenKeyFields::NotATokenKey => false,
                TokenKeyFields::Open => true,
                TokenKeyFields::Unreadable => return Ok(Ok(false)),
            };
            let row: Option<(i64, Vec<u8>)> = tx
                .query_row(
                    "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
                    [credential_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some(record) = row
                .and_then(|(version, blob)| {
                    open_credential_read_only(&self.key, credential_id, version, &blob)
                        .ok()
                        .and_then(|bytes| VaultRecord::decode(&bytes).ok())
                })
                .filter(|record| super::login_moves::check_movable(record).is_ok())
            {
                let id = self.replacement_sign_in_id(tx, credential_id)?;
                if let Err(error) =
                    self.check_replacement_credential_write_tx(tx, &record, id.as_deref())?
                {
                    return Ok(Err(error));
                }
            }
            // The state predicate is IN the UPDATE, so the guard cannot be defeated by a
            // concurrent writer between a read and a write.
            let n = tx.execute(
                "UPDATE credentials SET state = ?2, updated_at_ms = ?3 \
                 WHERE credential_id = ?1 AND (state IN (?4, ?5) OR (?6 AND state = ?7))",
                rusqlite::params![
                    credential_id,
                    RecordState::Active.as_str(),
                    now,
                    RecordState::NeedsReauth.as_str(),
                    RecordState::Retired.as_str(),
                    from_corrupt,
                    RecordState::Corrupt.as_str(),
                ],
            )?;
            if n > 0 {
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: ctx.op,
                        credential_id: Some(credential_id.to_string()),
                        payload_hash: None,
                        actor: ctx.actor.to_string(),
                        alarm: ctx.alarm,
                    },
                )?;
            }
            Ok(Ok(n > 0))
        })
    }

    fn set_state(
        &self,
        credential_id: &str,
        state: RecordState,
        clear_intent: bool,
        ctx: Option<AuditCtx<'_>>,
    ) -> Result<(), StoreOpError> {
        // The internal state writer is reachable from the read path (a quarantine), so
        // the fence sits here too: no path may move the active transfer key's record
        // off `Active`.
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        let changed = self.fenced_write_unless_transfer_key_protected(credential_id, |tx| {
            if let Err(error) = super::agent_moves::check_app_mutation(tx, credential_id) {
                return Ok(Err(error));
            }
            let n = tx.execute(
                "UPDATE credentials SET state = ?2, updated_at_ms = ?3 \
                 WHERE credential_id = ?1 AND state <> ?2 AND state <> 'corrupt'",
                rusqlite::params![credential_id, state.as_str(), now],
            )?;
            if clear_intent {
                clear_intent_tx(tx, credential_id)?;
            }
            // Audit the state change only when it actually hit a row and a
            // context was supplied (quarantine/retain are internal, unaudited).
            if n > 0 {
                if let Some(ctx) = ctx {
                    append_audit_tx(
                        tx,
                        &audit_key,
                        &AuditRecord {
                            op: ctx.op,
                            credential_id: Some(credential_id.to_string()),
                            payload_hash: None,
                            actor: ctx.actor.to_string(),
                            alarm: ctx.alarm,
                        },
                    )?;
                }
            }
            Ok(Ok(n > 0))
        })??;
        if changed {
            self.prune_token_key_runtime(credential_id);
        }
        Ok(())
    }
}
