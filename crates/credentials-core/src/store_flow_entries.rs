//! Catalog resolution, local credential pins, and grant source checks for flow approvals.
use super::{
    fleet_records::{
        secrets::{carry_credential_pin, invalidate_credential_pin, permission_mode_is_fleet},
        FleetRecordTransaction,
    },
    flow_entry_release::local_grant_serves,
    *,
};
use crate::agent_secret::{
    self, FlowIdentity, SecretError, ValidationError, MAX_FLOW_SECRET_PENDING_PER_INSTALL,
    MAX_FLOW_SECRET_PENDING_TOTAL,
};
use crate::fleet_record_guard::flow_rows_with_pin;
use claustrum_providers::catalog::{AuthDescriptor, AuthScheme, CatalogKeyKind, ProviderCatalog};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};

// THRESHOLD: maximum byte length of a card's connection reference.
pub const MAX_KEY_CONNECT_REF_BYTES: usize = 128;
// THRESHOLD: maximum byte length of a single scope entry.
pub const TOKEN_SCOPE_MAX_ENTRY_BYTES: usize = 512;
pub(super) const MODE_CHANGED: &str = "mode_changed";

pub fn valid_connect_ref(reference: &str) -> bool {
    (1..=MAX_KEY_CONNECT_REF_BYTES).contains(&reference.len())
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

pub fn valid_token_scope_method(method: &str) -> bool {
    matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
}

#[derive(Debug, PartialEq, Eq)]
pub enum EntryFlowError {
    Secret(SecretError),
    UnknownProvider,
    ProviderNotFlowUsable,
    HostNotAllowed,
    NeedsConnect(Option<String>),
    EntryChoiceRequired(Vec<EntryChoice>),
    GrantConflict,
    CredentialReplaced,
    ModeChanged,
    InvalidRequest,
    CredentialUnavailable,
    ScopeInvalid,
    RateLimited,
    GrantRevocationsPending,
    /// The caller did not declare the reader feature this reply form needs.
    ClientFeatureRequired(&'static str),
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct EntryChoice {
    pub id: String,
    pub label: Option<String>,
}

impl From<SecretError> for EntryFlowError {
    fn from(error: SecretError) -> Self {
        Self::Secret(error)
    }
}

impl From<ValidationError> for EntryFlowError {
    fn from(error: ValidationError) -> Self {
        Self::Secret(error.into())
    }
}

impl EntryFlowError {
    pub(super) fn approval_item_code(&self) -> Option<&'static str> {
        match self {
            Self::ModeChanged => Some(MODE_CHANGED),
            Self::Secret(SecretError::ApprovalInvalid) => Some("approval_invalid"),
            _ => None,
        }
    }

    pub(super) fn release_refusal_detail(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::NeedsConnect(_) => "needs_connect",
            Self::CredentialReplaced => "credential_replaced",
            Self::CredentialUnavailable => "credential_unavailable",
            Self::ProviderNotFlowUsable => "provider_not_flow_usable",
            Self::ScopeInvalid => "scope_invalid",
            Self::RateLimited => "rate_limited",
            Self::GrantRevocationsPending => "grant_revocations_pending",
            Self::Secret(SecretError::NotFound) => "not_found",
            _ => "store_error",
        }
    }

    pub fn body(self) -> Value {
        let code = match self {
            Self::Secret(error) => return error.body(),
            Self::UnknownProvider => "unknown_provider",
            Self::ProviderNotFlowUsable => "provider_not_flow_usable",
            Self::HostNotAllowed => "host_not_allowed",
            Self::NeedsConnect(Some(provider)) => {
                return json!({"error":{"code":"needs_connect","class":"permanent","provider":provider}});
            }
            Self::NeedsConnect(None) => "needs_connect",
            Self::EntryChoiceRequired(candidates) => {
                return json!({"error":{"code":"entry_choice_required","class":"permanent","candidates":candidates}});
            }
            Self::GrantConflict => "grant_conflict",
            Self::CredentialReplaced => "credential_replaced",
            Self::ModeChanged => MODE_CHANGED,
            Self::InvalidRequest => "invalid_request",
            Self::ScopeInvalid => "scope_invalid",
            Self::CredentialUnavailable | Self::RateLimited | Self::GrantRevocationsPending => {
                return json!({"error":{"code":self.release_refusal_detail(),"class":"transient"}});
            }
            Self::ClientFeatureRequired(feature) => {
                return json!({"error":{"code":"client_feature_required","class":"permanent","detail":{"feature":feature}}});
            }
        };
        json!({"error":{"code":code,"class":"permanent"}})
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FlowProvider {
    pub key: &'static str,
    pub display_name: &'static str,
    pub default_id: &'static str,
    pub hosts: &'static [&'static str],
    pub kind: CredentialKind,
    auth: Option<AuthDescriptor>,
}

impl FlowProvider {
    pub(crate) fn by_key(catalog: ProviderCatalog<'_>, provider: &str) -> Option<Self> {
        if let Some(row) = catalog.api_key_provider(provider) {
            Some(Self {
                key: row.key,
                display_name: row.display_name,
                default_id: row.default_id,
                hosts: row.hosts,
                kind: CredentialKind::ApiKey,
                auth: row.auth,
            })
        } else {
            catalog.token_key_provider(provider).map(|row| Self {
                key: row.key,
                display_name: row.display_name,
                default_id: row.default_id,
                hosts: row.hosts,
                kind: CredentialKind::TokenKey,
                auth: row.auth,
            })
        }
    }

    pub(in crate::store) fn for_entry(
        catalog: ProviderCatalog<'_>,
        id: &str,
        kind: CredentialKind,
    ) -> Option<Self> {
        let key = match kind {
            CredentialKind::ApiKey => {
                catalog
                    .inventory_provider(id, None, CatalogKeyKind::Legacy)
                    .api_key?
                    .key
            }
            CredentialKind::TokenKey => {
                catalog
                    .inventory_provider(id, None, CatalogKeyKind::TokenKey)
                    .token_key?
                    .key
            }
            _ => return None,
        };
        Self::by_key(catalog, key).filter(|row| row.kind == kind)
    }

    pub(crate) fn location(self) -> Option<String> {
        let auth = self.auth?;
        let location = match auth.scheme {
            AuthScheme::Bearer if auth.header.eq_ignore_ascii_case("authorization") => {
                "authorization_bearer".to_owned()
            }
            AuthScheme::Raw => format!("header:{}", auth.header),
            _ => return None,
        };
        agent_secret::validate_location(&location).ok()?;
        Some(location)
    }

    pub(in crate::store) fn allows_signed_use(self, host: &str, location: &str) -> bool {
        self.hosts.contains(&host) && self.location().as_deref() == Some(location)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EntryPin {
    pub id: String,
    pub incarnation: String,
    pub fingerprint: Vec<u8>,
    pub replaced: bool,
}

impl EntryPin {
    pub(in crate::store) fn read_optional(
        row: &rusqlite::Row<'_>,
        first: usize,
    ) -> rusqlite::Result<Option<Self>> {
        row.get::<_, Option<String>>(first)?
            .map(|id| {
                Ok(Self {
                    id,
                    incarnation: row.get(first + 1)?,
                    fingerprint: row.get(first + 2)?,
                    replaced: row.get(first + 3)?,
                })
            })
            .transpose()
    }
}

/// A snapshot of the live grants, fleet permissions and bindings presented for operator
/// confirmation. The recording transaction compares it with the pins that actually precede
/// the write.
#[derive(PartialEq, Eq)]
pub struct FlowPinCarryPlan {
    pin: EntryPin,
    grant_ids: Vec<String>,
    bindings: Vec<(String, String)>,
    /// The grant id and row key of each fleet permission.
    fleet_rows: Vec<(String, String)>,
    /// How many installed automations these are, each counted once.
    count: usize,
}

impl FlowPinCarryPlan {
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn summary(&self) -> String {
        super::store_agent_secrets::desktop::summary(
            &[
                "Replace ",
                &format!(
                    " and keep {} using the new key.",
                    flow_automations(self.count)
                ),
            ],
            &[&self.pin.id],
        )
    }
}

pub(in crate::store) fn flow_automations(count: usize) -> String {
    format!(
        "{count} {}",
        if count == 1 {
            "automation"
        } else {
            "automations"
        }
    )
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowPinReplacement {
    kept: usize,
    waiting: usize,
}

impl FlowPinReplacement {
    pub fn report(self, reply: &mut Value) {
        if self.kept > 0 {
            reply["automations_kept"] = json!(self.kept);
        } else if self.waiting > 0 {
            reply["automations_waiting"] = json!(self.waiting);
        }
    }
}

pub(super) struct FlowPinChange<'a> {
    pub id: &'a str,
    pub old_incarnation: &'a str,
    pub new_incarnation: &'a str,
    pub previous: Option<&'a VaultRecord>,
    pub next: &'a VaultRecord,
    pub actor: &'a str,
}

impl EncryptedStore {
    /// Plan only real pin changes. A token key also changes incarnation, so its
    /// replacement can affect automations even when its field set is unchanged.
    pub fn plan_flow_pin_carry(
        &self,
        id: &str,
        incoming: Option<&VaultRecord>,
    ) -> Result<Option<FlowPinCarryPlan>, StoreOpError> {
        self.with_fleet_record_read(|records| {
            let Some((pin, kind)) = self.local_flow_entry(records.connection(), id, false)? else {
                return Ok(None);
            };
            if !matches!(kind, CredentialKind::ApiKey | CredentialKind::TokenKey)
                || incoming.is_some_and(|record| {
                    record.kind != kind
                        || (kind == CredentialKind::ApiKey
                            && pin.fingerprint
                                == audit::payload_fingerprint(
                                    &self.audit_key,
                                    record.payload.expose(),
                                ))
                })
            {
                return Ok(None);
            }
            let plan = read_carry_plan(records, pin)?;
            Ok((plan.count > 0).then_some(plan))
        })
    }

    pub(super) fn finish_flow_pin_replacement(
        &self,
        tx: &Transaction<'_>,
        change: FlowPinChange<'_>,
        confirmed: Option<&FlowPinCarryPlan>,
    ) -> rusqlite::Result<FlowPinReplacement> {
        let FlowPinChange {
            id,
            old_incarnation,
            new_incarnation,
            previous,
            next,
            actor,
        } = change;
        let old_fp = previous
            .map(|record| audit::payload_fingerprint(&self.audit_key, record.payload.expose()));
        let new_fp = audit::payload_fingerprint(&self.audit_key, next.payload.expose());
        if old_fp == Some(new_fp) && old_incarnation == new_incarnation {
            return Ok(FlowPinReplacement::default());
        }

        let plan = old_fp
            .map(|old_fp| {
                read_carry_plan(
                    &FleetRecordTransaction::for_read(tx, self),
                    EntryPin {
                        id: id.into(),
                        incarnation: old_incarnation.into(),
                        fingerprint: old_fp.to_vec(),
                        replaced: false,
                    },
                )
            })
            .transpose()?;
        let carrying = plan
            .as_ref()
            .filter(|plan| plan.count > 0 && confirmed == Some(*plan));
        // This stops every fleet permission on the key, also those that a carry must not
        // bring back, so it runs after the plan has read which of them still serve.
        invalidate_credential_pin(tx, id)?;

        // Never retarget an outstanding approval statement or revive a stale pin.
        tx.execute("UPDATE flow_entry_requests SET replaced=1 WHERE credential_id=?1 AND incarnation=?2 AND replaced=0", params![id, old_incarnation])?;
        let carry_fingerprint = carrying.map(|plan| plan.pin.fingerprint.as_slice());
        tx.execute("UPDATE flow_entry_grants SET replaced=1 WHERE credential_id=?1 AND incarnation=?2 AND replaced=0 AND (?3 IS NULL OR fingerprint!=?3)", params![id, old_incarnation, carry_fingerprint])?;
        tx.execute("UPDATE flow_connect_bindings SET replaced=1 WHERE credential_id=?1 AND incarnation=?2 AND replaced=0 AND (?3 IS NULL OR fingerprint!=?3)", params![id, old_incarnation, carry_fingerprint])?;

        let mut outcome = FlowPinReplacement::default();
        if let (Some(old_fp), Some(plan)) = (old_fp, carrying) {
            let values = params![
                id,
                old_incarnation,
                old_fp.as_slice(),
                new_incarnation,
                new_fp.as_slice()
            ];
            tx.execute(
                "UPDATE flow_entry_grants SET incarnation=?4, fingerprint=?5 \
                    WHERE credential_id=?1 AND incarnation=?2 AND fingerprint=?3 AND replaced=0",
                values,
            )?;
            tx.execute(
                "UPDATE flow_connect_bindings SET incarnation=?4, fingerprint=?5 \
                    WHERE credential_id=?1 AND incarnation=?2 AND fingerprint=?3 AND replaced=0",
                values,
            )?;
            carry_credential_pin(
                tx,
                &plan.fleet_rows,
                &EntryPin {
                    id: id.into(),
                    incarnation: new_incarnation.into(),
                    fingerprint: new_fp.to_vec(),
                    replaced: false,
                },
            )?;
            let fields = format!("{}\n{}\n{}", hex32(&old_fp), hex32(&new_fp), plan.count);
            append_audit_tx(
                tx,
                &self.audit_key,
                &AuditRecord {
                    op: AuditOp::FlowPinsCarried,
                    credential_id: Some(id.into()),
                    payload_hash: Some(hex32(&audit::payload_fingerprint(
                        &self.audit_key,
                        fields.as_bytes(),
                    ))),
                    actor: actor.into(),
                    alarm: None,
                },
            )?;
            outcome.kept = plan.count;
        } else if let Some(plan) = plan {
            outcome.waiting = plan.count;
        }
        Ok(outcome)
    }

    /// Read only the local table. The caller chooses whether state is relevant; a pin stays
    /// live in needs_reauth, but a new request can select only an active entry.
    pub(in crate::store) fn local_flow_entry(
        &self,
        conn: &Connection,
        id: &str,
        active_only: bool,
    ) -> rusqlite::Result<Option<(EntryPin, CredentialKind)>> {
        Ok(self
            .local_flow_entry_record(conn, id, active_only)?
            .map(|(pin, record, _)| (pin, record.kind)))
    }

    pub(super) fn local_flow_entry_record(
        &self,
        conn: &Connection,
        id: &str,
        active_only: bool,
    ) -> rusqlite::Result<Option<(EntryPin, VaultRecord, String)>> {
        let row: Option<(String, i64, Vec<u8>, String)> = conn
            .query_row(
                "SELECT incarnation, record_version, envelope, state FROM credentials \
                 WHERE credential_id=?1 AND (NOT ?2 OR state='active') \
                 AND NOT EXISTS(SELECT 1 FROM credential_gateway_settings WHERE credential_id=?1)",
                params![id, active_only],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((incarnation, record_version, blob, state)) = row else {
            return Ok(None);
        };
        let binding = RecordBinding {
            credential_id: id,
            record_version: record_version as u64,
        };
        let Ok(plaintext) = open_credential_envelope(&self.key, &blob, &binding) else {
            return Ok(None);
        };
        let Ok(record) = VaultRecord::decode(&plaintext) else {
            return Ok(None);
        };
        Ok(Some((
            EntryPin {
                id: id.to_owned(),
                incarnation,
                fingerprint: audit::payload_fingerprint(&self.audit_key, record.payload.expose())
                    .to_vec(),
                replaced: false,
            },
            record,
            state,
        )))
    }

    pub(in crate::store) fn flow_pin_is_replaced(
        &self,
        conn: &Connection,
        pin: &EntryPin,
    ) -> rusqlite::Result<bool> {
        Ok(pin.replaced
            || self
                .local_flow_entry(conn, &pin.id, false)?
                .as_ref()
                .map(|(current, _)| current)
                != Some(pin))
    }

    /// Whether a pending entry request can still be approved, or an entry grant can still serve.
    /// `has_reference` says whether it belongs to a connection, and `pin` is the key that it
    /// was asked for. A request that can't be approved any more keeps its row, so that a late
    /// answer gets the right refusal, but it must not block or delay another request.
    pub(in crate::store) fn entry_is_alive(
        &self,
        conn: &Connection,
        fleet: bool,
        has_reference: bool,
        pin: Option<&EntryPin>,
    ) -> rusqlite::Result<bool> {
        Ok(local_grant_serves(fleet, has_reference)
            && match pin {
                Some(pin) => !self.flow_pin_is_replaced(conn, pin)?,
                None => true,
            })
    }

    /// Whether another flow request would go over a limit. Entry requests that can't be approved
    /// any more don't count. The caller has removed the consumed and expired ones.
    pub(in crate::store) fn flow_request_limit_reached(
        &self,
        conn: &Connection,
        install: &str,
        asking_member: &str,
    ) -> rusqlite::Result<bool> {
        let (mut total, mut of_install) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(flow_install_id=?1 AND asking_member_id=?2),0) \
             FROM secret_pending_requests WHERE request_kind='approve' AND flow_id IS NOT NULL",
            params![install, asking_member],
            |r| Ok((get_sql_uint::<usize>(r, 0)?, get_sql_uint::<usize>(r, 1)?)),
        )?;
        let fleet = permission_mode_is_fleet(conn)?;
        let mut entries = conn.prepare(
            "SELECT COALESCE(connect_ref, bound_connect_ref) IS NOT NULL, credential_id, incarnation, \
             fingerprint, replaced, flow_install_id=?1 FROM flow_entry_requests",
        )?;
        let mut rows = entries.query([install])?;
        while let Some(row) = rows.next()? {
            let pin = EntryPin::read_optional(row, 1)?;
            if self.entry_is_alive(conn, fleet, row.get(0)?, pin.as_ref())? {
                total += 1;
                // Only programs on this computer ask for an entry, so it has no asking member.
                of_install += usize::from(asking_member.is_empty() && row.get(5)?);
            }
        }
        Ok(total >= MAX_FLOW_SECRET_PENDING_TOTAL
            || of_install >= MAX_FLOW_SECRET_PENDING_PER_INSTALL)
    }

    pub(in crate::store) fn live_connect_binding(
        &self,
        conn: &Connection,
        provider: &str,
        reference: &str,
    ) -> rusqlite::Result<Option<EntryPin>> {
        match connect_binding(conn, provider, reference)? {
            Some(pin) if !self.flow_pin_is_replaced(conn, &pin)? => Ok(Some(pin)),
            _ => Ok(None),
        }
    }

    /// Advisory read for a key-mode login start. Another save can still win
    /// after this read, so completion must check again in the write transaction.
    pub fn login_key_connect_ref_bound(
        &self,
        catalog: ProviderCatalog<'_>,
        id: &str,
        reference: &str,
    ) -> Result<bool, StoreOpError> {
        self.store
            .with_conn(|conn| {
                self.new_flow_key_connect_ref_bound(
                    conn,
                    catalog,
                    id,
                    CredentialKind::ApiKey,
                    reference,
                )
            })
            .map_err(Into::into)
    }

    /// Call in the write transaction before checking whether the new id exists.
    pub(super) fn new_flow_key_connect_ref_bound(
        &self,
        conn: &Connection,
        catalog: ProviderCatalog<'_>,
        id: &str,
        kind: CredentialKind,
        reference: &str,
    ) -> rusqlite::Result<bool> {
        let Some(provider) = FlowProvider::for_entry(catalog, id, kind)
            .filter(|provider| provider.location().is_some())
        else {
            return Ok(false);
        };
        Ok(self
            .live_connect_binding(conn, provider.key, reference)?
            .is_some())
    }

    /// Pin a newly inserted entry after the live-binding check in the same
    /// write transaction. Reusing a dead reference does not move older grants:
    /// only grants without a pin are waiting for this key.
    pub(super) fn bind_created_flow_entry_in_tx(
        &self,
        tx: &Transaction<'_>,
        catalog: ProviderCatalog<'_>,
        id: &str,
        reference: &str,
        actor: &str,
    ) -> rusqlite::Result<()> {
        let Some((pin, kind)) = self.local_flow_entry(tx, id, true)? else {
            return Ok(());
        };
        let Some(provider) = FlowProvider::for_entry(catalog, id, kind)
            .filter(|provider| provider.location().is_some())
        else {
            return Ok(());
        };
        tx.execute(
            "INSERT INTO flow_connect_bindings (provider, connect_ref, credential_id, incarnation, fingerprint) \
             VALUES (?1,?2,?3,?4,?5) ON CONFLICT(provider, connect_ref) DO UPDATE SET \
             credential_id=excluded.credential_id, incarnation=excluded.incarnation, \
             fingerprint=excluded.fingerprint, replaced=0",
            params![provider.key, reference, pin.id, pin.incarnation, pin.fingerprint],
        )?;

        let mut stmt = tx.prepare(
            "UPDATE flow_entry_grants SET credential_id=?3, incarnation=?4, fingerprint=?5 \
             WHERE provider=?1 AND connect_ref=?2 AND credential_id IS NULL \
             RETURNING flow_id, flow_version, flow_code_hash, flow_install_id, name",
        )?;
        let grants = stmt
            .query_map(
                params![
                    provider.key,
                    reference,
                    pin.id,
                    pin.incarnation,
                    pin.fingerprint
                ],
                |row| {
                    Ok((
                        FlowIdentity {
                            flow_id: row.get(0)?,
                            version: get_sql_uint(row, 1)?,
                            code_hash: row.get(2)?,
                            install_id: row.get(3)?,
                        },
                        row.get::<_, String>(4)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (flow, name) in grants {
            audit_flow_binding(
                tx,
                &self.audit_key,
                &pin,
                FlowBindingSubject {
                    provider: provider.key,
                    reference,
                    flow: &flow,
                    name: &name,
                },
                actor,
            )?;
        }
        Ok(())
    }

    pub(in crate::store) fn check_entry_grant_conflict(
        &self,
        conn: &Connection,
        flow: &FlowIdentity,
        provider: &str,
        name: &str,
        source: GrantSource<'_>,
    ) -> rusqlite::Result<bool> {
        let existing = conn
            .query_row(
                "SELECT name, connect_ref, credential_id, incarnation, fingerprint, replaced \
             FROM flow_entry_grants WHERE flow_install_id=?1 AND flow_version=?2 AND flow_id=?3 \
             AND flow_code_hash=?4 AND provider=?5",
                params![
                    flow.install_id,
                    sql_i64(flow.version)?,
                    flow.flow_id,
                    flow.code_hash,
                    provider
                ],
                ExistingEntrySource::read,
            )
            .optional()?;
        let Some(existing) = existing else {
            return Ok(false);
        };
        self.entry_source_conflicts(conn, &existing, name, &source)
    }

    pub(in crate::store) fn check_pending_entry_conflict(
        &self,
        conn: &Connection,
        flow: &FlowIdentity,
        provider: &str,
        name: &str,
        source: GrantSource<'_>,
        now: i64,
    ) -> rusqlite::Result<bool> {
        let mut stmt = conn.prepare(
            "SELECT name, COALESCE(connect_ref, bound_connect_ref), credential_id, incarnation, \
             fingerprint, replaced FROM flow_entry_requests WHERE flow_install_id=?1 AND flow_version=?2 AND flow_id=?3 \
             AND flow_code_hash=?4 AND provider=?5 AND consumed=0 AND request_expires_at_ms>?6",
        )?;
        let existing = stmt.query_map(
            params![
                flow.install_id,
                sql_i64(flow.version)?,
                flow.flow_id,
                flow.code_hash,
                provider,
                now
            ],
            ExistingEntrySource::read,
        )?;
        for row in existing {
            if self.entry_source_conflicts(conn, &row?, name, &source)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn entry_source_conflicts(
        &self,
        conn: &Connection,
        existing: &ExistingEntrySource,
        name: &str,
        source: &GrantSource<'_>,
    ) -> rusqlite::Result<bool> {
        // The install status tells the automation to ask again, so this one must not block it.
        if !self.entry_is_alive(
            conn,
            permission_mode_is_fleet(conn)?,
            existing.reference.is_some(),
            existing.pin.as_ref(),
        )? {
            return Ok(false);
        }
        if existing.name != name {
            return Ok(true);
        }
        Ok(match (source, existing.pin.as_ref()) {
            (GrantSource::BoundConnect(pin) | GrantSource::Credential(pin), Some(old)) => {
                pin.id != old.id || pin.incarnation != old.incarnation
            }
            (GrantSource::Credential(_), None) => false,
            (GrantSource::Connect(reference), None) => {
                existing.reference.as_deref() != Some(*reference)
            }
            (GrantSource::Connect(_), Some(_)) | (GrantSource::BoundConnect(_), None) => true,
        })
    }
}

struct ExistingEntrySource {
    name: String,
    /// The connection it belongs to, with or without its key.
    reference: Option<String>,
    pin: Option<EntryPin>,
}

impl ExistingEntrySource {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            name: row.get(0)?,
            reference: row.get(1)?,
            pin: EntryPin::read_optional(row, 2)?,
        })
    }
}

pub(in crate::store) enum GrantSource<'a> {
    Credential(&'a EntryPin),
    BoundConnect(&'a EntryPin),
    Connect(&'a str),
}

pub(in crate::store) fn connect_binding(
    conn: &Connection,
    provider: &str,
    connect_ref: &str,
) -> rusqlite::Result<Option<EntryPin>> {
    Ok(conn
        .query_row(
            "SELECT credential_id, incarnation, fingerprint, replaced FROM flow_connect_bindings \
         WHERE provider=?1 AND connect_ref=?2",
            params![provider, connect_ref],
            |row| EntryPin::read_optional(row, 0),
        )
        .optional()?
        .flatten())
}

fn read_carry_plan(
    records: &FleetRecordTransaction<'_, '_>,
    pin: EntryPin,
) -> rusqlite::Result<FlowPinCarryPlan> {
    let conn = records.connection();
    let values = params![pin.id, pin.incarnation, pin.fingerprint];
    let mut statement = conn.prepare(
        "SELECT grant_id, flow_install_id FROM flow_entry_grants \
         WHERE credential_id=?1 AND incarnation=?2 AND fingerprint=?3 AND replaced=0 ORDER BY grant_id",
    )?;
    let mut grants = statement.query(values)?;
    let mut grant_ids = Vec::new();
    let mut installs = std::collections::BTreeSet::<String>::new();
    while let Some(grant) = grants.next()? {
        grant_ids.push(grant.get(0)?);
        installs.insert(grant.get(1)?);
    }
    let mut statement = conn.prepare(
        "SELECT provider, connect_ref FROM flow_connect_bindings \
         WHERE credential_id=?1 AND incarnation=?2 AND fingerprint=?3 AND replaced=0 ORDER BY provider, connect_ref",
    )?;
    let bindings = statement
        .query_map(values, |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let now = u64::try_from(now_ms()).unwrap_or_default();
    let mut fleet_rows = Vec::new();
    for row in flow_rows_with_pin(records, &pin, now)? {
        installs.insert(row.flow.install_id);
        fleet_rows.push((row.record_id, row.row_key));
    }
    Ok(FlowPinCarryPlan {
        pin,
        grant_ids,
        bindings,
        fleet_rows,
        count: installs.len(),
    })
}

pub(in crate::store) fn clean_flow_requests(
    tx: &Transaction<'_>,
    member: &str,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM secret_pending_requests WHERE consumed!=0 OR request_expires_at_ms<=?1 OR member_id!=?2", params![now, member])?;
    tx.execute("DELETE FROM flow_entry_requests WHERE consumed!=0 OR request_expires_at_ms<=?1 OR member_id!=?2", params![now, member])?;
    Ok(())
}

pub(in crate::store) struct FlowBindingSubject<'a> {
    pub provider: &'a str,
    pub reference: &'a str,
    pub flow: &'a FlowIdentity,
    pub name: &'a str,
}

pub(in crate::store) fn audit_flow_binding(
    tx: &Transaction<'_>,
    key: &[u8; 32],
    pin: &EntryPin,
    subject: FlowBindingSubject<'_>,
    actor: &str,
) -> rusqlite::Result<()> {
    let FlowBindingSubject {
        provider,
        reference,
        flow,
        name,
    } = subject;
    let fields = format!(
        "{provider}\n{reference}\n{}\n{}\n{}\n{}\n{name}",
        flow.flow_id, flow.version, flow.code_hash, flow.install_id
    );
    append_audit_tx(
        tx,
        key,
        &AuditRecord {
            op: AuditOp::FlowGrantBind,
            credential_id: Some(pin.id.clone()),
            payload_hash: Some(hex32(&audit::payload_fingerprint(key, fields.as_bytes()))),
            actor: actor.to_owned(),
            alarm: None,
        },
    )?;
    Ok(())
}
