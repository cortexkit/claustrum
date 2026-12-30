//! Entry approval requests and their grant validation and commit.
use super::{desktop::summary, phone, *};
use crate::agent_secret::{
    credential_flow_approval_statement, ApprovalEnvelope, ApprovalItem, CredentialFlowUse,
    FlowCredentialSelector, FlowIdentity, SecretError, SecretFlowApproval, UseTarget,
    FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS, SECRET_ISSUE_SKEW_LIMIT_MS,
};
use crate::store::fleet_records::secrets::permission_mode_is_fleet;
use crate::store::flow_entries::{
    clean_flow_requests, valid_connect_ref, valid_token_scope_method, EntryChoice, EntryFlowError,
    EntryPin, FlowBindingSubject, FlowProvider, GrantSource, TOKEN_SCOPE_MAX_ENTRY_BYTES,
};
use crate::store::flow_entry_release::local_grant_serves;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use claustrum_providers::catalog::ProviderCatalog;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};

#[cfg(test)]
#[path = "store_flow_entry_approval_tests.rs"]
mod tests;
#[cfg(test)]
pub(in crate::store) use tests::approve_openai_automation;

#[path = "store_flow_install_grants.rs"]
mod install_grants;
pub use install_grants::{
    flow_install_grants_declared, FleetFlowApproval, FLOW_INSTALL_GRANTS_FEATURE,
    MAX_CLIENT_FEATURES, MAX_CLIENT_FEATURE_BYTES,
};

// THRESHOLD: maximum number of distinct methods in one entry flow request.
const MAX_ENTRY_FLOW_METHODS: usize = 5;

#[derive(Debug)]
pub enum EntryApprovalSelector {
    Provider {
        provider: String,
        connect_ref: Option<String>,
    },
    Credential(String),
}

#[derive(Clone)]
enum RequestSource {
    Credential(EntryPin),
    /// A connection that already has its key. The person approves that exact key, as for
    /// `Credential`, and the grant stays the connection's: `reference` isn't signed, and the
    /// vault keeps it beside the request.
    Bound {
        pin: EntryPin,
        reference: String,
    },
    Connect(String),
}

impl RequestSource {
    /// The reference that the statement signs.
    fn signed_reference(&self) -> Option<&str> {
        match self {
            Self::Credential(_) | Self::Bound { .. } => None,
            Self::Connect(reference) => Some(reference),
        }
    }

    /// The reference of a connection that had its key when it was asked for.
    fn bound_reference(&self) -> Option<&str> {
        match self {
            Self::Bound { reference, .. } => Some(reference),
            Self::Credential(_) | Self::Connect(_) => None,
        }
    }

    /// The connection that the grant belongs to, with or without its key.
    fn connection(&self) -> Option<&str> {
        self.signed_reference().or(self.bound_reference())
    }

    fn pin(&self) -> Option<&EntryPin> {
        match self {
            Self::Credential(pin) | Self::Bound { pin, .. } => Some(pin),
            Self::Connect(_) => None,
        }
    }

    fn grant_source<'a>(&'a self, binding: Option<&'a EntryPin>) -> GrantSource<'a> {
        match (self, binding) {
            (Self::Credential(pin) | Self::Bound { pin, .. }, _) => GrantSource::Credential(pin),
            (Self::Connect(_), Some(pin)) => GrantSource::BoundConnect(pin),
            (Self::Connect(reference), None) => GrantSource::Connect(reference),
        }
    }
}

struct EntryRequest {
    source: RequestSource,
    provider: String,
    name: String,
    flow: FlowIdentity,
    host: String,
    path_prefix: String,
    location: String,
    methods: Vec<String>,
}

impl EntryRequest {
    fn statement(
        &self,
        id: &str,
        member: &str,
        expiry: i64,
        fleet: bool,
    ) -> Result<Vec<u8>, agent_secret::ValidationError> {
        let selector = match &self.source {
            RequestSource::Credential(pin) | RequestSource::Bound { pin, .. } => {
                FlowCredentialSelector::Credential {
                    id: &pin.id,
                    incarnation: &pin.incarnation,
                    fleet,
                }
            }
            RequestSource::Connect(reference) => FlowCredentialSelector::Connect {
                provider: &self.provider,
                connect_ref: reference,
                fleet,
            },
        };
        credential_flow_approval_statement(
            id,
            member,
            &self.flow,
            &self.name,
            selector,
            CredentialFlowUse {
                host: &self.host,
                path_prefix: &self.path_prefix,
                location: &self.location,
                methods: &self.methods,
            },
            expiry,
        )
    }

    fn binding(
        &self,
        store: &EncryptedStore,
        conn: &Connection,
    ) -> rusqlite::Result<Option<EntryPin>> {
        match self.source.signed_reference() {
            Some(reference) => store.live_connect_binding(conn, &self.provider, reference),
            None => Ok(None),
        }
    }
}

type EntryResult<T> = rusqlite::Result<Result<T, EntryFlowError>>;

/// What a provider or saved-key request resolved to.
enum EntryAsk {
    /// Today's statement reply: a connection item, or any item while the vault forwards.
    Filed(Value),
    /// A saved key on a `"fleet"` vault. Nothing was filed; the caller prepares a signed row.
    SavedKey {
        credential_id: String,
        provider: &'static str,
    },
}

impl EncryptedStore {
    /// Request a local Sign-ins & keys grant. Admission is the Basal route's responsibility.
    /// A caller of this entry point declares no reader features, so on a `"fleet"` vault a
    /// saved-key item is refused `client_feature_required` and files nothing.
    pub fn request_entry_flow_approval(
        &self,
        call: &SecretFlowApproval,
        selector: &EntryApprovalSelector,
        catalog: ProviderCatalog<'_>,
        clock: impl Fn() -> i64,
    ) -> Result<Value, EntryFlowError> {
        match self.entry_flow_ask(None, call, selector, catalog, clock)? {
            EntryAsk::Filed(reply) => Ok(reply),
            EntryAsk::SavedKey { .. } => Err(EntryFlowError::ClientFeatureRequired(
                install_grants::FLOW_INSTALL_GRANTS_FEATURE,
            )),
        }
    }

    /// `machine` is this vault's Connected Devices box id when the caller knows it; without it
    /// every accepted fleet grant counts as this computer's (each lists only the computer that
    /// accepted it).
    fn entry_flow_ask(
        &self,
        machine: Option<&str>,
        call: &SecretFlowApproval,
        selector: &EntryApprovalSelector,
        catalog: ProviderCatalog<'_>,
        clock: impl Fn() -> i64,
    ) -> Result<EntryAsk, EntryFlowError> {
        agent_secret::validate_name(&call.name)?;
        call.flow.validate()?;
        agent_secret::validate_credential_flow_id(&call.flow.flow_id, true)?;
        if agent_secret::flow_id_is_v1_statement_tag(&call.flow.flow_id) {
            return Err(SecretError::InvalidParams.into());
        }
        call.target.validate()?;
        let UseTarget::ApiKey {
            scheme,
            port,
            host,
            path,
            ..
        } = &call.target
        else {
            return Err(SecretError::InvalidParams.into());
        };
        if path != "/" && path.ends_with('/') {
            return Err(SecretError::InvalidParams.into());
        }
        let methods = agent_secret::validate_flow_methods(&call.target, call.methods.as_deref())?
            .filter(|methods| methods.len() <= MAX_ENTRY_FLOW_METHODS)
            .ok_or(SecretError::InvalidParams)?;
        match selector {
            EntryApprovalSelector::Provider { connect_ref, .. } => {
                if connect_ref
                    .as_deref()
                    .is_some_and(|reference| !valid_connect_ref(reference))
                {
                    return Err(SecretError::InvalidParams.into());
                }
            }
            EntryApprovalSelector::Credential(id) => {
                validate_deposit_credential_id(id).map_err(|_| SecretError::InvalidParams)?;
            }
        }

        self.fenced_write(|tx| {
            let (provider, named, reference) = match selector {
                EntryApprovalSelector::Provider {
                    provider,
                    connect_ref,
                } => {
                    let Some(row) = FlowProvider::by_key(catalog, provider) else {
                        return Ok(Err(EntryFlowError::UnknownProvider));
                    };
                    (row, None, connect_ref.as_deref())
                }
                EntryApprovalSelector::Credential(id) => {
                    let Some((pin, kind)) = self.local_flow_entry(tx, id, true)? else {
                        return Ok(Err(EntryFlowError::NeedsConnect(None)));
                    };
                    let Some(row) = FlowProvider::for_entry(catalog, id, kind) else {
                        return Ok(Err(EntryFlowError::NeedsConnect(None)));
                    };
                    (row, Some(pin), None)
                }
            };
            let Some(location) = provider.location() else {
                return Ok(Err(if named.is_some() {
                    EntryFlowError::NeedsConnect(None)
                } else {
                    EntryFlowError::ProviderNotFlowUsable
                }));
            };
            if scheme != "https" || *port != 443 || !provider.hosts.contains(&host.as_str()) {
                return Ok(Err(EntryFlowError::HostNotAllowed));
            }
            if provider.kind == CredentialKind::TokenKey
                && methods.iter().any(|method| {
                    !valid_token_scope_method(method)
                        || method.len() + 1 + path.len() > TOKEN_SCOPE_MAX_ENTRY_BYTES
                })
            {
                return Ok(Err(SecretError::InvalidParams.into()));
            }
            let bound = if let Some(reference) = reference {
                match self.live_connect_binding(tx, provider.key, reference)? {
                    Some(pin) => self.active_provider_flow_entry(tx, catalog, provider, &pin.id)?,
                    None => None,
                }
            } else {
                None
            };
            // A connection bound since its first request stays a connection item; only a key
            // named by the caller or the provider's single saved key is a saved-key item.
            let (source, saved_key) = if let Some(pin) = named {
                (RequestSource::Credential(pin), true)
            } else if let (Some(pin), Some(reference)) = (bound, reference) {
                let reference = reference.to_owned();
                (RequestSource::Bound { pin, reference }, false)
            } else {
                let mut entries = self.provider_flow_entries(tx, catalog, provider)?;
                match entries.len() {
                    0 => {
                        let Some(reference) = reference else {
                            return Ok(Err(EntryFlowError::NeedsConnect(Some(
                                provider.key.to_owned(),
                            ))));
                        };
                        (RequestSource::Connect(reference.to_owned()), false)
                    }
                    1 => (RequestSource::Credential(entries.remove(0)), true),
                    _ => {
                        return Ok(Err(EntryFlowError::EntryChoiceRequired(
                            entries
                                .into_iter()
                                .map(|pin| {
                                    let label = pin
                                        .id
                                        .strip_prefix(provider.default_id)
                                        .and_then(|s| s.strip_prefix(':'))
                                        .map(str::to_owned);
                                    EntryChoice { id: pin.id, label }
                                })
                                .collect(),
                        )))
                    }
                }
            };
            let fleet = permission_mode_is_fleet(tx)?;
            if saved_key && fleet {
                let RequestSource::Credential(pin) = source else {
                    return Err(rusqlite_err("saved-key item without a key"));
                };
                return Ok(Ok(EntryAsk::SavedKey {
                    credential_id: pin.id,
                    provider: provider.key,
                }));
            }
            let request = EntryRequest {
                source,
                provider: provider.key.to_owned(),
                name: call.name.clone(),
                flow: call.flow.clone(),
                host: host.clone(),
                path_prefix: path.clone(),
                location,
                methods: methods.clone(),
            };
            let binding = request.binding(self, tx)?;
            if self.check_entry_grant_conflict(
                tx,
                &request.flow,
                &request.provider,
                &request.name,
                request.source.grant_source(binding.as_ref()),
            )? {
                return Ok(Err(EntryFlowError::GrantConflict));
            }
            // A connection item may not take a binding or provider selector that a fleet grant
            // or preparation already holds; changing source needs a revoke first.
            if !saved_key
                && crate::fleet_record_guard::fleet_holds_connection_fence(
                    &super::fleet_records::FleetRecordTransaction::for_read(tx, self),
                    machine,
                    &request.flow,
                    &request.name,
                    &request.provider,
                    u64::try_from(clock()).map_err(|_| rusqlite_err("negative clock"))?,
                    true,
                )?
            {
                return Ok(Err(EntryFlowError::GrantConflict));
            }
            Ok(
                entry_pending(self, tx, &request, binding.as_ref(), clock(), fleet)?
                    .map(EntryAsk::Filed),
            )
        })
        .map_err(|_| SecretError::StoreError)?
    }

    fn active_provider_flow_entry(
        &self,
        conn: &Connection,
        catalog: ProviderCatalog<'_>,
        provider: FlowProvider,
        id: &str,
    ) -> rusqlite::Result<Option<EntryPin>> {
        Ok(self
            .local_flow_entry(conn, id, true)?
            .filter(|(_, kind)| {
                FlowProvider::for_entry(catalog, id, *kind)
                    .is_some_and(|row| row.key == provider.key)
            })
            .map(|(pin, _)| pin))
    }

    fn provider_flow_entries(
        &self,
        conn: &Connection,
        catalog: ProviderCatalog<'_>,
        provider: FlowProvider,
    ) -> rusqlite::Result<Vec<EntryPin>> {
        let mut stmt = conn.prepare(
            "SELECT credential_id FROM credentials WHERE state='active' \
             AND (credential_id=?1 OR substr(credential_id,1,length(?1)+1)=?1||':') ORDER BY credential_id",
        )?;
        let mut entries = Vec::new();
        for id in stmt.query_map([provider.default_id], |r| r.get::<_, String>(0))? {
            let id = id?;
            if let Some(pin) = self.active_provider_flow_entry(conn, catalog, provider, &id)? {
                entries.push(pin);
            }
        }
        Ok(entries)
    }
}

fn entry_pending(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    request: &EntryRequest,
    binding: Option<&EntryPin>,
    now: i64,
    fleet: bool,
) -> EntryResult<Value> {
    let member = phone::self_member(tx);
    if matches!(member, Err(SecretError::StoreError)) {
        return Err(rusqlite_err("member lookup failed"));
    }
    let methods = serde_json::to_string(&request.methods)
        .map_err(|_| rusqlite_err("flow methods encoding failed"))?;
    let pin = request.source.pin();
    let version = sql_i64(request.flow.version)?;
    let prior = tx.query_row(
        "SELECT request_id, statement_bytes, request_expires_at_ms, location FROM flow_entry_requests \
         WHERE flow_install_id=?1 AND flow_version=?2 AND flow_id=?3 AND flow_code_hash=?4 AND provider=?5 \
         AND name=?6 AND host=?7 AND path_prefix=?8 AND methods=?9 AND connect_ref IS ?10 \
         AND credential_id IS ?11 AND incarnation IS ?12 AND fingerprint IS ?13 AND replaced=0 \
         AND consumed=0 AND request_expires_at_ms>?14 AND member_id=?15 AND bound_connect_ref IS ?16",
        params![request.flow.install_id, version, request.flow.flow_id, request.flow.code_hash,
            request.provider, request.name, request.host, request.path_prefix, methods, request.source.signed_reference(),
            pin.map(|pin| &pin.id), pin.map(|pin| &pin.incarnation), pin.map(|pin| &pin.fingerprint),
            now, member.as_ref().ok(), request.source.bound_reference()],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?)),
    ).optional()?;
    if let (Some((id, bytes, expiry, location)), Ok(member)) = (&prior, &member) {
        if location == &request.location
            && request.statement(id, member, *expiry, fleet).as_ref() == Ok(bytes)
        {
            clean_flow_requests(tx, member, now)?;
            return Ok(Ok(approval_required(id, bytes, *expiry)));
        }
    }
    if store.check_pending_entry_conflict(
        tx,
        &request.flow,
        &request.provider,
        &request.name,
        request.source.grant_source(binding),
        now,
    )? {
        return Ok(Err(EntryFlowError::GrantConflict));
    }
    let member = match member {
        Ok(member) => member,
        Err(error) => return Ok(Err(error.into())),
    };
    clean_flow_requests(tx, &member, now)?;
    if let Some((id, ..)) = prior {
        tx.execute("DELETE FROM flow_entry_requests WHERE request_id=?1", [&id])?;
    }
    if store.flow_request_limit_reached(tx, &request.flow.install_id, "")? {
        return Ok(Err(SecretError::PendingLimit.into()));
    }
    let id =
        agent_secret::request_id(now).map_err(|_| rusqlite_err("request id generation failed"))?;
    let expiry = now + FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS;
    let bytes = request
        .statement(&id, &member, expiry, fleet)
        .map_err(|_| rusqlite_err("entry statement encoding failed"))?;
    tx.execute(
        "INSERT INTO flow_entry_requests (request_id, flow_install_id, flow_version, flow_id, flow_code_hash, provider, name, \
             host, path_prefix, methods, connect_ref, credential_id, incarnation, fingerprint, location, member_id, statement_bytes, request_expires_at_ms, bound_connect_ref) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
        params![id, request.flow.install_id, version, request.flow.flow_id, request.flow.code_hash, request.provider,
            request.name, request.host, request.path_prefix, methods, request.source.signed_reference(), pin.map(|pin| &pin.id),
            pin.map(|pin| &pin.incarnation), pin.map(|pin| &pin.fingerprint), request.location, member, bytes, expiry,
            request.source.bound_reference()],
    )?;
    super::approval::record_entry_filing(tx, &id, &bytes, expiry)?;
    Ok(Ok(approval_required(&id, &bytes, expiry)))
}

fn approval_required(id: &str, statement: &[u8], expiry: i64) -> Value {
    json!({"status":"approval_required","request_id":id,"statement_b64url":URL_SAFE_NO_PAD.encode(statement),"expires_at_ms":expiry})
}

pub(super) fn has_entry_request(conn: &Connection, item: &ApprovalItem) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM flow_entry_requests WHERE request_id=?1)",
        [&item.request_id],
        |r| r.get(0),
    )
}

pub(super) fn has_single_entry_request(
    conn: &Connection,
    envelope: &ApprovalEnvelope,
) -> rusqlite::Result<bool> {
    match envelope.items.as_slice() {
        [item] => has_entry_request(conn, item),
        _ => Ok(false),
    }
}

struct PendingEntry {
    request: EntryRequest,
    member: String,
    bytes: Vec<u8>,
    expiry: i64,
    consumed: bool,
}

impl PendingEntry {
    fn read(conn: &Connection, id: &str) -> rusqlite::Result<Option<Self>> {
        conn.query_row(
            "SELECT connect_ref, credential_id, incarnation, fingerprint, replaced, provider, name, \
             flow_id, flow_version, flow_code_hash, flow_install_id, host, path_prefix, location, methods, \
             member_id, statement_bytes, request_expires_at_ms, consumed, bound_connect_ref \
             FROM flow_entry_requests WHERE request_id=?1",
            [id],
            |r| {
                let source = match r.get::<_, Option<String>>(0)? {
                    Some(reference) => RequestSource::Connect(reference),
                    None => {
                        let pin = EntryPin::read_optional(r, 1)?.ok_or(rusqlite_err("missing request pin"))?;
                        match r.get::<_, Option<String>>(19)? {
                            Some(reference) => RequestSource::Bound { pin, reference },
                            None => RequestSource::Credential(pin),
                        }
                    }
                };
                Ok(Self {
                    request: EntryRequest {
                        source, provider: r.get(5)?, name: r.get(6)?,
                        flow: FlowIdentity { flow_id: r.get(7)?, version: get_sql_uint(r, 8)?, code_hash: r.get(9)?, install_id: r.get(10)? },
                        host: r.get(11)?, path_prefix: r.get(12)?, location: r.get(13)?,
                        methods: serde_json::from_str(&r.get::<_, String>(14)?).map_err(|_| rusqlite_err("invalid stored flow methods"))?,
                    },
                    member: r.get(15)?, bytes: r.get(16)?, expiry: r.get(17)?, consumed: r.get(18)?,
                })
            },
        ).optional()
    }
}

pub(super) struct CheckedEntryApproval<'a> {
    id: &'a str,
    request: EntryRequest,
    binding: Option<EntryPin>,
    provider: FlowProvider,
}

impl CheckedEntryApproval<'_> {
    /// The check at the commit that a connection doesn't compete with a signed fleet grant.
    /// Only one of the two may serve an automation under one name, or for one provider in one
    /// version. A connection row, with or without its key, is therefore refused
    /// `GrantConflict` while an applied fleet grant has that name or that provider. A fleet
    /// grant that is only prepared does not block it: committing the row retires it.
    pub(super) fn check_fleet_fence(
        self,
        store: &EncryptedStore,
        tx: &Transaction<'_>,
        now: i64,
    ) -> EntryResult<Self> {
        if self.request.source.connection().is_none() {
            return Ok(Ok(self));
        }
        let held = crate::fleet_record_guard::fleet_holds_connection_fence(
            &super::fleet_records::FleetRecordTransaction::for_read(tx, store),
            None,
            &self.request.flow,
            &self.request.name,
            &self.request.provider,
            u64::try_from(now).map_err(|_| rusqlite_err("negative clock"))?,
            false,
        )?;
        Ok(if held {
            Err(EntryFlowError::GrantConflict)
        } else {
            Ok(self)
        })
    }

    pub(super) fn summary(&self) -> String {
        let flow = &self.request.flow.flow_id;
        match &self.request.source {
            RequestSource::Credential(pin) | RequestSource::Bound { pin, .. } => summary(
                &["Allow the automation ", " to use the key ", "."],
                &[flow, &pin.id],
            ),
            RequestSource::Connect(_) => summary(
                &[
                    "Allow the automation ",
                    " to use the ",
                    " key you connect to it.",
                ],
                &[flow, self.provider.display_name],
            ),
        }
    }

    pub(super) fn apply(
        self,
        tx: &Transaction<'_>,
        audit_key: &[u8; 32],
        envelope_hash: &str,
        actor: &str,
        card_ref: Option<&str>,
        now: i64,
    ) -> rusqlite::Result<()> {
        let id = super::next_secret_grant_id(tx, now)?;
        let request = &self.request;
        let version = sql_i64(request.flow.version)?;
        let methods = serde_json::to_string(&request.methods)
            .map_err(|_| rusqlite_err("flow methods encoding failed"))?;
        let pin = request.source.pin().or(self.binding.as_ref());
        tx.execute(
            "UPDATE flow_entry_requests SET consumed=1 WHERE request_id=?1",
            [self.id],
        )?;
        tx.execute(
            "DELETE FROM flow_entry_grants WHERE flow_install_id=?1 AND flow_version=?2 AND flow_id=?3 \
             AND flow_code_hash=?4 AND provider=?5",
            params![request.flow.install_id, version, request.flow.flow_id, request.flow.code_hash, request.provider],
        )?;
        tx.execute(
            "INSERT INTO flow_entry_grants (grant_id, flow_install_id, flow_version, flow_id, flow_code_hash, provider, name, \
             host, path_prefix, methods, connect_ref, credential_id, incarnation, fingerprint, location, granted_at_ms, envelope_sha256, card_ref, bound_at_request, provenance) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,'card')",
            params![id, request.flow.install_id, version, request.flow.flow_id, request.flow.code_hash, request.provider,
                request.name, request.host, request.path_prefix, methods, request.source.connection(), pin.map(|pin| &pin.id),
                pin.map(|pin| &pin.incarnation), pin.map(|pin| &pin.fingerprint), request.location, now, envelope_hash, card_ref,
                request.source.bound_reference().is_some()],
        )?;
        if request.source.connection().is_some() {
            super::fleet_records::secrets::invalidate_connection_fence(
                tx,
                &request.flow,
                &request.name,
                &request.provider,
            )?;
        }
        let subject = pin
            .map(|pin| pin.id.clone())
            .unwrap_or_else(|| format!("secret-flow|{}", request.flow.install_id));
        append_audit_tx(
            tx,
            audit_key,
            &AuditRecord {
                op: AuditOp::SecretGrantCreate,
                credential_id: Some(subject),
                payload_hash: Some(envelope_hash.to_owned()),
                actor: actor.to_owned(),
                alarm: None,
            },
        )?;
        // A connection that had its key already was recorded as bound when it got the key.
        if let (Some(reference), Some(pin)) =
            (request.source.signed_reference(), self.binding.as_ref())
        {
            crate::store::flow_entries::audit_flow_binding(
                tx,
                audit_key,
                pin,
                FlowBindingSubject {
                    provider: &request.provider,
                    reference,
                    flow: &request.flow,
                    name: &request.name,
                },
                actor,
            )?;
        }
        Ok(())
    }
}

impl EncryptedStore {
    /// Validate the request named by the envelope and the material fingerprint kept on the row.
    /// Committers must call this inside their write transaction before `apply`.
    pub(super) fn check_entry_approval<'a>(
        &self,
        conn: &Connection,
        envelope: &ApprovalEnvelope,
        item: &'a ApprovalItem,
        member: Option<&str>,
        catalog: ProviderCatalog<'_>,
        now: i64,
    ) -> EntryResult<CheckedEntryApproval<'a>> {
        let invalid = || EntryFlowError::from(SecretError::ApprovalInvalid);
        let Some(p) = PendingEntry::read(conn, &item.request_id)? else {
            return Ok(Err(invalid()));
        };
        let issued = envelope.issued_at_ms as i64;
        if p.consumed
            || now >= p.expiry
            || issued
                < p.expiry - FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS - SECRET_ISSUE_SKEW_LIMIT_MS
            || issued >= p.expiry
            || now.abs_diff(issued) > SECRET_ISSUE_SKEW_LIMIT_MS as u64
            || envelope.decision != "allow"
            || envelope.duration != "version"
            || envelope.grant_expires_at_ms != 0
            || member != Some(p.member.as_str())
            || phone::hex(&payload_hash(&p.bytes)) != item.statement_sha256
        {
            return Ok(Err(invalid()));
        }
        let fleet = permission_mode_is_fleet(conn)?;
        let matches_mode = |fleet| {
            p.request
                .statement(&item.request_id, &p.member, p.expiry, fleet)
                .as_ref()
                == Ok(&p.bytes)
        };
        if !matches_mode(fleet) {
            return Ok(Err(if !fleet && matches_mode(true) {
                EntryFlowError::ModeChanged
            } else {
                invalid()
            }));
        }
        let request = p.request;
        // A request from before the vault kept the reference would replace a connection's
        // working grant with one that is never released. The automation has to ask again.
        if !local_grant_serves(fleet, request.source.connection().is_some()) {
            return Ok(Err(invalid()));
        }
        let binding = request.binding(self, conn)?;
        let pin = request.source.pin().or(binding.as_ref());
        let Some(provider) = FlowProvider::by_key(catalog, &request.provider)
            .filter(|provider| provider.allows_signed_use(&request.host, &request.location))
        else {
            return Ok(Err(EntryFlowError::ProviderNotFlowUsable));
        };
        if let Some(pin) = pin {
            if self.flow_pin_is_replaced(conn, pin)? {
                return Ok(Err(EntryFlowError::CredentialReplaced));
            }
            if FlowProvider::for_entry(catalog, &pin.id, provider.kind)
                .is_none_or(|row| row.key != provider.key)
            {
                return Ok(Err(EntryFlowError::ProviderNotFlowUsable));
            }
        }
        if self.check_entry_grant_conflict(
            conn,
            &request.flow,
            &request.provider,
            &request.name,
            request.source.grant_source(binding.as_ref()),
        )? {
            return Ok(Err(EntryFlowError::GrantConflict));
        }
        Ok(Ok(CheckedEntryApproval {
            id: &item.request_id,
            request,
            binding,
            provider,
        }))
    }
}
