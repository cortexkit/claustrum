//! A flow that asks by provider or exact credential id uses only entry grants.
use super::flow_entries::{EntryFlowError, EntryPin, FlowProvider, TOKEN_SCOPE_MAX_ENTRY_BYTES};
use super::store_agent_secrets::phone;
use super::*;
use crate::agent_secret::{FlowIdentity, SecretError, SecretSender};
use crate::catalog::ProviderCatalog;
use crate::fleet_record_guard::{fleet_flow_holder_matches, FleetRecordGuard, FleetSecretUse};
use crate::secret::SecretString;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fleet_records::{secrets::SecretPin, FleetRecordTransaction, RecordKey};
use rusqlite::{params, Connection, Transaction};
use serde_json::{json, Value};

pub enum EntryFlowUseSelector {
    Provider(String),
    Credential(String),
}

pub struct EntryFlowUse {
    pub selector: EntryFlowUseSelector,
    pub flow: FlowIdentity,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: Option<SecretString>,
    pub method: String,
}

struct Grant {
    id: String,
    provider: String,
    host: String,
    prefix: String,
    methods: Vec<String>,
    location: String,
    pin: Option<EntryPin>,
    first: bool,
    source: GrantSource,
}

#[derive(PartialEq, Eq)]
enum GrantSource {
    Local,
    Fleet {
        machine: String,
        key: RecordKey,
        row_key: String,
    },
}

fn not_found() -> EntryFlowError {
    SecretError::NotFound.into()
}

fn store_error(_: impl std::fmt::Debug) -> EntryFlowError {
    SecretError::StoreError.into()
}

fn methods(raw: &str) -> rusqlite::Result<Vec<String>> {
    serde_json::from_str(raw).map_err(|_| rusqlite_err("invalid entry grant method list"))
}

pub(in crate::store) fn flow_release_provider(
    catalog: ProviderCatalog<'_>,
    provider: &str,
    pin: Option<&EntryPin>,
) -> Option<FlowProvider> {
    FlowProvider::by_key(catalog, provider).filter(|provider| {
        pin.is_none_or(|pin| {
            FlowProvider::for_entry(catalog, &pin.id, provider.kind)
                .is_some_and(|row| row.key == provider.key)
        })
    })
}

/// Whether a grant stored on this vault can serve in its permission mode. With fleet
/// permissions a saved key is served from a signed record, and only a connection keeps its
/// grant here; the reference is what marks one. Approval, release and install status all ask
/// this, so status never reports a grant as usable that release would not accept.
pub(in crate::store) fn local_grant_serves(fleet: bool, has_reference: bool) -> bool {
    !fleet || has_reference
}

fn entry_grants(
    conn: &Connection,
    call: &EntryFlowUse,
    fleet: bool,
) -> rusqlite::Result<Vec<Grant>> {
    let (column, value) = match &call.selector {
        EntryFlowUseSelector::Provider(key) => ("provider", key),
        EntryFlowUseSelector::Credential(id) => ("credential_id", id),
    };
    let mut statement = conn.prepare(&format!("SELECT grant_id,host,path_prefix,methods,location,credential_id,incarnation,fingerprint,replaced,first_released,provider,connect_ref IS NOT NULL \
         FROM flow_entry_grants WHERE flow_install_id=?1 AND flow_version=?2 AND flow_id=?3 \
         AND flow_code_hash=?4 AND {column}=?5"))?;
    let rows = statement.query_map(
        params![
            call.flow.install_id,
            sql_i64(call.flow.version)?,
            call.flow.flow_id,
            call.flow.code_hash,
            value
        ],
        |r| {
            if !local_grant_serves(fleet, r.get(11)?) {
                return Ok(None);
            }
            Ok(Some(Grant {
                id: r.get(0)?,
                provider: r.get(10)?,
                host: r.get(1)?,
                prefix: r.get(2)?,
                methods: methods(&r.get::<_, String>(3)?)?,
                location: r.get(4)?,
                pin: EntryPin::read_optional(r, 5)?,
                first: r.get(9)?,
                source: GrantSource::Local,
            }))
        },
    )?;
    rows.filter_map(Result::transpose).collect()
}

fn fleet_entry_grants(
    records: &FleetRecordTransaction<'_, '_>,
    call: &EntryFlowUse,
    machine: &str,
    now: i64,
) -> rusqlite::Result<Vec<Grant>> {
    FleetRecordGuard::new(machine.into())
        .fleet_secret_use_candidates(records, sql_u64_time(now)?, |_, row| {
            row.subject["kind"] == "credential"
                && fleet_flow_holder_matches(row, &call.flow, machine)
        })?
        .into_iter()
        .filter_map(|state| {
            let matched = match &call.selector {
                EntryFlowUseSelector::Provider(key) => {
                    state.resolved_provider.as_ref() == Some(key)
                }
                EntryFlowUseSelector::Credential(id) => {
                    signed_credential_id(&state) == Some(id.as_str())
                }
            };
            matched.then(|| Grant::from_fleet(state, machine))
        })
        .collect()
}

fn sql_u64_time(now: i64) -> rusqlite::Result<u64> {
    u64::try_from(now).map_err(|_| rusqlite_err("invalid release time"))
}

fn signed_credential_id(state: &FleetSecretUse) -> Option<&str> {
    state.row.subject["id"]
        .as_str()?
        .strip_prefix("credential:")
}

impl Grant {
    fn is_gated(&self, conn: &Connection, store: &EncryptedStore) -> rusqlite::Result<bool> {
        if let GrantSource::Fleet { key, .. } = &self.source {
            return grant_revoke_barrier::fleet_grant_is_gated(conn, store, key);
        }
        if !store.grant_revoke_barrier().is_closed() {
            return Ok(false);
        }
        let provenance: String = conn.query_row(
            "SELECT provenance FROM flow_entry_grants WHERE grant_id=?1",
            [&self.id],
            |r| r.get(0),
        )?;
        Ok(grant_revoke_barrier::lasting_grant_is_gated(&provenance))
    }

    fn from_fleet(state: FleetSecretUse, machine: &str) -> rusqlite::Result<Self> {
        let target = &state.destination.r#use;
        let field = |name| {
            target[name]
                .as_str()
                .map(str::to_owned)
                .ok_or(rusqlite::Error::InvalidQuery)
        };
        let SecretPin::Credential(pin) = &state.pin else {
            return Err(rusqlite::Error::InvalidQuery);
        };
        if signed_credential_id(&state) != Some(pin.id.as_str()) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(Self {
            id: state.key.id.clone(),
            provider: state
                .resolved_provider
                .ok_or(rusqlite::Error::InvalidQuery)?,
            host: field("host")?,
            prefix: field("path_prefix")?,
            methods: state.methods.ok_or(rusqlite::Error::InvalidQuery)?,
            location: field("location")?,
            pin: Some(pin.clone()),
            first: state.first_released,
            source: GrantSource::Fleet {
                machine: machine.into(),
                key: state.key,
                row_key: state.row.row_key,
            },
        })
    }

    fn matches(&self, call: &EntryFlowUse) -> bool {
        call.scheme == "https"
            && call.port == 443
            && call.host == self.host
            && self.methods.contains(&call.method)
            && (self.prefix == "/"
                || call.path == self.prefix
                || call
                    .path
                    .strip_prefix(&self.prefix)
                    .is_some_and(|tail| tail.starts_with('/')))
    }
}

pub(super) struct EntryRelease<'a> {
    pub pin: EntryPin,
    grant: String,
    call: &'a EntryFlowUse,
    machine: Option<&'a str>,
    source: GrantSource,
}

impl EntryRelease<'_> {
    fn commit(
        &self,
        tx: &Transaction<'_>,
        store: &EncryptedStore,
        first: bool,
        now: i64,
    ) -> rusqlite::Result<()> {
        if !first {
            phone::audit(
                tx,
                &store.audit_key,
                AuditOp::SecretFirstRelease,
                Some(self.pin.id.clone()),
                SecretSender::Basal.actor(),
                &[
                    self.grant.as_bytes(),
                    self.pin.incarnation.as_bytes(),
                    self.call.flow.flow_id.as_bytes(),
                    self.call.flow.version.to_string().as_bytes(),
                ],
            )?;
        }
        match &self.source {
            GrantSource::Local => {
                tx.execute(
                    "UPDATE flow_entry_grants SET first_released=1,last_use_ms=?2 WHERE grant_id=?1",
                    params![self.grant, now],
                )?;
            }
            GrantSource::Fleet { key, row_key, .. } => FleetRecordTransaction::for_read(tx, store)
                .mark_secret_use(&key.id, row_key, now)?,
        }
        Ok(())
    }

    pub(super) fn recheck_and_commit(
        &self,
        tx: &Transaction<'_>,
        store: &EncryptedStore,
        now: i64,
    ) -> rusqlite::Result<Result<(), EntryFlowError>> {
        let records = FleetRecordTransaction::for_read(tx, store);
        let candidate = match entry_candidate(tx, &records, self.call, self.machine, now)? {
            Ok(candidate) => candidate,
            Err(error) => return Ok(Err(error)),
        };
        let Some(grant) = candidate.filter(|grant| {
            grant.id == self.grant && grant.source == self.source && grant.matches(self.call)
        }) else {
            return Ok(Err(match self.source {
                GrantSource::Local => not_found(),
                GrantSource::Fleet { .. } => EntryFlowError::CredentialReplaced,
            }));
        };
        if grant.is_gated(tx, store)? {
            return Ok(Err(EntryFlowError::GrantRevocationsPending));
        }
        if grant.pin.as_ref() != Some(&self.pin) || store.flow_pin_is_replaced(tx, &self.pin)? {
            return Ok(Err(EntryFlowError::CredentialReplaced));
        }
        self.commit(tx, store, grant.first, now)?;
        Ok(Ok(()))
    }
}

fn entry_candidate(
    conn: &Connection,
    records: &FleetRecordTransaction<'_, '_>,
    call: &EntryFlowUse,
    machine: Option<&str>,
    now: i64,
) -> rusqlite::Result<Result<Option<Grant>, EntryFlowError>> {
    let fleet = records.permission_mode_is_fleet()?;
    let mut local = entry_grants(conn, call, fleet)?;
    let mut candidates = if let (true, Some(machine)) = (fleet, machine) {
        fleet_entry_grants(records, call, machine, now)?
    } else {
        Vec::new()
    };
    if candidates.len() + local.len() > 1 {
        return Ok(Err(not_found()));
    }
    Ok(Ok(local.pop().or_else(|| candidates.pop())))
}

fn released(key: &[u8], location: &str) -> Value {
    json!({"status":"released", "kind":"agent_api_key", "key_b64url":URL_SAFE_NO_PAD.encode(key), "location":location})
}

enum Prepared<'a> {
    Static(Value),
    Token {
        release: Box<EntryRelease<'a>>,
        location: String,
    },
}

impl EncryptedStore {
    pub async fn use_flow_entry(
        &self,
        call: &EntryFlowUse,
        catalog: ProviderCatalog<'_>,
        clock: impl Fn() -> i64,
    ) -> Result<Value, EntryFlowError> {
        self.use_flow_entry_on_machine(call, catalog, None, clock)
            .await
    }

    pub async fn use_flow_entry_on_machine(
        &self,
        call: &EntryFlowUse,
        catalog: ProviderCatalog<'_>,
        machine: Option<&str>,
        clock: impl Fn() -> i64,
    ) -> Result<Value, EntryFlowError> {
        let mut subject = None;
        let result = self
            .use_flow_entry_inner(call, catalog, machine, &clock, &mut subject)
            .await;
        if let Err(error) = &result {
            if *error == EntryFlowError::GrantRevocationsPending {
                return result;
            }
            self.record_use_refusal_for_subject(
                SecretSender::Basal,
                subject.as_deref(),
                error.release_refusal_detail(),
            );
        }
        result
    }

    async fn use_flow_entry_inner(
        &self,
        call: &EntryFlowUse,
        catalog: ProviderCatalog<'_>,
        machine: Option<&str>,
        clock: &impl Fn() -> i64,
        subject: &mut Option<String>,
    ) -> Result<Value, EntryFlowError> {
        if call.flow.validate().is_err() {
            return Err(not_found());
        }
        let prepared = self
            .fenced_write(|tx| {
                let records = FleetRecordTransaction::for_read(tx, self);
                let grant = match entry_candidate(tx, &records, call, machine, clock())? {
                    Ok(Some(grant)) => grant,
                    Ok(None) => return Ok(Err(not_found())),
                    Err(error) => return Ok(Err(error)),
                };
                let from_fleet = matches!(grant.source, GrantSource::Fleet { .. });
                *subject = grant.pin.as_ref().map(|pin| pin.id.clone());
                if !grant.matches(call) {
                    return Ok(Err(not_found()));
                }
                if grant.is_gated(tx, self)? {
                    return Ok(Err(EntryFlowError::GrantRevocationsPending));
                }
                let provider = flow_release_provider(catalog, &grant.provider, grant.pin.as_ref())
                    .filter(|provider| {
                        from_fleet || provider.allows_signed_use(&grant.host, &grant.location)
                    });
                let Some(provider) = provider else {
                    return Ok(Err(EntryFlowError::ProviderNotFlowUsable));
                };
                let Some(pin) = grant.pin else {
                    return Ok(Err(EntryFlowError::NeedsConnect(None)));
                };
                let record = match self.flow_release_entry(tx, &pin, provider.kind)? {
                    Ok(record) => record,
                    Err(error) => return Ok(Err(error)),
                };
                if let GrantSource::Fleet { key, row_key, .. } = &grant.source {
                    if provider.kind == CredentialKind::TokenKey && !token_scope_fits(call) {
                        return Ok(Err(EntryFlowError::ScopeInvalid));
                    }
                    // Catalog drift only holds a row if this call is within its signed target
                    // and the provider, association, and current credential are otherwise valid.
                    if !provider.allows_signed_use(&grant.host, &grant.location) {
                        records.hold_changed_secret_use(&key.id, row_key)?;
                        return Ok(Err(EntryFlowError::ProviderNotFlowUsable));
                    }
                }
                let release = EntryRelease {
                    pin,
                    grant: grant.id,
                    call,
                    machine,
                    source: grant.source,
                };
                if provider.kind == CredentialKind::TokenKey {
                    return Ok(Ok(Prepared::Token {
                        release: Box::new(release),
                        location: grant.location,
                    }));
                }
                release.commit(tx, self, grant.first, clock())?;
                Ok(Ok(Prepared::Static(released(
                    record.payload.expose(),
                    &grant.location,
                ))))
            })
            .map_err(store_error)??;
        let (release, location) = match prepared {
            Prepared::Static(reply) => return Ok(reply),
            Prepared::Token { release, location } => (release, location),
        };
        if !token_scope_fits(call) {
            return Err(EntryFlowError::ScopeInvalid);
        }
        let mut scope = Zeroizing::new(vec![format!("{} {}", call.method, call.path)]);
        if let Some(query) = &call.query {
            scope[0].push('?');
            scope[0].push_str(query.expose());
        }
        let token = self
            .read_flow_token(catalog, &release, &scope, clock)
            .await?;
        Ok(released(&token.token, &location))
    }

    pub(in crate::store) fn flow_release_entry(
        &self,
        conn: &Connection,
        pin: &EntryPin,
        kind: CredentialKind,
    ) -> rusqlite::Result<Result<VaultRecord, EntryFlowError>> {
        let Some((current, record, state)) = self.local_flow_entry_record(conn, &pin.id, false)?
        else {
            return Ok(Err(EntryFlowError::CredentialReplaced));
        };
        if *pin != current || record.kind != kind {
            return Ok(Err(EntryFlowError::CredentialReplaced));
        }
        if state != RecordState::Active.as_str() {
            return Ok(Err(EntryFlowError::CredentialUnavailable));
        }
        Ok(Ok(record))
    }
}

fn token_scope_fits(call: &EntryFlowUse) -> bool {
    let query_len = call
        .query
        .as_ref()
        .map_or(0, |query| 1 + query.expose().len());
    call.method.len() + 1 + call.path.len() + query_len <= TOKEN_SCOPE_MAX_ENTRY_BYTES
}

pub(super) fn entry_permission_rows(conn: &Connection) -> rusqlite::Result<Vec<Value>> {
    conn.prepare(
        "SELECT grant_id,flow_id,flow_version,flow_install_id,provider,credential_id,host,path_prefix,\
         methods,granted_at_ms,card_ref,last_use_ms FROM flow_entry_grants ORDER BY grant_id",
    )?.query_map([], |r| {
        let provider: String = r.get(4)?;
        let entry: Option<String> = r.get(5)?;
        let display = FlowProvider::by_key(crate::catalog::PROVIDER_CATALOG, &provider)
            .map_or(provider.as_str(), |row| row.display_name);
        let label = match entry {
            Some(id) => format!("{display} key {id}"),
            None => format!("{display} key connected on this card"),
        };
        let host: String = r.get(6)?;
        let prefix: String = r.get(7)?;
        let version: u64 = get_sql_uint(r, 2)?;
        let mut row = json!({
            "id":r.get::<_,String>(0)?,
            "holder":{"kind":"flow", "flow_id":r.get::<_,String>(1)?, "flow_version":version, "flow_install_id":r.get::<_,String>(3)?},
            "module":"claustrum", "subject_label":label, "scope":"api_key", "scope_label":format!("use {label} on {host}{prefix}"),
            "methods":methods(&r.get::<_, String>(8)?)?, "granted_at_ms":r.get::<_,i64>(9)?,
        });
        if let Some(card) = r.get::<_,Option<String>>(10)? {
            row["card_ref"] = json!(card);
        }
        if let Some(last_use) = r.get::<_,Option<i64>>(11)? {
            row["last_use_ms"] = json!(last_use);
        }
        Ok(row)
    })?.collect()
}

struct RevokedGrant {
    id: String,
    entry: Option<String>,
    incarnation: Option<String>,
    flow_id: String,
    version: u64,
}

impl RevokedGrant {
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            entry: r.get(1)?,
            incarnation: r.get(2)?,
            flow_id: r.get(3)?,
            version: get_sql_uint(r, 4)?,
        })
    }

    fn audit(self, tx: &Transaction<'_>, key: &[u8; 32], actor: &str) -> rusqlite::Result<()> {
        phone::audit(
            tx,
            key,
            AuditOp::SecretGrantRevoke,
            self.entry,
            actor,
            &[
                self.id.as_bytes(),
                self.incarnation.as_deref().unwrap_or_default().as_bytes(),
                self.flow_id.as_bytes(),
                self.version.to_string().as_bytes(),
            ],
        )
    }
}

pub(super) fn revoke_entry_grant(
    tx: &Transaction<'_>,
    key: &[u8; 32],
    id: &str,
    actor: &str,
) -> rusqlite::Result<bool> {
    let grant = tx.query_row(
        "DELETE FROM flow_entry_grants WHERE grant_id=?1 RETURNING grant_id,credential_id,incarnation,flow_id,flow_version",
        [id], RevokedGrant::read,
    ).optional()?;
    if let Some(grant) = grant {
        grant.audit(tx, key, actor)?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn revoke_entry_flow(
    tx: &Transaction<'_>,
    key: &[u8; 32],
    install: &str,
    version: Option<i64>,
) -> rusqlite::Result<usize> {
    let dropped = tx.prepare(
        "DELETE FROM flow_entry_grants WHERE flow_install_id=?1 AND (?2 IS NULL OR flow_version=?2) \
         RETURNING grant_id,credential_id,incarnation,flow_id,flow_version",
    )?.query_map(params![install, version], RevokedGrant::read)?.collect::<rusqlite::Result<Vec<_>>>()?;
    let count = dropped.len();
    for grant in dropped {
        grant.audit(tx, key, SecretSender::Basal.actor())?;
    }
    tx.execute(
        "DELETE FROM flow_entry_requests WHERE flow_install_id=?1 AND (?2 IS NULL OR flow_version=?2)",
        params![install, version],
    )?;
    Ok(count)
}
