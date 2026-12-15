//! A flow that asks by provider or exact credential id uses only entry grants.
use super::flow_entries::{EntryFlowError, EntryPin, FlowProvider, TOKEN_SCOPE_MAX_ENTRY_BYTES};
use super::store_agent_secrets::phone;
use super::*;
use crate::agent_secret::{FlowIdentity, SecretError, SecretSender};
use crate::catalog::ProviderCatalog;
use crate::secret::SecretString;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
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

fn entry_grant(conn: &Connection, call: &EntryFlowUse) -> rusqlite::Result<Option<Grant>> {
    let (column, value) = match &call.selector {
        EntryFlowUseSelector::Provider(key) => ("provider", key),
        EntryFlowUseSelector::Credential(id) => ("credential_id", id),
    };
    conn.query_row(
        &format!("SELECT grant_id,host,path_prefix,methods,location,credential_id,incarnation,fingerprint,replaced,first_released,provider \
         FROM flow_entry_grants WHERE flow_install_id=?1 AND flow_version=?2 AND flow_id=?3 \
         AND flow_code_hash=?4 AND {column}=?5"),
        params![call.flow.install_id, sql_i64(call.flow.version)?, call.flow.flow_id, call.flow.code_hash, value],
        |r| Ok(Grant {
            id: r.get(0)?,
            provider: r.get(10)?,
            host: r.get(1)?,
            prefix: r.get(2)?,
            methods: methods(&r.get::<_, String>(3)?)?,
            location: r.get(4)?,
            pin: EntryPin::read_optional(r, 5)?,
            first: r.get(9)?,
        }),
    ).optional()
}

impl Grant {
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
    flow: &'a FlowIdentity,
}

impl EntryRelease<'_> {
    fn commit(
        &self,
        tx: &Transaction<'_>,
        key: &[u8; 32],
        first: bool,
        now: i64,
    ) -> rusqlite::Result<()> {
        if !first {
            phone::audit(
                tx,
                key,
                AuditOp::SecretFirstRelease,
                Some(self.pin.id.clone()),
                SecretSender::Basal.actor(),
                &[
                    self.grant.as_bytes(),
                    self.pin.incarnation.as_bytes(),
                    self.flow.flow_id.as_bytes(),
                    self.flow.version.to_string().as_bytes(),
                ],
            )?;
        }
        tx.execute(
            "UPDATE flow_entry_grants SET first_released=1,last_use_ms=?2 WHERE grant_id=?1",
            params![self.grant, now],
        )?;
        Ok(())
    }

    pub(super) fn recheck_and_commit(
        &self,
        tx: &Transaction<'_>,
        store: &EncryptedStore,
        now: i64,
    ) -> rusqlite::Result<Result<(), EntryFlowError>> {
        let grant = tx.query_row(
            "SELECT credential_id,incarnation,fingerprint,replaced,first_released FROM flow_entry_grants WHERE grant_id=?1",
            [&self.grant],
            |r| Ok((EntryPin::read_optional(r, 0)?, r.get(4)?)),
        ).optional()?;
        let Some((pin, first)) = grant else {
            return Ok(Err(not_found()));
        };
        if pin.as_ref() != Some(&self.pin) || store.flow_pin_is_replaced(tx, &self.pin)? {
            return Ok(Err(EntryFlowError::CredentialReplaced));
        }
        self.commit(tx, &store.audit_key, first, now)?;
        Ok(Ok(()))
    }
}

fn released(key: &[u8], location: &str) -> Value {
    json!({"status":"released", "kind":"agent_api_key", "key_b64url":URL_SAFE_NO_PAD.encode(key), "location":location})
}

enum Prepared<'a> {
    Static(Value),
    Token {
        release: EntryRelease<'a>,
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
        let mut subject = None;
        let result = self
            .use_flow_entry_inner(call, catalog, &clock, &mut subject)
            .await;
        if let Err(error) = &result {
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
        clock: &impl Fn() -> i64,
        subject: &mut Option<String>,
    ) -> Result<Value, EntryFlowError> {
        if call.flow.validate().is_err() {
            return Err(not_found());
        }
        let prepared = self
            .fenced_write(|tx| {
                let Some(grant) = entry_grant(tx, call)? else {
                    return Ok(Err(not_found()));
                };
                *subject = grant.pin.as_ref().map(|pin| pin.id.clone());
                if !grant.matches(call) {
                    return Ok(Err(not_found()));
                }
                let provider = FlowProvider::by_key(catalog, &grant.provider).filter(|provider| {
                    provider.allows_signed_use(&grant.host, &grant.location)
                        && grant.pin.as_ref().is_none_or(|pin| {
                            FlowProvider::for_entry(catalog, &pin.id, provider.kind)
                                .is_some_and(|row| row.key == provider.key)
                        })
                });
                let Some(provider) = provider else {
                    return Ok(Err(EntryFlowError::ProviderNotFlowUsable));
                };
                let Some(pin) = grant.pin else {
                    return Ok(Err(EntryFlowError::NeedsConnect(None)));
                };
                let Some((current, record, state)) =
                    self.local_flow_entry_record(tx, &pin.id, false)?
                else {
                    return Ok(Err(EntryFlowError::CredentialReplaced));
                };
                if pin != current || record.kind != provider.kind {
                    return Ok(Err(EntryFlowError::CredentialReplaced));
                }
                if state != RecordState::Active.as_str() {
                    return Ok(Err(EntryFlowError::CredentialUnavailable));
                }
                let release = EntryRelease {
                    pin,
                    grant: grant.id,
                    flow: &call.flow,
                };
                if provider.kind == CredentialKind::TokenKey {
                    return Ok(Ok(Prepared::Token {
                        release,
                        location: grant.location,
                    }));
                }
                release.commit(tx, &self.audit_key, grant.first, clock())?;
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
        let query_len = call
            .query
            .as_ref()
            .map_or(0, |query| 1 + query.expose().len());
        if call.method.len() + 1 + call.path.len() + query_len > TOKEN_SCOPE_MAX_ENTRY_BYTES {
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
