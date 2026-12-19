//! Provider-token serving, separate from credential refresh and record versions.

use super::*;
use super::{flow_entries::EntryFlowError, flow_entry_release::EntryRelease};
use crate::agent_secret::{SecretError, SecretSender};
use crate::catalog::{CatalogKeyKind, ProviderCatalog};
use claustrum_providers::token_key::{self, MintedToken};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::watch;

#[cfg(test)]
#[path = "store_token_serving_tests.rs"]
mod tests;

// THRESHOLD: token reuse requires strictly more time than this floor.
const TOKEN_REUSE_MIN_MS: i64 = 300_000;
// THRESHOLD: reject oversized demands without a mint attempt.
const TOKEN_MAX_MIN_TTL_MS: i64 = 1_080_000;
// THRESHOLD: narrowed tokens kept per credential and across the vault.
const TOKEN_NARROWED_MAX_PER_ID: usize = 64;
// THRESHOLD: vault-wide narrowed-token capacity.
const TOKEN_NARROWED_MAX_TOTAL: usize = 1024;
// THRESHOLD: mints allowed per credential in the sliding window.
const TOKEN_MINT_LIMIT_PER_WINDOW: usize = 60;
// THRESHOLD: a mint drops out of the sliding window at equality.
const TOKEN_MINT_WINDOW_LIMIT_MS: i64 = 60_000;

pub struct TokenKeyReadRequest<'a> {
    pub id: &'a str,
    pub incarnation: &'a str,
    /// Sorted, distinct scope entries validated by the admitting route.
    pub scope: Option<&'a [String]>,
    pub min_ttl_ms: Option<i64>,
    pub force_refresh: bool,
    pub settings_only: bool,
    pub actor: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenKeyReadError {
    NotFound,
    NeedsReauth,
    Corrupt,
    VaultLocked,
    Failed,
    TtlUnsatisfiable,
    RateLimited,
}

impl From<StoreOpError> for TokenKeyReadError {
    fn from(error: StoreOpError) -> Self {
        match error {
            StoreOpError::NotFound => Self::NotFound,
            StoreOpError::NeedsReauth => Self::NeedsReauth,
            StoreOpError::Decrypt(envelope::EnvelopeError::KeyMismatch { .. }) => Self::VaultLocked,
            StoreOpError::Quarantined | StoreOpError::Corrupt(_) | StoreOpError::Decrypt(_) => {
                Self::Corrupt
            }
            _ => Self::Failed,
        }
    }
}

pub struct TokenKeyReply {
    pub token: Zeroizing<Vec<u8>>,
    pub expires_at_ms: i64,
    pub record_version: u64,
}

#[derive(Clone)]
struct Token {
    jwt: Arc<Zeroizing<Vec<u8>>>,
    expires_at_ms: i64,
}

impl Token {
    fn reusable(&self, now: i64, min_ttl_ms: Option<i64>) -> bool {
        self.expires_at_ms.saturating_sub(now) > TOKEN_REUSE_MIN_MS.max(min_ttl_ms.unwrap_or(0))
    }
}

#[derive(Clone, Hash, Eq, PartialEq)]
struct Key {
    id: String,
    incarnation: String,
    scope: Option<Vec<String>>,
}

// Scope can contain a flow's raw query. It must not be printed or stored.
impl Key {
    fn new(read: &TokenKeyReadRequest<'_>) -> Self {
        Self {
            id: read.id.into(),
            incarnation: read.incarnation.into(),
            scope: read.scope.map(<[String]>::to_vec),
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        if let Some(scope) = &mut self.scope {
            scope.zeroize();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Latch {
    AwaitingMint,
    MintCommitted,
}

#[derive(Clone)]
enum PublishedMint {
    Complete(Result<Token, TokenKeyReadError>),
    Retry,
}

enum TokenServeError {
    Token(TokenKeyReadError),
    Entry(EntryFlowError),
}

impl From<TokenKeyReadError> for TokenServeError {
    fn from(error: TokenKeyReadError) -> Self {
        Self::Token(error)
    }
}

impl From<StoreOpError> for TokenServeError {
    fn from(error: StoreOpError) -> Self {
        Self::Token(error.into())
    }
}

#[derive(Default)]
pub(super) struct TokenRuntime {
    // Front is least recently used. The caps make a linear lookup bounded.
    narrowed: VecDeque<(Key, Token)>,
    flights: HashMap<Key, watch::Receiver<Option<PublishedMint>>>,
    rate: HashMap<String, Vec<i64>>,
    latches: HashMap<String, (String, Latch)>,
    #[cfg(any(test, feature = "test-support"))]
    before_commit: Option<Box<dyn FnOnce() + Send>>,
}

impl TokenRuntime {
    fn lookup(&mut self, key: &Key, now: i64, min_ttl_ms: Option<i64>) -> Option<Token> {
        let index = self
            .narrowed
            .iter()
            .position(|(existing, _)| existing == key)?;
        let entry = self.narrowed.remove(index)?;
        if !entry.1.reusable(now, min_ttl_ms) {
            return None;
        }
        let hit = entry.1.clone();
        self.narrowed.push_back(entry);
        Some(hit)
    }

    fn keep(&mut self, key: Key, token: Token) {
        self.narrowed.retain(|(existing, _)| existing != &key);
        let mut same_id = self
            .narrowed
            .iter()
            .enumerate()
            .filter(|(_, (k, _))| k.id == key.id);
        if let Some((oldest, _)) = same_id.next() {
            if same_id.count() + 1 >= TOKEN_NARROWED_MAX_PER_ID {
                self.narrowed.remove(oldest);
            }
        }
        if self.narrowed.len() >= TOKEN_NARROWED_MAX_TOTAL {
            self.narrowed.pop_front();
        }
        self.narrowed.push_back((key, token));
    }

    fn drop_tokens(&mut self, id: &str, retain_incarnation: Option<&str>) {
        self.narrowed
            .retain(|(k, _)| k.id != id || Some(k.incarnation.as_str()) == retain_incarnation);
    }

    fn can_mint(&mut self, id: &str, now: i64) -> bool {
        self.rate.retain(|_, times| {
            times.retain(|&time| now.saturating_sub(time) < TOKEN_MINT_WINDOW_LIMIT_MS);
            !times.is_empty()
        });
        let committed = self.rate.get(id).map_or(0, Vec::len);
        let in_flight = self.flights.keys().filter(|key| key.id == id).count();
        committed + in_flight < TOKEN_MINT_LIMIT_PER_WINDOW
    }
}

fn active(state: RecordState) -> Result<(), StoreOpError> {
    match state {
        RecordState::Active => Ok(()),
        RecordState::NeedsReauth | RecordState::Retired => Err(StoreOpError::NeedsReauth),
        RecordState::Corrupt => Err(StoreOpError::Quarantined),
    }
}

fn stored_token_binding(id: &str, incarnation: &str) -> String {
    // NUL separates the synthetic namespace and its parts from every credential id.
    format!("\0stored-token:{id}\0{incarnation}")
}

fn token_row_state(
    conn: &rusqlite::Connection,
    id: &str,
    incarnation: &str,
) -> rusqlite::Result<Result<(RecordState, u64), StoreOpError>> {
    let row = conn.query_row(
        "SELECT state, record_version FROM credentials WHERE credential_id = ?1 AND incarnation = ?2",
        rusqlite::params![id, incarnation],
        |r| Ok((RecordState::from_str(&r.get::<_, String>(0)?), get_sql_uint(r, 1)?)),
    ).optional()?;
    Ok(row.ok_or(StoreOpError::NotFound))
}

impl EncryptedStore {
    #[cfg(test)]
    pub(crate) fn before_token_commit(&self, hook: impl FnOnce() + Send + 'static) {
        self.token_runtime().before_commit = Some(Box::new(hook));
    }

    fn token_runtime(&self) -> std::sync::MutexGuard<'_, TokenRuntime> {
        self.token_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Discard just the old lifetime, leaving an already-served replacement alone.
    pub(super) fn prune_token_key_runtime(&self, id: &str) {
        if !id.starts_with("tokenkey:") {
            return;
        }
        let mut runtime = self.token_runtime();
        let meta = self.meta(id);
        let retain = match &meta {
            Ok(meta) if meta.state == RecordState::Active => meta.incarnation.as_deref(),
            Ok(_) | Err(StoreOpError::NotFound) => None,
            // A read failure is not proof that the active incarnation changed.
            Err(_) => return,
        };
        runtime.drop_tokens(id, retain);
        if runtime
            .latches
            .get(id)
            .is_some_and(|(incarnation, _)| Some(incarnation.as_str()) != retain)
        {
            runtime.latches.remove(id);
        }
    }

    /// Read the admitted kind, even when inactive. The id prefix is only a fast
    /// rejection: a legacy record under a reserved id is not a token key.
    fn token_key_record(
        &self,
        id: &str,
        incarnation: &str,
    ) -> Result<Option<VaultRecord>, StoreOpError> {
        if !id.starts_with("tokenkey:") {
            return Ok(None);
        }
        let (version, envelope) = self.store.with_read(|conn| {
            conn.query_row(
                "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1 AND incarnation = ?2",
                rusqlite::params![id, incarnation],
                |r| Ok((r.get(0)?, r.get::<_, Vec<u8>>(1)?)),
            ).optional()
        })?.ok_or(StoreOpError::NotFound)?;
        let record =
            super::credentials::open_credential_read_only(&self.key, id, version, &envelope)?;
        let record = VaultRecord::decode(&record).map_err(|_| StoreOpError::Quarantined)?;
        Ok((record.kind == CredentialKind::TokenKey).then_some(record))
    }

    fn token_state(&self, id: &str, incarnation: &str) -> Result<(RecordState, u64), StoreOpError> {
        self.store
            .with_read(|conn| token_row_state(conn, id, incarnation))?
    }

    pub fn is_token_key(&self, id: &str, incarnation: &str) -> Result<bool, StoreOpError> {
        Ok(self.token_key_record(id, incarnation)?.is_some())
    }

    fn read_stored_token(
        &self,
        id: &str,
        incarnation: &str,
    ) -> Result<Option<Token>, StoreOpError> {
        let row: Option<(i64, Vec<u8>)> = self.store.with_read(|conn| {
            conn.query_row(
                "SELECT exp_ms, sealed_token FROM stored_tokens WHERE credential_id = ?1 AND incarnation = ?2",
                rusqlite::params![id, incarnation],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).optional()
        })?;
        Ok(row.and_then(|(expires_at_ms, sealed)| {
            let jwt = envelope::open(
                &self.key,
                &sealed,
                &RecordBinding {
                    credential_id: &stored_token_binding(id, incarnation),
                    record_version: expires_at_ms as u64,
                },
            )
            .ok()?;
            Some(Token {
                jwt: Arc::new(jwt),
                expires_at_ms,
            })
        }))
    }

    /// Serve only the lifetime sampled by the caller before admission. `None`
    /// leaves an ordinary credential to the caller's existing serving path.
    pub async fn read_token_key(
        &self,
        catalog: ProviderCatalog<'_>,
        read: TokenKeyReadRequest<'_>,
        clock: impl Fn() -> i64,
    ) -> Result<Option<TokenKeyReply>, TokenKeyReadError> {
        self.read_token_key_inner(catalog, read, None, &clock)
            .await
            .map_err(|error| match error {
                TokenServeError::Token(error) => error,
                TokenServeError::Entry(_) => TokenKeyReadError::Failed,
            })
    }

    pub(super) async fn read_flow_token(
        &self,
        catalog: ProviderCatalog<'_>,
        release: &EntryRelease<'_>,
        scope: &[String],
        clock: &impl Fn() -> i64,
    ) -> Result<TokenKeyReply, EntryFlowError> {
        let read = TokenKeyReadRequest {
            id: &release.pin.id,
            incarnation: &release.pin.incarnation,
            scope: Some(scope),
            min_ttl_ms: None,
            force_refresh: false,
            settings_only: false,
            actor: SecretSender::Basal.actor(),
        };
        self.read_token_key_inner(catalog, read, Some(release), clock)
            .await
            .map_err(|error| match error {
                TokenServeError::Entry(error) => error,
                TokenServeError::Token(TokenKeyReadError::NotFound) => {
                    EntryFlowError::CredentialReplaced
                }
                TokenServeError::Token(
                    TokenKeyReadError::NeedsReauth | TokenKeyReadError::Corrupt,
                ) => EntryFlowError::CredentialUnavailable,
                TokenServeError::Token(TokenKeyReadError::RateLimited) => {
                    EntryFlowError::RateLimited
                }
                TokenServeError::Token(_) => SecretError::StoreError.into(),
            })?
            .ok_or(EntryFlowError::CredentialReplaced)
    }

    async fn read_token_key_inner(
        &self,
        catalog: ProviderCatalog<'_>,
        read: TokenKeyReadRequest<'_>,
        release: Option<&EntryRelease<'_>>,
        clock: &impl Fn() -> i64,
    ) -> Result<Option<TokenKeyReply>, TokenServeError> {
        let Some(record) = self.token_key_record(read.id, read.incarnation)? else {
            return Ok(None);
        };
        if read.settings_only {
            return Err(TokenKeyReadError::NotFound.into());
        }
        let provider = catalog
            .inventory_provider(read.id, None, CatalogKeyKind::TokenKey)
            .token_key
            .ok_or(TokenKeyReadError::NotFound)?;
        let key = Key::new(&read);
        let (token, committed_version) = loop {
            let decision = {
                let mut runtime = self.token_runtime();
                active(self.token_state(read.id, read.incarnation)?.0)?;
                if read
                    .min_ttl_ms
                    .is_some_and(|min| min > TOKEN_MAX_MIN_TTL_MS)
                {
                    return Err(TokenKeyReadError::TtlUnsatisfiable.into());
                }
                let now = clock();
                if let Some(flight) = runtime.flights.get(&key) {
                    Decision::Follow(flight.clone())
                } else {
                    let hit = if read.force_refresh {
                        None
                    } else if key.scope.is_some() {
                        runtime.lookup(&key, now, read.min_ttl_ms)
                    } else {
                        self.read_stored_token(read.id, read.incarnation)?
                            .filter(|token| token.reusable(now, read.min_ttl_ms))
                    };
                    if let Some(token) = hit {
                        Decision::Hit(token)
                    } else {
                        if !runtime.can_mint(read.id, now) {
                            return Err(TokenKeyReadError::RateLimited.into());
                        }
                        let (publish, wait) = watch::channel(None);
                        runtime.flights.insert(key.clone(), wait);
                        Decision::Mint { publish, now }
                    }
                }
            };

            match decision {
                Decision::Hit(token) => break (token, None),
                Decision::Follow(mut flight) => match flight
                    .wait_for(Option::is_some)
                    .await
                    .map_err(|_| TokenKeyReadError::Failed)?
                    .as_ref()
                    .ok_or(TokenKeyReadError::Failed)?
                    .clone()
                {
                    PublishedMint::Complete(result) => break (result?, None),
                    PublishedMint::Retry => continue,
                },
                Decision::Mint { publish, now } => {
                    // Signing is outside the runtime lock: another scope may sign, and
                    // a 401 is ordered against the commit, not against the start of signing.
                    let minted = mint_token(provider, &record, now, read.scope);
                    #[cfg(any(test, feature = "test-support"))]
                    {
                        let hook = self.token_runtime().before_commit.take();
                        if let Some(hook) = hook {
                            hook();
                        }
                    }
                    let mut runtime = self.token_runtime();
                    let outcome = minted.map_err(TokenServeError::from).and_then(|minted| {
                        self.commit_token_key_mint(&read, minted, release, clock())
                    });
                    if let Ok((token, _)) = &outcome {
                        runtime
                            .rate
                            .entry(read.id.to_owned())
                            .or_default()
                            .push(clock());
                        if let Some((incarnation, latch)) = runtime.latches.get_mut(read.id) {
                            if incarnation == read.incarnation {
                                *latch = Latch::MintCommitted;
                            }
                        }
                        if key.scope.is_some() {
                            runtime.keep(key.clone(), token.clone());
                        }
                    }
                    let shared = match &outcome {
                        Ok((token, _)) => PublishedMint::Complete(Ok(token.clone())),
                        Err(TokenServeError::Token(error)) => PublishedMint::Complete(Err(*error)),
                        // A flow's approval may have been revoked during signing. Other
                        // callers must use their own authorization instead of inheriting it.
                        Err(TokenServeError::Entry(_)) => PublishedMint::Retry,
                    };
                    publish.send_replace(Some(shared));
                    runtime.flights.remove(&key);
                    let (token, version) = outcome?;
                    break (token, release.map(|_| version));
                }
            }
        };

        let record_version = match (release, committed_version) {
            (_, Some(version)) => version,
            (Some(release), None) => self
                .fenced_write(|tx| {
                    let (state, version) = match token_row_state(tx, read.id, read.incarnation)? {
                        Ok(row) => row,
                        Err(error) => return Ok(Err(TokenServeError::from(error))),
                    };
                    if let Err(error) = active(state) {
                        return Ok(Err(TokenServeError::from(error)));
                    }
                    release
                        .recheck_and_commit(tx, self, clock())
                        .map(|result| result.map(|()| version).map_err(TokenServeError::Entry))
                })
                .map_err(StoreOpError::from)??,
            (None, None) => {
                let (state, version) = self.token_state(read.id, read.incarnation)?;
                active(state)?;
                version
            }
        };
        Ok(Some(TokenKeyReply {
            token: (*token.jwt).clone(),
            expires_at_ms: token.expires_at_ms,
            record_version,
        }))
    }

    fn commit_token_key_mint(
        &self,
        read: &TokenKeyReadRequest<'_>,
        minted: MintedToken,
        release: Option<&EntryRelease<'_>>,
        now: i64,
    ) -> Result<(Token, u64), TokenServeError> {
        let jwt = Zeroizing::new(minted.jwt.into_bytes());
        let expires_at_ms = minted.expires_at_ms;
        let sealed = if read.scope.is_none() {
            Some(
                envelope::seal(
                    &self.key,
                    &jwt,
                    &RecordBinding {
                        credential_id: &stored_token_binding(read.id, read.incarnation),
                        record_version: expires_at_ms as u64,
                    },
                )
                .map_err(|_| TokenKeyReadError::Failed)?,
            )
        } else {
            None
        };
        let mut audit_id = read.id.to_owned();
        if let Some(scope) = read.scope {
            let paths: Vec<_> = scope
                .iter()
                .map(|entry| {
                    entry
                        .split_once('?')
                        .map_or(entry.as_str(), |(path, _)| path)
                })
                .collect();
            audit_id.push_str("|scope:");
            audit_id
                .push_str(&serde_json::to_string(&paths).map_err(|_| TokenKeyReadError::Failed)?);
        }
        let claims = Zeroizing::new(minted.claims_json);
        let payload_hash = hex32(&audit::payload_fingerprint(&self.audit_key, &claims));
        let version = self.fenced_write(|tx| {
            let (state, version) = match token_row_state(tx, read.id, read.incarnation)? {
                Ok(row) => row,
                Err(error) => return Ok(Err(TokenServeError::from(error))),
            };
            if let Err(error) = active(state) {
                return Ok(Err(TokenServeError::from(error)));
            }
            if let Some(release) = release {
                if let Err(error) = release.recheck_and_commit(tx, self, now)? {
                    return Ok(Err(TokenServeError::Entry(error)));
                }
            }
            if let Some(sealed) = sealed {
                tx.execute(
                    "INSERT INTO stored_tokens (credential_id, incarnation, exp_ms, sealed_token) VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT(credential_id) DO UPDATE SET incarnation = excluded.incarnation, \
                         exp_ms = excluded.exp_ms, sealed_token = excluded.sealed_token",
                    rusqlite::params![read.id, read.incarnation, expires_at_ms, sealed],
                )?;
            }
            append_audit_tx(tx, &self.audit_key, &AuditRecord {
                op: AuditOp::TokenKeyMint,
                credential_id: Some(audit_id),
                payload_hash: Some(payload_hash),
                actor: read.actor.to_owned(),
                alarm: None,
            })?;
            Ok(Ok(version))
        }).map_err(StoreOpError::from)??;
        Ok((
            Token {
                jwt: Arc::new(jwt),
                expires_at_ms,
            },
            version,
        ))
    }

    /// Return whether the token-key report path handled this credential.
    pub fn report_token_key_auth_failure(
        &self,
        id: &str,
        incarnation: &str,
        version: u64,
        provider_status: u16,
        actor: &str,
        clock: impl FnOnce() -> i64,
    ) -> Result<bool, TokenKeyReadError> {
        if self.token_key_record(id, incarnation)?.is_none() {
            return Ok(false);
        }
        let mut runtime = self.token_runtime();
        let (state, current_version) = self.token_state(id, incarnation)?;
        if provider_status != 401 || version != current_version || state != RecordState::Active {
            return Ok(true);
        }
        let latch = runtime
            .latches
            .get(id)
            .filter(|(pinned, _)| pinned == incarnation)
            .map(|(_, latch)| *latch);
        if latch == Some(Latch::AwaitingMint) {
            return Ok(true);
        }
        let applied = self.fenced_write_or_refuse(|tx| {
            let current = match token_row_state(tx, id, incarnation)? {
                Ok(row) => row,
                Err(error) => return Ok(Err(error)),
            };
            if current != (RecordState::Active, version) {
                return Ok(Ok(false));
            }
            tx.execute("DELETE FROM stored_tokens WHERE credential_id = ?1", [id])?;
            if latch == Some(Latch::MintCommitted) {
                tx.execute(
                    "UPDATE credentials SET state = 'needs_reauth', updated_at_ms = ?2 WHERE credential_id = ?1",
                    rusqlite::params![id, clock()],
                )?;
                append_audit_tx(tx, &self.audit_key, &AuditRecord {
                    op: AuditOp::ReportAuthFailure,
                    credential_id: Some(id.to_owned()),
                    payload_hash: None,
                    actor: actor.to_owned(),
                    alarm: None,
                })?;
            }
            Ok(Ok(true))
        })?;
        if applied {
            runtime.drop_tokens(id, None);
            if latch.is_none() {
                runtime
                    .latches
                    .insert(id.to_owned(), (incarnation.to_owned(), Latch::AwaitingMint));
            } else {
                runtime.latches.remove(id);
            }
        }
        Ok(true)
    }
}

enum Decision {
    Hit(Token),
    Follow(watch::Receiver<Option<PublishedMint>>),
    Mint {
        publish: watch::Sender<Option<PublishedMint>>,
        now: i64,
    },
}

fn mint_token(
    provider: &crate::catalog::TokenKeyProvider,
    record: &VaultRecord,
    now: i64,
    scope: Option<&[String]>,
) -> Result<MintedToken, TokenKeyReadError> {
    let mut fields: BTreeMap<String, String> =
        serde_json::from_slice(record.payload.expose()).map_err(|_| TokenKeyReadError::Corrupt)?;
    let minted = token_key::mint(provider, &fields, now, scope);
    for field in fields.values_mut() {
        zeroize::Zeroize::zeroize(field);
    }
    minted.map_err(|_| TokenKeyReadError::Corrupt)
}
