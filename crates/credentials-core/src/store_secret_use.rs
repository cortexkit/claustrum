use super::*;
use crate::agent_secret::{
    AskingScope, SecretError, SecretMaterial, SecretScope, SecretSender, SecretUse,
    SecretUseRefusal, UseRefusalReason, MAX_SECRET_PENDING_PER_SCOPE, MAX_SECRET_PENDING_TOTAL,
    SECRET_PENDING_LIFETIME_LIMIT_MS, USE_SECRET_PENDING_LIFETIME_LIMIT_MS,
};
use crate::store::fleet_records::{
    computer_was_removed,
    secrets::{grant_sign_in_column, permission_mode_is_fleet},
    TIMED_START_GRACE_MS,
};
use base64::Engine;
use serde_json::{json, Value};

#[path = "store_fleet_secret_release.rs"]
mod fleet_release;
use super::fleet_agent_cards::OpenCard;
use fleet_release::FleetSsh;
#[path = "store_secret_flow.rs"]
mod flow;
pub use fleet_release::{FleetAgentUse, FleetAgentUseAttempt};

/// The SQL condition on a row of `secret_grants` that a permission for a time serves at `now`,
/// a parameter of the statement. One that has more time left than its duration was given by
/// a clock that was ahead, and doesn't serve before its real beginning.
fn timed_grant_serves(now: &str) -> String {
    format!(
        "(expires_at_ms > {now} AND expires_at_ms <= {now} + {TIMED_START_GRACE_MS} +
           CASE duration WHEN 'once' THEN 600000 WHEN 'hour' THEN 3600000 ELSE 86400000 END)"
    )
}

pub struct SecretUseOutcome {
    pub reply: Value,
    /// The module schedules `secret_use_last_use` without awaiting it, so updating
    /// `last_use_ms` cannot delay or fail a repeat release.
    pub last_use: Option<(String, i64)>,
}

/// How long an approval card may wait that a module on this computer files itself. In forwarded
/// permission mode the calling module files it; in fleet mode the vault does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnCardLifetime {
    /// The module takes its card back when its call ends, or it isn't known whether it does.
    TenMinutes,
    /// The module's card stays open after its call ended.
    Day,
    /// Not looked up yet. A call that would make a new request then makes none and says so.
    Unknown,
}

/// What became of a use that a module on this computer asked for.
pub enum LocalUseOutcome {
    Done(SecretUseOutcome),
    /// Every check has passed and only a new request can help, but its end depends on
    /// [`OwnCardLifetime`], which was `Unknown`. No request was made. The caller finds it out,
    /// without holding the store, and makes the same call again, which repeats every check.
    NeedsCardLifetime,
}

impl LocalUseOutcome {
    /// The outcome of a call whose card lifetime was given.
    fn done(self) -> Result<SecretUseOutcome, SecretUseRefusal> {
        match self {
            Self::Done(outcome) => Ok(outcome),
            Self::NeedsCardLifetime => Err(SecretError::StoreError.into()),
        }
    }
}

pub(super) struct Record {
    pub incarnation: String,
    pub(super) scope: SecretScope,
    material: SecretMaterial,
}

pub(super) struct SshRecord {
    pub incarnation: String,
    pub record: VaultRecord,
    pub fingerprint: String,
}

pub(super) fn secret_subject(name: &str) -> String {
    if name.starts_with("signing:") {
        name.to_owned()
    } else {
        format!("secret|{name}")
    }
}

pub(super) struct Refusal {
    detail: &'static str,
    addressed: bool,
}

impl Refusal {
    /// The reason an agent sender may be told, or none for a detail it cannot act on.
    fn reason(&self) -> Option<UseRefusalReason> {
        match self.detail {
            // A damaged record is checked before its kind, so giving it its own answer
            // would reveal a secret of a kind the sender never receives.
            "unknown_name" | "corrupt" | "sealed_scope" | "kind" => {
                Some(UseRefusalReason::UnknownName)
            }
            "target" => Some(UseRefusalReason::OtherDestination),
            _ => None,
        }
    }
}

/// A name-less call that selected no secret. It named none, so a target no saved secret
/// covers is an unknown secret rather than a known one with another destination.
fn selection_refused(error: SecretError) -> SecretUseRefusal {
    if error == SecretError::NotFound {
        SecretUseRefusal::not_found(UseRefusalReason::UnknownName)
    } else {
        error.into()
    }
}

/// The `asking_member_id` of a grant or pending request made on this vault itself.
///
/// A call forwarded here by a paired computer carries that computer's member id
/// instead, so a grant approved for one computer's agent or flow never answers another
/// computer's request, nor this vault's own, for the same scope stamp or flow identity.
const LOCAL_ASKING_MEMBER: &str = "";

struct Grant {
    id: String,
    first: bool,
    duration: String,
}

/// Which of a fleet vault's local grants a call may be released on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalGrants {
    Any,
    /// Only one for a day that also covers signing in. A lasting permission covers the call
    /// already but doesn't cover that. A yes for "once" is not used up for it.
    ForADayWithSignIn,
}

enum GrantChoice {
    Available(Grant),
    Pending,
    Absent,
}

type AgentUseAnswer = Result<Result<LocalUseOutcome, SecretError>, Refusal>;

enum BasicSnapshot {
    Selection(SecretError),
    Refusal(SecretUse, Refusal),
    FastPath(Record, Grant),
    Pending,
    Write,
}

/// How long the home answers a same-nonce retry of a forwarded release with the reply
/// it already sealed. A paired computer gives up retrying one sender call well before
/// this, so a nonce is never answered afresh after its sealed payload has been swept.
pub const SECRET_RELEASE_RECEIPT_LIFETIME_MS: i64 = 10 * 60 * 1000;

/// The `detail` of the refusal audit written when a same-nonce retry is denied.
const RECEIPT_DENIED: &str = "release_receipt";

/// One forwarded release request as the home received it.
///
/// A paired computer sends the same additional authenticated data (AAD), including
/// the nonce, for every transport retry of a sender call. The home answers a retry
/// with the stored release receipt instead of releasing again.
pub struct ReleaseRequest<'a> {
    /// The paired computer that asked (`fed-computer:<fp>`). The caller must have
    /// authenticated it; it is also the asking member every grant is matched against.
    pub requester: &'a str,
    /// The pairing under which the caller checked the member's forwarding grant.
    pub pairing_id: &'a str,
    /// The AAD's `nonce`: 16 random bytes in lower hex.
    pub nonce: &'a str,
    /// The exact AAD bytes received. Only a retry with identical bytes, not merely an
    /// equal JSON object, is answered from the receipt.
    pub aad: &'a [u8],
}

fn member_grant_is_live(
    tx: &rusqlite::Transaction<'_>,
    member: &str,
    pairing_id: &str,
) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM member_grants WHERE member_id=?1 AND pairing_id=?2 \
         AND operation='secret_use' AND selector_kind='none' AND selector='')",
        [member, pairing_id],
        |row| row.get(0),
    )
}

impl ReleaseRequest<'_> {
    // Call inside the release's fenced write. Revoking a member grant is also a
    // fenced write, and SQLite runs one write transaction at a time, so the grant
    // cannot disappear between this check and returning a receipt or a new release.
    fn member_grant_is_live(&self, tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<bool> {
        member_grant_is_live(tx, self.requester, self.pairing_id)
    }

    fn validate(&self) -> Result<(), SecretError> {
        if crate::federation::valid_member_id(self.requester)
            && crate::federation::is_lower_hex_16_bytes(self.nonce)
            && !self.aad.is_empty()
        {
            Ok(())
        } else {
            Err(SecretError::InvalidParams)
        }
    }
}

/// A released secret sealed to the requesting computer's key. It holds no plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRelease {
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// The home's answer to a forwarded `secret.use` or flow run.
#[derive(Debug, PartialEq)]
pub enum ForwardedUse {
    /// The secret was released: sealed just now, or the stored bytes for a retry.
    Sealed(SealedRelease),
    /// Any other reply, such as `approval_required`. It never holds material.
    Reply(Value),
}

/// What a forwarded release did inside its transaction, before the caller maps it.
enum Forwarded {
    Answer(Result<ForwardedUse, SecretError>),
    Refused(Refusal),
}

enum SshRelease<'a> {
    Local(Option<(&'a str, &'a AskingScope)>),
    Forwarded(&'a ReleaseRequest<'a>, Option<tokio::time::Instant>),
}

/// The kind of grant a receipt was released under, which decides how a retry checks
/// that the grant is still live.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiptGrant {
    /// An agent grant that stays after release (hour, session or permanent).
    Agent,
    /// The `once` agent grant the release consumed. It is gone by design, so a retry
    /// does not look for it.
    Once,
    /// A flow grant.
    Flow,
}

impl ReceiptGrant {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Once => "once",
            Self::Flow => "flow",
        }
    }
}

impl EncryptedStore {
    fn fenced_forwarded_release<T>(
        &self,
        fresh_card_until: Option<tokio::time::Instant>,
        run: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T, SecretError> {
        self.fenced_write_or_rollback(|tx| {
            let expired = || fresh_card_until.is_some_and(|end| tokio::time::Instant::now() >= end);
            if expired() {
                return Ok(Err(SecretError::GrantRevocationsPending));
            }
            let answer = run(tx)?;
            // A blocking worker can outlive the caller's timeout. Do not leave
            // a new card in the store if its reply budget ran out during the write.
            if expired() {
                return Ok(Err(SecretError::GrantRevocationsPending));
            }
            Ok(Ok(answer))
        })
        .map_err(|_| SecretError::StoreError)?
    }

    /// [`Self::secret_use`] for a module that files its approval card itself. `fresh_card` asks
    /// for an ordinary approval without using any saved grant.
    pub fn secret_use_with_own_card(
        &self,
        call: &SecretUse,
        fresh_card: bool,
        card: OwnCardLifetime,
        clock: impl Fn() -> i64,
    ) -> Result<LocalUseOutcome, SecretUseRefusal> {
        if !fresh_card {
            return self.secret_use_inner(call, LOCAL_ASKING_MEMBER, card, clock);
        }
        let now = clock();
        if let agent_secret::UseTarget::LocalProgram(local) = &call.target {
            self.validate_local_use(call, local, now)?;
        }
        if call.sender == SecretSender::Basal {
            return Err(SecretError::NotFound.into());
        }
        let answer = self
            .fenced_write(|tx| self.secret_use_tx(tx, call, LOCAL_ASKING_MEMBER, now, true, card))
            .map_err(|_| SecretError::StoreError)?;
        match answer {
            Ok(answer) => answer.map_err(Into::into),
            Err(refusal) => self.use_refused(call, refusal),
        }
    }

    /// [`Self::secret_use_with_own_card`] for a call that names no secret.
    pub fn secret_use_by_target_with_own_card(
        &self,
        call: &agent_secret::SecretUseByTarget,
        fresh_card: bool,
        card: OwnCardLifetime,
        clock: impl Fn() -> i64,
    ) -> Result<LocalUseOutcome, SecretUseRefusal> {
        if !fresh_card {
            return self.secret_use_by_target_inner(call, card, clock);
        }
        let now = clock();
        let mut selected = None;
        let answer = self
            .fenced_write(|tx| {
                let named = match self.select_basic_auth(tx, call)? {
                    Ok(named) => named,
                    Err(error) => return Ok(Ok(Err(error))),
                };
                let answer =
                    self.secret_use_tx(tx, &named, LOCAL_ASKING_MEMBER, now, true, card)?;
                selected = Some(named);
                Ok(answer)
            })
            .map_err(|_| SecretError::StoreError)?;
        match answer {
            Ok(answer) if selected.is_none() => answer.map_err(selection_refused),
            Ok(answer) => answer.map_err(Into::into),
            Err(refusal) => {
                self.use_refused(selected.as_ref().ok_or(SecretError::StoreError)?, refusal)
            }
        }
    }

    fn select_basic_auth(
        &self,
        conn: &rusqlite::Connection,
        call: &agent_secret::SecretUseByTarget,
    ) -> rusqlite::Result<Result<SecretUse, SecretError>> {
        if call.sender != SecretSender::Aft
            || !matches!(call.scope.kind.as_str(), "head" | "worker")
            || !matches!(&call.target, agent_secret::UseTarget::ApiKey { scheme, .. } if scheme == "https")
        {
            return Ok(Err(SecretError::NotFound));
        }
        let mut stmt = conn.prepare("SELECT name,kind,host,path_prefix,location,origin,scope_json FROM agent_secrets WHERE state='active' AND kind='agent_api_key' AND location LIKE 'authorization_basic:%'")?;
        let mut rows = stmt.query([])?;
        let mut selected = None;
        while let Some(row) = rows.next()? {
            let scope = SecretScope::from_columns(
                &row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?.as_deref(),
                row.get::<_, Option<String>>(3)?.as_deref(),
                row.get::<_, Option<String>>(4)?.as_deref(),
                row.get::<_, Option<String>>(5)?.as_deref(),
                row.get::<_, Option<String>>(6)?.as_deref(),
            );
            if scope.is_ok_and(|scope| scope.is_basic_auth() && call.target.matches(&scope)) {
                if selected.is_some() {
                    return Ok(Err(SecretError::Ambiguous));
                }
                selected = Some(row.get::<_, String>(0)?);
            }
        }
        Ok(selected
            .map(|name| call.with_name(name))
            .ok_or(SecretError::NotFound))
    }

    /// Select by coverage and check the selected secret's grant against one snapshot.
    /// Selection never consults grants. Repeat releases stay read-only; every other
    /// decision is rechecked together in one write transaction.
    pub fn secret_use_by_target(
        &self,
        call: &agent_secret::SecretUseByTarget,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretUseRefusal> {
        self.secret_use_by_target_inner(call, OwnCardLifetime::TenMinutes, clock)?
            .done()
    }

    fn secret_use_by_target_inner(
        &self,
        call: &agent_secret::SecretUseByTarget,
        card: OwnCardLifetime,
        clock: impl Fn() -> i64,
    ) -> Result<LocalUseOutcome, SecretUseRefusal> {
        let now = clock();
        let snapshot = self.store.with_conn(|conn| {
            let named = match self.select_basic_auth(conn, call)? {
                Ok(named) => named,
                Err(error) => return Ok(BasicSnapshot::Selection(error)),
            };
            let record = match self.check_secret_use(conn, &named)? {
                Ok(record) => record,
                Err(refusal) => return Ok(BasicSnapshot::Refusal(named, refusal)),
            };
             let grant = choose_grant(conn, self, &named, LOCAL_ASKING_MEMBER, &record.incarnation, now)?;
            let expired: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM secret_grants WHERE duration != 'permanent' AND expires_at_ms<=?1)", [now], |r| r.get(0))?;
            Ok(match grant {
                 GrantChoice::Available(grant) if grant.first && grant.duration != "once" && !expired => {
                     BasicSnapshot::FastPath(record, grant)
                 }
                 GrantChoice::Pending => BasicSnapshot::Pending,
                _ => BasicSnapshot::Write,
            })
        }).map_err(|_| SecretError::StoreError)?;
        match snapshot {
            BasicSnapshot::Selection(SecretError::NotFound) => {
                self.record_secret_use_refusal(call.sender, None, "unknown_name");
                return Err(selection_refused(SecretError::NotFound));
            }
            BasicSnapshot::Selection(error) => return Err(error.into()),
            BasicSnapshot::Pending => return Err(SecretError::GrantRevocationsPending.into()),
            BasicSnapshot::Refusal(call, refusal) => return self.use_refused(&call, refusal),
            BasicSnapshot::FastPath(record, grant) => {
                return Ok(LocalUseOutcome::Done(SecretUseOutcome {
                    reply: release(&record, now)?,
                    last_use: Some((grant.id, now)),
                }));
            }
            BasicSnapshot::Write => {}
        }
        let mut selected = None;
        let answer = self
            .fenced_write(|tx| {
                let named = match self.select_basic_auth(tx, call)? {
                    Ok(named) => named,
                    Err(error) => return Ok(Ok(Err(error))),
                };
                let answer =
                    self.secret_use_tx(tx, &named, LOCAL_ASKING_MEMBER, clock(), false, card)?;
                selected = Some(named);
                Ok(answer)
            })
            .map_err(|_| SecretError::StoreError)?;
        match answer {
            Ok(Err(SecretError::NotFound)) if selected.is_none() => {
                self.record_secret_use_refusal(call.sender, None, "unknown_name");
                Err(selection_refused(SecretError::NotFound))
            }
            Ok(answer) => answer.map_err(Into::into),
            // A refusal comes only from the named path, which runs after a secret was
            // selected; a missing selection would be a store bug, answered as one
            // rather than by crashing the vault.
            Err(refusal) => match selected.as_ref() {
                Some(call) => self.use_refused(call, refusal),
                None => Err(SecretError::StoreError.into()),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn secret_use_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        call: &SecretUse,
        asking_member: &str,
        now: i64,
        fresh_card: bool,
        card: OwnCardLifetime,
    ) -> rusqlite::Result<AgentUseAnswer> {
        let record = match self.check_secret_use(tx, call)? {
            Ok(record) => record,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selection = if fresh_card {
            GrantChoice::Absent
        } else {
            choose_grant(tx, self, call, asking_member, &record.incarnation, now)?
        };
        let grant = match selection {
            GrantChoice::Pending => return Ok(Ok(Err(SecretError::GrantRevocationsPending))),
            GrantChoice::Available(grant) => Some(grant),
            GrantChoice::Absent => None,
        };
        phone::sweep(tx, &self.audit_key, now)?;
        if let Some(grant) = grant {
            let reply = release(&record, now).map_err(|_| rusqlite_err("secret release failed"))?;
            self.commit_agent_release(tx, call, asking_member, &grant, &record, now)?;
            return Ok(Ok(Ok(LocalUseOutcome::Done(SecretUseOutcome {
                reply,
                last_use: None,
            }))));
        }
        if self.port_rule_unsupported(tx, &record.scope)? {
            return Ok(Ok(Err(SecretError::SecretPortUnsupported)));
        }
        pending(
            tx,
            call,
            asking_member,
            &record.incarnation,
            Some(&record.scope),
            None,
            card,
            now,
        )
        .map(Ok)
    }

    fn validate_local_use(
        &self,
        call: &SecretUse,
        _local: &agent_secret::LocalUse,
        now: i64,
    ) -> Result<(), SecretError> {
        if call.sender != SecretSender::Aft {
            return Err(SecretError::NotFound);
        }
        let enabled = self
            .store
            .with_conn(|conn| Ok(phone::local_programs_enabled(conn)))
            .map_err(|_| SecretError::StoreError)?;
        Self::validate_local_use_enabled(call, enabled, now)
    }

    fn validate_local_use_enabled(
        call: &SecretUse,
        enabled: bool,
        now: i64,
    ) -> Result<(), SecretError> {
        if call.sender != SecretSender::Aft {
            return Err(SecretError::NotFound);
        }
        if !enabled {
            return Err(SecretError::SecretLocalProgramsDisabled);
        }
        if call.coverage != "scope"
            || !matches!(call.scope.kind.as_str(), "head" | "worker")
            || call.scope.epoch > agent_secret::MAX_SECRET_JSON_INTEGER
            || now < 0
            || now as u64
                > agent_secret::MAX_SECRET_JSON_INTEGER
                    .saturating_sub(SECRET_PENDING_LIFETIME_LIMIT_MS as u64)
        {
            return Err(SecretError::InvalidParams);
        }
        Ok(())
    }

    /// Re-open the enrolled record under the caller's transaction. Approval uses the
    /// same coverage and incarnation check as signing, without needing userauth bytes.
    pub(super) fn enrolled_ssh(
        &self,
        conn: &rusqlite::Connection,
        id: &str,
        local: &agent_secret::LocalUse,
        public_key: Option<&[u8]>,
    ) -> rusqlite::Result<Option<SshRecord>> {
        if !local.is_ssh() {
            return Ok(None);
        }
        let row: Option<(String, u64, Vec<u8>)> = conn.query_row("SELECT incarnation,record_version,envelope FROM credentials WHERE credential_id=?1 AND state='active'", [id], |r| Ok((r.get(0)?, super::get_sql_uint(r, 1)?, r.get(2)?))).optional()?;
        let Some((incarnation, version, blob)) = row else {
            return Ok(None);
        };
        let Some(record) = envelope::open(
            &self.key,
            &blob,
            &RecordBinding {
                credential_id: id,
                record_version: version,
            },
        )
        .ok()
        .and_then(|b| VaultRecord::decode(&b).ok()) else {
            return Ok(None);
        };
        if record.kind != CredentialKind::SigningKey
            || !record
                .agent_ssh
                .as_ref()
                .is_some_and(|a| local.matches_enrollment(a))
        {
            return Ok(None);
        }
        let Some(public) = std::str::from_utf8(record.payload.expose())
            .ok()
            .and_then(|pem| crate::signing::public_key_ed25519(pem).ok())
        else {
            return Ok(None);
        };
        let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
        for pair in public.public_key_hex.as_bytes().as_chunks::<2>().0 {
            let byte = std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .ok_or_else(|| rusqlite_err("invalid Ed25519 public key"))?;
            blob.push(byte);
        }
        if public_key.is_some_and(|p| p != blob) {
            return Ok(None);
        }
        let fingerprint = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(payload_hash(&blob))
        );
        Ok(Some(SshRecord {
            incarnation,
            record,
            fingerprint,
        }))
    }

    pub fn secret_ssh_sign(
        &self,
        call: &agent_secret::SecretSshSign,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretError> {
        self.secret_ssh_sign_from(call, LOCAL_ASKING_MEMBER, clock)
    }

    /// The caller authenticates the asking member, just as for `secret_use_from`.
    pub fn secret_ssh_sign_from(
        &self,
        call: &agent_secret::SecretSshSign,
        asking_member: &str,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretError> {
        self.ssh_sign_reply(call, asking_member, None, false, clock)
            .map_err(|refusal| refusal.error)
    }

    /// A local `secret.ssh_sign` on computer `machine`, asked from the caller's own scope
    /// `asking`. A fleet vault with no local grant for it files a local-only fleet card and
    /// answers `approval_required` with that card; a vault in forwarded mode answers as
    /// `secret_ssh_sign`.
    pub fn secret_ssh_sign_on_machine(
        &self,
        call: &agent_secret::SecretSshSign,
        machine: &str,
        asking: &AskingScope,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretUseRefusal> {
        self.ssh_sign_reply(
            call,
            LOCAL_ASKING_MEMBER,
            Some((machine, asking)),
            false,
            clock,
        )
    }

    pub fn secret_ssh_sign_fresh_card(
        &self,
        call: &agent_secret::SecretSshSign,
        fleet: Option<(&str, &AskingScope)>,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretUseRefusal> {
        self.ssh_sign_reply(call, LOCAL_ASKING_MEMBER, fleet, true, clock)
    }

    fn ssh_sign_reply(
        &self,
        call: &agent_secret::SecretSshSign,
        asking_member: &str,
        fleet: Option<(&str, &AskingScope)>,
        fresh_card: bool,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretUseRefusal> {
        let answer = self.ssh_sign_run(
            call,
            asking_member,
            SshRelease::Local(fleet),
            fresh_card,
            |_| {
                Ok::<_, std::convert::Infallible>(SealedRelease {
                    enc: vec![],
                    ciphertext: vec![],
                })
            },
            clock,
        )?;
        match answer {
            Ok(ForwardedUse::Reply(reply)) => Ok(SecretUseOutcome {
                reply,
                last_use: None,
            }),
            Ok(ForwardedUse::Sealed(_)) => Err(SecretError::StoreError.into()),
            Err(never) => match never {},
        }
    }

    /// Seal and receipt a signature in the same writer fence that consumes its grant.
    /// The caller must re-check pairing and forwarding authority on every retry.
    pub fn secret_ssh_sign_sealed<E>(
        &self,
        call: &agent_secret::SecretSshSign,
        request: &ReleaseRequest<'_>,
        seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
        clock: impl Fn() -> i64,
    ) -> Result<Result<ForwardedUse, E>, SecretError> {
        self.secret_ssh_sign_sealed_attempt(call, request, None, seal, clock)
    }

    pub fn secret_ssh_sign_sealed_attempt<E>(
        &self,
        call: &agent_secret::SecretSshSign,
        request: &ReleaseRequest<'_>,
        fresh_card_until: Option<tokio::time::Instant>,
        seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
        clock: impl Fn() -> i64,
    ) -> Result<Result<ForwardedUse, E>, SecretError> {
        request.validate()?;
        self.ssh_sign_run(
            call,
            request.requester,
            SshRelease::Forwarded(request, fresh_card_until),
            fresh_card_until.is_some(),
            seal,
            clock,
        )
        .map_err(|refusal| refusal.error)
    }

    /// Only a refusal in a fleet vault's own local path carries a reason.
    fn ssh_sign_run<E>(
        &self,
        ssh: &agent_secret::SecretSshSign,
        asking_member: &str,
        transport: SshRelease<'_>,
        fresh_card: bool,
        seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
        clock: impl Fn() -> i64,
    ) -> Result<Result<ForwardedUse, E>, SecretUseRefusal> {
        let (request, fleet, fresh_card_until) = match transport {
            SshRelease::Local(fleet) => (None, fleet, None),
            SshRelease::Forwarded(request, fresh_card_until) => {
                (Some(request), None, fresh_card_until)
            }
        };
        let call = ssh.as_secret_use();
        if call.sender != SecretSender::Aft {
            return Err(SecretError::NotFound.into());
        }
        agent_secret::validate_ssh_card_key_id(&ssh.key)?;
        crate::signing::validate_signing_input(&ssh.key, ssh.data.as_bytes())
            .map_err(|_| SecretError::InvalidParams)?;
        self.validate_local_use(&call, &ssh.local_use, clock())?;
        if !ssh.local_use.is_ssh() || ssh.data.user() != ssh.local_use.user() {
            return Err(SecretError::InvalidParams.into());
        }
        let mut seal_failure = None;
        let mut refused = None;
        let answer = self.fenced_forwarded_release(fresh_card_until, |tx| {
            if let Some(request) = request {
                if !request.member_grant_is_live(tx)? { return Ok(Forwarded::Answer(Err(SecretError::NotFound))); }
            }
            let now = clock();
            if !phone::local_programs_enabled(tx) { return Ok(Forwarded::Answer(Err(SecretError::SecretLocalProgramsDisabled))); }
            let Some(record) = self.enrolled_ssh(tx, &ssh.key, &ssh.local_use, Some(ssh.data.public_key()))? else { return Ok(Forwarded::Refused(Refusal { detail: "ssh_key", addressed: true })); };
            let aad_hash = request.map(|r| phone::hex(&payload_hash(r.aad)));
            if let Some(request) = request.filter(|_| !fresh_card) {
                if let Some(answer) = replay(tx, self, request, aad_hash.as_deref().expect("receipt hash"), &record.incarnation, &[ReceiptGrant::Agent, ReceiptGrant::Once], None, now)? { return Ok(answer); }
            }
            let mut card = None;
            let fleet_grant = match fleet {
                Some(fleet) => match self.fleet_ssh_grant(tx, &call, fleet, &record, now, fresh_card)? {
                    Ok(FleetSsh::Granted(grant)) => Some(grant),
                    Ok(FleetSsh::Asked(open)) => { card = open; None }
                    Ok(FleetSsh::ForwardedMode) => None,
                    Err(refusal) => {
                        refused = Some(refusal);
                        return Ok(Forwarded::Answer(Err(refusal.error)));
                    }
                },
                None => None,
            };
            let grant = match fleet_grant {
                Some(grant) => GrantChoice::Available(grant),
                None if fresh_card => GrantChoice::Absent,
                None => choose_grant(tx, self, &call, asking_member, &record.incarnation, now)?,
            };
            if matches!(grant, GrantChoice::Pending) {
                return Ok(Forwarded::Answer(Err(SecretError::GrantRevocationsPending)));
            }
            phone::sweep(tx, &self.audit_key, now)?;
            let GrantChoice::Available(grant) = grant else {
                if card.is_some() {
                    return Ok(Forwarded::Answer(Ok(ForwardedUse::Reply(OpenCard::approval_required(card.as_ref())))));
                }
                return Ok(Forwarded::Answer(ten_minute_request(tx, &call, asking_member, &record.incarnation, None, Some(&record.fingerprint), now)?.map(|o| ForwardedUse::Reply(o.reply))));
            };
            let pem = std::str::from_utf8(record.record.payload.expose()).map_err(|_| rusqlite_err("invalid signing key"))?;
            let prepared = crate::signing::prepare_ed25519(pem, ssh.data.as_bytes()).map_err(|_| rusqlite_err("invalid signing key"))?;
            let triple = ssh.local_use.triple().to_string();
            let data_hash = phone::hex(&audit::payload_fingerprint(&self.audit_key, ssh.data.as_bytes()));
            let mut fields = vec![grant.id.as_bytes(), record.incarnation.as_bytes(), triple.as_bytes(), data_hash.as_bytes()];
            if !asking_member.is_empty() { fields.push(asking_member.as_bytes()); }
            phone::audit(tx, &self.audit_key, AuditOp::SecretSshSign, Some(ssh.key.clone()), call.sender.actor(), &fields)?;
            let signature = prepared.sign();
            let raw = base64::engine::general_purpose::STANDARD.decode(signature.signature_b64).map_err(|_| rusqlite_err("signature encoding"))?;
            let reply = json!({"status":"signed","signature_b64url":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)});
            let answer = if let Some(request) = request {
                let sealed = match seal(&reply) { Ok(s) => s, Err(e) => { seal_failure = Some(e); return Err(rusqlite_err("signature seal failed")); } };
                write_receipt(tx, request, aad_hash.as_deref().expect("receipt hash"), &record.incarnation, if grant.duration == "once" { ReceiptGrant::Once } else { ReceiptGrant::Agent }, &grant.id, &sealed, now)?;
                ForwardedUse::Sealed(sealed)
            } else { ForwardedUse::Reply(reply) };
            if grant.duration == "once" { tx.execute("DELETE FROM secret_grants WHERE grant_id=?1", [&grant.id])?; }
            else { tx.execute("UPDATE secret_grants SET first_released=1,last_use_ms=?2 WHERE grant_id=?1", rusqlite::params![grant.id, now])?; }
            Ok(Forwarded::Answer(Ok(answer)))
        });
        if let Some(error) = seal_failure {
            return Ok(Err(error));
        }
        if let Some(refusal) = refused {
            return Err(refusal);
        }
        match answer? {
            Forwarded::Answer(answer) => Ok(Ok(answer?)),
            Forwarded::Refused(refusal) => Err(self
                .refuse_secret_target(&call.name, call.sender, &call.target, refusal)
                .into()),
        }
    }

    /// Diagnostics are separate from release/quarantine transactions and cannot change replies.
    pub fn record_secret_use_refusal(
        &self,
        sender: SecretSender,
        name: Option<&str>,
        detail: &'static str,
    ) {
        let subject = name.map_or_else(|| "secret-use|unaddressed".to_owned(), secret_subject);
        self.record_use_refusal_for_subject(sender, Some(&subject), detail);
    }

    pub(in crate::store) fn record_use_refusal_for_subject(
        &self,
        sender: SecretSender,
        subject: Option<&str>,
        detail: &'static str,
    ) {
        let subject = subject.unwrap_or("secret-use|unaddressed");
        let _ = self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            append_secret_auth_event_tx(
                &tx,
                subject,
                &AuthObservation {
                    kind: AuthEventKind::SecretUseRefusal.as_str(),
                    provider_status: None,
                    detail: Some(detail),
                    reporter_source: None,
                    principal: Some(AuthEventPrincipal::Reserved(
                        sender
                            .actor()
                            .strip_prefix("reserved:")
                            .expect("sender module"),
                    )),
                },
                None,
                false,
            )?;
            tx.commit()
        });
    }

    /// Record, on the secret home, a refusal of a call another computer forwarded, under
    /// that computer's member principal. `subject` is the forwarded call's subject: a
    /// `secret|<name>` subject, which the generic credential writer would rewrite to
    /// `credential.invalid_id`, or a forwarded op name. The caller must have
    /// authenticated `member`. Best effort, like the other secret diagnostics.
    pub fn record_member_secret_refusal(&self, member: &str, subject: &str, detail: &str) {
        let _ = self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            append_secret_auth_event_tx(
                &tx,
                subject,
                &AuthObservation {
                    kind: AuthEventKind::SecretUseRefusal.as_str(),
                    provider_status: None,
                    detail: Some(detail),
                    reporter_source: None,
                    principal: Some(AuthEventPrincipal::Member(member)),
                },
                None,
                false,
            )?;
            tx.commit()
        });
    }

    /// Record one secret call this vault forwarded to its secret home, under the local
    /// `sender`, with `outcome`, the code the sender was answered with. The subject is
    /// `secret|<name>`, or `secret-use|unaddressed` when the call named no valid secret.
    ///
    /// A `released` outcome is written only when the subject holds no `released` row for
    /// this sender yet: the table keeps 64 rows per subject, and a row per release would
    /// evict the refusal rows that explain why a call stopped working. Every other
    /// outcome is recorded, merging identical consecutive rows. Best effort, like the refusal diagnostics: a
    /// failure here changes no reply.
    pub fn record_secret_forward(
        &self,
        sender: SecretSender,
        name: Option<&str>,
        outcome: &'static str,
    ) {
        let subject = name.map_or_else(
            || "secret-use|unaddressed".to_owned(),
            |n| format!("secret|{n}"),
        );
        let module = sender
            .actor()
            .strip_prefix("reserved:")
            .expect("sender module");
        let principal = AuthEventPrincipal::Reserved(module);
        let _ = self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            if outcome == "released" {
                tx.execute(
                    "INSERT INTO auth_events \
                     (ts_ms, credential_id, kind, provider_status, detail, record_version, applied, principal_kind, principal_id, last_seen_ms) \
                     SELECT ?1, ?2, ?3, NULL, ?4, NULL, 0, ?5, ?6, ?1 \
                     WHERE NOT EXISTS ( \
                       SELECT 1 FROM auth_events \
                       WHERE credential_id = ?2 AND kind = ?3 AND detail = ?4 \
                         AND principal_kind = ?5 AND (principal_id IS ?6) \
                     )",
                    rusqlite::params![
                        now_ms(),
                        subject,
                        AuthEventKind::SecretForward.as_str(),
                        outcome,
                        principal.kind(),
                        principal.id(),
                    ],
                )?;
                trim_auth_events_tx(&tx, &subject)?;
            } else {
                append_secret_auth_event_tx(
                    &tx,
                    &subject,
                    &AuthObservation {
                        kind: AuthEventKind::SecretForward.as_str(),
                        provider_status: None,
                        detail: Some(outcome),
                        reporter_source: None,
                        principal: Some(principal),
                    },
                    None,
                    false,
                )?;
            }
            tx.commit()
        });
    }

    /// Only Secrets page watches need to hear about a repeat release's new timestamp.
    pub fn secret_use_last_use(&self, id: &str, now: i64) {
        let changed = self.store.with_conn(|conn| {
            let mut changed = 0;
            let tx = conn.unchecked_transaction()?;
            for table in ["secret_grants", "secret_flow_grants"] {
                changed += tx.execute(&format!("UPDATE {table} SET last_use_ms=MAX(COALESCE(last_use_ms,0),?2) WHERE grant_id=?1 AND (last_use_ms IS NULL OR last_use_ms < ?2)"), rusqlite::params![id,now])?;
            }
            tx.commit()?;
            Ok(changed != 0)
        });
        if matches!(changed, Ok(true)) {
            self.secret_last_use.send_replace(());
        }
    }

    pub fn subscribe_secret_last_use(&self) -> tokio::sync::watch::Receiver<()> {
        self.secret_last_use.subscribe()
    }

    pub fn secret_use(
        &self,
        call: &SecretUse,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretUseRefusal> {
        self.secret_use_from(call, LOCAL_ASKING_MEMBER, clock)
    }

    /// [`Self::secret_use`] for a call that `asking_member` forwarded to this vault.
    ///
    /// Only grants recorded for that same asking member can release, and a request
    /// with no such grant gets its own pending approval, never one another asker made.
    /// The caller must have authenticated `asking_member`; this method trusts it.
    pub fn secret_use_from(
        &self,
        call: &SecretUse,
        asking_member: &str,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretUseRefusal> {
        self.secret_use_inner(call, asking_member, OwnCardLifetime::TenMinutes, clock)?
            .done()
    }

    fn secret_use_inner(
        &self,
        call: &SecretUse,
        asking_member: &str,
        card: OwnCardLifetime,
        clock: impl Fn() -> i64,
    ) -> Result<LocalUseOutcome, SecretUseRefusal> {
        if let agent_secret::UseTarget::LocalProgram(local) = &call.target {
            self.validate_local_use(call, local, clock())?;
            if local.is_ssh() {
                return Err(SecretError::InvalidParams.into());
            }
        }
        if call.sender == SecretSender::Basal {
            return self.use_refused(
                call,
                Refusal {
                    detail: "flow_identity",
                    addressed: false,
                },
            );
        }
        let now = clock();
        let snapshot = self.store.with_conn(|conn| {
            let record = self.check_secret_use(conn, call)?;
            let Ok(record) = record else { return Ok(Err(record.err().expect("refusal"))); };
            let grant = choose_grant(conn, self, call, asking_member, &record.incarnation, now)?;
            let expired: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM secret_grants WHERE duration != 'permanent' AND expires_at_ms<=?1)", [now], |r|r.get(0))?;
            Ok(Ok((record, grant, expired)))
        }).map_err(|_|SecretError::StoreError)?;
        match snapshot {
            Err(refusal) => return self.use_refused(call, refusal),
            Ok((_, GrantChoice::Pending, _)) => {
                return Err(SecretError::GrantRevocationsPending.into())
            }
            Ok((record, GrantChoice::Available(grant), false))
                if grant.first
                    && grant.duration != "once"
                    && !matches!(call.target, agent_secret::UseTarget::LocalProgram(_)) =>
            {
                let reply = release(&record, now)?;
                return Ok(LocalUseOutcome::Done(SecretUseOutcome {
                    reply,
                    last_use: Some((grant.id, now)),
                }));
            }
            _ => {}
        }
        // Recheck after acquiring the write transaction: concurrent once uses must not share a snapshot.
        let answer = self
            .fenced_write(|tx| {
                let now = clock();
                self.secret_use_tx(tx, call, asking_member, now, false, card)
            })
            .map_err(|_| SecretError::StoreError)?;
        match answer {
            Err(refusal) => self.use_refused(call, refusal),
            Ok(answer) => answer.map_err(Into::into),
        }
    }

    /// Consume a `once` grant or mark a grant released, and write the release audit the
    /// first time a grant releases.
    ///
    /// A release forwarded by a paired computer (a non-empty `asking_member`) adds that
    /// member id as the last audited field, so the audit chain records which computer the
    /// secret went to. A local release audits exactly the fields it always has.
    fn commit_agent_release(
        &self,
        tx: &rusqlite::Transaction<'_>,
        call: &SecretUse,
        asking_member: &str,
        grant: &Grant,
        record: &Record,
        now: i64,
    ) -> rusqlite::Result<()> {
        if let agent_secret::UseTarget::LocalProgram(local) = &call.target {
            let triple = local.triple().to_string();
            let mut fields = vec![
                grant.id.as_bytes(),
                record.incarnation.as_bytes(),
                triple.as_bytes(),
            ];
            if asking_member != LOCAL_ASKING_MEMBER {
                fields.push(asking_member.as_bytes());
            }
            phone::audit(
                tx,
                &self.audit_key,
                AuditOp::SecretLocalRelease,
                Some(format!("secret|{}", call.name)),
                call.sender.actor(),
                &fields,
            )?;
        } else if !grant.first || grant.duration == "once" {
            let mut fields: Vec<&[u8]> = vec![grant.id.as_bytes(), record.incarnation.as_bytes()];
            if asking_member != LOCAL_ASKING_MEMBER {
                fields.push(asking_member.as_bytes());
            }
            phone::audit(
                tx,
                &self.audit_key,
                AuditOp::SecretFirstRelease,
                Some(format!("secret|{}", call.name)),
                call.sender.actor(),
                &fields,
            )?;
        }
        if grant.duration == "once" {
            tx.execute("DELETE FROM secret_grants WHERE grant_id=?1", [&grant.id])?;
        } else {
            tx.execute(
                "UPDATE secret_grants SET first_released=1,last_use_ms=?2 WHERE grant_id=?1",
                rusqlite::params![grant.id, now],
            )?;
        }
        Ok(())
    }

    /// Fleet local grants belong to the original asking scope, not its mapped parent. On a
    /// computer that was removed from the person's account none serves. The rows stay, so
    /// one that hasn't ended serves again when the computer is back.
    fn release_fleet_local_grant(
        &self,
        tx: &rusqlite::Transaction<'_>,
        call: &SecretUse,
        asking: &AskingScope,
        record: &Record,
        wanted: LocalGrants,
        now: i64,
    ) -> rusqlite::Result<Result<Option<SecretUseOutcome>, SecretError>> {
        if computer_was_removed(tx)? {
            return Ok(Ok(None));
        }
        let local_use = match &call.target {
            agent_secret::UseTarget::LocalProgram(local) => Some(local.members().to_string()),
            _ => None,
        };
        let gated = if self.grant_revoke_barrier().is_closed() {
            "(duration != 'once' AND provenance NOT IN ('operator', 'built_in_default'))"
        } else {
            "0 + 0"
        };
        let sign_in = grant_sign_in_column(tx)?;
        let only = match wanted {
            LocalGrants::Any => String::new(),
            LocalGrants::ForADayWithSignIn => {
                format!("AND duration = 'session' AND {sign_in} = 1 AND NOT {gated}")
            }
        };
        let mut stmt = tx.prepare(&format!("SELECT grant_id, duration, first_released, {gated}, {sign_in}, settlement_destination, covered FROM secret_grants
              WHERE secret_name = ?1 AND incarnation = ?2 AND {}
                AND asking_member_id = '' AND coverage = 'scope'
                AND scope_owner = ?4 AND scope_kind = ?5 AND scope_ref = ?6
                 AND (local_use IS NULL OR settlement_destination = ?7) AND local_use IS ?8 AND sudo_start_id IS ?10
                AND (duration = 'once' OR (duration = 'session' AND local_use IS NULL AND session_epoch = ?9))
                {only}
               ORDER BY {gated}, (duration = 'once'), {sign_in} DESC, CASE WHEN duration = 'session' THEN expires_at_ms ELSE 0 END DESC,
                 granted_at_ms, grant_id", timed_grant_serves("?3")))?;
        let mut rows = stmt.query(rusqlite::params![
            call.name,
            record.incarnation,
            now,
            asking.owner,
            asking.kind,
            asking.scope_ref,
            record.scope.use_fields().to_string(),
            local_use,
            super::sql_i64(asking.epoch)?,
            call.target.sudo_start_id()
        ])?;
        while let Some(row) = rows.next()? {
            let destination: Option<String> = row.get(5)?;
            let covered = crate::store::secret_coverage::covered_column(row, 6)?;
            if local_use.is_none()
                && (destination.is_none()
                    || !crate::store::secret_coverage::check_local(
                        tx,
                        &record.incarnation,
                        &record.scope,
                        destination.as_deref(),
                        covered.as_deref(),
                        Some(&call.target),
                    )?
                    .allows_use())
            {
                continue;
            }
            if row.get::<_, bool>(3)? {
                return Ok(Err(SecretError::GrantRevocationsPending));
            }
            let grant = Grant {
                id: row.get(0)?,
                duration: row.get(1)?,
                first: row.get(2)?,
            };
            let reply = release_with_sign_in(record, row.get(4)?, now)
                .map_err(|_| rusqlite_err("secret release failed"))?;
            self.commit_agent_release(tx, call, LOCAL_ASKING_MEMBER, &grant, record, now)?;
            return Ok(Ok(Some(SecretUseOutcome {
                reply,
                last_use: None,
            })));
        }
        Ok(Ok(None))
    }

    /// [`Self::secret_use_from`] for a call a paired computer forwarded, whose release
    /// must cross to that computer sealed.
    ///
    /// `seal` turns the released object into the bytes sent back; it runs inside the
    /// write transaction, and if it fails nothing is consumed, audited or stored and its
    /// error is returned as `Ok(Err(_))`.
    ///
    /// Every release writes a receipt keyed by `(requester, nonce)` in the same
    /// transaction that consumes a `once` grant or marks the first release and writes
    /// its audit. A later request with the same key is answered only from that receipt,
    /// before any grant is chosen: it gets the stored bytes unchanged, with no second
    /// consumption or audit, while the receipt is unexpired, the AAD bytes are identical,
    /// the secret has the same incarnation and the grant used is still live (a consumed
    /// `once` grant excepted). Otherwise it is refused `not_found` with a refusal audit
    /// and is never released afresh. Every one of these is compared against `clock` on
    /// each request, so a receipt or grant past its expiry is refused even before the
    /// sweep clears its payload.
    ///
    /// The caller must have authenticated `request.requester` and checked its pairing,
    /// its `secret_use` member grant and its announced key, on the first request and on
    /// every retry alike.
    pub fn secret_use_sealed<E>(
        &self,
        call: &SecretUse,
        request: &ReleaseRequest<'_>,
        seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
        clock: impl Fn() -> i64,
    ) -> Result<Result<ForwardedUse, E>, SecretError> {
        self.secret_use_sealed_attempt(call, request, None, seal, clock)
    }

    pub fn secret_use_sealed_attempt<E>(
        &self,
        call: &SecretUse,
        request: &ReleaseRequest<'_>,
        fresh_card_until: Option<tokio::time::Instant>,
        seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
        clock: impl Fn() -> i64,
    ) -> Result<Result<ForwardedUse, E>, SecretError> {
        request.validate()?;
        if let agent_secret::UseTarget::LocalProgram(local) = &call.target {
            self.validate_local_use(call, local, clock())?;
            if local.is_ssh() {
                return Err(SecretError::InvalidParams);
            }
        }
        if call.sender == SecretSender::Basal {
            return Err(self.refuse_secret_target(
                &call.name,
                call.sender,
                &call.target,
                Refusal {
                    detail: "flow_identity",
                    addressed: false,
                },
            ));
        }
        let mut seal_failure = None;
        let answer = self.fenced_forwarded_release(fresh_card_until, |tx| {
            if !request.member_grant_is_live(tx)? {
                return Ok(Forwarded::Answer(Err(SecretError::NotFound)));
            }
            self.secret_use_sealed_tx(
                tx,
                call,
                (request, fresh_card_until.is_some()),
                seal,
                &mut seal_failure,
                clock(),
            )
        });
        if let Some(error) = seal_failure {
            return Ok(Err(error));
        }
        match answer? {
            Forwarded::Answer(answer) => answer.map(Ok),
            Forwarded::Refused(refusal) => {
                Err(self.refuse_secret_target(&call.name, call.sender, &call.target, refusal))
            }
        }
    }

    /// Forwarded selection uses the home vault's coverage snapshot and seals only
    /// after the selected secret passes the normal named grant checks.
    pub fn secret_use_by_target_sealed<E>(
        &self,
        call: &agent_secret::SecretUseByTarget,
        request: &ReleaseRequest<'_>,
        seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
        clock: impl Fn() -> i64,
    ) -> Result<Result<ForwardedUse, E>, SecretError> {
        self.secret_use_by_target_sealed_attempt(call, request, None, seal, clock)
    }

    pub fn secret_use_by_target_sealed_attempt<E>(
        &self,
        call: &agent_secret::SecretUseByTarget,
        request: &ReleaseRequest<'_>,
        fresh_card_until: Option<tokio::time::Instant>,
        seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
        clock: impl Fn() -> i64,
    ) -> Result<Result<ForwardedUse, E>, SecretError> {
        request.validate()?;
        let mut selected = None;
        let mut missed = false;
        let mut seal_failure = None;
        let answer = self.fenced_forwarded_release(fresh_card_until, |tx| {
            if !request.member_grant_is_live(tx)? {
                return Ok(Forwarded::Answer(Err(SecretError::NotFound)));
            }
            let named = match self.basic_auth_receipt(tx, call, request)? {
                (true, Some(named)) => named,
                (true, None) => {
                    missed = true;
                    return Ok(Forwarded::Answer(Err(SecretError::NotFound)));
                }
                (false, _) => match self.select_basic_auth(tx, call)? {
                    Ok(named) => named,
                    Err(error) => {
                        missed = error == SecretError::NotFound;
                        return Ok(Forwarded::Answer(Err(error)));
                    }
                },
            };
            let answer = self.secret_use_sealed_tx(
                tx,
                &named,
                (request, fresh_card_until.is_some()),
                seal,
                &mut seal_failure,
                clock(),
            );
            selected = Some(named);
            answer
        });
        if let Some(error) = seal_failure {
            return Ok(Err(error));
        }
        let answer = answer?;
        if missed {
            self.record_secret_use_refusal(call.sender, None, "unknown_name");
        }
        match answer {
            Forwarded::Answer(answer) => answer.map(Ok),
            Forwarded::Refused(refusal) => match selected.as_ref() {
                Some(call) => {
                    Err(self.refuse_secret_target(&call.name, call.sender, &call.target, refusal))
                }
                // As in `secret_use_by_target`: only reachable through a store bug.
                None => Err(SecretError::StoreError),
            },
        }
    }

    /// A name-less retry belongs to the secret named by its receipt, not to a fresh
    /// coverage selection that may have become ambiguous since the first release. The
    /// boolean records whether a receipt exists; the call is absent if its secret is gone.
    fn basic_auth_receipt(
        &self,
        tx: &rusqlite::Transaction<'_>,
        call: &agent_secret::SecretUseByTarget,
        request: &ReleaseRequest<'_>,
    ) -> rusqlite::Result<(bool, Option<SecretUse>)> {
        let row = tx
            .query_row(
                "SELECT (SELECT name FROM agent_secrets WHERE agent_secrets.incarnation=secret_release_receipts.incarnation) \
             FROM secret_release_receipts \
             WHERE secret_release_receipts.requester=?1 AND secret_release_receipts.nonce=?2",
                [request.requester, request.nonce],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?;
        Ok((
            row.is_some(),
            row.flatten().map(|name| call.with_name(name)),
        ))
    }

    fn secret_use_sealed_tx<E>(
        &self,
        tx: &rusqlite::Transaction<'_>,
        call: &SecretUse,
        (request, fresh_card): (&ReleaseRequest<'_>, bool),
        seal: impl FnOnce(&Value) -> Result<SealedRelease, E>,
        seal_failure: &mut Option<E>,
        now: i64,
    ) -> rusqlite::Result<Forwarded> {
        let aad_sha256 = phone::hex(&payload_hash(request.aad));
        let record = match self.check_secret_use(tx, call)? {
            Ok(record) => record,
            Err(refusal) => return Ok(Forwarded::Refused(refusal)),
        };
        let kinds = [ReceiptGrant::Agent, ReceiptGrant::Once];
        let grant = if fresh_card {
            GrantChoice::Absent
        } else {
            if let Some(replay) = replay(
                tx,
                self,
                request,
                &aad_sha256,
                &record.incarnation,
                &kinds,
                Some((&record.scope, &call.target)),
                now,
            )? {
                return Ok(replay);
            }
            choose_grant(tx, self, call, request.requester, &record.incarnation, now)?
        };
        if matches!(grant, GrantChoice::Pending) {
            return Ok(Forwarded::Answer(Err(SecretError::GrantRevocationsPending)));
        }
        phone::sweep(tx, &self.audit_key, now)?;
        let GrantChoice::Available(grant) = grant else {
            if self.port_rule_unsupported(tx, &record.scope)? {
                return Ok(Forwarded::Answer(Err(SecretError::SecretPortUnsupported)));
            }
            return Ok(Forwarded::Answer(
                ten_minute_request(
                    tx,
                    call,
                    request.requester,
                    &record.incarnation,
                    Some(&record.scope),
                    None,
                    now,
                )?
                .map(|outcome| ForwardedUse::Reply(outcome.reply)),
            ));
        };
        let reply = release(&record, now).map_err(|_| rusqlite_err("secret release failed"))?;
        let sealed = match seal(&reply) {
            Ok(sealed) => sealed,
            Err(error) => {
                *seal_failure = Some(error);
                return Err(rusqlite_err("secret release seal failed"));
            }
        };
        self.commit_agent_release(tx, call, request.requester, &grant, &record, now)?;
        let kind = if grant.duration == "once" {
            ReceiptGrant::Once
        } else {
            ReceiptGrant::Agent
        };
        write_receipt(
            tx,
            request,
            &aad_sha256,
            &record.incarnation,
            kind,
            &grant.id,
            &sealed,
            now,
        )?;
        Ok(Forwarded::Answer(Ok(ForwardedUse::Sealed(sealed))))
    }

    fn use_refused<T>(&self, call: &SecretUse, refusal: Refusal) -> Result<T, SecretUseRefusal> {
        Err(self.explain_refusal(call, refusal))
    }

    /// Record a refused agent use as [`Self::refuse_secret_target`] does, and keep the
    /// reason its sender may be told.
    fn explain_refusal(&self, call: &SecretUse, refusal: Refusal) -> SecretUseRefusal {
        let reason = refusal.reason();
        let error = self.refuse_secret_target(&call.name, call.sender, &call.target, refusal);
        SecretUseRefusal { error, reason }
    }

    fn refuse_secret_target(
        &self,
        name: &str,
        sender: SecretSender,
        target: &agent_secret::UseTarget,
        refusal: Refusal,
    ) -> SecretError {
        if refusal.detail == "local_programs_disabled" {
            return SecretError::SecretLocalProgramsDisabled;
        }
        if refusal.detail == "sealed_scope" {
            // The flip is compare-and-set and audited in one transaction. Failure remains opaque.
            let _ = self.fenced_write(|tx| {
                let incarnation: Option<String> = tx.query_row("SELECT incarnation FROM agent_secrets WHERE name=?1 AND state='active'",[name],|r|r.get(0)).optional()?;
                if let Some(incarnation) = incarnation {
                    // Another writer may have repaired/replaced the row while this call waited.
                    if self.check_secret_target(tx,name,sender,target)?.is_err_and(|r|r.detail=="sealed_scope") {
                        tx.execute("UPDATE agent_secrets SET state='corrupt' WHERE name=?1 AND incarnation=?2 AND state='active'",rusqlite::params![name,incarnation])?;
                        phone::audit(tx,&self.audit_key,AuditOp::SecretQuarantine,Some(format!("secret|{name}")),"vault",&[incarnation.as_bytes()])?;
                    }
                }
                Ok(())
            });
        }
        self.record_secret_use_refusal(sender, refusal.addressed.then_some(name), refusal.detail);
        SecretError::NotFound
    }

    pub(super) fn check_secret_use(
        &self,
        conn: &rusqlite::Connection,
        call: &SecretUse,
    ) -> rusqlite::Result<Result<Record, Refusal>> {
        if matches!(call.target, agent_secret::UseTarget::LocalProgram(_))
            && !phone::local_programs_enabled(conn)
        {
            return Ok(Err(Refusal {
                detail: "local_programs_disabled",
                addressed: false,
            }));
        }
        self.check_secret_target(conn, &call.name, call.sender, &call.target)
    }

    /// [`Self::check_secret_target`] for an automation on a vault that records no destination
    /// with its approval. The record's scope is what the approval card shows.
    pub(super) fn check_automation_target(
        &self,
        conn: &rusqlite::Connection,
        name: &str,
        target: &agent_secret::UseTarget,
    ) -> rusqlite::Result<Result<Record, Refusal>> {
        let mut record = match self.check_secret_target(conn, name, SecretSender::Basal, target)? {
            Ok(record) => record,
            Err(refusal) => return Ok(Err(refusal)),
        };
        match record.scope.for_unrecorded_automation() {
            Some(scope) if target.matches(&scope) => {
                record.scope = scope;
                Ok(Ok(record))
            }
            _ => Ok(Err(Refusal {
                detail: "target",
                addressed: true,
            })),
        }
    }

    fn check_secret_target(
        &self,
        conn: &rusqlite::Connection,
        name: &str,
        sender: SecretSender,
        target: &agent_secret::UseTarget,
    ) -> rusqlite::Result<Result<Record, Refusal>> {
        let row = conn.query_row("SELECT incarnation,state,kind,host,path_prefix,location,origin,envelope,scope_json FROM agent_secrets WHERE name=?1",[name], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Option<String>>(6)?,r.get::<_,Vec<u8>>(7)?,r.get::<_,Option<String>>(8)?))).optional()?;
        let Some((incarnation, state, kind, host, path_prefix, location, origin, blob, scope_json)) =
            row
        else {
            return Ok(Err(Refusal {
                detail: "unknown_name",
                addressed: false,
            }));
        };
        let refused = |detail| {
            Ok(Err(Refusal {
                detail,
                addressed: true,
            }))
        };
        // The password of another computer is no secret of this one, whatever put the row
        // here: its sender gets the answer for a name that isn't saved.
        if kind == "local_program" && !local_programs::usable_here(conn, &incarnation)? {
            return refused("unknown_name");
        }
        if state != "active" {
            return refused("corrupt");
        }
        let scope = match SecretScope::from_columns(
            &kind,
            host.as_deref(),
            path_prefix.as_deref(),
            location.as_deref(),
            origin.as_deref(),
            scope_json.as_deref(),
        ) {
            Ok(scope) => scope,
            Err(_) => return refused("sealed_scope"),
        };
        let material = match agent_secret::open(&self.key, &incarnation, name, &scope, &blob) {
            Ok(material) => material,
            Err(_) => return refused("sealed_scope"),
        };
        if !sender.admits(&scope) {
            return refused("kind");
        }
        if !target.matches(&scope) {
            return refused("target");
        }
        Ok(Ok(Record {
            incarnation,
            scope,
            material,
        }))
    }
}

fn choose_grant(
    conn: &rusqlite::Connection,
    store: &EncryptedStore,
    call: &SecretUse,
    asking_member: &str,
    incarnation: &str,
    now: i64,
) -> rusqlite::Result<GrantChoice> {
    if permission_mode_is_fleet(conn)? {
        return Ok(GrantChoice::Absent);
    }
    let closed = store.grant_revoke_barrier().is_closed();
    let provenance = if closed { "provenance" } else { "'operator'" };
    let website = if matches!(call.target, agent_secret::UseTarget::LocalProgram(_)) {
        None
    } else {
        crate::store::fleet_records::secrets::secret_scope(conn, &call.name)?
            .filter(|(current, _)| current == incarnation)
            .map(|(_, scope)| scope)
    };
    let mut stmt=conn.prepare(&format!("SELECT grant_id,scope_owner,scope_kind,scope_ref,coverage,duration,first_released,local_use,{provenance},covered,settlement_destination FROM secret_grants WHERE incarnation=?1 AND secret_name=?2 AND (duration='permanent' OR {}) AND asking_member_id=?4 AND sudo_start_id IS ?5 ORDER BY (duration='once'), (duration='permanent') DESC, CASE WHEN duration!='once' THEN expires_at_ms ELSE 0 END DESC, granted_at_ms, grant_id", timed_grant_serves("?3")))?;
    let rows = stmt.query_map(
        rusqlite::params![
            incarnation,
            call.name,
            now,
            asking_member,
            call.target.sudo_start_id()
        ],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, bool>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, String>(8)?,
                crate::store::secret_coverage::covered_column(r, 9)?,
                r.get::<_, Option<String>>(10)?,
            ))
        },
    )?;
    let mut gated = false;
    for row in rows {
        let (
            id,
            owner,
            kind,
            scope_ref,
            coverage,
            duration,
            first,
            local_use,
            provenance,
            covered,
            destination,
        ) = row?;
        match &call.target {
            agent_secret::UseTarget::LocalProgram(local) => {
                let Some(raw) = local_use else {
                    continue;
                };
                let mut stored: Value =
                    serde_json::from_str(&raw).map_err(|_| rusqlite_err("invalid local grant"))?;
                stored
                    .as_object_mut()
                    .ok_or_else(|| rusqlite_err("invalid local grant"))?
                    .remove("key");
                let expected = if duration == "once" {
                    local.members()
                } else {
                    local.triple()
                };
                if !local.durations().contains(&duration.as_str())
                    || stored != expected
                    || coverage != "scope"
                {
                    continue;
                }
            }
            agent_secret::UseTarget::ApiKey { .. } | agent_secret::UseTarget::SiteLogin { .. } => {
                let Some(scope) = &website else { continue };
                if local_use.is_some()
                    || !crate::store::secret_coverage::check_local(
                        conn,
                        incarnation,
                        scope,
                        destination.as_deref(),
                        covered.as_deref(),
                        Some(&call.target),
                    )?
                    .allows_use()
                {
                    continue;
                }
            }
        }
        let equal = |scope: &AskingScope| {
            scope.owner == owner && scope.kind == kind && scope.scope_ref == scope_ref
        };
        if (coverage == "scope" && equal(&call.scope))
            || (coverage == "agent_and_workers"
                && kind == "head"
                && (equal(&call.scope) || call.worker_parent.as_ref().is_some_and(equal)))
        {
            if duration != "once" && grant_revoke_barrier::lasting_grant_is_gated(&provenance) {
                gated = true;
                continue;
            }
            return Ok(GrantChoice::Available(Grant {
                id,
                first,
                duration,
            }));
        }
    }
    Ok(if gated {
        GrantChoice::Pending
    } else {
        GrantChoice::Absent
    })
}

/// Answer a forwarded release from its receipt, if `(requester, nonce)` has one.
///
/// `None` means no release was made for this nonce yet. Otherwise the stored sealed
/// bytes come back only if every condition still holds now; any failed condition
/// refuses the request rather than letting it fall through to a fresh release.
/// `kinds` names the receipt kinds the calling path can have written, so an agent
/// call never replays a flow release or the reverse.
#[allow(clippy::too_many_arguments)]
fn replay(
    tx: &rusqlite::Transaction<'_>,
    store: &EncryptedStore,
    request: &ReleaseRequest<'_>,
    aad_sha256: &str,
    incarnation: &str,
    kinds: &[ReceiptGrant],
    scope_and_target: Option<(&SecretScope, &agent_secret::UseTarget)>,
    now: i64,
) -> rusqlite::Result<Option<Forwarded>> {
    let row = tx
        .query_row(
            "SELECT aad_sha256,incarnation,grant_kind,grant_id,enc,ciphertext,expires_at_ms FROM secret_release_receipts WHERE requester=?1 AND nonce=?2",
            [request.requester, request.nonce],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((stored_aad, stored_incarnation, kind, grant_id, enc, ciphertext, expires_at_ms)) =
        row
    else {
        return Ok(None);
    };
    let denied = Some(Forwarded::Refused(Refusal {
        detail: RECEIPT_DENIED,
        addressed: true,
    }));
    let kind = [ReceiptGrant::Agent, ReceiptGrant::Once, ReceiptGrant::Flow]
        .into_iter()
        .find(|k| k.as_str() == kind)
        .ok_or_else(|| rusqlite_err("invalid release receipt grant kind"))?;
    if expires_at_ms <= now
        || enc.is_empty()
        || ciphertext.is_empty()
        || stored_aad != aad_sha256
        || stored_incarnation != incarnation
        || !kinds.contains(&kind)
    {
        return Ok(denied);
    }
    // The same liveness test grant selection applies, so revoking the grant, its
    // timed expiry, or a flow revoke ends replay at once, swept or not.
    let live = match kind {
        ReceiptGrant::Once => true,
        ReceiptGrant::Agent => tx.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM secret_grants WHERE grant_id=?1 AND incarnation=?2 AND asking_member_id=?3 AND (duration='permanent' OR {}))", timed_grant_serves("?4")),
            rusqlite::params![grant_id, incarnation, request.requester, now],
            |r| r.get::<_, bool>(0),
        )?,
        ReceiptGrant::Flow => tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM secret_flow_grants WHERE grant_id=?1 AND incarnation=?2 AND asking_member_id=?3)",
            rusqlite::params![grant_id, incarnation, request.requester],
            |r| r.get::<_, bool>(0),
        )?,
    };
    if !live {
        return Ok(denied);
    }
    // A consumed Once has only its receipt. Edits invalidate those receipts as well as
    // lasting ones; existing lasting grants must still cover the same target on a retry.
    if let Some((scope, target)) = scope_and_target.filter(|_| kind != ReceiptGrant::Once) {
        let query = match kind {
            ReceiptGrant::Agent => {
                "SELECT covered, settlement_destination FROM secret_grants WHERE grant_id = ?1"
            }
            ReceiptGrant::Flow if read_flow_destination(tx)? => {
                "SELECT covered, destination FROM secret_flow_grants WHERE grant_id = ?1"
            }
            ReceiptGrant::Flow => {
                "SELECT covered, NULL FROM secret_flow_grants WHERE grant_id = ?1"
            }
            ReceiptGrant::Once => unreachable!(),
        };
        let (covered, destination): (_, Option<String>) =
            tx.query_row(query, [&grant_id], |row| {
                Ok((
                    crate::store::secret_coverage::covered_column(row, 0)?,
                    row.get(1)?,
                ))
            })?;
        if !crate::store::secret_coverage::check_local(
            tx,
            incarnation,
            scope,
            destination.as_deref(),
            covered.as_deref(),
            Some(target),
        )?
        .allows_use()
        {
            return Ok(denied);
        }
    }
    if kind != ReceiptGrant::Once && store.grant_revoke_barrier().is_closed() {
        let sql = match kind {
            ReceiptGrant::Agent => "SELECT provenance FROM secret_grants WHERE grant_id=?1",
            ReceiptGrant::Flow => "SELECT provenance FROM secret_flow_grants WHERE grant_id=?1",
            ReceiptGrant::Once => unreachable!(),
        };
        let gated = tx.query_row(sql, [&grant_id], |r| {
            Ok(grant_revoke_barrier::lasting_grant_is_gated(
                &r.get::<_, String>(0)?,
            ))
        })?;
        if gated {
            return Ok(Some(Forwarded::Answer(Err(
                SecretError::GrantRevocationsPending,
            ))));
        }
    }
    Ok(Some(Forwarded::Answer(Ok(ForwardedUse::Sealed(
        SealedRelease { enc, ciphertext },
    )))))
}

fn read_flow_destination(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    Ok(super::read_schema_version(conn)? >= super::SECRET_FLOW_DESTINATION_SCHEMA_VERSION)
}

#[allow(clippy::too_many_arguments)]
fn write_receipt(
    tx: &rusqlite::Transaction<'_>,
    request: &ReleaseRequest<'_>,
    aad_sha256: &str,
    incarnation: &str,
    kind: ReceiptGrant,
    grant_id: &str,
    sealed: &SealedRelease,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO secret_release_receipts (requester,nonce,aad_sha256,incarnation,grant_kind,grant_id,enc,ciphertext,expires_at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        rusqlite::params![
            request.requester,
            request.nonce,
            aad_sha256,
            incarnation,
            kind.as_str(),
            grant_id,
            sealed.enc,
            sealed.ciphertext,
            now + SECRET_RELEASE_RECEIPT_LIFETIME_MS
        ],
    )?;
    Ok(())
}

fn release(record: &Record, now: i64) -> Result<Value, SecretError> {
    match (&record.scope, &record.material) {
        (SecretScope::LocalProgram { r#use, .. }, SecretMaterial::LocalProgram(value)) => Ok(
            json!({"status":"released","kind":"local_program","use":r#use,"value":value.expose()}),
        ),
        (
            SecretScope::ApiKey { location, .. } | SecretScope::ApiKeyRules { location, .. },
            SecretMaterial::ApiKey(key),
        ) => Ok(
            json!({"status":"released","kind":"agent_api_key","key_b64url":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.expose()),"location":location}),
        ),
        (
            SecretScope::SiteLogin { .. } | SecretScope::SiteLoginOrigins { .. },
            SecretMaterial::SiteLogin {
                username,
                password,
                otpauth,
            },
        ) => {
            let mut reply = json!({"status":"released","kind":"site_login","username":username.expose(),"password":password.expose()});
            if let Some(uri) = otpauth {
                let code =
                    agent_secret::totp(uri.expose(), now).map_err(|_| SecretError::StoreError)?;
                reply["totp"] = json!(code.expose());
            }
            Ok(reply)
        }
        _ => Err(SecretError::StoreError),
    }
}

/// [`release`] under a permission of a fleet vault. The reply has `sign_in: true` when that
/// permission also covers pressing the website's sign-in button, and no such member otherwise.
/// A reader then asks the person, as it did before. The daemon takes the member out again for a
/// browser module that can't read it.
fn release_with_sign_in(record: &Record, sign_in: bool, now: i64) -> Result<Value, SecretError> {
    let mut reply = release(record, now)?;
    if sign_in && record.scope.is_site_login() {
        reply["sign_in"] = json!(true);
    }
    Ok(reply)
}

fn approval_reply(id: &str, statement: &[u8], expiry: i64) -> SecretUseOutcome {
    SecretUseOutcome {
        reply: json!({"status":"approval_required","request_id":id,"statement_b64url":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(statement),"expires_at_ms":expiry}),
        last_use: None,
    }
}

/// [`pending`] for an SSH signature or a call that another computer forwarded. What the module
/// of another computer does with its card isn't known here.
fn ten_minute_request(
    tx: &rusqlite::Transaction<'_>,
    call: &SecretUse,
    asking_member: &str,
    incarnation: &str,
    scope: Option<&SecretScope>,
    fingerprint: Option<&str>,
    now: i64,
) -> rusqlite::Result<Result<SecretUseOutcome, SecretError>> {
    let card = OwnCardLifetime::TenMinutes;
    let outcome = pending(
        tx,
        call,
        asking_member,
        incarnation,
        scope,
        fingerprint,
        card,
        now,
    )?;
    Ok(outcome.and_then(|outcome| outcome.done().map_err(|refusal| refusal.error)))
}

#[allow(clippy::too_many_arguments)]
fn pending(
    tx: &rusqlite::Transaction<'_>,
    call: &SecretUse,
    asking_member: &str,
    incarnation: &str,
    scope: Option<&SecretScope>,
    fingerprint: Option<&str>,
    card: OwnCardLifetime,
    now: i64,
) -> rusqlite::Result<Result<LocalUseOutcome, SecretError>> {
    // A fleet vault files its cards on the fleet approval paths; a fleet call that reaches
    // here had no computer to file for, so it gets no card.
    if permission_mode_is_fleet(tx)? {
        return Ok(Ok(LocalUseOutcome::Done(SecretUseOutcome {
            reply: OpenCard::approval_required(None),
            last_use: None,
        })));
    }
    let member = match phone::self_member(tx) {
        Ok(member) => member,
        Err(SecretError::StoreError) => return Err(rusqlite_err("member lookup failed")),
        Err(error) => return Ok(Err(error)),
    };
    let run = || -> rusqlite::Result<Result<LocalUseOutcome, SecretError>> {
        let local_use = match &call.target {
            agent_secret::UseTarget::LocalProgram(local) => {
                let mut members = local.members();
                if let Some(fp) = fingerprint {
                    members["key"] = json!({"credential_id":call.name,"fingerprint":fp});
                }
                Some(members.to_string())
            }
            agent_secret::UseTarget::ApiKey { .. } | agent_secret::UseTarget::SiteLogin { .. } => {
                None
            }
        };
        // Housekeeping only: drop consumed and expired requests, and requests
        // whose serving member id is no longer this vault's. Live requests from any
        // asker stay.
        tx.execute("DELETE FROM secret_pending_requests WHERE consumed!=0 OR request_expires_at_ms<=?1 OR member_id!=?2",rusqlite::params![now,member])?;
        // A request is reused only for the same asker, so two computers whose agents carry
        // the same scope stamp each get their own approval, never a shared one.
        let start_id = call.target.sudo_start_id();
        let mut stmt = tx.prepare("SELECT request_id,statement_bytes,request_expires_at_ms,covered FROM secret_pending_requests WHERE request_kind='approve' AND flow_id IS NULL AND incarnation=?1 AND mapped_owner=?2 AND mapped_kind=?3 AND mapped_ref=?4 AND coverage=?5 AND asking_member_id=?6 AND local_use IS ?7 AND sudo_start_id IS ?8 ORDER BY request_id")?;
        let mut requests = stmt.query(rusqlite::params![
            incarnation,
            call.scope.owner,
            call.scope.kind,
            call.scope.scope_ref,
            call.coverage,
            asking_member,
            local_use,
            start_id
        ])?;
        while let Some(row) = requests.next()? {
            let covered = crate::store::secret_coverage::covered_column(row, 3)?;
            if local_use.is_none() {
                let Some(scope) = scope else { continue };
                if !crate::store::secret_coverage::check(
                    tx,
                    incarnation,
                    scope,
                    None,
                    covered.as_deref(),
                    Some(&call.target),
                )?
                .allows_use()
                {
                    continue;
                }
            }
            let id: String = row.get(0)?;
            let bytes: Vec<u8> = row.get(1)?;
            return Ok(Ok(LocalUseOutcome::Done(approval_reply(
                &id,
                &bytes,
                row.get(2)?,
            ))));
        }
        // The per-scope limit counts this asker's requests only, so another computer
        // cannot use up the quota of a scope stamp it happens to share.
        // At a limit no open request gives way, as one does in fleet mode. The caller filed the
        // card itself and doesn't ask again while it waits, so the vault can't tell a card that
        // the person is looking at from one that nobody waits for, nor take it back.
        let (total,scope_count):(usize,usize)=tx.query_row("SELECT COUNT(*),COALESCE(SUM(mapped_owner=?1 AND mapped_kind=?2 AND mapped_ref=?3 AND asking_member_id=?4),0) FROM secret_pending_requests WHERE request_kind='approve' AND flow_id IS NULL",rusqlite::params![call.scope.owner,call.scope.kind,call.scope.scope_ref,asking_member],|r|Ok((super::get_sql_uint(r, 0)?,super::get_sql_uint(r, 1)?)))?;
        if total >= MAX_SECRET_PENDING_TOTAL || scope_count >= MAX_SECRET_PENDING_PER_SCOPE {
            return Ok(Err(SecretError::PendingLimit));
        }
        // The caller files the card, so it decides how long the card can stay open. A program
        // waits for a minute or two at most, so its request never needs longer.
        let lifetime = match card {
            _ if local_use.is_some() => SECRET_PENDING_LIFETIME_LIMIT_MS,
            OwnCardLifetime::TenMinutes => SECRET_PENDING_LIFETIME_LIMIT_MS,
            OwnCardLifetime::Day => USE_SECRET_PENDING_LIFETIME_LIMIT_MS,
            OwnCardLifetime::Unknown => return Ok(Ok(LocalUseOutcome::NeedsCardLifetime)),
        };
        let id = agent_secret::request_id(now)
            .map_err(|_| rusqlite_err("request id generation failed"))?;
        let expiry = now + lifetime;
        // The statement has fixed ASCII keys, no floats, and integers in JSON's exact range.
        // Sorted serde_json maps therefore use JCS key ordering; string values such as
        // `agent` and `scope.ref` retain their UTF-8 bytes without normalization.
        // A forwarded request carries the v1 object plus `asking_member_id` under a
        // v2 tag; a local one stays v1 byte for byte.
        let statement = if let agent_secret::UseTarget::LocalProgram(local) = &call.target {
            match agent_secret::local_approval_statement(
                &id,
                &member,
                incarnation,
                call,
                local,
                fingerprint,
                expiry,
                asking_member,
            ) {
                Ok(statement) => statement,
                Err(error) => return Ok(Err(error)),
            }
        } else {
            agent_secret::approval_statement_for_asker(
                &id,
                &member,
                incarnation,
                call,
                scope.expect("value secret scope"),
                expiry,
                asking_member,
            )
        };
        let bytes = serde_json::to_vec(&statement)
            .map_err(|_| rusqlite_err("statement encoding failed"))?;
        let digest = phone::hex(&payload_hash(&bytes));
        let covered = scope
            .map(|scope| crate::store::secret_coverage::snapshot(tx, incarnation, scope, None))
            .transpose()?
            .flatten();
        tx.execute("INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,mapped_owner,mapped_kind,mapped_ref,mapped_epoch,coverage,agent_id,statement_bytes,statement_sha256,request_expires_at_ms,asking_member_id,local_use,sudo_start_id,covered) VALUES (?1,'approve',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",rusqlite::params![id,call.name,incarnation,member,call.scope.owner,call.scope.kind,call.scope.scope_ref,super::sql_i64(call.scope.epoch)?,call.coverage,call.agent_id,bytes,digest,expiry,asking_member,local_use,start_id,covered])?;
        Ok(Ok(LocalUseOutcome::Done(approval_reply(
            &id, &bytes, expiry,
        ))))
    };
    run()
}

#[cfg(test)]
#[path = "store_secret_use_tests.rs"]
mod tests;
#[cfg(test)]
mod v2_use_tests {
    use super::*;
    use crate::{secret::Secret, store::taxonomy_tests::rig};
    use std::sync::Arc;

    const V2_MEMBER: &str = "fed-computer:22222222222222222222222222222222";
    const V2_ASKER: &str = "fed-computer:11111111111111111111111111111111";
    const V2_NOW: i64 = 1_700_000_000_000;

    fn v2_scope() -> SecretScope {
        SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: Some("/repos/a".into()),
            location: "header:X-Api-Key".into(),
        }
    }

    fn v2_call() -> SecretUse {
        SecretUse {
            name: "key".into(),
            sender: SecretSender::Aft,
            scope: AskingScope {
                owner: "reserved:prefrontal-core".into(),
                kind: "head".into(),
                scope_ref: "H".into(),
                epoch: 7,
            },
            worker_parent: None,
            coverage: "scope".into(),
            agent_id: Some("agent-A".into()),
            target: agent_secret::UseTarget::ApiKey {
                scheme: "https".into(),
                query: None,
                host: "x.test".into(),
                port: 443,
                path: "/repos/a/canary-token".into(),
            },
        }
    }

    fn v2_setup(tag: &str) -> (crate::test_support::TestTempDir, Arc<EncryptedStore>) {
        let (root, store) = rig(tag, 65);
        store
            .set_federation_self_member_audited(
                V2_MEMBER,
                crate::audit::AuditCtx::admin(crate::audit::AuditOp::FederationSelfSet),
            )
            .unwrap();
        let incarnation = format!(
            "{:032x}",
            b"key".iter().copied().map(u64::from).sum::<u64>()
        );
        let blob = agent_secret::seal(
            &store.key,
            &incarnation,
            "key",
            &v2_scope(),
            &SecretMaterial::ApiKey(Secret::new(b"material-canary".to_vec())),
        )
        .unwrap();
        let scope = v2_scope();
        let (host, prefix, location, origin) = phone::columns(&scope);
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,record_version,key_id,envelope,created_at_ms) VALUES ('key',?1,?2,'active',?3,?4,?5,?6,1,?7,?8,?9)",
                    rusqlite::params![
                        v2_scope().kind(),
                        incarnation,
                        host,
                        prefix,
                        location,
                        origin,
                        store.key_id.to_hex(),
                        blob,
                        V2_NOW
                    ],
                )?;
                crate::store::secret_coverage::seed_rules(tx, &incarnation, &scope)
            })
            .unwrap();
        (root, Arc::new(store))
    }

    #[test]
    fn forwarded_use_pending_carries_v2_statement_with_asker() {
        let (_root, store) = v2_setup("v2-use-forwarded");
        let outcome = store
            .secret_use_from(&v2_call(), V2_ASKER, || V2_NOW)
            .unwrap();
        assert_eq!(outcome.reply["status"], "approval_required");
        let request_id = outcome.reply["request_id"].as_str().unwrap().to_owned();
        let (bytes, asker): (Vec<u8>, String) = store
            .store
            .with_conn(|c| {
                c.query_row(
                    "SELECT statement_bytes,asking_member_id FROM secret_pending_requests WHERE request_id=?1",
                    [&request_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(asker, V2_ASKER);
        let statement: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(statement["v"], "ck-secret-use-statement/v2");
        assert_eq!(statement["asking_member_id"], V2_ASKER);
        assert_eq!(statement["member_id"], V2_MEMBER);
        assert_eq!(serde_json::to_vec(&statement).unwrap(), bytes);
    }

    #[test]
    fn local_use_pending_stays_v1_without_asker() {
        let (_root, store) = v2_setup("v2-use-local");
        let outcome = store.secret_use(&v2_call(), || V2_NOW).unwrap();
        let request_id = outcome.reply["request_id"].as_str().unwrap().to_owned();
        let (bytes, asker): (Vec<u8>, String) = store
            .store
            .with_conn(|c| {
                c.query_row(
                    "SELECT statement_bytes,asking_member_id FROM secret_pending_requests WHERE request_id=?1",
                    [&request_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(asker, "");
        let statement: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(statement["v"], "ck-secret-use-statement/v1");
        assert!(statement.get("asking_member_id").is_none());
        assert_eq!(serde_json::to_vec(&statement).unwrap(), bytes);
    }
}

/// Release receipts: a forwarded release is answered again, byte for byte, only while
/// its receipt, its AAD, the secret's incarnation and the grant it used all still hold.
#[cfg(test)]
mod receipt_tests {
    use super::*;
    use crate::{secret::Secret, store::taxonomy_tests::rig};
    use agent_secret::{FlowIdentity, SecretFlowUse};
    use std::cell::Cell;

    const SEED: u8 = 67;
    const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
    const ASKER: &str = "fed-computer:11111111111111111111111111111111";
    const PAIRING: &str = "pair-A";
    const NONCE: &str = "0123456789abcdef0123456789abcdef";
    const FIRST: &str = "00000000000000000000000000000001";
    const SECOND: &str = "00000000000000000000000000000002";
    const NOW: i64 = 1_700_000_000_000;
    const LIFETIME: i64 = SECRET_RELEASE_RECEIPT_LIFETIME_MS;

    fn aad() -> Vec<u8> {
        format!(
            r#"{{"secret_name":"key","requester":"{ASKER}","home":"{MEMBER}","nonce":"{NONCE}","recipient_key_id":"kem-1","call_sha256":"{}"}}"#,
            "ab".repeat(32)
        )
        .into_bytes()
    }

    fn scope() -> SecretScope {
        SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: Some("/repos/a".into()),
            location: "header:X-Api-Key".into(),
        }
    }

    fn call() -> SecretUse {
        SecretUse {
            name: "key".into(),
            sender: SecretSender::Aft,
            scope: AskingScope {
                owner: "reserved:prefrontal-core".into(),
                kind: "head".into(),
                scope_ref: "H".into(),
                epoch: 7,
            },
            worker_parent: None,
            coverage: "scope".into(),
            agent_id: Some("agent-A".into()),
            target: agent_secret::UseTarget::ApiKey {
                scheme: "https".into(),
                query: None,
                host: "x.test".into(),
                port: 443,
                path: "/repos/a/canary-token".into(),
            },
        }
    }

    fn flow_call() -> SecretFlowUse {
        SecretFlowUse {
            name: "key".into(),
            flow: FlowIdentity {
                flow_id: "daily-fetch".into(),
                version: 7,
                code_hash: "0123456789abcdef".repeat(4),
                install_id: "install-A".into(),
            },
            target: call().target,
            method: Some("GET".into()),
        }
    }

    fn seed(store: &EncryptedStore, incarnation: &str) {
        let blob = agent_secret::seal(
            &store.key,
            incarnation,
            "key",
            &scope(),
            &SecretMaterial::ApiKey(Secret::new(b"material-canary".to_vec())),
        )
        .unwrap();
        let scope = scope();
        let (host, prefix, location, origin) = phone::columns(&scope);
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,record_version,key_id,envelope,created_at_ms) VALUES ('key',?1,?2,'active',?3,?4,?5,?6,1,?7,?8,?9)",
                    rusqlite::params![scope.kind(), incarnation, host, prefix, location, origin, store.key_id.to_hex(), blob, NOW],
                )?;
                crate::store::secret_coverage::seed_rules(tx, incarnation, &scope)
            })
            .unwrap();
    }

    fn setup(tag: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
        let (root, store) = rig(tag, SEED);
        store
            .set_federation_self_member_audited(
                MEMBER,
                crate::audit::AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        seed(&store, FIRST);
        store
            .create_member_grant_audited(
                ASKER,
                crate::federation::MemberGrantOperation::SecretUse,
                &crate::federation::MemberGrantSelector::None,
                PAIRING,
            )
            .unwrap();
        (root, store)
    }

    fn reopen(root: &crate::test_support::TestTempDir) -> EncryptedStore {
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let sqlite = cortexkit_store::open_sqlite(&descriptor).unwrap();
        EncryptedStore::open(sqlite, MasterKey::from_bytes([SEED; 32])).unwrap()
    }

    /// An agent grant for [`ASKER`] on the secret's current incarnation.
    fn agent_grant(store: &EncryptedStore, id: &str, duration: &str, expiry: i64) {
        store.fenced_write(|tx| tx.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,asking_member_id,covered) SELECT ?1,name,incarnation,'reserved:prefrontal-core','head','H','scope',?2,?3,?4,'envelope-hash',?5,(SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=agent_secrets.incarnation) FROM agent_secrets WHERE name='key'", rusqlite::params![id, duration, expiry, NOW, ASKER]).map(|_| ())).unwrap();
    }

    #[test]
    fn a_timed_grant_from_a_clock_that_was_ahead_does_not_serve_until_it_begins() {
        let (_root, store) = setup("timed-start");
        let day = 24 * 60 * 60 * 1_000;
        let hour = 60 * 60 * 1_000;
        for (duration, length, ahead, serves) in [
            ("hour", hour, TIMED_START_GRACE_MS, true),
            ("hour", hour, TIMED_START_GRACE_MS + 1, false),
            ("session", day, TIMED_START_GRACE_MS, true),
            ("session", day, day, false),
            ("permanent", 0, day, true),
        ] {
            let sql = |statement: &str| {
                store
                    .fenced_write(|tx| tx.execute(statement, []).map(|_| ()))
                    .unwrap();
            };
            sql("DELETE FROM secret_grants");
            agent_grant(&store, "timed", duration, NOW + ahead + length);
            let chosen = store
                .store
                .with_conn(|conn| {
                    let incarnation: String =
                        conn.query_row("SELECT incarnation FROM agent_secrets", [], |r| r.get(0))?;
                    choose_grant(conn, &store, &call(), ASKER, &incarnation, NOW)
                })
                .unwrap();
            assert_eq!(
                !matches!(chosen, GrantChoice::Absent),
                serves,
                "{duration} {ahead}"
            );
        }
    }

    /// A flow grant for [`ASKER`] matching [`flow_call`].
    fn flow_grant(store: &EncryptedStore, id: &str) {
        let flow = flow_call().flow;
        store.fenced_write(|tx| tx.execute("INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,flow_code_hash,flow_install_id,methods,granted_at_ms,envelope_sha256,asking_member_id,covered) SELECT ?1,name,incarnation,?2,?3,?4,?5,'[\"GET\"]',?6,'envelope-hash',?7,(SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=agent_secrets.incarnation) FROM agent_secrets WHERE name='key'", rusqlite::params![id, flow.flow_id, crate::store::sql_i64(flow.version)?, flow.code_hash, flow.install_id, NOW, ASKER]).map(|_| ())).unwrap();
    }

    fn count(store: &EncryptedStore, query: &str) -> i64 {
        store
            .store
            .with_conn(|c| c.query_row(query, [], |r| r.get(0)))
            .unwrap()
    }

    fn releases(store: &EncryptedStore) -> i64 {
        count(
            store,
            "SELECT COUNT(*) FROM audit_log WHERE op='secret_first_release'",
        )
    }

    fn refusals(store: &EncryptedStore) -> i64 {
        count(
            store,
            "SELECT COALESCE(SUM(repeat_count), 0) FROM auth_events WHERE credential_id='secret|key' AND detail='release_receipt'",
        )
    }

    /// The `n`th fresh seal. Every seal produces new bytes, so a reply equal to an
    /// earlier one can only have come from the receipt.
    fn sealed(n: u32) -> ForwardedUse {
        ForwardedUse::Sealed(SealedRelease {
            enc: format!("enc-{n}").into_bytes(),
            ciphertext: format!("ciphertext-{n}").into_bytes(),
        })
    }

    fn request(aad: &[u8]) -> ReleaseRequest<'_> {
        ReleaseRequest {
            requester: ASKER,
            pairing_id: PAIRING,
            nonce: NONCE,
            aad,
        }
    }

    /// Forward [`call`] with `aad` at `now`, counting fresh seals in `seals`.
    fn forward(
        store: &EncryptedStore,
        aad: &[u8],
        now: i64,
        seals: &Cell<u32>,
    ) -> Result<ForwardedUse, SecretError> {
        let seal = |reply: &Value| -> Result<SealedRelease, ()> {
            assert_eq!(reply["status"], "released", "{reply}");
            seals.set(seals.get() + 1);
            let ForwardedUse::Sealed(sealed) = sealed(seals.get()) else {
                unreachable!()
            };
            Ok(sealed)
        };
        store
            .secret_use_sealed(&call(), &request(aad), seal, || now)
            .map(|sealed| sealed.expect("seal"))
    }

    fn forward_flow(
        store: &EncryptedStore,
        aad: &[u8],
        now: i64,
        seals: &Cell<u32>,
    ) -> Result<ForwardedUse, SecretError> {
        let seal = |_: &Value| -> Result<SealedRelease, ()> {
            seals.set(seals.get() + 1);
            let ForwardedUse::Sealed(sealed) = sealed(seals.get()) else {
                unreachable!()
            };
            Ok(sealed)
        };
        store
            .secret_flow_use_sealed(&flow_call(), &request(aad), seal, || now)
            .map(|sealed| sealed.expect("seal"))
    }

    #[test]
    fn a_once_release_is_replayed_until_one_tick_before_expiry_and_refused_at_it() {
        let (_root, store) = setup("receipt-once");
        agent_grant(&store, "once-1", "once", NOW + LIFETIME * 2);
        let seals = Cell::new(0);
        assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM secret_grants"),
            0,
            "the once grant is consumed"
        );
        assert_eq!(releases(&store), 1);
        let row: (String, String, String, String, Vec<u8>, Vec<u8>, i64) = store
            .store
            .with_conn(|c| {
                c.query_row(
                    "SELECT aad_sha256,incarnation,grant_kind,grant_id,enc,ciphertext,expires_at_ms FROM secret_release_receipts WHERE requester=?1 AND nonce=?2",
                    [ASKER, NONCE],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
                )
            })
            .unwrap();
        assert_eq!(
            row,
            (
                phone::hex(&payload_hash(&aad())),
                FIRST.to_owned(),
                "once".to_owned(),
                "once-1".to_owned(),
                b"enc-1".to_vec(),
                b"ciphertext-1".to_vec(),
                NOW + LIFETIME
            )
        );

        // A dropped reply's retry gets the stored bytes, with no second release.
        assert_eq!(
            forward(&store, &aad(), NOW + LIFETIME - 1, &seals),
            Ok(sealed(1))
        );
        assert_eq!(seals.get(), 1);
        assert_eq!(releases(&store), 1);
        assert_eq!(refusals(&store), 0);

        // At expiry the retry is refused even though a fresh grant could release, and
        // even though no sweep has deleted the receipt.
        agent_grant(&store, "once-2", "once", NOW + LIFETIME * 2);
        assert_eq!(
            forward(&store, &aad(), NOW + LIFETIME, &seals),
            Err(SecretError::NotFound)
        );
        assert_eq!(seals.get(), 1);
        assert_eq!(releases(&store), 1);
        assert_eq!(refusals(&store), 1);
        assert_eq!(
            count(
                &store,
                "SELECT COUNT(*) FROM secret_grants WHERE grant_id='once-2'"
            ),
            1,
            "nothing is consumed"
        );
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM secret_pending_requests"),
            0
        );
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM secret_release_receipts"),
            1
        );
    }

    #[test]
    fn other_aad_bytes_for_the_same_nonce_are_refused_and_leave_the_receipt() {
        let (_root, store) = setup("receipt-aad");
        agent_grant(&store, "always", "permanent", 0);
        let seals = Cell::new(0);
        assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
        let respaced = String::from_utf8(aad()).unwrap().replace("\",\"", "\", \"");
        let other_key = String::from_utf8(aad()).unwrap().replace("kem-1", "kem-2");
        for (n, other) in [respaced, other_key].iter().enumerate() {
            assert_eq!(
                forward(&store, other.as_bytes(), NOW + 1, &seals),
                Err(SecretError::NotFound)
            );
            assert_eq!(refusals(&store), n as i64 + 1);
        }
        assert_eq!(seals.get(), 1);
        assert_eq!(releases(&store), 1);
        // The exact bytes still replay.
        assert_eq!(forward(&store, &aad(), NOW + 2, &seals), Ok(sealed(1)));
    }

    #[test]
    fn an_expired_hour_or_session_grant_ends_replay_before_its_receipt_expires() {
        for duration in ["hour", "session"] {
            let (_root, store) = setup(&format!("receipt-timed-{duration}"));
            agent_grant(&store, "timed", duration, NOW + 1_000);
            let seals = Cell::new(0);
            assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
            assert_eq!(forward(&store, &aad(), NOW + 999, &seals), Ok(sealed(1)));
            assert_eq!(
                forward(&store, &aad(), NOW + 1_000, &seals),
                Err(SecretError::NotFound)
            );
            assert_eq!(refusals(&store), 1);
            assert_eq!(seals.get(), 1);
            // Refused by its own expiry check: the grant has not been swept.
            assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 1);
        }
    }

    /// A stored release is repeated only when its saved grant could release again. While
    /// removals made earlier are still unread, a grant of unknown origin can't.
    #[test]
    fn grant_revoke_barrier_holds_a_replay_under_a_saved_grant() {
        for flow in [false, true] {
            let (_root, store) = setup("receipt-revocations-pending");
            let repeat = if flow { forward_flow } else { forward };
            let table = if flow {
                flow_grant(&store, "saved");
                "secret_flow_grants"
            } else {
                agent_grant(&store, "saved", "permanent", 0);
                "secret_grants"
            };
            let seals = Cell::new(0);
            assert_eq!(repeat(&store, &aad(), NOW, &seals), Ok(sealed(1)));

            let barrier = store.grant_revoke_barrier();
            barrier.arm();
            let binding = barrier.bind("box_receipt").unwrap();
            for provenance in ["legacy_unproved", "card"] {
                store
                    .fenced_write(|tx| {
                        tx.execute(&format!("UPDATE {table} SET provenance=?1"), [provenance])
                    })
                    .unwrap();
                assert_eq!(
                    repeat(&store, &aad(), NOW + 1, &seals),
                    Err(SecretError::GrantRevocationsPending),
                    "{table} {provenance}"
                );
            }
            assert_eq!((seals.get(), refusals(&store)), (1, 0));
            barrier.drained(&binding);
            assert_eq!(repeat(&store, &aad(), NOW + 2, &seals), Ok(sealed(1)));

            barrier.bind("box_receipt_next").unwrap();
            store
                .fenced_write(|tx| {
                    tx.execute(&format!("UPDATE {table} SET provenance='operator'"), [])
                })
                .unwrap();
            assert_eq!(repeat(&store, &aad(), NOW + 3, &seals), Ok(sealed(1)));
            assert_eq!((seals.get(), releases(&store)), (1, 1));
        }
    }

    #[test]
    fn revoking_the_grant_ends_replay() {
        let (_root, store) = setup("receipt-revoke");
        agent_grant(&store, "always", "permanent", 0);
        let seals = Cell::new(0);
        assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
        store
            .secret_operator_revoke_audited("always", "operator")
            .unwrap();
        assert_eq!(
            forward(&store, &aad(), NOW + 1, &seals),
            Err(SecretError::NotFound)
        );
        assert_eq!(refusals(&store), 1);
        assert_eq!(seals.get(), 1);
    }

    #[test]
    fn deleting_and_recreating_the_secret_ends_replay() {
        let (_root, store) = setup("receipt-recreate");
        agent_grant(&store, "always", "permanent", 0);
        let seals = Cell::new(0);
        assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
        store
            .secret_operator_delete_audited("key", "operator")
            .unwrap();
        seed(&store, SECOND);
        // A live grant on the new incarnation must not let the old nonce through.
        agent_grant(&store, "again", "permanent", 0);
        assert_eq!(
            forward(&store, &aad(), NOW + 1, &seals),
            Err(SecretError::NotFound)
        );
        assert_eq!(refusals(&store), 1);
        assert_eq!(seals.get(), 1);
        assert_eq!(releases(&store), 1);
    }

    #[test]
    fn a_flow_release_replays_until_its_flow_grants_are_revoked() {
        let (_root, store) = setup("receipt-flow");
        flow_grant(&store, "flow-1");
        let seals = Cell::new(0);
        assert_eq!(forward_flow(&store, &aad(), NOW, &seals), Ok(sealed(1)));
        assert_eq!(releases(&store), 1);
        assert_eq!(forward_flow(&store, &aad(), NOW + 1, &seals), Ok(sealed(1)));
        // An agent call can never be answered by a flow release's receipt.
        agent_grant(&store, "always", "permanent", 0);
        assert_eq!(
            forward(&store, &aad(), NOW + 1, &seals),
            Err(SecretError::NotFound)
        );
        assert_eq!(
            store
                .revoke_flow_grants_from("install-A", None, ASKER, PAIRING)
                .unwrap(),
            1
        );
        assert_eq!(
            forward_flow(&store, &aad(), NOW + 2, &seals),
            Err(SecretError::NotFound)
        );
        assert_eq!(refusals(&store), 2);
        assert_eq!(seals.get(), 1);
        assert_eq!(releases(&store), 1);
    }

    #[test]
    fn a_flow_receipt_does_not_replay_outside_the_stored_destination() {
        let (_root, store) = setup("receipt-flow-destination");
        flow_grant(&store, "flow-1");
        let set_destination = |prefix| {
            let destination = json!({
                "host": "x.test", "path_prefix": prefix, "location": "header:X-Api-Key"
            });
            store
                .fenced_write(|tx| {
                    tx.execute(
                        "UPDATE secret_flow_grants SET destination=?1 WHERE grant_id='flow-1'",
                        [destination.to_string()],
                    )
                })
                .unwrap();
        };
        let seals = Cell::new(0);
        let aad = aad();
        set_destination("/repos/a/canary-token");
        assert_eq!(forward_flow(&store, &aad, NOW, &seals), Ok(sealed(1)));
        assert_eq!(forward_flow(&store, &aad, NOW + 1, &seals), Ok(sealed(1)));

        // Keep the receipt's grant live and its supporting rule unchanged, but give
        // that grant a different destination under the same rule.
        set_destination("/repos/a/reports");
        assert_eq!(
            forward_flow(&store, &aad, NOW + 2, &seals),
            Err(SecretError::NotFound)
        );
        assert_eq!(seals.get(), 1);
        assert_eq!(releases(&store), 1);
        assert_eq!(refusals(&store), 1);
    }

    #[test]
    fn receipts_survive_restart_and_are_swept_after_expiry() {
        let tag = "receipt-restart";
        let (root, store) = setup(tag);
        agent_grant(&store, "once-1", "once", NOW + LIFETIME * 2);
        let seals = Cell::new(0);
        assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
        drop(store);
        let store = reopen(&root);
        assert_eq!(forward(&store, &aad(), NOW + 1, &seals), Ok(sealed(1)));
        assert_eq!(releases(&store), 1);
        // A local call that reaches the write path sweeps the payload at expiry,
        // but the nonce remains spent.
        for (now, left) in [(NOW + LIFETIME - 1, 1), (NOW + LIFETIME, 0)] {
            let _ = store.secret_use(&call(), || now);
            assert_eq!(
                count(&store, "SELECT COUNT(*) FROM secret_release_receipts WHERE length(enc) != 0 OR length(ciphertext) != 0"),
                left
            );
            assert_eq!(
                count(&store, "SELECT COUNT(*) FROM secret_release_receipts"),
                1
            );
        }
    }

    #[test]
    fn a_swept_release_nonce_cannot_spend_a_grant_again() {
        for duration in ["permanent", "once"] {
            let (_root, store) = setup(duration);
            agent_grant(&store, "original", duration, NOW + LIFETIME * 2);
            let seals = Cell::new(0);
            assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
            if duration == "once" {
                agent_grant(&store, "replacement", "once", NOW + LIFETIME * 2);
            }

            // A different admitted operation reaches the receipt sweep before the resend.
            let _ = store.secret_use(&call(), || NOW + LIFETIME);
            assert!(matches!(
                forward(&store, &aad(), NOW + LIFETIME + 1, &seals),
                Err(SecretError::NotFound)
            ));
            assert_eq!(seals.get(), 1);
            assert_eq!(releases(&store), 1);
            assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 1);
        }
    }

    #[test]
    fn a_nameless_retry_replays_its_receipt_before_selecting_candidates() {
        let (_root, store) = setup("receipt-nameless-selection");
        let basic_scope = || SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: Some("/repos/a".into()),
            location: "authorization_basic:git".into(),
        };
        let seed_basic = |name: &str, incarnation: &str| {
            let scope = basic_scope();
            let blob = agent_secret::seal(
                &store.key,
                incarnation,
                name,
                &scope,
                &SecretMaterial::ApiKey(Secret::new(b"material-canary".to_vec())),
            )
            .unwrap();
            let (host, prefix, location, origin) = phone::columns(&scope);
            store.fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,record_version,key_id,envelope,created_at_ms) VALUES (?1,?2,?3,'active',?4,?5,?6,?7,1,?8,?9,?10)",
                    rusqlite::params![name, scope.kind(), incarnation, host, prefix, location, origin, store.key_id.to_hex(), blob, NOW],
                )?;
                crate::store::secret_coverage::seed_rules(tx, incarnation, &scope)
            }).unwrap();
        };
        seed_basic("basic", "00000000000000000000000000000003");
        store.fenced_write(|tx| {
            tx.execute(
                "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,asking_member_id,covered) SELECT 'once-basic',name,incarnation,'reserved:prefrontal-core','head','H','scope','once',?1,?2,'envelope-hash',?3,(SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=agent_secrets.incarnation) FROM agent_secrets WHERE name='basic'",
                rusqlite::params![NOW + LIFETIME * 2, NOW, ASKER],
            ).map(|_| ())
        }).unwrap();
        let named = call();
        let target = agent_secret::SecretUseByTarget {
            sender: named.sender,
            scope: named.scope,
            worker_parent: named.worker_parent,
            coverage: named.coverage,
            agent_id: named.agent_id,
            target: named.target,
        };
        let seals = Cell::new(0);
        let forward = |request: &ReleaseRequest<'_>| {
            let seal = |_: &Value| -> Result<SealedRelease, ()> {
                seals.set(seals.get() + 1);
                let ForwardedUse::Sealed(sealed) = sealed(seals.get()) else {
                    unreachable!()
                };
                Ok(sealed)
            };
            store
                .secret_use_by_target_sealed(&target, request, seal, || NOW)
                .map(|answer| answer.expect("seal"))
        };
        let aad = aad();
        assert_eq!(forward(&request(&aad)), Ok(sealed(1)));
        assert_eq!(
            count(
                &store,
                "SELECT COUNT(*) FROM secret_grants WHERE secret_name='basic'"
            ),
            0
        );

        seed_basic("other", "00000000000000000000000000000004");
        assert_eq!(forward(&request(&aad)), Ok(sealed(1)));
        assert_eq!(seals.get(), 1);
        assert_eq!(releases(&store), 1);

        let other_nonce = "1123456789abcdef0123456789abcdef";
        let other_aad = String::from_utf8(aad.clone())
            .unwrap()
            .replace(NONCE, other_nonce);
        let other_request = ReleaseRequest {
            requester: ASKER,
            pairing_id: PAIRING,
            nonce: other_nonce,
            aad: other_aad.as_bytes(),
        };
        assert_eq!(forward(&other_request), Err(SecretError::Ambiguous));
        assert_eq!(seals.get(), 1);

        seed_basic("third", "00000000000000000000000000000005");
        store
            .fenced_write(|tx| {
                tx.execute("DELETE FROM agent_secrets WHERE name='basic'", [])
                    .map(|_| ())
            })
            .unwrap();
        assert_eq!(forward(&request(&aad)), Err(SecretError::NotFound));
        assert_eq!(seals.get(), 1);
    }

    #[test]
    fn a_failed_lookup_or_seal_decides_nothing() {
        let (_root, store) = setup("receipt-transient");
        agent_grant(&store, "once-1", "once", NOW + LIFETIME * 2);
        let seals = Cell::new(0);
        // A seal failure rolls the release back: the grant stays, nothing is audited.
        assert_eq!(
            store.secret_use_sealed(&call(), &request(&aad()), |_| Err("no key"), || NOW),
            Ok(Err("no key"))
        );
        assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 1);
        assert_eq!(releases(&store), 0);
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM secret_release_receipts"),
            0
        );
        assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
        // A receipt lookup that fails keeps its transient code, audits no refusal and
        // leaves the receipt for the next retry to judge afresh.
        let hide = "ALTER TABLE secret_release_receipts RENAME TO hidden_receipts";
        let restore = "ALTER TABLE hidden_receipts RENAME TO secret_release_receipts";
        store.store.with_conn(|c| c.execute_batch(hide)).unwrap();
        assert_eq!(
            forward(&store, &aad(), NOW + 1, &seals),
            Err(SecretError::StoreError)
        );
        store.store.with_conn(|c| c.execute_batch(restore)).unwrap();
        assert_eq!(refusals(&store), 0);
        assert_eq!(forward(&store, &aad(), NOW + 2, &seals), Ok(sealed(1)));
        assert_eq!(seals.get(), 1);
        assert_eq!(releases(&store), 1);
    }

    #[test]
    fn concurrent_duplicates_consume_and_audit_once() {
        let (_root, store) = setup("receipt-concurrent");
        agent_grant(&store, "once-1", "once", NOW + LIFETIME * 2);
        let store = std::sync::Arc::new(store);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let replies: Vec<_> = (0..2)
            .map(|_| {
                let (store, barrier) = (store.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let seals = Cell::new(0);
                    let reply = forward(&store, &aad(), NOW, &seals);
                    (reply, seals.get())
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        assert_eq!(replies[0].0, Ok(sealed(1)));
        assert_eq!(replies[1].0, Ok(sealed(1)));
        assert_eq!(replies[0].1 + replies[1].1, 1, "exactly one fresh seal");
        assert_eq!(releases(&store), 1);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 0);
    }

    #[test]
    fn a_local_asker_or_malformed_nonce_is_refused_before_any_lookup() {
        let (_root, store) = setup("receipt-params");
        let aad = aad();
        let upper = NONCE.to_uppercase();
        for (requester, nonce) in [("", NONCE), (ASKER, "0123"), (ASKER, upper.as_str())] {
            let request = ReleaseRequest {
                requester,
                pairing_id: PAIRING,
                nonce,
                aad: &aad,
            };
            assert_eq!(
                store.secret_use_sealed(
                    &call(),
                    &request,
                    |_| Ok::<_, ()>(SealedRelease {
                        enc: vec![],
                        ciphertext: vec![]
                    }),
                    || NOW
                ),
                Err(SecretError::InvalidParams)
            );
        }
    }

    /// The `payload_hash` an audit row holds for `fields`, computed the way
    /// `phone::audit` computes it.
    fn audited(fields: &[&[u8]]) -> String {
        let mut payload = Vec::new();
        for field in fields {
            agent_secret::push_field(&mut payload, field);
        }
        phone::hex(&payload_hash(&payload))
    }

    fn release_audit_hashes(store: &EncryptedStore) -> Vec<String> {
        store
            .store
            .with_conn(|c| {
                c.prepare("SELECT payload_hash FROM audit_log WHERE op='secret_first_release' ORDER BY seq")?
                    .query_map([], |r| r.get(0))?
                    .collect()
            })
            .unwrap()
    }

    /// A flow gets a secret through its own grant, never through an agent's.
    #[test]
    fn a_forwarded_flow_never_gets_a_secret_through_an_agents_grant() {
        let (_root, store) = setup("receipt-flow-as-agent");
        agent_grant(&store, "agent-grant", "permanent", 0);
        let flow = SecretUse {
            sender: SecretSender::Basal,
            ..call()
        };
        let answer = store.secret_use_sealed(
            &flow,
            &request(&aad()),
            |reply| -> Result<SealedRelease, ()> { panic!("released to a flow: {reply}") },
            || NOW,
        );
        assert_eq!(answer.unwrap_err(), SecretError::NotFound);
        assert_eq!(releases(&store), 0);
        // The same call from the agent is released.
        let seals = Cell::new(0);
        assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
    }

    #[test]
    fn a_forwarded_release_audits_its_asker_and_a_local_release_audits_what_it_always_did() {
        let (_root, store) = setup("receipt-audit-asker");
        // A local permanent grant (asker '') and a forwarded permanent grant for ASKER.
        store.fenced_write(|tx| tx.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,asking_member_id,covered) SELECT 'local-1',name,incarnation,'reserved:prefrontal-core','head','H','scope','permanent',0,?1,'envelope-hash','',(SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=agent_secrets.incarnation) FROM agent_secrets WHERE name='key'", [NOW]).map(|_| ())).unwrap();
        agent_grant(&store, "forwarded-1", "permanent", 0);
        store.secret_use(&call(), || NOW).unwrap();
        let seals = Cell::new(0);
        assert_eq!(forward(&store, &aad(), NOW, &seals), Ok(sealed(1)));
        assert_eq!(
            release_audit_hashes(&store),
            vec![
                // Local: the grant id and incarnation only, byte for byte as before.
                audited(&[b"local-1", FIRST.as_bytes()]),
                // Forwarded: the same fields, then the asking member.
                audited(&[b"forwarded-1", FIRST.as_bytes(), ASKER.as_bytes()]),
            ]
        );

        // Flow releases follow the same rule.
        let flow = flow_call().flow;
        store.fenced_write(|tx| tx.execute("INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,flow_code_hash,flow_install_id,methods,granted_at_ms,envelope_sha256,asking_member_id,covered) SELECT 'local-flow',name,incarnation,?1,?2,?3,?4,'[\"GET\"]',?5,'envelope-hash','',(SELECT json_group_array(local_id) FROM agent_secret_rules WHERE incarnation=agent_secrets.incarnation) FROM agent_secrets WHERE name='key'", rusqlite::params![flow.flow_id, crate::store::sql_i64(flow.version)?, flow.code_hash, flow.install_id, NOW]).map(|_| ())).unwrap();
        flow_grant(&store, "forwarded-flow");
        store.secret_flow_use(&flow_call(), || NOW).unwrap();
        let flow_aad = aad().iter().rev().copied().collect::<Vec<_>>();
        let flow_request = ReleaseRequest {
            requester: ASKER,
            pairing_id: PAIRING,
            nonce: SECOND,
            aad: &flow_aad,
        };
        store
            .secret_flow_use_sealed(
                &flow_call(),
                &flow_request,
                |_| {
                    Ok::<_, ()>(SealedRelease {
                        enc: vec![1],
                        ciphertext: vec![2],
                    })
                },
                || NOW,
            )
            .unwrap()
            .unwrap();
        let version = flow.version.to_string();
        let hashes = release_audit_hashes(&store);
        assert_eq!(
            hashes[2..],
            [
                audited(&[
                    b"local-flow",
                    FIRST.as_bytes(),
                    flow.flow_id.as_bytes(),
                    version.as_bytes()
                ]),
                audited(&[
                    b"forwarded-flow",
                    FIRST.as_bytes(),
                    flow.flow_id.as_bytes(),
                    version.as_bytes(),
                    ASKER.as_bytes()
                ]),
            ]
        );
    }
}

/// The diagnostic rows a vault whose secret home is elsewhere writes for the calls it
/// forwards: one per outcome, except a release, which is written once per sender and
/// secret so repeated releases do not keep pushing refusal rows out of the trimmed table.
#[cfg(test)]
mod forward_audit_tests {
    use super::*;
    use crate::store::taxonomy_tests::rig;

    fn forward_rows(store: &EncryptedStore) -> Vec<(String, String, String, String, u64)> {
        let mut rows: Vec<_> = store
            .recent_auth_events(1_000)
            .unwrap()
            .into_iter()
            .filter(|row| row.kind == "secret_forward")
            .map(|row| {
                (
                    row.credential_id,
                    row.detail.unwrap_or_default(),
                    row.principal_kind.unwrap_or_default(),
                    row.principal_id.unwrap_or_default(),
                    row.repeat_count,
                )
            })
            .collect();
        rows.sort();
        rows
    }

    #[test]
    fn forwarded_outcomes_count_repeats_and_release_is_recorded_once_per_sender() {
        let (_root, store) = rig("secret-forward-audit", 68);
        store.record_secret_forward(SecretSender::Aft, Some("key"), "approval_required");
        store.record_secret_forward(SecretSender::Aft, Some("key"), "not_found");
        store.record_secret_forward(SecretSender::Aft, Some("key"), "not_found");
        for _ in 0..3 {
            store.record_secret_forward(SecretSender::Aft, Some("key"), "released");
        }
        // Another sender's first release of the same secret is its own row.
        store.record_secret_forward(SecretSender::Cerebellum, Some("key"), "released");
        store.record_secret_forward(SecretSender::Basal, None, "revoked");
        let row = |subject: &str, detail: &str, module: &str, repeats| {
            (
                subject.to_owned(),
                detail.to_owned(),
                "reserved".to_owned(),
                module.to_owned(),
                repeats,
            )
        };
        assert_eq!(
            forward_rows(&store),
            vec![
                row("secret-use|unaddressed", "revoked", "basal", 1),
                row("secret|key", "approval_required", "aft", 1),
                row("secret|key", "not_found", "aft", 2),
                row("secret|key", "released", "aft", 1),
                row("secret|key", "released", "cerebellum", 1),
            ]
        );
    }

    /// A home's refusal of a forwarded call is filed under the secret it named and the
    /// member that asked. The generic credential writer would have filed it under
    /// `credential.invalid_id`, hiding both which secret and that it was forwarded.
    #[test]
    fn a_member_refusal_is_filed_under_its_secret_and_member() {
        let (_root, store) = rig("secret-member-refusal", 68);
        let member = "fed-computer:0123456789abcdef0123456789abcdef";
        store.record_member_secret_refusal(member, "secret|key", "no_secret_use_grant");
        store.record_member_secret_refusal(
            member,
            "federation.secret_revoke_flow_grants",
            "forwarded_not_found",
        );
        let mut rows: Vec<_> = store
            .recent_auth_events(1_000)
            .unwrap()
            .into_iter()
            .filter(|row| row.kind == "secret_use_refusal")
            .map(|row| {
                (
                    row.credential_id,
                    row.detail.unwrap_or_default(),
                    row.principal_kind.unwrap_or_default(),
                    row.principal_id.unwrap_or_default(),
                )
            })
            .collect();
        rows.sort();
        assert_eq!(
            rows,
            vec![
                (
                    "federation.secret_revoke_flow_grants".to_owned(),
                    "forwarded_not_found".to_owned(),
                    "member".to_owned(),
                    member.to_owned(),
                ),
                (
                    "secret|key".to_owned(),
                    "no_secret_use_grant".to_owned(),
                    "member".to_owned(),
                    member.to_owned(),
                ),
            ]
        );
    }
}
