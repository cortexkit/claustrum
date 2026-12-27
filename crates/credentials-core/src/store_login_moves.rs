//! Moving a login between two of a person's computers.
//!
//! A provider ends a login for good when two vaults use its renewal token. So exactly one
//! transaction on each side changes who may renew it: the old home stops for good before
//! it sends anything, and the new home starts only when it has stored the login. In between
//! nobody renews. Everything else here (repeats, cancel, the check of a restored store)
//! keeps those two transactions true after a crash or a lost answer.
//!
//! A login that no vault can renew, such as a one-year Claude token, moves the same way.
//! Its point is another one: the new home has the token itself, so it works there while the
//! old home is off. Two vaults with such a token do each other no harm.
//!
//! The rows are described in `login_moves.sql`.

use super::federation_store::{
    login_sharing_conn, member_grants_conn, remove_remote_watch_tx, InTx, RemoteWatchDiff,
};
use super::replacement::{ReplacementLoginBlock, COMMITTED_HOLD};
use super::*;
use crate::federation::{
    check_member_id, is_lower_hex_16_bytes, login_move_payload_hash, validate_remote_watch_row,
    MemberGrantOperation, MemberGrantSelector, RemoteHomeState, RemoteRecordSource, RemoteWatchRow,
    SELF_MEMBER_SETTING,
};

/// The version of [`LoginMoveBody`]. A vault refuses a body of another version.
pub const LOGIN_MOVE_BODY_VERSION: u32 = 1;

/// How many earlier homes a login may name. A person has a handful of computers; the cap
/// only bounds what a paired vault can make this one store.
// THRESHOLD: the most earlier homes that travel with a login.
pub const MAX_PAST_HOMES: usize = 32;

/// A vault that held the login before and gave it away in the move `move_id`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PastHome {
    pub member: String,
    pub move_id: String,
}

/// The earlier homes of a login that this vault holds now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastHomes {
    /// Which sign-in moved. Every home knows it under the same name.
    pub sign_in_id: String,
    pub homes: Vec<PastHome>,
}

/// What the home's list says about a login that this vault gave away earlier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedFromHere {
    pub move_id: String,
    pub sign_in_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMoveState {
    /// On its way. The old home renews no more; whether the new one has it is unknown.
    Leaving,
    /// The new home has it.
    Moved,
    /// It stayed where it was.
    Cancelled,
    /// A new sign-in on the old home ended the move there.
    Replaced,
    /// Written by the new home: it has the login.
    Taken,
}

impl LoginMoveState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Leaving => "leaving",
            Self::Moved => "moved",
            Self::Cancelled => "cancelled",
            Self::Replaced => "replaced",
            Self::Taken => "taken",
        }
    }

    fn from_stored(value: &str) -> rusqlite::Result<Self> {
        Ok(match value {
            "leaving" => Self::Leaving,
            "moved" => Self::Moved,
            "cancelled" => Self::Cancelled,
            "replaced" => Self::Replaced,
            "taken" => Self::Taken,
            other => return Err(rusqlite_err(&format!("unknown login move state {other:?}"))),
        })
    }
}

/// One row of a login this vault gives or gave away. It holds nothing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginMoveOut {
    pub move_id: String,
    pub credential_id: String,
    pub incarnation: String,
    pub peer_member: String,
    pub version: u64,
    pub state: LoginMoveState,
    pub created_at_ms: i64,
    pub last_attempt_at_ms: Option<i64>,
    pub last_code: Option<String>,
}

/// A login on its way, as listings show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeavingLogin {
    pub credential_id: String,
    pub to: String,
    pub since_ms: i64,
    pub last_code: Option<String>,
}

pub struct NewLoginMove<'a> {
    pub move_id: &'a str,
    pub credential_id: &'a str,
    pub to: &'a str,
    /// The person agreed that programs lose their handles. A copy can't have any.
    pub drop_handles: bool,
}

/// A begin refusal with enough context for the operator's recovery text.
#[derive(Debug)]
pub enum LoginMoveBeginError {
    Store(StoreOpError),
    Replacement(ReplacementLoginBlock),
}

/// The operator's plan tier of a login, which travels with it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginMovePlan {
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<i64>,
}

/// Everything the new home needs, sealed to it. It contains the renewal token, so it
/// exists only in memory and inside the seal. `Debug` prints no secret, because
/// `VaultRecord`'s doesn't.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginMoveBody {
    pub v: u32,
    /// The record version that leaves. The new home stores the next one.
    pub version: u64,
    /// The name of the sign-in, which stays the same in every vault.
    pub sign_in_id: String,
    pub record: VaultRecord,
    pub categories: Vec<String>,
    pub provider_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<LoginMovePlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_in_at_ms: Option<i64>,
    /// A program reported the access token as refused, so it is renewed before it is
    /// served again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub token_refused: bool,
    pub past_homes: Vec<PastHome>,
}

pub struct LoginMoveTake<'a> {
    pub move_id: &'a str,
    pub credential_id: &'a str,
    pub sender: &'a str,
    /// The sender's current pairing.
    pub pairing_id: &'a str,
    pub body: &'a LoginMoveBody,
}

/// What the new home answers for a move id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingLoginMove {
    Taken,
    Cancelled,
}

impl IncomingLoginMove {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Taken => "taken",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Why a login can't start its way, or can't be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMoveRefusal {
    /// Not a sign-in: a key, a GitHub App.
    NotMovable,
    /// Programs still read this login by handle.
    HandlesExist(usize),
    /// The new home has no automatic copy of this login from this very computer.
    NoCopy,
    /// The new home doesn't share its sign-ins with the old one, which would lose the login.
    SharingOff,
    /// The sealed login can't be used.
    BodyInvalid,
}

impl LoginMoveRefusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotMovable => "login_not_movable",
            Self::HandlesExist(_) => "login_move_handles_exist",
            Self::NoCopy => "login_move_no_copy",
            Self::SharingOff => "login_move_sharing_off",
            Self::BodyInvalid => "login_move_body_invalid",
        }
    }
}

impl LoginMoveRefusal {
    /// What a person reads.
    pub fn message(self) -> Option<&'static str> {
        login_move_message(self.code())
    }
}

impl std::fmt::Display for LoginMoveRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/permanent: ", self.code())?;
        match self {
            Self::NotMovable => f.write_str("only a sign-in that this vault holds can move"),
            Self::HandlesExist(count) => {
                write!(
                    f,
                    "{count} program handle(s) read this sign-in and would stop working"
                )
            }
            Self::NoCopy => f.write_str("the other computer has no copy of this sign-in from here"),
            Self::SharingOff => {
                f.write_str("the other computer doesn't share its sign-ins with this one")
            }
            Self::BodyInvalid => f.write_str("the sign-in can't be read"),
        }
    }
}

/// What a person reads for a code of a move, on the terminal and in the app.
pub fn login_move_message(code: &str) -> Option<&'static str> {
    Some(match code {
        "vault_update_needed" => "Update CortexKit on that computer first.",
        "home_unreachable" => {
            "That computer isn't on right now, or doesn't share its sign-ins with this one."
        }
        "callosum_unavailable" => "Connected Devices didn't answer. Try again in a moment.",
        "computer_not_found" => "None of your computers has that name.",
        "computer_name_ambiguous" => {
            "Several of your computers have that name. Use the member id instead."
        }
        "member_not_paired" => "That computer isn't connected with this one.",
        "login_move_own_sharing_off" => {
            "This computer doesn't share its sign-ins with that one. Turn that on first."
        }
        "login_move_sharing_off" => {
            "That computer doesn't share its sign-ins with this one. Turn that on there first."
        }
        "login_move_no_copy" => {
            "That computer has no copy of this sign-in yet. Try again in a minute."
        }
        "credential_id_is_local" => "That computer has a sign-in of its own under this name.",
        "login_not_movable" => {
            "Only a sign-in that this computer holds can move. Saved keys sync, and a GitHub App moves with its Fonso."
        }
        "login_move_handles_exist" => {
            "Programs read this sign-in with a handle, and those would stop working."
        }
        "login_move_not_found" => "This sign-in isn't on its way to another computer.",
        "login_move_cancelled" => "This move was stopped.",
        "credential_moving" => "This sign-in is already on its way to another computer.",
        "manage_home_elsewhere" => {
            "Another computer holds this sign-in. Move it from there."
        }
        "refresh_unsupported" => {
            "CortexKit on that computer doesn't know this provider. Update it first."
        }
        "remote_setup_incomplete" | "transfer_key_missing" => {
            "The two computers haven't exchanged their keys yet. Try again in a few minutes."
        }
        "needs_reauth" => "Sign in again before you move this sign-in.",
        "admin_lock_busy" => "This sign-in is being renewed right now. Try again in a moment.",
        _ => return None,
    })
}

fn has_schema(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= LOGIN_MOVES_SCHEMA_VERSION)
}

/// SQL for "this login is leaving", for a statement whose `?1` is the credential id.
pub(super) fn leaving_column(schema_version: u32) -> &'static str {
    if schema_version >= LOGIN_MOVES_SCHEMA_VERSION {
        "EXISTS(SELECT 1 FROM login_moves WHERE credential_id = ?1 AND state = 'leaving')"
    } else {
        "0"
    }
}

fn is_leaving_conn(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        &format!("SELECT {}", leaving_column(read_schema_version(conn)?)),
        // The statement of an older schema has no parameter.
        rusqlite::params_from_iter(has_schema(conn)?.then_some(id)),
        |row| row.get(0),
    )
}

/// Refuse a change of a login that is on its way. The other vault may already have it, so
/// a change here would either be lost or bring the old renewal token back into use.
pub(super) fn check_not_leaving(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<Result<(), StoreOpError>> {
    Ok(if is_leaving_conn(conn, id)? {
        Err(StoreOpError::CredentialMoving)
    } else {
        Ok(())
    })
}

/// Admit a replacement of the stored login. Only a new sign-in may replace a leaving one:
/// it has a renewal token of its own, which the other vault can't break.
pub(super) fn admit_replacement(
    conn: &rusqlite::Connection,
    id: &str,
    op: AuditOp,
) -> rusqlite::Result<Result<(), StoreOpError>> {
    if op == AuditOp::Login {
        Ok(Ok(()))
    } else {
        check_not_leaving(conn, id)
    }
}

/// SQL for the name of the sign-in in a row of `credentials`. Rows that were never
/// replaced since the column exists are named by their incarnation.
pub(super) const SIGN_IN_ID: &str = "COALESCE(credentials.sign_in_id, credentials.incarnation)";

pub(super) fn retains_sign_in_id(previous: Option<&VaultRecord>, next: &VaultRecord) -> bool {
    let Some(next) = next.oauth.as_ref() else {
        return false;
    };
    previous
        .and_then(|previous| previous.oauth.as_ref())
        .is_some_and(|previous| {
            previous.refresh_token.expose() == next.refresh_token.expose()
                && (!next.refresh_token.expose().is_empty()
                    || previous.access_token.expose() == next.access_token.expose())
        })
}

/// Tokens from outside took the place of a login: a sign-in, an import, a pasted login.
/// Every writer that replaces the tokens of a login other than by renewing them calls
/// this after it wrote the row. A created row needs no call, since its incarnation is new.
///
/// Another renewal token is another sign-in. It gets a new name, ends a move away from
/// here, whatever the other vault did with the old login, and has no earlier homes. An
/// old store of an earlier home then keeps the old sign-in. The provider may have ended
/// that one long ago, so at worst it needs signing in again. No two vaults renew one
/// sign-in that way.
///
/// With the renewal token that was stored already it's still the same sign-in. It keeps
/// its name, and a leaving login doesn't come back that way. A login without a renewal
/// token is the same sign-in when its access token is the stored one.
pub(super) fn note_replaced_login_tx(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    previous: Option<&VaultRecord>,
    next: &VaultRecord,
    now: i64,
) -> rusqlite::Result<Result<(), StoreOpError>> {
    if next.oauth.is_none() || !has_schema(tx)? {
        return Ok(Ok(()));
    }
    if retains_sign_in_id(previous, next) {
        return check_not_leaving(tx, id);
    }
    tx.execute(
        "UPDATE credentials SET sign_in_id = lower(hex(randomblob(16))) WHERE credential_id = ?1",
        [id],
    )?;
    tx.execute(
        "UPDATE login_moves SET state = 'replaced', ended_at_ms = ?2 \
         WHERE credential_id = ?1 AND state = 'leaving'",
        rusqlite::params![id, now],
    )?;
    tx.execute(
        "UPDATE login_moves SET past_homes = '[]' \
         WHERE credential_id = ?1 AND direction = 'in' AND past_homes != '[]'",
        [id],
    )?;
    Ok(Ok(()))
}

fn out_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LoginMoveOut> {
    Ok(LoginMoveOut {
        move_id: row.get("move_id")?,
        credential_id: row.get("credential_id")?,
        incarnation: row.get("incarnation")?,
        peer_member: row.get("peer_member")?,
        version: row.get::<_, i64>("version")? as u64,
        state: LoginMoveState::from_stored(&row.get::<_, String>("state")?)?,
        created_at_ms: row.get("created_at_ms")?,
        last_attempt_at_ms: row.get("last_attempt_at_ms")?,
        last_code: row.get("last_code")?,
    })
}

fn out_row(conn: &rusqlite::Connection, move_id: &str) -> rusqlite::Result<Option<LoginMoveOut>> {
    conn.query_row(
        "SELECT * FROM login_moves WHERE direction = 'out' AND move_id = ?1",
        [move_id],
        out_from_row,
    )
    .optional()
}

fn leaving_row(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<Option<LoginMoveOut>> {
    conn.query_row(
        "SELECT * FROM login_moves WHERE credential_id = ?1 AND state = 'leaving'",
        [id],
        out_from_row,
    )
    .optional()
}

fn incoming_row(
    conn: &rusqlite::Connection,
    sender: &str,
    move_id: &str,
) -> rusqlite::Result<Option<IncomingLoginMove>> {
    let state: Option<String> = conn
        .query_row(
            "SELECT state FROM login_moves \
             WHERE direction = 'in' AND peer_member = ?1 AND move_id = ?2",
            [sender, move_id],
            |row| row.get(0),
        )
        .optional()?;
    state
        .map(|state| match LoginMoveState::from_stored(&state)? {
            LoginMoveState::Taken => Ok(IncomingLoginMove::Taken),
            LoginMoveState::Cancelled => Ok(IncomingLoginMove::Cancelled),
            _ => Err(rusqlite_err("an incoming login move is taken or cancelled")),
        })
        .transpose()
}

fn decode_past_homes(json: &str) -> rusqlite::Result<Vec<PastHome>> {
    serde_json::from_str(json)
        .map_err(|_| rusqlite_err("unreadable list of a login's earlier homes"))
}

fn encode_past_homes(homes: &[PastHome]) -> rusqlite::Result<String> {
    serde_json::to_string(homes)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
}

/// The earlier homes of the login that this vault holds now.
fn past_homes_conn(
    conn: &rusqlite::Connection,
    id: &str,
    incarnation: &str,
) -> rusqlite::Result<Vec<PastHome>> {
    conn.query_row(
        "SELECT past_homes FROM login_moves \
         WHERE credential_id = ?1 AND incarnation = ?2 AND state = 'taken'",
        [id, incarnation],
        |row| row.get::<_, String>(0),
    )
    .optional()?
    .map_or(Ok(Vec::new()), |json| decode_past_homes(&json))
}

fn check_handles_conn(
    conn: &rusqlite::Connection,
    id: &str,
    drop: bool,
) -> rusqlite::Result<Result<(), StoreOpError>> {
    let handles: usize = conn.query_row(
        "SELECT COUNT(*) FROM handles WHERE credential_id = ?1 AND revoked = 0",
        [id],
        |row| get_sql_uint(row, 0),
    )?;
    Ok(if handles > 0 && !drop {
        Err(StoreOpError::LoginMove(LoginMoveRefusal::HandlesExist(
            handles,
        )))
    } else {
        Ok(())
    })
}

struct LocalLogin {
    record: VaultRecord,
    version: u64,
    incarnation: String,
    sign_in_id: String,
    state: String,
    stale_pending: bool,
    signed_in_at_ms: Option<i64>,
}

impl EncryptedStore {
    /// Open a login's row without quarantining it, which a transaction can't do for
    /// another reader. `None` when there is no row; an unreadable one is `Quarantined`.
    fn local_login_conn(&self, conn: &rusqlite::Connection, id: &str) -> InTx<Option<LocalLogin>> {
        let row = conn
            .query_row(
                &format!(
                    "SELECT record_version, incarnation, state, envelope, stale_pending, \
                         signed_in_at_ms, {SIGN_IN_ID} FROM credentials WHERE credential_id = ?1"
                ),
                [id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)? as u64,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, bool>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            version,
            incarnation,
            state,
            envelope,
            stale_pending,
            signed_in_at_ms,
            sign_in_id,
        )) = row
        else {
            return Ok(Ok(None));
        };
        let binding = RecordBinding {
            credential_id: id,
            record_version: version,
        };
        let record = open_credential_envelope(&self.key, &envelope, &binding)
            .ok()
            .and_then(|plain| VaultRecord::decode(&plain).ok());
        Ok(match record {
            Some(record) => Ok(Some(LocalLogin {
                record,
                version,
                incarnation,
                sign_in_id,
                state,
                stale_pending,
                signed_in_at_ms,
            })),
            None => Err(StoreOpError::Quarantined),
        })
    }

    fn audit_login_move_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        op: AuditOp,
        id: Option<&str>,
        (move_id, peer, version): (&str, &str, u64),
        actor: &str,
    ) -> rusqlite::Result<()> {
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op,
                credential_id: id.map(str::to_owned),
                payload_hash: Some(login_move_payload_hash(move_id, peer, version)),
                actor: actor.to_owned(),
                alarm: None,
            },
        )?;
        Ok(())
    }

    /// Step one of a move, on the old home. From the commit on this vault never renews the
    /// login again, unless the move is cancelled.
    ///
    /// The caller holds the login's renewal lock, so no renewal is running. A renewal that
    /// ended without a stored result leaves its intent; then nobody knows which token is
    /// the good one, and the login must not leave.
    pub fn begin_login_move_audited(
        &self,
        new: &NewLoginMove<'_>,
        actor: &str,
    ) -> Result<LoginMoveOut, StoreOpError> {
        self.begin_login_move_audited_approved(
            new,
            actor,
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    #[doc(hidden)]
    pub fn begin_login_move_audited_approved(
        &self,
        new: &NewLoginMove<'_>,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<LoginMoveOut, StoreOpError> {
        self.begin_login_move_with_cause(new, actor, approval)
            .map_err(|error| match error {
                LoginMoveBeginError::Store(error) => error,
                LoginMoveBeginError::Replacement(_) => StoreOpError::NeedsReauth,
            })
    }

    /// Begin the move and preserve the replacement cause observed in its transaction.
    #[doc(hidden)]
    pub fn begin_login_move_with_cause(
        &self,
        new: &NewLoginMove<'_>,
        actor: &str,
        approval: crate::admin_approval::ApprovalGuard<'_>,
    ) -> Result<LoginMoveOut, LoginMoveBeginError> {
        check_member_id(new.to).map_err(LoginMoveBeginError::Store)?;
        if !is_lower_hex_16_bytes(new.move_id) {
            return Err(LoginMoveBeginError::Store(StoreOpError::Encode(
                "malformed login move id".into(),
            )));
        }
        let id = new.credential_id;
        let now = now_ms();
        let mut replacement_block = None;
        let result = self.fenced_write_or_refuse_approved(approval, |tx| {
            if let Some(open) = leaving_row(tx, id)? {
                // Asking again for the same way changes nothing.
                return Ok(if open.peer_member == new.to {
                    Ok(open)
                } else {
                    Err(StoreOpError::CredentialMoving)
                });
            }
            let Some(self_member) = federation_store::read_setting(tx, SELF_MEMBER_SETTING)? else {
                return Ok(Err(StoreOpError::LoginMove(LoginMoveRefusal::NoCopy)));
            };
            let login = match self.local_login_conn(tx, id)? {
                Ok(Some(login)) => login,
                Ok(None) => return Ok(Err(StoreOpError::NotFound)),
                Err(error) => return Ok(Err(error)),
            };
            if let Err(refusal) = check_movable(&login.record) {
                return Ok(Err(StoreOpError::LoginMove(refusal)));
            }
            let fingerprint = super::replacement::login_fingerprint(&self.audit_key, &login.record);
            replacement_block =
                self.replacement_login_block_tx(tx, Some(&login.sign_in_id), fingerprint.as_ref())?;
            if replacement_block.is_some() {
                return Ok(Err(StoreOpError::NeedsReauth));
            }
            let unresolved: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM refresh_intent WHERE credential_id = ?1)",
                [id],
                |row| row.get(0),
            )?;
            if unresolved
                || login.state != RecordState::Active.as_str()
                || login_has_ended(&login.record, login.stale_pending, now)
            {
                return Ok(Err(StoreOpError::NeedsReauth));
            }
            if let Err(error) = check_handles_conn(tx, id, new.drop_handles)? {
                return Ok(Err(error));
            }
            let mut past_homes = past_homes_conn(tx, id, &login.incarnation)?;
            past_homes.retain(|home| home.member != new.to && home.member != self_member);
            past_homes.truncate(MAX_PAST_HOMES - 1);
            past_homes.push(PastHome {
                member: self_member,
                move_id: new.move_id.to_owned(),
            });
            tx.execute(
                "INSERT INTO login_moves (move_id, direction, credential_id, incarnation, \
                     peer_member, version, state, past_homes, created_at_ms) \
                 VALUES (?1, 'out', ?2, ?3, ?4, ?5, 'leaving', ?6, ?7)",
                rusqlite::params![
                    new.move_id,
                    id,
                    login.incarnation,
                    new.to,
                    sql_i64(login.version)?,
                    encode_past_homes(&past_homes)?,
                    now,
                ],
            )?;
            self.audit_login_move_tx(
                tx,
                AuditOp::LoginMoveOut,
                Some(id),
                (new.move_id, new.to, login.version),
                actor,
            )?;
            Ok(Ok(out_row(tx, new.move_id)?.expect("the row written above")))
        });
        match (result, replacement_block) {
            (Err(StoreOpError::NeedsReauth), Some(block)) => {
                Err(LoginMoveBeginError::Replacement(block))
            }
            (result, _) => result.map_err(LoginMoveBeginError::Store),
        }
    }

    /// Explain a local prepare refusal without changing the login or the replacement ledger.
    pub fn login_move_replacement_block(
        &self,
        id: &str,
    ) -> Result<Option<ReplacementLoginBlock>, StoreOpError> {
        self.store
            .with_read(|conn| {
                if read_schema_version(conn)? < REPLACEMENT_SCHEMA_VERSION {
                    return Ok(None);
                }
                let Ok(Some(login)) = self.local_login_conn(conn, id)? else {
                    return Ok(None);
                };
                let Some(fingerprint) =
                    super::replacement::login_fingerprint(&self.audit_key, &login.record)
                else {
                    return Ok(None);
                };
                if self.replacement_pending() {
                    return Ok(Some(ReplacementLoginBlock::Held));
                }
                Self::read_replacement_login_block(
                    conn,
                    Some(&login.sign_in_id),
                    Some(&fingerprint),
                )
            })
            .map_err(StoreOpError::from)
    }

    /// Refuse a move that would end program handles without the person's word. Asked
    /// before anything else, and decided again when the move begins.
    pub fn check_login_move_handles(&self, id: &str, drop: bool) -> Result<(), StoreOpError> {
        self.store
            .with_read(|conn| check_handles_conn(conn, id, drop))
            .map_err(StoreOpError::from)?
    }

    /// Moves whose end this vault doesn't know, oldest first.
    pub fn open_login_moves(&self) -> Result<Vec<LoginMoveOut>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                if !has_schema(conn)? {
                    return Ok(Vec::new());
                }
                let mut stmt = conn.prepare(
                    "SELECT * FROM login_moves WHERE state = 'leaving' \
                     ORDER BY created_at_ms, move_id",
                )?;
                let rows = stmt.query_map([], out_from_row)?.collect();
                rows
            })
            .map_err(StoreOpError::from)
    }

    /// One move away from this vault, open or ended.
    pub fn login_move_out(&self, move_id: &str) -> Result<Option<LoginMoveOut>, StoreOpError> {
        self.store
            .with_conn(|conn| out_row(conn, move_id))
            .map_err(StoreOpError::from)
    }

    /// The open move of a login, if it is on its way.
    pub fn open_login_move_of(&self, id: &str) -> Result<Option<LoginMoveOut>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                if has_schema(conn)? {
                    leaving_row(conn, id)
                } else {
                    Ok(None)
                }
            })
            .map_err(StoreOpError::from)
    }

    /// Whether this vault gave the login away and now has only a copy of it. A computer
    /// whose own copy still points here is told to wait, since it learns the new home soon.
    pub fn login_moved_away(&self, id: &str) -> Result<bool, StoreOpError> {
        self.store
            .with_read(|conn| {
                Ok(has_schema(conn)?
                    && conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM login_moves \
                             WHERE credential_id = ?1 AND state = 'moved') \
                         AND EXISTS(SELECT 1 FROM remote_records \
                             WHERE credential_id = ?1 AND source = 'home_watch')",
                        [id],
                        |row| row.get(0),
                    )?)
            })
            .map_err(StoreOpError::from)
    }

    /// Whether the login that this vault had as a copy from `home` went on since: it now
    /// has it from another home, or took it itself. A read that began with the old copy is
    /// then told to come back, and not that the login is gone.
    pub fn copy_went_on(&self, id: &str, home: &str) -> Result<bool, StoreOpError> {
        self.store
            .with_read(|conn| {
                Ok(has_schema(conn)?
                    && conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM remote_records \
                             WHERE credential_id = ?1 AND source = 'home_watch' \
                                 AND home_member != ?2) \
                         OR EXISTS(SELECT 1 FROM login_moves \
                             JOIN credentials USING (credential_id, incarnation) \
                             WHERE credential_id = ?1 AND login_moves.state = 'taken')",
                        [id, home],
                        |row| row.get(0),
                    )?)
            })
            .map_err(StoreOpError::from)
    }

    /// Record that a delivery is about to leave. It commits before the first byte is sent,
    /// so a cancel that finds no attempt knows that the other vault never saw the move.
    /// False when the move is no longer open. An open move blocked by replacement returns
    /// `NeedsReauth` and remains open for settlement.
    pub fn note_login_move_attempt(&self, move_id: &str) -> Result<bool, StoreOpError> {
        let now = now_ms();
        self.fenced_write_or_rollback(|tx| {
            let Some(open) =
                out_row(tx, move_id)?.filter(|row| row.state == LoginMoveState::Leaving)
            else {
                return Ok(Ok(false));
            };
            let login = match self.local_login_conn(tx, &open.credential_id)? {
                Ok(Some(login)) if login.incarnation == open.incarnation => login,
                Ok(_) => return Ok(Err(StoreOpError::NotFound)),
                Err(error) => return Ok(Err(error)),
            };
            let fingerprint = super::replacement::login_fingerprint(&self.audit_key, &login.record);
            if self.replacement_blocks_tx(tx, Some(&login.sign_in_id), fingerprint.as_ref())? {
                return Ok(Err(StoreOpError::NeedsReauth));
            }
            let recorded = tx.execute(
                "UPDATE login_moves SET last_attempt_at_ms = ?2 \
                 WHERE direction = 'out' AND move_id = ?1 AND state = 'leaving'",
                rusqlite::params![move_id, now],
            )?;
            // Cancel treats an unrecorded attempt as proof that nothing left.
            if recorded != 1 {
                return Err(rusqlite_err("login move attempt was not recorded"));
            }
            Ok(Ok(true))
        })?
    }

    /// The only delivery so far certainly didn't reach the other vault, so the move counts
    /// as never sent again and can be cancelled here alone. Call it only when no delivery
    /// was attempted before that one.
    pub fn note_login_move_never_sent(&self, move_id: &str) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| {
            tx.execute(
                "UPDATE login_moves SET last_attempt_at_ms = NULL \
                 WHERE direction = 'out' AND move_id = ?1 AND state = 'leaving'",
                [move_id],
            )
        })
        .map(|_| ())
        .map_err(StoreOpError::from)
    }

    /// Keep why the last attempt didn't finish, for `ck auth status`. Writes only a change,
    /// because every write wakes the readers of this store.
    pub fn note_login_move_code(&self, move_id: &str, code: &str) -> Result<(), StoreOpError> {
        let known = federation_store::check_outcome_code(code).is_ok();
        let code = if known { code } else { "unrecognised" };
        self.fenced_write(|tx| {
            tx.execute(
                "UPDATE login_moves SET last_code = ?2 WHERE direction = 'out' AND move_id = ?1 \
                 AND state = 'leaving' AND last_code IS NOT ?2",
                [move_id, code],
            )
        })
        .map(|_| ())
        .map_err(StoreOpError::from)
    }

    /// What to seal for an open move. `None` when the move has ended.
    pub fn login_move_body(&self, move_id: &str) -> Result<Option<LoginMoveBody>, StoreOpError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let Some(open) =
                out_row(&tx, move_id)?.filter(|open| open.state == LoginMoveState::Leaving)
            else {
                return Ok(Ok(None));
            };
            let id = open.credential_id.as_str();
            let login = match self.local_login_conn(&tx, id)? {
                Ok(Some(login)) if login.incarnation == open.incarnation => login,
                Ok(_) => return Ok(Err(StoreOpError::NotFound)),
                Err(error) => return Ok(Err(error)),
            };
            let past_homes: String = tx.query_row(
                "SELECT past_homes FROM login_moves WHERE direction = 'out' AND move_id = ?1",
                [move_id],
                |row| row.get(0),
            )?;
            let plan = tx
                .query_row(
                    "SELECT plan_tier, since_ms FROM credential_plan_tiers WHERE credential_id = ?1",
                    [id],
                    |row| {
                        Ok(LoginMovePlan {
                            tier: row.get(0)?,
                            since_ms: row.get(1)?,
                        })
                    },
                )
                .optional()?;
            Ok(Ok(Some(LoginMoveBody {
                v: LOGIN_MOVE_BODY_VERSION,
                version: open.version,
                sign_in_id: login.sign_in_id,
                categories: categories_conn(&tx, id)?,
                provider_ids: provider_ids_from_conn(&tx, id, read_schema_version(&tx)?)?,
                plan,
                signed_in_at_ms: login.signed_in_at_ms,
                token_refused: login.stale_pending,
                past_homes: decode_past_homes(&past_homes)?,
                record: login.record,
            })))
        })?
    }

    /// Step five, on the old home, after the new one answered "taken": the login becomes a
    /// copy whose home is the new vault. `pairing_id` is that vault's current pairing.
    /// False when the move had already ended.
    pub fn finish_login_move_audited(
        &self,
        move_id: &str,
        pairing_id: &str,
    ) -> Result<bool, StoreOpError> {
        federation_store::check_pairing_id(pairing_id)?;
        self.fenced_write(|tx| {
            let Some(open) =
                out_row(tx, move_id)?.filter(|open| open.state == LoginMoveState::Leaving)
            else {
                return Ok(false);
            };
            self.finish_open_move_tx(tx, &open, pairing_id)?;
            Ok(true)
        })
        .map_err(StoreOpError::from)
    }

    fn finish_open_move_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        open: &LoginMoveOut,
        pairing_id: &str,
    ) -> rusqlite::Result<()> {
        // End the row first: the checks that protect a leaving login read it.
        tx.execute(
            "UPDATE login_moves SET state = 'moved', ended_at_ms = ?2, last_code = NULL \
             WHERE direction = 'out' AND move_id = ?1",
            rusqlite::params![open.move_id, now_ms()],
        )?;
        self.turn_into_copy_tx(
            tx,
            &open.credential_id,
            Some(&open.incarnation),
            &open.peer_member,
            pairing_id,
            open.version.saturating_add(1),
        )?;
        self.audit_login_move_tx(
            tx,
            AuditOp::LoginMoved,
            Some(&open.credential_id),
            (&open.move_id, &open.peer_member, open.version),
            &open.peer_member,
        )
    }

    /// Replace this vault's login by a copy of the same login at `home`. The login goes in
    /// every case; the copy is written only while this vault takes copies at all.
    fn turn_into_copy_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        incarnation: Option<&str>,
        home: &str,
        pairing_id: &str,
        home_version: u64,
    ) -> rusqlite::Result<()> {
        let login = self.local_login_conn(tx, id)?;
        if let (Ok(Some(login)), Some(expected)) = (&login, incarnation) {
            if login.incarnation != expected {
                // Another login took this id. It never left and isn't the one that moved.
                return Ok(());
            }
        }
        let copy = login.ok().flatten().map(|login| RemoteWatchRow {
            credential_id: id.to_owned(),
            state: RemoteHomeState::Active,
            refresh_adapter: login.record.refresh_adapter.clone(),
            identity: crate::provider_identity::shared_login_identity(id, &login.record),
            categories: Vec::new(),
            provider_ids: None,
            detected_plan: login.record.detected_plan.clone(),
            home_version,
            condition: None,
            resource: crate::refresh_adapters::mcp::generic_record_resource(&login.record)
                .map(str::to_owned),
        });
        let copy = match copy {
            Some(copy) => Some(RemoteWatchRow {
                categories: categories_conn(tx, id)?,
                provider_ids: Some(provider_ids_from_conn(tx, id, read_schema_version(tx)?)?),
                ..copy
            }),
            None => None,
        };
        let plan: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT plan_tier, since_ms FROM credential_plan_tiers WHERE credential_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        super::credentials::remove_credential_rows_tx(self, tx, id)?;
        let Some(copy) = copy.filter(|copy| validate_remote_watch_row(home, copy).is_ok()) else {
            return Ok(());
        };
        if !login_sharing_conn(tx)? {
            return Ok(());
        }
        self.apply_remote_watch_diff_tx(tx, home, pairing_id, RemoteWatchDiff::insert(&copy))?;
        if let Some((tier, since_ms)) = plan {
            write_plan_tier_in_tx(
                tx,
                &self.audit_key,
                MetadataTables::Remote,
                id,
                Some(&tier),
                since_ms,
                AuditCtx::vault(AuditOp::SetPlan),
            )?;
        }
        Ok(())
    }

    /// The home's list names a login that left this vault earlier. A login that is still
    /// here under that id is either on its way (the answer was lost) or comes from an old
    /// copy of this store that was put back. Both must not be renewed here, so it becomes
    /// a copy.
    ///
    /// Only the very sign-in that moved is given up, and always, even if this vault has
    /// renewed it since. Two cases keep the login:
    /// - It is another sign-in, made here after the move.
    /// - This store remembers how the move ended, as 'moved' or 'replaced'. Then the login
    ///   has come back since, and the list is from before it did.
    ///
    /// A move that this store remembers as 'cancelled' doesn't count. The other vault
    /// never has the login of a cancelled move. If it lists one, this store was put back
    /// to a time before the first delivery and cancelled what had in fact arrived.
    pub(super) fn apply_moved_from_here_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        home: &str,
        pairing_id: &str,
        row: &RemoteWatchRow,
        moved: &MovedFromHere,
    ) -> rusqlite::Result<()> {
        let id = row.credential_id.as_str();
        if let Some(known) = out_row(tx, &moved.move_id)? {
            match known.state {
                LoginMoveState::Leaving if known.credential_id == id => {
                    // The login may have gone on from the vault it was sent to.
                    let known = LoginMoveOut {
                        peer_member: home.to_owned(),
                        ..known
                    };
                    return self.finish_open_move_tx(tx, &known, pairing_id);
                }
                LoginMoveState::Cancelled => {}
                _ => return Ok(()),
            }
        }
        let version: Option<i64> = tx
            .query_row(
                &format!(
                    "SELECT record_version FROM credentials \
                     WHERE credential_id = ?1 AND {SIGN_IN_ID} = ?2"
                ),
                [id, &moved.sign_in_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(version) = version else {
            return Ok(());
        };
        // The store may have been put back to a time when the login was on its way
        // somewhere else. That way ended long ago.
        tx.execute(
            "UPDATE login_moves SET state = 'moved', ended_at_ms = ?2 \
             WHERE credential_id = ?1 AND state = 'leaving'",
            rusqlite::params![id, now_ms()],
        )?;
        self.turn_into_copy_tx(tx, id, None, home, pairing_id, row.home_version)?;
        self.audit_login_move_tx(
            tx,
            AuditOp::LoginMoved,
            Some(id),
            (&moved.move_id, home, version as u64),
            home,
        )
    }

    /// This vault has a copy of a login from a home that gave it to `home` since. Drop it,
    /// so that the row of `home` takes its place.
    ///
    /// The earlier home's own list can't be relied on for that. When the login passes
    /// through that vault quickly, its list is the same before and after, so it isn't
    /// sent again, and a copy made in between would point there for good.
    ///
    /// The record version grows with each renewal and each move. A list from before the
    /// login went back to the earlier home therefore has a lower one, and changes nothing.
    pub(super) fn leave_earlier_home_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        home: &str,
        row: &RemoteWatchRow,
        earlier: &[String],
    ) -> rusqlite::Result<()> {
        let outdated =
            federation_store::remote_record_conn(tx, &row.credential_id)?.filter(|copy| {
                copy.source == RemoteRecordSource::HomeWatch
                    && copy.home_member != home
                    && earlier.contains(&copy.home_member)
                    && copy.last_home_version < row.home_version
            });
        match outdated {
            Some(copy) => remove_remote_watch_tx(tx, &self.audit_key, &copy),
            None => Ok(()),
        }
    }

    /// Cancel a move that was never sent. False when an attempt was made: then only the
    /// other vault can say whether it has the login.
    pub fn cancel_unsent_login_move_audited(
        &self,
        move_id: &str,
        actor: &str,
    ) -> Result<bool, StoreOpError> {
        self.end_cancelled(move_id, actor, true)
    }

    /// End a move after the new home answered that it will never take it.
    pub fn end_cancelled_login_move_audited(
        &self,
        move_id: &str,
        actor: &str,
    ) -> Result<bool, StoreOpError> {
        self.end_cancelled(move_id, actor, false)
    }

    fn end_cancelled(
        &self,
        move_id: &str,
        actor: &str,
        only_unsent: bool,
    ) -> Result<bool, StoreOpError> {
        self.fenced_write(|tx| {
            let Some(open) = out_row(tx, move_id)?.filter(|open| {
                open.state == LoginMoveState::Leaving
                    && !(only_unsent && open.last_attempt_at_ms.is_some())
            }) else {
                return Ok(false);
            };
            tx.execute(
                "UPDATE login_moves SET state = 'cancelled', ended_at_ms = ?2 \
                 WHERE direction = 'out' AND move_id = ?1",
                rusqlite::params![move_id, now_ms()],
            )?;
            self.audit_login_move_tx(
                tx,
                AuditOp::LoginMoveCancel,
                Some(&open.credential_id),
                (move_id, &open.peer_member, open.version),
                actor,
            )?;
            Ok(true)
        })
        .map_err(StoreOpError::from)
    }

    // ---- the new home ---------------------------------------------------------------

    /// What this vault decided about a move `sender` started, if it has seen it.
    pub fn incoming_login_move(
        &self,
        sender: &str,
        move_id: &str,
    ) -> Result<Option<IncomingLoginMove>, StoreOpError> {
        self.store
            .with_conn(|conn| incoming_row(conn, sender, move_id))
            .map_err(StoreOpError::from)
    }

    /// Whether this vault would take the login from `sender` now. Writes nothing.
    pub fn check_login_move_ready(
        &self,
        sender: &str,
        pairing_id: &str,
        id: &str,
    ) -> Result<(), StoreOpError> {
        // Check the copy and replacement state in one snapshot ordered with notices.
        let _order = self.replacement.write_order.lock().unwrap();
        self.store.with_read(|tx| {
            if let Err(error) = check_ready_conn(tx, sender, pairing_id, id)? {
                return Ok(Err(error));
            }
            if self.replacement_blocks_tx(tx, None, None)? {
                return Ok(Err(StoreOpError::NeedsReauth));
            }
            Ok(Ok(()))
        })?
    }

    /// Step four, on the new home. From the commit on this vault may renew the login. The
    /// move id alone decides a repeat: it changes nothing and gets the first answer.
    pub fn take_login_move_audited(
        &self,
        take: &LoginMoveTake<'_>,
    ) -> Result<IncomingLoginMove, StoreOpError> {
        let LoginMoveTake {
            move_id,
            credential_id: id,
            sender,
            pairing_id,
            body,
        } = *take;
        check_member_id(sender)?;
        let refuse = || StoreOpError::LoginMove(LoginMoveRefusal::BodyInvalid);
        let mut record = normalize_record_identity(body.record.clone());
        let version = body.version.checked_add(1).ok_or_else(refuse)?;
        let sound = body.v == LOGIN_MOVE_BODY_VERSION
            && is_lower_hex_16_bytes(move_id)
            && is_lower_hex_16_bytes(&body.sign_in_id)
            && i64::try_from(version).is_ok()
            && check_movable(&record).is_ok()
            && refuse_incoming_agent_ssh(&record).is_ok()
            && validate_record_identity(&record).is_ok()
            && body
                .categories
                .iter()
                .all(|category| crate::catalog::valid_category_name(category))
            && crate::provider_ids::check_provider_ids(&body.provider_ids).is_ok()
            && body.provider_ids.len() <= crate::provider_ids::MAX_PROVIDER_IDS_PER_CREDENTIAL
            && body
                .plan
                .as_ref()
                .is_none_or(|plan| crate::plan_tier::valid_plan_tier(&plan.tier))
            && body.past_homes.len() <= MAX_PAST_HOMES
            && body.past_homes.iter().all(|home| {
                check_member_id(&home.member).is_ok() && is_lower_hex_16_bytes(&home.move_id)
            });
        if !sound {
            return Err(refuse());
        }
        record.record_version = version;
        let categories: Vec<String> = body
            .categories
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let now = now_ms();
        self.fenced_write_or_rollback(|tx| {
            if let Some(known) = incoming_row(tx, sender, move_id)? {
                return Ok(Ok(known));
            }
            let copy = match check_ready_conn(tx, sender, pairing_id, id)? {
                Ok(copy) => copy,
                Err(error) => return Ok(Err(error)),
            };
            // The insert assigns a local incarnation, but the sign-in keeps the identity
            // it had on the sender. Check it as well as the token before removing the copy.
            if let Err(error) =
                self.check_replacement_login_write_tx(tx, &record, Some(&body.sign_in_id))?
            {
                return Ok(Err(error));
            }
            let own_plan: Option<(String, Option<i64>)> = tx
                .query_row(
                    "SELECT plan_tier, since_ms FROM remote_record_plan_tiers \
                     WHERE credential_id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            // The provider refused this token to a program here, and the report may not have
            // reached the sender. The mark goes with the copy, so keep it with the login.
            let token_refused = body.token_refused || copy.reported_version == Some(body.version);
            remove_remote_watch_tx(tx, &self.audit_key, &copy)?;
            if let Err(error) =
                self.insert_prepared_record_in_tx(tx, id, &record, now, Some(&categories))?
            {
                return Ok(Err(error));
            }
            for provider_id in &body.provider_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO credential_provider_ids (credential_id, provider_id) \
                     VALUES (?1, ?2)",
                    [id, provider_id],
                )?;
            }
            tx.execute(
                "UPDATE credentials SET signed_in_at_ms = ?2, stale_pending = ?3, sign_in_id = ?4 \
                 WHERE credential_id = ?1",
                rusqlite::params![id, body.signed_in_at_ms, token_refused, body.sign_in_id],
            )?;
            let plan = body
                .plan
                .as_ref()
                .map(|plan| (plan.tier.clone(), plan.since_ms))
                .or(own_plan);
            if let Some((tier, since_ms)) = plan {
                write_plan_tier_in_tx(
                    tx,
                    &self.audit_key,
                    MetadataTables::Local,
                    id,
                    Some(&tier),
                    since_ms,
                    AuditCtx::vault(AuditOp::SetPlan),
                )?;
            }
            let incarnation: String = tx.query_row(
                "SELECT incarnation FROM credentials WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )?;
            // The sender is the last home. Its entry comes from what this vault knows, not
            // from what the sender wrote about itself.
            let own = federation_store::read_setting(tx, SELF_MEMBER_SETTING)?;
            let mut past_homes = body.past_homes.clone();
            past_homes.retain(|home| home.member != sender && Some(&home.member) != own.as_ref());
            past_homes.truncate(MAX_PAST_HOMES - 1);
            past_homes.push(PastHome {
                member: sender.to_owned(),
                move_id: move_id.to_owned(),
            });
            tx.execute(
                "INSERT INTO login_moves (move_id, direction, credential_id, incarnation, \
                     peer_member, version, state, past_homes, created_at_ms, ended_at_ms) \
                 VALUES (?1, 'in', ?2, ?3, ?4, ?5, 'taken', ?6, ?7, ?7)",
                rusqlite::params![
                    move_id,
                    id,
                    incarnation,
                    sender,
                    sql_i64(body.version)?,
                    encode_past_homes(&past_homes)?,
                    now,
                ],
            )?;
            self.audit_login_move_tx(
                tx,
                AuditOp::LoginMoveIn,
                Some(id),
                (move_id, sender, body.version),
                sender,
            )?;
            Ok(Ok(IncomingLoginMove::Taken))
        })?
    }

    /// The old home asks to stop. A move that was taken stays taken. Any other id is
    /// recorded as cancelled, so a delivery that is still on its way is refused later.
    pub fn cancel_incoming_login_move_audited(
        &self,
        sender: &str,
        move_id: &str,
    ) -> Result<IncomingLoginMove, StoreOpError> {
        check_member_id(sender)?;
        if !is_lower_hex_16_bytes(move_id) {
            return Err(StoreOpError::Encode("malformed login move id".into()));
        }
        let now = now_ms();
        self.fenced_write(|tx| {
            if let Some(known) = incoming_row(tx, sender, move_id)? {
                return Ok(known);
            }
            tx.execute(
                "INSERT INTO login_moves (move_id, direction, credential_id, incarnation, \
                     peer_member, version, state, created_at_ms, ended_at_ms) \
                 VALUES (?1, 'in', '', '', ?2, 0, 'cancelled', ?3, ?3)",
                rusqlite::params![move_id, sender, now],
            )?;
            self.audit_login_move_tx(
                tx,
                AuditOp::LoginMoveCancel,
                None,
                (move_id, sender, 0),
                sender,
            )?;
            Ok(IncomingLoginMove::Cancelled)
        })
        .map_err(StoreOpError::from)
    }

    // ---- what others see --------------------------------------------------------------

    /// The earlier homes of every login this vault took and still has, for its list.
    pub fn past_homes_of_logins(&self) -> Result<BTreeMap<String, PastHomes>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                if !has_schema(conn)? {
                    return Ok(BTreeMap::new());
                }
                let mut stmt = conn.prepare(&format!(
                    "SELECT login_moves.credential_id, past_homes, {SIGN_IN_ID} FROM login_moves \
                     JOIN credentials USING (credential_id, incarnation) \
                     WHERE login_moves.state = 'taken' AND past_homes != '[]'",
                ))?;
                let rows = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        PastHomes {
                            homes: decode_past_homes(&row.get::<_, String>(1)?)?,
                            sign_in_id: row.get(2)?,
                        },
                    ))
                })?;
                rows.collect()
            })
            .map_err(StoreOpError::from)
    }

    /// The logins on their way, for listings.
    pub fn leaving_logins(&self) -> Result<Vec<LeavingLogin>, StoreOpError> {
        self.store
            .with_read(leaving_logins_conn)
            .map_err(StoreOpError::from)
    }
}

/// [`EncryptedStore::leaving_logins`] over a caller's read-only connection.
pub fn leaving_logins_read_only(
    conn: &rusqlite::Connection,
) -> Result<Vec<LeavingLogin>, StoreOpError> {
    leaving_logins_conn(conn).map_err(store_sql_error)
}

/// The committed replacement cause for a login on its way, without opening the vault.
pub fn leaving_login_replacement_read_only(
    conn: &rusqlite::Connection,
    credential_id: &str,
) -> Result<Option<ReplacementLoginBlock>, StoreOpError> {
    if read_schema_version(conn).map_err(store_sql_error)? < REPLACEMENT_SCHEMA_VERSION {
        return Ok(None);
    }
    // A move could only begin for a provider sign-in. A transition captures that
    // sign-in's identity even when its tokens can't be opened.
    conn.query_row(
        &format!(
            "SELECT {COMMITTED_HOLD}, EXISTS(SELECT 1 FROM replacement_sign_in_fence \
             WHERE replacement_sign_in_fence.sign_in_id = {SIGN_IN_ID}) \
             FROM login_moves JOIN credentials USING (credential_id, incarnation) \
             WHERE credential_id = ?1 AND direction = 'out' AND login_moves.state = 'leaving'"
        ),
        [credential_id],
        |row| Ok(ReplacementLoginBlock::from_flags(row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map(Option::flatten)
    .map_err(store_sql_error)
}

pub(super) fn leaving_logins_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Vec<LeavingLogin>> {
    if !has_schema(conn)? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT credential_id, peer_member, created_at_ms, last_code FROM login_moves \
         WHERE state = 'leaving' ORDER BY credential_id",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok(LeavingLogin {
                credential_id: row.get(0)?,
                to: row.get(1)?,
                since_ms: row.get(2)?,
                last_code: row.get(3)?,
            })
        })?
        .collect();
    rows
}

/// Whether this is a sign-in that another vault can take over, renewable or not. A GitHub App
/// doesn't move this way: it belongs to one agent and goes to another computer together with
/// it. A sign-in whose adapter this vault doesn't have may move; the other vault decides
/// whether it knows the adapter.
pub fn check_movable(record: &VaultRecord) -> Result<(), LoginMoveRefusal> {
    use crate::refresh_adapters::github_app;
    if record.is_refreshable()
        && record.refresh_adapter.as_deref() != Some(github_app::ADAPTER_NAME)
    {
        Ok(())
    } else {
        Err(LoginMoveRefusal::NotMovable)
    }
}

/// Whether a login that no vault can renew is over, though its row still says active until
/// the next read: its token reached its end, or the provider refused it (`token_refused`).
/// There is nothing left of it that another vault could use.
pub fn login_has_ended(record: &VaultRecord, token_refused: bool, now_ms: i64) -> bool {
    use crate::refresh_adapters::{record_renewal, Renewal};
    match record_renewal(record) {
        Some(Renewal::SignInAgainAt(end)) => token_refused || now_ms >= end,
        Some(Renewal::UntilReported(_)) => token_refused,
        Some(Renewal::Renewable) | None => false,
    }
}

fn categories_conn(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT category FROM credential_categories WHERE credential_id = ?1 ORDER BY category",
    )?;
    let rows = stmt.query_map([id], |row| row.get(0))?.collect();
    rows
}

/// The new home's conditions, checked before the old home stops renewing and again in the
/// transaction that takes the login. Returns the copy to replace.
fn check_ready_conn(
    conn: &rusqlite::Connection,
    sender: &str,
    pairing_id: &str,
    id: &str,
) -> InTx<crate::federation::RemoteRecord> {
    let local: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1)",
        [id],
        |row| row.get(0),
    )?;
    if local {
        return Ok(Err(StoreOpError::CredentialIdIsLocal));
    }
    let copy = federation_store::remote_record_conn(conn, id)?.filter(|copy| {
        copy.source == RemoteRecordSource::HomeWatch
            && copy.home_member == sender
            && copy.home_pairing_id.as_deref() == Some(pairing_id)
    });
    let Some(copy) = copy else {
        return Ok(Err(StoreOpError::LoginMove(LoginMoveRefusal::NoCopy)));
    };
    // The old home keeps using the login through a copy from here, so it must be allowed
    // to read it here.
    let categories = federation_store::remote_categories_conn(conn, id)?;
    let covered = login_sharing_conn(conn)?
        && member_grants_conn(conn)?.iter().any(|grant| {
            grant.member_id == sender
                && grant.pairing_id == pairing_id
                && grant.operation == MemberGrantOperation::RemoteRead
                && match &grant.selector {
                    MemberGrantSelector::Exact(exact) => exact == id,
                    MemberGrantSelector::Category(category) => categories.contains(category),
                    MemberGrantSelector::None => false,
                }
        });
    if !covered {
        return Ok(Err(StoreOpError::LoginMove(LoginMoveRefusal::SharingOff)));
    }
    Ok(Ok(copy))
}
