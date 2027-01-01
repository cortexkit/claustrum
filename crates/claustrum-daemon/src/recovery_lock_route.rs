//! Reconcile a vault's backup protection with Engram's account history.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use credentials_core::{
    federation::is_lower_hex_sha256,
    recovery::{
        lock_acceptance::{
            check_lock_confirmation_entry, LockPeer, LockPeerSnapshot, LockSyncInput,
        },
        lock_entry::{LockEntry, VerifiedLockEntry},
        lock_row::{RecoveryLockError, RecoveryLockRow},
        recovery_key_id, RecoveryRowError,
    },
    valid_ulid,
};
use serde::Deserialize;
use serde_json::{json, Value};
use subc_protocol::{session::OperatorConfirmRequest, EnvelopeHeader, Frame};
use tokio::sync::mpsc;

use crate::{
    admin_surface::AdminSurface,
    blocking_task,
    desktop_confirm::{confirm_here, HereRefusal},
    federation::{hub_recovery_key::FleetRecovery, RouteCaller},
    operator_admission::{admitted_bind, OperatorBind},
    recovery_create_route::is_key_id,
    recovery_route, send_route_result, uniform_not_found, wrap_result, ModuleError, ReadSurface,
    RouteEpochs,
};

pub(crate) const SYNC: &str = "recovery.lock_sync";
pub(crate) const CONFIRM: &str = "recovery.lock_confirm";
pub(crate) const ADMIN_CONFIRM: &str = "admin.recovery_lock_confirm";
pub(crate) const CAPABILITY: &str = "recovery-lock/v1";
const PURPOSE: &str = "engram/recovery-lock/v1";
// THRESHOLD: limit the number of carried entries in the history window.
const MAX_ENTRIES: usize = 64;
// THRESHOLD: limit the compact JSON size of the entries array, before decoding it.
const MAX_ENTRIES_BYTES: usize = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    purpose: String,
    account_id: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    copy_recovery_key_id: Option<String>,
    entries: Vec<LockEntry>,
    can_add: bool,
}

impl Params {
    fn parse(value: &Value) -> Result<Self, Refusal> {
        let entries = value
            .get("entries")
            .and_then(Value::as_array)
            .ok_or(Refusal::InvalidParams)?;
        if entries.len() > MAX_ENTRIES
            || serde_json::to_vec(entries)
                .map_err(|_| Refusal::InvalidParams)?
                .len()
                > MAX_ENTRIES_BYTES
        {
            return Err(Refusal::InvalidParams);
        }
        let params = Self::deserialize(value).map_err(|_| Refusal::InvalidParams)?;
        if params.purpose != PURPOSE
            || !valid_ulid(&params.account_id)
            || params.copy_recovery_key_id.as_ref().is_some_and(|id| {
                id.len() != 32
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err(Refusal::InvalidParams);
        }
        Ok(params)
    }
}

pub(crate) enum Refusal {
    InvalidParams,
    Unfinished,
    AccountUnknown,
    AccountMismatch,
    Unreadable,
    EntryChanged,
    Declined,
    Unavailable,
    Store,
}

impl Refusal {
    pub(crate) fn body(self) -> Value {
        let (code, class) = match self {
            Self::InvalidParams => ("invalid_params", "permanent"),
            Self::Unfinished => ("recovery_change_unfinished", "transient"),
            Self::AccountUnknown => ("account_unknown", "transient"),
            Self::AccountMismatch => ("account_mismatch", "permanent"),
            Self::Unreadable => ("recovery_key_unreadable", "permanent"),
            Self::EntryChanged => ("lock_entry_changed", "permanent"),
            Self::Declined => ("approval_declined", "permanent"),
            Self::Unavailable => ("approval_unavailable", "transient"),
            Self::Store => ("store_error", "transient"),
        };
        json!({"error": {"code": code, "class": class}})
    }
}

pub(crate) async fn serve(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
    surface: &Arc<ReadSurface>,
    admin: &AdminSurface,
    routes: &Arc<RouteEpochs>,
    caller: &RouteCaller,
    params: &Value,
) -> Result<(), ModuleError> {
    if !recovery_route::admit_engram(caller, params) {
        return send_route_result(writer, header, uniform_not_found()).await;
    }
    let params = match Params::parse(params) {
        Ok(params) => params,
        Err(refusal) => {
            return send_route_result(writer, header, wrap_result(refusal.body())).await
        }
    };
    let surface = Arc::clone(surface);
    let routes = Arc::clone(routes);
    let data_dir = admin.login_data_dir().map(Path::to_path_buf);
    let fleet = admin.fleet_recovery();
    let result = blocking_task(move || {
        let _guard = routes
            .recovery_change_lock()
            .lock()
            .map_err(|_| Refusal::Store)?;
        sync(&surface, data_dir.as_deref(), &fleet, &params)
    })
    .await
    .unwrap_or(Err(Refusal::Store));
    send_route_result(
        writer,
        header,
        wrap_result(result.unwrap_or_else(Refusal::body)),
    )
    .await
}

fn sync(
    surface: &ReadSurface,
    data_dir: Option<&Path>,
    fleet: &FleetRecovery,
    params: &Params,
) -> Result<Value, Refusal> {
    let store = surface.store();
    if store
        .has_pending_recovery_key()
        .map_err(|_| Refusal::Store)?
    {
        return Err(Refusal::Unfinished);
    }
    let account = surface
        .verified_local_account()
        .map_err(|_| Refusal::AccountUnknown)?;
    let data_dir = data_dir.ok_or(Refusal::Store)?;
    store
        .drop_recovery_lock_for_other_account(data_dir, &account)
        .map_err(|_| Refusal::Store)?;
    if account != params.account_id {
        return Err(Refusal::AccountMismatch);
    }
    let own = store
        .read_confirmed_recovery_key()
        .map_err(|error| match error {
            RecoveryRowError::Unreadable => Refusal::Unreadable,
            _ => Refusal::Store,
        })?;

    let result = with_lock_peers(fleet, |peers| {
        store.sync_recovery_lock(
            data_dir,
            LockSyncInput {
                account_id: &account,
                entries: &params.entries,
                copy_recovery_key_id: params.copy_recovery_key_id.as_deref(),
                can_add: params.can_add,
            },
            own.as_ref(),
            peers,
        )
    })
    .map_err(|_| Refusal::Store)?;
    let mut body = json!({"state": result.state.as_str(), "opens_with": result.opens_with});
    if let Some(add) = result.add {
        body["add"] = json!(add);
    }
    Ok(body)
}

fn with_lock_peers<T>(
    fleet: &FleetRecovery,
    use_snapshot: impl FnOnce(&LockPeerSnapshot<'_>) -> T,
) -> T {
    let snapshot = fleet.lock_peers();
    let peers: Vec<_> = snapshot
        .peers
        .iter()
        .map(|peer| LockPeer {
            recovery_key_id: peer.recovery_key_id.as_deref(),
            halves_sha256: peer.halves_sha256.as_deref(),
        })
        .collect();
    use_snapshot(&LockPeerSnapshot {
        paired_computers: snapshot.paired_computers,
        complete: snapshot.complete,
        peers: &peers,
    })
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfirmParams {
    recovery_key_id: String,
    entry_sha256: String,
}

impl ConfirmParams {
    pub(crate) fn parse(value: &Value) -> Result<Self, Refusal> {
        let pair = Self::deserialize(value).map_err(|_| Refusal::InvalidParams)?;
        if !is_key_id(&pair.recovery_key_id) || !is_lower_hex_sha256(&pair.entry_sha256) {
            return Err(Refusal::InvalidParams);
        }
        Ok(pair)
    }
}

struct Checked {
    row: RecoveryLockRow,
    entry: VerifiedLockEntry,
    /// The recovery key that this computer keeps. It goes on opening the backup.
    own_id: Option<String>,
}

/// The account's key takes the place of an earlier one that isn't this computer's own. Whoever
/// has only those words must read here that they stop working.
fn summary(checked: &Checked) -> String {
    let id = checked.entry.recovery_key_id();
    let own = checked.own_id.as_deref();
    let too = if own.is_some() { ", too" } else { "" };
    let mut text =
        format!("Let your account's recovery key ({id}) open this computer's backup{too}?");
    let accepted = checked.row.accepted.as_ref();
    let earlier = accepted.map(|accepted| accepted.recovery_key_id.as_str());
    if let Some(earlier) = earlier.filter(|earlier| *earlier != id && Some(*earlier) != own) {
        text.push_str(&format!(" Recovery key {earlier} then no longer opens it."));
    }
    text
}

#[derive(Clone)]
pub(crate) struct Confirmation {
    surface: Arc<ReadSurface>,
    data_dir: Option<PathBuf>,
    fleet: Arc<FleetRecovery>,
    pair: ConfirmParams,
}

impl Confirmation {
    pub(crate) fn new(
        surface: &Arc<ReadSurface>,
        admin: &AdminSurface,
        pair: ConfirmParams,
    ) -> Self {
        Self {
            surface: Arc::clone(surface),
            data_dir: admin.login_data_dir().map(Path::to_path_buf),
            fleet: admin.fleet_recovery(),
            pair,
        }
    }

    /// Checks that a yes would be accepted now, and returns the question for the person.
    pub(crate) async fn precheck(
        &self,
        routes: &Arc<RouteEpochs>,
        channel: u16,
        epoch: u32,
    ) -> Result<OperatorConfirmRequest, Refusal> {
        let confirmation = self.clone();
        let routes = Arc::clone(routes);
        blocking_task(move || {
            let _guard = routes
                .recovery_change_lock()
                .lock()
                .map_err(|_| Refusal::Store)?;
            let summary = summary(&confirmation.check()?);
            // Leave the kind unset so no safety level can bypass the person's answer.
            Ok(OperatorConfirmRequest::new(summary, channel, epoch))
        })
        .await
        .unwrap_or(Err(Refusal::Store))
    }

    fn check(&self) -> Result<Checked, Refusal> {
        let store = self.surface.store();
        if store
            .has_pending_recovery_key()
            .map_err(|_| Refusal::Store)?
        {
            return Err(Refusal::Unfinished);
        }
        let account = self
            .surface
            .verified_local_account()
            .map_err(|_| Refusal::AccountUnknown)?;
        let data_dir = self.data_dir.as_deref().ok_or(Refusal::Store)?;
        store
            .drop_recovery_lock_for_other_account(data_dir, &account)
            .map_err(|_| Refusal::Store)?;
        let row = store
            .read_recovery_lock()
            .map_err(|_| Refusal::Store)?
            .ok_or(Refusal::EntryChanged)?;
        let waiting = row.waiting.as_ref().ok_or(Refusal::EntryChanged)?;
        let entry = waiting
            .validate(&account)
            .map_err(|_| Refusal::EntryChanged)?;
        if entry.recovery_key_id() != self.pair.recovery_key_id
            || entry.link().body_sha256_hex() != self.pair.entry_sha256
        {
            return Err(Refusal::EntryChanged);
        }
        let own = store
            .read_confirmed_recovery_key()
            .map_err(|_| Refusal::Store)?;
        with_lock_peers(&self.fleet, |peers| {
            check_lock_confirmation_entry(&entry, own.as_ref(), &row, peers)
        })
        .map_err(|_| Refusal::EntryChanged)?;
        Ok(Checked {
            own_id: own.as_ref().map(recovery_key_id),
            row,
            entry,
        })
    }

    pub(crate) fn accept(&self, actor: &str) -> Result<Value, Refusal> {
        let Checked { row, entry, .. } = self.check()?;
        let data_dir = self.data_dir.as_deref().ok_or(Refusal::Store)?;
        self.surface
            .store()
            .accept_waiting_recovery_lock(data_dir, &row, &entry, actor)
            .map_err(|error| match error {
                RecoveryLockError::InvalidState => Refusal::EntryChanged,
                _ => Refusal::Store,
            })?;
        Ok(json!({"recovery_key_id": entry.recovery_key_id()}))
    }
}

pub(crate) async fn serve_confirm(
    surface: &Arc<ReadSurface>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&OperatorBind>,
    admin: &AdminSurface,
    params: &Value,
) -> Option<Value> {
    let bind = admitted_bind(bind, &routes.0, header, params)?;
    let pair = match ConfirmParams::parse(params) {
        Ok(pair) => pair,
        Err(refusal) => return Some(refusal.body()),
    };
    let confirmation = Confirmation::new(surface, admin, pair);
    let asked = confirmation.precheck(routes, header.channel, header.epoch);
    let question = match asked.await {
        Ok(question) => question,
        Err(refusal) => return Some(refusal.body()),
    };

    bind.while_live(&routes.0, || ())?;
    match confirm_here(admin.desktop_confirmation(), question, CONFIRM).await {
        Ok(()) => (),
        Err(HereRefusal::Declined(_)) => return Some(Refusal::Declined.body()),
        Err(HereRefusal::PasswordMissing | HereRefusal::Unavailable) => {
            return Some(Refusal::Unavailable.body())
        }
    }

    let actor = bind.actor();
    let task_routes = Arc::clone(routes);
    let task = bind.while_live(&routes.0, || {
        tokio::task::spawn_blocking(move || {
            let _guard = task_routes
                .recovery_change_lock()
                .lock()
                .map_err(|_| Refusal::Store)?;
            confirmation.accept(actor)
        })
    })?;
    Some(
        task.await
            .unwrap_or(Err(Refusal::Store))
            .unwrap_or_else(Refusal::body),
    )
}

pub(crate) fn settle_at_start(
    surface: &ReadSurface,
    data_dir: &Path,
) -> Result<(), RecoveryLockError> {
    let store = surface.store();
    if let Ok(account) = surface.verified_local_account() {
        store.drop_recovery_lock_for_other_account(data_dir, &account)?;
    }
    store.repair_recovery_lock(data_dir)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn request(entries: Vec<Value>) -> Value {
        json!({
            "purpose": PURPOSE, "account_id": "01K00000000000000000000080",
            "copy_recovery_key_id": null, "entries": entries, "can_add": false
        })
    }

    pub(crate) fn sync_for_test(
        surface: &ReadSurface,
        data_dir: &Path,
        fleet: &FleetRecovery,
        entry: &LockEntry,
    ) -> Value {
        let value = request(vec![json!(entry)]);
        let params = Params::parse(&value).unwrap_or_else(|_| panic!("expected a valid request"));
        sync(surface, Some(data_dir), fleet, &params).unwrap_or_else(Refusal::body)
    }

    /// Whether a yes to `entry` would be accepted now. Accepts nothing.
    pub(crate) fn confirmable_for_test(
        surface: &Arc<ReadSurface>,
        data_dir: &Path,
        fleet: &Arc<FleetRecovery>,
        entry: &VerifiedLockEntry,
    ) -> bool {
        let confirmation = Confirmation {
            surface: Arc::clone(surface),
            data_dir: Some(data_dir.to_path_buf()),
            fleet: Arc::clone(fleet),
            pair: ConfirmParams {
                recovery_key_id: entry.recovery_key_id().to_owned(),
                entry_sha256: entry.link().body_sha256_hex(),
            },
        };
        confirmation.check().is_ok()
    }

    #[test]
    fn the_question_names_the_key_that_a_yes_ends() {
        use credentials_core::recovery::{lock_row::AcceptedLockEntry, RecoveryKey};

        const ACCOUNT: &str = "01K00000000000000000000080";
        let keys = [41, 42, 43].map(|byte| RecoveryKey::new([byte; 32]));
        let ids = keys.each_ref().map(recovery_key_id);
        let [own, earlier, new] = &ids;
        let asks = |own: Option<&String>, accepted: Option<usize>| {
            let mut row = RecoveryLockRow::new(ACCOUNT);
            row.accepted = accepted.map(|key| {
                let entry = LockEntry::build(ACCOUNT, &keys[key], None, None).unwrap();
                AcceptedLockEntry {
                    recovery_key_id: ids[key].clone(),
                    entry_sha256: entry.validate(ACCOUNT).unwrap().link().body_sha256,
                    file_sha256: [0; 32],
                    entry,
                }
            });
            let entry = LockEntry::build(ACCOUNT, &keys[2], None, None).unwrap();
            let entry = entry.validate(ACCOUNT).unwrap();
            let own_id = own.cloned();
            summary(&Checked { row, entry, own_id })
        };
        let opens = format!("Let your account's recovery key ({new}) open this computer's backup");
        let ends = format!("Recovery key {earlier} then no longer opens it.");
        assert_eq!(asks(None, None), format!("{opens}?"));
        assert_eq!(asks(None, Some(1)), format!("{opens}? {ends}"));
        for accepted in [None, Some(0), Some(2)] {
            assert_eq!(asks(Some(own), accepted), format!("{opens}, too?"));
        }
        let longest = asks(Some(own), Some(1));
        assert_eq!(longest, format!("{opens}, too? {ends}"));
        assert!(longest.len() <= 200, "the window shows 200 characters");
    }

    fn empty_entry() -> Value {
        json!({"body_b64url": "", "signature_b64url": "", "previous_signature_b64url": null})
    }

    #[test]
    fn lock_sync_refuses_another_purpose() {
        let mut params = request(vec![]);
        assert!(Params::parse(&params).is_ok());
        params["purpose"] = json!("engram/recovery-lock/v2");
        assert!(matches!(
            Params::parse(&params),
            Err(Refusal::InvalidParams)
        ));
    }

    #[test]
    fn lock_sync_requires_exactly_32_lowercase_hex_characters_in_the_copy_id() {
        let mut params = request(vec![]);
        params["copy_recovery_key_id"] = json!("a".repeat(32));
        assert!(Params::parse(&params).is_ok());
        for len in [31, 33] {
            params["copy_recovery_key_id"] = json!("a".repeat(len));
            assert!(matches!(
                Params::parse(&params),
                Err(Refusal::InvalidParams)
            ));
        }
    }

    #[test]
    fn lock_sync_accepts_64_entries_and_refuses_65() {
        assert!(Params::parse(&request(vec![empty_entry(); 64])).is_ok());
        assert!(matches!(
            Params::parse(&request(vec![empty_entry(); 65])),
            Err(Refusal::InvalidParams)
        ));
    }

    #[test]
    fn lock_sync_accepts_512_kib_of_entries_and_refuses_one_byte_more() {
        let sized_request = |bytes| {
            let mut entry = empty_entry();
            let empty_size = serde_json::to_vec(&vec![&entry]).unwrap().len();
            let extra = bytes - empty_size;
            // Unpadded base64url strings cannot have length 1 modulo 4. Split the
            // filler across two fields so both sides of the limit decode.
            let suffix = if extra % 4 == 1 { 2 } else { 0 };
            entry["body_b64url"] = json!("A".repeat(extra - suffix));
            entry["signature_b64url"] = json!("A".repeat(suffix));
            assert!(LockEntry::deserialize(&entry).is_ok());
            let request = request(vec![entry]);
            assert_eq!(
                serde_json::to_vec(&request["entries"]).unwrap().len(),
                bytes
            );
            request
        };
        assert!(Params::parse(&sized_request(524_288)).is_ok());
        assert!(matches!(
            Params::parse(&sized_request(524_289)),
            Err(Refusal::InvalidParams)
        ));
    }
}
