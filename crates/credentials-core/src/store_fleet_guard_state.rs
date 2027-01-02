//! The durable guard state and the live admission gate for shared fleet grants.

use std::{
    collections::HashSet,
    sync::{Mutex, MutexGuard, TryLockError},
};

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::Value;
use tokio::time::Instant;

use super::{
    fleet_records::has_unresolved_own_removal, fleet_store::CURRENT_FLEET_SETTING, EncryptedStore,
    StoreOpError,
};

#[cfg(test)]
#[path = "store_fleet_guard_state_tests.rs"]
mod tests;

#[path = "store_fleet_guard_questions.rs"]
mod questions;

// Connected Devices' hold id is opaque, but bounded in bytes.
const MAX_HOLD_BYTES: usize = 64;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum BookFleet {
    #[default]
    Absent,
    Null,
    Named(String),
}

impl BookFleet {
    pub fn named(&self) -> Option<&str> {
        match self {
            Self::Named(fleet) => Some(fleet),
            Self::Absent | Self::Null => None,
        }
    }
}

/// The metadata of a readable key book. A malformed key row is not a malformed book.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardBook {
    fleet: BookFleet,
    hold: Option<String>,
    membership: Option<String>,
}

impl GuardBook {
    pub fn decode(book: &Value, own_box_id: &str) -> Option<Self> {
        let book = book.as_object()?;
        if book.get("box_id")?.as_str()? != own_box_id {
            return None;
        }
        book.get("devices")?.as_array()?;
        book.get("computers")?.as_array()?;

        fn nonempty(value: &Value) -> Option<&str> {
            value.as_str().filter(|s| !s.is_empty())
        }

        let fleet = match book.get("fleet_id") {
            None => BookFleet::Absent,
            Some(Value::Null) => BookFleet::Null,
            Some(value) => BookFleet::Named(nonempty(value)?.into()),
        };
        let hold = match book.get("hold") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                nonempty(value)
                    .filter(|s| s.len() <= MAX_HOLD_BYTES)?
                    .into(),
            ),
        };
        let membership = match book.get("membership") {
            None => None,
            Some(value) => Some(nonempty(value)?.into()),
        };
        Some(Self {
            fleet,
            hold,
            membership,
        })
    }

    pub fn fleet(&self) -> &BookFleet {
        &self.fleet
    }

    pub fn hold(&self) -> Option<&str> {
        self.hold.as_deref()
    }

    pub fn membership(&self) -> Option<&str> {
        self.membership.as_deref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandingHold {
    pub id: String,
    pub fleet: Option<String>,
}

impl StandingHold {
    pub fn read(conn: &Connection) -> rusqlite::Result<Option<Self>> {
        conn.query_row(
            "SELECT hold, hold_fleet FROM fleet_guard_state WHERE singleton = 1 AND hold IS NOT NULL",
            [],
            |row| Ok(Self { id: row.get(0)?, fleet: row.get(1)? }),
        )
        .optional()
    }
}

/// The reason a stored catch-up no longer authorizes use. Leaving the fleet named by the book and
/// a change of its members preserve it for the non-authorizing list of permissions to keep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PauseCause {
    BookFleet,
    Hold,
    Membership,
    MarkMismatch,
    Recovery,
    MissingCatchUp,
    UnresolvedOwnRemoval,
    SecretSwitch,
}

impl PauseCause {
    fn as_str(self) -> &'static str {
        match self {
            Self::BookFleet => "book_fleet",
            Self::Hold => "hold",
            Self::Membership => "membership",
            Self::MarkMismatch => "mark_mismatch",
            Self::Recovery => "recovery",
            Self::MissingCatchUp => "missing_catch_up",
            Self::UnresolvedOwnRemoval => "unresolved_own_removal",
            Self::SecretSwitch => "secret_switch",
        }
    }
}

/// Identity of the live history a question was asked against, not its wire request id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuestionEpoch(u64);

/// A readable book whose waiting records are being rechecked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BookEpoch(u64);

/// A hold acknowledgment is specific to one watch opening and one standing hold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HoldAcknowledgment {
    pub hold: String,
    watch_epoch: u64,
    hold_epoch: u64,
}

#[derive(Debug)]
pub enum GuardTransitionError {
    /// Retry the existing transition before submitting any further book.
    StillPending,
    Store(StoreOpError),
    Publish(StoreOpError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BookTransition {
    Unchanged,
    Published,
}

#[derive(Default)]
pub(super) struct FleetGuardGate {
    operations: Mutex<()>,
    live: Mutex<Live>,
}

#[derive(Debug, Default)]
struct Live {
    fleet_epoch: u64,
    initial: Option<Initial>,
    current_change: Option<String>,
    accepted: Observation,
    startup_open: bool,
    /// The first saved-key use that observed the pause in this process.
    shared_pause_seen: Option<Instant>,
    watch_update_needed: bool,
    resync_update_needed: bool,
    startup_mark: StartupMark,
    watch_epoch: u64,
    hold_epoch: u64,
    question_epoch: u64,
    named_on_watch: bool,
    readable: bool,
    book_epoch: u64,
    checked_book: Option<BookEpoch>,
    question: Option<(QuestionEpoch, String)>,
    retired: HashSet<String>,
    pending: Option<Pending>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum StartupMark {
    #[default]
    Unchecked,
    Unpublished,
    Ready,
}

#[derive(Clone, Debug, Default)]
struct Observation {
    fleet: BookFleet,
    membership: Option<String>,
    hold: Option<StandingHold>,
}

#[derive(Debug)]
struct Initial {
    current: String,
    caught_membership: Option<String>,
}

#[derive(Clone, Debug)]
struct Pending {
    next: Observation,
    previous_fleet: BookFleet,
    opens_startup: bool,
    watch_epoch: u64,
    hold_changed: bool,
    fleet_changed: bool,
    membership_changed: bool,
    committed: bool,
}

impl FleetGuardGate {
    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().expect("fleet guard gate poisoned")
    }

    fn try_operation(&self) -> Result<MutexGuard<'_, ()>, GuardTransitionError> {
        match self.operations.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::WouldBlock) => Err(GuardTransitionError::StillPending),
            Err(TryLockError::Poisoned(_)) => panic!("fleet guard operations poisoned"),
        }
    }

    pub(super) fn fleet_changed(&self, fleet: &str) {
        let mut live = self.live();
        live.fleet_epoch += 1;
        live.shared_pause_seen = None;
        live.current_change = Some(fleet.into());
        if let Some(initial) = &mut live.initial {
            fleet.clone_into(&mut initial.current);
            // A newly adopted fleet is paused in the same transaction that selects it.
            initial.caught_membership = None;
        }
        live.retire_live_question();
        live.book_epoch += 1;
    }

    pub(super) fn fleet_epoch(&self) -> u64 {
        self.live().fleet_epoch
    }

    /// `has_keys` says whether `fleet` has a committed epoch. `set_aside` is the fleet that this
    /// vault itself set aside for `fleet`, which then has no name yet.
    pub(super) fn allows_epoch_mint(
        &self,
        fleet: &str,
        has_keys: bool,
        set_aside: Option<&str>,
    ) -> bool {
        let live = self.live();
        let permits = |observed: &BookFleet| match observed {
            // An older Connected Devices may not supply a key book. With no observation,
            // keep the previous minting behavior, including the first mint.
            BookFleet::Absent => true,
            // A first computer's fleet gets its name only after its first key is minted, so the
            // book can't name it yet. For a named fleet with keys, no name means that this
            // computer left it.
            BookFleet::Null => fleet.is_empty() || !has_keys,
            // The book repeats the name that this vault gives, so right after `fleet.begin` it
            // still has the former one.
            BookFleet::Named(named) => named == fleet || Some(named.as_str()) == set_aside,
        };
        permits(&live.accepted.fleet)
            && live
                .pending
                .as_ref()
                .is_none_or(|pending| permits(&pending.next.fleet))
    }
}

impl Live {
    fn plan(&self, book: &GuardBook) -> Pending {
        let current = self.initial.as_ref().expect("guard baseline loaded");
        let previous = &self.accepted;
        let mut next = previous.clone();
        let opens_startup = book.fleet != BookFleet::Absent;
        let fleet_changed = if opens_startup {
            next.fleet = book.fleet.clone();
            if previous.fleet == BookFleet::Absent {
                next.fleet.named() != Some(&current.current)
            } else {
                next.fleet != previous.fleet
            }
        } else {
            false
        };

        // A token without a fleet is about the last named current fleet, if any.
        let mut membership_changed = false;
        if opens_startup {
            next.membership.clone_from(&book.membership);
            if next.fleet.named() == Some(&current.current) {
                membership_changed = if previous.fleet == BookFleet::Absent || fleet_changed {
                    // Use this fleet's own baseline, not a token from another fleet.
                    // Tokenless catch-up never carries over from a previous process.
                    next.membership.is_none() || next.membership != current.caught_membership
                } else {
                    next.membership != previous.membership
                };
            }
        } else if next.fleet.named() == Some(&current.current) && book.membership.is_some() {
            next.membership.clone_from(&book.membership);
            membership_changed = next.membership != previous.membership;
        }

        if let Some(id) = &book.hold {
            let fleet = if !opens_startup && previous.hold.as_ref().is_some_and(|h| h.id == *id) {
                previous.hold.as_ref().and_then(|h| h.fleet.clone())
            } else {
                next.fleet.named().map(str::to_owned)
            };
            next.hold = Some(StandingHold {
                id: id.clone(),
                fleet,
            });
        } else if opens_startup {
            next.hold = None;
        }

        Pending {
            hold_changed: next.hold != previous.hold,
            fleet_changed,
            membership_changed,
            next,
            previous_fleet: previous.fleet.clone(),
            opens_startup,
            watch_epoch: self.watch_epoch,
            committed: false,
        }
    }

    fn accept(&mut self, transition: Pending) {
        if transition.hold_changed {
            self.hold_epoch += 1;
        }
        if transition.watch_epoch == self.watch_epoch {
            self.watch_update_needed = false;
            self.startup_open |= transition.opens_startup;
            if transition.opens_startup {
                self.named_on_watch = transition.next.fleet.named().is_some();
            } else if transition.membership_changed {
                self.named_on_watch = false;
            }
            self.book_epoch += 1;
            self.readable = true;
        }
        self.accepted = transition.next;
    }

    fn retire_live_question(&mut self) {
        self.question_epoch += 1;
        if let Some((_, request)) = self.question.take() {
            self.retired.insert(request);
        }
    }
}

impl EncryptedStore {
    pub(super) fn observe_shared_pause(&self, paused: bool) -> Option<Instant> {
        let mut live = self.fleet_guard_gate.live();
        if paused {
            Some(*live.shared_pause_seen.get_or_insert_with(Instant::now))
        } else {
            live.shared_pause_seen = None;
            None
        }
    }

    /// Arm the watch only after the opening check and any resulting mark write.
    pub fn start_fleet_guard(&self) -> Result<(), GuardTransitionError> {
        if self.fleet_guard_startup_pending() {
            self.prepare_fleet_guard_startup(true, || self.retry_fleet_guard_mark())
        } else {
            Ok(())
        }
    }

    pub fn fleet_guard_startup_pending(&self) -> bool {
        self.fleet_guard_gate.live().startup_mark != StartupMark::Ready
    }

    /// A caller trying to use a shared grant can wait for the startup book, but
    /// waiting for Connected Devices to upgrade or to release a known hold won't help.
    pub fn fleet_guard_waiting_for_first_book(&self) -> bool {
        let live = self.fleet_guard_gate.live();
        live.startup_mark != StartupMark::Unchecked
            && !live.startup_open
            && !live.watch_update_needed
            && !live.resync_update_needed
            && live.accepted.hold.is_none()
    }

    /// Run once, before reading any book. The caller must compare the existing mark before
    /// writing it. A retry after a publication failure publishes the already committed pause.
    pub fn prepare_fleet_guard_startup(
        &self,
        mark_matches: bool,
        publish: impl FnOnce() -> Result<(), StoreOpError>,
    ) -> Result<(), GuardTransitionError> {
        let _operation = self.fleet_guard_gate.try_operation()?;
        let startup_mark = self.fleet_guard_gate.live().startup_mark;
        if startup_mark == StartupMark::Ready {
            return Ok(());
        }
        if startup_mark == StartupMark::Unchecked {
            self.fenced_write_defer_mark(
                |tx| {
                    // A stored question is never live in a new process, even with a good mark.
                    retire_question(tx)?;
                    let current = current_fleet(tx)?;
                    if !mark_matches {
                        invalidate_for_mark_mismatch(tx)?;
                        return Ok(());
                    }
                    // Only the current fleet's unresolved removals can delay this start.
                    // Selecting another fleet already requires a fresh catch-up for that fleet.
                    if let Some(fleet) = current {
                        if has_unresolved_own_removal(tx, &fleet)? {
                            invalidate_for_guard_pause(
                                tx,
                                &fleet,
                                PauseCause::UnresolvedOwnRemoval,
                            )?;
                        }
                    }
                    Ok(())
                },
                |_| {},
            )
            .map_err(|error| GuardTransitionError::Store(error.into()))?;
            self.fleet_guard_gate.live().startup_mark = StartupMark::Unpublished;
        }
        publish().map_err(GuardTransitionError::Publish)?;
        self.fleet_guard_gate.live().startup_mark = StartupMark::Ready;
        self.signal_commit(true);
        Ok(())
    }

    /// Submit one readable book, in watch order. On failure, retry the same transition
    /// rather than using a newer book to complete it. `publish` must publish the committed
    /// mark or fail; it runs after the transaction, without the live admission lock.
    pub fn submit_fleet_guard_book(
        &self,
        book: &GuardBook,
        publish: impl FnOnce() -> Result<(), StoreOpError>,
    ) -> Result<BookTransition, GuardTransitionError> {
        let _operation = self.fleet_guard_gate.try_operation()?;
        let watch_epoch = {
            let live = self.fleet_guard_gate.live();
            if live.startup_mark != StartupMark::Ready || live.pending.is_some() {
                return Err(GuardTransitionError::StillPending);
            }
            live.watch_epoch
        };
        self.load_fleet_guard_baseline()
            .map_err(GuardTransitionError::Store)?;
        {
            let mut live = self.fleet_guard_gate.live();
            let mut transition = live.plan(book);
            transition.watch_epoch = watch_epoch;
            if !(transition.hold_changed
                || transition.fleet_changed
                || transition.membership_changed)
            {
                let was_open = live.startup_open;
                live.accept(transition);
                if was_open != live.startup_open {
                    self.signal_commit(true);
                }
                return Ok(BookTransition::Unchanged);
            }
            live.retire_live_question();
            live.pending = Some(transition);
        }
        // The pending transition blocks shared reads and retires replies even while the writer is busy.
        self.signal_commit(true);
        self.finish_fleet_guard_transition(publish)
    }

    /// Retry the pending writer or publication step. An already committed transition is
    /// never written again just because its file publication failed.
    pub fn retry_fleet_guard_transition(
        &self,
        publish: impl FnOnce() -> Result<(), StoreOpError>,
    ) -> Result<Option<BookTransition>, GuardTransitionError> {
        let _operation = self.fleet_guard_gate.try_operation()?;
        if self.fleet_guard_gate.live().pending.is_none() {
            return Ok(None);
        }
        self.finish_fleet_guard_transition(publish).map(Some)
    }

    /// Ordinary watch loss preserves admission under the last valid book, but no previous
    /// question can be answered. A refusal also shuts the startup gate until a good book.
    pub fn fleet_guard_watch_ended(&self, refused: bool) {
        self.end_fleet_guard_watch(refused, false);
    }

    /// An unknown watch operation is both a refusal and evidence of an older carrier.
    pub fn fleet_guard_watch_unsupported(&self) {
        self.end_fleet_guard_watch(true, true);
    }

    fn end_fleet_guard_watch(&self, refused: bool, unsupported: bool) {
        let mut live = self.fleet_guard_gate.live();
        live.watch_update_needed |= unsupported;
        live.watch_epoch += 1;
        live.retire_live_question();
        live.readable = false;
        live.named_on_watch = false;
        live.book_epoch += 1;
        if refused && live.startup_open {
            live.startup_open = false;
            drop(live);
            self.signal_commit(true);
        }
    }

    /// Reports whether Connected Devices needs an update. Shared use is gated separately.
    pub fn connected_devices_update_needed(&self) -> bool {
        let live = self.fleet_guard_gate.live();
        live.watch_update_needed || live.resync_update_needed
    }

    /// An unreadable book replaces the keys, not the last accepted fleet, membership or hold.
    pub fn fleet_guard_book_unreadable(&self) {
        let mut live = self.fleet_guard_gate.live();
        live.readable = false;
        live.book_epoch += 1;
    }

    /// Capture before rechecking the records with the keys of this book.
    pub fn fleet_guard_book_epoch(&self) -> Option<BookEpoch> {
        let live = self.fleet_guard_gate.live();
        (live.readable && live.pending.is_none()).then_some(BookEpoch(live.book_epoch))
    }

    /// Signature verification uses the book of this epoch only for the fleet it names.
    /// The caller reads the vault fleet inside the transaction that will apply the record.
    pub(crate) fn fleet_guard_book_checks_fleet(&self, book: BookEpoch, fleet: &str) -> bool {
        let live = self.fleet_guard_gate.live();
        live.readable
            && live.pending.is_none()
            && book.0 == live.book_epoch
            && live.accepted.fleet.named() == Some(fleet)
    }

    /// The generation of the active question history, unless a book transition blocks it.
    pub fn fleet_guard_question_epoch(&self) -> Option<QuestionEpoch> {
        let live = self.fleet_guard_gate.live();
        live.pending
            .is_none()
            .then_some(QuestionEpoch(live.question_epoch))
    }

    fn load_fleet_guard_baseline(&self) -> Result<(), StoreOpError> {
        if self.fleet_guard_gate.live().initial.is_some() {
            return Ok(());
        }
        let (mut initial, hold) = self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let current = current_fleet(&tx)?.unwrap_or_default();
            let caught_membership = tx
                .query_row(
                    "SELECT membership FROM fleet_paused_fleets WHERE fleet_id = ?1",
                    [&current],
                    |row| row.get(0),
                )
                .optional()?
                .flatten();
            Ok((
                Initial {
                    current,
                    caught_membership,
                },
                StandingHold::read(&tx)?,
            ))
        })?;
        let mut live = self.fleet_guard_gate.live();
        let changed = live
            .current_change
            .as_ref()
            .filter(|id| **id != initial.current);
        if let Some(changed) = changed {
            initial.current.clone_from(changed);
            initial.caught_membership = None;
        }
        live.initial = Some(initial);
        live.accepted.hold = hold;
        Ok(())
    }

    fn finish_fleet_guard_transition(
        &self,
        publish: impl FnOnce() -> Result<(), StoreOpError>,
    ) -> Result<BookTransition, GuardTransitionError> {
        let pending = self
            .fleet_guard_gate
            .live()
            .pending
            .clone()
            .expect("transition staged");
        if !pending.committed {
            self.fenced_write_defer_mark(|tx| pending.write(tx), |_| {})
                .map_err(|error| GuardTransitionError::Store(error.into()))?;
            self.fleet_guard_gate
                .live()
                .pending
                .as_mut()
                .expect("transition staged")
                .committed = true;
        }
        publish().map_err(GuardTransitionError::Publish)?;
        let mut live = self.fleet_guard_gate.live();
        let transition = live.pending.take().expect("transition staged");
        live.accept(transition);
        drop(live);
        self.signal_commit(true);
        Ok(BookTransition::Published)
    }
}

impl Pending {
    fn write(&self, tx: &Transaction<'_>) -> rusqlite::Result<()> {
        rotate_mark_and_retire_question(tx)?;
        let current = current_fleet(tx)?;
        if self.hold_changed {
            tx.execute(
                "UPDATE fleet_guard_state SET hold = ?1, hold_fleet = ?2 WHERE singleton = 1",
                params![
                    self.next.hold.as_ref().map(|hold| &hold.id),
                    self.next
                        .hold
                        .as_ref()
                        .and_then(|hold| hold.fleet.as_deref()),
                ],
            )?;
            // A hold blocks every fleet, including one adopted before the next book.
            invalidate_all(tx, PauseCause::Hold)?;
            if let Some(current) = &current {
                invalidate(tx, current, PauseCause::Hold)?;
            }
        }
        if self.fleet_changed {
            if let Some(previous) = self.previous_fleet.named() {
                invalidate(tx, previous, PauseCause::BookFleet)?;
            }
            if let Some(current) =
                current.filter(|fleet| Some(fleet.as_str()) != self.next.fleet.named())
            {
                invalidate(tx, &current, PauseCause::BookFleet)?;
            }
        }
        if let Some(fleet) = self.next.fleet.named().filter(|_| self.membership_changed) {
            invalidate(tx, fleet, PauseCause::Membership)?;
        }
        Ok(())
    }
}

pub(super) fn current_fleet(conn: &Connection) -> rusqlite::Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM settings WHERE name = ?1",
            [CURRENT_FLEET_SETTING],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .filter(|fleet| !fleet.is_empty()))
}

fn invalidate(tx: &Transaction<'_>, fleet: &str, cause: PauseCause) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO fleet_paused_fleets (fleet_id, paused, invalidation_cause) VALUES (?1, 1, ?2)
         ON CONFLICT(fleet_id) DO UPDATE SET paused = 1, invalidation_cause = CASE
           WHEN excluded.invalidation_cause IN ('book_fleet', 'membership')
             THEN COALESCE(fleet_paused_fleets.invalidation_cause, excluded.invalidation_cause)
           ELSE excluded.invalidation_cause END",
        params![fleet, cause.as_str()],
    )?;
    Ok(())
}

fn invalidate_all(tx: &Transaction<'_>, cause: PauseCause) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE fleet_paused_fleets SET paused = 1, invalidation_cause = ?1",
        [cause.as_str()],
    )?;
    Ok(())
}

struct StoredCatchUp {
    membership: Option<String>,
    paused: bool,
    cause: Option<String>,
}

impl StoredCatchUp {
    fn eligible(&self) -> bool {
        !self.paused && self.cause.is_none()
    }
}

fn stored_catch_up(tx: &Transaction<'_>, fleet: &str) -> rusqlite::Result<Option<StoredCatchUp>> {
    tx.query_row(
        "SELECT membership, paused, invalidation_cause FROM fleet_paused_fleets
         WHERE fleet_id = ?1 AND last_through IS NOT NULL AND mark_number IS NOT NULL",
        [fleet],
        |row| {
            Ok(StoredCatchUp {
                membership: row.get(0)?,
                paused: row.get(1)?,
                cause: row.get(2)?,
            })
        },
    )
    .optional()
}

pub(super) fn retire_question(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM fleet_guard_question", [])?;
    tx.execute(
        "DELETE FROM settings WHERE name = 'fleet.caught_up_kept_back'",
        [],
    )?;
    Ok(())
}

fn rotate_mark_and_retire_question(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    // Make the first number at the first persisted pause, not in the ready-made schema.
    tx.execute(
        "INSERT INTO fleet_guard_state (singleton, mark_number) VALUES (1, randomblob(32))
         ON CONFLICT(singleton) DO UPDATE SET mark_number = excluded.mark_number",
        [],
    )?;
    retire_question(tx)
}

/// Invalidate one fleet without changing its last receipt or a standing hold. The caller
/// must publish the new mark after commit, as for a pause triggered by a book.
pub fn invalidate_for_guard_pause(
    tx: &Transaction<'_>,
    fleet: &str,
    cause: PauseCause,
) -> rusqlite::Result<()> {
    invalidate(tx, fleet, cause)?;
    rotate_mark_and_retire_question(tx)
}

pub(super) fn invalidate_for_mark_mismatch(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    invalidate_all(tx, PauseCause::MarkMismatch)?;
    if let Some(fleet) = current_fleet(tx)? {
        invalidate(tx, &fleet, PauseCause::MarkMismatch)?;
    }
    rotate_mark_and_retire_question(tx)
}

pub(super) fn invalidate_for_recovery(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    invalidate_all(tx, PauseCause::Recovery)?;
    if let Some(current) = current_fleet(tx)? {
        invalidate(tx, &current, PauseCause::Recovery)?;
    }
    // Ordinary containers are deleted by recovery; a retained signed return is not.
    tx.execute(
        "UPDATE fleet_secret_off_target_removal_intents AS i SET signed_container_hash = NULL
         WHERE signed_container_hash IS NOT NULL AND NOT EXISTS (
           SELECT 1 FROM fleet_retained_signed_returns r WHERE r.fleet_id = i.fleet_id
             AND r.record_id = i.record_id AND r.record_digest = i.record_digest
             AND r.container_hash = i.signed_container_hash)",
        [],
    )?;
    rotate_mark_and_retire_question(tx)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Use {
    Current,
    FormerList,
}

impl EncryptedStore {
    /// Ask inside the transaction that reads the grant. In particular, do not sample the
    /// live gate before waiting for a connection: a book can close it while waiting.
    /// The release transaction makes its final check after provider work and records the use;
    /// a use committed before the hold acknowledgment belongs before that acknowledgment.
    pub fn shared_fleet_allowed_in(
        &self,
        tx: &Transaction<'_>,
        fleet: &str,
    ) -> rusqlite::Result<bool> {
        self.guard_allows(tx, fleet, Use::Current)
    }

    /// The non-authorizing list for a fleet being left ignores the in-process gate. A computer
    /// that moves to another account leaves the members of its fleet first, so a change of
    /// members doesn't empty the list. It can then name a permission that was removed elsewhere
    /// meanwhile, but that counts only after the person allows it again. After a hold, a recovery
    /// or a wrong mark the stored records themselves are in doubt, so nothing is offered.
    pub fn former_fleet_list_allowed_in(
        &self,
        tx: &Transaction<'_>,
        fleet: &str,
    ) -> rusqlite::Result<bool> {
        self.guard_allows(tx, fleet, Use::FormerList)
    }

    fn guard_allows(
        &self,
        tx: &Transaction<'_>,
        fleet: &str,
        usage: Use,
    ) -> rusqlite::Result<bool> {
        if fleet.is_empty() || StandingHold::read(tx)?.is_some() {
            return Ok(false);
        }
        let Some(caught) = stored_catch_up(tx, fleet)? else {
            return Ok(false);
        };
        if usage == Use::FormerList
            && [PauseCause::BookFleet, PauseCause::Membership]
                .iter()
                .any(|cause| caught.cause.as_deref() == Some(cause.as_str()))
        {
            return Ok(true);
        }
        if !caught.eligible() {
            return Ok(false);
        }
        if usage == Use::FormerList {
            return Ok(true);
        }
        if current_fleet(tx)?.as_deref() != Some(fleet) {
            return Ok(false);
        }
        let live = self.fleet_guard_gate.live();
        Ok(live.startup_mark == StartupMark::Ready
            && live.pending.is_none()
            && live.startup_open
            && live.accepted.fleet.named() == Some(fleet)
            && live.accepted.membership == caught.membership)
    }
}
