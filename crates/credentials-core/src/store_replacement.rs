//! Connected Devices' replacement ledger, pending hold and independent sign-in fence.

use super::credentials::{
    finish_invalidation_tx, mark_active_needs_reauth_tx, open_credential_read_only,
};
use super::login_moves::{check_movable, SIGN_IN_ID};
use super::*;
use std::{
    collections::{BTreeSet, VecDeque},
    path::Path,
};

pub(super) const COMMITTED_HOLD: &str = "COALESCE((SELECT state = 'replaced' \
    FROM replacement_ledger ORDER BY at_ms DESC LIMIT 1), 0)";

/// Check the CLI's start of a provider sign-in without opening the vault for writes.
/// Only a committed hold is visible here; the actual write also checks pending holds
/// and whether the resulting record is fenced.
pub fn check_provider_sign_in_start_read_only(store_path: &Path) -> Result<(), StoreOpError> {
    if !store_path.try_exists().map_err(StoreError::Io)? {
        return Ok(());
    }
    let conn = rusqlite::Connection::open_with_flags(
        store_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(store_sql_error)?;
    let tx = conn.unchecked_transaction().map_err(store_sql_error)?;
    if read_schema_version(&tx).map_err(store_sql_error)? < REPLACEMENT_SCHEMA_VERSION {
        return Ok(());
    }
    let held = tx
        .query_row(&format!("SELECT {COMMITTED_HOLD}"), [], |row| row.get(0))
        .map_err(store_sql_error)?;
    if held {
        return Err(StoreOpError::ReplacementLoginBlocked(
            ReplacementLoginBlock::Held,
        ));
    }
    Ok(())
}

/// Why this vault won't use a sign-in covered by replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplacementLoginBlock {
    Held,
    Fenced,
}

impl ReplacementLoginBlock {
    pub(super) fn from_flags(held: bool, fenced: bool) -> Option<Self> {
        if held {
            Some(Self::Held)
        } else if fenced {
            Some(Self::Fenced)
        } else {
            None
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Held => {
                "This computer was replaced. Keep it as a new computer before signing in again."
            }
            Self::Fenced => "Sign in again on this computer.",
        }
    }
}

/// Include the committed hold and identity fence in the record's own read snapshot.
/// Only an opened provider login is refused on the basis of these flags.
pub(super) fn blocked_column(schema: u32) -> String {
    if schema < REPLACEMENT_SCHEMA_VERSION {
        return "0".into();
    }
    format!(
        "({COMMITTED_HOLD} OR EXISTS(SELECT 1 FROM replacement_sign_in_fence \
         WHERE replacement_sign_in_fence.sign_in_id = {SIGN_IN_ID}))"
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplacementState {
    Replaced,
    Kept,
}

impl ReplacementState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Replaced => "replaced",
            Self::Kept => "kept",
        }
    }

    fn audit_op(self) -> AuditOp {
        match self {
            Self::Replaced => AuditOp::ComputerReplaced,
            Self::Kept => AuditOp::ComputerKept,
        }
    }

    fn from_sql(state: &str) -> rusqlite::Result<Self> {
        match state {
            "replaced" => Ok(Self::Replaced),
            "kept" => Ok(Self::Kept),
            _ => Err(rusqlite_err("invalid replacement ledger state")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplacementEvent {
    id: String,
    at_ms: i64,
    state: ReplacementState,
}

impl ReplacementEvent {
    pub fn new(id: String, at_ms: i64, state: ReplacementState) -> Option<Self> {
        (crate::federation::is_lower_hex_16_bytes(&id) && at_ms > 0).then_some(Self {
            id,
            at_ms,
            state,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplacementOutcome {
    Ignored,
    Inconsistent,
    Applied,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ReplacementDecision {
    Ignore,
    Inconsistent,
    Transition,
}

#[derive(Clone, Default)]
pub(super) struct ReplacementLedger {
    effective: Option<ReplacementEvent>,
    known_times: BTreeMap<String, i64>,
}

impl ReplacementLedger {
    pub(super) fn read(conn: &rusqlite::Connection) -> rusqlite::Result<Self> {
        let mut stmt =
            conn.prepare("SELECT id, at_ms, state FROM replacement_ledger ORDER BY at_ms DESC")?;
        let mut rows = stmt.query([])?;
        let mut ledger = Self::default();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let at_ms = row.get(1)?;
            let state = ReplacementState::from_sql(&row.get::<_, String>(2)?)?;
            ledger.known_times.insert(id.clone(), at_ms);
            if ledger.effective.is_none() {
                ledger.effective = Some(ReplacementEvent { id, at_ms, state });
            }
        }
        Ok(ledger)
    }

    pub(super) fn classify(&self, event: &ReplacementEvent) -> ReplacementDecision {
        let known_at = self.known_times.get(&event.id).copied();
        if known_at.is_some_and(|known| known != event.at_ms)
            || self.effective.as_ref().is_some_and(|effective| {
                event.at_ms < effective.at_ms
                    || (event.at_ms == effective.at_ms && event.id != effective.id)
            })
        {
            return ReplacementDecision::Inconsistent;
        }

        if known_at.is_none()
            || self.effective.as_ref().is_some_and(|effective| {
                effective.id == event.id
                    && effective.state == ReplacementState::Replaced
                    && event.state == ReplacementState::Kept
            })
        {
            return ReplacementDecision::Transition;
        }
        ReplacementDecision::Ignore
    }

    fn remember(&mut self, event: &ReplacementEvent) {
        self.known_times.insert(event.id.clone(), event.at_ms);
        self.effective = Some(event.clone());
    }
}

#[derive(Default)]
pub(super) struct ReplacementRuntime {
    // Order notice acceptance with the transactions that admit or remove a login.
    pub(super) write_order: Mutex<()>,
    drain: Mutex<()>,
    pending: AtomicBool,
    queue: Mutex<NoticeQueue>,
    #[cfg(test)]
    before_notification: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    capture_fault: AtomicBool,
}

#[derive(Default)]
struct NoticeQueue {
    committed: Option<ReplacementLedger>,
    entries: VecDeque<PendingNotice>,
}

struct PendingNotice {
    event: ReplacementEvent,
    captured: Option<BTreeSet<CapturedIdentity>>,
    warned: bool,
}

type CapturedIdentity = (String, Option<[u8; 32]>);

impl EncryptedStore {
    /// Refuse a known provider sign-in before it contacts the provider. The store
    /// still checks the final record at the write, when it can recognize an old sign-in.
    pub fn check_provider_sign_in_start(&self) -> Result<(), StoreOpError> {
        let _order = self.replacement.write_order.lock().unwrap();
        self.store.with_read(|tx| {
            Ok(match self.replacement_login_block_tx(tx, None, None)? {
                Some(block) => Err(StoreOpError::ReplacementLoginBlocked(block)),
                None => Ok(()),
            })
        })?
    }

    pub(super) fn replacement_pending(&self) -> bool {
        self.replacement.pending.load(Ordering::Acquire)
    }

    fn read_replacement_ledger_tx(
        &self,
        tx: &rusqlite::Connection,
    ) -> rusqlite::Result<ReplacementLedger> {
        let durable = ReplacementLedger::read(tx)?;
        let mut queue = self.replacement.queue.lock().unwrap();
        if queue.committed.is_none()
            && queue
                .entries
                .iter()
                .any(|entry| durable.classify(&entry.event) == ReplacementDecision::Transition)
        {
            // Until the first transition, earlier notices cannot change the ledger.
            // Only the watch drains the queue and captures sign-ins for that transition.
            self.replacement.pending.store(true, Ordering::Release);
        }
        if queue.committed.as_ref().is_none_or(|cached| {
            durable
                .effective
                .as_ref()
                .is_some_and(|event| cached.classify(event) == ReplacementDecision::Transition)
        }) {
            queue.committed = Some(durable.clone());
        }
        Ok(durable)
    }

    fn seed_replacement_ledger_tx(&self, tx: &rusqlite::Connection) -> rusqlite::Result<()> {
        let needs_seed = self.replacement.queue.lock().unwrap().committed.is_none();
        if needs_seed {
            self.read_replacement_ledger_tx(tx)?;
        }
        Ok(())
    }

    /// Check a movable provider login (or an unreadable prior row) in the transaction
    /// that would admit it. A classified notice can block even if SQLite fails.
    /// The caller holds the notice ordering gate for the transaction, including
    /// read-only admissions where the store supplies a connection to a snapshot.
    pub(super) fn replacement_blocks_tx(
        &self,
        tx: &rusqlite::Connection,
        sign_in_id: Option<&str>,
        fingerprint: Option<&[u8; 32]>,
    ) -> rusqlite::Result<bool> {
        self.replacement_login_block_tx(tx, sign_in_id, fingerprint)
            .map(|block| block.is_some())
    }

    pub(super) fn replacement_login_block_tx(
        &self,
        tx: &rusqlite::Connection,
        sign_in_id: Option<&str>,
        fingerprint: Option<&[u8; 32]>,
    ) -> rusqlite::Result<Option<ReplacementLoginBlock>> {
        self.seed_replacement_ledger_tx(tx)?;
        if self.replacement_pending() {
            return Ok(Some(ReplacementLoginBlock::Held));
        }
        Self::read_replacement_login_block(tx, sign_in_id, fingerprint)
    }

    pub(super) fn committed_replacement_blocks_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        sign_in_id: Option<&str>,
        fingerprint: Option<&[u8; 32]>,
    ) -> rusqlite::Result<bool> {
        self.seed_replacement_ledger_tx(tx)?;
        Self::read_replacement_blocks_tx(tx, sign_in_id, fingerprint)
    }

    fn read_replacement_blocks_tx(
        tx: &rusqlite::Connection,
        sign_in_id: Option<&str>,
        fingerprint: Option<&[u8; 32]>,
    ) -> rusqlite::Result<bool> {
        Self::read_replacement_login_block(tx, sign_in_id, fingerprint).map(|block| block.is_some())
    }

    pub(super) fn read_replacement_login_block(
        tx: &rusqlite::Connection,
        sign_in_id: Option<&str>,
        fingerprint: Option<&[u8; 32]>,
    ) -> rusqlite::Result<Option<ReplacementLoginBlock>> {
        // The in-memory history classifies notices. Only the current database
        // transaction can establish that neither fence blocks a write.
        tx.prepare_cached(&format!(
            "SELECT {COMMITTED_HOLD}, \
                    EXISTS(SELECT 1 FROM replacement_sign_in_fence WHERE sign_in_id = ?1), \
                    EXISTS(SELECT 1 FROM replacement_token_fence WHERE fingerprint = ?2)"
        ))?
        .query_row(
            rusqlite::params![sign_in_id, fingerprint.map(|fp| fp.as_slice())],
            |row| {
                let held: bool = row.get(0)?;
                let identity_fenced: bool = row.get(1)?;
                let token_fenced: bool = row.get(2)?;
                Ok(ReplacementLoginBlock::from_flags(
                    held,
                    identity_fenced || token_fenced,
                ))
            },
        )
    }

    pub(super) fn require_replacement_capture(
        &self,
        tx: &rusqlite::Transaction<'_>,
    ) -> rusqlite::Result<()> {
        let unclassified = {
            let queue = self.replacement.queue.lock().unwrap();
            queue.committed.is_none() && !queue.entries.is_empty()
        };
        if unclassified {
            // Removing a login could erase the only copy of a sign-in a notice must fence.
            self.seed_replacement_ledger_tx(tx)?;
        }
        if self.replacement_pending()
            && self
                .replacement
                .queue
                .lock()
                .unwrap()
                .entries
                .front()
                .is_none_or(|entry| entry.captured.is_none())
        {
            return Err(rusqlite_err("replacement sign-in capture is not ready"));
        }
        Ok(())
    }

    /// Recover token matches from rows that could not be opened when Connected Devices
    /// fenced their sign-in identities.
    /// A caller must do this inside its write transaction so a refusal rolls the
    /// recovered matches back as well. A deletion need only capture the row it loses.
    pub(super) fn backfill_replacement_fingerprints_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        disappearing_id: Option<&str>,
    ) -> rusqlite::Result<()> {
        if read_schema_version(tx)? < REPLACEMENT_SCHEMA_VERSION {
            return Ok(());
        }
        if let Some(id) = disappearing_id {
            self.require_replacement_capture(tx)?;
            if self.replacement_pending() {
                let mut queue = self.replacement.queue.lock().unwrap();
                let captured = queue
                    .entries
                    .front_mut()
                    .and_then(|entry| entry.captured.as_mut())
                    .ok_or_else(|| rusqlite_err("replacement sign-in capture is not ready"))?;
                // A previously unreadable row may have opened since capture. Save what
                // we can recover before its envelope can disappear from the store.
                captured.extend(
                    self.capture_replacement_rows(tx, Some(id))?
                        .iter()
                        .map(CapturedLogin::identity),
                );
            }
        }
        for (sign_in_id, fingerprint) in self.recovered_login_fingerprints(tx, disappearing_id)? {
            tx.execute(
                "INSERT INTO replacement_token_fence (sign_in_id, fingerprint) VALUES (?1, ?2) \
                 ON CONFLICT(sign_in_id, fingerprint) DO NOTHING",
                rusqlite::params![sign_in_id, fingerprint.as_slice()],
            )?;
        }
        Ok(())
    }

    /// A restore preview must respect a recovered match without writing it to the ledger.
    pub(super) fn recovered_login_fingerprints(
        &self,
        tx: &rusqlite::Transaction<'_>,
        disappearing_id: Option<&str>,
    ) -> rusqlite::Result<Vec<(String, [u8; 32])>> {
        let mut stmt = tx.prepare(&format!(
            "SELECT credential_id, record_version, {SIGN_IN_ID}, envelope FROM credentials \
             WHERE (?1 IS NULL OR credential_id = ?1) AND EXISTS (\
                 SELECT 1 FROM replacement_sign_in_fence AS f WHERE f.sign_in_id = {SIGN_IN_ID} \
                 AND NOT EXISTS (SELECT 1 FROM replacement_token_fence AS t WHERE t.sign_in_id = f.sign_in_id))"
        ))?;
        let mut rows = stmt.query([disappearing_id])?;
        let mut recovered = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let version = row.get(1)?;
            let envelope: Vec<u8> = row.get(3)?;
            if let Some(fp) = open_credential_read_only(&self.key, &id, version, &envelope)
                .ok()
                .and_then(|bytes| VaultRecord::decode(&bytes).ok())
                .and_then(|record| login_fingerprint(&self.audit_key, &record))
            {
                recovered.push((row.get::<_, String>(2)?, fp));
            }
        }
        Ok(recovered)
    }

    pub(super) fn replacement_sign_in_id(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
    ) -> rusqlite::Result<Option<String>> {
        if read_schema_version(tx)? < REPLACEMENT_SCHEMA_VERSION {
            return Ok(None);
        }
        tx.query_row(
            &format!("SELECT {SIGN_IN_ID} FROM credentials WHERE credential_id = ?1"),
            [credential_id],
            |row| row.get(0),
        )
        .optional()
    }

    /// Renewal and moves already use an ordinary reauthentication error without a message.
    pub(super) fn check_replacement_login_write_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        record: &VaultRecord,
        sign_in_id: Option<&str>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        Ok(
            match self.replacement_login_write_block_tx(tx, record, sign_in_id)? {
                Some(_) => Err(StoreOpError::NeedsReauth),
                None => Ok(()),
            },
        )
    }

    /// Credential writes report the exact reason decided in the write transaction.
    pub(super) fn check_replacement_credential_write_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        record: &VaultRecord,
        sign_in_id: Option<&str>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        Ok(
            match self.replacement_login_write_block_tx(tx, record, sign_in_id)? {
                Some(block) => Err(StoreOpError::ReplacementLoginBlocked(block)),
                None => Ok(()),
            },
        )
    }

    fn replacement_login_write_block_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        record: &VaultRecord,
        sign_in_id: Option<&str>,
    ) -> rusqlite::Result<Option<ReplacementLoginBlock>> {
        let Some(fingerprint) = login_fingerprint(&self.audit_key, record) else {
            return Ok(None);
        };
        if read_schema_version(tx)? < REPLACEMENT_SCHEMA_VERSION {
            return Ok(None);
        }
        self.seed_replacement_ledger_tx(tx)?;
        if self.replacement_pending() {
            return Ok(Some(ReplacementLoginBlock::Held));
        }
        self.backfill_replacement_fingerprints_tx(tx, None)?;
        Self::read_replacement_login_block(tx, sign_in_id, Some(&fingerprint))
    }

    pub(super) fn check_replacement_token_inheritance_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        previous: &VaultRecord,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let id = self.replacement_sign_in_id(tx, credential_id)?;
        self.check_replacement_credential_write_tx(tx, previous, id.as_deref())
    }

    /// Accept a notice from the Connected Devices watch and drain pending transitions.
    /// An empty notice says nothing about whether an earlier transition still applies.
    pub fn apply_replacement(
        &self,
        event: Option<&ReplacementEvent>,
    ) -> Result<ReplacementOutcome, StoreOpError> {
        let Some(event) = event else {
            return Ok(ReplacementOutcome::Ignored);
        };
        if let Some(outcome) = self.enqueue_replacement(event)? {
            return Ok(outcome);
        }
        self.retry_replacement()
    }

    /// Accept a notice during the watch's retry backoff without attempting another write.
    pub fn queue_replacement(&self, event: &ReplacementEvent) -> Result<(), StoreOpError> {
        self.enqueue_replacement(event).map(|_| ())
    }

    fn enqueue_replacement(
        &self,
        event: &ReplacementEvent,
    ) -> Result<Option<ReplacementOutcome>, StoreOpError> {
        let _order = self.replacement.write_order.lock().unwrap();
        self.check_replacement_lease()?;
        let mut queue = self.replacement.queue.lock().unwrap();
        if !self.replacement_pending() {
            if let Some(decision) = queue
                .committed
                .as_ref()
                .map(|ledger| ledger.classify(event))
            {
                if let Some(outcome) = unchanged_notice(decision) {
                    return Ok(Some(outcome));
                }
                self.replacement.pending.store(true, Ordering::Release);
            }
        }
        // An identical notice cannot change the ledger twice. Older notices are
        // ignored, and only `replaced` to `kept` can change the state of one ID.
        if queue.entries.iter().any(|entry| entry.event == *event) {
            return Ok(Some(ReplacementOutcome::Ignored));
        }
        queue.entries.push_back(PendingNotice {
            event: event.clone(),
            captured: None,
            warned: false,
        });
        Ok(None)
    }

    /// Drain accepted notices in arrival order, returning the last settled outcome
    /// (or `Ignored` if empty). On error the front and its capture remain queued.
    /// The watch retries without submitting another notice, except after `Fenced`.
    pub fn retry_replacement(&self) -> Result<ReplacementOutcome, StoreOpError> {
        let _drain = self.replacement.drain.lock().unwrap();
        let mut outcome = ReplacementOutcome::Ignored;
        loop {
            let event = {
                let _order = self.replacement.write_order.lock().unwrap();
                self.check_replacement_lease()?;
                let mut queue = self.replacement.queue.lock().unwrap();
                let Some(entry) = queue.entries.front() else {
                    return Ok(outcome);
                };
                if let Some(ledger) = &queue.committed {
                    if let Some(settled) = unchanged_notice(ledger.classify(&entry.event)) {
                        outcome = settled;
                        self.finish_replacement_front(&mut queue);
                        continue;
                    }
                    self.replacement.pending.store(true, Ordering::Release);
                }
                entry.event.clone()
            };
            let result = self.fenced_write_after_commit(
                |tx| self.try_replacement_tx(tx, &event),
                |(outcome, parked)| {
                    if *outcome == ReplacementOutcome::Applied {
                        let mut queue = self.replacement.queue.lock().unwrap();
                        let ledger = queue
                            .committed
                            .as_mut()
                            .expect("the transition read the ledger");
                        if ledger.classify(&event) == ReplacementDecision::Transition {
                            ledger.remember(&event);
                        }
                    }
                    for id in parked {
                        self.prune_token_key_runtime(id);
                    }
                    #[cfg(test)]
                    if *outcome == ReplacementOutcome::Applied {
                        let hook = self.replacement.before_notification.lock().unwrap().take();
                        if let Some(hook) = hook {
                            hook();
                        }
                    }
                },
            );
            outcome = match result {
                Ok((outcome, _)) => outcome,
                Err(error @ StoreError::Fenced { .. }) => return Err(error.into()),
                Err(error) => {
                    let mut queue = self.replacement.queue.lock().unwrap();
                    let entry = queue
                        .entries
                        .front_mut()
                        .expect("only the drain removes notices");
                    if !entry.warned {
                        entry.warned = true;
                        tracing::warn!(target: "claustrum.replacement", "Could not save the computer replacement; will retry");
                    }
                    return Err(error.into());
                }
            };

            // Keep the hold across the write notification and between queued notices.
            let _order = self.replacement.write_order.lock().unwrap();
            self.check_replacement_lease()?;
            let mut queue = self.replacement.queue.lock().unwrap();
            self.finish_replacement_front(&mut queue);
        }
    }

    fn finish_replacement_front(&self, queue: &mut NoticeQueue) {
        queue.entries.pop_front();
        if queue.entries.is_empty() {
            self.replacement.pending.store(false, Ordering::Release);
        }
    }

    fn check_replacement_lease(&self) -> Result<(), StoreOpError> {
        let db_epoch = self.fenced_out_epoch.load(Ordering::Relaxed);
        if db_epoch == 0 {
            return Ok(());
        }
        Err(StoreOpError::Fenced {
            holder_epoch: self.store.epoch(),
            db_epoch,
        })
    }

    fn try_replacement_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        event: &ReplacementEvent,
    ) -> rusqlite::Result<(ReplacementOutcome, Vec<String>)> {
        let cached = self
            .replacement
            .queue
            .lock()
            .unwrap()
            .committed
            .as_ref()
            .map(|ledger| ledger.classify(event));
        if let Some(outcome) = cached.and_then(unchanged_notice) {
            return Ok((outcome, Vec::new()));
        }
        // A classified transition can still capture without the ledger.
        let durable = if cached.is_none() {
            Ok(self.read_replacement_ledger_tx(tx)?)
        } else {
            self.read_replacement_ledger_tx(tx)
        };
        if let Ok(ledger) = &durable {
            if let Some(outcome) = unchanged_notice(ledger.classify(event)) {
                return Ok((outcome, Vec::new()));
            }
        }
        self.replacement.pending.store(true, Ordering::Release);
        let live = self.capture_replacement_rows(tx, None)?;
        {
            let mut queue = self.replacement.queue.lock().unwrap();
            let captured = queue
                .entries
                .front_mut()
                .expect("the front is being retried")
                .captured
                .get_or_insert_with(BTreeSet::new);
            captured.extend(live.iter().map(CapturedLogin::identity));
        }
        durable?;
        let parked = self.apply_replacement_tx(tx, event, live)?;
        Ok((ReplacementOutcome::Applied, parked))
    }

    fn apply_replacement_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        event: &ReplacementEvent,
        live: Vec<CapturedLogin>,
    ) -> rusqlite::Result<Vec<String>> {
        tx.execute(
            "INSERT INTO replacement_ledger (id, at_ms, original_state, state) VALUES (?1, ?2, ?3, ?3) \
             ON CONFLICT(id) DO UPDATE SET state = excluded.state",
            rusqlite::params![event.id, event.at_ms, event.state.as_str()],
        )?;
        // The fixed-width id and the state are the only inputs, not the name of the other computer.
        let payload = format!("{}{}", event.id, event.state.as_str());
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: event.state.audit_op(),
                credential_id: None,
                payload_hash: Some(hex32(&audit::payload_fingerprint(
                    &self.audit_key,
                    payload.as_bytes(),
                ))),
                actor: AuditCtx::vault(event.state.audit_op()).actor.to_string(),
                alarm: None,
            },
        )?;
        {
            let queue = self.replacement.queue.lock().unwrap();
            let captured = queue
                .entries
                .front()
                .and_then(|entry| entry.captured.as_ref())
                .expect("a transition has captured the sign-ins");
            for (id, fingerprint) in captured {
                write_replacement_fence(tx, id, fingerprint.as_ref())?;
            }
        }
        self.park_logins_tx(tx, live)
    }

    fn park_logins_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        live: Vec<CapturedLogin>,
    ) -> rusqlite::Result<Vec<String>> {
        let mut parked = Vec::new();
        let now = now_ms();
        for row in live {
            if row.fingerprint.is_some()
                && mark_active_needs_reauth_tx(tx, &row.id, row.version, now)?
            {
                finish_invalidation_tx(
                    tx,
                    &row.id,
                    &self.audit_key,
                    AuditCtx::vault(AuditOp::Invalidate),
                )?;
                parked.push(row.id);
            }
        }
        Ok(parked)
    }

    fn capture_replacement_rows(
        &self,
        tx: &rusqlite::Transaction<'_>,
        id: Option<&str>,
    ) -> rusqlite::Result<Vec<CapturedLogin>> {
        #[cfg(test)]
        if self.replacement.capture_fault.load(Ordering::Relaxed) {
            return Err(rusqlite_err("fixture replacement capture failure"));
        }
        let mut stmt = tx.prepare(&format!(
            "SELECT credential_id, record_version, {SIGN_IN_ID}, envelope FROM credentials \
             WHERE (?1 IS NULL OR credential_id = ?1) ORDER BY credential_id"
        ))?;
        let mut rows = stmt.query([id])?;
        let mut captured = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let version = row.get(1)?;
            let envelope: Vec<u8> = row.get(3)?;
            // An unreadable row may be a login. Fence its identity without quarantining
            // or parking it; the ordinary open path still owns quarantine.
            let record = open_credential_read_only(&self.key, &id, version, &envelope)
                .ok()
                .and_then(|bytes| VaultRecord::decode(&bytes).ok());
            let fingerprint = match record {
                None => None,
                Some(record) => {
                    let Some(fp) = login_fingerprint(&self.audit_key, &record) else {
                        continue;
                    };
                    Some(fp)
                }
            };
            captured.push(CapturedLogin {
                id,
                version,
                sign_in_id: row.get(2)?,
                fingerprint,
            });
        }
        Ok(captured)
    }
}

fn unchanged_notice(decision: ReplacementDecision) -> Option<ReplacementOutcome> {
    match decision {
        ReplacementDecision::Ignore => Some(ReplacementOutcome::Ignored),
        ReplacementDecision::Inconsistent => {
            tracing::warn!(target: "claustrum.replacement", "Ignored an out-of-order computer replacement notice");
            Some(ReplacementOutcome::Inconsistent)
        }
        ReplacementDecision::Transition => None,
    }
}

fn write_replacement_fence(
    tx: &rusqlite::Transaction<'_>,
    sign_in_id: &str,
    fingerprint: Option<&[u8; 32]>,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO replacement_sign_in_fence (sign_in_id) VALUES (?1) \
         ON CONFLICT(sign_in_id) DO NOTHING",
        [sign_in_id],
    )?;
    if let Some(fingerprint) = fingerprint {
        tx.execute(
            "INSERT INTO replacement_token_fence (sign_in_id, fingerprint) VALUES (?1, ?2) \
             ON CONFLICT(sign_in_id, fingerprint) DO NOTHING",
            rusqlite::params![sign_in_id, fingerprint.as_slice()],
        )?;
    }
    Ok(())
}

// Hold only the identity and the keyed fingerprint after opening each row.
struct CapturedLogin {
    id: String,
    version: i64,
    sign_in_id: String,
    fingerprint: Option<[u8; 32]>,
}

impl CapturedLogin {
    fn identity(&self) -> CapturedIdentity {
        (self.sign_in_id.clone(), self.fingerprint)
    }
}

pub(super) fn login_fingerprint(audit_key: &[u8; 32], record: &VaultRecord) -> Option<[u8; 32]> {
    check_movable(record).ok()?;
    let tokens = record.oauth.as_ref()?;
    let refresh_token = tokens.refresh_token.expose();
    let token = if refresh_token.is_empty() {
        tokens.access_token.expose()
    } else {
        refresh_token
    };
    // A login without a refresh token uses the same access token as the exported audit
    // payload hash. Separate the fingerprint input so the two cannot be compared.
    let mut labeled =
        Zeroizing::new(b"cortexkit-credentials/replacement-token-fence/v1\0".to_vec());
    labeled.extend_from_slice(token.as_bytes());
    Some(audit::payload_fingerprint(audit_key, &labeled))
}

#[cfg(test)]
#[path = "store_replacement_tests.rs"]
mod tests;
