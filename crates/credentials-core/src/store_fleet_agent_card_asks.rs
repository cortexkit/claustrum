//! When each open agent card was last asked for. A program that waits for an answer repeats
//! its call every few seconds. When the calls stop, the daemon tells Approvals that nobody
//! waits for the card any more, and Approvals tells the chat about a later answer.
//!
//! This is kept in memory only. After a start every open card counts as just asked for, so
//! Approvals may hear about the same card a second time, which changes nothing there.
//!
//! The same times decide which open card gives way when there are too many of them.

use super::{has_hour, observe_record, store_error, AnswerSource, EncryptedStore, OpenCard};
use crate::agent_secret::{SecretError, MAX_SECRET_PENDING_PER_SCOPE, MAX_SECRET_PENDING_TOTAL};
use rusqlite::params;
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::time::Instant;

/// THRESHOLD: how long after its last call an open card still counts as waited for.
pub const CARD_WAIT_LIMIT: Duration = Duration::from_secs(30);

/// THRESHOLD: how long the vault must have been running, since its start or since the computer
/// woke up, before an open card can give way. Until then the programs that wait may not have
/// had the time to ask again.
const RUNNING_MIN_BEFORE_GIVING_WAY: Duration = Duration::from_secs(120);
/// THRESHOLD: a longer time between two looks at the open cards means that the vault stood
/// still, for example because the computer slept. While a card is open, a pass looks at them
/// about every ten seconds.
const LOOK_GAP_LIMIT: Duration = Duration::from_secs(60);

/// When the open agent cards were last asked for.
#[derive(Default)]
pub(in crate::store) struct CardAsks(Mutex<Asks>);

struct Asks {
    /// The open cards by request id.
    cards: HashMap<String, Ask>,
    /// Since when the vault has been running without standing still.
    running_since: Instant,
    /// The last look at the cards, on both clocks. A sleeping computer stops the first one on
    /// some systems, and the second one can be set.
    looked: (Instant, i64),
}

impl Default for Asks {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            cards: HashMap::new(),
            running_since: now,
            looked: (now, 0),
        }
    }
}

impl Asks {
    /// Note that the vault is running at `now_ms`, and whether it stood still before. Without an
    /// open card nothing had to happen since the last look, so a pause says nothing.
    fn look(&mut self, now_ms: i64) {
        let now = Instant::now();
        self.running_since = self.running_since_after_look(now, now_ms);
        self.looked = (now, now_ms);
    }

    fn running_since_after_look(&self, now: Instant, now_ms: i64) -> Instant {
        let (last, last_ms) = self.looked;
        let on_wall_clock =
            Duration::from_millis(u64::try_from(now_ms.saturating_sub(last_ms)).unwrap_or(0));
        if !self.cards.is_empty() && now.duration_since(last).max(on_wall_clock) > LOOK_GAP_LIMIT {
            now
        } else {
            self.running_since
        }
    }
}

/// One open card, as far as the limits on open cards are concerned.
pub(in crate::store) struct CountedCard {
    pub request_id: String,
    /// Whether the scope that wants to file a new card asked for this one.
    pub same_scope: bool,
    /// An answer is still being checked, or a pause prevents this call from closing the card.
    pub protected: bool,
}

struct Ask {
    last: Instant,
    /// Approvals has been told that no call waits, or refused to hear it for good. A later
    /// call for the same card does not undo this. Only a new card for the request does.
    detached: bool,
}

impl Ask {
    fn now() -> Self {
        Self {
            last: Instant::now(),
            detached: false,
        }
    }

    fn deadline(&self) -> Option<Instant> {
        (!self.detached).then(|| self.last + CARD_WAIT_LIMIT)
    }

    fn unasked(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|deadline| deadline <= now)
    }
}

impl CardAsks {
    fn lock(&self) -> MutexGuard<'_, Asks> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether one more card may be filed at `now_ms` beside `open`, which is in the order of
    /// filing. At a limit, the oldest one that no call has asked for during [`CARD_WAIT_LIMIT`]
    /// gives way: the caller ends the one that is returned. If every one may still be waited
    /// for, the new one is refused.
    /// A check before reading the card mode uses the same limits without changing the last look.
    pub fn room(
        &self,
        open: &[CountedCard],
        now_ms: i64,
        probe: bool,
    ) -> Result<Option<String>, SecretError> {
        let mut asks = self.lock();
        let now = Instant::now();
        let running_since = asks.running_since_after_look(now, now_ms);
        if !probe {
            asks.running_since = running_since;
            asks.looked = (now, now_ms);
        }
        let in_scope = open.iter().filter(|card| card.same_scope).count();
        let scope_full = in_scope >= MAX_SECRET_PENDING_PER_SCOPE;
        if !scope_full && open.len() < MAX_SECRET_PENDING_TOTAL {
            return Ok(None);
        }
        if now < running_since + RUNNING_MIN_BEFORE_GIVING_WAY {
            return Err(SecretError::PendingLimit);
        }
        open.iter()
            .filter(|card| (card.same_scope || !scope_full) && !card.protected)
            .find(|card| {
                asks.cards
                    .get(&card.request_id)
                    .is_none_or(|ask| now >= ask.last + CARD_WAIT_LIMIT)
            })
            .map(|card| Some(card.request_id.clone()))
            .ok_or(SecretError::PendingLimit)
    }
}

/// An open card at Approvals that no call waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnaskedAgentCard {
    pub request_id: String,
    pub card_id: String,
    grant_hour: bool,
}

impl EncryptedStore {
    /// Note that a call found or filed this card at `now_ms`.
    pub(in crate::store) fn note_agent_card_ask(&self, card: Option<&OpenCard>, now_ms: i64) {
        if let Some(card) = card {
            let mut asks = self.agent_card_asks.lock();
            asks.look(now_ms);
            asks.cards
                .entry(card.request_id.clone())
                .or_insert_with(Ask::now)
                .last = Instant::now();
        }
    }

    /// The filed, unanswered cards that no call has asked for during [`CARD_WAIT_LIMIT`] and
    /// that Approvals has not been told about. Cards that this process has not seen before
    /// start their time now, and cards that are no longer open are forgotten.
    pub fn unasked_agent_cards(&self, now: i64) -> Result<Vec<UnaskedAgentCard>, SecretError> {
        let open: HashMap<String, (Option<String>, bool)> = self
            .store
            .with_conn(|conn| {
                let mut rows = conn.prepare(concat!(
                    "SELECT request_id, card_id, ",
                    has_hour!("c"),
                    " FROM secret_agent_cards c
                      WHERE active = 1 AND settled_card_id IS NULL AND answer_until_ms IS NULL
                        AND expires_at_ms > ?1"
                ))?;
                let open = rows
                    .query_map([now], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
                    .collect();
                open
            })
            .map_err(store_error)?;
        let mut asks = self.agent_card_asks.lock();
        asks.look(now);
        asks.cards.retain(|id, _| open.contains_key(id));
        let now = Instant::now();
        let mut unasked = Vec::new();
        for (request_id, (card_id, grant_hour)) in open {
            let ask = asks
                .cards
                .entry(request_id.clone())
                .or_insert_with(Ask::now);
            if let Some(card_id) = card_id.filter(|_| ask.unasked(now)) {
                unasked.push(UnaskedAgentCard {
                    request_id,
                    card_id,
                    grant_hour,
                });
            }
        }
        unasked.sort_by(|a, b| a.request_id.cmp(&b.request_id));
        Ok(unasked)
    }

    /// Whether the card is still one of [`Self::unasked_agent_cards`], as far as calls go.
    pub fn agent_card_is_unasked(&self, request_id: &str) -> bool {
        self.agent_card_asks
            .lock()
            .cards
            .get(request_id)
            .is_some_and(|ask| ask.unasked(Instant::now()))
    }

    /// Recheck a card selected for detach after any intervening catalog or filing I/O.
    pub fn agent_card_may_detach(
        &self,
        card: &UnaskedAgentCard,
        now: i64,
    ) -> Result<bool, SecretError> {
        if card.grant_hour {
            let open: bool = self.store.with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM secret_agent_cards WHERE request_id=?1 AND card_id=?2
                       AND active=1 AND settled_card_id IS NULL AND answer_until_ms IS NULL
                       AND expires_at_ms>?3)",
                    params![card.request_id, card.card_id, now],
                    |r| r.get(0),
                )
            }).map_err(store_error)?;
            if !open {
                return Ok(false);
            }
        }
        Ok(self.agent_card_is_unasked(&card.request_id))
    }

    /// Never offer this card for detaching again.
    pub fn agent_card_detached(&self, request_id: &str) {
        if let Some(ask) = self.agent_card_asks.lock().cards.get_mut(request_id) {
            ask.detached = true;
        }
    }

    /// Approvals has lost the card, and the next one hasn't heard yet that no call waits.
    pub(in crate::store) fn agent_card_unsent(&self, request_id: &str) {
        if let Some(ask) = self.agent_card_asks.lock().cards.get_mut(request_id) {
            ask.detached = false;
        }
    }

    /// When the next card stops being waited for, if that is later than `after`. A card whose
    /// time has already come is left out: it is tried again with the ordinary passes.
    pub fn next_unasked_agent_card(&self, after: Instant) -> Option<Instant> {
        self.agent_card_asks
            .lock()
            .cards
            .values()
            .filter_map(Ask::deadline)
            .filter(|deadline| *deadline > after)
            .min()
    }

    /// Apply the record Approvals returned to a detach. A permanent answer on a card with
    /// `grant.hour` that is missing its press time has to wait for the feed.
    pub fn apply_agent_card_record(&self, record: &Value, now: i64) -> Result<(), SecretError> {
        self.fenced_write(|tx| observe_record(tx, record, now, AnswerSource::Detach))
            .map_err(store_error)
    }
}
