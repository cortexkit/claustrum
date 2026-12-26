//! When each open agent card was last asked for. A program that waits for an answer repeats
//! its call every few seconds. When the calls stop, the daemon tells Approvals that nobody
//! waits for the card any more, and Approvals tells the chat about a later answer.
//!
//! This is kept in memory only. After a start every open card counts as just asked for, so
//! Approvals may hear about the same card a second time, which changes nothing there.

use super::{observe_feed_record, store_error, EncryptedStore, OpenCard};
use crate::agent_secret::SecretError;
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::time::Instant;

/// THRESHOLD: how long after its last call an open card still counts as waited for.
pub const CARD_WAIT_LIMIT: Duration = Duration::from_secs(30);

/// The open agent cards by request id.
#[derive(Default)]
pub(in crate::store) struct CardAsks(Mutex<HashMap<String, Ask>>);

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
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Ask>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// An open card at Approvals that no call waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnaskedAgentCard {
    pub request_id: String,
    pub card_id: String,
}

impl EncryptedStore {
    /// Note that a call found or filed this card.
    pub(in crate::store) fn note_agent_card_ask(&self, card: Option<&OpenCard>) {
        if let Some(card) = card {
            self.agent_card_asks
                .lock()
                .entry(card.request_id.clone())
                .or_insert_with(Ask::now)
                .last = Instant::now();
        }
    }

    /// The filed, unanswered cards that no call has asked for during [`CARD_WAIT_LIMIT`] and
    /// that Approvals has not been told about. Cards that this process has not seen before
    /// start their time now, and cards that are no longer open are forgotten.
    pub fn unasked_agent_cards(&self, now: i64) -> Result<Vec<UnaskedAgentCard>, SecretError> {
        let open: HashMap<String, Option<String>> = self
            .store
            .with_conn(|conn| {
                let mut rows = conn.prepare(
                    "SELECT request_id, card_id FROM secret_agent_cards
                      WHERE active = 1 AND settled_card_id IS NULL AND expires_at_ms > ?1",
                )?;
                let open = rows
                    .query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect();
                open
            })
            .map_err(store_error)?;
        let mut asks = self.agent_card_asks.lock();
        asks.retain(|id, _| open.contains_key(id));
        let now = Instant::now();
        let mut unasked = Vec::new();
        for (request_id, card_id) in open {
            let ask = asks.entry(request_id.clone()).or_insert_with(Ask::now);
            if let Some(card_id) = card_id.filter(|_| ask.unasked(now)) {
                unasked.push(UnaskedAgentCard {
                    request_id,
                    card_id,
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
            .get(request_id)
            .is_some_and(|ask| ask.unasked(Instant::now()))
    }

    /// Never offer this card for detaching again.
    pub fn agent_card_detached(&self, request_id: &str) {
        if let Some(ask) = self.agent_card_asks.lock().get_mut(request_id) {
            ask.detached = true;
        }
    }

    /// Approvals has lost the card, and the next one hasn't heard yet that no call waits.
    pub(in crate::store) fn agent_card_unsent(&self, request_id: &str) {
        if let Some(ask) = self.agent_card_asks.lock().get_mut(request_id) {
            ask.detached = false;
        }
    }

    /// When the next card stops being waited for, if that is later than `after`. A card whose
    /// time has already come is left out: it is tried again with the ordinary passes.
    pub fn next_unasked_agent_card(&self, after: Instant) -> Option<Instant> {
        self.agent_card_asks
            .lock()
            .values()
            .filter_map(Ask::deadline)
            .filter(|deadline| *deadline > after)
            .min()
    }

    /// Apply the record of one agent card that Approvals returned outside the answer feed.
    /// The feed brings the same record too, and whichever comes second changes nothing.
    pub fn apply_agent_card_record(&self, record: &Value, now: i64) -> Result<(), SecretError> {
        self.fenced_write(|tx| observe_feed_record(tx, record, now))
            .map_err(store_error)
    }
}
