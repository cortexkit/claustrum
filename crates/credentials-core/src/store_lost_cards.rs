//! Cards that Approvals no longer knows.
//!
//! The vault keeps the id of every card it files and learns the card's end from the answer
//! feed. If Approvals goes back to an earlier copy of its store, the cards filed after that
//! copy are gone there, and no answer will ever come for them. The daemon asks Approvals
//! about the open cards after each new connection and brings the result here.
//!
//! Every write names the exact card that Approvals was asked about, and changes nothing if
//! the request has ended or has another card by then.

use rusqlite::{params, Transaction};

use super::{
    access_card, bot_grant_proposals,
    fleet_records::{computer_was_removed, join, secret_switch},
    store_agent_secrets::fleet_agent_cards,
    EncryptedStore, StoreOpError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FiledCardKind {
    /// The use of a saved key, login or SSH key.
    Secret,
    /// A plugin to connect, or access for one.
    Access,
    /// Permissions from before this computer joined a fleet.
    Join,
    /// Repositories or new action groups for bots.
    Bot,
    /// The secret permissions from before the switch to one list for all computers.
    Switch,
}

/// An open card as the vault filed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiledCard {
    pub kind: FiledCardKind,
    /// The vault's own id of the request, unique within its kind.
    pub request: String,
    pub card_id: String,
}

/// How the table of one kind says that a card is open or was never sent.
pub(in crate::store) struct CardTable {
    pub table: &'static str,
    pub request: &'static str,
    pub card_id: &'static str,
    /// Holds for a card that Approvals shows and that has no answer in the feed yet. `?1` is
    /// the time.
    pub open: &'static str,
    /// Selects the ids of the records that a yes to the card signs. One of them that has
    /// arrived shows that the person has answered, even if the feed hasn't said so.
    pub records: Option<&'static str>,
    /// Makes the filing step send the same request again.
    pub set_unsent: &'static str,
    /// Ends a card for good, given its request, its id and the time. No new card may follow
    /// for this request.
    pub end: fn(&Transaction<'_>, &str, &str, i64) -> rusqlite::Result<()>,
}

impl CardTable {
    /// Holds for a card that still waits for the person.
    fn unanswered(&self, secret: bool) -> String {
        let open = self.open;
        match self.records {
            None => open.to_owned(),
            Some(records) => {
                let old = format!(
                    "NOT EXISTS(SELECT 1 FROM fleet_accepted_grants WHERE grant_id IN ({records}))
                     AND NOT EXISTS(SELECT 1 FROM fleet_held_records WHERE record_id IN ({records}))"
                );
                if secret {
                    let new = fleet_agent_cards::has_hour!("secret_agent_cards");
                    format!("{open} AND (({new}) OR ({old}))")
                } else {
                    format!("{open} AND {old}")
                }
            }
        }
    }
}

impl FiledCardKind {
    const ALL: [Self; 5] = [
        Self::Secret,
        Self::Access,
        Self::Join,
        Self::Bot,
        Self::Switch,
    ];

    fn table(self) -> &'static CardTable {
        match self {
            Self::Secret => &fleet_agent_cards::CARDS,
            Self::Access => &access_card::CARDS,
            Self::Join => &join::CARDS,
            Self::Bot => &bot_grant_proposals::CARDS,
            Self::Switch => &secret_switch::card::CARDS,
        }
    }
}

impl EncryptedStore {
    /// Every card that waits for the person at Approvals, as far as the vault knows.
    pub fn filed_cards(&self, now: i64) -> Result<Vec<FiledCard>, StoreOpError> {
        self.with_fleet_record_read(|tx| {
            let conn = tx.transaction();
            let mut cards = Vec::new();
            for kind in FiledCardKind::ALL {
                let cards_of_kind = kind.table();
                let CardTable {
                    table,
                    request,
                    card_id,
                    ..
                } = cards_of_kind;
                let secret = kind == FiledCardKind::Secret;
                let open = cards_of_kind.unanswered(secret);
                let mut rows = conn.prepare(&format!(
                    "SELECT {request}, {card_id} FROM {table}
                          WHERE {card_id} IS NOT NULL AND {open} ORDER BY {request}"
                ))?;
                for card in rows.query_map([now], |row| {
                    Ok(FiledCard {
                        kind,
                        request: row.get(0)?,
                        card_id: row.get(1)?,
                    })
                })? {
                    let card = card?;
                    if !secret || !fleet_agent_cards::guard_has_answer(conn, &card.request)? {
                        cards.push(card);
                    }
                }
            }
            Ok(cards)
        })
    }

    /// Forget the id of a card that Approvals doesn't have, so that the filing step sends the
    /// same request again. The request and its deadline stay as they are. Returns whether
    /// the card was still the open one.
    pub fn forget_lost_card(&self, card: &FiledCard, now: i64) -> Result<bool, StoreOpError> {
        let cards = card.kind.table();
        let CardTable {
            table,
            request,
            card_id,
            set_unsent,
            ..
        } = cards;
        let secret = card.kind == FiledCardKind::Secret;
        let open = cards.unanswered(secret);
        let forgotten = self.fenced_write(|tx| {
            // The filing step of the other kinds refuses a card on a computer that was
            // removed from the person's account, or doesn't depend on the account.
            if card.kind == FiledCardKind::Bot && computer_was_removed(tx)? {
                return Ok(false);
            }
            if secret && fleet_agent_cards::guard_has_answer(tx, &card.request)? {
                return Ok(false);
            }
            let changed = tx.execute(
                &format!(
                    "UPDATE {table} SET {card_id} = NULL, {set_unsent}
                      WHERE {request} = ?2 AND {card_id} = ?3 AND {open}"
                ),
                params![now, card.request, card.card_id],
            )?;
            Ok(changed == 1)
        })?;
        if forgotten && card.kind == FiledCardKind::Secret {
            self.agent_card_unsent(&card.request);
        }
        Ok(forgotten)
    }

    /// End a card that closed at Approvals so long ago that its record is gone. Returns
    /// whether the card was still the open one.
    pub fn end_closed_card(&self, card: &FiledCard, now: i64) -> Result<bool, StoreOpError> {
        let cards = card.kind.table();
        let CardTable {
            table,
            request,
            card_id,
            end,
            ..
        } = cards;
        let secret = card.kind == FiledCardKind::Secret;
        let open = cards.unanswered(secret);
        self.fenced_write(|tx| {
            if secret && fleet_agent_cards::guard_has_answer(tx, &card.request)? {
                return Ok(false);
            }
            let is_open: bool = tx.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM {table}
                      WHERE {request} = ?2 AND {card_id} = ?3 AND {open})"
                ),
                params![now, card.request, card.card_id],
                |row| row.get(0),
            )?;
            if is_open {
                end(tx, &card.request, &card.card_id, now)?;
            }
            Ok(is_open)
        })
        .map_err(Into::into)
    }
}

#[cfg(test)]
#[path = "store_lost_cards_tests.rs"]
mod tests;
