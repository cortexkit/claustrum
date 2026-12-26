//! Ask Approvals about the open cards after each new connection, and file again the ones
//! that it has lost.
//!
//! An undone update or a restored backup takes Approvals back to an earlier copy of its
//! store. The cards filed after that copy are gone there, so nobody is asked and no answer
//! ever comes. Approvals restarts in both cases. That closes the vault's route to it, and
//! the next call opens a new one.
//!
//! The check gives no permission. It clears the id of a lost card, and the filing step sends
//! the same request again, or it ends a card that closed long ago.

use std::sync::Arc;

use credentials_core::store::{FiledCard, FiledCardKind};
use serde_json::{json, Value};
use tokio::time::Instant;

use super::{
    approval_clock, card_store_call, join::RETRY_INTERVAL, proposal_store_call, read_feed,
    send_bot_grant_proposal, Cingulate, EncryptedStore, OutboundError, PhoneRequests,
    APPROVALS_ROUTE, CALL_TIMEOUT,
};
use crate::federation::outbound::RouteOpening;

/// What the check keeps between two passes. A start of the vault begins without any of it,
/// so it counts as a new connection.
#[derive(Default)]
pub(crate) struct CardCheck {
    /// The connection on which the open cards were checked last.
    checked_on: Option<RouteOpening>,
    /// Cards about which Approvals gave no clear answer. They are asked about once more, and
    /// after that with the next connection.
    unclear: Vec<FiledCard>,
    /// When Approvals may be asked again after an unclear answer. A call without a reply also
    /// drops the route, so without this every pass would find a new connection.
    not_before: Option<Instant>,
    /// The grant ids of lost bot cards that aren't filed again yet. Unlike the other kinds
    /// they have no filing step of their own: usually the call that asks for the card files it.
    lost_bot_cards: Vec<String>,
}

/// What Approvals says about one card.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// It has the card. If the card is settled, the feed brings the answer.
    Known,
    /// It doesn't have the card.
    Lost,
    /// It had the card, which closed more than a day ago or was acknowledged.
    Closed,
    /// No answer, a temporary refusal or one that this vault doesn't know. An older Approvals
    /// may give any of these.
    Unclear,
}

impl Standing {
    fn from_reply(reply: &Result<Value, OutboundError>, card_id: &str) -> Self {
        let (code, class) = match reply {
            Err(OutboundError::ModuleRefused { code, refusal, .. }) => (
                Some(code.as_str()),
                refusal.as_ref().and_then(|body| body["class"].as_str()),
            ),
            Err(_) => (None, None),
            Ok(body) => match body.get("error") {
                Some(error) => (error["code"].as_str(), error["class"].as_str()),
                None if body["elicitation_id"] == card_id => return Self::Known,
                None => (None, None),
            },
        };
        match code {
            _ if class == Some("transient") => Self::Unclear,
            Some("elicitation_not_owner") => Self::Lost,
            Some("elicitation_not_found") => Self::Closed,
            _ => Self::Unclear,
        }
    }
}

/// Check the open cards if this is the first pass on a connection, or ask once more about
/// the unclear ones a minute later. The caller has just read the whole feed.
pub(super) async fn run(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
) {
    let mut check = phone.card_check.lock().await;
    if check.not_before.is_none_or(|at| at <= Instant::now()) {
        let opening = cingulate.0.route_opening(APPROVALS_ROUTE);
        let is_new = opening.is_some() && opening != check.checked_on;
        let cards = if is_new {
            let clock = approval_clock();
            let Ok(cards) = card_store_call(store, move |store| store.filed_cards(clock())).await
            else {
                return;
            };
            check.checked_on = opening;
            cards
        } else {
            std::mem::take(&mut check.unclear)
        };
        let lost_bot_cards = &mut check.lost_bot_cards;
        let unclear = ask(cingulate, store, phone, acknowledged, cards, lost_bot_cards).await;
        check.not_before = (!unclear.is_empty()).then(|| Instant::now() + RETRY_INTERVAL);
        check.unclear = if is_new { unclear } else { Vec::new() };
    }
    file_lost_bot_cards(cingulate, store, phone, &mut check.lost_bot_cards).await;
}

/// Ask about each card and act on the answer. Returns the cards that stay as they were
/// because nothing is known about them.
async fn ask(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
    cards: Vec<FiledCard>,
    lost_bot_cards: &mut Vec<String>,
) -> Vec<FiledCard> {
    let mut unclear = Vec::new();
    let mut closed = Vec::new();
    let mut cards = cards.into_iter();
    while let Some(card) = cards.next() {
        let reply = cingulate
            .call_raw("consent.get", json!({"elicitation_id": card.card_id}))
            .await;
        match Standing::from_reply(&reply, &card.card_id) {
            Standing::Known => {}
            Standing::Lost => {
                let lost = card.clone();
                let clock = approval_clock();
                let forgotten =
                    card_store_call(store, move |store| store.forget_lost_card(&lost, clock()))
                        .await;
                match forgotten {
                    Ok(true) if card.kind == FiledCardKind::Bot => {
                        lost_bot_cards.push(card.request);
                    }
                    Ok(_) => {}
                    Err(_) => unclear.push(card),
                }
            }
            Standing::Closed => closed.push(card),
            Standing::Unclear => {
                unclear.push(card);
                if matches!(reply, Err(OutboundError::Unavailable(_))) {
                    // Approvals is gone or stuck, and each further call would wait as long.
                    unclear.extend(cards.by_ref());
                }
            }
        }
    }
    if closed.is_empty() {
        return unclear;
    }
    // The end of these cards may have come into the feed since the pass read it.
    if read_feed(cingulate, store, phone, acknowledged)
        .await
        .is_none()
    {
        unclear.append(&mut closed);
    }
    for card in closed {
        let ended = card.clone();
        let clock = approval_clock();
        if card_store_call(store, move |store| store.end_closed_card(&ended, clock()))
            .await
            .is_err()
        {
            unclear.push(card);
        }
    }
    unclear
}

/// File the lost bot cards again. One that can't be filed now is tried again in the next
/// pass, until it is filed or over.
async fn file_lost_bot_cards(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    lost: &mut Vec<String>,
) {
    for grant_id in std::mem::take(lost) {
        let id = grant_id.clone();
        let clock = approval_clock();
        let open = proposal_store_call(store, move |store| {
            store.open_bot_grant_proposal(&id, clock())
        })
        .await;
        let mut proposal = match open {
            Ok(Some(proposal)) if proposal.card_id.is_none() => proposal,
            // It is over, or a call has filed it.
            Ok(_) => continue,
            Err(_) => {
                lost.push(grant_id);
                continue;
            }
        };
        // A card that Approvals refuses for good is over, which the next pass sees above.
        let _ = send_bot_grant_proposal(
            store,
            cingulate.0,
            phone,
            &mut proposal,
            Instant::now() + CALL_TIMEOUT,
        )
        .await;
        if proposal.card_id.is_none() {
            lost.push(grant_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_clear_refusals_say_that_a_card_is_gone() {
        let refused = |code: &str, body: Value| {
            Err(OutboundError::ModuleRefused {
                code: code.into(),
                message: String::new(),
                refusal: Some(body),
            })
        };
        for (reply, expected) in [
            (
                Ok(json!({"elicitation_id":"el_1", "state":"pending"})),
                Standing::Known,
            ),
            (
                Ok(json!({"elicitation_id":"el_1", "state":"answered"})),
                Standing::Known,
            ),
            (
                Ok(json!({"elicitation_id":"el_2", "state":"pending"})),
                Standing::Unclear,
            ),
            (Ok(Value::Null), Standing::Unclear),
            (refused("elicitation_not_owner", json!({})), Standing::Lost),
            (
                refused("elicitation_not_found", json!({})),
                Standing::Closed,
            ),
            (
                Ok(json!({"error":{"code":"elicitation_not_owner"}})),
                Standing::Lost,
            ),
            (
                Ok(json!({"error":{"code":"elicitation_not_found"}})),
                Standing::Closed,
            ),
            (
                refused("elicitation_not_owner", json!({"class":"transient"})),
                Standing::Unclear,
            ),
            (refused("consent_unavailable", json!({})), Standing::Unclear),
            (refused("unknown_method", json!({})), Standing::Unclear),
            (
                Err(OutboundError::Unavailable("gone".into())),
                Standing::Unclear,
            ),
        ] {
            assert_eq!(Standing::from_reply(&reply, "el_1"), expected, "{reply:?}");
        }
    }
}
