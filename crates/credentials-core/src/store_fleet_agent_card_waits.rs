//! Let a card with prepared permissions wait for a day instead of ten minutes.
//!
//! Such a card also offers a permission for an hour, which is prepared with the card and ends
//! an hour later. Only an Approvals that leaves that choice out of an older card may keep the
//! card open for longer. A card is saved in the call that needs it, where nobody can ask what
//! Approvals can do, so it starts with ten minutes. Just before it is sent for the first time,
//! the daemon knows, and the card is written again here with the later end.

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use rusqlite::Transaction;
use serde_json::{json, Value};

use super::super::approval::request_time_ms;
use super::{encode, encoded_alternatives, rewrite, sign_in, HeadAsks};
use crate::agent_secret::{statement_signs_in, USE_SECRET_PENDING_LIFETIME_LIMIT_MS};
use crate::fleet_record_guard::FleetRecordGuard;
use crate::store::{fleet_records::FleetRecordTransaction, EncryptedStore};

/// Move the end of a head's card to a day after it was asked for, prepare its permissions again
/// so that each can be delivered until then, and return the body to send.
///
/// `None` leaves the card as it was: it has no prepared permissions, or something about it
/// can't be written again. Call it only in the transaction that claims the card's first attempt,
/// after everything else that changes the card.
pub(super) fn wait_a_day(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    request_id: &str,
    now: i64,
) -> rusqlite::Result<Option<Vec<u8>>> {
    let (Some(card), Some(requested_at_ms)) =
        (sign_in::load(tx, request_id)?, request_time_ms(request_id))
    else {
        return Ok(None);
    };
    let Some(head) = &card.head else {
        return Ok(None);
    };
    let records = FleetRecordTransaction::for_read(tx, store);
    let Some((_, scope)) = records
        .current_secret_scope(&card.name)?
        .filter(|(incarnation, _)| *incarnation == card.incarnation)
    else {
        return Ok(None);
    };
    let (Ok(mut statement), Ok(mut body)) = (
        serde_json::from_slice::<Value>(&card.statement),
        serde_json::from_slice::<Value>(&card.body),
    ) else {
        return Ok(None);
    };
    if statement["use"] != scope.use_fields() {
        return Ok(None);
    }
    let asks = HeadAsks {
        fleet: &card.fleet,
        agent_id: head,
        name: &card.name,
        scope: &scope,
        workers: card.workers,
        sign_in: statement_signs_in(&statement),
        waits_a_day: true,
    };
    let guard = FleetRecordGuard::new(card.computer.clone());
    let Ok(alternatives) = asks.alternatives(&guard, now) else {
        return Ok(None);
    };
    // A clock that was set back since the call can let the records end first.
    let ends_at_ms = alternatives.iter().map(|built| built.deliver_until_ms).fold(
        requested_at_ms.saturating_add(USE_SECRET_PENDING_LIFETIME_LIMIT_MS),
        i64::min,
    );
    if ends_at_ms <= card.expires_at_ms
        || !sign_in::prepare_again(&records, tx, request_id, &card, &alternatives)?
    {
        return Ok(None);
    }
    statement["request_expires_at_ms"] = json!(ends_at_ms);
    body["grant"]["alternatives"] = encoded_alternatives(&alternatives);
    body["grant"]["local_statement_b64url"] =
        json!(BASE64_URL_SAFE_NO_PAD.encode(encode(&statement)?));
    rewrite(tx, request_id, &statement, &body, ends_at_ms).map(Some)
}
