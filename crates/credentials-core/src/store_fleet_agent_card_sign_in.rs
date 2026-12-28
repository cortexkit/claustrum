//! Let the card for a saved login also ask whether the Fonso may press the website's sign-in
//! button, so that nobody has to be asked a second time.
//!
//! A card is saved in the call that needs it, where nobody can ask Approvals anything. It
//! then says only "use this secret". Just before it is sent for the first time, the daemon
//! knows whether Approvals and the person's apps can show more. If they can, the card is
//! written again here, with new records and a new statement. No one has seen the first ones.

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

use super::{
    encode,
    hour::{HeadAsks, HourChoice},
    store_error,
};
use crate::agent_secret::{statement_with_sign_in, SecretError};
use crate::fleet_record_guard::FleetRecordGuard;
use crate::store::{
    fleet_records::{secrets::SecretPin, FleetRecordTransaction},
    get_sql_uint, sha256_hex_of_bytes, EncryptedStore,
};

struct Unsent {
    fleet: String,
    computer: String,
    head: Option<String>,
    name: String,
    incarnation: String,
    workers: bool,
    expires_at_ms: i64,
    body: Vec<u8>,
    statement: Vec<u8>,
}

fn load(tx: &Transaction<'_>, request_id: &str) -> rusqlite::Result<Option<Unsent>> {
    tx.query_row(
        "SELECT c.fleet_id, c.computer_id, c.head_agent_id, c.secret_name, c.incarnation,
                c.coverage = 'agent_and_workers', c.expires_at_ms, c.request_body, f.statement_bytes
           FROM secret_agent_cards c JOIN secret_filed_requests f USING(request_id)
          WHERE c.request_id = ?1 AND c.active = 1 AND c.local_program = 0",
        [request_id],
        |r| {
            Ok(Unsent {
                fleet: r.get(0)?,
                computer: r.get(1)?,
                head: r.get(2)?,
                name: r.get(3)?,
                incarnation: r.get(4)?,
                workers: r.get(5)?,
                expires_at_ms: r.get(6)?,
                body: r.get(7)?,
                statement: r.get(8)?,
            })
        },
    )
    .optional()
}

/// Write the card again so that every choice on it also covers signing in, and return the
/// body to send. The rows of the lasting choices and the statement of "once" and "for a day"
/// change together, because Approvals refuses a card on which they differ.
///
/// `None` leaves the card as it was: it is not for a saved login, or something about it can't
/// be written again. Call it only in the transaction that claims the card's first attempt.
pub(super) fn ask_to_sign_in(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    request_id: &str,
    now: i64,
) -> rusqlite::Result<Option<Vec<u8>>> {
    let Some(card) = load(tx, request_id)? else {
        return Ok(None);
    };
    let records = FleetRecordTransaction::for_read(tx, store);
    let Some((_, scope)) = records
        .current_secret_scope(&card.name)?
        .filter(|(incarnation, scope)| *incarnation == card.incarnation && scope.is_site_login())
    else {
        return Ok(None);
    };
    let (Ok(statement), Ok(mut body)) = (
        serde_json::from_slice::<Value>(&card.statement),
        serde_json::from_slice::<Value>(&card.body),
    ) else {
        return Ok(None);
    };
    if statement["use"] != scope.use_fields() {
        return Ok(None);
    }
    let Ok(statement) = statement_with_sign_in(statement) else {
        return Ok(None);
    };
    let statement = encode(&statement)?;
    let statement_b64url = BASE64_URL_SAFE_NO_PAD.encode(&statement);

    if let Some(head) = &card.head {
        let asks = HeadAsks {
            fleet: &card.fleet,
            agent_id: head,
            name: &card.name,
            scope: &scope,
            workers: card.workers,
            sign_in: true,
        };
        let guard = FleetRecordGuard::new(card.computer.clone());
        let Some(hour) = HourChoice::from_saved_body(&body) else {
            return Ok(None);
        };
        let Ok(choices) = asks.choices(&guard, now, hour) else {
            return Ok(None);
        };
        // The statement keeps the end it has. A choice must not end before it, which only a
        // clock that was set back can cause.
        if choices
            .alternatives
            .iter()
            .any(|built| built.deliver_until_ms < card.expires_at_ms)
        {
            return Ok(None);
        }
        let generation: Option<u64> = tx
            .query_row(
                "SELECT generation FROM secret_prepared_records
                  WHERE request_id = ?1 AND active = 1 AND generation IS NOT NULL LIMIT 1",
                [request_id],
                |r| get_sql_uint(r, 0),
            )
            .optional()?;
        let Some(generation) = generation else {
            return Ok(None);
        };
        tx.execute(
            "DELETE FROM secret_prepared_records WHERE request_id = ?1 AND flow_install_id IS NULL",
            [request_id],
        )?;
        let pin = SecretPin::Secret(card.incarnation.clone());
        for alternative in &choices.alternatives {
            records.save_secret_preparation(
                alternative,
                &pin,
                &card.name,
                None,
                None,
                Some((request_id, generation)),
            )?;
        }
        choices.write_to(&mut body["grant"], &statement_b64url);
    } else {
        body["secret_use"]["items"] =
            json!([{"request_id": request_id, "statement_b64url": statement_b64url}]);
    }
    tx.execute(
        "UPDATE secret_filed_requests SET statement_bytes = ?2, statement_sha256 = ?3
          WHERE request_id = ?1",
        params![request_id, statement, sha256_hex_of_bytes(&statement)],
    )?;
    let body = encode(&body)?;
    tx.execute(
        "UPDATE secret_agent_cards SET request_body = ?2 WHERE request_id = ?1",
        params![request_id, body],
    )?;
    Ok(Some(body))
}

impl EncryptedStore {
    /// Whether a card for a saved login waits to be sent for the first time. Only then is it
    /// worth asking whether the person's apps can show a card that also covers signing in.
    pub fn unsent_login_card(&self, now: i64) -> Result<bool, SecretError> {
        self.store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM secret_agent_cards c
                        JOIN agent_secrets s ON s.name = c.secret_name AND s.incarnation = c.incarnation
                       WHERE c.active = 1 AND c.attempts = 0 AND c.expires_at_ms > ?1
                         AND c.local_program = 0 AND s.kind = 'site_login')",
                    [now],
                    |r| r.get(0),
                )
            })
            .map_err(store_error)
    }
}
