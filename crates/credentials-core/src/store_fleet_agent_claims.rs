//! `secret.approve` commits that name a fleet card's request directly: the local trusted
//! Desktop's unsigned commit, and an envelope a paired device signed with its fleet consent
//! key. Either one claims the request's current generation under the same rule as an answer
//! read from Approvals: only an open card that no answer has settled can be claimed, and the
//! claim closes the card, so a later answer from Approvals grants nothing and the vault
//! withdraws the card it filed.

use super::{duration_ms, load, local_use, Card};
use crate::agent_secret::{
    ApprovalEnvelope, ApprovalItem, SECRET_ISSUE_SKEW_LIMIT_MS, SECRET_PENDING_LIFETIME_LIMIT_MS,
};
use crate::store::{sha256_hex_of_bytes, EncryptedStore};
use rusqlite::{params, Connection, Transaction};
use serde_json::Value;

/// An envelope item naming a fleet card's request that passed every per-item check.
pub(in crate::store) struct CardItem {
    card: Card,
    statement: Value,
}

impl CardItem {
    /// Run the per-item checks for an item whose request is a fleet card's. `None` refuses
    /// the item: the card is closed or already answered, the item's digest or the
    /// envelope's issue time, duration or expiry does not match the filed statement, or the
    /// secret is no longer present at the filed incarnation.
    pub(in crate::store) fn check(
        conn: &Connection,
        item: &ApprovalItem,
        envelope: &ApprovalEnvelope,
        now: i64,
    ) -> rusqlite::Result<Option<Self>> {
        let Some(card) = load(conn, &item.request_id)? else {
            return Ok(None);
        };
        let Ok(statement) = serde_json::from_slice::<Value>(&card.statement) else {
            return Ok(None);
        };
        let Ok(issued) = i64::try_from(envelope.issued_at_ms) else {
            return Ok(None);
        };
        let present: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE name = ?1 AND incarnation = ?2 AND state = 'active')",
            params![card.secret_name, card.incarnation],
            |r| r.get(0),
        )?;
        let offered = statement["durations"]
            .as_array()
            .is_some_and(|durations| durations.iter().any(|d| d == envelope.duration.as_str()));
        let accepted = card.active
            && !card.settled
            && present
            && local_use(&card, &statement).is_some()
            && sha256_hex_of_bytes(&card.statement) == card.statement_sha256
            && item.statement_sha256 == card.statement_sha256
            && now < card.expires_at_ms
            && envelope.decision == "allow"
            && offered
            && duration_ms(&envelope.duration)
                .and_then(|length| envelope.issued_at_ms.checked_add(length))
                == Some(envelope.grant_expires_at_ms)
            && issued >= card.expires_at_ms - SECRET_PENDING_LIFETIME_LIMIT_MS
            && issued < card.expires_at_ms
            && now.abs_diff(issued) <= SECRET_ISSUE_SKEW_LIMIT_MS as u64;
        Ok(accepted.then_some(Self { card, statement }))
    }

    pub(in crate::store) fn name(&self) -> &str {
        &self.card.secret_name
    }

    /// The agent the Desktop's confirmation names, as for a forwarded request.
    pub(in crate::store) fn who(&self) -> String {
        self.statement["agent_id"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let owner = &self.card.asking_owner;
                owner.strip_prefix("reserved:").unwrap_or(owner).to_owned()
            })
    }

    pub(in crate::store) fn local_program(&self) -> bool {
        self.card.local_program
    }
}

impl EncryptedStore {
    /// Settle a checked card item through the local grant path, closing its card.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::store) fn claim_fleet_card(
        &self,
        tx: &Transaction<'_>,
        item: &CardItem,
        card_ref: Option<&str>,
        actor: &str,
        envelope: &ApprovalEnvelope,
        bytes: &[u8],
        now: i64,
    ) -> rusqlite::Result<bool> {
        self.settle_local_answer(tx, &item.card, card_ref, actor, envelope, bytes, now)
    }
}
