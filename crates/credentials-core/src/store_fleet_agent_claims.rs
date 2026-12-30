//! `secret.approve` commits that name a fleet card's request directly: the local trusted
//! Desktop's unsigned commit, and an envelope a paired device signed with its fleet consent
//! key. Either one claims the request's current generation under the same rule as an answer
//! read from Approvals: only an open card that no answer has settled can be claimed, and the
//! claim closes the card, so a later answer from Approvals grants nothing and the vault
//! withdraws the card it filed.

use super::{duration_ms, load, local_use, subject_present, Card};
use crate::agent_secret::{
    statement_signs_in, ApprovalEnvelope, ApprovalItem, SecretScope, SECRET_ISSUE_SKEW_LIMIT_MS,
};
use crate::store::{sha256_hex_of_bytes, store_agent_secrets::desktop::Asker, EncryptedStore};
use rusqlite::{Connection, Transaction};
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
        let present = subject_present(conn, &card, &statement)?;
        let offered = statement["durations"]
            .as_array()
            .is_some_and(|durations| durations.iter().any(|d| d == envelope.duration.as_str()));
        let accepted = card.active
            && !card.settled
            && !card.answer_only
            && present
            && (crate::store::secret_program_use::filing::is_program_input_statement(&statement)
                || local_use(&card, &statement).is_some())
            && sha256_hex_of_bytes(&card.statement) == card.statement_sha256
            && item.statement_sha256 == card.statement_sha256
            && now < card.expires_at_ms
            && envelope.decision == "allow"
            && offered
            && duration_ms(&envelope.duration)
                .and_then(|length| envelope.issued_at_ms.checked_add(length))
                == Some(envelope.grant_expires_at_ms)
            && card.accepts_issue_time(issued)
            && now.abs_diff(issued) <= SECRET_ISSUE_SKEW_LIMIT_MS as u64;
        Ok(accepted.then_some(Self { card, statement }))
    }

    pub(in crate::store) fn name(&self) -> &str {
        &self.card.secret_name
    }

    /// The agent the Desktop's confirmation names, as for a forwarded request.
    pub(in crate::store) fn who(&self) -> Asker {
        Asker::new(self.statement["agent_id"].as_str(), &self.card.asking_owner)
    }

    pub(in crate::store) fn local_program(&self) -> bool {
        self.card.local_program
    }

    pub(in crate::store) fn approval_live(
        &self,
        store: &EncryptedStore,
        conn: &Connection,
        now: i64,
    ) -> rusqlite::Result<bool> {
        if !crate::store::secret_program_use::filing::is_program_input_statement(&self.statement) {
            return Ok(true);
        }
        store.program_input_approval_live(conn, &self.card.request_id, &self.statement, now)
    }

    /// The websites where the answer also covers pressing the sign-in button; empty when it
    /// covers only the use of the secret.
    pub(in crate::store) fn sign_in_sites(&self) -> Vec<String> {
        if !statement_signs_in(&self.statement) {
            return Vec::new();
        }
        SecretScope::from_use("site_login", &self.statement["use"])
            .map(|scope| scope.sites().to_vec())
            .unwrap_or_default()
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
