//! What the other modules on this computer can do with a saved secret: whether Approvals can
//! show a rule for another port or an IP address, which addresses Code Tools should look into,
//! and whose approval card stays open for a day.

use super::*;
use crate::agent_secret::{SecretError, SecretScope, SecretSender};
use std::{
    sync::{atomic::Ordering, PoisonError},
    time::Duration,
};
use tokio::time::Instant;

/// THRESHOLD: how long the supervisor's answer about [`DayCardSenders`] counts.
const DAY_CARD_ANSWER_MAX_AGE: Duration = Duration::from_secs(30);

/// The modules whose own approval card stays open for a day, as the supervisor said last.
pub(in crate::store) struct DayCardSenders {
    senders: Vec<SecretSender>,
    read_at: Instant,
}

impl EncryptedStore {
    /// Record whether Approvals and Code Tools on this computer both declare
    /// [`PORT_RULE_CAPABILITY`](agent_secret::PORT_RULE_CAPABILITY). The daemon sets this
    /// from the supervisor's catalog. It starts as `false`, so the offline command line,
    /// which can't ask, saves no such secret.
    pub fn set_port_rules_ready(&self, ready: bool) {
        self.port_rules_ready.store(ready, Ordering::SeqCst);
    }

    /// Record which modules on this computer keep their own approval card open for a day.
    /// Before the switch to fleet permissions, the module that asks files the card, and an
    /// older one takes it back when its call ends. The daemon asks the supervisor just before
    /// a new request is made; the answer counts for [`DAY_CARD_ANSWER_MAX_AGE`], because a
    /// module can be put back to an earlier version at any time.
    pub fn set_day_card_senders(&self, senders: Vec<SecretSender>) {
        *self
            .day_card_senders
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(DayCardSenders {
            senders,
            read_at: Instant::now(),
        });
    }

    /// Whether the card that `sender` files for a new request may stay open for a day. Without
    /// a recent answer it may not.
    pub(super) fn keeps_card_a_day(&self, sender: SecretSender) -> bool {
        self.day_card_senders
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|known| {
                known.senders.contains(&sender) && known.read_at.elapsed() < DAY_CARD_ANSWER_MAX_AGE
            })
    }

    /// Whether this scope names a port or an IP address that this vault can't use yet.
    pub(crate) fn port_rule_unsupported(
        &self,
        conn: &rusqlite::Connection,
        scope: &SecretScope,
    ) -> rusqlite::Result<bool> {
        Ok(scope.names_port_or_address() && !self.takes_port_rules(conn)?)
    }

    /// Whether a secret with a port or an IP address could be used after it is saved:
    /// Approvals must show such a rule, Code Tools must place the key, and with fleet
    /// permissions the signed permission record must be able to hold it.
    pub(crate) fn takes_port_rules(&self, conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
        use crate::{
            fleet_record_guard::secret_permission::records_sign_ports,
            store::fleet_records::secrets::permission_mode_is_fleet,
        };
        Ok(self.port_rules_ready.load(Ordering::SeqCst)
            && (!permission_mode_is_fleet(conn)? || records_sign_ports()))
    }

    /// The `(host, port)` targets, other than port 443, of the named API keys. A name
    /// counts exactly when `secret.use` would accept it for Code Tools up to the permission
    /// check. A key without a permission must count: Code Tools looks into a connection
    /// only if its address is listed here, and only that first use files the approval card.
    ///
    /// Every other name adds nothing, whatever the reason. Reads only.
    pub fn secret_port_targets(&self, names: &[String]) -> Result<Vec<(String, u16)>, SecretError> {
        self.store
            .with_conn(|conn| {
                let mut targets = std::collections::BTreeSet::new();
                for name in names {
                    let Some(scope) = self.readable_scope(conn, name)? else {
                        continue;
                    };
                    if !SecretSender::Aft.admits(&scope) {
                        continue;
                    }
                    if let SecretScope::ApiKeyRules { rules, .. } = scope {
                        targets.extend(
                            rules
                                .into_iter()
                                .filter_map(|rule| rule.port.map(|port| (rule.host, port))),
                        );
                    }
                }
                Ok(targets.into_iter().collect())
            })
            .map_err(|_| SecretError::StoreError)
    }

    /// The scope of an active secret whose sealed record opens under it.
    fn readable_scope(
        &self,
        conn: &rusqlite::Connection,
        name: &str,
    ) -> rusqlite::Result<Option<SecretScope>> {
        let Some((incarnation, scope)) =
            crate::store::fleet_records::secrets::secret_scope(conn, name)?
        else {
            return Ok(None);
        };
        let blob: Vec<u8> = conn.query_row(
            "SELECT envelope FROM agent_secrets WHERE name=?1 AND incarnation=?2",
            [name, &incarnation],
            |row| row.get(0),
        )?;
        let opens = agent_secret::open(&self.key, &incarnation, name, &scope, &blob).is_ok();
        Ok(opens.then_some(scope))
    }
}

#[cfg(test)]
#[path = "store_secret_ports_tests.rs"]
mod tests;
