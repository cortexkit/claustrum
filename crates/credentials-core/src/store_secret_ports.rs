//! Secrets for a service on another port or an IP address: whether Approvals on this
//! computer can show such a rule, and which addresses Code Tools should look into.

use super::*;
use crate::agent_secret::{SecretError, SecretScope, SecretSender};
use std::sync::atomic::Ordering;

impl EncryptedStore {
    /// Record whether Approvals and Code Tools on this computer both declare
    /// [`PORT_RULE_CAPABILITY`](agent_secret::PORT_RULE_CAPABILITY). The daemon sets this
    /// from the supervisor's catalog. It starts as `false`, so the offline command line,
    /// which can't ask, saves no such secret.
    pub fn set_port_rules_ready(&self, ready: bool) {
        self.port_rules_ready.store(ready, Ordering::SeqCst);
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
