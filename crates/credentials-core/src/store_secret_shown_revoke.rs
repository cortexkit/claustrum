//! Revoke a grant from an unknown signer only when the target reports it applied and
//! every other retained version has ended.

use super::*;
use crate::{
    agent_secret::SecretError,
    federation::{is_lower_hex_16_bytes, MEMBER_ID_PREFIX},
    store::fleet_records::{
        FleetRecordTransaction, RecordKey, ShownGroup, ShownMember, ShownStatus,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ShownRevokeRequest {
    pub grant_id: String,
    pub computer: String,
    pub record_digest: String,
}

// Both phone and operator requests require named fields. A derived struct decoder
// alone also accepts positional arrays; a JSON Value would discard duplicates.
impl<'de> Deserialize<'de> for ShownRevokeRequest {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};

        #[derive(Deserialize)]
        #[serde(remote = "ShownRevokeRequest", deny_unknown_fields)]
        struct Fields {
            grant_id: String,
            computer: String,
            record_digest: String,
        }

        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = ShownRevokeRequest;

            fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                fmt.write_str("a shown grant reference object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                Fields::deserialize(MapAccessDeserializer::new(map))
            }
        }
        de.deserialize_map(Object)
    }
}

impl ShownRevokeRequest {
    pub fn is_valid(&self) -> bool {
        is_lower_hex_16_bytes(&self.grant_id)
            && self
                .computer
                .strip_prefix(MEMBER_ID_PREFIX)
                .is_some_and(is_lower_hex_16_bytes)
            && self.record_digest.len() == 64
            && self
                .record_digest
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn member<'a>(&self, group: &'a ShownGroup) -> Option<&'a ShownMember> {
        group
            .members()
            .iter()
            .find(|m| m.grant.key.id == self.grant_id && m.grant.key.digest == self.record_digest)
    }
}

/// Internal, request-scoped evidence only. None of these variants comes from the wire.
pub enum ShownRevokeEvidence {
    /// Local preflight found no eligible member or the group was too large to query.
    NotFound,
    StoreError,
    Lookup {
        group: ShownGroup,
        /// None means the lookup failed (including catalog, status batch or roster failure).
        reply: Option<ShownRevokeReply>,
    },
}

pub struct ShownRevokeReply {
    /// Unique pairing fingerprint by machine ID, from the roster read after status.
    pub roster: BTreeMap<String, String>,
    pub statuses: BTreeMap<RecordKey, ShownStatus>,
}

impl EncryptedStore {
    /// Local-only preflight. It neither claims the lease nor changes the candidate set.
    pub fn shown_revoke_group(
        &self,
        request: &ShownRevokeRequest,
        machine: Option<&str>,
        now: i64,
    ) -> Result<Option<ShownGroup>, StoreOpError> {
        if !request.is_valid() {
            return Ok(None);
        }
        let now = u64::try_from(now).unwrap_or_default();
        self.with_shown_read(|tx| {
            let Some(group) = tx.shown_group_for_revoke(machine, now, &request.grant_id)? else {
                return Ok(None);
            };
            let Some(member) = request
                .member(&group)
                .filter(|m| m.locally_eligible && group.can_query())
            else {
                return Ok(None);
            };
            Ok((!tx.has_confirmed_shown_revoke(&member.grant)?).then_some(group))
        })
    }

    /// Apply only after the caller's admission checks, in the same transaction as the audit.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn revoke_shown_grant_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        request: &ShownRevokeRequest,
        machine: Option<&str>,
        evidence: Option<&ShownRevokeEvidence>,
        actor: &str,
        now: i64,
        terminal: bool,
    ) -> rusqlite::Result<Result<Value, SecretError>> {
        if !request.is_valid() {
            return Ok(Err(SecretError::InvalidParams));
        }
        let not_found = || Ok(Ok(json!({"outcome":"not_found"})));
        let transient = || Ok(Err(SecretError::PairingUnavailable));
        let (queried, reply) = match evidence {
            Some(ShownRevokeEvidence::NotFound) => return not_found(),
            Some(ShownRevokeEvidence::StoreError) => return Ok(Err(SecretError::StoreError)),
            Some(ShownRevokeEvidence::Lookup { group, reply }) => (group, reply.as_ref()),
            None => return transient(),
        };

        let now = u64::try_from(now).unwrap_or_default();
        let records = FleetRecordTransaction::for_read(tx, self);
        let Some(current) = records.shown_group_for_revoke(machine, now, &request.grant_id)? else {
            return not_found();
        };
        let Some(member) = request.member(&current).filter(|m| m.locally_eligible) else {
            return not_found();
        };
        if records.has_confirmed_shown_revoke(&member.grant)? {
            return not_found();
        }
        if !request
            .member(queried)
            .is_some_and(|old| Arc::ptr_eq(&old.grant, &member.grant))
        {
            return not_found();
        }
        let fingerprint = reply.and_then(|r| r.roster.get(&member.grant.target));
        if fingerprint.is_some_and(|fp| request.computer.strip_prefix(MEMBER_ID_PREFIX) != Some(fp))
        {
            return not_found();
        }
        if !current.can_query() {
            return not_found();
        }
        if !current.same_candidates(queried) {
            return transient();
        }
        let Some(reply) = reply else {
            return transient();
        };
        let Some(fingerprint) = fingerprint else {
            return not_found();
        };
        match reply.statuses.get(&member.grant.key) {
            Some(ShownStatus::Ended) => return not_found(),
            Some(ShownStatus::Applied(fp)) if fp == fingerprint => (),
            _ => return transient(),
        }

        // A second applied record wins over uncertainty about any third record.
        let mut undecided = false;
        for sibling in current
            .members()
            .iter()
            .filter(|m| !Arc::ptr_eq(&m.grant, &member.grant))
        {
            match reply.statuses.get(&sibling.grant.key) {
                Some(ShownStatus::Ended) => (),
                Some(ShownStatus::Applied(_)) => return not_found(),
                _ => undecided = true,
            }
        }
        if undecided {
            return transient();
        }

        let grant = &member.grant;
        if !records.has_open_off_target_removal(&grant.fleet, &grant.key.id, &grant.row_key)? {
            let revoke = records.queue_shown_grant_removal(grant, now)?;
            records.keep_pending_shown_revoke(grant, fingerprint, &revoke, now)?;
            self.audit_fleet_grant_revoke(tx, actor, &grant.key.id)?;
            if terminal {
                let press = crate::store::terminal_history::Press { verified: false };
                press.save_remote_removal(
                    tx,
                    now as i64,
                    grant.history_row.iter().cloned().collect(),
                )?;
            }
        }
        Ok(Ok(json!({"outcome":"revoked"})))
    }
}

#[cfg(test)]
#[path = "store_secret_shown_revoke_tests.rs"]
mod tests;
