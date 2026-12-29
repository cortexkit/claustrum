//! Volatile candidates for the Secrets page. The projection neither records trusted signing
//! keys nor grants permissions. Acquire its lock inside a store transaction; never hold it
//! across an await.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, MutexGuard, PoisonError},
};

use serde::{Deserialize, Serialize};

use super::{
    computer_was_removed, EncryptedStore, FleetRecordTransaction, RecordKey, StoreOpError,
};
use crate::fleet_record_guard::{
    fleet_secret_records_ready, CheckedShownCancels, RecordShownError,
};

/// THRESHOLD: the maximum number of unchecked records the store retains, across all grant IDs.
const MAX_SHOWN_RECORDS: usize = 256;
/// THRESHOLD: the maximum number of digests of one ID a single carrier status request can check.
pub const MAX_SHOWN_STATUS_RECORDS: usize = 64;

/// The signed holder's display fields. Omit non-display data such as the flow code hash.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShownHolder {
    Agent {
        agent_id: String,
        workers: bool,
    },
    Flow {
        flow_id: String,
        install_id: String,
        version: u64,
    },
}

/// A checked shape and an unchecked signature; never store the container or payload here.
#[derive(Debug)]
pub struct ShownGrant {
    pub fleet: String,
    pub key: RecordKey,
    pub target: String,
    pub signer: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub name: String,
    pub row_key: String,
    pub action_id: String,
    pub holder: ShownHolder,
    pub methods: Option<Vec<String>>,
    pub sign_in: bool,
    /// Display metadata for a terminal history report; never evidence for applying a grant.
    pub history_row: Option<serde_json::Value>,
}

impl ShownGrant {
    fn rank(&self) -> (u64, &str, &str) {
        // Every bucket key starts with "grant.", so its suffix orders the keys the same way.
        (self.issued_at_ms, &self.key.id, &self.key.digest)
    }

    fn unexpired(&self, now: u64) -> bool {
        self.expires_at_ms.is_none_or(|end| now < end)
    }
}

#[derive(Debug)]
pub struct ShownMember {
    /// The allocation is the identity of this insertion. Holding an old snapshot keeps that
    /// identity distinct even if exactly the same bytes are removed and reinserted.
    pub grant: Arc<ShownGrant>,
    /// Only local display/revoke gates. A locally ineligible member still counts in the group.
    pub locally_eligible: bool,
}

#[derive(Debug)]
pub struct ShownGroup {
    members: Vec<ShownMember>,
}

/// Evidence for one exact record from one status pass, after validating its target. Applied
/// needs a uniquely paired target; Ended does not. Local filters cannot produce Ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShownStatus {
    /// Pairing fingerprint of the target as of this pass's roster reply.
    Applied(String),
    Ended,
    Undecided,
}

impl ShownGroup {
    pub fn members(&self) -> &[ShownMember] {
        &self.members
    }

    pub fn can_query(&self) -> bool {
        self.members.len() <= MAX_SHOWN_STATUS_RECORDS
    }

    /// Compare every current candidate with the group sent for status, not just the digest
    /// reported applied.
    pub fn same_candidates(&self, queried: &Self) -> bool {
        self.members.len() == queried.members.len()
            && self
                .members
                .iter()
                .zip(&queried.members)
                .all(|(current, old)| Arc::ptr_eq(&current.grant, &old.grant))
    }

    /// Resolve a conflict only when exactly one member is applied and every sibling ended.
    /// The caller must check `same_candidates` before applying evidence to the current group.
    pub fn applied_member(
        &self,
        statuses: &BTreeMap<RecordKey, ShownStatus>,
    ) -> Option<&ShownMember> {
        if !self.can_query() {
            return None;
        }
        let mut applied = None;
        for member in &self.members {
            match statuses.get(&member.grant.key) {
                Some(ShownStatus::Ended) => (),
                Some(ShownStatus::Applied(_)) if applied.is_none() => applied = Some(member),
                _ => return None,
            }
        }
        applied.filter(|member| member.locally_eligible)
    }
}

type Digests = BTreeMap<String, Arc<ShownGrant>>;

#[derive(Default)]
pub(in crate::store) struct ShownProjection {
    groups: BTreeMap<(String, String), Digests>,
}

/// A checked retirement plan holds the projection lock from the list transaction until
/// commit. A failed transaction drops this plan without changing any candidates.
pub(in crate::store) struct ShownRetirement<'a> {
    projection: MutexGuard<'a, ShownProjection>,
    ended: Vec<(String, RecordKey)>,
}

impl ShownRetirement<'_> {
    pub(in crate::store) fn commit(mut self) {
        for (fleet, key) in self.ended {
            self.projection.remove(&fleet, &key);
        }
    }
}

impl ShownProjection {
    fn insert(&mut self, grant: ShownGrant) {
        let id = (grant.fleet.clone(), grant.key.id.clone());
        let digests = self.groups.entry(id.clone()).or_default();
        if digests
            .get(&grant.key.digest)
            .is_some_and(|old| old.signer == grant.signer)
        {
            return;
        }
        digests.insert(grant.key.digest.clone(), Arc::new(grant));
        if digests.len() > MAX_SHOWN_RECORDS {
            self.groups.remove(&id);
            return;
        }

        let mut count: usize = self.groups.values().map(BTreeMap::len).sum();
        if count <= MAX_SHOWN_RECORDS {
            return;
        }
        let mut ranked: Vec<_> = self
            .groups
            .iter()
            .filter_map(|(id, digests)| {
                let newest = digests.values().map(|grant| grant.rank()).max()?;
                Some((newest, id, digests.len()))
            })
            .collect();
        ranked.sort_unstable();
        let mut evict = Vec::new();
        for (_, id, len) in ranked {
            evict.push(id.clone());
            count -= len;
            if count <= MAX_SHOWN_RECORDS {
                break;
            }
        }
        for id in evict {
            self.groups.remove(&id);
        }
    }

    fn remove(&mut self, fleet: &str, key: &RecordKey) {
        let id = (fleet.to_owned(), key.id.clone());
        if let Some(digests) = self.groups.get_mut(&id) {
            digests.remove(&key.digest);
            if digests.is_empty() {
                self.groups.remove(&id);
            }
        }
    }

    pub(in crate::store) fn retain_fleet(&mut self, fleet: &str) {
        self.groups
            .retain(|(candidate_fleet, _), _| candidate_fleet == fleet);
    }

    fn groups(&self, fleet: &str) -> Vec<Vec<Arc<ShownGrant>>> {
        let mut groups: Vec<Vec<_>> = self
            .groups
            .iter()
            .filter(|((candidate_fleet, _), _)| candidate_fleet == fleet)
            .map(|(_, digests)| ranked_digests(digests))
            .collect();
        groups.sort_unstable_by(|a, b| b[0].rank().cmp(&a[0].rank()));
        groups
    }

    fn matches_group(&self, fleet: &str, queried: &ShownGroup) -> bool {
        let Some(first) = queried.members.first() else {
            return false;
        };
        self.groups
            .get(&(fleet.to_owned(), first.grant.key.id.clone()))
            .is_some_and(|current| {
                current.len() == queried.members.len()
                    && queried.members.iter().all(|member| {
                        current
                            .get(&member.grant.key.digest)
                            .is_some_and(|grant| Arc::ptr_eq(grant, &member.grant))
                    })
            })
    }
}

fn ranked_digests(digests: &Digests) -> Vec<Arc<ShownGrant>> {
    let mut grants: Vec<_> = digests.values().cloned().collect();
    grants.sort_unstable_by(|a, b| b.rank().cmp(&a.rank()));
    grants
}

impl EncryptedStore {
    pub(in crate::store) fn lock_shown(&self) -> MutexGuard<'_, ShownProjection> {
        self.shown_grants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(in crate::store) fn with_shown_read<T>(
        &self,
        read: impl FnOnce(&FleetRecordTransaction<'_, '_>) -> rusqlite::Result<T>,
    ) -> Result<T, StoreOpError> {
        // Use the writer connection without writing a row or claiming the lease. A separate
        // reader could hold a pre-adoption snapshot and insert an old-fleet candidate after
        // adoption had already dropped it.
        self.store
            .with_conn_mut(|conn| {
                let tx = conn.transaction()?;
                read(&FleetRecordTransaction::for_read(&tx, self))
            })
            .map_err(Into::into)
    }

    pub(crate) fn keep_shown(
        &self,
        grant: ShownGrant,
        machine: &str,
    ) -> Result<(), RecordShownError> {
        self.with_shown_read(|tx| {
            let fleet = tx.current_fleet()?;
            if fleet.is_empty() || fleet != grant.fleet {
                return Ok(Err(RecordShownError::StoreError));
            }
            if grant.target != machine && !tx.non_unknown_shown_signers()?.contains(&grant.signer) {
                self.lock_shown().insert(grant);
            }
            Ok(Ok(()))
        })
        .map_err(|_| RecordShownError::StoreError)?
    }

    /// Take a read-only snapshot for a status pass. Use the same group read again inside the
    /// final page or revoke transaction, after fresh evidence has arrived.
    pub fn fleet_shown_groups(
        &self,
        machine: Option<&str>,
        now: u64,
    ) -> Result<Vec<ShownGroup>, StoreOpError> {
        self.with_shown_read(|tx| tx.shown_groups(machine, now))
    }
}

impl FleetRecordTransaction<'_, '_> {
    fn shown_page_fleet(&self, machine: Option<&str>) -> rusqlite::Result<Option<String>> {
        if machine.is_none_or(str::is_empty) || !self.permission_mode_is_fleet()? {
            return Ok(None);
        }
        let fleet = self.current_fleet()?;
        let ready =
            fleet_secret_records_ready(self, &fleet)? && !computer_was_removed(self.connection())?;
        Ok(ready.then_some(fleet))
    }

    pub(in crate::store) fn shown_retirement<'a>(
        &self,
        store: &'a EncryptedStore,
        machine: Option<&str>,
        queried: &[ShownGroup],
        statuses: &BTreeMap<RecordKey, ShownStatus>,
    ) -> rusqlite::Result<Option<ShownRetirement<'a>>> {
        if !statuses
            .values()
            .any(|status| *status == ShownStatus::Ended)
        {
            return Ok(None);
        }
        let Some(fleet) = self.shown_page_fleet(machine)? else {
            return Ok(None);
        };
        let projection = store.lock_shown();
        let mut ended = Vec::new();
        for group in queried {
            if group.can_query()
                && group
                    .members
                    .iter()
                    .all(|m| statuses.contains_key(&m.grant.key))
                && projection.matches_group(&fleet, group)
            {
                ended.extend(group.members.iter().filter_map(|member| {
                    let key = &member.grant.key;
                    (statuses.get(key) == Some(&ShownStatus::Ended))
                        .then(|| (fleet.clone(), key.clone()))
                }));
            }
        }
        Ok((!ended.is_empty()).then_some(ShownRetirement { projection, ended }))
    }

    /// Checked identities win across fleets. The inert-copy index starts with fleet and
    /// target, so checking IDs separately would scan it once per candidate group.
    fn checked_shown_ids(&self, ids: &[&str]) -> rusqlite::Result<BTreeSet<String>> {
        let mut stmt = self.connection().prepare(
            "WITH candidates(id) AS (SELECT value FROM json_each(?1))
             SELECT grant_id FROM first_verified_fleet WHERE grant_id IN candidates
             UNION SELECT grant_id FROM fleet_accepted_grants WHERE grant_id IN candidates
             UNION SELECT revoke_id FROM fleet_record_removals WHERE revoke_id IN candidates
             UNION SELECT record_id FROM fleet_secret_inert_copies WHERE record_id IN candidates",
        )?;
        let ids = serde_json::to_string(ids)
            .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
        let rows = stmt.query_map([ids], |row| row.get(0))?;
        rows.collect()
    }

    pub(crate) fn drop_shown_delivery(&self, fleet: &str, key: &RecordKey) {
        self.vault().lock_shown().remove(fleet, key);
    }

    pub(crate) fn shown_groups(
        &self,
        machine: Option<&str>,
        now: u64,
    ) -> rusqlite::Result<Vec<ShownGroup>> {
        let Some(fleet) = self.shown_page_fleet(machine)? else {
            return Ok(Vec::new());
        };
        self.shown_groups_in(&fleet, machine, now, None)
    }

    pub(in crate::store) fn shown_group_for_revoke(
        &self,
        machine: Option<&str>,
        now: u64,
        id: &str,
    ) -> rusqlite::Result<Option<ShownGroup>> {
        let Some(fleet) = self.shown_page_fleet(machine)? else {
            return Ok(None);
        };
        Ok(self.shown_groups_in(&fleet, machine, now, Some(id))?.pop())
    }

    fn shown_groups_in(
        &self,
        fleet: &str,
        machine: Option<&str>,
        now: u64,
        id: Option<&str>,
    ) -> rusqlite::Result<Vec<ShownGroup>> {
        let groups = {
            let projection = self.vault().lock_shown();
            match id {
                Some(id) => projection
                    .groups
                    .get(&(fleet.to_owned(), id.to_owned()))
                    .map(ranked_digests)
                    .into_iter()
                    .collect(),
                None => projection.groups(fleet),
            }
        };
        if groups.is_empty() {
            return Ok(Vec::new());
        }
        let signers = self.non_unknown_shown_signers()?;
        let cancels = CheckedShownCancels::read(self, fleet)?;
        let ids: Vec<_> = groups.iter().map(|g| g[0].key.id.as_str()).collect();
        let checked_ids = self.checked_shown_ids(&ids)?;
        Ok(groups
            .into_iter()
            .map(|digests| {
                let checked = checked_ids.contains(&digests[0].key.id);
                let members = digests
                    .into_iter()
                    .map(|grant| {
                        let locally_eligible = !checked
                            && Some(grant.target.as_str()) != machine
                            && grant.unexpired(now)
                            && !signers.contains(&grant.signer)
                            && !cancels.covers(
                                &grant.target,
                                &grant.key.id,
                                &grant.row_key,
                                &grant.action_id,
                            );
                        ShownMember {
                            grant,
                            locally_eligible,
                        }
                    })
                    .collect();
                ShownGroup { members }
            })
            .collect())
    }
}

#[cfg(test)]
#[path = "store_fleet_shown_tests.rs"]
mod tests;
