//! Acceptance decisions over usable recovery lock entries and verified peer reports.

use super::lock_entry::{InvalidLockEntry, LockEntry, LockPublicHalves, VerifiedLockEntry};
use super::lock_row::{LockVerdict, LockVerdictReason, RecoveryLockRow};
use super::{recovery_key_id, RecoveryKey};
use crate::federation::is_lower_hex_sha256;
use std::collections::{hash_map::Entry, HashMap};

/// A paired vault's verified current id and the digest it reports for that id.
pub struct LockPeer<'a> {
    pub recovery_key_id: Option<&'a str>,
    pub halves_sha256: Option<&'a str>,
}

#[derive(Default)]
pub struct LockPeerSnapshot<'a> {
    /// `None` means the list has not loaded, not that it is empty.
    pub paired_computers: Option<usize>,
    pub complete: bool,
    pub peers: &'a [LockPeer<'a>],
}

impl LockPeerSnapshot<'_> {
    fn is_complete(&self) -> bool {
        self.paired_computers.is_some() && self.complete
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum LockAction {
    AcceptNewest,
    Wait(LockEntry),
    Neither,
}

/// What to accept or retain for a person's decision. The caller applies the plan
/// under the recovery change lock; computing it changes neither the row nor files.
#[derive(Debug)]
pub struct LockSyncPlan {
    pub newest: Option<VerifiedLockEntry>,
    pub action: LockAction,
    pub verdict: Option<LockVerdict>,
}

pub fn plan_lock_sync(
    account_id: &str,
    entries: &[LockEntry],
    own_key: Option<&RecoveryKey>,
    row: Option<&RecoveryLockRow>,
    peers: &LockPeerSnapshot<'_>,
) -> Result<LockSyncPlan, InvalidLockEntry> {
    let accepted = verified_accepted(account_id, row)?;
    let mut history = UsableHistory::new(account_id, entries);
    let Some(newest) = history.entries.last() else {
        return Ok(LockSyncPlan {
            newest: None,
            action: LockAction::Neither,
            verdict: None,
        });
    };

    let digest = newest.link().body_sha256;
    let (action, verdict) = match matches_own_key(newest, own_key)? {
        Some(true) => (LockAction::AcceptNewest, None),
        Some(false) => (LockAction::Neither, Some(LockVerdictReason::OwnKeyDiffers)),
        None => assess_history(newest, &history, accepted.as_ref(), row, peers),
    };
    Ok(LockSyncPlan {
        newest: history.entries.pop(),
        action,
        verdict: verdict.map(|reason| LockVerdict {
            entry_sha256: digest,
            reason,
        }),
    })
}

fn assess_history(
    newest: &VerifiedLockEntry,
    history: &UsableHistory,
    accepted: Option<&VerifiedLockEntry>,
    row: Option<&RecoveryLockRow>,
    peers: &LockPeerSnapshot<'_>,
) -> (LockAction, Option<LockVerdictReason>) {
    if !peers.is_complete() {
        if let Some((row, verdict)) = row
            .and_then(|row| row.verdict.as_ref().map(|verdict| (row, verdict)))
            .filter(|(_, verdict)| verdict.entry_sha256 == newest.link().body_sha256)
        {
            // A partial view cannot undo a decision made with the peers' reports.
            let action = row
                .waiting
                .clone()
                .map_or(LockAction::Neither, LockAction::Wait);
            return (action, Some(verdict.reason));
        }
        if accepted.is_none() && peers.paired_computers != Some(0) {
            return (LockAction::Neither, None);
        }
    }

    let reports = PeerReports::for_entry(newest, peers);
    let accept = if reports.needs_vouch(newest, accepted) {
        if !reports.vouches(peers) {
            return (
                LockAction::Neither,
                Some(LockVerdictReason::KnownIdOtherHalves),
            );
        }
        // A peer report matching these halves allows confirmation, not automatic
        // acceptance, even when the entry has a signed link.
        false
    } else if let Some(accepted) = accepted {
        (newest.recovery_key_id() == accepted.recovery_key_id()
            && newest.halves() == accepted.halves())
            || history.proves_descent(newest, accepted)
    } else {
        !reports.differs_id
    };
    if accept {
        (LockAction::AcceptNewest, None)
    } else {
        (
            LockAction::Wait(newest.entry().clone()),
            Some(LockVerdictReason::EntryWaits),
        )
    }
}

/// Recheck the entry after approval, once the caller has matched the waiting pair.
/// Its previously checked history links do not need to be supplied again.
pub fn check_lock_confirmation_entry(
    account_id: &str,
    entry: &LockEntry,
    own_key: Option<&RecoveryKey>,
    row: &RecoveryLockRow,
    peers: &LockPeerSnapshot<'_>,
) -> Result<VerifiedLockEntry, InvalidLockEntry> {
    let entry = entry.validate(account_id)?;
    let accepted = verified_accepted(account_id, Some(row))?;
    let matches = if let Some(matches) = matches_own_key(&entry, own_key)? {
        matches
    } else {
        let reports = PeerReports::for_entry(&entry, peers);
        !reports.needs_vouch(&entry, accepted.as_ref()) || reports.vouches(peers)
    };
    matches.then_some(entry).ok_or(InvalidLockEntry)
}

fn verified_accepted(
    account_id: &str,
    row: Option<&RecoveryLockRow>,
) -> Result<Option<VerifiedLockEntry>, InvalidLockEntry> {
    if row.is_some_and(|row| row.account_id != account_id) {
        return Err(InvalidLockEntry);
    }
    row.and_then(|row| row.accepted.as_ref())
        .map(|entry| entry.verified(account_id))
        .transpose()
}

fn matches_own_key(
    entry: &VerifiedLockEntry,
    own_key: Option<&RecoveryKey>,
) -> Result<Option<bool>, InvalidLockEntry> {
    own_key
        .filter(|key| recovery_key_id(key) == entry.recovery_key_id())
        .map(|key| LockPublicHalves::derive(key).map(|halves| halves == *entry.halves()))
        .transpose()
}

#[derive(Default)]
struct PeerReports {
    differs_id: bool,
    differs_halves: bool,
    matches_halves: bool,
}

impl PeerReports {
    fn for_entry(entry: &VerifiedLockEntry, peers: &LockPeerSnapshot<'_>) -> Self {
        let mut reports = Self::default();
        if peers.paired_computers == Some(0) {
            return reports;
        }
        let digest = entry.halves().halves_sha256();
        for peer in peers.peers {
            let Some(id) = peer.recovery_key_id else {
                continue;
            };
            if id != entry.recovery_key_id() {
                reports.differs_id = true;
            } else if let Some(reported) = peer.halves_sha256.filter(|sha| is_lower_hex_sha256(sha))
            {
                reports.matches_halves |= reported == digest;
                reports.differs_halves |= reported != digest;
            }
        }
        reports
    }

    fn needs_vouch(&self, entry: &VerifiedLockEntry, accepted: Option<&VerifiedLockEntry>) -> bool {
        self.differs_halves
            || accepted.is_some_and(|accepted| {
                accepted.recovery_key_id() == entry.recovery_key_id()
                    && accepted.halves() != entry.halves()
            })
    }

    fn vouches(&self, peers: &LockPeerSnapshot<'_>) -> bool {
        peers.is_complete() && self.matches_halves && !self.differs_halves
    }
}

struct UsableHistory {
    entries: Vec<VerifiedLockEntry>,
    by_digest: HashMap<[u8; 32], usize>,
}

impl UsableHistory {
    fn new(account_id: &str, entries: &[LockEntry]) -> Self {
        let mut history = Self {
            entries: Vec::new(),
            by_digest: HashMap::new(),
        };
        for entry in entries
            .iter()
            .filter_map(|entry| entry.validate(account_id).ok())
        {
            if let Entry::Vacant(slot) = history.by_digest.entry(entry.link().body_sha256) {
                slot.insert(history.entries.len());
                history.entries.push(entry);
            }
        }
        history
    }

    fn proves_descent<'a>(
        &'a self,
        mut entry: &'a VerifiedLockEntry,
        accepted: &VerifiedLockEntry,
    ) -> bool {
        // A walk that keeps going past the number of usable entries cannot reach
        // the accepted body. Do not rely on the order of the list to stop it.
        for _ in 0..self.entries.len() {
            let Some(previous) = entry.link().previous_sha256 else {
                return false;
            };
            if previous == accepted.link().body_sha256 {
                return entry.verify_previous(accepted);
            }
            let Some(&index) = self.by_digest.get(&previous) else {
                return false;
            };
            let parent = &self.entries[index];
            if !entry.verify_previous(parent) {
                return false;
            }
            entry = parent;
        }
        false
    }
}

#[cfg(test)]
#[path = "lock_acceptance_tests.rs"]
mod tests;
