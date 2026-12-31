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
pub(crate) enum LockAction {
    AcceptNewest,
    Wait(LockEntry),
    Neither,
}

pub struct LockSyncInput<'a> {
    pub account_id: &'a str,
    pub entries: &'a [LockEntry],
    pub copy_recovery_key_id: Option<&'a str>,
    pub can_add: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockSyncState {
    WrongEntry,
    NeedsPerson,
    Waiting,
    Covered,
}

impl LockSyncState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WrongEntry => "wrong_entry",
            Self::NeedsPerson => "needs_person",
            Self::Waiting => "waiting",
            Self::Covered => "covered",
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct LockSyncResult {
    pub state: LockSyncState,
    pub opens_with: Vec<String>,
    pub add: Option<LockEntry>,
}

/// A decision over one snapshot. Planning does not change the row or files.
#[derive(Debug)]
pub(crate) struct LockSyncPlan {
    pub newest: Option<VerifiedLockEntry>,
    pub action: LockAction,
    pub verdict: Option<LockVerdict>,
    pub peer_contradicts_accepted: bool,
    pub prepared: Option<LockEntry>,
    pub add: Option<LockEntry>,
    accepted_contradicted: bool,
    copy_needs_entry: bool,
}

impl LockSyncPlan {
    pub fn state(&self, good_lock_file: bool) -> LockSyncState {
        use LockSyncState::*;

        match self.verdict.as_ref().map(|verdict| verdict.reason) {
            Some(LockVerdictReason::OwnKeyDiffers | LockVerdictReason::PeerDiffers) => WrongEntry,
            _ if self.accepted_contradicted && !matches!(self.action, LockAction::Wait(_)) => {
                WrongEntry
            }
            Some(LockVerdictReason::EntryWaits | LockVerdictReason::KnownIdOtherHalves) => {
                NeedsPerson
            }
            None if self.action == LockAction::AcceptNewest
                && !self.copy_needs_entry
                && good_lock_file =>
            {
                Covered
            }
            None => Waiting,
        }
    }
}

pub(crate) fn plan_lock_sync(
    input: &LockSyncInput<'_>,
    own_key: Option<&RecoveryKey>,
    row: Option<&RecoveryLockRow>,
    peers: &LockPeerSnapshot<'_>,
) -> Result<LockSyncPlan, InvalidLockEntry> {
    let accepted = verified_accepted(input.account_id, row)?;
    let own = own_key.map(OwnLockKey::new).transpose()?;
    let mut history = UsableHistory::new(input.account_id, input.entries);
    let newest = history.entries.last();
    let (contradiction, peer_contradicts) =
        accepted_contradiction(accepted.as_ref(), own.as_ref(), row, peers);
    let (action, mut verdict) = match newest {
        Some(newest) => match own.as_ref().and_then(|own| own.matches(newest)) {
            Some(true) => (LockAction::AcceptNewest, None),
            Some(false) => (
                LockAction::Neither,
                Some(verdict_for(newest, LockVerdictReason::OwnKeyDiffers)),
            ),
            None => assess_history(
                newest,
                &history,
                accepted.as_ref(),
                own.as_ref(),
                row,
                peers,
                contradiction,
            ),
        },
        None => (LockAction::Neither, None),
    };
    let accepts = action == LockAction::AcceptNewest;
    let replacing = accepts
        && newest.map(|entry| entry.link().body_sha256)
            != accepted.as_ref().map(|entry| entry.link().body_sha256);
    if matches!(action, LockAction::Neither) && verdict.is_none() {
        verdict = accepted
            .as_ref()
            .zip(contradiction)
            .map(|(entry, reason)| verdict_for(entry, reason));
    }
    let kept = if accepts { newest } else { accepted.as_ref() };
    let prepared = own
        .as_ref()
        .map(|own| history.prepare_offer(input.account_id, own, kept, row.filter(|_| !replacing)))
        .transpose()?
        .flatten();
    let add = prepared
        .as_ref()
        .filter(|_| {
            input.can_add
                && own
                    .as_ref()
                    .is_some_and(|own| Some(own.id.as_str()) == input.copy_recovery_key_id)
        })
        .cloned();
    let copy_needs_entry = input
        .copy_recovery_key_id
        .is_some_and(|id| newest.is_none_or(|entry| entry.recovery_key_id() != id));
    Ok(LockSyncPlan {
        newest: history.entries.pop(),
        action,
        verdict,
        peer_contradicts_accepted: !accepts && peer_contradicts,
        prepared,
        add,
        accepted_contradicted: !accepts && contradiction.is_some(),
        copy_needs_entry,
    })
}

fn verdict_for(entry: &VerifiedLockEntry, reason: LockVerdictReason) -> LockVerdict {
    LockVerdict {
        entry_sha256: entry.link().body_sha256,
        reason,
    }
}

fn assess_history(
    newest: &VerifiedLockEntry,
    history: &UsableHistory,
    accepted: Option<&VerifiedLockEntry>,
    own: Option<&OwnLockKey<'_>>,
    row: Option<&RecoveryLockRow>,
    peers: &LockPeerSnapshot<'_>,
    contradiction: Option<LockVerdictReason>,
) -> (LockAction, Option<LockVerdict>) {
    if !peers.is_complete() {
        if let Some((row, verdict)) = row
            .and_then(|row| row.verdict.as_ref().map(|verdict| (row, verdict)))
            .filter(|(_, verdict)| verdict.entry_sha256 == newest.link().body_sha256)
        {
            // Keep the earlier decision for this body. Confirmation still needs
            // to check the current evidence, including any new contradiction.
            let action = row
                .waiting
                .clone()
                .map_or(LockAction::Neither, LockAction::Wait);
            return (action, Some(verdict.clone()));
        }
        if accepted.is_none()
            && peers.paired_computers != Some(0)
            && !history.proves_descent(newest, None, own)
        {
            return (LockAction::Neither, None);
        }
    }

    let reports = PeerReports::for_entry(newest, peers);
    let accept = if reports.needs_vouch(newest, accepted) {
        if !reports.vouches(peers) {
            return (
                LockAction::Neither,
                contradiction
                    .is_none()
                    .then(|| verdict_for(newest, LockVerdictReason::KnownIdOtherHalves)),
            );
        }
        // A peer report matching these halves allows confirmation, not automatic
        // acceptance, even when the entry has a signed link.
        false
    } else if let Some(accepted) = accepted {
        let trusted = contradiction.is_none().then_some(accepted);
        let proves_descent = history.proves_descent(newest, trusted, own);
        if !proves_descent && contradiction.is_some() && !reports.vouches(peers) {
            return (LockAction::Neither, None);
        }
        proves_descent
            || trusted.is_some_and(|accepted| {
                newest.recovery_key_id() == accepted.recovery_key_id()
                    && newest.halves() == accepted.halves()
            })
    } else if history.proves_descent(newest, None, own) {
        true
    } else {
        !reports.differs_id
    };
    if accept {
        (LockAction::AcceptNewest, None)
    } else {
        (
            LockAction::Wait(newest.entry().clone()),
            Some(verdict_for(newest, LockVerdictReason::EntryWaits)),
        )
    }
}

/// Check the current keys after the caller validates the waiting entry and
/// matches the pair. The previously checked history links aren't needed again.
pub fn check_lock_confirmation_entry(
    entry: &VerifiedLockEntry,
    own_key: Option<&RecoveryKey>,
    row: &RecoveryLockRow,
    peers: &LockPeerSnapshot<'_>,
) -> Result<(), InvalidLockEntry> {
    let accepted = verified_accepted(entry.account_id(), Some(row))?;
    let own = own_key.map(OwnLockKey::new).transpose()?;
    let matches = if let Some(matches) = own.as_ref().and_then(|own| own.matches(entry)) {
        matches
    } else {
        let reports = PeerReports::for_entry(entry, peers);
        let (contradiction, _) =
            accepted_contradiction(accepted.as_ref(), own.as_ref(), Some(row), peers);
        // A waiting entry that needed a peer's support must not become easier
        // to confirm just because that peer is no longer paired.
        (!reports.needs_vouch(entry, accepted.as_ref())
            && contradiction.is_none()
            && !row.peer_contradicts_accepted)
            || reports.vouches(peers)
    };
    matches.then_some(()).ok_or(InvalidLockEntry)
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

fn accepted_contradiction(
    accepted: Option<&VerifiedLockEntry>,
    own: Option<&OwnLockKey<'_>>,
    row: Option<&RecoveryLockRow>,
    peers: &LockPeerSnapshot<'_>,
) -> (Option<LockVerdictReason>, bool) {
    let Some(accepted) = accepted else {
        return (None, false);
    };
    let own_match = own.and_then(|own| own.matches(accepted));
    if own_match == Some(true) {
        return (None, false);
    }
    let peer = PeerReports::for_entry(accepted, peers).differs_halves
        || (!peers.is_complete() && row.is_some_and(|row| row.peer_contradicts_accepted));
    let reason = if own_match == Some(false) {
        Some(LockVerdictReason::OwnKeyDiffers)
    } else {
        peer.then_some(LockVerdictReason::PeerDiffers)
    };
    (reason, peer)
}

struct OwnLockKey<'a> {
    key: &'a RecoveryKey,
    id: String,
    halves: LockPublicHalves,
}

impl<'a> OwnLockKey<'a> {
    fn new(key: &'a RecoveryKey) -> Result<Self, InvalidLockEntry> {
        Ok(Self {
            key,
            id: recovery_key_id(key),
            halves: LockPublicHalves::derive(key)?,
        })
    }

    fn matches(&self, entry: &VerifiedLockEntry) -> Option<bool> {
        (self.id == entry.recovery_key_id()).then(|| self.halves == *entry.halves())
    }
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
        accepted: Option<&VerifiedLockEntry>,
        own: Option<&OwnLockKey<'_>>,
    ) -> bool {
        // A walk that keeps going past the number of usable entries cannot reach
        // the accepted body. Do not rely on the order of the list to stop it.
        for _ in 0..self.entries.len() {
            let Some(previous) = entry.link().previous_sha256 else {
                return false;
            };
            if let Some(accepted) = accepted.filter(|entry| entry.link().body_sha256 == previous) {
                return entry.verify_previous(accepted);
            }
            let Some(&index) = self.by_digest.get(&previous) else {
                return false;
            };
            let parent = &self.entries[index];
            if !entry.verify_previous(parent) {
                return false;
            }
            if own.is_some_and(|own| own.matches(parent) == Some(true)) {
                return true;
            }
            entry = parent;
        }
        false
    }

    fn prepare_offer(
        &self,
        account_id: &str,
        own: &OwnLockKey<'_>,
        accepted: Option<&VerifiedLockEntry>,
        row: Option<&RecoveryLockRow>,
    ) -> Result<Option<LockEntry>, InvalidLockEntry> {
        if self
            .entries
            .last()
            .is_some_and(|newest| own.matches(newest) == Some(true))
        {
            return Ok(None);
        }
        if let Some(prepared) = row.and_then(|row| row.prepared.as_ref()) {
            if let Ok(verified) = prepared.validate(account_id) {
                if own.matches(&verified) == Some(true)
                    && !self.by_digest.contains_key(&verified.link().body_sha256)
                {
                    // This may contain a signature made just before the old key was replaced.
                    return Ok(Some(prepared.clone()));
                }
            }
        }
        let predecessors = accepted
            .filter(|entry| entry.held_by(own.key))
            .into_iter()
            .chain(
                self.entries
                    .iter()
                    .rev()
                    .filter(|entry| own.matches(entry) == Some(true)),
            );
        for previous in predecessors.map(Some).chain(std::iter::once(None)) {
            let entry = LockEntry::build(account_id, own.key, previous, previous.map(|_| own.key))?;
            let digest = entry.validate(account_id)?.link().body_sha256;
            // A reoffered body would be ignored at its new position. If the preferred
            // link would repeat one, try extending the latest usable entry for our key.
            if !self.by_digest.contains_key(&digest) {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
#[path = "lock_acceptance_tests.rs"]
mod tests;
