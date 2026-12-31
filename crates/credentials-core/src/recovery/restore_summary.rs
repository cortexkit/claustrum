//! Bounded, redacted results shared by restore classification and receipt replay.

use crate::store::module_secrets::ModuleSecretOwner;
use std::{collections::BTreeSet, fmt};

#[path = "restore_summary_codec.rs"]
mod codec;
#[cfg(test)]
#[path = "restore_summary_tests.rs"]
mod tests;

const MAX_RESTORE_SUMMARY_ENTRIES: usize = 256;

/// Types are declared in the order used to break ties in the result list.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RestoreItemType {
    StaticKey,
    ChatKey,
    SavedSecret,
    ModuleItem,
    OtherCredential,
    SignIn,
}

impl RestoreItemType {
    const ALL: [Self; 6] = [
        Self::StaticKey,
        Self::ChatKey,
        Self::SavedSecret,
        Self::ModuleItem,
        Self::OtherCredential,
        Self::SignIn,
    ];

    fn table(self) -> usize {
        match self {
            Self::StaticKey | Self::ChatKey | Self::OtherCredential | Self::SignIn => 0,
            Self::SavedSecret => 1,
            Self::ModuleItem => 2,
        }
    }
}

/// Outcomes are declared in the order in which the result lists them.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RestoreOutcome {
    Damaged,
    ChatKeyConflict,
    Skipped,
    AlreadyHere,
    /// In check mode, an item that would be restored.
    Restored,
}

impl RestoreOutcome {
    const ALL: [Self; 5] = [
        Self::Damaged,
        Self::ChatKeyConflict,
        Self::Skipped,
        Self::AlreadyHere,
        Self::Restored,
    ];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreReason {
    Unreadable,
    NotPortable,
    NotActive,
    ModuleNameNotAllowed,
    ModuleFull,
    SecretsHomeElsewhere,
    NotAcceptedHere,
    SignInAgain,
}

type Decision = (RestoreOutcome, Option<RestoreReason>);

// The receipt stores counts in this order and uses these indexes for entries.
const DECISIONS: [Decision; 11] = {
    use RestoreOutcome::*;
    use RestoreReason::*;
    [
        (Damaged, Some(Unreadable)),
        (ChatKeyConflict, None),
        (Skipped, Some(NotPortable)),
        (Skipped, Some(NotActive)),
        (Skipped, Some(ModuleNameNotAllowed)),
        (Skipped, Some(ModuleFull)),
        (Skipped, Some(SecretsHomeElsewhere)),
        (Skipped, Some(NotAcceptedHere)),
        (AlreadyHere, None),
        (Restored, None),
        (Skipped, Some(SignInAgain)),
    ]
};

type Counts = [[u64; DECISIONS.len()]; RestoreItemType::ALL.len()];

fn legal(kind: RestoreItemType, (outcome, reason): Decision) -> bool {
    use RestoreItemType::*;
    use RestoreOutcome::*;
    use RestoreReason::*;
    match (outcome, reason) {
        (AlreadyHere | Restored, None) | (Skipped, Some(NotAcceptedHere)) => {
            kind != OtherCredential
        }
        (Damaged, Some(Unreadable)) | (Skipped, Some(NotActive)) => kind != StaticKey,
        (ChatKeyConflict, None) => kind == ChatKey,
        (Skipped, Some(NotPortable)) => matches!(kind, OtherCredential | SavedSecret | ModuleItem),
        (Skipped, Some(ModuleNameNotAllowed | ModuleFull)) => kind == ModuleItem,
        (Skipped, Some(SecretsHomeElsewhere)) => kind == SavedSecret,
        (Skipped, Some(SignInAgain)) => kind == SignIn,
        _ => false,
    }
}

fn listable((_, reason): Decision) -> bool {
    !matches!(
        reason,
        Some(RestoreReason::NotPortable | RestoreReason::ModuleNameNotAllowed)
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreSummaryEntry {
    kind: RestoreItemType,
    position: u64,
    decision: usize,
    chat_number: Option<u64>,
    module_id: Option<ModuleSecretOwner>,
}

impl RestoreSummaryEntry {
    pub fn item_type(&self) -> RestoreItemType {
        self.kind
    }

    /// One-based position in the source table, including rows not listed here.
    pub fn position(&self) -> u64 {
        self.position
    }

    pub fn outcome(&self) -> RestoreOutcome {
        DECISIONS[self.decision].0
    }

    pub fn reason(&self) -> Option<RestoreReason> {
        DECISIONS[self.decision].1
    }

    pub fn chat_number(&self) -> Option<u64> {
        self.chat_number
    }

    pub fn module_id(&self) -> Option<&str> {
        self.module_id.as_ref().map(ModuleSecretOwner::as_str)
    }

    fn order(&self) -> (RestoreOutcome, RestoreItemType, u64) {
        (self.outcome(), self.kind, self.position)
    }
}

/// Complete counts and the first identifiers in result order. It contains no run
/// context and no replay flag: a receipt returns the same summary as the original apply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreSummary {
    counts: Counts,
    entries: Vec<RestoreSummaryEntry>,
    omitted: u64,
    skipped: Option<RestoreSkipped>,
}

/// A run declined before any items were read. The earlier key may not be identifiable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreSkipped {
    needs_key_id: Option<String>,
}

impl RestoreSkipped {
    pub fn needs_key_id(&self) -> Option<&str> {
        self.needs_key_id.as_deref()
    }
}

/// Counts for the restore preview and the tasks left after a successful import.
/// Never derive these from the bounded list of individual results.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreTotals {
    pub restored: u64,
    pub sign_in_again: u64,
    pub chat_key_conflict: u64,
    pub unreadable: u64,
    pub not_accepted: u64,
}

impl RestoreSummary {
    pub(crate) fn skip_earlier_key(
        needs_key_id: Option<&str>,
    ) -> Result<Self, RestoreSummaryError> {
        if needs_key_id.is_some_and(|id| !crate::federation::is_lower_hex_16_bytes(id)) {
            return Err(RestoreSummaryError);
        }
        Ok(Self {
            counts: Counts::default(),
            entries: Vec::new(),
            omitted: 0,
            skipped: Some(RestoreSkipped {
                needs_key_id: needs_key_id.map(str::to_owned),
            }),
        })
    }

    pub fn skipped(&self) -> Option<&RestoreSkipped> {
        self.skipped.as_ref()
    }

    pub fn totals(&self) -> RestoreTotals {
        use RestoreOutcome::*;
        use RestoreReason::*;
        let mut totals = RestoreTotals::default();
        // The summary validates the sum of all counters at construction and on replay.
        for kind in RestoreItemType::ALL {
            totals.restored += self.count(kind, Restored, None);
            totals.unreadable += self.count(kind, Damaged, Some(Unreadable));
            totals.not_accepted += self.count(kind, Skipped, Some(NotAcceptedHere));
        }
        totals.not_accepted += self.count(RestoreItemType::ModuleItem, Skipped, Some(ModuleFull))
            + self.count(
                RestoreItemType::SavedSecret,
                Skipped,
                Some(SecretsHomeElsewhere),
            );
        totals.sign_in_again = self.count(RestoreItemType::SignIn, Skipped, Some(SignInAgain));
        totals.chat_key_conflict = self.count(RestoreItemType::ChatKey, ChatKeyConflict, None);
        totals
    }

    pub fn count(
        &self,
        item_type: RestoreItemType,
        outcome: RestoreOutcome,
        reason: Option<RestoreReason>,
    ) -> u64 {
        DECISIONS
            .iter()
            .position(|decision| *decision == (outcome, reason))
            .map_or(0, |index| self.counts[item_type as usize][index])
    }

    pub fn entries(&self) -> &[RestoreSummaryEntry] {
        &self.entries
    }

    pub fn omitted(&self) -> u64 {
        self.omitted
    }

    fn tally(&self) -> Result<([u64; 3], u64), RestoreSummaryError> {
        let mut table_counts = [0u64; 3];
        let mut listable_count = 0u64;
        for kind in RestoreItemType::ALL {
            for (index, decision) in DECISIONS.into_iter().enumerate() {
                let count = self.counts[kind as usize][index];
                if count != 0 && !legal(kind, decision) {
                    return Err(RestoreSummaryError);
                }
                let total = &mut table_counts[kind.table()];
                *total = total.checked_add(count).ok_or(RestoreSummaryError)?;
                if listable(decision) {
                    listable_count = listable_count
                        .checked_add(count)
                        .ok_or(RestoreSummaryError)?;
                }
            }
        }
        table_counts
            .into_iter()
            .try_fold(0u64, u64::checked_add)
            .ok_or(RestoreSummaryError)?;
        Ok((table_counts, listable_count))
    }

    fn validate_entries(
        &self,
        table_counts: [u64; 3],
        listable_count: u64,
    ) -> Result<(), RestoreSummaryError> {
        let expected_len = listable_count.min(MAX_RESTORE_SUMMARY_ENTRIES as u64);
        if self.entries.len() as u64 != expected_len
            || self.omitted != listable_count - expected_len
        {
            return Err(RestoreSummaryError);
        }

        let mut previous = None;
        let mut positions = BTreeSet::new();
        let mut listed = [[0u64; DECISIONS.len()]; RestoreItemType::ALL.len()];
        for entry in &self.entries {
            let kind = entry.kind;
            let decision = DECISIONS[entry.decision];
            let table = kind.table();
            let order = entry.order();
            if !legal(kind, decision)
                || !listable(decision)
                || entry.position == 0
                || entry.position > table_counts[table]
                || previous.is_some_and(|last| last >= order)
                || !positions.insert((table, entry.position))
                || (kind != RestoreItemType::ChatKey && entry.chat_number.is_some())
                || entry.module_id.as_ref().is_some_and(|owner| {
                    kind != RestoreItemType::ModuleItem || !module_detail_allowed(owner)
                })
            {
                return Err(RestoreSummaryError);
            }
            previous = Some(order);
            let count = &mut listed[kind as usize][entry.decision];
            *count += 1; // The entry list is bounded above.
            if *count > self.counts[kind as usize][entry.decision] {
                return Err(RestoreSummaryError);
            }
        }

        // A lower-priority group cannot use a slot if a higher-priority one is still
        // missing an identifier. Skipped reasons share priority within each type.
        let mut remaining = expected_len;
        for outcome in RestoreOutcome::ALL {
            for kind in RestoreItemType::ALL {
                let mut available = 0u64;
                let mut present = 0u64;
                for (index, decision) in DECISIONS.into_iter().enumerate() {
                    if decision.0 == outcome && listable(decision) {
                        available = available
                            .checked_add(self.counts[kind as usize][index])
                            .ok_or(RestoreSummaryError)?;
                        present += listed[kind as usize][index];
                    }
                }
                let expected = available.min(remaining);
                if present != expected {
                    return Err(RestoreSummaryError);
                }
                remaining -= expected;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RestoreSummaryError;

impl fmt::Display for RestoreSummaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid restore summary")
    }
}

impl std::error::Error for RestoreSummaryError {}

pub(crate) enum RestoreEntryDetail<'a> {
    None,
    ChatNumber(u64),
    ModuleId(&'a ModuleSecretOwner),
}

#[derive(Default)]
pub(crate) struct RestoreSummaryBuilder {
    counts: Counts,
    entries: Vec<RestoreSummaryEntry>,
}

impl RestoreSummaryBuilder {
    /// Count one source row. The caller visits each row exactly once.
    pub(crate) fn record(
        &mut self,
        item_type: RestoreItemType,
        position: u64,
        outcome: RestoreOutcome,
        reason: Option<RestoreReason>,
        detail: RestoreEntryDetail<'_>,
    ) -> Result<(), RestoreSummaryError> {
        let decision = (outcome, reason);
        let index = DECISIONS
            .iter()
            .position(|candidate| *candidate == decision)
            .ok_or(RestoreSummaryError)?;
        let detail_allowed = match detail {
            RestoreEntryDetail::None => true,
            RestoreEntryDetail::ChatNumber(_) => item_type == RestoreItemType::ChatKey,
            RestoreEntryDetail::ModuleId(owner) => {
                item_type == RestoreItemType::ModuleItem && module_detail_allowed(owner)
            }
        };
        if position == 0 || !legal(item_type, decision) || !detail_allowed {
            return Err(RestoreSummaryError);
        }

        let list_position = if listable(decision) {
            match self
                .entries
                .binary_search_by_key(&(outcome, item_type, position), RestoreSummaryEntry::order)
            {
                Ok(_) => return Err(RestoreSummaryError),
                Err(index) => Some(index),
            }
        } else {
            None
        };
        let count = &mut self.counts[item_type as usize][index];
        *count = count.checked_add(1).ok_or(RestoreSummaryError)?;
        if let Some(list_position) =
            list_position.filter(|index| *index < MAX_RESTORE_SUMMARY_ENTRIES)
        {
            let (chat_number, module_id) = match detail {
                RestoreEntryDetail::None => (None, None),
                RestoreEntryDetail::ChatNumber(number) => (Some(number), None),
                RestoreEntryDetail::ModuleId(owner) => (None, Some(owner.clone())),
            };
            // Drop the lowest-priority identifier before inserting, so even a late
            // damaged row can be listed without ever retaining a 257th identifier.
            if self.entries.len() == MAX_RESTORE_SUMMARY_ENTRIES {
                self.entries.pop();
            }
            self.entries.insert(
                list_position,
                RestoreSummaryEntry {
                    kind: item_type,
                    position,
                    decision: index,
                    chat_number,
                    module_id,
                },
            );
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<RestoreSummary, RestoreSummaryError> {
        let mut summary = RestoreSummary {
            counts: self.counts,
            entries: self.entries,
            omitted: 0,
            skipped: None,
        };
        let (table_counts, listable) = summary.tally()?;
        summary.omitted = listable
            .checked_sub(summary.entries.len() as u64)
            .ok_or(RestoreSummaryError)?;
        summary.validate_entries(table_counts, listable)?;
        Ok(summary)
    }
}

fn module_detail_allowed(owner: &ModuleSecretOwner) -> bool {
    !matches!(owner.as_str(), "callosum" | "engram")
}
