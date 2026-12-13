use std::collections::BTreeMap;

use cortexkit_fleet_records::result::State;

use super::{FleetReport, Recheck, ReportSink};
use crate::store::fleet_records::{
    FleetRecordTransaction, RecordAnswer, RecordKey, ReportedAnswer,
};

#[derive(Default)]
pub(super) struct Dispatch {
    seq: u64,
    outstanding: BTreeMap<RecordKey, (u64, bool)>,
}

impl Dispatch {
    pub fn plan(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        fleet: &str,
        trigger: Recheck,
    ) -> rusqlite::Result<Batch> {
        let mut batch = Batch {
            seq: self.seq,
            outstanding: self.outstanding.clone(),
            reports: Vec::new(),
        };
        let rows = tx.held_records()?;
        batch.outstanding.retain(|key, _| {
            rows.iter()
                .any(|row| &row.header.key == key && reportable(fleet, row))
        });
        for row in rows {
            if !reportable(fleet, &row) {
                continue;
            }
            let key = row.header.key;
            let report = ReportedAnswer {
                fleet_id: (!fleet.is_empty()).then(|| fleet.to_owned()),
                answer: result_answer(&row.answer),
            };
            let pending = batch
                .outstanding
                .get(&key)
                .is_some_and(|(_, failed)| *failed);
            if row.last_reported.as_ref() == Some(&report)
                && !matches!(trigger, Recheck::Startup | Recheck::Adopted)
                && !(trigger == Recheck::Retry && pending)
            {
                continue;
            }
            if !tx.note_projected_report(&key, &row.answer, &report)? {
                return Err(rusqlite::Error::InvalidQuery);
            }
            batch.seq = batch
                .seq
                .checked_add(1)
                .ok_or(rusqlite::Error::InvalidQuery)?;
            batch.outstanding.insert(key.clone(), (batch.seq, false));
            batch.reports.push(FleetReport {
                key,
                answer: report.answer,
                seq: batch.seq,
            });
        }
        Ok(batch)
    }

    pub fn send(&mut self, batch: Batch, sink: &dyn ReportSink) {
        self.seq = batch.seq;
        self.outstanding = batch.outstanding;
        for report in batch.reports {
            sink.enqueue(report);
        }
    }

    pub fn complete(&mut self, key: &RecordKey, seq: u64, delivered: bool) {
        if let Some((latest, failed)) = self.outstanding.get_mut(key) {
            if *latest == seq {
                if delivered {
                    self.outstanding.remove(key);
                } else {
                    *failed = true;
                }
            }
        }
    }

    pub fn has_failed(&self) -> bool {
        self.outstanding.values().any(|(_, failed)| *failed)
    }
}

pub(super) struct Batch {
    seq: u64,
    outstanding: BTreeMap<RecordKey, (u64, bool)>,
    reports: Vec<FleetReport>,
}

fn reportable(fleet: &str, row: &crate::store::fleet_records::HeldRecord) -> bool {
    !fleet.is_empty()
        && fleet == row.header.fleet_id
        && row.answer.reason.as_deref() != Some("fleet_mismatch")
}

/// Project the local reason into a pair accepted by the pinned result schema.
pub(super) fn result_answer(local: &RecordAnswer) -> RecordAnswer {
    let (state, reason) = match local.reason.as_deref() {
        None => (State::Applied, None),
        Some("keybook_unavailable" | "vocabulary_unknown") => {
            (State::Waiting, Some("guard_unavailable"))
        }
        Some("signer_unknown") => (State::Waiting, Some("signer_unknown")),
        Some("cancelled") => (State::Removed, None),
        Some("expired") => (State::Expired, None),
        Some("replaced") => (State::Superseded, None),
        Some(code) => (State::Refused, Some(code)),
    };
    RecordAnswer {
        state,
        reason: reason.map(str::to_owned),
        superseded_by: local.superseded_by.clone(),
    }
}
