use std::collections::BTreeMap;

use cortexkit_fleet_records::result::State;

use super::{FleetReport, Recheck, ReportSink};
use crate::store::fleet_records::{
    FleetRecordTransaction, HeldRecord, RecordAnswer, RecordKey, RecordPhase, ReportedAnswer,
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
        let mut batch = self.batch();
        let rows = tx.held_records()?;
        batch.outstanding.retain(|key, _| {
            rows.iter()
                .any(|row| &row.header.key == key && reportable(fleet, row))
        });
        for row in rows {
            if !reportable(fleet, &row) {
                continue;
            }
            let report = projected_report(fleet, &row);
            let pending = batch
                .outstanding
                .get(&row.header.key)
                .is_some_and(|(_, failed)| *failed);
            let refresh = matches!(trigger, Recheck::Startup | Recheck::Adopted)
                && row.answer.reason.as_deref() != Some("bound_to_other_agent");
            if row.last_reported.as_ref() == Some(&report)
                && !refresh
                && !(trigger == Recheck::Retry && pending)
            {
                continue;
            }
            batch.note(tx, &row, report)?;
        }
        Ok(batch)
    }

    pub fn plan_redelivery(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        fleet: &str,
        row: &HeldRecord,
        bytes: &[u8],
    ) -> rusqlite::Result<Option<Batch>> {
        if !reportable(fleet, row) {
            return Ok(None);
        }
        let report = projected_report(fleet, row);
        // Final answers alone do not prove that the signature was checked.
        let verified = match row.phase {
            RecordPhase::Accepted => true,
            RecordPhase::Final => matches!(
                row.answer.reason.as_deref(),
                Some("window_ended" | "issued_in_future" | "window_too_long")
            ),
            RecordPhase::Held => false,
        };
        let forced = verified
            && row.answer.state != State::Waiting
            && tx.has_container(&row.header.key, bytes)?;
        if !forced
            && (row.phase != RecordPhase::Accepted || row.last_reported.as_ref() == Some(&report))
        {
            return Ok(None);
        }
        let mut batch = self.batch();
        batch.note(tx, row, report)?;
        Ok(Some(batch))
    }

    fn batch(&self) -> Batch {
        Batch {
            seq: self.seq,
            outstanding: self.outstanding.clone(),
            reports: Vec::new(),
        }
    }

    pub fn send(&mut self, batch: Batch, sink: &dyn ReportSink) {
        self.seq = batch.seq;
        self.outstanding = batch.outstanding;
        for report in batch.reports {
            sink.enqueue(report);
        }
    }

    /// The report decisions committed, but cannot leave the vault before the
    /// mark is published. Retry by planning again against the current rows.
    pub fn defer_unpublished(&mut self, mut batch: Batch) {
        for report in &batch.reports {
            if let Some((_, failed)) = batch.outstanding.get_mut(&report.key) {
                *failed = true;
            }
        }
        self.seq = batch.seq;
        self.outstanding = batch.outstanding;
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

impl Batch {
    fn note(
        &mut self,
        tx: &FleetRecordTransaction<'_, '_>,
        row: &HeldRecord,
        report: ReportedAnswer,
    ) -> rusqlite::Result<()> {
        let key = &row.header.key;
        if !tx.note_projected_report(key, &row.answer, &report)? {
            return Err(rusqlite::Error::InvalidQuery);
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(rusqlite::Error::InvalidQuery)?;
        self.outstanding.insert(key.clone(), (self.seq, false));
        self.reports.push(FleetReport {
            key: key.clone(),
            answer: report.answer,
            seq: self.seq,
        });
        Ok(())
    }
}

fn projected_report(fleet: &str, row: &HeldRecord) -> ReportedAnswer {
    ReportedAnswer {
        fleet_id: Some(fleet.to_owned()),
        answer: result_answer(&row.answer),
    }
}

fn reportable(fleet: &str, row: &HeldRecord) -> bool {
    !fleet.is_empty()
        && fleet == row.header.fleet_id
        && !matches!(
            row.answer.reason.as_deref(),
            Some("fleet_mismatch" | "record_conflict")
        )
}

/// Project the local reason into a pair accepted by the pinned result schema.
pub(super) fn result_answer(local: &RecordAnswer) -> RecordAnswer {
    let (state, reason) = match local.reason.as_deref() {
        None => (State::Applied, None),
        Some(
            "keybook_unavailable" | "vocabulary_unknown" | "migration_held" | "answer_pending",
        ) => (State::Waiting, Some("guard_unavailable")),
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
