use serde::{Deserialize, Serialize};

use super::super::super::fleet_records::{records_for_id, HeldRecord};
use super::*;

#[derive(Debug, Serialize, Deserialize)]
pub struct MigrationStatus {
    pub phase: String,
    pub policy_version: Option<i64>,
    pub policy_sha256: Option<String>,
    pub grant_id: Option<String>,
    pub filing: Option<String>,
    pub card_state: Option<String>,
    pub delivery_state: Option<String>,
    pub withdrawals: Vec<MigrationWithdrawalStatus>,
    pub other_digests: Vec<MigrationDigestStatus>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MigrationDigestStatus {
    pub digest: String,
    pub delivery_state: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MigrationWithdrawalStatus {
    #[serde(flatten)]
    pub withdrawal: MigrationWithdrawal,
    pub retry_result: Option<MigrationWithdrawalRetry>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationWithdrawalRetry {
    Withdrawn,
    RetryFailed,
}

impl MigrationStatus {
    pub fn record_withdrawal_attempts(&mut self, attempts: Vec<MigrationWithdrawalStatus>) {
        // A successful retry removes the pending row, but the reply still needs
        // to report that attempt to the operator.
        let key = |entry: &MigrationWithdrawalStatus| {
            (
                entry.withdrawal.drop_after_ms,
                entry.withdrawal.grant_id.clone(),
            )
        };
        let mut entries: BTreeMap<_, _> = self
            .withdrawals
            .drain(..)
            .map(|entry| (key(&entry), entry))
            .collect();
        entries.extend(attempts.into_iter().map(|entry| (key(&entry), entry)));
        self.withdrawals = entries.into_values().collect();
    }
}

fn received(conn: &Connection, record: &HeldRecord) -> rusqlite::Result<Option<String>> {
    use records::result::State;

    let reason = record.answer.reason.as_deref();
    match (record.phase, record.answer.state, reason) {
        (RecordPhase::Held, _, Some("migration_held")) => {
            let key = &record.header.key;
            let reason: String = conn.query_row(
                "SELECT reason FROM agent_policy_migration_refusals
                 WHERE grant_id = ?1 AND record_digest = ?2",
                params![key.id, key.digest],
                |row| row.get(0),
            )?;
            Ok(Some(format!("received, held: {reason}")))
        }
        (RecordPhase::Held, _, Some(reason)) => Ok(Some(format!("received, held: {reason}"))),
        (_, State::Applied, _) => Ok(Some("received, applied".into())),
        (RecordPhase::Final, _, Some(reason)) => Ok(Some(format!("received, refused: {reason}"))),
        (RecordPhase::Accepted, _, _) => Ok(None),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

impl EncryptedStore {
    pub fn migration_status(&self, now: i64) -> Result<MigrationStatus, StoreOpError> {
        self.store
            .with_read(|conn| {
                let withdrawals = withdrawals(conn, now)?
                    .into_iter()
                    .map(|withdrawal| MigrationWithdrawalStatus {
                        withdrawal,
                        retry_result: None,
                    })
                    .collect();
                let mut other_digests = Vec::new();
                let Some(batch) = active_batch(conn)? else {
                    return Ok(MigrationStatus {
                        phase: "none".into(),
                        policy_version: None,
                        policy_sha256: None,
                        grant_id: None,
                        filing: None,
                        card_state: None,
                        delivery_state: None,
                        withdrawals,
                        other_digests,
                    });
                };

                let expected = records::fingerprint(&batch.record_bytes);
                let mut delivery_state = if batch.card_state == "answered" {
                    "answered, waiting for the signed record".into()
                } else {
                    "not received".into()
                };
                for record in records_for_id(conn, &batch.grant_id)? {
                    let Some(state) = received(conn, &record)? else {
                        continue;
                    };
                    let digest = record.header.key.digest;
                    if digest == expected {
                        delivery_state = state;
                    } else {
                        other_digests.push(MigrationDigestStatus {
                            digest,
                            delivery_state: state,
                        });
                    }
                }
                Ok(MigrationStatus {
                    phase: batch.phase,
                    policy_version: Some(batch.policy_version),
                    policy_sha256: Some(batch.policy_sha256),
                    grant_id: Some(batch.grant_id),
                    filing: Some(batch.filing),
                    card_state: Some(batch.card_state),
                    delivery_state: Some(delivery_state),
                    withdrawals,
                    other_digests,
                })
            })
            .map_err(Into::into)
    }
}
