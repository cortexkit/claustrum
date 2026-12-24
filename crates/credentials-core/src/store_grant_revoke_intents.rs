use cortexkit_fleet_records::{fingerprint, Cancel, Computers, Record};
use rusqlite::{params, types::Type, Error, Row, Transaction};
use serde::Serialize;

use crate::store::{
    fleet_records::{more_grants, Intent},
    get_sql_uint, sql_i64,
};

pub(in crate::store) fn invalid_stored_value() -> Error {
    Error::FromSqlConversionFailure(0, Type::Blob, "invalid stored revoke data".into())
}

pub(in crate::store) fn is_invalid_stored_value(error: &Error) -> bool {
    matches!(
        error,
        Error::FromSqlConversionFailure(..)
            | Error::InvalidColumnType(..)
            | Error::IntegralValueOutOfRange(..)
            | Error::Utf8Error(..)
    )
}

#[derive(Serialize)]
pub(super) struct FleetRevokeProof {
    id: String,
    digest: String,
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct FleetRevokeFailure {
    pub(super) code: &'static str,
}

pub(super) struct IntentReference {
    pub(super) record_id: String,
    pub(super) fleet_id: String,
    pub(super) issued_at_ms: u64,
}

pub(super) enum Evidence {
    Pending,
    Proof(FleetRevokeProof),
    Failure(FleetRevokeFailure),
}

/// The columns that [`StoredIntent::read`] expects.
const INTENT: &str = "SELECT record_id, fleet_id, issued_at_ms, row_key, computers, kind, state,
    record_digest, accepted_record_digest, refusal_cause, record, machine_id, grant_id, action_id,
    more_grants FROM fleet_local_revoke_intents";

pub(in crate::store) struct StoredIntent {
    pub(super) reference: IntentReference,
    /// The grants whose row the removal cancels; the first one is the intent's own.
    pub(super) grants: Vec<String>,
    pub(super) row_key: Option<String>,
    pub(super) scope: Option<Computers>,
    pub(super) reviewed: bool,
    state: String,
    record: Option<Vec<u8>>,
    digest: Option<String>,
    accepted_digest: Option<String>,
    cause: Option<FleetRevokeFailure>,
}

impl StoredIntent {
    pub(in crate::store) fn for_submission(
        tx: &Transaction<'_>,
        rowid: i64,
    ) -> rusqlite::Result<(Vec<u8>, bool)> {
        tx.query_row(&format!("{INTENT} WHERE rowid = ?1"), [rowid], |row| {
            let intent = Self::read(row)?;
            Ok((
                intent.record.ok_or_else(invalid_stored_value)?,
                intent.reviewed,
            ))
        })
    }

    pub(super) fn by_record(tx: &Transaction<'_>, record_id: &str) -> rusqlite::Result<Self> {
        tx.query_row(
            &format!("{INTENT} WHERE record_id = ?1"),
            [record_id],
            Self::read,
        )
    }

    pub(super) fn for_pair(
        tx: &Transaction<'_>,
        grant_id: &str,
        row_key: &str,
    ) -> rusqlite::Result<Vec<Self>> {
        let mut stmt = tx.prepare(&format!(
            "{INTENT} WHERE grant_id = ?1 AND (row_key IS NULL OR row_key = ?2) ORDER BY rowid DESC"
        ))?;
        let rows = stmt.query_map(params![grant_id, row_key], Self::read)?;
        rows.collect()
    }

    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        let mut grants: Vec<String> = vec![row.get(12)?];
        let action_id: Option<String> = row.get(13)?;
        grants.extend(more_grants(row.get(14)?)?);
        let reference = IntentReference {
            record_id: row.get(0)?,
            fleet_id: row.get(1)?,
            issued_at_ms: get_sql_uint(row, 2)?,
        };
        let row_key: Option<String> = row.get(3)?;
        let scope = row
            .get::<_, Option<String>>(4)?
            .map(|scope| {
                serde_json::from_str::<Computers>(&scope).map_err(|_| invalid_stored_value())
            })
            .transpose()?;
        let reviewed = match row.get::<_, String>(5)?.as_str() {
            "local" => false,
            "reviewed" => true,
            _ => return Err(invalid_stored_value()),
        };
        let state: String = row.get(6)?;
        let digest: Option<String> = row.get(7)?;
        let accepted_digest: Option<String> = row.get(8)?;
        let cause = match row.get::<_, Option<String>>(9)?.as_deref() {
            None => None,
            Some("signer_refused") => Some(FleetRevokeFailure {
                code: "signer_refused",
            }),
            Some("machine_changed") => Some(FleetRevokeFailure {
                code: "machine_changed",
            }),
            Some("fleet_changed") => Some(FleetRevokeFailure {
                code: "fleet_changed",
            }),
            Some(_) => return Err(invalid_stored_value()),
        };
        let record: Option<Vec<u8>> = row.get(10)?;
        let machine: Option<String> = row.get(11)?;
        let valid = match (record.as_deref(), digest.as_deref(), &scope, &machine) {
            (None, None, None, None) => {
                !reviewed && matches!(state.as_str(), "unbuilt" | "refused")
            }
            (Some(bytes), Some(digest), Some(Computers::Listed(computers)), Some(machine)) => {
                matches!(state.as_str(), "unsent" | "accepted" | "signed" | "refused")
                    && computers == std::slice::from_ref(machine)
                    && record_matches(bytes, digest, |revoke| {
                        revoke.id == reference.record_id
                            && revoke.fleet_id == reference.fleet_id
                            && revoke.issued_at_ms == reference.issued_at_ms
                            && Some(&revoke.computers) == scope.as_ref()
                            && revoke.cancels.iter().eq(&grants
                                .iter()
                                .map(|grant_id| Cancel::Grant {
                                    grant_id: grant_id.clone(),
                                    row_key: row_key.clone(),
                                    action_id: action_id.clone(),
                                })
                                .collect::<Vec<_>>())
                    })
            }
            _ => false,
        };
        if !valid || (accepted_digest.is_some() && accepted_digest != digest) {
            return Err(invalid_stored_value());
        }
        Ok(Self {
            reference,
            grants,
            row_key,
            scope,
            reviewed,
            state,
            record,
            digest,
            accepted_digest,
            cause,
        })
    }

    /// Whether the removal is still going to be signed, or has been.
    pub(super) fn is_open(&self) -> bool {
        self.state != "refused"
    }

    /// Proof takes precedence over a later refusal. A queue receipt or exact-byte
    /// signed delivery records the digest on the intent. Off-target verification
    /// instead keeps the exact bytes without applying the removal.
    pub(super) fn evidence(&self, tx: &Transaction<'_>) -> rusqlite::Result<Evidence> {
        let digest = self.digest.as_deref().ok_or_else(invalid_stored_value)?;
        let id = &self.reference.record_id;
        let proved = self.accepted_digest.is_some()
            || matches!(self.state.as_str(), "accepted" | "signed")
            || tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fleet_secret_off_target_revokes
                WHERE fleet_id = ?1 AND record_id = ?2 AND record_digest = ?3 AND record = ?4)",
                params![self.reference.fleet_id, id, digest, self.record],
                |row| row.get::<_, bool>(0),
            )?;
        Ok(if proved {
            Evidence::Proof(FleetRevokeProof {
                id: id.clone(),
                digest: digest.into(),
            })
        } else if let Some(cause) = self.cause {
            Evidence::Failure(cause)
        } else {
            Evidence::Pending
        })
    }
}

pub(in crate::store) fn record_matches(
    bytes: &[u8],
    digest: &str,
    matches_columns: impl FnOnce(&cortexkit_fleet_records::Revoke) -> bool,
) -> bool {
    fingerprint(bytes) == digest
        && matches!(Record::decode(bytes), Ok(Record::Revoke(revoke))
            if revoke.issuer == "claustrum" && matches_columns(&revoke))
}

/// A reviewed slot is independent of every local intent and of other fleets. Check
/// even a signed occupant before trying to insert into the partial unique index.
pub(super) fn queue(
    tx: &Transaction<'_>,
    intents: Vec<StoredIntent>,
    fleet: &str,
    grant_id: &str,
    cancel_row: Option<&str>,
    computers: &Computers,
    now: u64,
) -> rusqlite::Result<(IntentReference, Evidence)> {
    let mut slot = intents.into_iter().filter(|intent| {
        intent.reviewed
            && intent.reference.fleet_id == fleet
            && intent.row_key.as_deref() == cancel_row
    });
    let mut refused = None;
    for intent in &mut slot {
        let matches_scope = intent.scope.as_ref() == Some(computers);
        if intent.state != "refused" {
            if !matches_scope {
                return Err(invalid_stored_value());
            }
            let evidence = intent.evidence(tx)?;
            return Ok((intent.reference, evidence));
        }
        if matches_scope && refused.is_none() {
            refused = Some(intent);
        }
    }
    if let Some(intent) = refused {
        let evidence = intent.evidence(tx)?;
        return Ok((intent.reference, evidence));
    }
    queue_new(
        tx,
        fleet,
        &[grant_id.to_owned()],
        cancel_row,
        computers,
        now,
    )
}

/// Queue one removal of the same row of all `grants`. The first one must not have an open
/// reviewed removal yet.
pub(super) fn queue_new(
    tx: &Transaction<'_>,
    fleet: &str,
    grants: &[String],
    cancel_row: Option<&str>,
    computers: &Computers,
    now: u64,
) -> rusqlite::Result<(IntentReference, Evidence)> {
    let (Computers::Listed(listed), Some((grant_id, more_grants))) =
        (computers, grants.split_first())
    else {
        return Err(invalid_stored_value());
    };
    let [machine] = listed.as_slice() else {
        return Err(invalid_stored_value());
    };
    let intent = Intent::new(grant_id, cancel_row, now)?.and_grants(more_grants.to_vec());
    let more_grants = (!more_grants.is_empty())
        .then(|| serde_json::to_string(more_grants))
        .transpose()
        .map_err(|_| Error::InvalidQuery)?;
    let (bytes, digest) = intent.build_with_scope(fleet, computers.clone())?;
    let scope = serde_json::to_string(computers).map_err(|_| Error::InvalidQuery)?;
    tx.execute(
        "INSERT INTO fleet_local_revoke_intents
            (record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state,
             record, record_digest, kind, computers, more_grants)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'unsent', ?7, ?8, 'reviewed', ?9, ?10)",
        params![
            intent.record_id,
            grant_id,
            cancel_row,
            fleet,
            machine,
            sql_i64(now)?,
            bytes,
            digest,
            scope,
            more_grants
        ],
    )?;
    Ok((
        IntentReference {
            record_id: intent.record_id,
            fleet_id: fleet.into(),
            issued_at_ms: now,
        },
        Evidence::Pending,
    ))
}
