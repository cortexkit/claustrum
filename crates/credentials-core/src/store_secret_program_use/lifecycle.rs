use super::{
    check_start, spent_program_start_forget_at_ms, ProgramInputKey, ProgramInputPause,
    ProgramInputTarget, ProgramStart,
};
use crate::agent_secret::{
    AskingScope, SecretError, SecretMaterial, SECRET_PENDING_LIFETIME_LIMIT_MS,
};
use crate::store::{
    fleet_records::{computer_was_removed, secrets::permission_mode_is_fleet},
    read_schema_version, sql_i64,
    store_agent_secrets::{phone, serving_home_role_conn},
    EncryptedStore, SecretHomeRole, StoreOpError, SECRET_PROGRAM_STARTS_SCHEMA_VERSION,
};
use rusqlite::{params, OptionalExtension, Params, Transaction};
use subtle::ConstantTimeEq;

#[derive(Debug, PartialEq, Eq)]
pub enum ProgramFileRefusal {
    Apply,
    Retry,
    Paused(ProgramInputPause),
}

/// End a request without erasing its signed statement, so a late answer
/// can still be recognized and refused. Keeping the inactive card lets
/// the vault ask Approvals to withdraw it.
pub(in crate::store) fn end_request(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<()> {
    // Include a settled card: it can still be displayed while the approval is unused.
    tx.execute(
        "INSERT OR IGNORE INTO secret_agent_card_withdrawals (card_id,request_id)
         SELECT card_id,request_id FROM secret_agent_cards WHERE request_id=?1 AND card_id IS NOT NULL
         UNION SELECT settled_card_id,request_id FROM secret_agent_cards
          WHERE request_id=?1 AND settled_card_id IS NOT NULL",
        [id],
    )?;
    close_request(tx, id)
}

pub(super) fn close_request(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM secret_program_open_starts WHERE request_id=?1",
        [id],
    )?;
    tx.execute(
        "UPDATE secret_agent_cards SET active=0 WHERE request_id=?1 AND active=1",
        [id],
    )?;
    tx.execute(
        "UPDATE secret_pending_requests SET consumed=1 WHERE request_id=?1 AND consumed=0",
        [id],
    )?;
    Ok(())
}

fn end_requests(tx: &Transaction<'_>, select: &str, params: impl Params) -> rusqlite::Result<()> {
    let ids = tx
        .prepare(select)?
        .query_map(params, |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in ids {
        end_request(tx, &id)?;
    }
    Ok(())
}

pub(in crate::store) fn end_place_requests(
    tx: &Transaction<'_>,
    place_id: &str,
) -> rusqlite::Result<()> {
    if read_schema_version(tx)? < SECRET_PROGRAM_STARTS_SCHEMA_VERSION {
        return Ok(());
    }
    end_requests(
        tx,
        "SELECT request_id FROM secret_program_open_starts WHERE place_id=?1",
        [place_id],
    )
}

pub(in crate::store) fn end_incarnation_requests(
    tx: &Transaction<'_>,
    incarnation: &str,
) -> rusqlite::Result<()> {
    if read_schema_version(tx)? < SECRET_PROGRAM_STARTS_SCHEMA_VERSION {
        return Ok(());
    }
    end_requests(tx,
        "SELECT b.request_id FROM secret_program_open_starts b JOIN secret_program_places p USING(place_id)
          WHERE p.incarnation=?1", [incarnation])
}

pub(in crate::store) fn expire_program_requests(
    tx: &Transaction<'_>,
    now: i64,
) -> rusqlite::Result<()> {
    end_requests(tx,
        "SELECT b.request_id FROM secret_program_open_starts b JOIN secret_filed_requests f USING(request_id)
          WHERE f.request_expires_at_ms<=?1", [now])
}

impl EncryptedStore {
    /// Cancel only the start in the caller's scope. With `note_unknown`, a use that has not
    /// arrived yet is kept from opening a card after the caller stops waiting.
    pub fn cancel_program_start(
        &self,
        scope: &AskingScope,
        start_id: &str,
        note_unknown: bool,
        now: i64,
    ) -> Result<bool, SecretError> {
        self.fenced_write(|tx| {
            let key = params![
                scope.owner,
                scope.kind,
                scope.scope_ref,
                sql_i64(scope.epoch)?,
                start_id
            ];
            let request: Option<(String, i64)> = tx
                .query_row(
                    "SELECT b.request_id,f.request_expires_at_ms FROM secret_program_open_starts b
                 JOIN secret_filed_requests f USING(request_id)
                 WHERE b.asking_owner=?1 AND b.asking_kind=?2 AND b.asking_ref=?3
                   AND b.asking_epoch=?4 AND b.start_id=?5",
                    key,
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            match &request {
                Some((id, _)) => end_request(tx, id)?,
                None if !note_unknown => return Ok(false),
                None => (),
            }
            let deadline = request
                .map(|(_, deadline)| deadline)
                .filter(|deadline| *deadline > now);
            // An unfiled start has no deadline; retain it as if filed now.
            let forget_at = spent_program_start_forget_at_ms(
                deadline.unwrap_or_else(|| now.saturating_add(SECRET_PENDING_LIFETIME_LIMIT_MS)),
            );
            tx.execute(
                "INSERT INTO secret_program_spent_starts
                 (asking_owner,asking_kind,asking_ref,asking_epoch,start_id,forget_at_ms)
                 VALUES (?1,?2,?3,?4,?5,?6)
                 ON CONFLICT (asking_owner,asking_kind,asking_ref,asking_epoch,start_id) DO UPDATE
                 SET forget_at_ms=excluded.forget_at_ms WHERE forget_at_ms<=?7",
                params![
                    scope.owner,
                    scope.kind,
                    scope.scope_ref,
                    sql_i64(scope.epoch)?,
                    start_id,
                    forget_at,
                    now
                ],
            )?;
            Ok(deadline.is_some())
        })
        .map_err(|_| SecretError::StoreError)
    }

    pub(in crate::store) fn end_program_starts_on_open(&self) -> Result<(), StoreOpError> {
        // Commands that must leave the vault's files alone when they refuse also open the
        // store, so write only when there is a request to end.
        let any_open = self.store.with_conn(|conn| {
            Ok(
                read_schema_version(conn)? >= SECRET_PROGRAM_STARTS_SCHEMA_VERSION
                    && conn.query_row(
                        "SELECT EXISTS (SELECT 1 FROM secret_program_open_starts)",
                        [],
                        |row| row.get(0),
                    )?,
            )
        })?;
        if !any_open {
            return Ok(());
        }
        self.fenced_write(|tx| {
            // Reopening may load a backup from before an approval was used.
            // End all program requests so even a late answer cannot release a key.
            end_requests(tx, "SELECT request_id FROM secret_program_open_starts", [])
        })?;
        Ok(())
    }

    pub(in crate::store) fn end_program_starts_for_value_change(
        &self,
        tx: &Transaction<'_>,
        name: &str,
        incarnation: &str,
        replacement: &SecretMaterial,
    ) -> rusqlite::Result<()> {
        let SecretMaterial::ApiKey(replacement) = replacement else {
            return Ok(());
        };
        if self
            .program_input_material(tx, name)?
            .is_some_and(|(old_incarnation, old)| {
                old_incarnation == incarnation
                    && bool::from(old.expose().ct_eq(replacement.expose()))
            })
        {
            return Ok(());
        }
        // The lifetime of the binding is the value revision: even A -> B -> A
        // ends it, while re-sealing identical bytes for a website edit does not.
        end_incarnation_requests(tx, incarnation)
    }

    /// End only the exact request, leaving a different command using the same
    /// start alone. Never delete a record of an earlier release.
    pub fn end_refused_program_start(
        &self,
        scope: &AskingScope,
        name: &str,
        target: &ProgramInputTarget,
    ) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            let id: Option<String> = tx.query_row(
                "SELECT request_id FROM secret_program_open_starts WHERE asking_owner=?1 AND asking_kind=?2
                   AND asking_ref=?3 AND asking_epoch=?4 AND start_id=?5 AND call_digest=?6",
                params![scope.owner, scope.kind, scope.scope_ref, sql_i64(scope.epoch)?,
                    target.start_id, target.call_digest(name).as_slice()],
                |r| r.get(0),
            ).optional()?;
            if let Some(id) = id {
                end_request(tx, &id)?;
            }
            Ok(())
        }).map_err(|_| SecretError::StoreError)
    }

    /// The file check ran without a write lock. Do not return or act on its
    /// refusal if the current key, gates or start would answer first now.
    pub fn finish_program_file_refusal(
        &self,
        scope: &AskingScope,
        key: &ProgramInputKey,
        target: &ProgramInputTarget,
        expected_request: Option<&str>,
        clock: impl FnOnce() -> i64,
    ) -> Result<ProgramFileRefusal, SecretError> {
        use ProgramFileRefusal::{Apply, Paused, Retry};
        self.fenced_write(|tx| {
            let fleet = permission_mode_is_fleet(tx)?;
            if !matches!(serving_home_role_conn(tx), SecretHomeRole::Single | SecretHomeRole::Home { .. })
                || !phone::local_programs_enabled(tx)
                || (fleet && computer_was_removed(tx)?)
                || !matches!(self.program_input_key(tx, &key.name)?,
                    Some((incarnation, usable)) if incarnation == key.incarnation && usable == key.value_usable)
            {
                return Ok(Retry);
            }
            let now = clock();
            if let Some(pause) = self.paused_program_start(tx, fleet, scope, key, target, now)? {
                return Ok(Paused(pause));
            }
            match check_start(tx, scope, &target.start_id, target.call_digest(&key.name), now)? {
                ProgramStart::Matching { request_id } if expected_request == Some(&request_id) => {
                    end_request(tx, &request_id)?;
                    Ok(Apply)
                }
                ProgramStart::Unknown if expected_request.is_none() => Ok(Apply),
                _ => Ok(Retry),
            }
        }).map_err(|_| SecretError::StoreError)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::store) type ReleaseReadWaiter = tokio::sync::oneshot::Sender<()>;

#[cfg(any(test, feature = "test-support"))]
impl EncryptedStore {
    pub fn test_hold_program_release_reads(
        &self,
    ) -> tokio::sync::mpsc::UnboundedReceiver<ReleaseReadWaiter> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        *self.program_release_read_waiter.lock().unwrap() = Some(tx);
        rx
    }

    pub(super) async fn pause_program_release_read_for_test(&self) {
        let waiter = self.program_release_read_waiter.lock().unwrap().clone();
        if let Some(waiter) = waiter {
            let (resume, wait) = tokio::sync::oneshot::channel();
            if waiter.send(resume).is_ok() {
                let _ = wait.await;
            }
        }
    }
}
