//! Reissue a keep card from its own reviewed entries, not from current inventory.

use super::fleet_records::join as fleet_join;
use super::secret_coverage::{covered_column, effective_scope};
use crate::agent_secret::SecretScope;
use crate::fleet_record_guard::{kept_card_request, new_record_id, signed_scope};
use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{Decision, GrantInput, GrantPayload, RecordFacts, RowInput, SubjectKind};
use cortexkit_fleet_records::{fingerprint, Computers, Grant, Record};
use rusqlite::{params, Error, OptionalExtension, Transaction};
use serde_json::Value;
use std::collections::BTreeSet;

struct Reissued {
    former: String,
    id: String,
    digest: String,
    record: Vec<u8>,
    payload: Vec<u8>,
}

pub(super) struct RuleRemoval<'a> {
    pub(super) incarnation: &'a str,
    pub(super) scope: Option<&'a SecretScope>,
    pub(super) now: i64,
}

fn invalid<T>(_: T) -> Error {
    Error::InvalidQuery
}

fn decode(value: &Value) -> rusqlite::Result<Vec<u8>> {
    BASE64_URL_SAFE_NO_PAD
        .decode(value.as_str().ok_or(Error::InvalidQuery)?)
        .map_err(invalid)
}

fn new_key() -> rusqlite::Result<String> {
    new_record_id().map_err(invalid)
}

impl RuleRemoval<'_> {
    fn reissue(
        &self,
        tx: &Transaction<'_>,
        request: &[u8],
        deadline: i64,
        keep_entry: impl Fn(&str) -> bool,
    ) -> rusqlite::Result<Vec<Reissued>> {
        if deadline <= self.now {
            return Ok(Vec::new());
        }
        let body: Value = serde_json::from_slice(request).map_err(invalid)?;
        let grant = &body["grant"];
        let entries = grant["records"]
            .as_array()
            .map_or_else(|| std::slice::from_ref(grant), Vec::as_slice);
        let mut reissued = Vec::new();
        for entry in entries {
            let Record::Grant(header) =
                Record::decode(&decode(&entry["record_b64url"])?).map_err(invalid)?
            else {
                return Err(Error::InvalidQuery);
            };
            if keep_entry(&header.id) {
                let payload = decode(&entry["payload_b64url"])?;
                if let Some(record) = self.reissue_record(tx, header, &payload, deadline)? {
                    reissued.push(record);
                }
            }
        }
        Ok(reissued)
    }

    fn reissue_record(
        &self,
        tx: &Transaction<'_>,
        mut header: Grant,
        bytes: &[u8],
        deadline: i64,
    ) -> rusqlite::Result<Option<Reissued>> {
        let Computers::Listed(computers) = &header.computers else {
            return Err(Error::InvalidQuery);
        };
        let issued_at_ms = i64::try_from(header.issued_at_ms).map_err(invalid)?;
        let payload = GrantPayload::decode(
            bytes,
            RecordFacts {
                id: &header.id,
                computers,
                payload_digest: &header.payload_digest,
                issued_at_ms,
            },
        )
        .map_err(invalid)?;
        if payload.decision() != Decision::KeepExisting {
            return Err(Error::InvalidQuery);
        }
        let secret = payload
            .rows()
            .iter()
            .any(|row| row.subject().kind != SubjectKind::Bot);
        let mut rows = payload
            .rows()
            .iter()
            .map(|row| RowInput {
                holder: row.holder().clone(),
                subject: row.subject().clone(),
                resource: row.resource().cloned(),
                actions: row.actions().to_vec(),
                groups: row.groups().to_vec(),
                methods: row.methods().map(<[String]>::to_vec),
            })
            .collect::<Vec<_>>();
        if secret {
            let Some((incarnation, credential, covered)) = tx.query_row(
                "SELECT incarnation, credential_id IS NOT NULL, covered FROM secret_prepared_records p
                 WHERE record_id=?1 AND active=1 AND NOT EXISTS
                   (SELECT 1 FROM secret_prepared_cancellations WHERE record_id=p.record_id)",
                [&header.id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?, covered_column(r, 2)?)),
            ).optional()? else {
                return Ok(None);
            };
            if !credential && incarnation == self.incarnation {
                let [row] = rows.as_mut_slice() else {
                    return Err(Error::InvalidQuery);
                };
                let Some((live, reviewed)) = self
                    .scope
                    .zip(row.subject.destination.as_ref().and_then(signed_scope))
                else {
                    return Ok(None);
                };
                let Some(scope) =
                    effective_scope(tx, &incarnation, live, Some(&reviewed), covered.as_deref())?
                else {
                    return Ok(None);
                };
                row.subject.destination = Some(
                    crate::fleet_record_guard::secret_permission::secret_destination(&scope)
                        .map_err(invalid)?,
                );
            }
        }
        let id = new_key()?;
        let destination = secret
            .then(|| serde_json::to_string(&rows[0].subject.destination))
            .transpose()
            .map_err(invalid)?;
        let payload = GrantPayload::encode(
            GrantInput {
                grant_id: id.clone(),
                issuer: header.issuer.clone(),
                decision: Decision::KeepExisting,
                rows,
                computers: computers.clone(),
                expires_at_ms: payload.expires_at_ms(),
                replaces: payload.replaces().to_vec(),
            },
            issued_at_ms,
        )
        .map_err(invalid)?;
        let former = std::mem::replace(&mut header.id, id.clone());
        header.deliver_until_ms = header
            .deliver_until_ms
            .min(u64::try_from(deadline).map_err(invalid)?);
        let deliver_until_ms = i64::try_from(header.deliver_until_ms).map_err(invalid)?;
        header.payload_digest = payload.payload_digest();
        let record = Record::Grant(header.clone())
            .canonical_bytes()
            .map_err(invalid)?;
        let digest = fingerprint(&record);
        let bytes = payload.canonical_bytes().to_vec();
        if let Some(destination) = destination {
            // The old record is cancelled before insertion, so a flow never has two active preparations.
            cancel(tx, &former, self.now)?;
            tx.execute(
                "INSERT INTO secret_prepared_records (record_id, record_digest, payload_digest, record, payload,
                     deliver_until_ms, incarnation, credential_id, entry_fingerprint, entry_replaced,
                     binding_name, destination, resolved_provider, flow_install_id, flow_version, covered)
                 SELECT ?2, ?3, ?4, ?5, ?6, ?7, incarnation, credential_id, entry_fingerprint, entry_replaced,
                     binding_name, ?8, resolved_provider, flow_install_id, flow_version, covered
                 FROM secret_prepared_records WHERE record_id=?1",
                params![former, id, digest, header.payload_digest, record, bytes, deliver_until_ms, destination],
            )?;
        }
        Ok(Some(Reissued {
            former,
            id,
            digest,
            record,
            payload: bytes,
        }))
    }
}

impl RuleRemoval<'_> {
    pub(super) fn switch(&self, tx: &Transaction<'_>, changed: &[i64]) -> rusqlite::Result<()> {
        let mut runs = BTreeSet::new();
        for row in changed {
            let (run, record, uncommitted): (String, String, bool) = tx.query_row(
                "SELECT r.run_id, r.record_id, s.committed_at_ms IS NULL FROM secret_switch_run_records r
                 JOIN secret_switch_runs s USING (run_id) WHERE r.rowid=?1", [row],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            if uncommitted {
                // Force the existing baseline recheck to reject a stale confirmation, even
                // if another reviewed rule still contains the entire signed destination.
                cancel(tx, &record, self.now)?;
            } else {
                runs.insert(run);
            }
        }
        for run in runs {
            self.reissue_switch(tx, &run)?;
        }
        Ok(())
    }

    fn reissue_switch(&self, tx: &Transaction<'_>, run: &str) -> rusqlite::Result<()> {
        let Some((former, card_id, body, state, deadline)) = tx.query_row(
            "SELECT COALESCE(card_key, run_id), card_id, card_request, card_filing_state, MIN(p.deliver_until_ms)
             FROM secret_switch_runs s JOIN secret_switch_run_records r USING (run_id)
             JOIN secret_prepared_records p USING (record_id) WHERE run_id=?1
               AND card_filing_state IN ('unfiled','attempted','filed')
               AND NOT EXISTS (SELECT 1 FROM secret_switch_run_records n JOIN fleet_accepted_grants g
                  ON g.grant_id=n.record_id WHERE n.run_id=s.run_id)
             GROUP BY s.run_id", [run],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, String>(3)?, r.get::<_, i64>(4)?)),
        ).optional()? else {
            return Ok(());
        };
        let replacements = self.reissue(tx, &body, deadline, |_| true)?;
        let old = tx
            .prepare("SELECT record_id FROM secret_switch_run_records WHERE run_id=?1")?
            .query_map([run], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in old {
            cancel(tx, &id, self.now)?;
        }
        if state != "unfiled" && deadline > self.now {
            tx.execute("INSERT INTO secret_switch_card_withdrawals (card_key, card_id, request, deliver_until_ms)
                        VALUES (?1, ?2, ?3, ?4)", params![former, card_id, body, deadline])?;
        }
        tx.execute(
            "DELETE FROM secret_switch_run_records WHERE run_id=?1",
            [run],
        )?;
        let key = new_key()?;
        let body = request(&key, &replacements)
            .map(|body| serde_json::to_vec(&body))
            .transpose()
            .map_err(invalid)?;
        tx.execute("UPDATE secret_switch_runs SET card_key=?2, card_id=NULL, card_request=?3,
                        card_filing_state=CASE WHEN ?3 IS NOT NULL THEN 'unfiled' END WHERE run_id=?1",
                   params![run, key, body])?;
        for record in replacements {
            tx.execute("INSERT INTO secret_switch_run_records (run_id, record_id, record_digest, covered)
                        SELECT ?1, record_id, record_digest, covered FROM secret_prepared_records WHERE record_id=?2",
                       params![run, record.id])?;
        }
        Ok(())
    }

    pub(super) fn join(&self, tx: &Transaction<'_>, changed: &[i64]) -> rusqlite::Result<()> {
        let mut cards = BTreeSet::new();
        for row in changed {
            if let Some(key) = tx.query_row(
                "SELECT card_key FROM fleet_join_keep k JOIN fleet_join_card_records n USING (record_id)
                 JOIN fleet_join_cards c USING (card_key) WHERE k.rowid=?1
                    AND c.state IN ('unfiled','attempted','filed')
                    AND NOT EXISTS (SELECT 1 FROM fleet_join_card_records n JOIN fleet_accepted_grants g
                       ON g.grant_id=n.record_id WHERE n.card_key=c.card_key)", [row], |r| r.get::<_, String>(0),
            ).optional()? { cards.insert(key); }
        }
        for key in cards {
            self.reissue_join(tx, &key)?;
        }
        Ok(())
    }

    fn reissue_join(&self, tx: &Transaction<'_>, former: &str) -> rusqlite::Result<()> {
        let (fleet, body, deadline): (String, Vec<u8>, i64) = tx.query_row(
            "SELECT fleet_id, request, deliver_until_ms FROM fleet_join_cards WHERE card_key=?1",
            [former],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let rows = tx
            .prepare(
                "SELECT k.rowid, k.record_id, k.kind, k.refused, k.covered FROM fleet_join_keep k
             JOIN fleet_join_card_records n USING (record_id) WHERE n.card_key=?1",
            )?
            .query_map([former], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, bool>(3)?,
                    covered_column(r, 4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let replacements = self.reissue(tx, &body, deadline, |id| {
            rows.iter().any(|(_, record, _, _, _)| record == id)
                && !rows
                    .iter()
                    .any(|(_, record, _, refused, _)| record == id && *refused)
        })?;
        fleet_join::end(tx, former, self.now)?;
        let key = new_key()?;
        let Some(body) = request(&key, &replacements) else {
            return Ok(());
        };
        let mut bots = 0;
        let mut keys = 0;
        tx.execute(
            "INSERT INTO fleet_join_cards
                    (card_key, fleet_id, request, deliver_until_ms, state, bots, keys, replaces_card)
             SELECT ?1, ?2, ?3, ?4, 'unfiled', 0, 0,
                    CASE WHEN state='withdrawing' THEN card_key ELSE replaces_card END
             FROM fleet_join_cards WHERE card_key=?5",
            params![
                key,
                fleet,
                serde_json::to_vec(&body).map_err(invalid)?,
                deadline,
                former,
            ],
        )?;
        for replacement in replacements {
            for (row, _, kind, refused, covered) in rows
                .iter()
                .filter(|(_, id, _, _, _)| *id == replacement.former)
            {
                if *refused
                    || super::secret_coverage::decode_set(covered.as_deref())
                        .is_some_and(|set| set.is_empty())
                {
                    continue;
                }
                tx.execute(
                    "UPDATE fleet_join_keep SET record_id=?2 WHERE rowid=?1",
                    params![row, replacement.id],
                )?;
                if kind == "bot" {
                    bots += 1;
                } else {
                    keys += 1;
                }
            }
            tx.execute("INSERT INTO fleet_join_card_records (record_id, record_digest, card_key) VALUES (?1, ?2, ?3)",
                       params![replacement.id, replacement.digest, key])?;
        }
        tx.execute(
            "UPDATE fleet_join_cards SET bots=?2, keys=?3 WHERE card_key=?1",
            params![key, bots, keys],
        )?;
        Ok(())
    }
}

fn cancel(tx: &Transaction<'_>, record: &str, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO secret_prepared_cancellations (record_id, cancelled_at_ms)
         SELECT record_id, ?2 FROM secret_prepared_records WHERE record_id=?1",
        params![record, now],
    )?;
    tx.execute(
        "UPDATE secret_prepared_records SET active=0 WHERE record_id=?1",
        [record],
    )?;
    Ok(())
}

fn request(key: &str, records: &[Reissued]) -> Option<Value> {
    kept_card_request(
        key,
        records
            .iter()
            .map(|r| (r.record.as_slice(), r.payload.as_slice())),
    )
}
