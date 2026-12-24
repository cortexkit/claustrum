use super::*;
use cortexkit_role_agent_data::{
    idempotency::{compare, Repeat},
    step::{advance, check_ref_set, StepRefusal},
};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
struct Saved {
    request: Value,
    reply: Value,
}

#[derive(Default)]
pub(super) struct Cut {
    raw_step: String,
    started_with: Option<Refs>,
    original_cut: Option<String>,
    operations: BTreeMap<String, Saved>,
    pub exports: Vec<ItemBytes>,
    pub staging: Option<Vec<u8>>,
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(value: &str) -> rusqlite::Result<T> {
    serde_json::from_str(value).map_err(|_| rusqlite::Error::InvalidQuery)
}

fn encode<T: Serialize + ?Sized>(value: &T) -> rusqlite::Result<String> {
    serde_json::to_string(value).map_err(|_| rusqlite::Error::InvalidQuery)
}

impl Cut {
    pub(super) fn load(conn: &Connection, cut: &str) -> rusqlite::Result<Self> {
        let row = conn
            .query_row(
                "SELECT side, step, refs, source_cut_id, operations, export_items, staged_payload
             FROM agent_moves WHERE cut_id = ?1",
                [cut],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((side, raw_step, refs, original_cut, operations, exports, staging)) => Ok(Self {
                raw_step,
                started_with: (side != "unknown").then(|| decode(&refs)).transpose()?,
                original_cut,
                operations: decode(&operations)?,
                exports: exports
                    .as_deref()
                    .map(decode)
                    .transpose()?
                    .unwrap_or_default(),
                staging,
            }),
            None => Ok(Self::default()),
        }
    }

    pub(super) fn exists(&self) -> bool {
        !self.raw_step.is_empty()
    }

    pub(super) fn expects_staging(&self) -> bool {
        self.step() == Step::Imported
            && self
                .operations
                .get(Op::Import.method())
                .and_then(|op| op.reply["items"].as_array())
                .is_some_and(|items| items.iter().any(|item| item.get("dropped").is_none()))
    }

    pub(super) fn preparing(&self) -> bool {
        self.raw_step == "preparing"
    }

    pub(super) fn step(&self) -> Step {
        match self.raw_step.as_str() {
            "prepared" => Step::Prepared,
            "exported" => Step::Exported,
            "imported" => Step::Imported,
            "activated" => Step::Activated,
            "aborted" => Step::Aborted,
            "released" => Step::Released,
            _ => Step::None,
        }
    }

    pub(super) fn replay(
        &self,
        request: &Request,
    ) -> rusqlite::Result<Option<Result<Value, ErrorBody>>> {
        let method = request.op().method();
        let Some(first) = self.operations.get(method) else {
            return Ok(None);
        };
        let first_request =
            Request::decode(method, &first.request).map_err(|_| rusqlite::Error::InvalidQuery)?;
        Ok(Some(match compare(&first_request, request) {
            Repeat::Replay => Ok(first.reply.clone()),
            _ => Err(ErrorBody::new(
                RefusalCode::IdReused,
                "GitHub App cut operation already used with a different request",
            )),
        }))
    }

    pub(super) fn check(&self, request: &Request) -> Result<Step, ErrorBody> {
        let op = request.op();
        if self.preparing() && op == Op::Import {
            return Err(invalid(Step::None));
        }
        let next = advance(op, self.step()).map_err(|code| match code {
            StepRefusal::CutUnknown => ErrorBody::new(
                RefusalCode::CutUnknown,
                "The vault does not know this GitHub App cut",
            ),
            StepRefusal::InvalidState { step } => invalid(step),
        })?;
        if self.preparing() && op == Op::Prepare {
            check_ref_set(
                Op::Abort,
                self.step(),
                self.started_with.as_ref(),
                refs(request),
            )
        } else {
            check_ref_set(op, self.step(), self.started_with.as_ref(), refs(request))
        }
        .map_err(|d| {
            ErrorBody::with_typed_detail(
                Detail::InvalidState(d),
                "The GitHub App cut was started with a different ref set",
            )
        })?;
        if self.started_with.is_some()
            && matches!(op, Op::Activate | Op::Abort)
            && self.original_cut.as_deref() != source_cut(request)
        {
            return Err(invalid(self.step()));
        }
        Ok(next)
    }

    pub(super) fn finish(
        &mut self,
        tx: &Transaction<'_>,
        request: &Request,
        step: Step,
        reply: &Value,
    ) -> rusqlite::Result<()> {
        self.operations.insert(
            request.op().method().into(),
            Saved {
                request: request.params(),
                reply: reply.clone(),
            },
        );
        let terminal = matches!(step, Step::Released | Step::Activated | Step::Aborted);
        let changed = tx.execute(
            "UPDATE agent_moves SET step = ?2, operations = ?3,
             export_items = CASE WHEN ?4 THEN NULL ELSE export_items END,
             staged_payload = CASE WHEN ?4 THEN NULL ELSE staged_payload END WHERE cut_id = ?1",
            params![
                cut_id(request),
                step.as_str(),
                encode(&self.operations)?,
                terminal
            ],
        )?;
        if changed != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(())
    }
}

pub(super) fn insert(
    tx: &Transaction<'_>,
    request: &Request,
    side: &str,
    step: &str,
) -> rusqlite::Result<()> {
    let id = cut_id(request);
    tx.execute(
        "INSERT INTO agent_moves (cut_id, side, step, refs, source_cut_id, operations)
         VALUES (?1, ?2, ?3, ?4, ?5, '{}')",
        params![id, side, step, encode(refs(request))?, source_cut(request)],
    )?;
    for r in refs(request).as_slice() {
        tx.execute(
            "INSERT INTO agent_move_refs (cut_id, agent_id) VALUES (?1, ?2)",
            params![id, r.r#ref],
        )?;
    }
    Ok(())
}

pub(super) fn save_exports(
    tx: &Transaction<'_>,
    cut: &str,
    exports: &[ItemBytes],
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE agent_moves SET export_items = ?2 WHERE cut_id = ?1",
        params![cut, encode(exports)?],
    )?;
    Ok(())
}

pub(super) fn frozen_agent(conn: &Connection, agent: &str) -> rusqlite::Result<Option<String>> {
    frozen_agent_except(conn, agent, None)
}

pub(super) fn frozen_agent_except(
    conn: &Connection,
    agent: &str,
    cut: Option<&str>,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT r.cut_id FROM agent_move_refs r JOIN agent_moves m USING (cut_id)
         WHERE r.agent_id = ?1 AND r.cut_id IS NOT ?2
           AND m.step IN ('preparing', 'prepared', 'exported', 'imported') LIMIT 1",
        params![agent, cut],
        |r| r.get(0),
    )
    .optional()
}

pub(super) fn frozen_app_except(
    conn: &Connection,
    id: &str,
    cut: Option<&str>,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT r.cut_id FROM agent_move_refs r JOIN agent_moves m USING (cut_id)
          WHERE (r.app_credential_id = ?1 OR r.agent_id = (SELECT github_app_agent FROM credentials WHERE credential_id = ?1))
            AND r.cut_id IS NOT ?2 AND m.step IN ('preparing', 'prepared', 'exported', 'imported') LIMIT 1",
        params![id, cut], |r| r.get(0),
    ).optional()
}

pub(super) fn incoming_with_slug(conn: &Connection) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT r.cut_id FROM agent_move_refs r JOIN agent_moves m USING (cut_id)
          WHERE r.app_credential_id IS NOT NULL AND m.step = 'imported' ORDER BY r.cut_id LIMIT 1",
        [],
        |r| r.get(0),
    )
    .optional()
}

pub(super) fn bind_app(tx: &Transaction<'_>, cut: &str, app: &App) -> rusqlite::Result<()> {
    let updated = tx.execute(
        "UPDATE agent_move_refs SET app_credential_id = ?3 WHERE cut_id = ?1 AND agent_id = ?2",
        params![cut, app.agent, app.record.id],
    )?;
    if updated != 1 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(())
}

pub(super) fn release_refs(
    tx: &Transaction<'_>,
    cut: &str,
    target: &ReleaseTarget,
) -> rusqlite::Result<()> {
    let (holder_box, archive) = match target {
        ReleaseTarget::Holder { holder_box, .. } => (holder_box.as_deref(), None),
        ReleaseTarget::Archive { archive } => (None, Some(archive.as_str())),
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    tx.execute(
        "UPDATE agent_move_refs SET released = 0 WHERE released = 1 AND agent_id IN
         (SELECT agent_id FROM agent_move_refs WHERE cut_id = ?1)",
        [cut],
    )?;
    tx.execute(
        "UPDATE agent_move_refs SET released = 1, holder_box = ?2, archive = ?3 WHERE cut_id = ?1",
        params![cut, holder_box, archive],
    )?;
    Ok(())
}

pub(super) fn clear_released(tx: &Transaction<'_>, cut: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE agent_move_refs SET released = 0 WHERE released = 1 AND agent_id IN
         (SELECT agent_id FROM agent_move_refs WHERE cut_id = ?1)",
        [cut],
    )?;
    Ok(())
}

pub(super) fn app_ids(tx: &Transaction<'_>, cut: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = tx.prepare(
        "SELECT app_credential_id FROM agent_move_refs
         WHERE cut_id = ?1 AND app_credential_id IS NOT NULL ORDER BY agent_id",
    )?;
    let rows = stmt.query_map([cut], |r| r.get(0))?;
    rows.collect()
}
