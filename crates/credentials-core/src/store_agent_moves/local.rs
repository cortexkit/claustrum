use super::*;

impl EncryptedStore {
    pub fn agent_move_finish_local(&self, request: &Request) -> Result<LocalCommit, ErrorBody> {
        self.fenced_write_or_rollback(|tx| {
            let id = cut_id(request);
            let mut cut = Cut::load(tx, id)?;
            let mut released = Vec::new();
            if let Some(reply) = cut.replay(request)? {
                if matches!(request, Request::Release(_)) {
                    released = checkpoint::app_ids(tx, id)?;
                }
                return Ok(reply.map(|reply| LocalCommit { reply, released }));
            }
            let step = match cut.check(request) {
                Ok(step) => step,
                Err(error) => return Ok(Err(error)),
            };
            let reply = match request {
                Request::Activate(_) => {
                    let staging = match open_staging(&self.key, id, &cut) {
                        Ok(staging) => staging,
                        Err(error) => return Ok(Err(error)),
                    };
                    if let Err(error) = self.check_receiver(tx, request, &staging)? {
                        return Ok(Err(error));
                    }
                    for app in &staging {
                        if let Some(local) =
                            super::super::github_app_store::github_app_for_agent_conn(
                                tx, &app.agent,
                            )?
                        {
                            app::delete(tx, &local.id)?;
                        }
                        app::install(self, tx, id, app)?;
                    }
                    checkpoint::clear_released(tx, id)?;
                    json!({})
                }
                Request::Release(release) => {
                    released = checkpoint::app_ids(tx, id)?;
                    for app_id in &released {
                        app::delete(tx, app_id)?;
                        app::audit(self, tx, app_id, id, crate::audit::AuditOp::AgentMoveOut)?;
                    }
                    checkpoint::release_refs(tx, id, &release.target)?;
                    json!({"enforced":true})
                }
                Request::Abort(_) => {
                    if let Err(error) = open_staging(&self.key, id, &cut) {
                        return Ok(Err(error));
                    }
                    if !cut.exists() {
                        checkpoint::insert(tx, request, "unknown", "aborted")?;
                    }
                    json!({})
                }
                _ => return Ok(Err(invalid(cut.step()))),
            };
            cut.finish(tx, request, step, &reply)?;
            Ok(Ok(LocalCommit { reply, released }))
        })
        .map_err(|_| unavailable())?
    }
}

pub(super) fn staging_name(cut: &str) -> String {
    format!("agent-move-stage:{cut}")
}

pub(super) fn staging_binding(name: &str) -> RecordBinding<'_> {
    RecordBinding {
        credential_id: name,
        record_version: 1,
    }
}

fn open_staging(key: &MasterKey, cut_id: &str, cut: &Cut) -> Result<Vec<App>, ErrorBody> {
    let invalid = || {
        ErrorBody::with_digest_mismatch_detail(
            DigestMismatchDetail::new("staging_digest_mismatch"),
            "Staged GitHub App data failed authentication",
        )
    };
    let Some(blob) = &cut.staging else {
        return if cut.expects_staging() {
            Err(invalid())
        } else {
            Ok(Vec::new())
        };
    };
    let plaintext = envelope::open(key, blob, &staging_binding(&staging_name(cut_id)))
        .map_err(|_| invalid())?;
    serde_json::from_slice(&plaintext).map_err(|_| invalid())
}

pub(in crate::store) fn rotate_staging_tx(
    tx: &Transaction<'_>,
    old: &MasterKey,
    new: &MasterKey,
) -> rusqlite::Result<()> {
    if super::super::read_schema_version(tx)? < SCHEMA_VERSION {
        return Ok(());
    }
    let rows = {
        let mut stmt = tx.prepare(
            "SELECT cut_id, staged_payload FROM agent_moves WHERE staged_payload IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (cut, blob) in rows {
        let name = staging_name(&cut);
        let binding = staging_binding(&name);
        let plaintext =
            envelope::open(old, &blob, &binding).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let rewrapped =
            envelope::seal(new, &plaintext, &binding).map_err(|_| rusqlite::Error::InvalidQuery)?;
        tx.execute(
            "UPDATE agent_moves SET staged_payload = ?2 WHERE cut_id = ?1",
            params![cut, rewrapped],
        )?;
    }
    Ok(())
}
