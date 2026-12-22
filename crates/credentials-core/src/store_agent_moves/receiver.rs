use super::*;

impl EncryptedStore {
    pub fn agent_move_import_replay(&self, request: &Request) -> Result<Option<Value>, ErrorBody> {
        self.store
            .with_read(|conn| {
                let cut = Cut::load(conn, cut_id(request))?;
                if let Some(reply) = cut.replay(request)? {
                    return Ok(reply.map(Some));
                }
                Ok(cut.check(request).map(|_| None))
            })
            .map_err(|_| unavailable())?
    }

    pub fn agent_move_diverged(
        &self,
        request: &Request,
        items: &[ItemBytes],
    ) -> Result<Value, ErrorBody> {
        self.store
            .with_read(|conn| {
                let mut replies = Vec::new();
                for entry in refs(request).as_slice() {
                    let agent = &entry.r#ref;
                    let incoming = match items
                        .iter()
                        .find(|item| item.agent == *agent)
                        .map(|item| self.open_move_app(conn, request, item))
                        .transpose()
                    {
                        Ok(app) => app.flatten(),
                        Err(error) => return Ok(Err(error)),
                    };
                    let local = app::snapshot(self, conn, agent)?;
                    let conflict =
                        app::conflict(conn, local.as_ref().map(|(app, _)| app), incoming.as_ref())?;
                    replies.push(match conflict {
                        Some(reason) => json!({"state":"advanced","reason":reason}),
                        None => json!({"state":"at_cut"}),
                    });
                }
                Ok(Ok(json!({"refs":replies})))
            })
            .map_err(|_| unavailable())?
    }

    pub fn agent_move_import(
        &self,
        request: &Request,
        items: &[ItemBytes],
    ) -> Result<Value, ErrorBody> {
        self.fenced_write_or_rollback(|tx| {
            let mut cut = Cut::load(tx, cut_id(request))?;
            if let Some(reply) = cut.replay(request)? {
                return Ok(reply);
            }
            let step = match cut.check(request) {
                Ok(step) => step,
                Err(error) => return Ok(Err(error)),
            };
            let mut staging = Vec::new();
            let mut answers = Vec::new();
            let stream_cut = source_cut(request).unwrap_or_else(|| cut_id(request));
            for item in items {
                let mut answer = json!({"sessionRef":session_ref(&item.agent, stream_cut),
                    "endOffset":item.bytes.len(), "digest":sha256_hex_of_bytes(&item.bytes)});
                match self.open_move_app(tx, request, item) {
                    Ok(Some(app)) => staging.push(app),
                    Ok(None) => answer["dropped"] = json!({"fleet_key_unavailable":1}),
                    Err(error) => return Ok(Err(error)),
                }
                answers.push(answer);
            }
            if !staging.is_empty() {
                match super::super::policy_token::serving_role(tx) {
                    Ok(()) => (),
                    Err(super::super::PolicyTokenError::NotFound) => {
                        return Ok(Err(participant_failed(
                            "bot_tokens_not_served_here",
                            "This vault does not serve GitHub App bot tokens.",
                        )))
                    }
                    Err(_) => return Ok(Err(unavailable())),
                }
            }
            if let Err(error) = self.check_receiver(tx, request, &staging)? {
                return Ok(Err(error));
            }
            checkpoint::insert(tx, request, "receiver", "imported")?;
            if !staging.is_empty() {
                let id = cut_id(request);
                for app in &staging {
                    checkpoint::bind_app(tx, id, app)?;
                }
                let plaintext = Zeroizing::new(
                    serde_json::to_vec(&staging).map_err(|_| rusqlite::Error::InvalidQuery)?,
                );
                let blob = envelope::seal(
                    &self.key,
                    &plaintext,
                    &local::staging_binding(&local::staging_name(id)),
                )
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
                tx.execute(
                    "UPDATE agent_moves SET staged_payload = ?2 WHERE cut_id = ?1",
                    params![id, blob],
                )?;
            }
            let reply = json!({"items":answers});
            cut.finish(tx, request, step, &reply)?;
            Ok(Ok(reply))
        })
        .map_err(|_| unavailable())?
    }

    fn open_move_app(
        &self,
        conn: &Connection,
        request: &Request,
        item: &ItemBytes,
    ) -> Result<Option<App>, ErrorBody> {
        let cut = source_cut(request).unwrap_or_else(|| cut_id(request));
        match capsule::open(&self.key, conn, cut, &item.agent, &item.bytes) {
            Ok(app) if !app.rotation_pending() => Ok(Some(app)),
            Err(capsule::CapsuleError::MissingEpoch) if source_cut(request).is_some() => Ok(None),
            Err(capsule::CapsuleError::UnknownFormat) => Err(ErrorBody::with_typed_detail(
                Detail::IncompatibleVersion(IncompatibleVersionDetail::new("unknown", FORMAT)),
                "The vault cannot read this GitHub App stream format",
            )),
            Ok(_) | Err(capsule::CapsuleError::Invalid) if request.op() == Op::Import => {
                Err(ErrorBody::new(
                    RefusalCode::DigestMismatch,
                    "The GitHub App stream could not be authenticated",
                ))
            }
            _ => Err(unavailable()),
        }
    }

    pub(super) fn check_receiver(
        &self,
        tx: &Transaction<'_>,
        request: &Request,
        staging: &[App],
    ) -> rusqlite::Result<Result<(), ErrorBody>> {
        let mut busy = Vec::new();
        let cut = Some(cut_id(request));
        for r in refs(request).as_slice() {
            let agent = &r.r#ref;
            let local = app::snapshot(self, tx, agent)?;
            let incoming = staging.iter().find(|app| app.agent == *agent);
            let competing_slug = match incoming {
                Some(app) => checkpoint::frozen_app_except(tx, &app.record.id, cut)?.is_some(),
                None => false,
            };
            let running =
                if checkpoint::frozen_agent_except(tx, agent, cut)?.is_some() || competing_slug {
                    Some(BusyReason::OtherMove)
                } else {
                    local
                        .as_ref()
                        .and_then(|(app, pending)| snapshot_busy(app, *pending))
                };
            if let Some(reason) = running {
                busy.push(reason.to_refusal_entry(agent));
                continue;
            }
            if let Some(reason) = app::conflict(tx, local.as_ref().map(|(app, _)| app), incoming)? {
                return Ok(Err(ErrorBody::new(RefusalCode::LocalAdvanced, reason)));
            }
        }
        Ok(if busy.is_empty() {
            Ok(())
        } else {
            Err(busy_refusal(busy))
        })
    }
}
