//! Vault-side snapshots and delivery state for the sync hub transport.

use super::{account_id, apply, features, handover, live, memory, secret_members, status, *};
use crate::{
    hub_counters::HubGeneration,
    sync_seal::{PublicKey, SecretsMode},
};
use apply::{Domain, Item, ItemName, ItemSource, List, Note, Plaintext};
use rusqlite::{params, Connection};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

pub struct SyncWriteTarget<'a> {
    pub fingerprint: &'a str,
    pub stream_key: &'a str,
    pub box_id: &'a str,
    pub key: &'a PublicKey,
}

#[derive(Clone, Copy)]
pub enum SyncTransportCondition {
    KeyMissing,
    KeyUnverified,
    ListTooLarge,
    ListRejected,
    RemovalTargetUnavailable,
}

impl SyncTransportCondition {
    fn reason(self) -> &'static str {
        match self {
            Self::KeyMissing => status::KEY_MISSING,
            Self::KeyUnverified => "key_unverified",
            Self::ListTooLarge => "list_too_large",
            Self::ListRejected => "list_rejected",
            Self::RemovalTargetUnavailable => "removal_target_unavailable",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    List,
    EmptyAbandon,
    Ended,
}

/// A point-in-time plaintext. Only the transport may send it, after checking
/// the fully encoded envelope size and reserving the generation.
pub struct SyncWrite {
    plaintext: Zeroizing<Vec<u8>>,
    digest: [u8; 32],
    generation: HubGeneration,
    written: i64,
    kind: Kind,
    active: bool,
    credential_items: Vec<(String, String)>,
    /// Like `credential_items`, for agent secrets: (name, item id).
    secret_items: Vec<(String, String)>,
}

/// Held from reservation through the hub write and delivery recording.
/// Dropping it does not erase the durable generation reservation.
pub struct ReservedSyncWrite(Arc<AtomicU64>);

impl Drop for ReservedSyncWrite {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl SyncWrite {
    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    pub fn generation(&self) -> HubGeneration {
        self.generation
    }

    pub fn is_empty_abandon(&self) -> bool {
        self.kind == Kind::EmptyAbandon
    }
}

struct Stream {
    written: i64,
    delivered: i64,
    first_abandon: Option<i64>,
    digest: Option<Vec<u8>>,
}

fn stream(conn: &Connection, target: &SyncWriteTarget<'_>) -> rusqlite::Result<Option<Stream>> {
    conn.query_row(
        "SELECT written_generation, delivered_generation, first_abandon_generation, last_written_digest
         FROM sync_peers WHERE fingerprint = ?1 AND stream_key = ?2 AND box = ?3 AND removed = 0",
        params![target.fingerprint, target.stream_key, target.box_id],
        |r| {
            let parse = |s: String| {
                apply::generation(&s).and_then(|g| i64::try_from(g).ok())
                    .ok_or_else(|| rusqlite_err("invalid stored sync generation"))
            };
            Ok(Stream {
                written: parse(r.get(0)?)?,
                delivered: parse(r.get(1)?)?,
                first_abandon: r.get::<_, Option<String>>(2)?.map(parse).transpose()?,
                digest: r.get(3)?,
            })
        },
    ).optional()
}

/// Why this computer doesn't exchange saved keys with the person's other computers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOff {
    /// The setting for the sync of saved keys is off.
    SecretsSync,
    /// The setting for sharing logins is off, which stops the keys, too.
    LoginSharing,
    /// `ck auth federation mapping off` closed the vault to other computers.
    MemberMapping,
    /// The vault hasn't opened to other computers yet. It does so by itself.
    NotStarted,
}

impl SyncOff {
    /// The reason and the text for a person, if somebody turned the sync off. Nothing
    /// changes then until that person turns it on again.
    pub fn setting(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::SecretsSync => Some((
                "secrets_sync_off",
                "Sync of saved keys is off on this computer.",
            )),
            Self::LoginSharing => Some((
                "login_sharing_off",
                "Sharing logins is off on this computer. That also stops the sync of saved keys.",
            )),
            Self::MemberMapping => Some((
                "member_mapping_off",
                "This computer doesn't work with your other computers, so saved keys don't sync.",
            )),
            Self::NotStarted => None,
        }
    }
}

fn sync_off(conn: &Connection) -> rusqlite::Result<Option<SyncOff>> {
    use crate::federation::MEMBER_MAPPING_SETTING;
    use federation_store::{login_sharing_conn, read_setting};

    // These are the applied values, not the file setting or a pairing notice.
    Ok(if !EncryptedStore::secrets_sync_read_only(conn)? {
        Some(SyncOff::SecretsSync)
    } else if !login_sharing_conn(conn)? {
        Some(SyncOff::LoginSharing)
    } else {
        match read_setting(conn, MEMBER_MAPPING_SETTING)?.as_deref() {
            Some("true") => None,
            Some(_) => Some(SyncOff::MemberMapping),
            None => Some(SyncOff::NotStarted),
        }
    })
}

pub(super) fn can_exchange(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(sync_off(conn)?.is_none())
}

impl EncryptedStore {
    /// Read the applied choice, independently of other sync prerequisites.
    pub fn secrets_sync_read_only(conn: &Connection) -> rusqlite::Result<bool> {
        Ok(matches!(
            federation_store::read_setting(conn, crate::settings::SECRETS_SYNC)?.as_deref(),
            None | Some("true")
        ))
    }

    pub fn secrets_sync(&self) -> Result<bool, StoreOpError> {
        Ok(self.store.with_conn(Self::secrets_sync_read_only)?)
    }

    /// [`Self::sync_off`] without the writer lease.
    pub fn sync_off_read_only(conn: &Connection) -> rusqlite::Result<Option<SyncOff>> {
        sync_off(conn)
    }

    /// Why this computer exchanges no synced items, or `None` while it does. A phone's
    /// change to a synced item is refused then, because it would not reach the other
    /// computers.
    pub fn sync_off(&self) -> Result<Option<SyncOff>, StoreOpError> {
        Ok(self.store.with_conn(sync_off)?)
    }

    pub(in crate::store) fn write_secrets_sync_tx(
        tx: &rusqlite::Transaction<'_>,
        enabled: bool,
    ) -> rusqlite::Result<()> {
        if Self::secrets_sync_read_only(tx)? != enabled {
            federation_store::write_setting_tx(
                tx,
                crate::settings::SECRETS_SYNC,
                if enabled { "true" } else { "false" },
            )?;
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn record_secrets_sync(&self, enabled: bool) -> Result<(), StoreOpError> {
        Ok(self.fenced_write(|tx| Self::write_secrets_sync_tx(tx, enabled))?)
    }
}

pub(super) fn ready_for_items(conn: &Connection, own_box: &str) -> rusqlite::Result<bool> {
    Ok(can_exchange(conn)?
        && conn.query_row(
            "SELECT recovery_id IS NULL AND (current_box IS NULL OR current_box = ?1)
                AND NOT EXISTS (SELECT 1 FROM sync_conditions WHERE active = 1
                                AND reason = 'abandon_blocked_unreadable')
         FROM sync_state WHERE singleton = 1",
            [own_box],
            |r| r.get(0),
        )?)
}

struct WriteState {
    kind: Kind,
    abandon_id: Option<String>,
    reserved_empty: Option<i64>,
}

fn write_state(
    conn: &Connection,
    own_box: &str,
    active: bool,
    stream: &Stream,
) -> rusqlite::Result<Option<WriteState>> {
    let abandon_id: Option<String> = conn.query_row(
        "SELECT abandon_id FROM sync_state WHERE singleton = 1",
        [],
        |r| r.get(0),
    )?;
    let reserved_empty = stream
        .first_abandon
        .filter(|first| stream.delivered < *first);
    let kind = if !active {
        // An empty abandonment carries no values and must land at its
        // reserved generation before a higher generation can end the stream.
        if reserved_empty.is_some() && abandon_id.is_some() {
            Kind::EmptyAbandon
        } else {
            Kind::Ended
        }
    } else if !ready_for_items(conn, own_box)? {
        return Ok(None);
    } else if abandon_id.is_some() && (reserved_empty.is_some() || stream.first_abandon.is_none()) {
        Kind::EmptyAbandon
    } else {
        Kind::List
    };
    Ok(Some(WriteState {
        kind,
        abandon_id,
        reserved_empty,
    }))
}

impl EncryptedStore {
    pub fn sync_transport_enabled(&self) -> Result<bool, StoreOpError> {
        Ok(self.store.with_conn(can_exchange)?)
    }

    pub fn sync_transport_ready(&self, own_box: &str) -> Result<bool, StoreOpError> {
        if self.sync_abandonment_blocks_lists()? {
            return Ok(false);
        }
        Ok(self
            .store
            .with_conn(|conn| ready_for_items(conn, own_box))?)
    }

    pub fn sync_transport_recovery_pending(&self) -> Result<bool, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT recovery_id IS NOT NULL FROM sync_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
        })?)
    }

    /// Only a current verified key can replace the last target, including when
    /// the same stream moves or reappears. A move preserves its counters.
    /// `secrets_mode` is what the verified key entry states; it is recorded for
    /// sync status only.
    ///
    /// `still_current` runs once the write fence is held and before anything is
    /// written; returning false records nothing. It must not access the store.
    pub fn record_verified_sync_target(
        &self,
        target: &SyncWriteTarget<'_>,
        secrets_mode: Option<SecretsMode>,
        still_current: impl FnOnce() -> bool,
    ) -> Result<(), StoreOpError> {
        let public = [
            target.key.ml_kem_768.as_slice(),
            target.key.x25519.as_slice(),
        ]
        .concat();
        Ok(self.fenced_write(|tx| {
            if !still_current() {
                return Ok(());
            }
            tx.execute(
                "INSERT INTO sync_peers (fingerprint, stream_key, box, verified_target, prior_stream_at_address)
                 VALUES (?1, ?2, ?3, ?4, EXISTS(
                     SELECT 1 FROM sync_peers WHERE box = ?3 AND verified_target = ?4 AND written_generation <> '0'
                       AND (fingerprint <> ?1 OR stream_key <> ?2)))
                 ON CONFLICT(fingerprint, stream_key) DO UPDATE SET
                     box = excluded.box, verified_target = excluded.verified_target,
                     prior_stream_at_address = excluded.prior_stream_at_address,
                     removed = 0, removal_ended = 0
                 WHERE box <> excluded.box OR removed <> 0 OR verified_target IS NOT excluded.verified_target",
                params![target.fingerprint, target.stream_key, target.box_id, public],
            )?;
            // A key change invalidates the old stream's target even though its
            // history remains in the store.
            let replaced = tx.execute(
                "UPDATE sync_peers SET removed = 1, removal_ended = 1
                 WHERE fingerprint = ?1 AND stream_key <> ?2 AND removal_ended = 0",
                params![target.fingerprint, target.stream_key],
            )?;
            if replaced != 0 {
                // The vault that promised to hand these rows back may be gone.
                let retained = apply::load_retained(tx, &self.key)?;
                super::abandon::release_closed_stream_holds_tx(
                    tx,
                    &self.key,
                    target.fingerprint,
                    Some(target.stream_key),
                    &retained,
                )?;
            }
            status::record_verified_secrets_mode_tx(
                tx,
                target.fingerprint,
                target.stream_key,
                secrets_mode,
            )?;
            tx.execute(
                "UPDATE sync_conditions SET active = 0 WHERE active = 1
                 AND fingerprint = ?1 AND reason IN (?2, ?3)",
                params![
                    target.fingerprint,
                    status::KEY_MISSING,
                    SyncTransportCondition::KeyUnverified.reason()
                ],
            )?;
            Ok(())
        })?)
    }

    /// `still_current` runs once the write fence is held and before anything is
    /// written; returning false records nothing. It must not access the store.
    pub fn record_sync_transport_condition(
        &self,
        fingerprint: &str,
        stream_key: &str,
        condition: SyncTransportCondition,
        still_current: impl FnOnce() -> bool,
    ) -> Result<(), StoreOpError> {
        Ok(self.fenced_write(|tx| {
            if !still_current() {
                return Ok(());
            }
            match condition {
                SyncTransportCondition::ListRejected => {
                    apply::set_condition(tx, fingerprint, stream_key, condition.reason())
                }
                SyncTransportCondition::KeyMissing | SyncTransportCondition::KeyUnverified => {
                    // Neither observation tells us the peer's current secrets mode.
                    status::forget_secrets_mode_tx(tx, fingerprint, stream_key)?;
                    let missing = matches!(condition, SyncTransportCondition::KeyMissing);
                    let other = if missing {
                        SyncTransportCondition::KeyUnverified
                    } else {
                        SyncTransportCondition::KeyMissing
                    };
                    tx.execute(
                        "UPDATE sync_conditions SET active = 0 WHERE active = 1
                         AND fingerprint = ?1 AND stream_key = ?2 AND reason = ?3",
                        params![fingerprint, stream_key, other.reason()],
                    )?;
                    if missing {
                        tx.execute(
                            "INSERT INTO sync_conditions (fingerprint, stream_key, reason, count, active)
                             VALUES (?1, ?2, ?3, 0, 1)
                             ON CONFLICT DO UPDATE SET active = 1 WHERE active = 0",
                            params![fingerprint, stream_key, condition.reason()],
                        )?;
                        Ok(())
                    } else {
                        set_active_once(tx, fingerprint, stream_key, condition.reason())
                    }
                }
                _ => set_active_once(tx, fingerprint, stream_key, condition.reason()),
            }
        })?)
    }

    /// Applies only while the local sync gates still permit exchange. An off
    /// toggle that wins the store transaction cannot be followed by a late apply.
    /// `still_current` runs once the write fence is held; returning false applies
    /// nothing and returns `None`. It must not access the store.
    pub fn apply_current_sync_list(
        &self,
        ctx: &SyncReadContext<'_>,
        plaintext: &[u8],
        still_current: impl FnOnce() -> bool,
    ) -> Result<Option<SyncApplyOutcome>, StoreOpError> {
        let (outcome, _) = self.fenced_write_after_commit(
            |tx| {
                if !still_current() || !ready_for_items(tx, ctx.own_box)? {
                    return Ok((None, Vec::new()));
                }
                let (outcome, credentials) = self.apply_verified_sync_list_tx(
                    tx,
                    ctx,
                    plaintext,
                    Some(&mut |tx, retained, prior, continued| {
                        handover::copy_live(tx, &self.key, retained, prior, continued)
                    }),
                )?;
                Ok((Some(outcome), credentials))
            },
            |(_, credentials)| {
                for id in credentials {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        Ok(outcome)
    }

    /// In particular, an eligible write can contain zero items without being
    /// an `ended`. `active` comes from the current bound/listed peer predicate.
    pub fn prepare_sync_write(
        &self,
        target: &SyncWriteTarget<'_>,
        own_box: &str,
        own_key_id: &str,
        active: bool,
        force: bool,
    ) -> Result<Option<SyncWrite>, StoreOpError> {
        let preliminary = self.store.with_conn(|conn| {
            let Some(stream) = stream(conn, target)? else {
                return Ok(None);
            };
            write_state(conn, own_box, active, &stream)
        })?;
        let ordinary_preflight = match preliminary {
            None => return Ok(None),
            Some(WriteState {
                kind: Kind::List, ..
            }) => self.check_sync_owned_items_for_publish(target.fingerprint, target.stream_key)?,
            _ => false,
        };
        Ok(self.fenced_write(|tx| {
            let Some(stream) = stream(tx, target)? else {
                return Ok(None);
            };
            let Some(WriteState {
                kind,
                abandon_id,
                reserved_empty,
            }) = write_state(tx, own_box, active, &stream)?
            else {
                return Ok(None);
            };
            if kind == Kind::List && !ordinary_preflight {
                return Ok(None);
            }
            let (mut plain, floor, digest, left_out, enriched) =
                match self.outgoing_content(tx, target, own_box, own_key_id, kind, abandon_id)? {
                    Outgoing::Unreadable => {
                        set_active_once(
                            tx,
                            target.fingerprint,
                            target.stream_key,
                            "own_item_unreadable",
                        )?;
                        return Ok(None);
                    }
                    Outgoing::Ready {
                        plain,
                        floor,
                        digest,
                        left_out,
                        enriched,
                    } => (plain, floor, digest, left_out, enriched),
                };
            if kind != Kind::EmptyAbandon && !force && stream.digest.as_deref() == Some(&digest) {
                return Ok(None);
            }
            let next = if kind == Kind::EmptyAbandon {
                reserved_empty
            } else {
                None
            }
            .or_else(|| stream.written.checked_add(1))
            .and_then(HubGeneration::new);
            let Some(generation) = next else {
                set_active_once(
                    tx,
                    target.fingerprint,
                    target.stream_key,
                    "generation_exhausted",
                )?;
                return Ok(None);
            };
            if left_out {
                memory::record_left_out_tx(tx, target.fingerprint, target.stream_key)?;
            }
            if let Plaintext::List(list) = &mut plain {
                for item in &list.items {
                    if enriched.contains(&item.item_id) {
                        secret_members::persist_projection(tx, &self.key, item)?;
                    }
                }
                list.generation = generation.get().to_string();
                list.for_you.floor = floor;
            }
            let named_items = |domain: Domain| match &plain {
                Plaintext::List(list) => list
                    .items
                    .iter()
                    .filter_map(|item| Some((item.name.as_ref()?, &item.item_id)))
                    .filter(|(name, _)| name.domain == domain)
                    .map(|(name, item_id)| (name.id.clone(), item_id.clone()))
                    .collect(),
                Plaintext::Ended {} => Vec::new(),
            };
            let credential_items = named_items(Domain::Credential);
            let secret_items = named_items(Domain::Secret);
            let plaintext = Zeroizing::new(
                serde_json::to_vec(&plain)
                    .map_err(|_| rusqlite_err("cannot encode sync plaintext"))?,
            );
            Ok(Some(SyncWrite {
                plaintext,
                digest,
                generation,
                written: stream.written,
                kind,
                active,
                credential_items,
                secret_items,
            }))
        })?)
    }

    /// Whether the contents this vault would write to `target` now have the digest that
    /// its last delivery on that stream recorded, so nothing is waiting to be published.
    /// The comparison uses the same digest `prepare_sync_write` uses to skip an
    /// unchanged write, which leaves out the feedback floor. `None` means it cannot
    /// tell: the stream is unknown, nothing may be written to it yet, or one of this
    /// vault's own items is unreadable. A pending empty abandonment list always counts
    /// as unpublished, because the writer sends it whatever the digest. Writes nothing.
    pub fn sync_outgoing_matches_delivered(
        &self,
        target: &SyncWriteTarget<'_>,
        own_box: &str,
        own_key_id: &str,
        active: bool,
    ) -> Result<Option<bool>, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            let read = conn.unchecked_transaction()?;
            let Some(stream) = stream(&read, target)? else {
                return Ok(None);
            };
            let Some(WriteState {
                kind, abandon_id, ..
            }) = write_state(&read, own_box, active, &stream)?
            else {
                return Ok(None);
            };
            if kind == Kind::EmptyAbandon {
                return Ok(Some(false));
            }
            Ok(
                match self.outgoing_content(&read, target, own_box, own_key_id, kind, abandon_id)? {
                    Outgoing::Unreadable => None,
                    Outgoing::Ready { digest, .. } => {
                        Some(stream.digest.as_deref() == Some(&digest[..]))
                    }
                },
            )
        })?)
    }

    /// Build the plaintext for one write of `kind` to `target`, with its feedback floor
    /// taken out and returned separately, and the digest that identifies the content.
    /// Reads only; the caller decides what an unreadable own item means.
    fn outgoing_content(
        &self,
        conn: &Connection,
        target: &SyncWriteTarget<'_>,
        own_box: &str,
        own_key_id: &str,
        kind: Kind,
        abandon_id: Option<String>,
    ) -> rusqlite::Result<Outgoing> {
        let mut enriched = BTreeSet::new();
        let mut plain = match kind {
            Kind::Ended => Plaintext::Ended {},
            _ => {
                let (items, notes, continued) = if kind == Kind::List {
                    let capable = features::declares(
                        conn,
                        target.fingerprint,
                        target.stream_key,
                        super::edit_backfill::SECRET_EDIT_CAPABILITY,
                    )?;
                    let Some(mut items) =
                        owned_items(conn, &self.key, own_box, capable, &mut enriched)?
                    else {
                        return Ok(Outgoing::Unreadable);
                    };
                    features::hold_back_unreadable(
                        conn,
                        &self.key,
                        target.fingerprint,
                        target.stream_key,
                        &mut items,
                    )?;
                    for (member, capability) in [
                        ("account_id", crate::sync_seal::ACCOUNT_ID_CAPABILITY),
                        ("lineage", crate::sync_seal::CREDENTIAL_LINEAGE_CAPABILITY),
                    ] {
                        account_id::leave_out_credential_member(
                            conn,
                            target.fingerprint,
                            target.stream_key,
                            &mut items,
                            member,
                            capability,
                        )?;
                    }
                    let continued = if capable {
                        super::replacement::outgoing(conn)?
                    } else {
                        Vec::new()
                    };
                    (items, notes(conn)?, continued)
                } else {
                    (Vec::new(), Vec::new(), Vec::new())
                };
                Plaintext::List(Box::new(List {
                    generation: "0".into(),
                    abandon_id,
                    items,
                    notes,
                    continued,
                    waiting_notes: Vec::new(),
                    set_aside: Vec::new(),
                    for_you: self.sync_feedback_from_conn(
                        conn,
                        target.fingerprint,
                        target.stream_key,
                    )?,
                }))
            }
        };
        let floor = without_floor(&mut plain);
        let left_out = match &mut plain {
            Plaintext::List(list) => {
                memory::fit_deletions(conn, &self.key, target.fingerprint, list)?
            }
            Plaintext::Ended {} => false,
        };
        let content = Zeroizing::new(
            serde_json::to_vec(&(
                own_box,
                own_key_id,
                target.box_id,
                target.key.key_id(),
                &plain,
            ))
            .map_err(|_| rusqlite_err("cannot encode sync content"))?,
        );
        let digest = audit::payload_fingerprint(&self.audit_key, &content);
        Ok(Outgoing::Ready {
            plain,
            floor,
            digest,
            left_out,
            enriched,
        })
    }

    /// Reserve after encoding and checking the cap. A failed hub put does not
    /// spend a delivery, and a reserved empty abandon list retries in place.
    pub fn reserve_sync_write(
        &self,
        target: &SyncWriteTarget<'_>,
        own_box: &str,
        write: &SyncWrite,
    ) -> Result<Option<ReservedSyncWrite>, StoreOpError> {
        Ok(self.fenced_write(|tx| {
            let Some(stream) = stream(tx, target)? else { return Ok(None) };
            let Some(WriteState { kind, reserved_empty, .. }) = write_state(tx, own_box, write.active, &stream)?
            else { return Ok(None) };
            if stream.written != write.written || kind != write.kind { return Ok(None); }
            // Sealing happens outside this transaction. A mark made in between
            // invalidates the list even if the marked row was then removed.
            for (id, item_id) in &write.credential_items {
                let ready: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sync_owned_items WHERE item_id = ?1)
                        AND NOT EXISTS(SELECT 1 FROM credentials
                                       WHERE credential_id = ?2 AND this_computer_only = 1)",
                    params![item_id, id],
                    |row| row.get(0),
                )?;
                if !ready {
                    return Ok(None);
                }
            }
            for (name, item_id) in &write.secret_items {
                let ready: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sync_owned_items WHERE item_id = ?1)
                        AND NOT EXISTS(SELECT 1 FROM agent_secrets
                                       WHERE name = ?2 AND this_computer_only = 1)",
                    params![item_id, name],
                    |row| row.get(0),
                )?;
                if !ready {
                    return Ok(None);
                }
            }
            if reserved_empty != Some(write.generation.get()) {
                let next = write.generation.get().to_string();
                tx.execute(
                    "UPDATE sync_peers SET written_generation = ?3,
                        first_abandon_generation = CASE WHEN ?4 THEN ?3 ELSE first_abandon_generation END
                     WHERE fingerprint = ?1 AND stream_key = ?2",
                     params![target.fingerprint, target.stream_key, next, kind == Kind::EmptyAbandon],
                )?;
            }
            self.active_sync_sends.fetch_add(1, Ordering::SeqCst);
            Ok(Some(ReservedSyncWrite(Arc::clone(&self.active_sync_sends))))
        })?)
    }

    /// Call only after hub success, before processing another incoming list.
    /// Retrying this transaction is safe and does not send another hub entry.
    pub fn record_sync_delivery(
        &self,
        target: &SyncWriteTarget<'_>,
        own_box: &str,
        write: &SyncWrite,
    ) -> Result<(), StoreOpError> {
        Ok(self.fenced_write(|tx| {
            let Some(stream) = stream(tx, target)? else {
                return Err(rusqlite_err("sync stream disappeared during delivery"));
            };
            let generation = write.generation.get();
            if stream.written != generation || stream.delivered > generation {
                return Err(rusqlite_err("sync delivery does not match reservation"));
            }
            if stream.delivered == generation { return Ok(()); }
            tx.execute(
                "UPDATE sync_peers SET delivered_generation = ?3, last_written_digest = ?4, prior_stream_at_address = 0
                 WHERE fingerprint = ?1 AND stream_key = ?2",
                params![target.fingerprint, target.stream_key, generation.to_string(), &write.digest[..]],
            )?;
            if write.kind != Kind::Ended {
                tx.execute(
                    "UPDATE sync_state SET ever_published = 1, current_box = COALESCE(current_box, ?1)
                     WHERE singleton = 1",
                    [own_box],
                )?;
            }
            tx.execute(
                "UPDATE sync_conditions SET active = 0 WHERE active = 1
                   AND ((fingerprint = ?1 AND reason IN ('generation_exhausted', 'removal_target_unavailable'))
                        OR (fingerprint = ?1 AND reason = 'list_too_large' AND ?2)
                        OR (fingerprint IN (?1, '') AND reason = 'own_item_unreadable' AND ?2))",
                params![target.fingerprint, write.kind == Kind::List],
            )?;
            Ok(())
        })?)
    }
}

enum Outgoing {
    /// One of this vault's own items could not be read, so no list can be built.
    Unreadable,
    Ready {
        plain: Plaintext,
        floor: String,
        digest: [u8; 32],
        /// Remembered deletions were left out so that the list fits.
        left_out: bool,
        enriched: BTreeSet<String>,
    },
}

fn without_floor(plain: &mut Plaintext) -> String {
    match plain {
        Plaintext::Ended {} => String::new(),
        Plaintext::List(list) => std::mem::replace(&mut list.for_you.floor, "0".into()),
    }
}

fn owned_items(
    conn: &Connection,
    key: &MasterKey,
    own_box: &str,
    capable: bool,
    enriched: &mut BTreeSet<String>,
) -> rusqlite::Result<Option<Vec<Item>>> {
    let local_only = this_computer_only::local_only(conn)?;
    let mut stmt = conn.prepare(
        "SELECT item_id, domain, name, version, created_at_ms, from_owner, from_item_id,
                from_version, envelope, corrupt FROM sync_owned_items ORDER BY item_id",
    )?;
    let mut rows = stmt.query([])?;
    let mut items = Vec::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let name = ItemName {
            domain: Domain::from_db(&row.get::<_, String>(1)?)?,
            id: row.get(2)?,
        };
        if local_only.contains(name.domain, &name.id) {
            continue;
        }
        let version = get_sql_uint(row, 3)?;
        let corrupt: bool = row.get(9)?;
        let blob: Vec<u8> = row.get(8)?;
        if corrupt {
            return Ok(None);
        }
        let Some((bytes, decoded)) = live::open_owned_value(key, &id, &name, version, &blob) else {
            return Ok(None);
        };
        let value =
            serde_json::from_slice(&bytes).map_err(|_| rusqlite_err("invalid owned sync value"))?;
        let from = row
            .get::<_, Option<String>>(5)?
            .map(|owner| -> rusqlite::Result<_> {
                Ok(ItemSource {
                    owner,
                    item_id: row.get(6)?,
                    version: get_sql_uint(row, 7)?,
                })
            })
            .transpose()?;
        let version = (version, row.get(4)?);
        let mut item = Item::own(id, own_box.into(), name, version, from, value);
        match secret_members::project(&mut item, &decoded, capable) {
            secret_members::Projection::Enriched => {
                enriched.insert(item.item_id.clone());
            }
            secret_members::Projection::Withheld => continue,
            secret_members::Projection::Unchanged => {}
        }
        items.push(item);
    }
    Ok(Some(items))
}

fn notes(conn: &Connection) -> rusqlite::Result<Vec<Note>> {
    let mut stmt = conn.prepare(
        "SELECT owner, item_id, version, handover FROM sync_replace_notes ORDER BY item_id, version",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(Note {
            owner: row.get(0)?,
            item_id: row.get(1)?,
            version: get_sql_uint(row, 2)?,
            handover: row.get(3)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::taxonomy_tests::rig;
    use serde_json::Value;

    const OWN: &str = "11111111111111111111111111111111";
    const PEER: &str = "22222222222222222222222222222222";
    const STREAM: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const ABANDON: &str = "44444444444444444444444444444444";

    fn setup(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore, PublicKey) {
        let (root, store) = rig(label, 49);
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(
                    tx,
                    crate::federation::MEMBER_MAPPING_SETTING,
                    "true",
                )
            })
            .unwrap();
        let public = store.ensure_sync_key().unwrap();
        store
            .record_verified_sync_target(&target(&public), None, || true)
            .unwrap();
        (root, store, public)
    }

    fn target(key: &PublicKey) -> SyncWriteTarget<'_> {
        SyncWriteTarget {
            fingerprint: PEER,
            stream_key: STREAM,
            box_id: PEER,
            key,
        }
    }

    fn startup_complete(store: &EncryptedStore) {
        store
            .fenced_write(|tx| {
                let token = recovery_id_tx(tx)?.unwrap();
                assert!(end_sync_recovery_tx(tx, &token)?);
                Ok(())
            })
            .unwrap();
    }

    fn snapshot(store: &EncryptedStore, key: &PublicKey, active: bool) -> Option<SyncWrite> {
        store
            .prepare_sync_write(&target(key), OWN, &key.key_id(), active, false)
            .unwrap()
    }

    fn deliver(store: &EncryptedStore, key: &PublicKey, write: &SyncWrite) {
        let _reservation = store
            .reserve_sync_write(&target(key), OWN, write)
            .unwrap()
            .unwrap();
        store
            .record_sync_delivery(&target(key), OWN, write)
            .unwrap();
    }

    #[test]
    fn sync_secret_members_are_prepared_once_and_do_not_change_the_legacy_list() {
        use crate::agent_secret::{self, SecretMaterial};
        use base64::{
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
            Engine as _,
        };
        use serde_json::json;

        const ITEM: &str = "77889900aabbccdd112233445566eeff";
        const VERSION: u64 = 7;
        let name = SyncName::Secret("legacy");
        let (_root, store, key) = setup("sync-lineage-legacy");
        let (_copy_root, copy, copy_key) = setup("sync-lineage-copy");
        let frame = agent_secret::deposit_plaintext(&SecretMaterial::ApiKey(
            b"fixture-example-key".to_vec().into(),
        ));
        let value = json!({"kind":"agent_api_key","scope":{
            "host":"example.com","path_prefix":"","location":"authorization_bearer"},
            "material":STANDARD.encode(frame.expose())});
        let put = agent_secret::SecretPut {
            name: "legacy".into(),
            kind: "agent_api_key".into(),
            host: Some("example.com".into()),
            path_prefix: None,
            port: None,
            location: Some("authorization_bearer".into()),
            origin: None,
            rules: None,
            origins: None,
            program: None,
            r#use: None,
            targets: None,
            material_b64url: URL_SAFE_NO_PAD.encode(frame.expose()),
        };
        for vault in [&store, &copy] {
            startup_complete(vault);
            vault.secret_put_audited(&put, "operator:test").unwrap();
            vault.fenced_write(|tx| {
                let lineage: String = tx.query_row("SELECT lineage FROM agent_secrets WHERE name = 'legacy'", [], |r| r.get(0))?;
                assert!(crate::federation::is_lower_hex_16_bytes(&lineage));
                assert!(tx.execute("DELETE FROM sync_owned_items WHERE domain = 'secret' AND name = 'legacy'", [])? > 0);
                let envelope = seal_owned_value(&vault.key, name, ITEM, VERSION, &serde_json::to_vec(&value).unwrap())?;
                tx.execute("INSERT INTO sync_owned_items (item_id, domain, name, version, created_at_ms, envelope)
                            VALUES (?1, 'secret', 'legacy', ?2, 1, ?3)", params![ITEM, sql_i64(VERSION)?, envelope])?;
                associate_backing_tx(tx, name, ITEM)?;
                tx.execute("UPDATE agent_secrets SET lineage = NULL, held_item = ?1, held_version = ?2 WHERE name = 'legacy'",
                    params![ITEM, sql_i64(VERSION)?])?;
                Ok(())
            }).unwrap();
        }
        let declare = |vault: &EncryptedStore, capable| {
            let features = if capable {
                vec![super::super::edit_backfill::SECRET_EDIT_CAPABILITY.into()]
            } else {
                Vec::new()
            };
            vault
                .record_sync_peer_features(vec![(PEER.into(), STREAM.into(), features)], || true)
                .unwrap();
        };
        let legacy = snapshot(&store, &key, true).unwrap();
        let before: Value = serde_json::from_slice(legacy.plaintext()).unwrap();
        assert!(before["items"][0]["value"] == value);
        deliver(&store, &key, &legacy);
        let matches = || {
            store
                .sync_outgoing_matches_delivered(&target(&key), OWN, &key.key_id(), true)
                .unwrap()
        };
        assert_eq!(matches(), Some(true));

        declare(&store, true);
        declare(&copy, true);
        assert_eq!(matches(), Some(false));
        store
            .fenced_write(|tx| {
                tx.execute_batch(
                    "CREATE TRIGGER stop_lineage BEFORE UPDATE OF lineage ON agent_secrets BEGIN
                 SELECT RAISE(ABORT, 'fixture stops lineage write');
             END;",
                )
            })
            .unwrap();
        assert!(store
            .prepare_sync_write(&target(&key), OWN, &key.key_id(), true, false)
            .is_err());
        store
            .fenced_write(|tx| {
                let blob: Vec<u8> = tx.query_row(
                    "SELECT envelope FROM sync_owned_items WHERE item_id = ?1",
                    [ITEM],
                    |r| r.get(0),
                )?;
                let (_, decoded) = live::open_owned_value(
                    &store.key,
                    ITEM,
                    &ItemName::of(tx, name)?,
                    VERSION,
                    &blob,
                )
                .unwrap();
                assert!(matches!(decoded, live::SyncValue::Secret(_, _, None)));
                tx.execute_batch("DROP TRIGGER stop_lineage")
            })
            .unwrap();

        let enriched = snapshot(&store, &key, true).unwrap();
        let another = snapshot(&copy, &copy_key, true).unwrap();
        let expected = format!("{ITEM}@{VERSION}");
        for write in [&enriched, &another] {
            let list: Value = serde_json::from_slice(write.plaintext()).unwrap();
            let item = &list["items"][0];
            assert_eq!(item["version"], VERSION);
            assert_eq!(item["value"]["lineage"], expected);
            assert_eq!(item["value"]["rule_ids"], json!([null]));
        }
        let current: Value = serde_json::from_slice(enriched.plaintext()).unwrap();
        crate::test_support::secret_page::record_secret_edit_sample(
            "sync-items.json",
            json!({
                "older_peer":before["items"][0],"capable_peer":current["items"][0],
            }),
        );
        assert_eq!(
            store
                .with_raw_conn(|conn| conn.query_row(
                    "SELECT lineage FROM agent_secrets WHERE name = 'legacy'",
                    [],
                    |r| r.get::<_, String>(0)
                ))
                .unwrap(),
            expected
        );

        declare(&store, false);
        assert_eq!(matches(), Some(true));
        assert!(snapshot(&store, &key, true).is_none());
        declare(&store, true);
        let retry = snapshot(&store, &key, true).unwrap();
        assert!(retry.plaintext() == enriched.plaintext());
        deliver(&store, &key, &retry);
        assert_eq!(matches(), Some(true));
        assert!(snapshot(&store, &key, true).is_none());
    }

    #[test]
    fn sync_list_withholds_a_secret_with_incomplete_members_from_an_older_peer() {
        use crate::agent_secret::{self, SecretMaterial};
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use serde_json::json;

        let (_root, store, key) = setup("sync-lineage-withheld");
        startup_complete(&store);
        let material = SecretMaterial::ApiKey(b"sample".to_vec().into());
        let mut value = json!({"kind":"agent_api_key","scope":{
            "host":"example.com","path_prefix":"","location":"authorization_bearer"},
            "material":STANDARD.encode(agent_secret::deposit_plaintext(&material).expose())});
        let (good, incomplete) = store
            .fenced_write(|tx| {
                let good = insert_owned_item_tx(
                    tx,
                    &store.key,
                    SyncName::Secret("plain"),
                    1,
                    None,
                    &serde_json::to_vec(&value).unwrap(),
                )?;
                value["lineage"] = json!(OWN);
                let incomplete = insert_owned_item_tx(
                    tx,
                    &store.key,
                    SyncName::Secret("incomplete"),
                    1,
                    None,
                    &serde_json::to_vec(&value).unwrap(),
                )?;
                Ok((good, incomplete))
            })
            .unwrap();
        let projected = |write: SyncWrite| {
            let list: Value = serde_json::from_slice(write.plaintext()).unwrap();
            list["items"].as_array().unwrap().clone()
        };

        let items = projected(snapshot(&store, &key, true).unwrap());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["item_id"], good);

        // A capable peer can still receive the incomplete item as unreadable.
        store
            .record_sync_peer_features(
                vec![(
                    PEER.into(),
                    STREAM.into(),
                    vec![super::super::edit_backfill::SECRET_EDIT_CAPABILITY.into()],
                )],
                || true,
            )
            .unwrap();
        let items = projected(snapshot(&store, &key, true).unwrap());
        assert_eq!(items.len(), 2);
        let item = items
            .iter()
            .find(|item| item["item_id"] == incomplete)
            .unwrap();
        assert_eq!(item["value"]["lineage"], OWN);
        assert!(item["value"].get("rule_ids").is_none());
    }

    #[test]
    fn sync_transport_blocks_lists_during_startup_and_durable_abandonment_refusal() {
        let (_root, store, key) = setup("sync-transport-startup");
        assert!(snapshot(&store, &key, true).is_none());
        let ended = snapshot(&store, &key, false).unwrap();
        assert_eq!(ended.plaintext(), br#"{"kind":"ended"}"#);
        deliver(&store, &key, &ended);
        startup_complete(&store);
        assert!(snapshot(&store, &key, true).is_some());
        store
            .fenced_write(|tx| set_active_once(tx, PEER, STREAM, "abandon_blocked_unreadable"))
            .unwrap();
        assert!(snapshot(&store, &key, true).is_none());
    }

    #[test]
    fn sync_transport_corrupt_owned_item_blocks_only_lists_and_clears_after_delivery() {
        let (_root, store, key) = setup("sync-transport-corrupt");
        startup_complete(&store);
        store
            .create(
                "apikey:example",
                &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"own".to_vec(), None),
            )
            .unwrap();
        store
            .fenced_write(|tx| tx.execute("UPDATE sync_owned_items SET corrupt = 1", []))
            .unwrap();
        assert!(snapshot(&store, &key, true).is_none());
        let ended = snapshot(&store, &key, false).unwrap();
        deliver(&store, &key, &ended);
        let unreadable = || {
            store
                .store
                .with_conn(|conn| {
                    conn.query_row(
                        "SELECT active FROM sync_conditions WHERE reason = 'own_item_unreadable'",
                        [],
                        |r| r.get::<_, bool>(0),
                    )
                })
                .unwrap()
        };
        assert!(unreadable());
        store
            .fenced_write(|tx| tx.execute("UPDATE sync_owned_items SET corrupt = 0", []))
            .unwrap();
        let list = snapshot(&store, &key, true).unwrap();
        let body: Value = serde_json::from_slice(list.plaintext()).unwrap();
        assert_eq!(body["items"].as_array().unwrap().len(), 1);
        assert_eq!(body["items"][0]["owner"], OWN);
        assert!(body["items"][0].get("from").is_none());
        assert!(body.get("abandon_id").is_none());
        let _reservation = store
            .reserve_sync_write(&target(&key), OWN, &list)
            .unwrap()
            .unwrap();
        assert!(unreadable());
        store
            .record_sync_delivery(&target(&key), OWN, &list)
            .unwrap();
        assert!(!unreadable());
    }

    #[test]
    fn sync_transport_retries_exact_empty_abandon_before_ordinary_even_for_new_recipient() {
        let (_root, store, key) = setup("sync-transport-empty-abandon");
        startup_complete(&store);
        store
            .create(
                "apikey:example",
                &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"own".to_vec(), None),
            )
            .unwrap();
        store
            .fenced_write(|tx| tx.execute("UPDATE sync_state SET abandon_id = ?1", [ABANDON]))
            .unwrap();
        let first = snapshot(&store, &key, true).unwrap();
        assert!(first.is_empty_abandon());
        assert!(store
            .reserve_sync_write(&target(&key), OWN, &first)
            .unwrap()
            .is_some());
        let published = || {
            store
                .store
                .with_conn(|conn| {
                    conn.query_row("SELECT ever_published FROM sync_state", [], |r| {
                        r.get::<_, bool>(0)
                    })
                })
                .unwrap()
        };
        assert!(!published());
        let retry = snapshot(&store, &key, true).unwrap();
        assert_eq!(retry.generation(), first.generation());
        assert_eq!(retry.plaintext(), first.plaintext());
        let body: Value = serde_json::from_slice(retry.plaintext()).unwrap();
        assert_eq!(body["abandon_id"], ABANDON);
        assert_eq!(body["items"].as_array().unwrap().len(), 0);
        assert_eq!(body["notes"].as_array().unwrap().len(), 0);
        deliver(&store, &key, &retry);
        assert!(published());
        let normal = snapshot(&store, &key, true).unwrap();
        assert!(!normal.is_empty_abandon());
        assert_eq!(
            normal.generation(),
            first.generation().checked_next().unwrap()
        );
        let body: Value = serde_json::from_slice(normal.plaintext()).unwrap();
        assert_eq!(body["abandon_id"], ABANDON);
        assert_eq!(body["items"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn sync_transport_finishes_an_empty_reservation_before_ending_a_paused_stream() {
        let (_root, store, key) = setup("sync-transport-pause-abandon");
        startup_complete(&store);
        store
            .fenced_write(|tx| tx.execute("UPDATE sync_state SET abandon_id = ?1", [ABANDON]))
            .unwrap();
        let first = snapshot(&store, &key, true).unwrap();
        assert!(store
            .reserve_sync_write(&target(&key), OWN, &first)
            .unwrap()
            .is_some());
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(tx, "federation.login_sharing", "false")
            })
            .unwrap();
        let paused = snapshot(&store, &key, false).unwrap();
        assert!(paused.is_empty_abandon());
        assert_eq!(paused.generation(), first.generation());
        assert_eq!(paused.plaintext(), first.plaintext());
        deliver(&store, &key, &paused);
        let ended = snapshot(&store, &key, false).unwrap();
        assert_eq!(
            ended.generation(),
            paused.generation().checked_next().unwrap()
        );
        assert_eq!(ended.plaintext(), br#"{"kind":"ended"}"#);
        deliver(&store, &key, &ended);
        assert!(snapshot(&store, &key, false).is_none());
    }

    const LOCAL_MARK_ID: &str = "apikey:example:local-mark";

    fn mark_local(store: &EncryptedStore) -> Result<(), StoreOpError> {
        store.set_this_computer_only_approved(
            LOCAL_MARK_ID,
            ReviewedRow::default(),
            true,
            "fixture",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
    }

    fn local_mark_snapshot(
        label: &str,
    ) -> (
        crate::test_support::TestTempDir,
        EncryptedStore,
        PublicKey,
        SyncWrite,
    ) {
        let (root, store, key) = setup(label);
        startup_complete(&store);
        store
            .create(
                LOCAL_MARK_ID,
                &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"own".to_vec(), None),
            )
            .unwrap();
        let write = snapshot(&store, &key, true).unwrap();
        assert!(write
            .credential_items
            .iter()
            .any(|(id, _)| id == LOCAL_MARK_ID));
        (root, store, key, write)
    }

    #[test]
    fn this_computer_only_invalidates_a_prepared_list_before_reservation() {
        let (_root, store, key, prepared) = local_mark_snapshot("sync-local-mark-reservation");
        mark_local(&store).unwrap();
        assert!(store
            .reserve_sync_write(&target(&key), OWN, &prepared)
            .unwrap()
            .is_none());
        store
            .remove_audited(LOCAL_MARK_ID, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        assert!(store
            .reserve_sync_write(&target(&key), OWN, &prepared)
            .unwrap()
            .is_none());
        let next = snapshot(&store, &key, true).unwrap();
        assert_eq!(next.generation(), prepared.generation());
        assert!(next.credential_items.is_empty());
        assert!(store
            .reserve_sync_write(&target(&key), OWN, &next)
            .unwrap()
            .is_some());
    }

    #[test]
    fn this_computer_only_refuses_an_active_send_as_busy_and_a_durable_gap_as_synced() {
        let (_root, store, key, write) = local_mark_snapshot("sync-local-mark-gap");
        let reservation = store
            .reserve_sync_write(&target(&key), OWN, &write)
            .unwrap()
            .unwrap();
        let busy = mark_local(&store).unwrap_err();
        assert_eq!(busy.wire_code(), Some("this_computer_only_busy"));
        assert_eq!(busy.wire_class(), Some("transient"));
        drop(reservation);
        let gap = mark_local(&store).unwrap_err();
        assert_eq!(gap.wire_code(), Some("this_computer_only_synced"));
        assert_eq!(gap.wire_class(), Some("permanent"));
        assert!(!store
            .store
            .with_conn(|conn| crate::store::this_computer_only::marked(conn, LOCAL_MARK_ID))
            .unwrap());
    }

    #[test]
    fn outgoing_match_follows_delivery_and_local_changes_and_agrees_with_the_write_skip() {
        let (_root, store, key) = setup("sync-outgoing-match");
        let matches = |active| {
            store
                .sync_outgoing_matches_delivered(&target(&key), OWN, &key.key_id(), active)
                .unwrap()
        };
        let changes = || {
            store
                .store
                .with_conn(|conn| {
                    conn.query_row("SELECT total_changes()", [], |r| r.get::<_, i64>(0))
                })
                .unwrap()
        };
        // The startup check holds lists back, so nothing can be compared yet.
        assert_eq!(matches(true), None);
        startup_complete(&store);
        assert_eq!(matches(true), Some(false));
        let write = snapshot(&store, &key, true).unwrap();
        assert_eq!(matches(true), Some(false), "prepared but not delivered");
        deliver(&store, &key, &write);
        let before = changes();
        assert_eq!(matches(true), Some(true));
        assert_eq!(changes(), before, "the comparison writes nothing");
        assert!(snapshot(&store, &key, true).is_none());

        store
            .create(
                "apikey:example",
                &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"own".to_vec(), None),
            )
            .unwrap();
        assert_eq!(matches(true), Some(false));
        let changed = snapshot(&store, &key, true).unwrap();
        deliver(&store, &key, &changed);
        assert_eq!(matches(true), Some(true));

        // An inactive peer is compared against the end marker it would receive.
        assert_eq!(matches(false), Some(false));
        let other = SyncWriteTarget {
            fingerprint: "55555555555555555555555555555555",
            ..target(&key)
        };
        assert_eq!(
            store
                .sync_outgoing_matches_delivered(&other, OWN, &key.key_id(), true)
                .unwrap(),
            None
        );
    }

    #[test]
    fn sync_status_reports_a_verified_secrets_mode_only_while_it_is_current() {
        let (root, store, public) = setup("sync-secrets-mode-status");
        let mode = |stream: &str| {
            let report = SyncStatus::read(&root.join("store.db"), &store.key).unwrap();
            let json = serde_json::to_value(&report).unwrap();
            json["peers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["fingerprint"] == PEER && p["stream_key"] == stream)
                .map(|p| p["secrets_mode"].clone())
        };
        let record = |key: &SyncWriteTarget<'_>, mode, current: bool| {
            store
                .record_verified_sync_target(key, mode, || current)
                .unwrap();
        };
        assert_eq!(mode(STREAM), Some(Value::Null));

        record(&target(&public), Some(SecretsMode::Fleet), true);
        assert_eq!(mode(STREAM), Some("fleet".into()));
        // A superseded view records nothing.
        record(&target(&public), Some(SecretsMode::Forwarded), false);
        assert_eq!(mode(STREAM), Some("fleet".into()));
        record(&target(&public), Some(SecretsMode::Forwarded), true);
        assert_eq!(mode(STREAM), Some("forwarded".into()));
        record(&target(&public), None, true);
        assert_eq!(mode(STREAM), Some(Value::Null));

        for (condition, degrades) in [
            (SyncTransportCondition::KeyUnverified, true),
            (SyncTransportCondition::KeyMissing, false),
        ] {
            record(&target(&public), Some(SecretsMode::Fleet), true);
            store
                .record_sync_transport_condition(PEER, STREAM, condition, || true)
                .unwrap();
            assert_eq!(mode(STREAM), Some(Value::Null));
            assert_eq!(store.sync_degraded().unwrap(), degrades);
            record(&target(&public), Some(SecretsMode::Fleet), true);
            assert!(store.active_sync_conditions().unwrap().is_empty());
        }

        record(&target(&public), Some(SecretsMode::Fleet), true);
        store
            .record_sync_status_bindings(vec![(PEER.into(), STREAM.into(), PEER.into())], || true)
            .unwrap();
        assert_eq!(mode(STREAM), Some("fleet".into()));
        store
            .record_sync_status_bindings(Vec::new(), || true)
            .unwrap();
        assert_eq!(mode(STREAM), Some(Value::Null));

        // A new stream for the same peer replaces the old stream's mode.
        record(&target(&public), Some(SecretsMode::Fleet), true);
        let moved = "5555555555555555555555555555555555555555555555555555555555555555";
        let next = SyncWriteTarget {
            stream_key: moved,
            ..target(&public)
        };
        record(&next, Some(SecretsMode::Forwarded), true);
        assert_eq!(mode(STREAM), Some(Value::Null));
        assert_eq!(mode(moved), Some("forwarded".into()));
    }
}
