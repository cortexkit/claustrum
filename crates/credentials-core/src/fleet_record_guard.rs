//! Fleet-record evaluation. The carrier supplies snapshots and queues
//! reports; this module does not expose a wire operation or grant permissions.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, MutexGuard,
    },
};

use cortexkit_fleet_records::{
    self as records,
    result::{ResultRecord, State},
    EffectiveSet, KeyBook, Kind, Refusal, MAX_CONTAINER_BYTES,
};

use crate::agent_policy::github_vocabulary::{
    CarriedGithubVocabulary as Vocabulary, GithubActionSupport, DEFAULT_GITHUB_VOCABULARY,
};
use crate::store::fleet_guard_state::BookEpoch;
use crate::store::fleet_records::{
    FleetRecordTransaction, HeldRecord, HoldOutcome, RecordAnswer, RecordKey, RecordPhase,
    SecretCatchUpStatus, StoredAction,
};
use crate::store::sha256_hex_of_bytes;
use crate::{EncryptedStore, StoreOpError};

mod delivery;
mod dispatch;
mod effect;
mod fixed_ids;
pub(crate) use fixed_ids::record_id as new_record_id;
mod flow_bindings;
mod inventory;
mod join_keep;
mod keybook;
mod off_target;
mod record_sign;
mod secret_agent_holder;
mod secret_delivery;
mod secret_listing;
pub(crate) mod secret_permission;
mod secret_permission_rows;
mod secret_preparation;
mod secret_release;
mod secret_removal;
mod secret_switch;
pub(crate) use secret_switch::card_request as kept_card_request;
mod secret_switch_automatic;
mod shown;
#[cfg(any(test, feature = "test-support"))]
pub use fixed_ids::with_fixed_ids;
pub use secret_preparation::{FleetSecretUse, PreparedFlowGrant, SecretPreparation};

pub use cortexkit_fleet_records::result::State as ResultState;
pub(crate) use effect::{effective_revoke_pairs, reviewable_revoke_pairs};
pub(crate) use flow_bindings::{
    applied_flow_rows, fleet_holds_connection_fence, flow_rows_with_pin,
};
pub use inventory::{
    fleet_inventory, fleet_permission_id, is_fleet_permission_id, FleetInventoryPair,
};
pub(crate) use inventory::{
    fleet_inventory_for, fleet_permission_rows, fleet_permission_target, permission_cancel_actions,
    withhold_uncovered_fallbacks, FleetPermissionTarget, SplitPermissionGroup,
};
pub(crate) use join_keep::note_join;
pub use keybook::{FleetKeyBook, KeyBookSnapshot, WatchedKeyRows};
pub(crate) use off_target::list_inert_secret_copies;
pub(crate) use off_target::CheckedShownCancels;
pub use off_target::{InertSecretCopy, InertSecretCopyRow};
pub use record_sign::{sign_record, RecordSignRefusal, SignedRecord};
pub use secret_agent_holder::VerifiedAgentStamp;
pub(crate) use secret_delivery::{is_secret_row, SECRET_ACTIONS};
pub(crate) use secret_listing::{
    listed_holder, listed_payload_holder, own_secret_grants, record_duration, OwnGrantState,
    OwnSecretGrant,
};
pub use secret_permission::{
    AgentPermissionDuration, BuiltSecretPermission, CredentialPermissionDestination,
    SecretPermissionInput, SECRET_GRANT_DELIVER_WINDOW_MS,
};
pub(crate) use secret_permission_rows::{fleet_secret_permission_rows, secret_scope_label};
pub(crate) use secret_release::{flow_matches as fleet_flow_holder_matches, signed_scope};
pub(crate) use secret_removal::{
    fleet_secret_records_ready, grants_ended_with_secret, remove_deleted_credential_grants,
    remove_deleted_secret_grants, remove_emptied_secret_grants, remove_flow_install_grants,
    remove_secret_grant, remove_secret_row, SecretRemoval,
};
pub use secret_switch::{
    SecretSwitchPlan, SecretSwitchPreparation, SwitchCard, MAX_SWITCH_CARD_RECORDS,
    MAX_SWITCH_CARD_ROWS,
};
pub use secret_switch_automatic::AutomaticSwitch;
pub use shown::{record_shown, RecordShownError};

/// Maximum unpadded base64url size of a container the guard can decode.
pub const MAX_CONTAINER_B64URL: usize = (MAX_CONTAINER_BYTES * 4).div_ceil(3);

/// Read the identity and scope of stored evidence without verifying it again.
pub(crate) fn recovery_evidence(
    bytes: &[u8],
    computer: &str,
) -> Option<(crate::store::fleet_records::RecordHeader, bool)> {
    let delivery = delivery::Delivery::decode(bytes).ok()?;
    let (issuer, scope) = match &delivery.record {
        records::Record::Grant(grant) => (&grant.issuer, &grant.computers),
        records::Record::Revoke(revoke) => (&revoke.issuer, &revoke.computers),
        _ => return None,
    };
    if issuer != "claustrum" {
        return None;
    }
    let addressed = match scope {
        records::Computers::Listed(ids) => ids.iter().any(|id| id == computer),
        _ => true,
    };
    Some((delivery.header, addressed))
}

#[cfg(test)]
mod tests;

pub struct FleetRecordGuard {
    machine: String,
    dispatch: Mutex<dispatch::Dispatch>,
    vocabulary: &'static Vocabulary,
    waiting_full: AtomicBool,
    #[cfg(test)]
    secret_action: Option<&'static cingulate_grant::Action>,
    #[cfg(test)]
    secret_catalog_override: Option<claustrum_providers::catalog::ProviderCatalog<'static>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FleetReport {
    pub key: RecordKey,
    pub answer: RecordAnswer,
    pub seq: u64,
}

pub trait ReportSink: Sync {
    /// Take ownership of the report before returning. The handoff cannot fail or
    /// wait for transport. The carrier calls `report_completed` later, outside
    /// the handoff, with the outcome of the transport call.
    fn enqueue(&self, report: FleetReport);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recheck {
    LocalChange,
    Startup,
    Adopted,
    Retry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecheckWork {
    pub retry: bool,
    pub next_deadline_ms: Option<u64>,
    /// The secrets switch is committed, but no caught-up notice newer than it has arrived.
    /// Or permissions of a former fleet wait to be asked for until the joined fleet's
    /// records are here.
    pub awaiting_catch_up: bool,
}

struct Evaluation<'a> {
    machine: &'a str,
    fleet: &'a str,
    /// The record ids of this vault's own secrets switch runs.
    secret_switch_records: BTreeSet<String>,
    /// Digests by record id of the records that ask to keep a former fleet's permissions.
    join_records: BTreeMap<String, String>,
    /// Digests by record id of the grants accepted before a recovery and not delivered again.
    recovered_grants: BTreeMap<String, String>,
    now: u64,
    keys: Option<&'a dyn KeyBook>,
    watched_rows: Option<&'a WatchedKeyRows>,
    waiting_bounds: bool,
    waiting_overflow: Cell<bool>,
    vocabulary: &'a Vocabulary,
    /// The published action `use`. A test can put another one in its place.
    secret_action: &'a cingulate_grant::Action,
    secret_catalog: claustrum_providers::catalog::ProviderCatalog<'a>,
}

impl Evaluation<'_> {
    fn wait_for_key(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        delivery: &delivery::Delivery<'_>,
        hash: &str,
        bytes: usize,
        arrival: Option<u64>,
    ) -> rusqlite::Result<()> {
        if self.waiting_bounds {
            let signer = delivery
                .signer
                .as_ref()
                .ok_or(rusqlite::Error::InvalidQuery)?;
            if !tx.track_waiting_container(
                &delivery.header.key,
                hash,
                signer,
                bytes,
                arrival.unwrap_or(self.now),
                arrival.is_some(),
            )? {
                self.waiting_overflow.set(true);
            }
        }
        Ok(())
    }

    fn should_expire(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        delivery: &delivery::Delivery<'_>,
        hash: &str,
    ) -> rusqlite::Result<bool> {
        if self
            .watched_rows
            .zip(delivery.signer.as_ref())
            .is_some_and(|(book, signer)| !book.names(signer))
        {
            return tx.waiting_container_expired(hash, self.now);
        }
        Ok(false)
    }

    fn verify_container(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        incoming: &delivery::Delivery<'_>,
        bytes: &[u8],
        context: records::Context<'_>,
    ) -> rusqlite::Result<Result<records::Verified, Refusal>> {
        if self.waiting_bounds && incoming.bad_list_digest {
            Ok(Err(Refusal::SignatureInvalid))
        } else if let Some(watched) = self.watched_rows {
            watched.verify(tx, incoming.signer.as_ref(), bytes, context)
        } else {
            Ok(records::verify(bytes, &context))
        }
    }
    /// Whether this vault had accepted exactly this record before a recovery deleted it. Its
    /// delivery deadline was met then and doesn't end it now.
    fn accepted_before(&self, key: &RecordKey) -> bool {
        self.recovered_grants.get(&key.id) == Some(&key.digest)
    }
}

enum Step<T> {
    NeedKeys,
    Done(T, Option<dispatch::Batch>),
}

type WatchInput<'a> = Option<(BookEpoch, &'a WatchedKeyRows)>;

impl FleetRecordGuard {
    pub fn new(machine: String) -> Self {
        Self {
            machine,
            dispatch: Mutex::default(),
            vocabulary: &DEFAULT_GITHUB_VOCABULARY,
            waiting_full: AtomicBool::new(false),
            #[cfg(test)]
            secret_action: None,
            #[cfg(test)]
            secret_catalog_override: None,
        }
    }

    pub fn machine_id(&self) -> &str {
        &self.machine
    }

    fn lock(&self) -> Result<MutexGuard<'_, dispatch::Dispatch>, StoreOpError> {
        self.dispatch
            .lock()
            .map_err(|_| StoreOpError::Store("fleet record report lock poisoned".into()))
    }

    /// End this computer's permissions for saved secrets that an earlier version of the vault
    /// deleted without ending them. Returns whether that was done: `false` before the switch to
    /// fleet permissions, and while this computer waits for the fleet's records after it joined
    /// or was restored. The caller tries again then. A permission ends only once, so repeating
    /// this changes nothing.
    pub fn end_leftover_secret_permissions(
        &self,
        store: &EncryptedStore,
        now_ms: impl FnOnce() -> u64,
    ) -> Result<bool, StoreOpError> {
        // A vault that has to wait asks after every change of its store, so the look alone must
        // not take the store's write lock.
        if !store.with_fleet_record_read(secret_removal::leftovers_can_end)? {
            return Ok(false);
        }
        store.with_fleet_record_transaction_at(now_ms, |tx, now| {
            secret_removal::remove_leftover_secret_grants(tx, Some(&self.machine), now)
        })
    }

    /// The `read_keys` future is polled only if a container passes the cheap checks.
    /// `None` means the required read failed. No guard lock is held during the read.
    pub async fn deliver<K: KeyBook>(
        &self,
        store: &EncryptedStore,
        bytes: &[u8],
        now_ms: impl Fn() -> u64,
        read_keys: impl Future<Output = Option<K>>,
        sink: &dyn ReportSink,
    ) -> Result<RecordAnswer, StoreOpError> {
        self.deliver_from(store, bytes, now_ms, read_keys, None, sink)
            .await
    }

    pub async fn deliver_watched(
        &self,
        store: &EncryptedStore,
        bytes: &[u8],
        now_ms: impl Fn() -> u64,
        watched: WatchInput<'_>,
        sink: &dyn ReportSink,
    ) -> Result<RecordAnswer, StoreOpError> {
        self.deliver_from(
            store,
            bytes,
            now_ms,
            std::future::ready(None::<FleetKeyBook>),
            Some(watched),
            sink,
        )
        .await
    }

    async fn deliver_from<K: KeyBook>(
        &self,
        store: &EncryptedStore,
        bytes: &[u8],
        now_ms: impl Fn() -> u64,
        read_keys: impl Future<Output = Option<K>>,
        watched: Option<WatchInput<'_>>,
        sink: &dyn ReportSink,
    ) -> Result<RecordAnswer, StoreOpError> {
        let incoming = match delivery::Delivery::decode(bytes) {
            Ok(delivery) => delivery,
            Err(code) => return Ok(answer(code)),
        };
        let route = off_target::classify(&incoming, &self.machine);
        if watched.is_some()
            && incoming.bad_list_digest
            && !(incoming.header.kind == Kind::Revoke
                && matches!(route, Some(off_target::OffTarget::Verify { .. })))
        {
            return Ok(answer("signature_invalid"));
        }
        let container_hash = sha256_hex_of_bytes(bytes);
        // A lazy KeyBook read can finish after a timely receipt's deadline.
        let mut received_at = None;
        let mut dropped_shown = false;
        let mut run = |keys| {
            self.transact(
                store,
                sink,
                &now_ms,
                keys,
                watched,
                |tx, env, loaded, dispatch| {
                    if watched.is_some() && incoming.bad_list_digest {
                        if env.fleet == incoming.header.fleet_id
                            && tx.is_unresolved_held_return(&incoming.header, incoming.raw)?
                        {
                            tx.drop_off_target_container(env.fleet, &container_hash)?;
                            return Ok(Step::Done(answer("wrong_computer"), None));
                        }
                        return Ok(Step::Done(answer("signature_invalid"), None));
                    }
                    let key = &incoming.header.key;
                    if !dropped_shown {
                        tx.drop_shown_delivery(&incoming.header.fleet_id, key);
                        dropped_shown = true;
                    }
                    if let Some(route) = route {
                        let step = off_target::deliver(tx, env, &incoming, bytes, route, loaded)?;
                        if matches!(step, Step::Done(..)) {
                            tx.forget_unheld_arrival(key, &container_hash)?;
                        }
                        return Ok(step);
                    }
                    if incoming.header.kind == Kind::Grant && incoming.header.fleet_id == env.fleet
                    {
                        tx.observe_agent_card_delivery(key, env.fleet, env.now)?;
                    }
                    let arrived_at = match received_at {
                        Some(at) => at,
                        None => *received_at
                            .insert(tx.record_arrival(&container_hash)?.unwrap_or(env.now)),
                    };
                    match delivery::replay(tx, key)? {
                        Some(delivery::Replay::Conflict) => {
                            tx.forget_unheld_arrival(key, &container_hash)?;
                            return Ok(Step::Done(answer("record_conflict"), None));
                        }
                        Some(delivery::Replay::Settled) => {
                            let mut row = tx.held(key)?.ok_or(rusqlite::Error::InvalidQuery)?;
                            if row.phase == RecordPhase::Accepted {
                                effect::accepted_answers(tx, env)?;
                                row = tx.held(key)?.ok_or(rusqlite::Error::InvalidQuery)?;
                            }
                            let batch = dispatch.plan_redelivery(tx, env.fleet, &row, bytes)?;
                            tx.forget_unheld_arrival(key, &container_hash)?;
                            return Ok(Step::Done(row.answer, batch));
                        }
                        None => {}
                    }
                    match incoming.stage_one(env) {
                        Ok(_) => {}
                        Err(code) => {
                            tx.forget_unheld_arrival(key, &container_hash)?;
                            let reply = answer(code);
                            if code == "display_mismatch" {
                                if let Some(held) = tx.containers(key)?.first() {
                                    tx.finalize(key, &held.hash, &reply)?;
                                    return Ok(Step::Done(
                                        reply,
                                        Some(dispatch.plan(tx, env.fleet, Recheck::LocalChange)?),
                                    ));
                                }
                            }
                            return Ok(Step::Done(reply, None));
                        }
                    }
                    let gate = effect::fleet_gate(env.fleet, &incoming.header.fleet_id);
                    if gate.is_none() && !loaded {
                        return Ok(Step::NeedKeys);
                    }
                    let first = tx.held(key)?.is_none();
                    let new_container = env.waiting_bounds && !tx.has_container(key, bytes)?;
                    let HoldOutcome::Held { .. } = tx.hold(
                        &incoming.header,
                        bytes,
                        &answer(gate.unwrap_or("keybook_unavailable")),
                    )?
                    else {
                        return Err(rusqlite::Error::InvalidQuery);
                    };
                    let delivered = delivery::Delivered {
                        hash: &container_hash,
                        arrived_at,
                        first,
                        new_container,
                    };
                    let reply = delivery::settle_held(tx, key, env, Some(delivered))?
                        .ok_or(rusqlite::Error::InvalidQuery)?;
                    effect::accepted_answers(tx, env)?;
                    let reply = if matches!(
                        reply.reason.as_deref(),
                        Some("signature_invalid" | "signer_removed" | "answer_pending")
                    ) {
                        reply
                    } else {
                        tx.held(key)?.ok_or(rusqlite::Error::InvalidQuery)?.answer
                    };
                    Ok(Step::Done(
                        reply,
                        Some(dispatch.plan(tx, env.fleet, Recheck::LocalChange)?),
                    ))
                },
            )
        };
        if let Some(answer) = run(None)? {
            return Ok(answer);
        }
        let keys = read_keys.await;
        run(Some(keys.as_ref().map(|keys| keys as &dyn KeyBook)))?.ok_or_else(missing_key_attempt)
    }

    /// Re-evaluate persisted answers after a local change, a timer, startup,
    /// or adoption of a fleet. The action set is diagnostic; it is not used to issue credentials.
    pub async fn recheck<K: KeyBook>(
        &self,
        store: &EncryptedStore,
        now_ms: impl Fn() -> u64,
        trigger: Recheck,
        read_keys: impl Future<Output = Option<K>>,
        sink: &dyn ReportSink,
    ) -> Result<EffectiveSet, StoreOpError> {
        self.recheck_from(store, now_ms, trigger, read_keys, None, sink)
            .await
    }

    pub async fn recheck_watched(
        &self,
        store: &EncryptedStore,
        now_ms: impl Fn() -> u64,
        trigger: Recheck,
        watched: WatchInput<'_>,
        sink: &dyn ReportSink,
    ) -> Result<EffectiveSet, StoreOpError> {
        self.recheck_from(
            store,
            now_ms,
            trigger,
            std::future::ready(None::<FleetKeyBook>),
            Some(watched),
            sink,
        )
        .await
    }

    async fn recheck_from<K: KeyBook>(
        &self,
        store: &EncryptedStore,
        now_ms: impl Fn() -> u64,
        trigger: Recheck,
        read_keys: impl Future<Output = Option<K>>,
        watched: Option<WatchInput<'_>>,
        sink: &dyn ReportSink,
    ) -> Result<EffectiveSet, StoreOpError> {
        let run = |keys| {
            self.transact(
                store,
                sink,
                &now_ms,
                keys,
                watched,
                |tx, env, loaded, dispatch| {
                    let held = tx.held_in_delivery_order()?;
                    if !loaded && !env.fleet.is_empty() {
                        if tx.has_off_target_containers(env.fleet)? {
                            return Ok(Step::NeedKeys);
                        }
                        for row in held.iter().filter(|row| {
                            row.phase == RecordPhase::Held && row.header.fleet_id == env.fleet
                        }) {
                            if let Some(container) = tx.containers(&row.header.key)?.first() {
                                let record = delivery::Delivery::decode(&container.bytes)
                                    .map_err(|_| rusqlite::Error::InvalidQuery)?;
                                if record.stage_one(env).is_ok() {
                                    return Ok(Step::NeedKeys);
                                }
                            }
                        }
                    }
                    off_target::recheck(tx, env)?;
                    tx.hold_changed_secret_destinations(env.fleet, env.now, env.secret_catalog)?;
                    flow_bindings::retire_stale_flow_preparations(
                        tx,
                        Some(env.machine),
                        None,
                        env.now,
                    )?;
                    for row in held
                        .into_iter()
                        .filter(|row| row.phase == RecordPhase::Held)
                    {
                        if delivery::replay(tx, &row.header.key)?.is_none() {
                            delivery::settle_held(tx, &row.header.key, env, None)?;
                        }
                    }
                    let effective = effect::accepted_answers(tx, env)?;
                    Ok(Step::Done(
                        effective,
                        Some(dispatch.plan(tx, env.fleet, trigger)?),
                    ))
                },
            )
        };
        if let Some(effective) = run(None)? {
            return Ok(effective);
        }
        let keys = read_keys.await;
        run(Some(keys.as_ref().map(|keys| keys as &dyn KeyBook)))?.ok_or_else(missing_key_attempt)
    }

    fn transact<T>(
        &self,
        store: &EncryptedStore,
        sink: &dyn ReportSink,
        now_ms: impl FnOnce() -> u64,
        keys: Option<Option<&dyn KeyBook>>,
        watched: Option<WatchInput<'_>>,
        evaluate: impl FnOnce(
            &FleetRecordTransaction<'_, '_>,
            &Evaluation<'_>,
            bool,
            &dispatch::Dispatch,
        ) -> rusqlite::Result<Step<T>>,
    ) -> Result<Option<T>, StoreOpError> {
        let mut dispatch = self.lock()?;
        let secret_action = &secret_delivery::SECRET_ACTIONS.only_use;
        #[cfg(test)]
        let secret_action = self.secret_action.unwrap_or(secret_action);
        let overflow = Cell::new(false);
        let step = store.fleet_record_commit_at(now_ms, |tx, now| {
            let waiting_before = if watched.is_some() {
                tx.waiting_usage()?
            } else {
                (0, 0)
            };
            let fleet = tx.current_fleet()?;
            let watched_rows = watched.flatten().and_then(|(epoch, rows)| {
                store
                    .fleet_guard_book_checks_fleet(epoch, &fleet)
                    .then_some(rows)
            });
            let watch_keys = watched_rows.map(|rows| rows.keys_in(tx)).transpose()?;
            let evaluation = Evaluation {
                machine: &self.machine,
                fleet: &fleet,
                secret_switch_records: tx.secret_switch_record_ids()?,
                join_records: tx.join_card_records()?,
                recovered_grants: tx.recovered_grants()?,
                now,
                keys: keys
                    .flatten()
                    .or(watch_keys.as_ref().map(|keys| keys as &dyn KeyBook)),
                watched_rows,
                waiting_bounds: watched.is_some(),
                waiting_overflow: Cell::new(false),
                vocabulary: self.vocabulary,
                secret_action,
                secret_catalog: self.secret_catalog(),
            };
            let step = evaluate(
                tx,
                &evaluation,
                keys.is_some() || watched.is_some(),
                &dispatch,
            )?;
            if evaluation.waiting_overflow.get() {
                overflow.set(true);
                Err(rusqlite::Error::InvalidQuery)
            } else if watched.is_some() {
                let after = tx.waiting_usage()?;
                Ok((
                    step,
                    after.0 < waiting_before.0 || after.1 < waiting_before.1,
                ))
            } else {
                Ok((step, false))
            }
        });
        let step = match step {
            Err(_) if overflow.get() => {
                if !self.waiting_full.swap(true, Ordering::Relaxed) {
                    tracing::warn!(target: "ck_claustrum::fleet_record_guard", "fleet key waiting capacity exhausted");
                }
                return Err(StoreOpError::Store(
                    "fleet key waiting capacity exhausted".into(),
                ));
            }
            other => other?,
        };
        if step.1 {
            self.waiting_full.store(false, Ordering::Relaxed);
        }
        match step.0 {
            Step::NeedKeys => Ok(None),
            Step::Done(value, batch) => {
                if let Err(error) = store.retry_fleet_guard_mark() {
                    if let Some(batch) = batch {
                        dispatch.defer_unpublished(batch);
                    }
                    return Err(error);
                }
                if let Some(batch) = batch {
                    dispatch.send(batch, sink);
                }
                Ok(Some(value))
            }
        }
    }

    /// A carrier completion can schedule a retry, but can never alter the last
    /// answer authorized for signing. Stale completions are ignored.
    pub fn report_completed(
        &self,
        key: &RecordKey,
        seq: u64,
        delivered: bool,
    ) -> Result<(), StoreOpError> {
        self.lock()?.complete(key, seq, delivered);
        Ok(())
    }

    /// Authorize and sign under the report handoff lock. Only Claustrum reports
    /// pass through this guard; other guards' results have no report here.
    /// The signing action must not call the carrier.
    fn with_signable_result<T>(
        &self,
        store: &EncryptedStore,
        result: &ResultRecord,
        sign: impl FnOnce() -> T,
    ) -> Result<Result<T, &'static str>, StoreOpError> {
        let _lock = self.lock()?;
        let refusal = store.with_fleet_record_transaction(|tx| {
            let fleet = tx.current_fleet()?;
            if let Some(code) = effect::fleet_gate(&fleet, &result.fleet_id) {
                return Ok(Some(code));
            }
            if self.machine != result.machine_id {
                return Ok(Some("machine_mismatch"));
            }
            if result.guard != "claustrum" {
                return Ok(None);
            }
            let key = RecordKey {
                id: result.record_id.clone(),
                digest: result.record_digest.clone(),
            };
            let matches = tx.held(&key)?.is_some_and(|row| {
                row.header.fleet_id == fleet
                    && row.last_reported.is_some_and(|report| {
                        report.fleet_id.as_deref() == Some(fleet.as_str())
                            && report.answer.state == result.state
                            && report.answer.reason == result.reason
                            && report.answer.superseded_by == result.superseded_by
                    })
            });
            Ok((!matches).then_some("result_not_reported"))
        })?;
        Ok(refusal.map_or_else(|| Ok(sign()), Err))
    }

    pub fn records_held(
        &self,
        store: &EncryptedStore,
        now_ms: u64,
    ) -> Result<Vec<HeldRecord>, StoreOpError> {
        let _lock = self.lock()?;
        store.with_fleet_record_transaction(|tx| {
            Ok(tx
                .held_records()?
                .into_iter()
                .filter(|row| row.header.deliver_until_ms.is_none_or(|end| now_ms <= end))
                .collect())
        })
    }

    pub fn recheck_work(
        &self,
        store: &EncryptedStore,
        now_ms: u64,
    ) -> Result<RecheckWork, StoreOpError> {
        let lock = self.lock()?;
        store.with_fleet_record_transaction(|tx| {
            let mut work = RecheckWork {
                retry: lock.has_failed(),
                next_deadline_ms: None,
                awaiting_catch_up: false,
            };
            let catch_up = tx.secret_catch_up_status()?;
            let fleet = tx.current_fleet()?;
            work.awaiting_catch_up = !fleet.is_empty()
                && !tx.caught_up_is_kept_back(&fleet)?
                && (catch_up == SecretCatchUpStatus::Pending || tx.join_awaits_records(&fleet)?);
            work.retry |= !fleet.is_empty() && tx.has_off_target_containers(&fleet)?;
            let mut deadline = |time| {
                if time > now_ms {
                    work.next_deadline_ms =
                        Some(work.next_deadline_ms.map_or(time, |old| old.min(time)));
                }
            };
            let mut awaiting_switch = false;
            let mut held_grants = false;
            for row in tx
                .held_records()?
                .into_iter()
                .filter(|row| row.phase == RecordPhase::Held)
            {
                work.retry |= matches!(
                    row.answer.reason.as_deref(),
                    Some("signer_unknown" | "signer_removed" | "keybook_unavailable")
                );
                awaiting_switch |= row.answer.reason.as_deref() == Some("awaiting_switch");
                if let Some(end) = row.header.deliver_until_ms {
                    held_grants = true;
                    deadline(end.saturating_add(1));
                }
            }
            // With no held grant, skip the query for hour boundaries in saved approval cards.
            if held_grants {
                tx.held_hour_deadlines(now_ms, &mut deadline)?;
            }
            work.retry |= awaiting_switch && catch_up == SecretCatchUpStatus::Complete;
            for grant in tx.accepted_grants(&fleet)? {
                if let Some(expiry) = grant.expires_at_ms {
                    deadline(expiry);
                }
            }
            Ok(work)
        })
    }
}

/// Write down that a grant arrived while this computer has no id yet, so that the vault can't
/// check it or even tell whether it is meant for this computer. Its delivery window is judged by
/// this moment when Connected Devices brings it again. Anything else leaves nothing behind.
pub fn note_early_arrival(
    store: &EncryptedStore,
    bytes: &[u8],
    now_ms: u64,
) -> Result<(), StoreOpError> {
    let Ok(delivery::Delivery {
        record: cortexkit_fleet_records::Record::Grant(grant),
        ..
    }) = delivery::Delivery::decode(bytes)
    else {
        return Ok(());
    };
    if grant.issuer != "claustrum" || now_ms > grant.deliver_until_ms {
        return Ok(());
    }
    let hash = sha256_hex_of_bytes(bytes);
    // Connected Devices repeats the delivery, and only the first one has something to write.
    if store
        .with_fleet_record_read(|tx| tx.record_arrival(&hash))?
        .is_none()
    {
        store.with_fleet_record_transaction(|tx| tx.note_record_arrival(&hash, &grant, now_ms))?;
    }
    Ok(())
}

fn vocabulary_support(vocabulary: &Vocabulary, action: &StoredAction) -> GithubActionSupport {
    vocabulary.check_display(
        &action.id,
        &action.definition_digest,
        &action.label,
        &action.effect,
    )
}

fn missing_key_attempt() -> StoreOpError {
    StoreOpError::Store("fleet record evaluation requested an already loaded KeyBook".into())
}

fn applied() -> RecordAnswer {
    RecordAnswer {
        state: State::Applied,
        reason: None,
        superseded_by: None,
    }
}

fn answer(code: &str) -> RecordAnswer {
    let state = match code {
        "no_current_fleet"
        | "fleet_mismatch"
        | "keybook_unavailable"
        | "record_unsettled"
        | "migration_held"
        | "signer_unknown"
        | "vocabulary_unknown"
        | "answer_pending"
        | "awaiting_switch"
        | "subject_unknown"
        | "holder_not_bound" => State::Waiting,
        "replaced" => State::Superseded,
        "cancelled" => State::Removed,
        "expired" => State::Expired,
        _ => State::Refused,
    };
    RecordAnswer {
        state,
        reason: Some(code.into()),
        superseded_by: None,
    }
}
