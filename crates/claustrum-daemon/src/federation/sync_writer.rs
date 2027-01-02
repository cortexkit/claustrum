//! Reconcile verified sync peers against the latest hub entries and vault state.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use cortexkit_bus_client::ConnectionState;
use credentials_core::{
    federation::is_lower_hex_16_bytes,
    store::{
        EncryptedStore, StoreOpError, SyncApplyOutcome, SyncTransportCondition, SyncWrite,
        SyncWriteTarget,
    },
    sync_seal::SecretsMode,
};
use tokio::sync::watch;

use super::{
    hub::{Backoff, Hub, HubEntry, HubError, HubEvent, HubOperation},
    hub_binding::{HubBinding, HubBindings},
    hub_recovery_key,
    hub_work::{pem, store_work, SigningKey, SigningKeyCache},
    sharing::VaultSharingSnapshot,
    sync_handover,
    sync_reader::{features_key, fleet_stream_key, sign_key, VerifiedPeer},
    sync_restore,
    sync_status::OutgoingObservations,
};

pub(in crate::federation) const SYNC_BUCKET: &str = "vault-synced-items";
const MAX_SYNC_HUB_VALUE_BYTES: usize = 262_144;

pub(super) fn fits_hub_value(len: usize) -> bool {
    len <= MAX_SYNC_HUB_VALUE_BYTES
}

type Bindings = watch::Receiver<Option<HubBindings>>;
type Pairings = watch::Receiver<Option<Arc<VaultSharingSnapshot>>>;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StreamId(String, String);

impl VerifiedPeer {
    fn stream(&self) -> StreamId {
        StreamId(self.fingerprint.clone(), self.stream_key.clone())
    }

    fn target(&self) -> SyncWriteTarget<'_> {
        SyncWriteTarget {
            fingerprint: &self.fingerprint,
            stream_key: &self.stream_key,
            box_id: &self.box_id,
            key: &self.public,
        }
    }
}

struct Candidate {
    binding: HubBinding,
    listed: bool,
}

fn status_stream(binding: &HubBinding) -> String {
    binding
        .fleet_record_ed25519
        .as_ref()
        .map_or_else(|| "unverified".into(), fleet_stream_key)
}

fn candidates(
    bindings: Option<&HubBindings>,
    snapshot: Option<&VaultSharingSnapshot>,
) -> Vec<Candidate> {
    let (Some(bindings), Some(snapshot)) = (bindings, snapshot) else {
        return Vec::new();
    };
    bindings
        .bindings()
        .filter_map(|binding| {
            let fingerprint = binding.member_id.strip_prefix("fed-computer:")?;
            // The two watches can arrive in either order. Do not send even an
            // end marker based on a binding from a different pairing snapshot.
            if !snapshot
                .computers
                .iter()
                .any(|(fp, pairing)| fp == fingerprint && pairing == &binding.pairing_id)
            {
                return None;
            }
            let listed = snapshot.members.iter().any(|member| {
                member.member_id == binding.member_id && member.pairing_id == binding.pairing_id
            });
            Some(Candidate {
                binding: binding.clone(),
                listed,
            })
        })
        .collect()
}

#[derive(Clone)]
pub(super) struct Views {
    bindings: Bindings,
    pairings: Pairings,
}

impl Views {
    fn sample(&mut self) -> Vec<Candidate> {
        candidates(
            self.bindings.borrow_and_update().as_ref(),
            self.pairings.borrow_and_update().as_deref(),
        )
    }

    pub(super) fn current(&self) -> bool {
        matches!(self.bindings.has_changed(), Ok(false))
            && matches!(self.pairings.has_changed(), Ok(false))
    }

    /// Start a check for one store write. Pass `Hold::check` as the write's
    /// `still_current`, and keep the `Hold` alive until the write returns.
    pub(super) fn hold(&self) -> Hold<'_> {
        Hold {
            views: self,
            _held: None,
            current: false,
        }
    }

    pub(super) fn binding_view(&self) -> Option<HubBindings> {
        self.bindings.borrow().clone()
    }

    pub(super) fn pairing_view(&self) -> Option<Arc<VaultSharingSnapshot>> {
        self.pairings.borrow().clone()
    }
}

/// Both views, read from inside one store transaction and kept until it commits.
///
/// Every path that combines a store write with these views takes the SQLite
/// writer first and reads the views second, the same order as the hub member
/// watcher and manifest collector. Reading a view and then waiting for the
/// writer would close a cycle: a publisher queued on that view blocks new
/// readers, including a hub path that already holds the writer.
pub(super) struct Hold<'a> {
    views: &'a Views,
    _held: Option<HeldViews<'a>>,
    current: bool,
}

type HeldViews<'a> = (
    watch::Ref<'a, Option<Arc<VaultSharingSnapshot>>>,
    watch::Ref<'a, Option<HubBindings>>,
);

impl Hold<'_> {
    /// The store calls this once it holds the writer. Neither view can change
    /// until the `Hold` is dropped, so a write that sees them current commits
    /// before any newer view is published.
    pub(super) fn check(&mut self) -> bool {
        let pairings = self.views.pairings.borrow();
        let bindings = self.views.bindings.borrow();
        self.current = self.views.current();
        self._held = Some((pairings, bindings));
        self.current
    }

    /// Whether the store ran the check and found both views current.
    pub(super) fn current(&self) -> bool {
        self.current
    }
}

#[cfg(test)]
thread_local! {
    static BEFORE_STORE: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Lets a test on this thread learn that a sync step is about to wait for the
/// store writer, so it can publish a view at exactly that moment.
fn before_store() {
    #[cfg(test)]
    BEFORE_STORE.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
}

/// Save the binding view that the status reader shows, unless either view moved on.
fn record_status_bindings(
    store: &EncryptedStore,
    views: &Views,
    bindings: Vec<(String, String, String)>,
) -> Result<(), StoreOpError> {
    let mut hold = views.hold();
    before_store();
    store.record_sync_status_bindings(bindings, || hold.check())
}

pub(super) struct Identity {
    pub(super) signer: Arc<SigningKey>,
    key_entry: Vec<u8>,
    pub(super) hybrid_id: String,
    pub(super) fleet_key: [u8; 32],
    mode: SecretsMode,
}

/// How long the sync may be quiet while this vault waits to move its secret permissions to
/// `fleet`. The readiness checks don't trust what a round found more than five minutes ago, and
/// between computers where nothing changes, nothing else starts a round.
const LOOK_AGAIN: std::time::Duration = std::time::Duration::from_secs(2 * 60);

struct Delivery {
    peer: VerifiedPeer,
    write: SyncWrite,
}

#[derive(Clone)]
pub(super) struct RoundPeer {
    pub(super) binding: HubBinding,
    pub(super) peer: VerifiedPeer,
    pub(super) active: bool,
    pub(super) incoming: Option<HubEntry>,
    pub(super) outgoing: Option<HubEntry>,
}

/// Why a sync round asks to run again at once. Each reason names what moved under the
/// round, or what the round changed that the next round must act on, so the pacing log
/// can say which check keeps failing. [`RunAgain::code`] is fixed text and never names
/// an item, key, value or peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum RunAgain {
    /// The binding or pairing view changed while the round ran.
    ViewsMoved,
    /// The restore check re-read a peer's key entry and it no longer verified to the
    /// key the round started with.
    RestorePeerKeyMoved,
    /// The restore check re-read the peer's entry addressed to this vault and it
    /// differed from the one the round read.
    RestoreIncomingMoved,
    /// The restore check re-read this vault's entry addressed to the peer and it
    /// differed from the one the round read.
    RestoreOutgoingMoved,
    /// A view or the hub connection changed before or while the restore decision was
    /// made.
    RestoreViewsOrConnectionMoved,
    /// The store declined the restore decision for a reason of its own: the recovery
    /// check changed, a peer's feedback is older than the list already kept from it,
    /// or a finished recovery check could not be closed.
    RestoreStoreRetry,
    /// A newer recovery check replaced the one this round started with.
    RestoreSuperseded,
    /// The restore check abandoned this vault's streams; the next round sends the
    /// first empty lists.
    RestoreAbandoned,
    /// The store came from another computer and started over as a new participant.
    NewComputer,
    /// A stream to a removed peer was ended.
    RemovalEnded,
    /// Before sending, the peer's key entry no longer verified to the round's key.
    PublishPeerKeyMoved,
    /// Before sending, this vault's entry addressed to the peer differed from the one
    /// the round read.
    PublishOutgoingMoved,
    /// The first empty list after an abandonment was sent.
    EmptyAbandonSent,
    /// Before applying, the peer's key entry no longer verified to the round's key.
    ReceivePeerKeyMoved,
    /// Before applying, the peer's entry addressed to this vault differed from the one
    /// the round read.
    ReceiveIncomingMoved,
    /// A peer's list was applied and its stream became trusted, so the next round
    /// publishes feedback for it.
    StreamTrusted,
}

impl RunAgain {
    /// A fixed code for logs.
    fn code(self) -> &'static str {
        match self {
            Self::ViewsMoved => "views_moved",
            Self::RestorePeerKeyMoved => "restore_peer_key_moved",
            Self::RestoreIncomingMoved => "restore_incoming_moved",
            Self::RestoreOutgoingMoved => "restore_outgoing_moved",
            Self::RestoreViewsOrConnectionMoved => "restore_views_or_connection_moved",
            Self::RestoreStoreRetry => "restore_store_retry",
            Self::RestoreSuperseded => "restore_superseded",
            Self::RestoreAbandoned => "restore_abandoned",
            Self::NewComputer => "new_computer",
            Self::RemovalEnded => "removal_ended",
            Self::PublishPeerKeyMoved => "publish_peer_key_moved",
            Self::PublishOutgoingMoved => "publish_outgoing_moved",
            Self::EmptyAbandonSent => "empty_abandon_sent",
            Self::ReceivePeerKeyMoved => "receive_peer_key_moved",
            Self::ReceiveIncomingMoved => "receive_incoming_moved",
            Self::StreamTrusted => "stream_trusted",
        }
    }
}

/// Rounds that keep asking to run again are paced. A round asks again when a view or
/// a hub entry moved under it; a few quick repeats are normal, but a cause that never
/// settles would otherwise re-read every peer entry as fast as the hub answers.
#[derive(Default)]
struct RoundPace {
    repeats: u32,
    next: Option<tokio::time::Instant>,
    /// How often each reason asked to run again since the last pacing log line.
    reasons: BTreeMap<RunAgain, u32>,
    /// While paced, the earliest time the next reason summary may be logged.
    summary_at: Option<tokio::time::Instant>,
}

impl RoundPace {
    /// Repeats allowed back to back before pacing starts.
    const FREE_REPEATS: u32 = 3;
    const FIRST_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
    const MAX_DELAY: std::time::Duration = std::time::Duration::from_secs(30);
    /// While paced, the reason summary is logged at most this often.
    const SUMMARY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

    /// When the next round may start, if it must wait.
    fn gate(&self, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
        self.next.filter(|next| now < *next)
    }

    /// A round asked to run again for `reason`. Returns when the next round may start,
    /// or `None` to start it at once.
    fn again(
        &mut self,
        now: tokio::time::Instant,
        reason: RunAgain,
    ) -> Option<tokio::time::Instant> {
        self.repeats = self.repeats.saturating_add(1);
        let seen = self.reasons.entry(reason).or_default();
        *seen = seen.saturating_add(1);
        if self.repeats <= Self::FREE_REPEATS {
            return None;
        }
        let doublings = (self.repeats - Self::FREE_REPEATS - 1).min(7);
        let delay = Self::FIRST_DELAY
            .saturating_mul(1 << doublings)
            .min(Self::MAX_DELAY);
        if self.repeats == Self::FREE_REPEATS + 1 {
            tracing::warn!(target: "federation", reason = reason.code(), "vault sync rounds keep asking to run again; pacing them");
            self.reasons.clear();
            self.summary_at = Some(now + Self::SUMMARY_INTERVAL);
        } else if self.summary_at.is_some_and(|at| now >= at) {
            let reasons = self
                .reasons
                .iter()
                .map(|(reason, count)| format!("{}={count}", reason.code()))
                .collect::<Vec<_>>()
                .join(" ");
            tracing::info!(target: "federation", reasons = %reasons, "vault sync rounds still asking to run again");
            self.reasons.clear();
            self.summary_at = Some(now + Self::SUMMARY_INTERVAL);
        }
        let next = now + delay;
        self.next = Some(next);
        Some(next)
    }

    /// A round finished with nothing left to do.
    fn settled(&mut self) {
        if self.repeats > Self::FREE_REPEATS {
            tracing::info!(target: "federation", "vault sync rounds settled");
        }
        self.repeats = 0;
        self.next = None;
        self.reasons.clear();
        self.summary_at = None;
    }
}

#[derive(Default)]
struct Progress {
    key_entry: Vec<u8>,
    /// The sync key id and fleet record key `key_entry` was signed for. A new key
    /// starts every peer over; an entry for the same keys that states something new,
    /// such as the secrets mode after this vault's switch, is only published again.
    key_material: Option<(String, [u8; 32])>,
    /// Whether this connection has already written `key_entry` to the hub. Each write
    /// makes a new revision that comes back to this vault as a watch event, so writing it
    /// every round would start the next round at once, forever.
    key_published: bool,
    advertised: BTreeMap<StreamId, (VerifiedPeer, bool)>,
    seen: BTreeMap<StreamId, (VerifiedPeer, u64)>,
    trusted: BTreeSet<StreamId>,
    delivery: Option<Arc<Delivery>>,
    reset_pending: bool,
    /// Whether the secret permissions of this vault are still in the old mode.
    waits_to_switch: bool,
}

impl Progress {
    fn reconnected(&mut self) {
        self.key_published = false;
        self.advertised.clear();
        self.seen.clear();
        self.trusted.clear();
    }
}

#[derive(Debug)]
pub(super) enum SyncError {
    Hub(HubError),
    Other,
}

impl From<HubError> for SyncError {
    fn from(error: HubError) -> Self {
        Self::Hub(error)
    }
}

struct PermissionRetry {
    next_seconds: u64,
    refused_subject: Option<&'static str>,
}

impl Default for PermissionRetry {
    fn default() -> Self {
        Self {
            next_seconds: 30,
            refused_subject: None,
        }
    }
}

impl PermissionRetry {
    fn refused(&mut self, subject: &'static str) -> Duration {
        let delay = Duration::from_secs(self.next_seconds);
        if self.refused_subject.is_none() {
            tracing::warn!(target: "federation", subject, retry_seconds = self.next_seconds, "hub synced-items bucket permission refused; backing off");
        }
        self.refused_subject = Some(subject);
        self.next_seconds = (self.next_seconds * 2).min(600);
        delay
    }

    fn restored(&mut self) {
        if let Some(subject) = self.refused_subject.take() {
            tracing::info!(target: "federation", subject, "hub synced-items bucket access restored");
        }
        self.next_seconds = 30;
    }
}

struct Worker {
    store: Arc<EncryptedStore>,
    hub: Arc<dyn Hub>,
    views: Views,
    keys: Arc<Mutex<SigningKeyCache>>,
    progress: Progress,
    outgoing: Arc<OutgoingObservations>,
}

pub(crate) async fn run(
    store: Arc<EncryptedStore>,
    hub: Arc<dyn Hub>,
    bindings: Bindings,
    pairings: Pairings,
    outgoing: Arc<OutgoingObservations>,
) {
    if !is_lower_hex_16_bytes(hub.box_id()) {
        return;
    }
    Worker {
        store,
        hub,
        views: Views { bindings, pairings },
        keys: Arc::default(),
        progress: Progress::default(),
        outgoing,
    }
    .run()
    .await;
}

enum Wake {
    Again,
    Reconnect,
    Stop,
}

async fn connected(state: &mut Option<watch::Receiver<ConnectionState>>) -> bool {
    let Some(state) = state else {
        return std::future::pending().await;
    };
    while state.changed().await.is_ok() {
        if matches!(*state.borrow_and_update(), ConnectionState::Connected) {
            return true;
        }
    }
    false
}

impl Worker {
    async fn run(self) {
        let (resets, reset_rx) = watch::channel(());
        let features = hub_recovery_key::publish_features(
            Arc::clone(&self.store),
            Arc::clone(&self.hub),
            reset_rx,
            |error| {
                tracing::debug!(target: "federation", error = ?error, "vault sync features entry not written");
            },
        );
        tokio::select! {
            _ = self.run_sync(&resets) => {},
            _ = features => {},
        }
    }

    async fn run_sync(mut self, resets: &watch::Sender<()>) {
        let prefix = format!(".{}", self.hub.box_id());
        // This vault's own key and features entries change only by its own write, which
        // needs no round. A peer's key or features entry, or its list for this vault, does.
        let own_key = format!("{}.key", self.hub.box_id());
        let own_features = features_key(self.hub.box_id());
        let wakes = |key: &str| {
            key != own_key
                && key != own_features
                && (key.ends_with(".key") || key.ends_with(".features") || key.ends_with(&prefix))
        };
        let mut writes = self.store.subscribe_writes();
        let mut connections = self.hub.connection_changes();
        let mut state = self.hub.connection_state();
        let mut backoff = Backoff::default();
        let mut permission = PermissionRetry::default();
        let mut pace = RoundPace::default();
        // A failed round retries quietly; log the first failure and the recovery.
        let mut round_failed = false;
        loop {
            self.progress.reconnected();
            let mut bucket = match self.hub.watch_bucket(SYNC_BUCKET).await {
                Ok(bucket) => bucket,
                Err(HubError::PermissionDenied { subject }) => {
                    let delay = permission.refused(subject);
                    tokio::select! {
                        result = connections.changed() => if result.is_err() { return },
                        _ = tokio::time::sleep(delay) => {},
                    }
                    continue;
                }
                Err(_) => {
                    tokio::select! {
                        result = connections.changed() => if result.is_err() { return },
                        _ = tokio::time::sleep(backoff.next_delay()) => {},
                    }
                    continue;
                }
            };
            let mut dirty = true;
            // Whether the pending round was asked for by something outside this vault:
            // a peer's entry, a bucket reset, or a binding or pairing view change. Such a
            // round runs at once even while paced, so a peer's real write is applied
            // without waiting out the pace. Only repeats this vault drives itself are
            // paced: a round asking again, the retry timer, and this vault's own store
            // writes. Outside wakes stay bounded because a peer writing in a loop is
            // paced on its own side.
            let mut outside = false;
            let mut retry = None;
            let mut look_again = tokio::time::Instant::now() + LOOK_AGAIN;
            loop {
                if dirty && !outside {
                    if let Some(until) = pace.gate(tokio::time::Instant::now()) {
                        dirty = false;
                        retry = Some((until, false));
                    }
                }
                if dirty {
                    dirty = false;
                    outside = false;
                    let round = self.reconcile().await;
                    look_again = tokio::time::Instant::now() + LOOK_AGAIN;
                    match round {
                        Ok(again) => {
                            if std::mem::take(&mut round_failed) {
                                tracing::info!(target: "federation", "vault sync round recovered");
                            }
                            backoff.reset();
                            permission.restored();
                            retry = None;
                            match again {
                                None => pace.settled(),
                                Some(reason) => {
                                    match pace.again(tokio::time::Instant::now(), reason) {
                                        Some(until) => retry = Some((until, false)),
                                        None => dirty = true,
                                    }
                                }
                            }
                        }
                        Err(SyncError::Hub(HubError::PermissionDenied { subject })) => {
                            let delay = permission.refused(subject);
                            retry = Some((tokio::time::Instant::now() + delay, true));
                        }
                        Err(error) => {
                            if !std::mem::replace(&mut round_failed, true) {
                                tracing::warn!(target: "federation", error = ?error, "vault sync round failed; retrying");
                            }
                            retry = Some((
                                tokio::time::Instant::now() + backoff.next_delay(),
                                false,
                            ));
                        }
                    }
                }
                let quiet = retry.is_none() && self.progress.waits_to_switch;
                let permission_retry = retry.as_ref().is_some_and(|(_, permission)| *permission);
                let wake = tokio::select! {
                    biased;
                    result = connections.changed() => if result.is_ok() { Wake::Reconnect } else { Wake::Stop },
                    result = connected(&mut state) => {
                        if !result { state = None; }
                        if result { Wake::Reconnect } else { Wake::Again }
                    }
                    result = self.views.bindings.changed() => {
                        if result.is_ok() {
                            if !permission_retry { dirty = true; outside = true; }
                            Wake::Again
                        } else { Wake::Stop }
                    },
                    result = self.views.pairings.changed() => {
                        if result.is_ok() {
                            if !permission_retry { dirty = true; outside = true; }
                            Wake::Again
                        } else { Wake::Stop }
                    },
                    result = writes.changed() => {
                        if retry.is_none() { dirty = true; }
                        if result.is_ok() { Wake::Again } else { Wake::Stop }
                    },
                    event = bucket.next() => match event {
                        Some(Ok(HubEvent::Entry(entry))) => {
                            if !permission_retry && wakes(&entry.key) { dirty = true; outside = true; }
                            Wake::Again
                        }
                        Some(Ok(HubEvent::BucketReset { bucket })) if bucket == SYNC_BUCKET => {
                            resets.send_modify(|()| {});
                            self.progress.reset_pending = true;
                            self.progress.reconnected();
                            if !permission_retry { dirty = true; outside = true; }
                            Wake::Again
                        }
                        Some(Ok(_)) => Wake::Again,
                        _ => Wake::Reconnect,
                    },
                    _ = async { tokio::time::sleep_until(retry.expect("retry is scheduled").0).await }, if retry.is_some() => {
                        retry = None;
                        dirty = true;
                        Wake::Again
                    },
                    _ = tokio::time::sleep_until(look_again), if quiet => {
                        dirty = true;
                        Wake::Again
                    },
                    _ = tokio::task::yield_now(), if dirty => Wake::Again,
                };
                match wake {
                    Wake::Again => (),
                    Wake::Reconnect => {
                        resets.send_modify(|()| {});
                        break;
                    }
                    Wake::Stop => return,
                }
            }
        }
    }

    async fn own_identity(&self) -> Result<Option<Identity>, StoreOpError> {
        let store = Arc::clone(&self.store);
        let keys = Arc::clone(&self.keys);
        let own_box = self.hub.box_id().to_owned();
        store_work(move || {
            let public = store.ensure_sync_key()?;
            let mode = store.secrets_mode()?;
            let Some(signer) = keys
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .read(&store)?
            else {
                return Ok(None);
            };
            Ok(Some(Identity {
                key_entry: sign_key(&own_box, &public, mode, pem(&signer.record)?)?,
                fleet_key: sync_restore::own_fleet_key(&signer)?,
                signer,
                hybrid_id: public.key_id(),
                mode,
            }))
        })
        .await
    }

    async fn record_delivery(&mut self) -> Result<(), SyncError> {
        let Some(delivery) = self.progress.delivery.clone() else {
            return Ok(());
        };
        let store = Arc::clone(&self.store);
        let own_box = self.hub.box_id().to_owned();
        store_work(move || {
            store.record_sync_delivery(&delivery.peer.target(), &own_box, &delivery.write)
        })
        .await
        .map_err(|_| SyncError::Other)?;
        self.progress.delivery = None;
        Ok(())
    }

    /// Run one sync round. Returns why the next round should start at once, or `None`
    /// when the round left nothing to do.
    async fn reconcile(&mut self) -> Result<Option<RunAgain>, SyncError> {
        // The hub may clone a receiver that has not seen earlier reconnects.
        // Mark the current generation seen so restore detects only in-round changes.
        let mut connections = self.hub.connection_changes();
        connections.borrow_and_update();
        self.record_delivery().await?;
        if self.progress.reset_pending {
            let store = Arc::clone(&self.store);
            store_work(move || store.sync_recovery_token(true))
                .await
                .map_err(|_| SyncError::Other)?;
            self.progress.reset_pending = false;
        }
        let candidates = self.views.sample();
        let binding_view = self
            .views
            .binding_view()
            .zip(self.views.pairing_view())
            .map(|_| {
                candidates
                    .iter()
                    .filter_map(|candidate| {
                        let binding = &candidate.binding;
                        let fp = binding.member_id.strip_prefix("fed-computer:")?;
                        Some((
                            fp.to_owned(),
                            status_stream(binding),
                            binding.box_id.clone(),
                        ))
                    })
                    .collect()
            });
        let Some(identity) = self.own_identity().await.map_err(|_| SyncError::Other)? else {
            return Ok(None);
        };
        let store = Arc::clone(&self.store);
        let views = self.views.clone();
        let (enabled, recovery, rereads) = store_work(move || {
            if let Some(binding_view) = binding_view {
                record_status_bindings(&store, &views, binding_view)?;
            }
            Ok((
                store.sync_transport_enabled()?,
                store.sync_recovery_token(false)?,
                store.sync_rereads()?,
            ))
        })
        .await
        .map_err(|_| SyncError::Other)?;
        self.progress.waits_to_switch = identity.mode != SecretsMode::Fleet;
        if self.progress.key_entry != identity.key_entry {
            let material = (identity.hybrid_id.clone(), identity.fleet_key);
            if self.progress.key_material.as_ref() == Some(&material) {
                self.progress.key_published = false;
            } else {
                self.progress.reconnected();
                self.progress.key_material = Some(material);
            }
            self.progress.key_entry.clone_from(&identity.key_entry);
        }
        if !enabled {
            self.progress.key_published = false;
        } else if !self.progress.key_published {
            put(
                self.hub.as_ref(),
                &format!("{}.key", self.hub.box_id()),
                &identity.key_entry,
            )
            .await
            .map_err(SyncError::from)?;
            self.progress.key_published = true;
        }
        let mut peers = Vec::new();
        let mut recipients = Vec::new();
        let mut features = Vec::new();
        for Candidate { binding, listed } in candidates {
            if !self.views.current() {
                return Ok(Some(RunAgain::ViewsMoved));
            }
            // A missing key prevents a recipient from acknowledging replace notes,
            // but does not take it out of the roster.
            if let (true, Some(fp)) = (listed, binding.member_id.strip_prefix("fed-computer:")) {
                recipients.push((
                    fp.to_owned(),
                    status_stream(&binding),
                    binding.box_id.clone(),
                ));
            }
            // A computer names the key that its entries are checked with when it connects for the
            // first time. Until then nothing is wrong: it can be one that is switched off while
            // another device adds this computer.
            let key = match binding.fleet_record_ed25519 {
                Some(_) => self
                    .hub
                    .entry(SYNC_BUCKET, &format!("{}.key", binding.box_id))
                    .await
                    .map_err(SyncError::from)?,
                None => None,
            };
            let Some(key) = key else {
                self.record_key_condition(&binding, SyncTransportCondition::KeyMissing)
                    .await?;
                continue;
            };
            let Some(peer) = VerifiedPeer::verify(&binding, &key)
            else {
                self.record_key_condition(&binding, SyncTransportCondition::KeyUnverified)
                    .await?;
                continue;
            };
            let active = enabled && listed;
            if active {
                let entry = self
                    .hub
                    .entry(SYNC_BUCKET, &features_key(&peer.box_id))
                    .await
                    .map_err(SyncError::from)?;
                features.push((
                    peer.fingerprint.clone(),
                    peer.stream_key.clone(),
                    peer.capabilities(entry.as_ref()),
                ));
            }
            let incoming = if active {
                self.hub
                    .entry(
                        SYNC_BUCKET,
                        &format!("{}.{}", peer.box_id, self.hub.box_id()),
                    )
                    .await
                    .map_err(SyncError::from)?
            } else {
                None
            };
            let outgoing = if active {
                self.hub
                    .entry(
                        SYNC_BUCKET,
                        &format!("{}.{}", self.hub.box_id(), peer.box_id),
                    )
                    .await
                    .map_err(SyncError::from)?
            } else {
                None
            };
            peers.push(RoundPeer {
                binding,
                peer,
                active,
                incoming,
                outgoing,
            });
        }
        if !self.views.current() {
            return Ok(Some(RunAgain::ViewsMoved));
        }
        let store = Arc::clone(&self.store);
        let views = self.views.clone();
        let targets: Vec<_> = peers.iter().map(|round| round.peer.clone()).collect();
        store_work(move || {
            for peer in targets {
                let mut hold = views.hold();
                store.record_verified_sync_target(&peer.target(), peer.secrets_mode, || {
                    hold.check()
                })?;
                if !hold.current() {
                    return Ok(());
                }
            }
            if enabled {
                let mut hold = views.hold();
                store.record_sync_peer_features(features, || hold.check())?;
            }
            Ok(())
        })
        .await
        .map_err(|_| SyncError::Other)?;
        if enabled
            && sync_restore::settle_identity(&self.store, self.hub.box_id(), &self.views).await?
        {
            self.progress.reconnected();
            return Ok(Some(RunAgain::NewComputer));
        }
        let mut ready = false;
        if enabled && self.views.binding_view().is_some() && self.views.pairing_view().is_some() {
            match sync_restore::check(
                &self.store,
                self.hub.as_ref(),
                &self.views,
                &connections,
                &identity,
                recovery,
                &peers,
            )
            .await?
            {
                sync_restore::Check::Retry(reason) => return Ok(Some(reason)),
                sync_restore::Check::Abandoned => {
                    self.progress.reconnected();
                    return Ok(Some(RunAgain::RestoreAbandoned));
                }
                sync_restore::Check::Current => {
                    let store = Arc::clone(&self.store);
                    let own_box = self.hub.box_id().to_owned();
                    ready = store_work(move || store.sync_transport_ready(&own_box))
                        .await
                        .map_err(|_| SyncError::Other)?;
                }
                sync_restore::Check::Blocked => {}
            }
        }
        if ready {
            if let Some(reason) = sync_handover::finish_removals(
                &self.store,
                self.hub.as_ref(),
                &self.views,
                &identity,
            )
            .await?
            {
                return Ok(Some(reason));
            }
        }
        self.progress.advertised.retain(|_, (saved, active)| {
            peers
                .iter()
                .any(|peer| &peer.peer == saved && peer.active == *active)
        });
        self.progress.seen.retain(|_, (saved, revision)| {
            peers.iter().any(|peer| {
                &peer.peer == saved
                    && peer
                        .incoming
                        .as_ref()
                        .is_some_and(|entry| entry.revision == *revision)
            })
        });
        self.progress
            .trusted
            .retain(|id| self.progress.seen.contains_key(id));
        // Their entries are unchanged, but this vault ignored part of them.
        self.progress
            .seen
            .retain(|StreamId(fp, stream), _| !rereads.contains(&(fp.clone(), stream.clone())));
        if ready {
            let trusted: BTreeMap<_, _> = peers
                .iter()
                .filter_map(|peer| {
                    let id = peer.peer.stream();
                    self.progress
                        .trusted
                        .contains(&id)
                        .then(|| (id, peer.peer.box_id.clone()))
                })
                .collect();
            let store = Arc::clone(&self.store);
            let views = self.views.clone();
            store_work(move || {
                if !views.current() || !store.sync_transport_enabled()? {
                    return Ok(());
                }
                let recipients: Vec<_> = recipients
                    .iter()
                    .map(|(fp, stream, box_id)| (fp.as_str(), stream.as_str(), box_id.as_str()))
                    .collect();
                let mut hold = views.hold();
                store.prepare_sync_publish(
                    &recipients,
                    |fp, stream, box_id| {
                        trusted
                            .get(&StreamId(fp.into(), stream.into()))
                            .is_some_and(|b| b == box_id)
                    },
                    || hold.check(),
                )?;
                Ok(())
            })
            .await
            .map_err(|_| SyncError::Other)?;
        }
        // Keep delivery and receipt on the same task. A reply acknowledging
        // the first empty abandon list cannot commit before its delivery does.
        // Every peer is still published to and received from when an earlier one asks
        // to run again; the round reports the first reason.
        let mut again = None;
        for peer in &peers {
            if !self.views.current() {
                return Ok(Some(RunAgain::ViewsMoved));
            }
            if !peer.active || ready {
                let reason = self.publish(&identity, peer).await?;
                again = again.or(reason);
            }
        }
        for peer in peers {
            if !self.views.current() {
                return Ok(Some(RunAgain::ViewsMoved));
            }
            if ready {
                let reason = self.receive(&identity, peer).await?;
                again = again.or(reason);
            }
        }
        Ok(again)
    }

    async fn record_key_condition(
        &self,
        binding: &HubBinding,
        condition: SyncTransportCondition,
    ) -> Result<(), SyncError> {
        let Some(fingerprint) = binding
            .member_id
            .strip_prefix("fed-computer:")
            .map(str::to_owned)
        else {
            return Ok(());
        };
        let stream_key = status_stream(binding);
        let store = Arc::clone(&self.store);
        let views = self.views.clone();
        store_work(move || {
            let mut hold = views.hold();
            store.record_sync_transport_condition(
                &fingerprint,
                &stream_key,
                condition,
                || hold.check(),
            )
        })
        .await
        .map_err(|_| SyncError::Other)
    }

    async fn publish(
        &mut self,
        identity: &Identity,
        round: &RoundPeer,
    ) -> Result<Option<RunAgain>, SyncError> {
        let again = self.publish_entry(identity, round).await?;
        self.observe_outgoing(identity, round).await;
        Ok(again)
    }

    /// After a publish attempt, record whether this stream still has anything to
    /// publish. The switch preflight reads this; a failed read records `None`.
    async fn observe_outgoing(&self, identity: &Identity, round: &RoundPeer) {
        let store = Arc::clone(&self.store);
        let own_box = self.hub.box_id().to_owned();
        let peer = round.peer.clone();
        let own_key_id = identity.hybrid_id.clone();
        let active = round.active;
        let matches = store_work(move || {
            store.sync_outgoing_matches_delivered(&peer.target(), &own_box, &own_key_id, active)
        })
        .await
        .ok()
        .flatten();
        self.outgoing
            .record(&round.peer.fingerprint, &round.peer.stream_key, matches);
    }

    async fn publish_entry(
        &mut self,
        identity: &Identity,
        round: &RoundPeer,
    ) -> Result<Option<RunAgain>, SyncError> {
        let id = round.peer.stream();
        let force = !self.progress.advertised.contains_key(&id);
        let store = Arc::clone(&self.store);
        let own_box = self.hub.box_id().to_owned();
        let peer = round.peer.clone();
        let own_key_id = identity.hybrid_id.clone();
        let signer = Arc::clone(&identity.signer);
        let views = self.views.clone();
        let active = round.active;
        let planned = store_work(move || {
            if !views.current() {
                return Ok(None);
            }
            let Some(write) =
                store.prepare_sync_write(&peer.target(), &own_box, &own_key_id, active, force)?
            else {
                return Ok(None);
            };
            let bytes = if fits_hub_value(write.plaintext().len()) {
                peer.seal_for(
                    &own_box,
                    &own_key_id,
                    write.generation(),
                    write.plaintext(),
                    pem(&signer.record)?,
                )?
            } else {
                Vec::new()
            };
            if bytes.is_empty() || !fits_hub_value(bytes.len()) {
                store.record_sync_transport_condition(
                    &peer.fingerprint,
                    &peer.stream_key,
                    SyncTransportCondition::ListTooLarge,
                    || true,
                )?;
                return Ok(None);
            }
            Ok(Some((Arc::new(Delivery { peer, write }), bytes)))
        })
        .await
        .map_err(|_| SyncError::Other)?;
        let Some((delivery, bytes)) = planned else {
            return Ok(None);
        };
        // Seal only to a key that verified, and recheck the key and both local
        // views before sending: any of them can change during sealing.
        let current_key = self
            .hub
            .entry(SYNC_BUCKET, &format!("{}.key", round.peer.box_id))
            .await
            .map_err(SyncError::from)?;
        if current_key
            .as_ref()
            .and_then(|entry| VerifiedPeer::verify(&round.binding, entry))
            .as_ref()
            != Some(&round.peer)
        {
            return Ok(Some(RunAgain::PublishPeerKeyMoved));
        }
        if !self.views.current() {
            return Ok(Some(RunAgain::ViewsMoved));
        }
        let name = format!("{}.{}", self.hub.box_id(), round.peer.box_id);
        let prior = self
            .hub
            .entry(SYNC_BUCKET, &name)
            .await
            .map_err(SyncError::from)?;
        if round.active && prior != round.outgoing {
            // Do not overwrite outgoing restore evidence that arrived after
            // the lifecycle check sampled the entry.
            return Ok(Some(RunAgain::PublishOutgoingMoved));
        }
        let store = Arc::clone(&self.store);
        let own_box = self.hub.box_id().to_owned();
        let views = self.views.clone();
        let reserved = Arc::clone(&delivery);
        let replacing = prior
            .as_ref()
            .is_some_and(|e| e.operation == HubOperation::Put);
        let Some(_reservation) = store_work(move || {
            // An outgoing generation above the local reservation can show
            // that the vault was restored. Keep that evidence until startup
            // recovery has compared both generations.
            if !views.current()
                || (!active
                    && !reserved.write.is_empty_abandon()
                    && replacing
                    && store.sync_transport_recovery_pending()?)
            {
                return Ok(None);
            }
            store.reserve_sync_write(&reserved.peer.target(), &own_box, &reserved.write)
        })
        .await
        .map_err(|_| SyncError::Other)? else {
            return Ok(None);
        };
        if !self.views.current() {
            return Ok(None);
        }
        write_entry(self.hub.as_ref(), &name, prior.as_ref(), bytes)
            .await
            .map_err(SyncError::from)?;
        let empty_abandon = delivery.write.is_empty_abandon();
        self.progress.delivery = Some(delivery);
        self.progress
            .advertised
            .insert(id, (round.peer.clone(), active));
        self.record_delivery().await?;
        Ok(empty_abandon.then_some(RunAgain::EmptyAbandonSent))
    }

    async fn receive(
        &mut self,
        identity: &Identity,
        mut round: RoundPeer,
    ) -> Result<Option<RunAgain>, SyncError> {
        let Some(entry) = round.incoming.take() else {
            return Ok(None);
        };
        if entry.operation != HubOperation::Put {
            return Ok(None);
        }
        let id = round.peer.stream();
        if self.progress.seen.contains_key(&id) {
            return Ok(None);
        }
        let current_key = self
            .hub
            .entry(SYNC_BUCKET, &format!("{}.key", round.peer.box_id))
            .await
            .map_err(SyncError::from)?;
        if current_key
            .as_ref()
            .and_then(|e| VerifiedPeer::verify(&round.binding, e))
            .as_ref()
            != Some(&round.peer)
        {
            return Ok(Some(RunAgain::ReceivePeerKeyMoved));
        }
        if !self.views.current() {
            return Ok(Some(RunAgain::ViewsMoved));
        }
        if self
            .hub
            .entry(SYNC_BUCKET, &entry.key)
            .await
            .map_err(SyncError::from)?
            .as_ref()
            != Some(&entry)
        {
            return Ok(Some(RunAgain::ReceiveIncomingMoved));
        }
        let revision = entry.revision;
        let store = Arc::clone(&self.store);
        let peer = round.peer.clone();
        let own_box = self.hub.box_id().to_owned();
        let own_key_id = identity.hybrid_id.clone();
        let views = self.views.clone();
        let accepted = store_work(move || {
            if !views.current() || !store.sync_transport_ready(&own_box)? {
                return Ok(None);
            }
            let Some(incoming) = peer.open(&store, &own_box, &own_key_id, &entry) else {
                let mut hold = views.hold();
                store.record_sync_transport_condition(
                    &peer.fingerprint,
                    &peer.stream_key,
                    SyncTransportCondition::ListRejected,
                    || hold.check(),
                )?;
                store.drop_sync_reread(&peer.fingerprint, &peer.stream_key)?;
                return Ok(hold.current().then_some(false));
            };
            let feedback = incoming.restore_feedback(&store)?.is_some();
            let mut hold = views.hold();
            let outcome = incoming.apply(&store, || hold.check())?;
            Ok(outcome.map(|outcome| {
                feedback
                    && matches!(
                        outcome,
                        SyncApplyOutcome::Applied | SyncApplyOutcome::Replay
                    )
            }))
        })
        .await
        .map_err(|_| SyncError::Other)?;
        let Some(accepted) = accepted else {
            return Ok(None);
        };
        self.progress
            .seen
            .insert(id.clone(), (round.peer, revision));
        Ok((accepted && self.progress.trusted.insert(id)).then_some(RunAgain::StreamTrusted))
    }
}

async fn put(hub: &dyn Hub, name: &str, bytes: &[u8]) -> Result<(), HubError> {
    let prior = hub.entry(SYNC_BUCKET, name).await?;
    if prior
        .as_ref()
        .is_some_and(|e| e.operation == HubOperation::Put && e.value == bytes)
    {
        return Ok(());
    }
    write_entry(hub, name, prior.as_ref(), bytes.to_vec()).await
}

pub(super) async fn write_entry(
    hub: &dyn Hub,
    name: &str,
    prior: Option<&HubEntry>,
    bytes: Vec<u8>,
) -> Result<(), HubError> {
    match prior {
        Some(entry) => hub.update(SYNC_BUCKET, name, bytes, entry.revision).await?,
        None => hub.create(SYNC_BUCKET, name, bytes).await?,
    };
    Ok(())
}

#[cfg(test)]
#[path = "sync_mesh_tests.rs"]
mod mesh_tests;

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::test_support::open_ready_sqlite;
    use credentials_core::{
        contract::{MODULE_ID, STORAGE_NAMESPACE},
        fleet::RECORD_KEY_ID,
        hub_counters::HubGeneration,
        record::{CredentialKind, VaultRecord},
        signing::public_key_ed25519,
        sync_seal::SecretsMode,
        test_support::TestTempDir,
        MasterKey,
    };
    use serde_json::json;

    use super::*;
    use crate::federation::{hub::stand_in::StandIn, sharing::decode_snapshot};

    pub(super) const A: &str = "11111111111111111111111111111111";
    pub(super) const B: &str = "22222222222222222222222222222222";
    const FP: &str = "33333333333333333333333333333333";
    const OUTGOING: &str = "11111111111111111111111111111111.22222222222222222222222222222222";

    #[test]
    fn sync_waiting_for_the_store_does_not_block_binding_publication() {
        use std::{sync::mpsc, thread, time::Duration};

        let dir = TestTempDir::new("sync-views-lock-order");
        let store = vault(&dir, "a", &signing_pem(1));
        let (bindings, bound) = watch::channel(None);
        let (_pairings, paired) = watch::channel(None);
        let views = Views {
            bindings: bound,
            pairings: paired,
        };
        let writes = store.subscribe_writes();
        let budget = Duration::from_secs(5);
        let (at_store, attempting_store) = mpsc::channel();
        let (published, publication) = mpsc::channel();

        // Hold the store writer the way the hub paths do: they read the views
        // from inside their transaction. While the sync step waits for this
        // writer, it must not hold a view, or the binding publisher blocks on
        // it and the hub paths then block behind the queued publisher.
        let mut held = None;
        store
            .record_sync_status_bindings(Vec::new(), || {
                let sync = thread::spawn({
                    let store = Arc::clone(&store);
                    move || {
                        BEFORE_STORE.with_borrow_mut(|hook| {
                            *hook = Some(Box::new(move || at_store.send(()).unwrap()));
                        });
                        let peer = (FP.to_owned(), "unverified".to_owned(), B.to_owned());
                        record_status_bindings(&store, &views, vec![peer])
                    }
                });
                attempting_store
                    .recv_timeout(budget)
                    .expect("the sync step never reached the store");
                let publisher = thread::spawn(move || {
                    bindings.send_replace(None);
                    let _ = published.send(());
                });
                held = Some((sync, publisher, publication.recv_timeout(budget)));
                false
            })
            .unwrap();
        let (sync, publisher, observed) = held.unwrap();
        observed.expect("binding publication blocked behind a sync step waiting for the store");
        sync.join().unwrap().unwrap();
        publisher.join().unwrap();
        assert!(
            !writes.has_changed().unwrap(),
            "sync recorded status for a superseded binding"
        );
    }

    pub(super) fn signing_pem(seed: u8) -> String {
        let mut der = vec![
            0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
        ];
        der.extend_from_slice(&[seed; 32]);
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    }

    pub(super) fn fleet_public(pem: &str) -> [u8; 32] {
        crate::federation::ingress::decode_public_key_hex(
            &public_key_ed25519(pem).unwrap().public_key_hex,
        )
        .unwrap()
    }

    pub(super) fn vault(dir: &TestTempDir, name: &str, signer: &str) -> Arc<EncryptedStore> {
        let home = dir.join(name);
        std::fs::create_dir(&home).unwrap();
        let path = home.join("store.db");
        let sqlite = open_ready_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().unwrap().into(),
            },
        })
        .unwrap();
        let master = MasterKey::from_bytes([31; 32]);
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = Arc::new(EncryptedStore::open(sqlite, master).unwrap());
        store
            .create(
                RECORD_KEY_ID,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "test",
                    signer.as_bytes().to_vec(),
                    None,
                ),
            )
            .unwrap();
        // Model the completed lifecycle startup check without running a daemon.
        rusqlite::Connection::open(path).unwrap().execute_batch(
            "UPDATE sync_state SET recovery_id = NULL;
             INSERT INTO settings (name, value, updated_at_ms) VALUES ('federation.member_mapping', 'true', 0);",
        ).unwrap();
        store
    }

    pub(super) fn roster(listed: bool, pairing: &str) -> Arc<VaultSharingSnapshot> {
        Arc::new(
            decode_snapshot(&json!({
                "self":{"static_public_key_hex":"11".repeat(32)},
                "devices":[{"fingerprint":FP,"class":"computer","pairing_id":pairing,
                            "shares":[{"share":"vault","enabled":listed}]}]
            }))
            .unwrap(),
        )
    }

    pub(super) fn binding(roster: &VaultSharingSnapshot, pairing: &str, key: &[u8; 32]) -> HubBindings {
        let hex = fleet_stream_key(key);
        HubBindings::join(
            A,
            roster,
            &json!({"peers":[{
                "fingerprint":FP,"class":"computer","pairing_id":pairing,"machine_id":B,
                "key_record":{"keys":{"fleet_record_ed25519":{"pub":hex}}}
            }]}),
        )
        .unwrap()
    }

    struct Lifecycle {
        worker: Worker,
        stand_in: StandIn,
        remote: super::super::hub::stand_in::StandInClient,
        bindings: watch::Sender<Option<HubBindings>>,
        pairings: watch::Sender<Option<Arc<VaultSharingSnapshot>>>,
        sql: rusqlite::Connection,
        a_peer: VerifiedPeer,
        b_peer: VerifiedPeer,
        b: Arc<EncryptedStore>,
        a_pem: String,
        b_pem: String,
    }

    impl Lifecycle {
        async fn new(dir: &TestTempDir) -> Self {
            let a_pem = signing_pem(31);
            let b_pem = signing_pem(32);
            let a = vault(dir, "a", &a_pem);
            let b = vault(dir, "b", &b_pem);
            let make_peer = |box_id: &str, signer: &str, vault: &EncryptedStore| {
                VerifiedPeer::verify(
                    &HubBinding {
                        member_id: format!("fed-computer:{FP}"),
                        box_id: box_id.into(),
                        pairing_id: "pair".into(),
                        vault_transfer_x25519: None,
                        fleet_record_ed25519: Some(fleet_public(signer)),
                    },
                    &HubEntry {
                        key: format!("{box_id}.key"),
                        value: sign_key(box_id, &vault.ensure_sync_key().unwrap(), SecretsMode::Forwarded, signer).unwrap(),
                        revision: 1,
                        operation: HubOperation::Put,
                    },
                )
                .unwrap()
            };
            let a_peer = make_peer(A, &a_pem, &a);
            let b_peer = make_peer(B, &b_pem, &b);
            let stand_in = StandIn::new();
            let remote = stand_in.client(B);
            let listed = roster(true, "pair");
            let (bindings, bound) =
                watch::channel(Some(binding(&listed, "pair", &fleet_public(&b_pem))));
            let (pairings, paired) = watch::channel(Some(listed));
            put(
                &remote,
                &format!("{B}.key"),
                &sign_key(B, &b_peer.public, SecretsMode::Forwarded, &b_pem).unwrap(),
            )
            .await
            .unwrap();
            let sql = rusqlite::Connection::open(dir.join("a/store.db")).unwrap();
            Self {
                worker: Worker {
                    store: a,
                    hub: Arc::new(stand_in.client(A)),
                    views: Views {
                        bindings: bound,
                        pairings: paired,
                    },
                    keys: Arc::default(),
                    progress: Progress::default(),
                    outgoing: Arc::default(),
                },
                stand_in,
                remote,
                bindings,
                pairings,
                sql,
                a_peer,
                b_peer,
                b,
                a_pem,
                b_pem,
            }
        }

        fn create(&self, id: &str) {
            self.worker
                .store
                .create(
                    id,
                    &VaultRecord::new_static(
                        CredentialKind::Opaque,
                        "fixture",
                        b"own".to_vec(),
                        None,
                    ),
                )
                .unwrap();
        }

        fn state<T: rusqlite::types::FromSql>(&self, query: &str) -> T {
            self.sql.query_row(query, [], |r| r.get(0)).unwrap()
        }

        async fn send_from_b(&self, items: serde_json::Value, held: serde_json::Value) {
            let data = self.list_from_b(HubGeneration::FIRST, items, held);
            put(&self.remote, &format!("{B}.{A}"), &data).await.unwrap();
        }

        fn list_from_b(
            &self,
            generation: HubGeneration,
            items: serde_json::Value,
            held: serde_json::Value,
        ) -> Vec<u8> {
            let list = json!({"kind":"list","generation":generation.get().to_string(),"items":items,"notes":[],
                "for_you":{"floor":"0","held":held,"deleted":[],"notes_done":[],"regressed":[]}});
            self.a_peer
                .seal_for(
                    B,
                    &self.b_peer.public.key_id(),
                    generation,
                    &serde_json::to_vec(&list).unwrap(),
                    &self.b_pem,
                )
                .unwrap()
        }

        async fn outgoing(&self) -> Option<HubEntry> {
            self.remote.entry(SYNC_BUCKET, OUTGOING).await.unwrap()
        }

        fn decode_to_b(&self, entry: &HubEntry) -> serde_json::Value {
            self.a_peer
                .open(&self.b, B, &self.b_peer.public.key_id(), entry)
                .unwrap()
                .plaintext()
        }
    }

    #[tokio::test]
    async fn secrets_sync_switch_ends_the_stream_skips_item_reads_and_resumes() {
        let dir = TestTempDir::new("hub-secrets-sync-toggle");
        let mut fixture = Lifecycle::new(&dir).await;
        let incoming = format!("{B}.{A}");
        fixture.create("opaque:local");
        fixture.worker.reconcile().await.unwrap();
        let before = fixture.outgoing().await.unwrap();
        assert_eq!(
            fixture.decode_to_b(&before)["items"][0]["name"]["id"],
            "opaque:local"
        );
        let reads_before = fixture.stand_in.point_reads(SYNC_BUCKET, &incoming);
        assert!(reads_before > 0);

        fixture.worker.store.record_secrets_sync(false).unwrap();
        fixture.worker.reconcile().await.unwrap();
        let ended = fixture
            .stand_in
            .entry(SYNC_BUCKET, OUTGOING)
            .unwrap()
            .unwrap();
        assert!(ended.revision > before.revision);
        assert_eq!(fixture.decode_to_b(&ended), json!({"kind":"ended"}));
        assert_eq!(
            fixture.stand_in.point_reads(SYNC_BUCKET, &incoming),
            reads_before
        );
        let ended_reads = fixture.stand_in.point_reads(SYNC_BUCKET, OUTGOING);

        fixture
            .send_from_b(
                json!([{"item_id":"44444444444444444444444444444444","owner":B,
            "name":{"domain":"credential","id":"opaque:received"},"version":1,"created_at_ms":10,
            "value":{"kind":"opaque","payload":"b3du","provider_ids":[]}}]),
                json!([]),
            )
            .await;
        // The remote writer reads its own entry before writing it. Count only
        // the additional reads made by the following reconcile on this vault.
        let paused_reads = fixture.stand_in.point_reads(SYNC_BUCKET, &incoming);
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(
            fixture.stand_in.point_reads(SYNC_BUCKET, &incoming),
            paused_reads
        );
        assert_eq!(
            fixture.stand_in.point_reads(SYNC_BUCKET, OUTGOING),
            ended_reads
        );
        assert!(matches!(
            fixture.worker.store.get("opaque:received"),
            Err(StoreOpError::NotFound)
        ));

        fixture.worker.store.record_secrets_sync(true).unwrap();
        fixture.worker.reconcile().await.unwrap();
        let resumed = fixture.outgoing().await.unwrap();
        assert!(resumed.revision > ended.revision);
        assert_eq!(fixture.decode_to_b(&resumed)["kind"], "list");
        assert!(fixture.stand_in.point_reads(SYNC_BUCKET, &incoming) > paused_reads);
        assert!(fixture.worker.store.get("opaque:received").is_ok());
    }

    #[tokio::test]
    async fn startup_cleans_up_a_presync_restore_before_it_replaces_the_evidence() {
        let dir = TestTempDir::new("hub-sync-presync");
        let mut fixture = Lifecycle::new(&dir).await;
        fixture.worker.store.sync_recovery_token(true).unwrap();
        let existing = fixture.b_peer.seal_for(A, &fixture.a_peer.public.key_id(), HubGeneration::new(10).unwrap(),
            br#"{"kind":"list","generation":"10","items":[],"notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"notes_done":[],"regressed":[]}}"#,
            &fixture.a_pem).unwrap();
        put(fixture.worker.hub.as_ref(), OUTGOING, &existing)
            .await
            .unwrap();
        let original = fixture.outgoing().await.unwrap().revision;
        assert_eq!(
            fixture.worker.reconcile().await.unwrap(),
            Some(RunAgain::RestoreAbandoned)
        );
        assert!(fixture
            .remote
            .entry(SYNC_BUCKET, &format!("{A}.key"))
            .await
            .unwrap()
            .is_some());
        assert_eq!(fixture.outgoing().await.unwrap().revision, original);
        assert_eq!(
            fixture.worker.reconcile().await.unwrap(),
            Some(RunAgain::EmptyAbandonSent)
        );
        let first = fixture.decode_to_b(&fixture.outgoing().await.unwrap());
        assert_eq!(first["generation"], "11");
        assert!(first["abandon_id"].is_string());
    }

    #[tokio::test]
    async fn bucket_reset_starts_a_new_recovery_check_even_while_paused() {
        let dir = TestTempDir::new("hub-sync-recovery-reset");
        let mut fixture = Lifecycle::new(&dir).await;
        let initial = fixture.worker.store.sync_recovery_token(true).unwrap();
        fixture
            .sql
            .execute_batch(
                "INSERT INTO settings (name, value, updated_at_ms)
            VALUES ('federation.login_sharing', 'false', 0);",
            )
            .unwrap();
        fixture.worker.progress.reset_pending = true;
        fixture.worker.reconcile().await.unwrap();
        let reset = fixture.worker.store.sync_recovery_token(false).unwrap();
        assert!(reset.is_some());
        assert_ne!(reset, initial);
        let ended = fixture.outgoing().await.unwrap();
        assert_eq!(fixture.decode_to_b(&ended), json!({"kind":"ended"}));
        fixture
            .sql
            .execute_batch(
                "UPDATE settings SET value = 'true' WHERE name = 'federation.login_sharing'",
            )
            .unwrap();
        fixture.worker.reconcile().await.unwrap();
        assert!(fixture
            .worker
            .store
            .sync_recovery_token(false)
            .unwrap()
            .is_none());
        let ordinary = fixture.outgoing().await.unwrap();
        assert!(ordinary.revision > ended.revision);
        assert_eq!(fixture.decode_to_b(&ordinary)["kind"], "list");
    }

    #[tokio::test]
    async fn recipient_fleet_key_change_does_not_restore_against_the_previous_stream() {
        let dir = TestTempDir::new("hub-sync-recipient-rekey");
        let mut fixture = Lifecycle::new(&dir).await;
        fixture.worker.reconcile().await.unwrap();
        let before = fixture.outgoing().await.unwrap();
        let new_signer = signing_pem(42);
        let relisted = roster(true, "new-pair");
        fixture.bindings.send_replace(Some(binding(
            &relisted,
            "new-pair",
            &fleet_public(&new_signer),
        )));
        fixture.pairings.send_replace(Some(relisted));
        put(
            &fixture.remote,
            &format!("{B}.key"),
            &sign_key(B, &fixture.b_peer.public, SecretsMode::Forwarded, &new_signer).unwrap(),
        )
        .await
        .unwrap();
        fixture.worker.reconcile().await.unwrap();
        let after = fixture.outgoing().await.unwrap();
        assert!(after.revision > before.revision);
        assert_eq!(fixture.decode_to_b(&after)["generation"], "1");
        assert!(fixture.state::<bool>("SELECT abandon_id IS NULL FROM sync_state"));
        assert_eq!(fixture.state::<i64>("SELECT count(*) FROM sync_peers"), 2);
    }

    #[tokio::test]
    async fn late_restore_abandons_before_another_write_and_sends_empty_first() {
        let dir = TestTempDir::new("hub-sync-late-restore");
        let mut fixture = Lifecycle::new(&dir).await;
        fixture.create("opaque:old");
        fixture.create("opaque:kept");
        let old = fixture
            .state::<String>("SELECT item_id FROM sync_owned_items WHERE name = 'opaque:old'");
        fixture.worker.store.sync_recovery_token(true).unwrap();
        fixture.worker.reconcile().await.unwrap();
        let initial = fixture.outgoing().await.unwrap();
        assert_eq!(
            fixture.decode_to_b(&initial)["items"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        fixture
            .send_from_b(json!([]), json!([{"item_id":old,"version":2}]))
            .await;
        assert_eq!(
            fixture.worker.reconcile().await.unwrap(),
            Some(RunAgain::RestoreAbandoned)
        );
        assert!(fixture.state::<bool>(
            "SELECT abandon_id IS NOT NULL AND recovery_id IS NULL FROM sync_state"
        ));
        assert_eq!(fixture.outgoing().await.unwrap().revision, initial.revision);
        assert_eq!(
            fixture.state::<i64>("SELECT count(*) FROM sync_owned_items"),
            1
        );
        assert_eq!(
            fixture.state::<i64>("SELECT count(*) FROM sync_held_rows"),
            1
        );
        assert_eq!(
            fixture.worker.reconcile().await.unwrap(),
            Some(RunAgain::EmptyAbandonSent)
        );
        let empty = fixture.decode_to_b(&fixture.outgoing().await.unwrap());
        assert_eq!(empty["items"], json!([]));
        assert_eq!(empty["notes"], json!([]));
        assert!(empty["abandon_id"].is_string());
        fixture.worker.reconcile().await.unwrap();
        let ordinary = fixture.decode_to_b(&fixture.outgoing().await.unwrap());
        assert_eq!(ordinary["abandon_id"], empty["abandon_id"]);
        assert_eq!(ordinary["items"].as_array().unwrap().len(), 1);
        assert_eq!(ordinary["items"][0]["name"]["id"], "opaque:kept");
    }

    #[tokio::test]
    async fn removal_waits_for_sharing_but_only_its_end_marker_for_an_unclaimed_former_box() {
        let dir = TestTempDir::new("hub-sync-confirmed-removal");
        let mut fixture = Lifecycle::new(&dir).await;
        let item_id = "44444444444444444444444444444444";
        fixture.send_from_b(json!([{"item_id":item_id,"owner":B,"name":{"domain":"credential","id":"opaque:retained"},
            "version":1,"created_at_ms":10,"value":{"kind":"opaque","payload":"b3du","provider_ids":[]}}]), json!([])).await;
        fixture.worker.reconcile().await.unwrap();
        assert!(fixture.worker.store.get("opaque:retained").is_ok());
        let before = fixture.outgoing().await.unwrap();
        fixture
            .sql
            .execute_batch(
                "INSERT INTO settings (name, value, updated_at_ms)
            VALUES ('federation.login_sharing', 'false', 0);",
            )
            .unwrap();
        let roster = Arc::new(
            decode_snapshot(
                &json!({"self":{"static_public_key_hex":"11".repeat(32)},"devices":[]}),
            )
            .unwrap(),
        );
        let no_peers = HubBindings::join(A, &roster, &json!({"peers":[]})).unwrap();
        fixture.bindings.send_replace(Some(no_peers.clone()));
        fixture.pairings.send_replace(Some(Arc::clone(&roster)));
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(
            fixture.state::<i64>("SELECT count(*) FROM sync_owned_items"),
            0
        );
        assert_eq!(fixture.outgoing().await.unwrap().revision, before.revision);

        // The peer-key feed names a single claimant not present in the paired
        // view. It owns no usable binding, but the address is not free.
        let claimed = HubBindings::join(A, &roster, &json!({"peers":[{
            "fingerprint":"55555555555555555555555555555555","class":"computer","pairing_id":"other","machine_id":B
        }]})).unwrap();
        fixture.bindings.send_replace(Some(claimed));
        fixture
            .sql
            .execute_batch(
                "UPDATE settings SET value = 'true' WHERE name = 'federation.login_sharing'",
            )
            .unwrap();
        fixture.worker.reconcile().await.unwrap();
        // The keys are taken over although a new computer uses the address. Only the
        // end marker is not sent to it.
        assert_eq!(
            fixture.state::<String>("SELECT from_item_id FROM sync_owned_items"),
            item_id
        );
        assert_eq!(fixture.outgoing().await.unwrap().revision, before.revision);
        assert!(fixture.state::<bool>(
            "SELECT active FROM sync_conditions WHERE reason = 'removal_target_unavailable'"
        ));

        fixture.bindings.send_replace(Some(no_peers));
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(
            fixture.state::<i64>("SELECT count(*) FROM sync_owned_items"),
            1
        );
        assert_eq!(
            fixture.state::<String>("SELECT item_id FROM sync_replace_notes WHERE handover = 1"),
            item_id
        );
        let ended = fixture.outgoing().await.unwrap();
        assert!(ended.revision > before.revision);
        assert_eq!(fixture.decode_to_b(&ended), json!({"kind":"ended"}));
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(fixture.outgoing().await.unwrap().revision, ended.revision);
    }

    #[tokio::test]
    async fn sync_missing_and_refused_keys_replace_each_other_without_exchanging_lists() {
        use credentials_core::store::SyncStatus;

        let dir = TestTempDir::new("hub-sync-key-conditions");
        let mut fixture = Lifecycle::new(&dir).await;
        fixture.create("opaque:queued");
        let key = format!("{B}.key");
        let incoming = format!("{B}.{A}");
        let report = || {
            let status =
                SyncStatus::read(&dir.join("a/store.db"), &MasterKey::from_bytes([31; 32]))
                    .unwrap();
            let peer = status.peers.into_iter().find(|peer| peer.fingerprint == FP).unwrap();
            (status.health, peer)
        };

        fixture.stand_in.reset_bucket(SYNC_BUCKET, &[]);
        fixture.worker.reconcile().await.unwrap();
        let (health, peer) = report();
        assert_eq!(health, "ok");
        assert_eq!(peer.conditions, ["key_missing"]);
        assert!(peer.refusal_counts.is_empty());
        assert!(peer.last_written.is_none() && peer.last_read.is_none());
        assert!(!fixture.worker.store.sync_degraded().unwrap());
        assert!(fixture.outgoing().await.is_none());
        assert_eq!(fixture.stand_in.point_reads(SYNC_BUCKET, &incoming), 0);

        put(&fixture.remote, &key, b"unreadable key entry").await.unwrap();
        fixture.worker.reconcile().await.unwrap();
        let (health, peer) = report();
        assert_eq!(health, "sync_degraded");
        assert_eq!(peer.conditions, ["key_unverified"]);
        assert_eq!(peer.refusal_counts, BTreeMap::from([("key_unverified".into(), 1)]));
        assert!(fixture.worker.store.sync_degraded().unwrap());
        assert!(fixture.outgoing().await.is_none());
        assert_eq!(fixture.stand_in.point_reads(SYNC_BUCKET, &incoming), 0);

        // The persisted active unverified row is also what an older vault left for a missing key.
        fixture.stand_in.reset_bucket(SYNC_BUCKET, &[]);
        fixture.worker.reconcile().await.unwrap();
        let (health, peer) = report();
        assert_eq!(health, "ok");
        assert_eq!(peer.conditions, ["key_missing"]);
        assert_eq!(peer.refusal_counts, BTreeMap::from([("key_unverified".into(), 1)]));
        assert!(!fixture.worker.store.sync_degraded().unwrap());
        assert!(fixture.outgoing().await.is_none());
        // A bucket reset clears the entries, not the recorded point reads.
        assert_eq!(fixture.stand_in.point_reads(SYNC_BUCKET, &incoming), 0);

        put(
            &fixture.remote,
            &key,
            &sign_key(B, &fixture.b_peer.public, SecretsMode::Forwarded, &fixture.b_pem).unwrap(),
        )
        .await
        .unwrap();
        fixture.worker.reconcile().await.unwrap();
        let (health, peer) = report();
        assert_eq!(health, "ok");
        assert!(peer.conditions.is_empty());
        assert_eq!(peer.secrets_mode, Some(SecretsMode::Forwarded));
        assert!(fixture.outgoing().await.is_some());
    }

    #[tokio::test]
    async fn a_secret_with_a_port_goes_out_once_the_peer_declares_that_it_reads_it() {
        use super::super::sync_reader::sign_features_body;

        let dir = TestTempDir::new("hub-sync-port-secret");
        let mut fixture = Lifecycle::new(&dir).await;
        fixture.worker.store.set_port_rules_ready(true);
        let key = credentials_core::agent_secret::SecretMaterial::ApiKey(
            b"example-service-key-0001".to_vec().into(),
        );
        let framed = credentials_core::agent_secret::deposit_plaintext(&key);
        let material = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(framed.expose());
        let put: credentials_core::AdminOpBody = serde_json::from_value(json!({
            "op":"admin.secret_put","v":2,"kind":"agent_api_key","name":"nas","host":null,
            "path_prefix":null,"location":"authorization_bearer","origin":null,
            "rules":[{"host":"nas.home.example","port":8443}],
            "material_b64url":material,
        }))
        .unwrap();
        credentials_core::admin_ops::apply(
            &fixture.worker.store,
            put,
            "fixture",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap();
        fixture.create("opaque:local");
        let names = |fixture: &Lifecycle, entry: &HubEntry| -> Vec<String> {
            let list = fixture.decode_to_b(entry);
            let items = list["items"].as_array().unwrap().iter();
            let mut names: Vec<_> =
                items.map(|item| item["name"]["id"].as_str().unwrap().to_owned()).collect();
            names.sort();
            names
        };
        fixture.worker.reconcile().await.unwrap();
        let before = fixture.outgoing().await.unwrap();
        assert_eq!(names(&fixture, &before), ["opaque:local"]);

        let entry = |box_id: &str, body: serde_json::Value, pem: &str| {
            let mut body = body;
            body["box"] = json!(box_id);
            body["machine_id"] = json!(box_id);
            sign_features_body(&body, pem)
        };
        let ours = json!({"capabilities":["secret-rule-port/v1"]});
        let too_many: Vec<_> = (0..32).map(|n| format!("later-{n:02}/v1")).collect();
        let key = format!("{B}.features");
        for (case, value) in [
            ("another computer's name", entry(A, ours.clone(), &fixture.b_pem)),
            ("another computer's key", entry(B, ours.clone(), &fixture.a_pem)),
            ("other capabilities", entry(B, json!({"capabilities":["later/v1"]}), &fixture.b_pem)),
            ("33 capabilities", {
                let mut names = too_many.clone();
                names.push("secret-rule-port/v1".into());
                entry(B, json!({"capabilities":names}), &fixture.b_pem)
            }),
            ("a capability of 65 bytes", {
                let names = json!(["secret-rule-port/v1", "x".repeat(65)]);
                entry(B, json!({"capabilities":names}), &fixture.b_pem)
            }),
        ] {
            put_entry(&fixture, &key, &value).await;
            fixture.worker.reconcile().await.unwrap();
            let after = fixture.outgoing().await.unwrap();
            assert_eq!(after.revision, before.revision, "{case} counted as a declaration");
        }

        // Unknown members and unknown capabilities don't get in the way, up to the limits.
        let mut names_at_limit = too_many[..30].to_vec();
        names_at_limit.push("secret-rule-port/v1".into());
        names_at_limit.push("x".repeat(64));
        let value =
            entry(B, json!({"capabilities":names_at_limit,"later":{"a":1}}), &fixture.b_pem);
        put_entry(&fixture, &key, &value).await;
        fixture.worker.reconcile().await.unwrap();
        let after = fixture.outgoing().await.unwrap();
        assert_eq!(names(&fixture, &after), ["nas", "opaque:local"]);
    }

    async fn put_entry(fixture: &Lifecycle, key: &str, value: &[u8]) {
        super::put(&fixture.remote, key, value).await.unwrap();
    }

    /// Another device added this computer, and that one is switched off: the hub has its entries,
    /// but it never connected, so nothing can check them yet.
    #[tokio::test]
    async fn a_computer_that_never_connected_is_waited_for_quietly() {
        use credentials_core::store::SyncStatus;

        let dir = TestTempDir::new("hub-sync-never-connected");
        let mut fixture = Lifecycle::new(&dir).await;
        fixture.create("opaque:queued");
        let key = fleet_public(&fixture.b_pem);
        let report = || {
            let master = MasterKey::from_bytes([31; 32]);
            let status = SyncStatus::read(&dir.join("a/store.db"), &master).unwrap();
            let peer = status.peers.into_iter().find(|peer| peer.fingerprint == FP);
            (status.health, peer.unwrap().conditions)
        };
        let listed = roster(true, "pair");
        let unknown = HubBindings::join(
            A,
            &listed,
            &json!({"peers":[{"fingerprint":FP,"class":"computer","pairing_id":"pair","machine_id":B}]}),
        )
        .unwrap();
        fixture.bindings.send_replace(Some(unknown));
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(report(), ("ok", vec!["key_missing".into()]));
        assert!(!fixture.worker.store.sync_degraded().unwrap());
        assert!(fixture.outgoing().await.is_none());

        // It connects, and the sync starts.
        fixture.bindings.send_replace(Some(binding(&listed, "pair", &key)));
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(report(), ("ok", vec![]));
        assert!(fixture.outgoing().await.is_some());
    }

    #[tokio::test]
    async fn sync_status_reports_the_secrets_mode_a_verified_key_entry_states() {
        use super::super::sync_reader::sign_key_body;
        use credentials_core::store::SyncStatus;

        let dir = TestTempDir::new("hub-sync-secrets-mode");
        let mut fixture = Lifecycle::new(&dir).await;
        let status = || {
            let report =
                SyncStatus::read(&dir.join("a/store.db"), &MasterKey::from_bytes([31; 32]))
                    .unwrap();
            let json = serde_json::to_value(&report).unwrap();
            let peers = json["peers"].as_array().unwrap();
            let peer = peers.iter().find(|p| p["fingerprint"] == FP).unwrap();
            let unverified = peer["conditions"]
                .as_array()
                .unwrap()
                .contains(&json!("key_unverified"));
            (peer["secrets_mode"].clone(), unverified)
        };
        let b_public = fixture.b_peer.public.clone();
        let b_pem = fixture.b_pem.clone();
        let publish = |mode: Option<&str>| {
            let mut body = serde_json::to_value(credentials_core::sync_seal::KeyEntry::new(
                B.into(),
                B.into(),
                &b_public,
            ))
            .unwrap();
            if let Some(mode) = mode {
                body["secrets_mode"] = mode.into();
            }
            sign_key_body(&body, &b_pem)
        };

        for mode in ["fleet", "forwarded"] {
            put(&fixture.remote, &format!("{B}.key"), &publish(Some(mode)))
                .await
                .unwrap();
            fixture.worker.reconcile().await.unwrap();
            assert_eq!(status(), (json!(mode), false));
        }

        put(&fixture.remote, &format!("{B}.key"), &publish(Some("local")))
            .await
            .unwrap();
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(status(), (serde_json::Value::Null, true));

        put(&fixture.remote, &format!("{B}.key"), &publish(Some("fleet")))
            .await
            .unwrap();
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(status().0, json!("fleet"));
        // An entry that states no mode reads as unknown.
        put(&fixture.remote, &format!("{B}.key"), &publish(None))
            .await
            .unwrap();
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(status().0, serde_json::Value::Null);
        // The entry this build publishes states its own mode.
        put(
            &fixture.remote,
            &format!("{B}.key"),
            &sign_key(B, &b_public, SecretsMode::Forwarded, &b_pem).unwrap(),
        )
        .await
        .unwrap();
        fixture.worker.reconcile().await.unwrap();
        assert_eq!(status().0, json!("forwarded"));
    }

    #[test]
    fn sync_hub_value_accepts_262144_bytes_and_refuses_262145() {
        assert!(fits_hub_value(262_144));
        assert!(!fits_hub_value(262_145));
    }

    #[tokio::test]
    async fn sync_transport_checks_both_keys_and_listing_before_writing_or_reading() {
        let dir = TestTempDir::new(format!("hub-sync-{}", std::process::id()));
        let a_signer = signing_pem(31);
        let b_signer = signing_pem(32);
        let a = vault(&dir, "a.db", &a_signer);
        let b = vault(&dir, "b.db", &b_signer);
        let a_public = a.ensure_sync_key().unwrap();
        let b_public = b.ensure_sync_key().unwrap();
        let b_fleet = fleet_public(&b_signer);
        let listed = roster(true, "pair");
        let (bindings_tx, bindings) = watch::channel(Some(binding(&listed, "pair", &b_fleet)));
        let (pairings_tx, pairings) = watch::channel(Some(listed));
        let stand_in = StandIn::new();
        let hub = stand_in.client(A);
        let remote = stand_in.client(B);
        let a_peer = VerifiedPeer::verify(
            &HubBinding {
                member_id: format!("fed-computer:{A}"),
                box_id: A.into(),
                pairing_id: "pair".into(),
                vault_transfer_x25519: None,
                fleet_record_ed25519: Some(fleet_public(&a_signer)),
            },
            &HubEntry {
                key: format!("{A}.key"),
                value: sign_key(A, &a_public, SecretsMode::Forwarded, &a_signer).unwrap(),
                revision: 1,
                operation: HubOperation::Put,
            },
        )
        .unwrap();
        let b_key = format!("{B}.key");
        let incoming = format!("{B}.{A}");
        let payload = |generation: HubGeneration| {
            a_peer
                .seal_for(
                    B,
                    &b_public.key_id(),
                    generation,
                    &serde_json::to_vec(
                        &json!({"kind":"list","generation":generation,"items":[],"notes":[],
                "for_you":{"floor":"0","held":[],"deleted":[],"notes_done":[],"regressed":[]}}),
                    )
                    .unwrap(),
                    &b_signer,
                )
                .unwrap()
        };
        put(&remote, &b_key, &sign_key(B, &b_public, SecretsMode::Forwarded, &a_signer).unwrap())
            .await
            .unwrap();
        put(&remote, &incoming, &payload(HubGeneration::FIRST))
            .await
            .unwrap();
        let mut worker = Worker {
            store: Arc::clone(&a),
            hub: Arc::new(hub),
            views: Views { bindings, pairings },
            keys: Arc::default(),
            progress: Progress::default(),
            outgoing: Arc::default(),
        };
        let floor = || {
            serde_json::to_value(
                a.sync_feedback_for(FP, &fleet_stream_key(&b_fleet))
                    .unwrap(),
            )
            .unwrap()["floor"]
                .clone()
        };
        worker.reconcile().await.unwrap();
        assert!(stand_in.entry(SYNC_BUCKET, OUTGOING).unwrap().is_none());
        assert_eq!(floor(), "0");

        put(&remote, &b_key, &sign_key(B, &b_public, SecretsMode::Forwarded, &b_signer).unwrap())
            .await
            .unwrap();
        let sql = rusqlite::Connection::open(dir.join("a.db/store.db")).unwrap();
        sql.execute_batch(
            "CREATE TRIGGER stop_sync_delivery BEFORE UPDATE OF delivered_generation ON sync_peers
                           BEGIN SELECT RAISE(ABORT, 'fixture delivery failure'); END;",
        )
        .unwrap();
        assert!(worker.reconcile().await.is_err());
        assert_eq!(
            floor(),
            "0",
            "receipt must wait for successful delivery bookkeeping"
        );
        let sent = stand_in
            .entry(SYNC_BUCKET, OUTGOING)
            .unwrap()
            .unwrap()
            .revision;
        sql.execute_batch("DROP TRIGGER stop_sync_delivery")
            .unwrap();
        worker.reconcile().await.unwrap();
        assert_eq!(floor(), "1");
        assert_eq!(
            worker
                .outgoing
                .get(FP, &fleet_stream_key(&b_fleet))
                .map(|seen| seen.matches_delivered),
            Some(Some(true)),
            "the round that delivered also saw nothing left to publish"
        );
        // B's list still reports floor 0 for A's stream, below what A has delivered.
        let status = a.sync_status().unwrap();
        let stream = fleet_stream_key(&b_fleet);
        let peer = status
            .peers
            .iter()
            .find(|peer| peer.fingerprint == FP && peer.stream_key == stream)
            .unwrap();
        assert_eq!(peer.retained_for_you_floor.as_deref(), Some("0"));
        assert_eq!(peer.last_delivered.as_deref(), Some("1"));
        let first = stand_in
            .entry(SYNC_BUCKET, OUTGOING)
            .unwrap()
            .unwrap()
            .revision;
        assert_eq!(
            first, sent,
            "persisting delivery does not repeat the hub write"
        );
        worker.reconcile().await.unwrap();
        assert_eq!(
            stand_in
                .entry(SYNC_BUCKET, OUTGOING)
                .unwrap()
                .unwrap()
                .revision,
            first
        );

        let unlisted = roster(false, "pair");
        pairings_tx.send_replace(Some(Arc::clone(&unlisted)));
        bindings_tx.send_replace(Some(binding(&unlisted, "pair", &b_fleet)));
        put(&remote, &incoming, &payload(HubGeneration::new(2).unwrap()))
            .await
            .unwrap();
        worker.reconcile().await.unwrap();
        assert_eq!(floor(), "1");
        let ended = stand_in.entry(SYNC_BUCKET, OUTGOING).unwrap().unwrap();
        assert!(ended.revision > first);
        assert!(a_peer
            .open(&b, B, &b_public.key_id(), &ended)
            .unwrap()
            .restore_feedback(&b)
            .unwrap()
            .is_none());

        let relisted = roster(true, "new-pair");
        pairings_tx.send_replace(Some(Arc::clone(&relisted)));
        bindings_tx.send_replace(Some(binding(&relisted, "new-pair", &b_fleet)));
        worker.reconcile().await.unwrap();
        assert_eq!(floor(), "2");
        let resumed = stand_in.entry(SYNC_BUCKET, OUTGOING).unwrap().unwrap();
        assert!(resumed.revision > ended.revision);
        assert!(a_peer
            .open(&b, B, &b_public.key_id(), &resumed)
            .unwrap()
            .restore_feedback(&b)
            .unwrap()
            .is_some());

        a.create(
            "opaque:oversized",
            &VaultRecord::new_static(CredentialKind::Opaque, "fixture", vec![b'x'; 155_000], None),
        )
        .unwrap();
        worker.reconcile().await.unwrap();
        assert_eq!(
            stand_in
                .entry(SYNC_BUCKET, OUTGOING)
                .unwrap()
                .unwrap()
                .revision,
            resumed.revision,
            "a plaintext that fits does not permit an oversized sealed envelope"
        );
        assert!(sql
            .query_row(
                "SELECT active FROM sync_conditions WHERE reason = 'list_too_large'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap());

        sql.execute_batch(
            "UPDATE sync_state SET recovery_id = 'pending';
                           INSERT INTO settings (name, value, updated_at_ms)
                           VALUES ('federation.login_sharing', 'false', 0);",
        )
        .unwrap();
        worker.reconcile().await.unwrap();
        assert_eq!(
            stand_in
                .entry(SYNC_BUCKET, OUTGOING)
                .unwrap()
                .unwrap()
                .revision,
            resumed.revision,
            "pausing before the startup check must not overwrite outgoing restore evidence"
        );
        sql.execute_batch("UPDATE sync_state SET recovery_id = NULL")
            .unwrap();
        worker.reconcile().await.unwrap();
        let paused = stand_in.entry(SYNC_BUCKET, OUTGOING).unwrap().unwrap();
        assert!(paused.revision > resumed.revision);
        assert!(a_peer
            .open(&b, B, &b_public.key_id(), &paused)
            .unwrap()
            .restore_feedback(&b)
            .unwrap()
            .is_none());
    }

    /// The running worker against a hub that, like the real one, sends every write back
    /// on the bucket watch. Publishing this vault's own key entry makes such a write, so
    /// the worker must publish it once per watch connection and must not treat the
    /// echo as a reason for another round; otherwise each round starts the next.
    mod settle {
        use std::time::Duration;

        use super::*;
        use crate::federation::hub::{
            stand_in::{StandIn, StandInClient},
            HubWatch,
        };

        /// After this many rounds the counting hub stops answering reads, so a worker
        /// that never settles parks and the test fails on its counts instead of hanging.
        const PARK_AFTER_ROUNDS: usize = 20;

        #[derive(Default)]
        struct Counts {
            generation_samples: usize,
            reads: BTreeMap<String, usize>,
            writes: BTreeMap<String, usize>,
            reconnect_on_read: Option<String>,
        }

        impl Counts {
            /// `Worker::run` samples the connection generation once when it starts, and
            /// `Worker::reconcile` samples it once at the start of every round.
            fn rounds(&self) -> usize {
                self.generation_samples.saturating_sub(1)
            }
        }

        /// Counts calls to a stand-in hub client, using the same receiver cloning
        /// behavior as the live hub rather than subscribing again for each round.
        struct Counting {
            inner: StandInClient,
            connections: watch::Receiver<u64>,
            counts: Arc<Mutex<Counts>>,
        }

        impl Counting {
            fn new(inner: StandInClient, counts: Arc<Mutex<Counts>>) -> Self {
                let connections = inner.connection_changes();
                Self {
                    inner,
                    connections,
                    counts,
                }
            }

            fn wrote(&self, key: &str) {
                *self
                    .counts
                    .lock()
                    .unwrap()
                    .writes
                    .entry(key.into())
                    .or_default() += 1;
            }
        }

        #[async_trait::async_trait]
        impl Hub for Counting {
            fn box_id(&self) -> &str {
                self.inner.box_id()
            }

            fn connection_changes(&self) -> watch::Receiver<u64> {
                self.counts.lock().unwrap().generation_samples += 1;
                self.connections.clone()
            }

            async fn watch_bucket(&self, bucket: &str) -> Result<Box<dyn HubWatch>, HubError> {
                self.inner.watch_bucket(bucket).await
            }

            async fn entry(&self, bucket: &str, key: &str) -> Result<Option<HubEntry>, HubError> {
                let (over_limit, reconnect) = {
                    let mut counts = self.counts.lock().unwrap();
                    *counts.reads.entry(key.into()).or_default() += 1;
                    let reconnect = counts.reconnect_on_read.as_deref() == Some(key);
                    if reconnect {
                        counts.reconnect_on_read = None;
                    }
                    (counts.rounds() > PARK_AFTER_ROUNDS, reconnect)
                };
                if over_limit {
                    std::future::pending::<()>().await;
                }
                let entry = self.inner.entry(bucket, key).await?;
                if reconnect {
                    self.inner.replace_connection();
                }
                Ok(entry)
            }

            async fn create(&self, bucket: &str, key: &str, value: Vec<u8>) -> Result<u64, HubError> {
                let revision = self.inner.create(bucket, key, value).await?;
                self.wrote(key);
                Ok(revision)
            }

            async fn update(
                &self,
                bucket: &str,
                key: &str,
                value: Vec<u8>,
                revision: u64,
            ) -> Result<u64, HubError> {
                let revision = self.inner.update(bucket, key, value, revision).await?;
                self.wrote(key);
                Ok(revision)
            }
        }

        struct Rig {
            stand_in: StandIn,
            client: StandInClient,
            counts: Arc<Mutex<Counts>>,
            task: tokio::task::JoinHandle<()>,
            own_key: String,
            peer_key: String,
            /// Vault A's store, which the running worker publishes from.
            store: Arc<EncryptedStore>,
            /// Vault B's store, and the signer A's key entry verifies under.
            b: Arc<EncryptedStore>,
            a_pem: String,
            _views: (
                watch::Sender<Option<HubBindings>>,
                watch::Sender<Option<Arc<VaultSharingSnapshot>>>,
            ),
        }

        impl Rig {
            /// Start vault A's worker with sync enabled and vault B as a verified,
            /// listed peer whose key entry is already on the hub. With
            /// `hold_live_events`, writes made after the watch opens stay queued on the
            /// hub until `release_live_events`.
            async fn start(dir: &TestTempDir, hold_live_events: bool) -> Self {
                Self::start_with(Lifecycle::new(dir).await, hold_live_events)
            }

            /// Vault A has moved its secret permissions already, so it starts no round of
            /// its own while nothing changes.
            fn start_with(fixture: Lifecycle, hold_live_events: bool) -> Self {
                switch_secrets(&fixture.worker.store);
                Self::start_before_the_switch(fixture, hold_live_events)
            }

            fn start_before_the_switch(fixture: Lifecycle, hold_live_events: bool) -> Self {
                let Lifecycle {
                    mut worker,
                    stand_in,
                    bindings,
                    pairings,
                    b,
                    a_pem,
                    ..
                } = fixture;
                let store = Arc::clone(&worker.store);
                let client = stand_in.client(A);
                let counts = Arc::<Mutex<Counts>>::default();
                worker.hub = Arc::new(Counting::new(client.clone(), Arc::clone(&counts)));
                if hold_live_events {
                    stand_in.pause_delivery(SYNC_BUCKET);
                }
                let task = tokio::spawn(worker.run());
                Self {
                    stand_in,
                    client,
                    counts,
                    task,
                    own_key: format!("{A}.key"),
                    peer_key: format!("{B}.key"),
                    store,
                    b,
                    a_pem,
                    _views: (bindings, pairings),
                }
            }

            /// With the clock paused, a sleep ends only once every task is idle, store
            /// work on blocking threads included. The worker has then run every round
            /// that the events so far can start, and waits on its watch.
            async fn settle(&self) {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                assert!(!self.task.is_finished(), "the sync worker stopped");
            }

            fn release_live_events(&self) {
                self.stand_in.resume_delivery(SYNC_BUCKET);
            }

            fn rounds(&self) -> usize {
                self.counts.lock().unwrap().rounds()
            }

            fn reads(&self, key: &str) -> usize {
                self.counts.lock().unwrap().reads.get(key).copied().unwrap_or(0)
            }

            fn all_reads(&self) -> usize {
                self.counts.lock().unwrap().reads.values().sum()
            }

            fn writes(&self, key: &str) -> usize {
                self.counts.lock().unwrap().writes.get(key).copied().unwrap_or(0)
            }

            /// Every publication of the own key entry reads the hub's copy first, to
            /// compare it before writing, and nothing else reads that entry.
            fn key_publications(&self) -> usize {
                self.reads(&self.own_key)
            }

            async fn stop(self) {
                self.task.abort();
                assert!(self.task.await.unwrap_err().is_cancelled());
            }
        }

        #[tokio::test(start_paused = true)]
        async fn the_echo_of_its_own_key_entry_starts_no_round_and_the_key_is_published_once() {
            let dir = TestTempDir::new("hub-sync-settles");
            let rig = Rig::start(&dir, true).await;

            // The first round publishes the key entry. The watch replays the peer's
            // key entry, and the first round's store writes wake the worker too, so
            // later rounds run before any echo of the worker's own writes arrives.
            rig.settle().await;
            assert!(
                rig.rounds() >= 2,
                "expected the replayed peer key to start a second round, saw {}",
                rig.rounds()
            );
            assert_eq!(rig.writes(&rig.own_key), 1);
            assert_eq!(
                rig.key_publications(),
                1,
                "the key entry was published again on the same connection"
            );
            let rounds = rig.rounds();
            let reads = rig.all_reads();

            // Now deliver the echoes of the first round's writes: the own key entry
            // and the outgoing list for the peer.
            rig.release_live_events();
            rig.settle().await;
            assert_eq!(
                rig.rounds(),
                rounds,
                "the echo of the worker's own writes started another round"
            );
            assert_eq!(rig.all_reads(), reads, "the worker read the hub again");
            assert_eq!(rig.writes(&rig.own_key), 1);
            assert_eq!(rig.key_publications(), 1);
            rig.stop().await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_vault_says_once_what_it_reads_and_a_peers_word_starts_a_round() {
            let dir = TestTempDir::new("hub-sync-features");
            let rig = Rig::start(&dir, true).await;
            let own = format!("{A}.features");
            rig.settle().await;
            assert_eq!(rig.writes(&own), 1);
            let entry = rig.stand_in.entry(SYNC_BUCKET, &own).unwrap().unwrap();
            let wrapper: serde_json::Value = serde_json::from_slice(&entry.value).unwrap();
            let body: serde_json::Value =
                serde_json::from_str(wrapper["body"].as_str().unwrap()).unwrap();
            assert_eq!(
                body,
                json!({"box":A,"machine_id":A,
                    "capabilities":["program-input/v1", "secret-edit/v1", "secret-rule-port/v1", "sync-account-id/v1", "sync-credential-lineage/v1", "sync-item-hold/v1",
                        "sync-local-program/v1"]})
            );
            let rounds = rig.rounds();
            rig.release_live_events();
            rig.settle().await;
            assert_eq!(rig.rounds(), rounds, "its own entry started another round");
            assert_eq!(rig.writes(&own), 1);

            // The peer had no features entry. Publishing it starts a round that reads it.
            let peer = format!("{B}.features");
            let reads = rig.reads(&peer);
            let declared = super::super::super::sync_reader::sign_features(
                &credentials_core::sync_seal::FeaturesEntry::own(B),
                &signing_pem(32),
            )
            .unwrap();
            rig.stand_in.tamper(SYNC_BUCKET, &peer, &declared).unwrap();
            rig.settle().await;
            assert!(rig.rounds() > rounds);
            assert!(rig.reads(&peer) > reads);

            let reads = rig.reads(&own);
            rig.client.replace_connection();
            rig.settle().await;
            assert!(rig.reads(&own) > reads, "the publisher checked the new connection");
            assert_eq!(rig.writes(&own), 1, "unchanged signed bytes need no new write");
            rig.stop().await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_reconnect_publishes_the_key_entry_exactly_once_more() {
            let dir = TestTempDir::new("hub-sync-reconnect-key");
            let rig = Rig::start(&dir, false).await;
            rig.settle().await;
            assert_eq!(rig.writes(&rig.own_key), 1);
            assert_eq!(rig.key_publications(), 1);

            // Remove the hub's copy so that republishing it is a real write; an
            // unchanged copy is only compared, not written again. The removal comes
            // back on the watch as an event for the own key, which starts no round.
            let rounds = rig.rounds();
            rig.stand_in.purge(SYNC_BUCKET, &rig.own_key).unwrap();
            rig.settle().await;
            assert_eq!(rig.rounds(), rounds);
            assert_eq!(rig.key_publications(), 1);

            rig.client.replace_connection();
            rig.settle().await;
            assert!(rig.rounds() > rounds);
            assert_eq!(rig.writes(&rig.own_key), 2);
            assert_eq!(rig.key_publications(), 2);
            assert_eq!(
                rig.stand_in
                    .entry(SYNC_BUCKET, &rig.own_key)
                    .unwrap()
                    .unwrap()
                    .operation,
                HubOperation::Put
            );
            rig.stop().await;
        }

        #[tokio::test(start_paused = true)]
        async fn the_same_fleet_reseeds_its_sync_entries_once_after_an_account_move() {
            let dir = TestTempDir::new("hub-sync-account-move");
            let fixture = Lifecycle::new(&dir).await;
            fixture.create("opaque:account-move-sync-probe");
            let peer = fixture.a_peer.clone();
            let recipient_key = fixture.b_peer.public.key_id();
            let peer_key = fixture.stand_in.entry(SYNC_BUCKET, &format!("{B}.key")).unwrap().unwrap().value;
            let fleet = "a".repeat(32);
            fixture.worker.store.fleet_name_current(&fleet).unwrap();
            fixture.worker.store.record_confirmed_account("fixture-account-alpha").unwrap();
            let rig = Rig::start_with(fixture, false);
            rig.settle().await;

            let features = format!("{A}.features");
            let read = |hub: &StandIn, key| hub.entry(SYNC_BUCKET, key).unwrap().unwrap();
            let signed_key = read(&rig.stand_in, &rig.own_key);
            let signed_features = read(&rig.stand_in, &features);
            let old_list = read(&rig.stand_in, OUTGOING);
            let prior_writes = rig.writes(OUTGOING);
            rig.store.record_removal_from_account(true).unwrap();
            rig._views.0.send_replace(None);
            rig._views.1.send_replace(None);
            rig.settle().await;

            let new = StandIn::new();
            rig.store.record_confirmed_account("fixture-account-beta").unwrap();
            rig.store.record_removal_from_account(false).unwrap();
            rig.client.connect_to(&new, None);
            rig.settle().await;
            assert_eq!(rig.store.fleet_current_id().unwrap(), fleet);
            assert_eq!(read(&new, &rig.own_key).value, signed_key.value);
            assert_eq!(read(&new, &features).value, signed_features.value);
            assert!(new.entry(SYNC_BUCKET, OUTGOING).unwrap().is_none());

            // A list is sent only once a paired recipient joins this hub and has a key.
            put(&new.client(B), &rig.peer_key, &peer_key).await.unwrap();
            let listed = roster(true, "pair");
            rig._views.0.send_replace(Some(binding(&listed, "pair", &fleet_public(&signing_pem(32)))));
            rig._views.1.send_replace(Some(listed));
            rig.settle().await;
            let opened = peer.open(&rig.b, B, &recipient_key, &read(&new, OUTGOING)).unwrap().plaintext();
            let old = peer.open(&rig.b, B, &recipient_key, &old_list).unwrap().plaintext();
            assert_eq!(opened["items"], old["items"]);
            assert!(!opened["items"].as_array().unwrap().is_empty());
            assert!(!opened.to_string().contains("fixture-account-"));
            assert!(![&signed_key, &signed_features].iter().any(|entry| String::from_utf8_lossy(&entry.value).contains("fixture-account-")));
            assert_eq!(read(&rig.stand_in, OUTGOING), old_list);
            assert_eq!(rig.writes(&rig.own_key), 2);
            assert_eq!(rig.writes(&features), 2);
            assert_eq!(rig.writes(OUTGOING), prior_writes + 1);
            rig.stop().await;
        }

        fn peer_item() -> serde_json::Value {
            json!([{"item_id":"44444444444444444444444444444444","owner":B,
                "name":{"domain":"credential","id":"opaque:received"},"version":1,"created_at_ms":10,
                "value":{"kind":"opaque","payload":"b3du","provider_ids":[]}}])
        }

        #[tokio::test(start_paused = true)]
        async fn a_pre_round_reconnect_does_not_block_a_peer_item_removal() {
            let dir = TestTempDir::new("hub-sync-reconnect-removal");
            let fixture = Lifecycle::new(&dir).await;
            fixture.send_from_b(peer_item(), json!([])).await;
            let removal = fixture.list_from_b(HubGeneration::new(2).unwrap(), json!([]), json!([]));
            let remote = fixture.remote.clone();
            let rig = Rig::start_with(fixture, true);
            let status = || {
                rig.store
                    .sync_status()
                    .unwrap()
                    .peers
                    .into_iter()
                    .find(|peer| peer.fingerprint == FP)
                    .unwrap()
            };

            rig.settle().await;
            assert!(rig.store.get("opaque:received").is_ok());
            assert_eq!(status().last_applied.as_deref(), Some("1"));

            // The old watch cannot deliver the removal. The new connection's
            // watch replays it while each round clones the same unseen receiver.
            rig.client.replace_connection();
            put(&remote, &format!("{B}.{A}"), &removal).await.unwrap();
            rig.settle().await;
            let peer = status();
            assert_eq!(peer.last_applied.as_deref(), Some("2"));
            assert_eq!(peer.last_read.as_deref(), Some("2"));
            assert_eq!(peer.bound, Some(true));
            assert!(matches!(
                rig.store.get("opaque:received"),
                Err(StoreOpError::NotFound)
            ));

            let rounds = rig.rounds();
            assert!(rounds <= PARK_AFTER_ROUNDS, "the worker did not settle");
            let reads = rig.all_reads();
            rig.release_live_events();
            rig.settle().await;
            assert_eq!(rig.rounds(), rounds);
            assert_eq!(rig.all_reads(), reads);
            rig.stop().await;
        }

        #[tokio::test]
        async fn an_in_round_reconnect_refuses_stale_sync_writes() {
            let dir = TestTempDir::new("hub-sync-reconnect-in-round");
            let mut fixture = Lifecycle::new(&dir).await;
            fixture.send_from_b(peer_item(), json!([])).await;
            let counts = Arc::new(Mutex::new(Counts {
                reconnect_on_read: Some(format!("{B}.{A}")),
                ..Counts::default()
            }));
            fixture.worker.hub = Arc::new(Counting::new(fixture.stand_in.client(A), counts));

            assert_eq!(
                fixture.worker.reconcile().await.unwrap(),
                Some(RunAgain::RestoreViewsOrConnectionMoved)
            );
            assert!(fixture.outgoing().await.is_none());
            assert!(matches!(
                fixture.worker.store.get("opaque:received"),
                Err(StoreOpError::NotFound)
            ));
        }

        #[tokio::test(start_paused = true)]
        async fn a_bucket_reset_publishes_the_key_entry_exactly_once_more() {
            let dir = TestTempDir::new("hub-sync-reset-key");
            let rig = Rig::start(&dir, false).await;
            rig.settle().await;
            assert_eq!(rig.writes(&rig.own_key), 1);
            assert_eq!(rig.key_publications(), 1);

            // The recreated bucket holds only the peer's key entry.
            let peer_entry = rig
                .stand_in
                .entry(SYNC_BUCKET, &rig.peer_key)
                .unwrap()
                .unwrap();
            rig.stand_in.reset_bucket(
                SYNC_BUCKET,
                &[(rig.peer_key.as_str(), peer_entry.value.as_slice())],
            );
            rig.settle().await;
            assert_eq!(rig.writes(&rig.own_key), 2);
            assert_eq!(rig.key_publications(), 2);
            assert!(rig
                .stand_in
                .entry(SYNC_BUCKET, &rig.own_key)
                .unwrap()
                .is_some());
            rig.stop().await;
        }

        #[tokio::test(start_paused = true)]
        async fn a_peer_key_entry_event_still_starts_a_round() {
            let dir = TestTempDir::new("hub-sync-peer-key-event");
            let rig = Rig::start(&dir, false).await;
            rig.settle().await;
            let rounds = rig.rounds();
            let peer_reads = rig.reads(&rig.peer_key);

            // Rewrite the peer's key entry unchanged: only the new revision on the
            // watch can make the worker look at it again.
            let peer_entry = rig
                .stand_in
                .entry(SYNC_BUCKET, &rig.peer_key)
                .unwrap()
                .unwrap();
            rig.stand_in
                .tamper(SYNC_BUCKET, &rig.peer_key, &peer_entry.value)
                .unwrap();
            rig.settle().await;
            assert!(
                rig.rounds() > rounds,
                "a peer's key entry event started no round"
            );
            assert!(rig.reads(&rig.peer_key) > peer_reads);
            assert_eq!(rig.key_publications(), 1);
            assert_eq!(rig.writes(&rig.own_key), 1);
            rig.stop().await;
        }

        /// Vault B's view of vault A as its listed, verified peer, and one sync round of
        /// B's own worker against the same hub; returns the mode B recorded for A.
        async fn peer_recorded_mode(rig: &Rig) -> Option<SecretsMode> {
            let listed = roster(true, "pair");
            let a_fleet = fleet_stream_key(&fleet_public(&rig.a_pem));
            let view = HubBindings::join(
                B,
                &listed,
                &json!({"peers":[{
                    "fingerprint":FP,"class":"computer","pairing_id":"pair","machine_id":A,
                    "key_record":{"keys":{"fleet_record_ed25519":{"pub":a_fleet}}}
                }]}),
            )
            .unwrap();
            let (_bindings, bound) = watch::channel(Some(view));
            let (_pairings, paired) = watch::channel(Some(listed));
            let mut worker = Worker {
                store: Arc::clone(&rig.b),
                hub: Arc::new(rig.stand_in.client(B)),
                views: Views {
                    bindings: bound,
                    pairings: paired,
                },
                keys: Arc::default(),
                progress: Progress::default(),
                outgoing: Arc::default(),
            };
            worker.reconcile().await.unwrap();
            rig.b
                .sync_status()
                .unwrap()
                .peer_secrets_modes()
                .remove(FP)
                .flatten()
        }

        /// Commit the vault's switch: an empty inventory prepares nothing, so the commit
        /// only writes the mode.
        fn switch_secrets(store: &EncryptedStore) {
            let guard = credentials_core::fleet_record_guard::FleetRecordGuard::new(A.into());
            let now = chrono::Utc::now().timestamp_millis();
            let run = guard
                .prepare_secret_switch(store, now, &[])
                .unwrap()
                .unwrap();
            guard
                .commit_secret_switch(store, &run.run_id, now.try_into().unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(store.secrets_mode().unwrap(), SecretsMode::Fleet);
        }

        #[tokio::test(start_paused = true)]
        async fn a_quiet_vault_looks_again_until_its_secret_permissions_have_moved() {
            let dir = TestTempDir::new("hub-sync-look-again");
            let rig = Rig::start_before_the_switch(Lifecycle::new(&dir).await, false);
            let second = Duration::from_secs(1);
            tokio::time::sleep(LOOK_AGAIN - second).await;
            let rounds = rig.rounds();
            let (lists, keys) = (rig.writes(OUTGOING), rig.writes(&rig.own_key));
            for looks in 1..=3 {
                tokio::time::sleep(LOOK_AGAIN).await;
                assert_eq!(rig.rounds(), rounds + looks);
            }
            // Such a round finds nothing to send.
            assert_eq!(rig.writes(OUTGOING), lists);
            assert_eq!(rig.writes(&rig.own_key), keys);
            // The readiness checks accept what a round found for five minutes.
            assert!(LOOK_AGAIN.as_millis() * 2 < crate::secret_switch_preflight::MAX_SOURCE_AGE_MS as u128);

            switch_secrets(&rig.store);
            rig.settle().await;
            let rounds = rig.rounds();
            rig.settle().await;
            assert_eq!(rig.rounds(), rounds);
            rig.stop().await;
        }

        #[tokio::test(start_paused = true)]
        async fn the_switch_commit_publishes_the_key_entry_once_more_and_the_peer_records_fleet() {
            let dir = TestTempDir::new("hub-sync-secrets-mode-key");
            let rig = Rig::start_before_the_switch(Lifecycle::new(&dir).await, false);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(rig.writes(&rig.own_key), 1);
            assert_eq!(rig.key_publications(), 1);
            assert_eq!(
                peer_recorded_mode(&rig).await,
                Some(SecretsMode::Forwarded)
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
            let lists = rig.writes(OUTGOING);
            let own_writes = rig.writes(&rig.own_key);

            switch_secrets(&rig.store);

            // The commit's store write wakes the worker, which publishes the changed
            // entry once on the same connection, and its echo starts nothing more.
            rig.settle().await;
            assert_eq!(rig.writes(&rig.own_key), own_writes + 1);
            assert_eq!(rig.key_publications(), 2);
            rig.settle().await;
            assert_eq!(rig.writes(&rig.own_key), own_writes + 1);
            assert_eq!(rig.key_publications(), 2);
            // The same keys sign the new entry, so no peer is started over.
            assert_eq!(rig.writes(OUTGOING), lists);
            assert_eq!(peer_recorded_mode(&rig).await, Some(SecretsMode::Fleet));
            rig.stop().await;
        }
    }
}

#[cfg(test)]
mod permission_retry_tests {
    use credentials_core::test_support::{log_capture::CapturedLogs, TestTempDir};
    use tokio::sync::mpsc;

    use super::{tests::vault, *};
    use crate::federation::hub::HubWatch;

    const SUBJECT: &str = "$JS.hub.API.STREAM.INFO.KV_vault-synced-items";

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Attempt {
        Watch(usize),
        Read(usize),
    }

    #[derive(Default)]
    struct ScriptedState {
        watch_error: Option<HubError>,
        read_error: Option<HubError>,
        watches: usize,
        reads: usize,
    }

    struct ScriptedHub {
        state: Arc<Mutex<ScriptedState>>,
        connections: watch::Sender<u64>,
        attempts: mpsc::UnboundedSender<Attempt>,
    }

    impl ScriptedHub {
        fn new(
            watch_error: Option<HubError>,
            read_error: Option<HubError>,
        ) -> (Arc<Self>, mpsc::UnboundedReceiver<Attempt>) {
            let (connections, _) = watch::channel(0);
            let (attempts, received) = mpsc::unbounded_channel();
            (
                Arc::new(Self {
                    state: Arc::new(Mutex::new(ScriptedState {
                        watch_error,
                        read_error,
                        ..ScriptedState::default()
                    })),
                    connections,
                    attempts,
                }),
                received,
            )
        }

        fn set_read_error(&self, error: Option<HubError>) {
            self.state.lock().unwrap().read_error = error;
        }

        fn reconnect(&self) {
            self.connections.send_modify(|generation| *generation += 1);
        }
    }

    struct IdleWatch;

    #[async_trait::async_trait]
    impl HubWatch for IdleWatch {
        async fn next(&mut self) -> Option<Result<HubEvent, HubError>> {
            std::future::pending().await
        }
    }

    #[async_trait::async_trait]
    impl Hub for ScriptedHub {
        fn box_id(&self) -> &str {
            "11111111111111111111111111111111"
        }

        fn connection_changes(&self) -> watch::Receiver<u64> {
            self.connections.subscribe()
        }

        async fn watch_bucket(&self, bucket: &str) -> Result<Box<dyn HubWatch>, HubError> {
            assert_eq!(bucket, SYNC_BUCKET);
            let (attempt, error) = {
                let mut state = self.state.lock().unwrap();
                state.watches += 1;
                (state.watches, state.watch_error)
            };
            self.attempts.send(Attempt::Watch(attempt)).unwrap();
            if let Some(error) = error {
                return Err(error);
            }
            Ok(Box::new(IdleWatch))
        }

        async fn entry(&self, bucket: &str, key: &str) -> Result<Option<HubEntry>, HubError> {
            assert_eq!(bucket, SYNC_BUCKET);
            // These counters exercise the sync round, not the independent features publisher.
            if key == features_key(self.box_id()) {
                return Ok(None);
            }
            let (attempt, error) = {
                let mut state = self.state.lock().unwrap();
                state.reads += 1;
                (state.reads, state.read_error)
            };
            self.attempts.send(Attempt::Read(attempt)).unwrap();
            error.map_or(Ok(None), Err)
        }

        async fn create(&self, _: &str, _: &str, _: Vec<u8>) -> Result<u64, HubError> {
            Ok(1)
        }

        async fn update(
            &self,
            _: &str,
            _: &str,
            _: Vec<u8>,
            _: u64,
        ) -> Result<u64, HubError> {
            Ok(1)
        }
    }

    struct Rig {
        worker: Worker,
        _bindings: watch::Sender<Option<HubBindings>>,
        _pairings: watch::Sender<Option<Arc<VaultSharingSnapshot>>>,
    }

    impl Rig {
        fn new(dir: &TestTempDir, hub: Arc<ScriptedHub>) -> Self {
            let (bindings, bound) = watch::channel(None);
            let (pairings, paired) = watch::channel(None);
            let transport: Arc<dyn Hub> = hub;
            Self {
                worker: Worker {
                    store: vault(dir, "permission-retry", &super::tests::signing_pem(41)),
                    hub: transport,
                    views: Views {
                        bindings: bound,
                        pairings: paired,
                    },
                    keys: Arc::default(),
                    progress: Progress::default(),
                    outgoing: Arc::default(),
                },
                _bindings: bindings,
                _pairings: pairings,
            }
        }

        async fn run(self) {
            self.worker.run().await;
        }
    }

    /// What `sync_writer` logs. A signal arrives for every line.
    #[derive(Clone)]
    pub(super) struct Capture(CapturedLogs);

    const MODULE: &str = "federation::sync_writer";

    impl Capture {
        pub(super) fn new() -> (Self, mpsc::UnboundedReceiver<()>) {
            let (signaled, signals) = mpsc::unbounded_channel();
            let logs = CapturedLogs::watched_by(move |line| {
                if line.module.ends_with(MODULE) {
                    let _ = signaled.send(());
                }
            });
            (Self(logs), signals)
        }

        pub(super) fn follow<F: std::future::Future>(
            &self,
            future: F,
        ) -> tracing::instrument::WithDispatch<F> {
            self.0.follow(future)
        }

        pub(super) fn on_this_thread(&self) -> tracing::subscriber::DefaultGuard {
            self.0.on_this_thread()
        }

        /// The level and the fields of each line.
        pub(super) fn lines(&self) -> Vec<(String, String)> {
            self.0
                .lines_of(MODULE)
                .iter()
                .map(|line| (line.level.to_string(), line.fields_text()))
                .collect()
        }

        pub(super) fn count(&self, level: &str) -> usize {
            self.lines()
                .iter()
                .filter(|(seen, _)| seen == level)
                .count()
        }
    }

    fn refused() -> HubError {
        HubError::PermissionDenied { subject: SUBJECT }
    }

    #[tokio::test(start_paused = true)]
    async fn permission_refusals_warn_once_and_double_to_ten_minutes() {
        let dir = TestTempDir::new("sync-permission-backoff");
        let (hub, mut attempts) = ScriptedHub::new(Some(refused()), None);
        let rig = Rig::new(&dir, hub);
        let (capture, mut signals) = Capture::new();
        let task = tokio::spawn(capture.follow(rig.run()));

        assert_eq!(attempts.recv().await, Some(Attempt::Watch(1)));
        signals.recv().await.unwrap();
        assert_eq!(capture.count("WARN"), 1);
        let warning = capture.lines()[0].1.clone();
        assert!(warning.contains(SUBJECT));
        assert!(warning.contains("retry_seconds=30"));

        for (attempt, seconds) in (2..).zip([30, 60, 120, 240, 480, 600, 600]) {
            tokio::time::advance(Duration::from_secs(seconds - 1)).await;
            assert!(attempts.try_recv().is_err(), "retry ran before {seconds}s");
            assert!(signals.try_recv().is_err(), "repeated refusal logged");
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(attempts.recv().await, Some(Attempt::Watch(attempt)));
        }
        assert_eq!(capture.count("WARN"), 1);
        assert_eq!(capture.count("INFO"), 0);
        assert_eq!(capture.count("ERROR"), 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn restored_reads_log_once_and_reset_the_permission_delay() {
        let dir = TestTempDir::new("sync-permission-restored");
        let (hub, mut attempts) = ScriptedHub::new(None, Some(refused()));
        let rig = Rig::new(&dir, Arc::clone(&hub));
        let (capture, mut signals) = Capture::new();
        let task = tokio::spawn(capture.follow(rig.run()));

        assert_eq!(attempts.recv().await, Some(Attempt::Watch(1)));
        assert_eq!(attempts.recv().await, Some(Attempt::Read(1)));
        signals.recv().await.unwrap();
        assert_eq!(capture.count("WARN"), 1);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(attempts.recv().await, Some(Attempt::Read(2)));
        assert!(signals.try_recv().is_err());

        hub.set_read_error(None);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(attempts.recv().await, Some(Attempt::Read(3)));
        signals.recv().await.unwrap();
        assert_eq!(capture.count("INFO"), 1);
        assert!(capture.lines()[1]
            .1
            .contains("hub synced-items bucket access restored"));

        // A later outage is a new episode: its first warning names 30 seconds,
        // not the 120-second delay that preceded the successful read.
        hub.set_read_error(Some(refused()));
        hub.reconnect();
        assert_eq!(attempts.recv().await, Some(Attempt::Watch(2)));
        assert_eq!(attempts.recv().await, Some(Attempt::Read(4)));
        signals.recv().await.unwrap();
        assert_eq!(capture.count("WARN"), 2);
        assert!(capture.lines()[2]
            .1
            .contains("retry_seconds=30"));
        assert_eq!(capture.count("INFO"), 1);
        assert_eq!(capture.count("ERROR"), 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_watch_keeps_the_existing_backoff_and_stays_unlogged() {
        let dir = TestTempDir::new("sync-unavailable-backoff");
        let (hub, mut attempts) = ScriptedHub::new(Some(HubError::Unavailable), None);
        let rig = Rig::new(&dir, hub);
        let (capture, mut signals) = Capture::new();
        let task = tokio::spawn(capture.follow(rig.run()));

        assert_eq!(attempts.recv().await, Some(Attempt::Watch(1)));
        for (attempt, seconds) in (2..).zip([1, 2, 4]) {
            tokio::time::advance(Duration::from_secs(seconds - 1)).await;
            assert!(attempts.try_recv().is_err());
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(attempts.recv().await, Some(Attempt::Watch(attempt)));
        }
        assert!(signals.try_recv().is_err());
        assert_eq!(capture.count("WARN"), 0);
        assert_eq!(capture.count("INFO"), 0);
        assert_eq!(capture.count("ERROR"), 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
}

#[cfg(test)]
mod round_pace_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use credentials_core::{sync_seal::SecretsMode, test_support::TestTempDir};
    use tokio::{sync::mpsc, time::Instant};

    use super::{
        permission_retry_tests::Capture,
        tests::{binding, fleet_public, roster, signing_pem, vault, A, B},
        *,
    };
    use crate::federation::hub::{
        stand_in::{StandIn, StandInClient},
        HubWatch,
    };

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    /// The delays after the free repeats: 250 ms doubling each time, capped at 30 s.
    const PACED_MS: [u64; 10] = [
        250, 500, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000,
    ];

    fn ask_again(pace: &mut RoundPace, reason: RunAgain) -> Option<Duration> {
        let now = Instant::now();
        pace.again(now, reason).map(|next| next - now)
    }

    /// Capture the pacing log lines on this thread.
    fn capture() -> (Capture, tracing::subscriber::DefaultGuard) {
        let (capture, _) = Capture::new();
        let guard = capture.on_this_thread();
        (capture, guard)
    }

    #[tokio::test(start_paused = true)]
    async fn round_pace_allows_three_free_repeats_then_doubles_to_thirty_seconds() {
        let _logs = capture();
        let mut pace = RoundPace::default();
        for _ in 0..RoundPace::FREE_REPEATS {
            assert_eq!(ask_again(&mut pace, RunAgain::ViewsMoved), None);
            assert_eq!(pace.gate(Instant::now()), None);
        }
        for expected in PACED_MS {
            assert_eq!(
                ask_again(&mut pace, RunAgain::ViewsMoved),
                Some(ms(expected))
            );
            tokio::time::advance(ms(expected)).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn round_pace_gate_holds_rounds_until_the_paced_time() {
        let _logs = capture();
        let mut pace = RoundPace::default();
        for _ in 0..RoundPace::FREE_REPEATS {
            ask_again(&mut pace, RunAgain::ViewsMoved);
        }
        let next = pace
            .again(Instant::now(), RunAgain::ViewsMoved)
            .expect("the fourth repeat is paced");
        assert_eq!(pace.gate(Instant::now()), Some(next));
        tokio::time::advance(ms(249)).await;
        assert_eq!(pace.gate(Instant::now()), Some(next));
        tokio::time::advance(ms(1)).await;
        assert_eq!(pace.gate(Instant::now()), None);
    }

    #[tokio::test(start_paused = true)]
    async fn round_pace_settled_resets_to_free_repeats_and_the_first_delay() {
        let _logs = capture();
        let mut pace = RoundPace::default();
        for _ in 0..RoundPace::FREE_REPEATS + 3 {
            ask_again(&mut pace, RunAgain::ViewsMoved);
        }
        assert!(pace.gate(Instant::now()).is_some());
        pace.settled();
        assert_eq!(pace.gate(Instant::now()), None);
        for _ in 0..RoundPace::FREE_REPEATS {
            assert_eq!(ask_again(&mut pace, RunAgain::ViewsMoved), None);
        }
        assert_eq!(ask_again(&mut pace, RunAgain::ViewsMoved), Some(ms(250)));
    }

    #[tokio::test(start_paused = true)]
    async fn round_pace_names_the_starting_reason_and_sums_reasons_at_most_once_a_minute() {
        let (capture, _default) = capture();
        let lines = || capture.lines();
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let mut pace = RoundPace::default();
        for _ in 0..RoundPace::FREE_REPEATS {
            pace.again(start, RunAgain::ViewsMoved);
        }
        assert!(lines().is_empty());
        pace.again(start, RunAgain::RestoreStoreRetry);
        assert_eq!(capture.count("WARN"), 1);
        assert!(lines()[0].1.contains("reason=restore_store_retry;"));

        // Reasons are counted from the warning on, and summed no sooner than a
        // minute after the previous line.
        pace.again(at(10), RunAgain::ReceiveIncomingMoved);
        pace.again(at(30), RunAgain::RestoreStoreRetry);
        pace.again(at(59), RunAgain::RestoreStoreRetry);
        assert_eq!(capture.count("INFO"), 0);
        pace.again(at(60), RunAgain::RestoreStoreRetry);
        assert_eq!(capture.count("INFO"), 1);
        assert!(lines()[1]
            .1
            .contains("reasons=restore_store_retry=3 receive_incoming_moved=1;"));
        pace.again(at(90), RunAgain::ViewsMoved);
        pace.again(at(119), RunAgain::ViewsMoved);
        assert_eq!(capture.count("INFO"), 1);
        pace.again(at(120), RunAgain::StreamTrusted);
        assert_eq!(capture.count("INFO"), 2);
        assert!(lines()[2]
            .1
            .contains("reasons=views_moved=2 stream_trusted=1;"));

        pace.settled();
        assert_eq!(capture.count("INFO"), 3);
        assert!(lines()[3].1.contains("vault sync rounds settled"));
        assert_eq!(capture.count("WARN"), 1);
        for line in lines() {
            assert!(!line.1.contains(A) && !line.1.contains(B), "{line:?}");
        }
    }

    /// This vault's client on the StandIn hub. Reads of peer B's key entry alternate
    /// between two sync keys that B's fleet key signed, without writing anything to the
    /// hub, so no watch event reports a change: the churn is visible only to this
    /// vault's own reads, and each round finds B's key moved when the restore check
    /// reads it again. Every repeat is therefore one the rounds drive themselves. Each
    /// round reads B's entry addressed to this vault once; that read reports the paused
    /// clock's time.
    struct ChurningPeerKey {
        client: StandInClient,
        keys: [Vec<u8>; 2],
        reads: AtomicUsize,
        rounds: mpsc::UnboundedSender<Instant>,
    }

    #[async_trait::async_trait]
    impl Hub for ChurningPeerKey {
        fn box_id(&self) -> &str {
            self.client.box_id()
        }

        fn connection_changes(&self) -> watch::Receiver<u64> {
            self.client.connection_changes()
        }

        async fn watch_bucket(&self, bucket: &str) -> Result<Box<dyn HubWatch>, HubError> {
            self.client.watch_bucket(bucket).await
        }

        async fn entry(&self, bucket: &str, key: &str) -> Result<Option<HubEntry>, HubError> {
            let mut entry = self.client.entry(bucket, key).await;
            if key == format!("{B}.key") {
                let reads = self.reads.fetch_add(1, Ordering::Relaxed);
                if let Ok(Some(entry)) = &mut entry {
                    entry.value.clone_from(&self.keys[reads % 2]);
                }
            } else if key == format!("{B}.{A}") {
                let _ = self.rounds.send(Instant::now());
            }
            entry
        }

        async fn create(&self, bucket: &str, key: &str, value: Vec<u8>) -> Result<u64, HubError> {
            self.client.create(bucket, key, value).await
        }

        async fn update(
            &self,
            bucket: &str,
            key: &str,
            value: Vec<u8>,
            revision: u64,
        ) -> Result<u64, HubError> {
            self.client.update(bucket, key, value, revision).await
        }
    }

    /// A sync worker for vault A whose rounds never settle because B's key keeps
    /// moving between reads (see [`ChurningPeerKey`]).
    struct Churning {
        _dir: TestTempDir,
        stand_in: StandIn,
        /// B's first signed key entry, as stored on the hub.
        b_key: Vec<u8>,
        bindings: watch::Sender<Option<HubBindings>>,
        _pairings: watch::Sender<Option<Arc<VaultSharingSnapshot>>>,
        started: mpsc::UnboundedReceiver<Instant>,
        capture: Capture,
        task: tokio::task::JoinHandle<()>,
        released: std::sync::Weak<EncryptedStore>,
    }

    impl Churning {
        async fn start(name: &str) -> Self {
            let dir = TestTempDir::new(name);
            let b_pem = signing_pem(32);
            let keys = [
                vault(&dir, "b1", &b_pem).ensure_sync_key().unwrap(),
                vault(&dir, "b2", &b_pem).ensure_sync_key().unwrap(),
            ]
            .map(|public| sign_key(B, &public, SecretsMode::Forwarded, &b_pem).unwrap());
            let stand_in = StandIn::new();
            put(&stand_in.client(B), &format!("{B}.key"), &keys[0])
                .await
                .unwrap();
            let b_key = keys[0].clone();
            let listed = roster(true, "pair");
            let (bindings, bound) =
                watch::channel(Some(binding(&listed, "pair", &fleet_public(&b_pem))));
            let (pairings, paired) = watch::channel(Some(listed));
            let (rounds, started) = mpsc::unbounded_channel();
            let store = vault(&dir, "a", &signing_pem(31));
            let released = Arc::downgrade(&store);
            let worker = Worker {
                store,
                hub: Arc::new(ChurningPeerKey {
                    client: stand_in.client(A),
                    keys,
                    reads: AtomicUsize::new(0),
                    rounds,
                }),
                views: Views {
                    bindings: bound,
                    pairings: paired,
                },
                keys: Arc::default(),
                progress: Progress::default(),
                outgoing: Arc::default(),
            };
            let (capture, _signals) = Capture::new();
            let task = tokio::spawn(capture.follow(worker.run()));
            Self {
                _dir: dir,
                stand_in,
                b_key,
                bindings,
                _pairings: pairings,
                started,
                capture,
                task,
                released,
            }
        }

        /// When the next round started.
        async fn next_round(&mut self) -> Instant {
            self.started.recv().await.unwrap()
        }

        async fn stop(self) {
            self.task.abort();
            assert!(self.task.await.unwrap_err().is_cancelled());
            // Rounds run back to back here, so a store call can still be running on a
            // blocking thread when the task is cancelled. Wait for it to let go of the
            // store: on Windows an open store file keeps the test directory from being
            // removed, and the next run of this test then finds it in place.
            for _ in 0..1_000 {
                if self.released.strong_count() == 0 {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("the worker's store was still held ten seconds after the task was cancelled");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_key_that_keeps_moving_paces_rounds_instead_of_repeating_them() {
        let mut rig = Churning::start("sync-round-pace").await;
        let mut times = vec![rig.next_round().await];
        let free = RoundPace::FREE_REPEATS as usize;
        for _ in 0..free + PACED_MS.len() - 1 {
            times.push(rig.next_round().await);
        }
        let gaps: Vec<_> = times.windows(2).map(|pair| pair[1] - pair[0]).collect();
        let mut expected = vec![Duration::ZERO; free];
        expected.extend(PACED_MS[..PACED_MS.len() - 1].iter().map(|&millis| ms(millis)));
        assert_eq!(gaps, expected, "rounds between starts");

        let lines = rig.capture.lines();
        let warnings: Vec<_> = lines.iter().filter(|(level, _)| level == "WARN").collect();
        assert_eq!(warnings.len(), 1, "{lines:?}");
        assert!(
            warnings[0].1.contains("reason=restore_peer_key_moved;"),
            "{lines:?}"
        );
        // The first summary follows the warning by at least a minute; by then every
        // paced round has asked again for the same reason.
        assert!(
            lines.iter().any(|(level, fields)| level == "INFO"
                && fields.contains("reasons=restore_peer_key_moved=8;")),
            "{lines:?}"
        );
        rig.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_write_or_view_change_starts_a_round_at_once_while_paced() {
        let mut rig = Churning::start("sync-round-pace-outside").await;
        let free = RoundPace::FREE_REPEATS as usize;
        // Run until the last round asked again and was paced 16 s out.
        let sixteen = PACED_MS.iter().position(|&millis| millis == 16_000).unwrap();
        let mut last = rig.next_round().await;
        for _ in 0..free + sixteen {
            last = rig.next_round().await;
        }

        // Half way through that wait, peer B rewrites its key entry. The round that
        // reads it starts at once instead of waiting out the pace.
        tokio::time::sleep(Duration::from_secs(8)).await;
        rig.stand_in
            .tamper(SYNC_BUCKET, &format!("{B}.key"), &rig.b_key)
            .unwrap();
        let peer_round = rig.next_round().await;
        assert_eq!(peer_round - last, Duration::from_secs(8), "peer write");

        // That round asked again on its own; the repeat is still paced, at the next
        // step rather than from the start.
        let repeat = rig.next_round().await;
        assert_eq!(repeat - peer_round, ms(PACED_MS[sixteen + 1]), "repeat");

        // A binding view change during the next paced wait also starts a round at once.
        tokio::time::sleep(Duration::from_secs(5)).await;
        rig.bindings.send_modify(|_| {});
        let view_round = rig.next_round().await;
        assert_eq!(view_round - repeat, Duration::from_secs(5), "view change");
        let repeat = rig.next_round().await;
        assert_eq!(repeat - view_round, ms(30_000), "repeat after view change");
        rig.stop().await;
    }
}
