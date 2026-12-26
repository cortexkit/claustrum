//! One decision and publication task per login-list recipient.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use credentials_core::{
    federation::{MemberGrant, RemoteWatchRow},
    hub_counters::HubGeneration,
    kem::MAX_HUB_LOGINS_PLAINTEXT,
    signing::key_id_for_public,
    store::{
        EncryptedStore, HomeWatchCache, HubLoginKind, HubLoginRecipient, HubLoginTarget, PastHomes,
        StoreOpError,
    },
};
use serde_json::json;
use tokio::{
    sync::{broadcast, watch},
    task::JoinSet,
    time::{sleep, sleep_until, Instant},
};

use super::{
    hub::{Backoff, Hub, HubEntry, HubError, HubEvent, HubOperation, SHARED_LOGINS},
    hub_binding::{HubBindings, HubMember},
    hub_logins::{self, LoginAad, LoginEnvelope, WirePastHome},
    ingress::{
        current_remote_read_grants, remote_watch_lists_equal, remote_watch_logins_wire,
        RemoteWatchProjection,
    },
    transfer::{own_key, OwnKey},
};

type Bindings = watch::Receiver<Option<HubBindings>>;
const STORE_COALESCE: Duration = Duration::from_millis(150);

#[derive(Clone)]
enum Repair {
    All,
    Entry(Arc<HubEntry>),
}

pub(crate) async fn run(store: Arc<EncryptedStore>, hub: Arc<dyn Hub>, bindings: Bindings) {
    run_inner(
        store,
        hub,
        bindings,
        #[cfg(test)]
        TestHooks::default(),
    )
    .await;
}

async fn run_inner(
    store: Arc<EncryptedStore>,
    hub: Arc<dyn Hub>,
    bindings: Bindings,
    #[cfg(test)] hooks: TestHooks,
) {
    let (repairs, _) = broadcast::channel(64);
    tokio::select! {
        _ = supervise(store, &hub, bindings, &repairs, #[cfg(test)] hooks) => {},
        _ = watch_keys(hub.as_ref(), &repairs) => {},
    }
}

async fn supervise(
    store: Arc<EncryptedStore>,
    hub: &Arc<dyn Hub>,
    mut bindings: Bindings,
    repairs: &broadcast::Sender<Repair>,
    #[cfg(test)] hooks: TestHooks,
) {
    let mut backoff = Backoff::default();
    let mut stored = loop {
        let store = Arc::clone(&store);
        match tokio::task::spawn_blocking(move || store.hub_login_target_members()).await {
            Ok(Ok(members)) => break members,
            _ => sleep(backoff.next_delay()).await,
        }
    };
    let mut started = BTreeSet::new();
    let mut members = std::collections::HashMap::new();
    let mut tasks = JoinSet::new();
    let projection = Arc::new(Mutex::new(SharedProjection::new(&store)));
    loop {
        if let Some(current) = bindings.borrow_and_update().as_ref() {
            stored.extend(current.bindings().map(|binding| binding.member_id.clone()));
        }
        for member_id in stored.drain(..) {
            if started.insert(member_id.clone()) {
                let task = tasks.spawn(
                    MemberTask {
                        member_id: member_id.clone(),
                        hub: Arc::clone(hub),
                        writes: store.subscribe_writes(),
                        store: Arc::clone(&store),
                        bindings: bindings.clone(),
                        projection: Arc::clone(&projection),
                        repairs: repairs.subscribe(),
                        #[cfg(test)]
                        hooks: hooks.clone(),
                    }
                    .run(),
                );
                members.insert(task.id(), member_id);
            }
        }
        tokio::select! {
            change = bindings.changed() => if change.is_err() { return; },
            // A recipient is never left without a writer: one that ends for any
            // reason is logged and started again.
            ended = tasks.join_next_with_id(), if !tasks.is_empty() => {
                let id = match &ended {
                    Some(Ok((id, ()))) => *id,
                    Some(Err(error)) => error.id(),
                    None => continue,
                };
                if let Some(member) = members.remove(&id) {
                    tracing::error!(target: "federation", %member, "hub login writer for a recipient stopped; restarting it");
                    started.remove(&member);
                    stored.push(member);
                }
            }
        }
    }
}

async fn watch_keys(hub: &dyn Hub, repairs: &broadcast::Sender<Repair>) {
    let mut backoff = Backoff::default();
    let mut connections = hub.connection_changes();
    let prefix = format!("{}.", hub.box_id());
    loop {
        let opened = tokio::select! {
            biased;
            change = connections.changed() => if change.is_ok() { continue } else { return },
            opened = hub.watch_bucket(SHARED_LOGINS) => opened,
        };
        if let Ok(mut watch) = opened {
            let _ = repairs.send(Repair::All);
            loop {
                let event = tokio::select! {
                    biased;
                    change = connections.changed() => if change.is_ok() { break } else { return },
                    event = watch.next() => event,
                };
                let Some(Ok(event)) = event else { break };
                backoff.reset();
                let repair = match event {
                    HubEvent::BucketReset { bucket } if bucket == SHARED_LOGINS => Repair::All,
                    HubEvent::Entry(entry) if entry.key.starts_with(&prefix) => {
                        Repair::Entry(Arc::new(entry))
                    }
                    _ => continue,
                };
                let _ = repairs.send(repair);
            }
        }
        tokio::select! {
            change = connections.changed() => if change.is_err() { return; },
            _ = sleep(backoff.next_delay()) => {},
        }
    }
}

struct MemberTask {
    member_id: String,
    hub: Arc<dyn Hub>,
    store: Arc<EncryptedStore>,
    writes: watch::Receiver<()>,
    bindings: Bindings,
    projection: Arc<Mutex<SharedProjection>>,
    repairs: broadcast::Receiver<Repair>,
    #[cfg(test)]
    hooks: TestHooks,
}

#[cfg(test)]
#[derive(Clone, Default)]
struct TestHooks {
    project: Option<super::ingress::IssueAuditGate>,
    decided: Option<Arc<tokio::sync::Notify>>,
    failed: Option<Arc<tokio::sync::Notify>>,
    /// Makes the next member task end at once, as an unexpected exit would.
    exit_once: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Counts refusal warnings this writer logs.
    refusals: Option<Arc<std::sync::atomic::AtomicUsize>>,
    dormant: Option<Arc<tokio::sync::Notify>>,
    store_wakes: Option<Arc<std::sync::atomic::AtomicU64>>,
}

struct Recipient {
    box_id: String,
    pairing_id: String,
    key: [u8; 32],
}

struct SharedProjection {
    writes: watch::Receiver<()>,
    candidates: HomeWatchCache,
    grants: Option<Vec<MemberGrant>>,
    projection: Option<RemoteWatchProjection>,
    past_homes: Option<BTreeMap<String, PastHomes>>,
    #[cfg(test)]
    scans: usize,
}

impl SharedProjection {
    fn new(store: &EncryptedStore) -> Self {
        Self {
            writes: store.subscribe_writes(),
            candidates: HomeWatchCache::default(),
            grants: None,
            projection: None,
            past_homes: None,
            #[cfg(test)]
            scans: 0,
        }
    }

    fn inventory(
        &mut self,
        store: &EncryptedStore,
        member: &str,
        pairing: &str,
        bindings: &HubBindings,
    ) -> Result<Inventory, StoreOpError> {
        if self.writes.has_changed().unwrap_or(true) {
            self.writes.borrow_and_update();
            self.grants = None;
            self.projection = None;
            self.past_homes = None;
        }
        if self.grants.is_none() {
            self.grants = Some(store.list_member_grants()?);
        }
        let grants = current_remote_read_grants(
            self.grants.as_deref().expect("grants loaded"),
            member,
            pairing,
        );
        if grants.is_empty() {
            return Ok(Inventory::Ended);
        }
        if self.projection.is_none() {
            #[cfg(test)]
            {
                self.scans += 1;
            }
            self.projection = Some(RemoteWatchProjection::new(
                store.home_watch_candidates_cached(&mut self.candidates)?,
            ));
        }
        if self.past_homes.is_none() {
            self.past_homes = Some(store.past_homes_of_logins()?);
        }
        let rows = self
            .projection
            .as_mut()
            .expect("projection loaded")
            .for_grants(store, &grants)?;
        let past_homes = self.past_homes.as_ref().expect("earlier homes loaded");
        let moved = rows
            .iter()
            .filter_map(|row| {
                let past = past_homes.get(&row.credential_id)?;
                let homes: Vec<_> = past
                    .homes
                    .iter()
                    .filter_map(|home| match bindings.member(&home.member) {
                        HubMember::Bound(binding) => Some(WirePastHome {
                            from_box: binding.box_id.clone(),
                            move_id: home.move_id.clone(),
                            sign_in_id: past.sign_in_id.clone(),
                        }),
                        // No list of ours reaches a computer without a binding.
                        HubMember::Unmapped | HubMember::Absent => None,
                    })
                    .collect();
                (!homes.is_empty()).then(|| (row.credential_id.clone(), homes))
            })
            .collect();
        Ok(Inventory::Eligible(rows, moved))
    }
}

type MovedLogins = BTreeMap<String, Vec<WirePastHome>>;

enum Inventory {
    /// The logins this recipient may read, and the earlier homes of those that moved.
    Eligible(Vec<RemoteWatchRow>, MovedLogins),
    Ended,
}

impl Inventory {
    fn kind(&self) -> HubLoginKind {
        match self {
            Self::Eligible(..) => HubLoginKind::Snapshot,
            Self::Ended => HubLoginKind::Ended,
        }
    }
}

enum Decision {
    Unknown,
    Discard(HubLoginTarget),
    Known {
        target: Option<HubLoginTarget>,
        recipient: Recipient,
        sender: OwnKey,
        inventory: Inventory,
    },
}

fn decide(
    store: &EncryptedStore,
    member: &str,
    bindings: &HubBindings,
    projection: &Mutex<SharedProjection>,
) -> Result<Decision, StoreOpError> {
    let Ok(sender) = own_key(store)? else {
        return Ok(Decision::Unknown);
    };
    let target = store.hub_login_target(member)?;
    let binding = bindings.member(member);
    if let Some(row) = target.as_ref().filter(|row| row.sealed_bytes.is_some()) {
        let reassigned = bindings
            .by_box(&row.box_id)
            .is_some_and(|owner| owner.member_id != member);
        let moved = matches!(binding, HubMember::Bound(current) if current.box_id != row.box_id);
        if reassigned || moved {
            return Ok(Decision::Discard(row.clone()));
        }
    }
    let (recipient, inventory) = match binding {
        HubMember::Unmapped => return Ok(Decision::Unknown),
        HubMember::Absent => {
            // Discarding sealed bytes preserves the generation, not box ownership.
            // Without a current binding the former owner cannot reclaim the box.
            let Some(row) = target.as_ref().filter(|row| row.sealed_bytes.is_some()) else {
                return Ok(Decision::Unknown);
            };
            if bindings.box_is_ambiguous(&row.box_id)
                || store.hub_login_target_box_claimed_by_other(member, &row.box_id)?
            {
                return Ok(Decision::Unknown);
            }
            (
                Recipient {
                    box_id: row.box_id.clone(),
                    pairing_id: row.pairing_id.clone(),
                    key: row.transfer_public_key,
                },
                Inventory::Ended,
            )
        }
        HubMember::Bound(binding) => {
            let Some(key) = binding.vault_transfer_x25519 else {
                return Ok(Decision::Unknown);
            };
            let inventory = if store.federation_member_mapping()? && store.login_sharing()? {
                projection
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .inventory(store, member, &binding.pairing_id, bindings)?
            } else {
                Inventory::Ended
            };
            (
                Recipient {
                    box_id: binding.box_id.clone(),
                    pairing_id: binding.pairing_id.clone(),
                    key,
                },
                inventory,
            )
        }
    };
    Ok(Decision::Known {
        target,
        recipient,
        sender,
        inventory,
    })
}

struct MemberState {
    starting: bool,
    absent: bool,
    last_kind: Option<HubLoginKind>,
    last_rows: Vec<RemoteWatchRow>,
    last_moved: MovedLogins,
    resumed: bool,
    /// The refusal last logged for this recipient. A refusal repeats on every
    /// store write until its cause changes, so it is logged once per change.
    refused: Option<&'static str>,
    #[cfg(test)]
    refusals: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

impl Default for MemberState {
    fn default() -> Self {
        Self {
            starting: true,
            absent: false,
            last_kind: None,
            last_rows: Vec::new(),
            last_moved: MovedLogins::new(),
            resumed: true,
            refused: None,
            #[cfg(test)]
            refusals: None,
        }
    }
}

impl MemberState {
    fn refuse(&mut self, reason: &'static str, member: &str, at_max: bool) {
        if self.refused != Some(reason) {
            tracing::warn!(target: "federation", member, at_max, "{reason}");
            #[cfg(test)]
            if let Some(count) = &self.refusals {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        self.refused = Some(reason);
    }

    fn commit(
        &mut self,
        store: &EncryptedStore,
        member: &str,
        home_box: &str,
        decision: Decision,
        floor: Option<HubGeneration>,
    ) -> Result<Option<HubLoginTarget>, StoreOpError> {
        let (target, recipient, sender, inventory) = match decision {
            Decision::Unknown => {
                self.resumed = true;
                return Ok(None);
            }
            Decision::Discard(row) => {
                store.discard_hub_login_target_bytes(member, row.generation)?;
                self.resumed = true;
                return Ok(None);
            }
            Decision::Known {
                target,
                recipient,
                sender,
                inventory,
            } => (target, recipient, sender, inventory),
        };
        let kind = inventory.kind();
        // The hub holds a value this home published at or above the local row's
        // generation (a restored backup): only a new, higher generation can replace it.
        let behind =
            floor.is_some_and(|floor| target.as_ref().is_none_or(|row| row.generation <= floor));
        let seal = behind
            || target.as_ref().is_none_or(|row| {
                row.kind != kind
                    || row.box_id != recipient.box_id
                    || row.pairing_id != recipient.pairing_id
                    || row.transfer_public_key != recipient.key
                    || !matches_sender(row, &sender, home_box)
            })
            || match &inventory {
                Inventory::Eligible(rows, moved) => {
                    self.starting
                        || self.last_moved != *moved
                        || target.as_ref().is_some_and(|row| row.stale)
                        || !remote_watch_lists_equal(&self.last_rows, rows)
                }
                Inventory::Ended => self.last_kind == Some(HubLoginKind::Snapshot),
            };
        let mut current = target;
        if seal {
            let plaintext = match &inventory {
                Inventory::Eligible(rows, moved) => serde_json::to_vec(&json!({
                    "kind": "snapshot", "logins": logins_wire(rows, moved)
                }))
                .map_err(|_| StoreOpError::Encode("hub login plaintext".into()))?,
                Inventory::Ended => br#"{"kind":"ended"}"#.to_vec(),
            };
            let at_max = current
                .as_ref()
                .is_some_and(|row| row.generation.checked_next().is_none());
            // The hub refuses values over 256 KiB. At the plaintext cap, the
            // base64 ciphertext and tag still leave room in that limit for the
            // encapsulated key and the escaped `LoginAad` (the authenticated but
            // unencrypted header that names sender, recipient and generation).
            if plaintext.len() > MAX_HUB_LOGINS_PLAINTEXT || at_max {
                if let Some(row) = current.as_ref().filter(|row| !row.stale) {
                    store.mark_hub_login_target_stale(member, row.generation)?;
                }
                self.refuse(
                    "hub login value exceeds size or generation limit",
                    member,
                    at_max,
                );
                current = None;
            } else {
                let recipient_id = key_id_for_public(&recipient.key);
                let mut bytes = Vec::new();
                let generation = store.commit_hub_login_target_above(
                    &HubLoginRecipient {
                        member_id: member,
                        box_id: &recipient.box_id,
                        transfer_public_key: &recipient.key,
                        pairing_id: &recipient.pairing_id,
                    },
                    kind,
                    floor,
                    |generation| {
                        bytes = hub_logins::seal(
                            &LoginAad {
                                home: sender.self_id,
                                member: member.into(),
                                home_box: home_box.into(),
                                member_box: recipient.box_id.clone(),
                                generation,
                                sender_key_id: sender.key_id,
                                recipient_key_id: recipient_id,
                            },
                            sender.pem.expose(),
                            &recipient.key,
                            &plaintext,
                        )?;
                        Ok(bytes.clone())
                    },
                );
                let generation = match generation {
                    Ok(generation) => generation,
                    Err(StoreOpError::Encode(_)) => {
                        // Invalid announced key or unusable local encoding: never repair
                        // an older value while the requested one cannot be sealed.
                        if let Some(row) = current.as_ref().filter(|row| !row.stale) {
                            store.mark_hub_login_target_stale(member, row.generation)?;
                        }
                        self.refuse("cannot seal hub login value", member, false);
                        self.resumed = true;
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                };
                self.refused = None;
                current = Some(HubLoginTarget {
                    member_id: member.into(),
                    box_id: recipient.box_id,
                    transfer_public_key: recipient.key,
                    pairing_id: recipient.pairing_id,
                    generation,
                    kind,
                    sealed_bytes: Some(bytes),
                    stale: false,
                    delivered: false,
                });
                if let Inventory::Eligible(rows, moved) = inventory {
                    self.last_rows = rows;
                    self.last_moved = moved;
                }
            }
        }
        self.last_kind = Some(kind);
        self.starting = false;
        Ok(current.filter(|row| !row.stale && row.sealed_bytes.is_some()))
    }
}

/// The rows of a list. `moved` is left out of a login that never moved, so the list of a
/// person who doesn't use moves stays as it was.
fn logins_wire(rows: &[RemoteWatchRow], moved: &MovedLogins) -> Vec<serde_json::Value> {
    let mut wire = remote_watch_logins_wire(rows);
    for (row, wire) in rows.iter().zip(&mut wire) {
        if let Some(homes) = moved.get(&row.credential_id) {
            wire["moved"] = json!(homes);
        }
    }
    wire
}

/// The rows that `store` publishes for `member`, as they are before sealing.
#[cfg(test)]
pub(crate) fn published_rows(
    store: &EncryptedStore,
    member: &str,
    pairing: &str,
    bindings: &HubBindings,
) -> Vec<serde_json::Value> {
    match SharedProjection::new(store)
        .inventory(store, member, pairing, bindings)
        .unwrap()
    {
        Inventory::Eligible(rows, moved) => logins_wire(&rows, &moved),
        Inventory::Ended => Vec::new(),
    }
}

fn matches_sender(row: &HubLoginTarget, sender: &OwnKey, home_box: &str) -> bool {
    let aad = row
        .sealed_bytes
        .as_ref()
        .and_then(|bytes| serde_json::from_slice::<LoginEnvelope>(bytes).ok())
        .filter(|envelope| envelope.v == 1)
        .and_then(|envelope| serde_json::from_str::<LoginAad>(&envelope.aad).ok());
    aad.is_some_and(|aad| {
        aad.home == sender.self_id && aad.home_box == home_box && aad.sender_key_id == sender.key_id
    })
}

/// `Ok(Some(generation))` when the hub already holds a value from this home at a
/// higher generation, so writing the local row would move it backwards. A different
/// value at the same generation is a damaged copy and is repaired with the same bytes.
type HubAttempt = Pin<Box<dyn Future<Output = Result<Option<HubGeneration>, HubError>> + Send>>;

fn attempt(hub: Arc<dyn Hub>, row: Arc<HubLoginTarget>, at: Instant) -> HubAttempt {
    Box::pin(async move {
        sleep_until(at).await;
        let Some(bytes) = &row.sealed_bytes else {
            return Ok(None);
        };
        let key = format!("{}.{}", hub.box_id(), row.box_id);
        match hub.entry(SHARED_LOGINS, &key).await? {
            Some(entry) if entry.operation == HubOperation::Put && entry.value == *bytes => {
                Ok(None)
            }
            Some(entry)
                if published_generation(&entry, hub.box_id(), &row.box_id)
                    .is_some_and(|published| published > row.generation) =>
            {
                Ok(published_generation(&entry, hub.box_id(), &row.box_id))
            }
            Some(entry) => hub
                .update(SHARED_LOGINS, &key, bytes.clone(), entry.revision)
                .await
                .map(|_| None),
            None => hub
                .create(SHARED_LOGINS, &key, bytes.clone())
                .await
                .map(|_| None),
        }
    })
}

/// The generation in a hub value's readable header, when it names this home's box
/// and the recipient's box.
fn published_generation(
    entry: &HubEntry,
    home_box: &str,
    member_box: &str,
) -> Option<HubGeneration> {
    if entry.operation != HubOperation::Put {
        return None;
    }
    let envelope: LoginEnvelope = serde_json::from_slice(&entry.value).ok()?;
    let aad: LoginAad = serde_json::from_str(&envelope.aad).ok()?;
    (envelope.v == 1 && aad.home_box == home_box && aad.member_box == member_box)
        .then_some(aad.generation)
}

async fn repair_needed(
    repairs: &mut broadcast::Receiver<Repair>,
    hub: &dyn Hub,
    row: Option<&HubLoginTarget>,
) {
    loop {
        match repairs.recv().await {
            Ok(Repair::All) | Err(broadcast::error::RecvError::Lagged(_)) => return,
            Ok(Repair::Entry(entry)) => {
                if row.is_some_and(|row| {
                    entry.key.split_once('.') == Some((hub.box_id(), row.box_id.as_str()))
                        && (entry.operation != HubOperation::Put
                            || row.sealed_bytes.as_ref() != Some(&entry.value))
                }) {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
        }
    }
}

impl MemberTask {
    async fn evaluate(
        &mut self,
        mut state: MemberState,
        floor: Option<HubGeneration>,
    ) -> (
        MemberState,
        Option<Result<Option<HubLoginTarget>, StoreOpError>>,
    ) {
        self.writes.borrow_and_update();
        let bindings = self.bindings.borrow_and_update().clone();
        let versions = (self.writes.clone(), self.bindings.clone());
        let store = Arc::clone(&self.store);
        let projection = Arc::clone(&self.projection);
        let member = self.member_id.clone();
        let home_box = self.hub.box_id().to_owned();
        #[cfg(test)]
        let project_gate = self.hooks.project.clone();
        tokio::task::spawn_blocking(move || {
            let decision = bindings.as_ref().map_or(Ok(Decision::Unknown), |bindings| {
                decide(&store, &member, bindings, &projection)
            });
            #[cfg(test)]
            if let Some(gate) = project_gate {
                tokio::runtime::Handle::current().block_on(gate());
            }
            // Do not seal a projection that may predate a revoke or re-pair.
            if versions.0.has_changed().unwrap_or(true) || versions.1.has_changed().unwrap_or(true)
            {
                return (state, None);
            }
            state.absent = bindings
                .as_ref()
                .is_some_and(|bindings| matches!(bindings.member(&member), HubMember::Absent));
            let next = decision
                .and_then(|decision| state.commit(&store, &member, &home_box, decision, floor));
            (state, Some(next))
        })
        .await
        .unwrap_or_else(|_| {
            (
                MemberState::default(),
                Some(Err(StoreOpError::Encode(
                    "hub login projection task".into(),
                ))),
            )
        })
    }

    async fn run(mut self) {
        #[cfg(test)]
        if self
            .hooks
            .exit_once
            .as_ref()
            .is_some_and(|exit| exit.swap(false, std::sync::atomic::Ordering::SeqCst))
        {
            return;
        }
        let mut state = MemberState::default();
        #[cfg(test)]
        {
            state.refusals = self.hooks.refusals.clone();
        }
        let mut local_backoff = Backoff::default();
        let mut hub_backoff = Backoff::default();
        let mut decide_at = Some(Instant::now());
        let mut current: Option<Arc<HubLoginTarget>> = None;
        let mut publishing: Option<HubAttempt> = None;
        let mut repair_again = false;
        let mut dormant = false;
        // The highest generation found on the hub for this recipient that the local
        // row had not reached. Kept for the task's life; the store row passes it once
        // the next value is sealed.
        let mut floor: Option<HubGeneration> = None;
        loop {
            tokio::select! {
                biased;
                changed = self.bindings.changed() => {
                    if changed.is_err() { return; }
                    dormant = false;
                    decide_at.get_or_insert_with(Instant::now);
                }
                changed = self.writes.changed(), if !dormant => {
                    if changed.is_err() { return; }
                    #[cfg(test)]
                    if let Some(wakes) = &self.hooks.store_wakes { wakes.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
                    decide_at.get_or_insert_with(|| Instant::now() + STORE_COALESCE);
                }
                _ = async { sleep_until(decide_at.expect("a decision is queued")).await }, if decide_at.is_some() => {
                    let (new_state, next) = self.evaluate(state, floor).await;
                    state = new_state;
                    let Some(next) = next else {
                        decide_at = Some(Instant::now() + local_backoff.next_delay());
                        continue;
                    };
                    #[cfg(test)]
                    if let Some(decided) = &self.hooks.decided { decided.notify_one(); }
                    match next {
                        Ok(next) => {
                            decide_at = None;
                            local_backoff.reset();
                            dormant = state.absent && next.as_ref().is_some_and(|row| row.kind == HubLoginKind::Ended && row.delivered);
                            if next.as_ref() != current.as_deref() || (state.resumed && next.is_some()) {
                                current = next.map(Arc::new);
                                publishing = current.as_ref().map(|row| attempt(Arc::clone(&self.hub), Arc::clone(row), Instant::now()));
                                hub_backoff.reset();
                                repair_again = false;
                            }
                            if current.is_some() { state.resumed = false; }
                        }
                        Err(_) => {
                            #[cfg(test)]
                            if let Some(failed) = &self.hooks.failed { failed.notify_one(); }
                            // A failed decision blocks every send, including repairs of
                            // the previous row. Retry without needing another input.
                            current = None;
                            publishing = None;
                            state.resumed = true;
                            repair_again = false;
                            decide_at = Some(Instant::now() + local_backoff.next_delay());
                        }
                    }
                }
                _ = repair_needed(&mut self.repairs, self.hub.as_ref(), current.as_deref()) => {
                    if dormant {
                        // The old recipient's hub address may now belong to another member.
                        // Recheck the binding before writing the ended row there again.
                        state.resumed = true;
                        decide_at.get_or_insert_with(Instant::now);
                    } else if publishing.is_some() {
                        repair_again = true;
                    } else if let Some(row) = &current {
                        publishing = Some(attempt(Arc::clone(&self.hub), Arc::clone(row), Instant::now()));
                    }
                }
                result = async { publishing.as_mut().expect("an attempt is queued").await }, if publishing.is_some() && decide_at.is_none() => {
                    if let Ok(Some(published)) = result {
                        // Never overwrite a newer value: seal again above it.
                        tracing::warn!(target: "federation", member = %self.member_id, published = published.get(), "hub holds a newer login list from this home than the local store; sealing above it");
                        floor = floor.max(Some(published));
                        current = None;
                        publishing = None;
                        state.resumed = true;
                        decide_at = Some(Instant::now());
                        continue;
                    }
                    let row = Arc::clone(current.as_ref().expect("attempt has a committed target"));
                    let marked = if result.is_ok() && !row.delivered {
                        let store = Arc::clone(&self.store);
                        let row = Arc::clone(&row);
                        tokio::task::spawn_blocking(move || store.mark_hub_login_target_delivered(
                            &row.member_id, row.generation, row.sealed_bytes.as_deref().expect("attempt has bytes"),
                        )).await.ok().and_then(Result::ok)
                    } else {
                        None
                    };
                    let delivered = result.is_ok() && (row.delivered || marked.is_some());
                    if marked == Some(true) {
                        let updated = Arc::make_mut(current.as_mut().expect("attempt has a committed target"));
                        updated.delivered = true;
                        dormant = state.absent && updated.kind == HubLoginKind::Ended;
                        #[cfg(test)]
                        if dormant {
                            if let Some(signal) = &self.hooks.dormant { signal.notify_one(); }
                        }
                    }
                    publishing = if !delivered {
                        Some(attempt(Arc::clone(&self.hub), Arc::clone(&row), Instant::now() + hub_backoff.next_delay()))
                    } else if std::mem::take(&mut repair_again) {
                        hub_backoff.reset();
                        current.as_ref().map(|row| attempt(Arc::clone(&self.hub), Arc::clone(row), Instant::now()))
                    } else {
                        hub_backoff.reset();
                        None
                    };
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "hub_home_writer_tests.rs"]
mod tests;
