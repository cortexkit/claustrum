//! Execute one decision at a time and schedule the next look for each source.

use super::{
    binding,
    decision::{decide, Decision, Intent, Look, Machine, Reason, Shared, DAY_MS},
    http::{Failure, Session},
    machine, LocalMachine,
};
use crate::{federation::sharing::VaultSharingSnapshot, read_surface::ReadSurface};
use credentials_core::{
    http::ReqwestTransport,
    refresh_adapters::HttpTransport,
    store::{EncryptedStore, RelayEntry, RelayKnowledge, RelaySource, StoreOpError},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::{collections::BTreeSet, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::Instant,
};

pub(super) const LOOK_TIMEOUT: Duration = Duration::from_secs(60);
const MACHINE_TICK: Duration = Duration::from_secs(30);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);
/// A new key that Service Connections is refused with at once would otherwise be replaced
/// again and again.
const MADE_PER_HOUR_LIMIT: usize = 2;

#[cfg(test)]
#[path = "relay_own_worker_tests.rs"]
mod tests;

pub(super) struct OperatorLook {
    pub source: RelaySource,
    pub intent: Intent,
    pub reply: oneshot::Sender<Status>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Status {
    v: u32,
    source: RelaySource,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_id: Option<String>,
    shared: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<Reason>,
}

impl Status {
    fn own(source: RelaySource, shared: bool, id: &str) -> Self {
        Self {
            v: 1,
            source,
            state: "own",
            credential_id: Some(id.into()),
            shared,
            reason: None,
        }
    }

    fn off(source: RelaySource, shared: bool) -> Self {
        Self {
            v: 1,
            source,
            state: "off",
            credential_id: None,
            shared,
            reason: None,
        }
    }

    pub(super) fn stopped(source: RelaySource, shared: bool, reason: Reason) -> Self {
        Self {
            v: 1,
            source,
            state: if shared { "shared_only" } else { "none" },
            credential_id: None,
            shared,
            reason: Some(reason),
        }
    }
}

struct Outcome {
    status: Status,
    /// Look again in an hour instead of a day.
    unfinished: bool,
    made: bool,
    failure: Option<Failure>,
}

impl Outcome {
    fn done(status: Status, unfinished: bool) -> Self {
        Self {
            status,
            unfinished,
            made: false,
            failure: None,
        }
    }

    fn failed(source: RelaySource, shared: bool, failure: Failure) -> Self {
        Self {
            status: Status::stopped(source, shared, failure.reason()),
            unfinished: false,
            made: false,
            failure: Some(failure),
        }
    }
}

pub(super) fn slot(source: RelaySource) -> usize {
    match source {
        RelaySource::Github => 0,
        RelaySource::GithubApps => 1,
    }
}

pub(super) struct Worker {
    surface: Arc<ReadSurface>,
    http: Arc<dyn HttpTransport>,
    path: Option<PathBuf>,
    clock: Option<i64>,
}

struct Snapshot {
    own: Option<RelayEntry>,
    shared: Option<RelayEntry>,
    declared: bool,
    knowledge: RelayKnowledge,
    journal: Option<String>,
}

impl Snapshot {
    fn read(store: &EncryptedStore, source: RelaySource) -> Result<Self, StoreOpError> {
        let [own, shared] = store.relay_entries(source)?;
        Ok(Self {
            own,
            shared,
            declared: store.relay_declared(source)?,
            knowledge: store.relay_knowledge(source)?,
            journal: store.relay_journal(source)?,
        })
    }

    fn inputs<'a>(&'a self, local: &'a LocalMachine, intent: Intent, now_ms: i64) -> Look<'a> {
        let machine = match local {
            LocalMachine::SignedOut => Machine::SignedOut,
            LocalMachine::Unreadable => Machine::Unreadable,
            LocalMachine::SignedIn { key, .. } => Machine::SignedIn {
                account: &key.account,
                key_id: &key.key_id,
            },
        };
        Look {
            machine,
            own: self
                .own
                .as_ref()
                .map(|entry| (entry.version, entry.ids.as_ref())),
            shared: self.shared.as_ref().and_then(|entry| entry.ids.as_ref()),
            declared: self.declared,
            intent,
            status: None,
            machine_keys: None,
            journal: self.journal.as_deref(),
            off_since_ms: self.knowledge.off_since_ms,
            reported_version: self.knowledge.reported_version,
            now_ms,
        }
    }

    fn has_shared(&self, local: &LocalMachine) -> bool {
        binding(local).is_some_and(|(account, _)| {
            self.shared
                .as_ref()
                .and_then(|entry| entry.ids.as_ref())
                .is_some_and(|ids| ids.account == account)
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
enum MachineIdentity {
    SignedOut,
    Unreadable,
    SignedIn(String),
}

fn identity(machine: &LocalMachine) -> MachineIdentity {
    match machine {
        LocalMachine::SignedOut => MachineIdentity::SignedOut,
        LocalMachine::Unreadable => MachineIdentity::Unreadable,
        LocalMachine::SignedIn { identity, .. } => MachineIdentity::SignedIn(identity.clone()),
    }
}

impl Worker {
    pub(super) fn new(
        surface: Arc<ReadSurface>,
        http: Arc<dyn HttpTransport>,
        path: Option<PathBuf>,
        clock: Option<i64>,
    ) -> Self {
        Self {
            surface,
            http,
            path,
            clock,
        }
    }

    fn now(&self) -> i64 {
        self.clock.unwrap_or_else(crate::read_surface::now_ms)
    }

    async fn local(&self) -> LocalMachine {
        let surface = Arc::clone(&self.surface);
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || machine(surface.engine(), path.as_deref()))
            .await
            .unwrap_or(LocalMachine::Unreadable)
    }

    async fn store<T: Send + 'static>(
        &self,
        write: impl FnOnce(&EncryptedStore) -> Result<T, StoreOpError> + Send + 'static,
    ) -> Result<T, Failure> {
        let store = Arc::clone(self.surface.store());
        tokio::task::spawn_blocking(move || write(&store))
            .await
            .map_err(|_| Failure::Retry(None))?
            .map_err(|_| Failure::Retry(None))
    }

    async fn unchanged(
        &self,
        local: &LocalMachine,
        source: RelaySource,
        own: bool,
        entry: Option<RelayEntry>,
    ) -> Result<(), Failure> {
        if identity(local) != identity(&self.local().await) {
            return Err(Failure::Retry(None));
        }
        if !self
            .store(move |store| store.relay_entry_unchanged(source, own, entry.as_ref()))
            .await?
        {
            return Err(Failure::Retry(None));
        }
        Ok(())
    }

    async fn remove(
        &self,
        source: RelaySource,
        own: bool,
        entry: RelayEntry,
    ) -> Result<(), Failure> {
        self.store(move |store| store.relay_remove_entry(source, own, &entry))
            .await
    }

    async fn update_journal(
        &self,
        source: RelaySource,
        entry: Option<RelayEntry>,
        old: Option<String>,
        new: Option<String>,
        retired: Option<String>,
    ) -> Result<(), Failure> {
        self.store(move |store| {
            store.relay_set_journal(
                source,
                entry.as_ref(),
                old.as_deref(),
                new.as_deref(),
                retired.as_deref(),
            )
        })
        .await
    }

    async fn set_switch(
        &self,
        source: RelaySource,
        entry: Option<RelayEntry>,
        off: bool,
        owns_entry: bool,
    ) -> Result<(), Failure> {
        let now = self.now();
        self.store(move |store| {
            store.relay_observe_switch(source, entry.as_ref(), off, owns_entry, now)
        })
        .await
        .map(|_| ())
    }

    /// `may_make` is false when a look in the background has made enough keys for now.
    async fn look(&self, source: RelaySource, intent: Intent, may_make: bool) -> Outcome {
        let Ok(snapshot) = self.store(move |store| Snapshot::read(store, source)).await else {
            return Outcome::failed(source, false, Failure::Retry(None));
        };
        let local = self.local().await;
        let shared = snapshot.has_shared(&local);
        let own = snapshot.own.clone();
        match self
            .reconcile(source, intent, may_make, &local, snapshot)
            .await
        {
            Ok(result) => result,
            Err(Failure::Removed) => {
                if let Some(entry) = own {
                    if let Err(failure) = self
                        .unchanged(&local, source, true, Some(entry.clone()))
                        .await
                    {
                        return Outcome::failed(source, shared, failure);
                    }
                    if let Err(failure) = self.remove(source, true, entry).await {
                        return Outcome::failed(source, shared, failure);
                    }
                }
                Outcome::done(Status::stopped(source, false, Reason::NoAccount), false)
            }
            Err(failure) => Outcome::failed(source, shared, failure),
        }
    }

    async fn reconcile(
        &self,
        source: RelaySource,
        intent: Intent,
        may_make: bool,
        local: &LocalMachine,
        mut snapshot: Snapshot,
    ) -> Result<Outcome, Failure> {
        let now = self.now();
        if decide(&snapshot.inputs(local, intent, now)) == Decision::DropOwn {
            if let Some(entry) = snapshot.own.take() {
                self.unchanged(local, source, true, Some(entry.clone()))
                    .await?;
                self.remove(source, true, entry).await?;
            }
            snapshot.knowledge.reported_version = None;
        }
        let shared = snapshot.has_shared(local);
        if let Decision::Stop(reason) = decide(&snapshot.inputs(local, intent, now)) {
            return if reason == Reason::Unreachable {
                Err(Failure::Retry(None))
            } else {
                Ok(Outcome::done(
                    Status::stopped(source, shared, reason),
                    false,
                ))
            };
        }
        let LocalMachine::SignedIn { key, .. } = local else {
            return Err(Failure::Retry(None));
        };
        let mut session =
            Session::open(self.http.as_ref(), self.surface.engine(), key, self.clock).await?;
        let mut status = session.status(source).await?;
        let mut machine_keys = None;
        loop {
            let mut input = snapshot.inputs(local, intent, now);
            input.status = Some(&status);
            input.machine_keys = machine_keys.as_deref();
            match decide(&input) {
                Decision::Off => {
                    self.unchanged(local, source, true, snapshot.own.clone())
                        .await?;
                    self.set_switch(source, snapshot.own, true, false).await?;
                    return Ok(Outcome::done(
                        Status::off(source, shared),
                        now.saturating_sub(snapshot.knowledge.off_since_ms.unwrap_or(now)) < DAY_MS,
                    ));
                }
                Decision::BackOn { owns_entry } => {
                    self.unchanged(local, source, true, snapshot.own.clone())
                        .await?;
                    self.set_switch(source, snapshot.own, false, owns_entry)
                        .await?;
                    // This is the row we just versioned without changing its credential.
                    // Keep the shared snapshot from before the status request.
                    let updated = self
                        .store(move |store| Snapshot::read(store, source))
                        .await?;
                    snapshot.own = updated.own;
                    snapshot.knowledge = updated.knowledge;
                }
                Decision::RecoverLost(lost) => {
                    let lost = lost.map(str::to_owned);
                    self.unchanged(local, source, true, snapshot.own.clone())
                        .await?;
                    if let Some(id) = lost.as_deref() {
                        revoke(&session, source, id).await?;
                    }
                    self.unchanged(local, source, true, snapshot.own.clone())
                        .await?;
                    self.update_journal(
                        source,
                        snapshot.own.clone(),
                        snapshot.journal.take(),
                        None,
                        lost.clone(),
                    )
                    .await?;
                    if let Some(id) = lost {
                        status.credentials.retain(|row| row.id != id);
                    }
                }
                Decision::Mint { .. } if !may_make => {
                    return Ok(Outcome::done(
                        Status::stopped(source, shared, Reason::Waiting),
                        true,
                    ));
                }
                Decision::Mint { retire_own } => {
                    return self
                        .make(
                            source,
                            local,
                            &mut session,
                            snapshot.own.clone(),
                            shared,
                            retire_own,
                        )
                        .await;
                }
                Decision::Ready {
                    shared: Shared::ReadKeys,
                    ..
                } => {
                    machine_keys = Some(session.keys().await?);
                }
                Decision::Ready { own, shared: work } => {
                    let entry = snapshot.own.clone().ok_or(Failure::Retry(None))?;
                    self.unchanged(local, source, true, Some(entry.clone()))
                        .await?;
                    let (account, key_id) = (key.account.clone(), key.key_id.clone());
                    self.store(move |store| {
                        store.relay_verify_own(source, &entry, &account, &key_id)
                    })
                    .await?;
                    if let (Shared::DropEntry | Shared::Retire(_), Some(entry)) =
                        (work, snapshot.shared.clone())
                    {
                        self.unchanged(local, source, false, Some(entry.clone()))
                            .await?;
                        if let Shared::Retire(id) = work {
                            revoke(&session, source, id).await?;
                        }
                        self.unchanged(local, source, false, Some(entry.clone()))
                            .await?;
                        self.remove(source, false, entry).await?;
                        return Ok(Outcome::done(Status::own(source, false, own), false));
                    }
                    return Ok(Outcome::done(Status::own(source, shared, own), false));
                }
                Decision::Stop(reason) => {
                    return Ok(Outcome::done(
                        Status::stopped(source, shared, reason),
                        false,
                    ))
                }
                Decision::DropOwn | Decision::ReadStatus => return Err(Failure::Retry(None)),
            }
        }
    }

    async fn make(
        &self,
        source: RelaySource,
        local: &LocalMachine,
        session: &mut Session<'_>,
        own: Option<RelayEntry>,
        shared: bool,
        retire: Option<&str>,
    ) -> Result<Outcome, Failure> {
        let LocalMachine::SignedIn { key, .. } = local else {
            return Err(Failure::Retry(None));
        };
        self.unchanged(local, source, true, own.clone()).await?;
        let request = request_id(self.now())?;
        self.update_journal(source, own.clone(), None, Some(request.clone()), None)
            .await?;
        // Get the permit before revoking a previous credential. An account refusal
        // to authorize a replacement must not unnecessarily kill the current key.
        let permit = session.permit(source, &request).await?;
        let declared = self
            .store(move |store| store.relay_declared(source))
            .await?;
        if !declared {
            self.update_journal(source, own, Some(request), None, None)
                .await?;
            return Ok(Outcome::done(
                Status::stopped(source, shared, Reason::NotDeclared),
                false,
            ));
        }
        self.unchanged(local, source, true, own.clone()).await?;
        if let Some(id) = retire {
            revoke(session, source, id).await?;
            self.unchanged(local, source, true, own.clone()).await?;
            self.update_journal(
                source,
                own.clone(),
                Some(request.clone()),
                Some(request.clone()),
                Some(id.to_owned()),
            )
            .await?;
        }
        let minted = match session.create(source, &request, &permit).await {
            Err(error @ (Failure::Limit | Failure::Off)) => {
                self.unchanged(local, source, true, own.clone()).await?;
                self.update_journal(source, own.clone(), Some(request), None, None)
                    .await?;
                if error == Failure::Off {
                    self.set_switch(source, own, true, false).await?;
                    return Ok(Outcome::done(Status::off(source, shared), true));
                }
                return Err(error);
            }
            result => result?,
        };
        self.unchanged(local, source, true, own.clone()).await?;
        let (account, key_id) = (key.account.clone(), key.key_id.clone());
        let id = minted.id;
        self.store(move |store| {
            store.relay_finish_mint(
                source,
                own.as_ref(),
                minted.credential.expose().as_bytes().to_vec(),
                &account,
                &key_id,
                &request,
            )
        })
        .await?;
        // The last status predates this child; use the next status to judge the shared key.
        Ok(Outcome {
            made: true,
            ..Outcome::done(Status::own(source, shared, &id), shared)
        })
    }
}

async fn revoke(session: &Session<'_>, source: RelaySource, id: &str) -> Result<(), Failure> {
    match session.revoke(source, id).await {
        Err(Failure::Missing)
            if !session
                .status(source)
                .await?
                .credentials
                .iter()
                .any(|row| row.id == id) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn request_id(now_ms: i64) -> Result<String, Failure> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes[6..])
        .map_err(|_| Failure::Retry(None))?;
    bytes[..6].copy_from_slice(&now_ms.to_be_bytes()[2..]);
    let mut number = u128::from_be_bytes(bytes);
    let mut encoded = [b'0'; 26];
    for byte in encoded.iter_mut().rev() {
        *byte = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"[(number & 31) as usize];
        number >>= 5;
    }
    String::from_utf8(encoded.to_vec()).map_err(|_| Failure::Retry(None))
}

#[derive(Clone)]
struct Schedule {
    due: Instant,
    /// After a failure, nothing in the background looks before this.
    backoff_until: Option<Instant>,
    /// The service named this time itself, so a person's request waits for it, too.
    asked_until: Option<Instant>,
    /// A computer was removed: its copy of a shared key has to end soon.
    urgent_until: Option<Instant>,
    failures: u32,
    made: Vec<Instant>,
}

impl Schedule {
    fn new() -> Self {
        Self {
            due: Instant::now(),
            backoff_until: None,
            asked_until: None,
            urgent_until: None,
            failures: 0,
            made: Vec::new(),
        }
    }

    fn wake(&mut self) {
        let now = Instant::now();
        self.due = self.backoff_until.map_or(now, |until| until.max(now));
    }

    fn computer_removed(&mut self) {
        self.urgent_until = Some(Instant::now() + DAY);
        self.wake();
    }

    fn person_waits(&self) -> bool {
        self.asked_until.is_some_and(|until| until > Instant::now())
    }

    fn may_make(&mut self, intent: Intent) -> bool {
        self.made.retain(|made| made.elapsed() < HOUR);
        intent != Intent::Background || self.made.len() < MADE_PER_HOUR_LIMIT
    }

    fn finish(&mut self, result: &Outcome) {
        let now = Instant::now();
        self.backoff_until = None;
        self.asked_until = None;
        if result.made {
            self.made.push(now);
        }
        let delay = match result.failure {
            Some(Failure::Limit) => {
                self.failures = 0;
                DAY
            }
            Some(failure) => {
                self.failures = self.failures.saturating_add(1);
                let backoff =
                    Duration::from_secs(60 * 2u64.pow(self.failures.saturating_sub(1).min(6)))
                        .min(HOUR);
                let mut wait = (backoff + spread(backoff)).min(HOUR);
                if let Failure::Retry(Some(ms)) = failure {
                    let asked = Duration::from_millis(ms).min(DAY);
                    self.asked_until = Some(now + asked);
                    wait = wait.max(asked);
                }
                self.due = now + wait;
                self.backoff_until = Some(self.due);
                return;
            }
            None => {
                self.failures = 0;
                if result.unfinished || self.urgent_until.is_some_and(|until| until > now) {
                    HOUR
                } else {
                    DAY
                }
            }
        };
        self.due = now + delay + spread(delay);
    }
}

fn spread(delay: Duration) -> Duration {
    let mut random = [0; 2];
    if SystemRandom::new().fill(&mut random).is_err() {
        return Duration::ZERO;
    }
    Duration::from_secs(u64::from(u16::from_be_bytes(random)) % (delay.as_secs() / 10 + 1))
}

fn departed(old: &mut Option<BTreeSet<String>>, snapshot: Option<&VaultSharingSnapshot>) -> bool {
    let Some(snapshot) = snapshot else {
        return false;
    };
    let current: BTreeSet<_> = snapshot
        .computers
        .iter()
        .map(|(fingerprint, _)| fingerprint.clone())
        .collect();
    let removed = old
        .as_ref()
        .is_some_and(|earlier| !earlier.is_subset(&current));
    *old = Some(current);
    removed
}

pub(crate) fn run(
    surface: Arc<ReadSurface>,
    mut pairings: watch::Receiver<Option<Arc<VaultSharingSnapshot>>>,
) -> impl std::future::Future<Output = ()> {
    let (sender, mut requests) = mpsc::channel::<OperatorLook>(RelaySource::ALL.len());
    let _ = surface.relay_keys.requests.set(sender);
    let path = surface.relay_machine_path();
    let _ = surface.relay_keys.path.set(path.clone());
    async move {
        let Ok(http) = ReqwestTransport::new() else {
            return;
        };
        let worker = Worker::new(Arc::clone(&surface), Arc::new(http), path, None);
        let mut schedules = [Schedule::new(), Schedule::new()];
        let mut sign_in = None;
        let mut declared = [false; 2];
        let mut devices = None;
        departed(&mut devices, pairings.borrow_and_update().as_deref());
        let mut writes = surface.subscribe_writes();
        let mut machine_tick = tokio::time::interval(MACHINE_TICK);
        machine_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut pairings_open = true;
        loop {
            let earliest = schedules
                .iter()
                .map(|next| next.due)
                .min()
                .expect("two sources");
            tokio::select! {
                biased;
                request = requests.recv() => {
                    let Some(request) = request else { break };
                    if request.reply.is_closed() { continue; }
                    let schedule = &mut schedules[slot(request.source)];
                    let status = if schedule.person_waits() {
                        local_status(Arc::clone(surface.store()), worker.local().await, request.source, Some(Reason::Waiting)).await
                    } else {
                        scheduled_look(&worker, schedule, request.source, request.intent).await
                    };
                    let _ = request.reply.send(status);
                }
                _ = surface.relay_keys.wake.notified() => schedules.iter_mut().for_each(Schedule::wake),
                change = pairings.changed(), if pairings_open => {
                    pairings_open = change.is_ok();
                    if pairings_open && departed(&mut devices, pairings.borrow_and_update().as_deref()) {
                        schedules.iter_mut().for_each(Schedule::computer_removed);
                    }
                }
                _ = machine_tick.tick() => {
                    let current = identity(&worker.local().await);
                    if sign_in.as_ref() != Some(&current) {
                        schedules = [Schedule::new(), Schedule::new()];
                        sign_in = Some(current);
                    }
                }
                change = writes.changed() => {
                    if change.is_err() { break; }
                    for source in RelaySource::ALL {
                        if let Ok(present) = worker.store(move |store| store.relay_declared(source)).await {
                            let before = &mut declared[slot(source)];
                            if present && !*before { schedules[slot(source)].wake(); }
                            *before = present;
                        }
                    }
                }
                _ = tokio::time::sleep_until(earliest) => {
                    if let Some(source) = RelaySource::ALL.into_iter().filter(|source| schedules[slot(*source)].due <= Instant::now()).min_by_key(|source| schedules[slot(*source)].due) {
                        scheduled_look(&worker, &mut schedules[slot(source)], source, Intent::Background).await;
                    }
                }
            }
        }
    }
}

async fn scheduled_look(
    worker: &Worker,
    schedule: &mut Schedule,
    source: RelaySource,
    intent: Intent,
) -> Status {
    let may_make = schedule.may_make(intent);
    let result = tokio::time::timeout(LOOK_TIMEOUT, worker.look(source, intent, may_make))
        .await
        .unwrap_or_else(|_| Outcome::failed(source, false, Failure::Retry(None)));
    schedule.finish(&result);
    worker
        .surface
        .relay_keys
        .last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[slot(source)] = result.status.reason;
    result.status
}

pub(super) async fn local_status(
    store: Arc<EncryptedStore>,
    local: LocalMachine,
    source: RelaySource,
    reason: Option<Reason>,
) -> Status {
    tokio::task::spawn_blocking(move || {
        let Ok(snapshot) = Snapshot::read(&store, source) else {
            return Status::stopped(source, false, Reason::Unreachable);
        };
        let shared = snapshot.has_shared(&local);
        match local {
            LocalMachine::SignedOut => return Status::stopped(source, false, Reason::NoAccount),
            LocalMachine::Unreadable => return Status::stopped(source, false, Reason::Unreachable),
            _ => {}
        }
        // `reason` is from the last look, and the declaration can have changed since. Without
        // one, `ck account` has to work with the shared key, whatever else is known here.
        if !snapshot.declared {
            return Status::stopped(source, shared, Reason::NotDeclared);
        }
        if snapshot.knowledge.off_since_ms.is_some() {
            return Status::off(source, shared);
        }
        if let Some(own) = snapshot.own {
            if snapshot.knowledge.reported_version != Some(own.version)
                && own.ids.is_some()
                && store
                    .relay_scoped_visible(source, true, binding(&local), None)
                    .unwrap_or(false)
            {
                if let Some(ids) = own.ids {
                    return Status::own(source, shared, &ids.credential_id);
                }
            }
        }
        Status::stopped(
            source,
            shared,
            reason
                .filter(|reason| *reason != Reason::NotDeclared)
                .unwrap_or(Reason::Waiting),
        )
    })
    .await
    .unwrap_or_else(|_| Status::stopped(source, false, Reason::Unreachable))
}
