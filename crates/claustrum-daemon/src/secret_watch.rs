//! `secret.watch`: tells the trusted desktop's open Secrets page when to read it again.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use credentials_core::store::fleet_records::{RecordKey, GRANT_STATE_FRESH_MS};
use credentials_core::store::EncryptedStore;
use ring::{hmac, rand};
use serde_json::{json, Value};
use subc_protocol::{EnvelopeHeader, Frame, FrameType};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use tokio::time::{timeout_at, Instant};

use crate::admin_surface::AdminSurface;
use crate::federation::secret_grant_states::{
    matches_status_request, GrantStateAsker, GrantStateCache, GrantStateClock, ShownPairings,
};
use crate::federation::RouteCaller;
use crate::read_surface::{ReadError, ReadSurface};
use crate::secret_phone::{limit_shown_grants, SecretPage};
use crate::ModuleError;

pub(crate) const OP: &str = "secret.watch";
pub(crate) const CAPABILITY: &str = "secret-watch/v1";
// THRESHOLD: one shared recheck interval while the page needs relay evidence.
const STATUS_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(30);
// THRESHOLD: avoid a stream of invalidations when an agent repeatedly uses a key.
const LAST_USE_NOTICE_MIN_INTERVAL: Duration = Duration::from_secs(10);

pub(crate) fn process_key() -> &'static hmac::Key {
    static KEY: OnceLock<hmac::Key> = OnceLock::new();
    KEY.get_or_init(new_key)
}

fn new_key() -> hmac::Key {
    hmac::Key::generate(hmac::HMAC_SHA256, &rand::SystemRandom::new()).expect("OS randomness")
}

fn admitted(admin: &AdminSurface, header: EnvelopeHeader) -> bool {
    admin
        .capture_operator_bind(header.channel, header.epoch)
        .is_some()
        && matches!(
            admin.route_caller(header.channel),
            RouteCaller::Principal(_)
        )
}

pub(crate) async fn admit(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    admin: &AdminSurface,
) -> Result<bool, ModuleError> {
    if admitted(admin, header) {
        return Ok(true);
    }
    refuse(header, writer, admin).await?;
    Ok(false)
}

async fn refuse(
    header: EnvelopeHeader,
    writer: &mpsc::Sender<Frame>,
    admin: &AdminSurface,
) -> Result<(), ModuleError> {
    if admin.is_phone_bind(header.channel, header.epoch) {
        crate::send_route_result(writer, header, crate::uniform_not_found()).await
    } else {
        crate::send_operator_carrier_required(writer, header).await
    }
}

pub(crate) fn open(
    header: EnvelopeHeader,
    writer: mpsc::Sender<Frame>,
    surface: Arc<ReadSurface>,
    admin: Arc<AdminSurface>,
    params: Value,
) {
    if admitted(&admin, header) && params.as_object().is_some_and(|params| params.is_empty()) {
        if !surface
            .watches
            .open_secrets(Arc::clone(&surface), writer.clone(), header, admin)
        {
            tokio::spawn(async move {
                let _ = crate::watch_scoped::refusal(
                    &writer,
                    header,
                    FrameType::Response,
                    ReadError::NotFound,
                )
                .await;
            });
        }
        return;
    }
    // Do not wait on a full route writer in the ingress loop.
    tokio::spawn(async move {
        if matches!(admit(header, &writer, &admin).await, Ok(true)) {
            let _ = crate::invalid_params(
                &writer,
                header.ver,
                header.channel,
                header.epoch,
                header.corr,
                "secret watch parameters must be an empty object",
            )
            .await;
        }
    });
}

pub(crate) async fn publish(
    writer: &mpsc::Sender<Frame>,
    header: EnvelopeHeader,
    admin: &AdminSurface,
    body: Vec<u8>,
) -> Result<bool, ModuleError> {
    let ready = writer
        .reserve()
        .await
        .map_err(|_| ModuleError::Message("egress channel closed".into()))?;
    let frame = crate::watch_scoped::watch_frame(header, FrameType::StreamData, body)?;
    // The store or the writer may have waited while the route lost its desktop bind.
    if admin
        .while_desktop_bound(header.channel, header.epoch, |_| ready.send(frame))
        .is_some()
    {
        Ok(true)
    } else {
        refuse(header, writer, admin).await?;
        Ok(false)
    }
}

pub(crate) fn snapshot(
    store: &EncryptedStore,
    page: &SecretPage,
    now: i64,
) -> Result<(Value, Option<u64>, bool, Option<String>), ReadError> {
    let reply = store
        .secret_desktop_list_snapshot(page.inputs(), now)
        .map_err(|_| ReadError::StoreError)?;
    if reply.get("error").is_some() {
        return Ok((reply, None, false, None));
    }
    let expiry = next_expiry(&reply, now)
        .into_iter()
        .chain(report_deadline(page, now))
        .min();
    let mut reply = limit_shown_grants(reply);
    reply.sort_all_objects();
    let full_version = version(process_key(), &reply)?;
    omit_last_use(&mut reply);
    Ok((
        json!({"version":full_version}),
        expiry,
        false,
        Some(version(process_key(), &reply)?),
    ))
}

fn omit_last_use(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(omit_last_use),
        Value::Object(fields) => {
            fields.remove("last_use_ms");
            fields.values_mut().for_each(omit_last_use);
        }
        _ => {}
    }
}

#[derive(Default)]
pub(crate) struct LastUseNotices {
    writes: Option<watch::Receiver<()>>,
    // Distinguish usage from every other change even when both use the same store wake.
    last_without_use: Option<String>,
    allowed_at: Option<Instant>,
    deferred_until: Option<Instant>,
}

impl LastUseNotices {
    pub(crate) fn new(writes: Option<watch::Receiver<()>>) -> Self {
        Self {
            writes,
            ..Self::default()
        }
    }

    pub(crate) fn start_read(&mut self) {
        if let Some(writes) = &mut self.writes {
            writes.borrow_and_update();
        }
    }

    pub(crate) async fn changed(&mut self) {
        if self.deferred_until.is_none() {
            update(&mut self.writes).await;
            self.deferred_until = self.allowed_at.filter(|end| *end > Instant::now());
        }
        if let Some(end) = self.deferred_until {
            // Uses of a key until then count as one, and start no reads of their own.
            tokio::time::sleep_until(end).await;
            self.deferred_until = None;
        }
    }

    pub(crate) fn publishable(&mut self, without_use: Option<&str>) -> bool {
        if without_use.is_some() && self.last_without_use.as_deref() == without_use {
            if let Some(end) = self.allowed_at.filter(|end| *end > Instant::now()) {
                self.deferred_until = Some(end);
                return false;
            }
        }
        true
    }

    pub(crate) fn published(&mut self, without_use: Option<String>) {
        if without_use.is_some() && self.last_without_use == without_use {
            self.allowed_at = Some(Instant::now() + LAST_USE_NOTICE_MIN_INTERVAL);
        }
        self.last_without_use = without_use;
        self.deferred_until = None;
    }
}

fn version(key: &hmac::Key, reply: &Value) -> Result<String, ReadError> {
    let bytes = serde_json::to_vec(reply).map_err(|_| ReadError::StoreError)?;
    Ok(hmac::sign(key, &bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn next_expiry(reply: &Value, now: i64) -> Option<u64> {
    match reply {
        Value::Array(values) => values
            .iter()
            .filter_map(|value| next_expiry(value, now))
            .min(),
        Value::Object(fields) => fields
            .iter()
            .filter_map(|(name, value)| {
                if name == "expires_at_ms" {
                    value.as_u64().filter(|end| *end > now.max(0) as u64)
                } else {
                    next_expiry(value, now)
                }
            })
            .min(),
        _ => None,
    }
}

fn report_deadline(page: &SecretPage, now: i64) -> Option<u64> {
    page.reports
        .values()
        .filter(|report| report.fresh_at(now))
        .filter_map(|report| {
            u64::try_from(
                report
                    .received_at_ms
                    .saturating_add(GRANT_STATE_FRESH_MS + 1),
            )
            .ok()
        })
        .min()
}

pub(crate) async fn update<T>(source: &mut Option<watch::Receiver<T>>) {
    match source {
        Some(source) => {
            let _ = source.changed().await;
        }
        None => std::future::pending().await,
    }
}

pub(crate) async fn refresh_catalog(store: &EncryptedStore, admin: &AdminSurface) {
    if let Some(catalog) = crate::secret_ports::read_catalog(admin.home().outbound()).await {
        if crate::supervisor_catalog::modules(&catalog).is_some() {
            crate::secret_ports::note_catalog(store, Some(&catalog));
        }
    }
}

#[derive(Default)]
pub(crate) struct Inputs {
    current: AsyncMutex<Option<CachedPage>>,
    #[cfg(test)]
    pub(crate) clock: OnceLock<GrantStateClock>,
}

struct CachedPage {
    initialized: bool,
    page: Arc<SecretPage>,
    relay_due: Option<Instant>,
    report_due: Option<u64>,
    writes: watch::Receiver<()>,
    peer_keys: Option<watch::Receiver<()>>,
    reports: watch::Receiver<()>,
    relay: Arc<RelayCache>,
}

impl Inputs {
    pub(crate) fn now(&self) -> i64 {
        #[cfg(test)]
        if let Some(clock) = self.clock.get() {
            return clock();
        }
        crate::secret_phone::wall_now_ms()
    }

    pub(crate) async fn page(
        &self,
        store: &Arc<EncryptedStore>,
        reports: &Arc<GrantStateCache>,
        asker: Option<Arc<dyn GrantStateAsker>>,
        machine: Option<String>,
        peer_keys: Option<watch::Receiver<()>>,
    ) -> (Arc<SecretPage>, Option<Instant>) {
        // All desktop routes share this page input read, including the relay lookup.
        // A watch that wakes while another is reading uses that result, not a second query.
        let mut current = self.current.lock().await;
        let now = self.now();
        let cached = current.get_or_insert_with(|| CachedPage {
            initialized: false,
            page: Arc::default(),
            relay_due: None,
            report_due: None,
            writes: store.subscribe_writes(),
            peer_keys,
            reports: reports.subscribe(),
            relay: Arc::default(),
        });
        let started = Instant::now();
        let polling = cached.relay_due.is_some_and(|due| due <= started);
        let peer_changed = cached
            .peer_keys
            .as_ref()
            .is_some_and(|rx| rx.has_changed().unwrap_or_default());
        if !cached.initialized
            || polling
            || peer_changed
            || cached.writes.has_changed().unwrap_or_default()
            || cached.reports.has_changed().unwrap_or_default()
            || cached
                .report_due
                .is_some_and(|due| due <= now.max(0) as u64)
        {
            cached.initialized = false;
            // Mark only the changes that preceded the read. A concurrent change wakes a
            // new read, even if the request underway didn't see it.
            cached.writes.borrow_and_update();
            if let Some(peer_keys) = &mut cached.peer_keys {
                peer_keys.borrow_and_update();
            }
            cached.reports.borrow_and_update();
            let asker = asker.map(|inner| {
                Arc::new(CachedAsker {
                    inner,
                    cache: Arc::clone(&cached.relay),
                    polling,
                    used: Mutex::default(),
                })
            });
            let (page, pending) = reports
                .read_page(
                    Arc::clone(store),
                    asker.clone().map(|asker| asker as Arc<dyn GrantStateAsker>),
                    self.clock(),
                    machine,
                    false,
                )
                .await;
            if let Some(asker) = asker {
                let used = asker.used.lock().expect("status requests");
                cached
                    .relay
                    .statuses
                    .lock()
                    .expect("status cache")
                    .retain(|key, _| used.contains(key));
            }
            cached.report_due = report_deadline(&page, self.now());
            cached.page = Arc::new(page);
            cached.initialized = true;
            cached.relay_due = pending.then(|| {
                if polling {
                    started + STATUS_REFRESH_MIN_INTERVAL
                } else {
                    cached
                        .relay_due
                        .unwrap_or(started + STATUS_REFRESH_MIN_INTERVAL)
                }
            });
        }
        (Arc::clone(&cached.page), cached.relay_due)
    }

    fn clock(&self) -> GrantStateClock {
        #[cfg(test)]
        if let Some(clock) = self.clock.get() {
            return Arc::clone(clock);
        }
        Arc::new(crate::secret_phone::approval_clock())
    }
}

#[derive(Default)]
struct RelayCache {
    catalog: Mutex<Option<Value>>,
    statuses: Mutex<BTreeMap<RecordKey, Value>>,
}

struct CachedAsker {
    inner: Arc<dyn GrantStateAsker>,
    cache: Arc<RelayCache>,
    polling: bool,
    used: Mutex<BTreeSet<RecordKey>>,
}

fn record_key(row: &Value) -> Option<RecordKey> {
    Some(RecordKey {
        id: row["id"].as_str()?.into(),
        digest: row["digest"].as_str()?.into(),
    })
}

impl GrantStateAsker for CachedAsker {
    fn paired(&self) -> Pin<Box<dyn Future<Output = BTreeMap<String, String>> + Send>> {
        self.inner.paired()
    }

    fn shown_paired(
        &self,
        budget: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<BTreeMap<String, String>>> + Send>> {
        self.inner.shown_paired(budget)
    }

    fn shown_pairings(
        &self,
        budget: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<ShownPairings>> + Send + '_>> {
        self.inner.shown_pairings(budget)
    }

    fn ask(
        &self,
        member: String,
        request: Value,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        self.inner.ask(member, request)
    }

    fn relay_catalog(
        &self,
        budget: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        let cache = Arc::clone(&self.cache);
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let last = cache.catalog.lock().expect("relay catalog").clone();
            if last
                .as_ref()
                .is_some_and(crate::federation::secret_grant_states::supports_relay)
            {
                return last;
            }
            let answer = inner
                .relay_catalog(budget)
                .await
                .filter(|reply| reply.get("error").is_none());
            *cache.catalog.lock().expect("relay catalog") = answer.clone();
            answer
        })
    }

    fn relay_status_by(
        &self,
        request: Value,
        limit: Instant,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send + '_>> {
        Box::pin(async move {
            let keys = request["params"]["records"]
                .as_array()?
                .iter()
                .map(record_key)
                .collect::<Option<Vec<_>>>()?;
            let ask: Vec<_> = {
                let mut used = self.used.lock().expect("status requests");
                let mut states = self.cache.statuses.lock().expect("status cache");
                keys.iter()
                    .filter(|&key| {
                        let first_use = used.insert(key.clone());
                        let unseen = !states.contains_key(key);
                        states.entry(key.clone()).or_insert_with(
                            || json!({"id":key.id,"digest":key.digest,"known":false}),
                        );
                        unseen || (self.polling && first_use)
                    })
                    .collect()
            };
            if !ask.is_empty() {
                let query = crate::federation::secret_grant_states::status_request(ask);
                let budget = limit.saturating_duration_since(Instant::now());
                if let Some(reply) =
                    timeout_at(limit, self.inner.relay_status(query.clone(), budget))
                        .await
                        .ok()
                        .flatten()
                        .filter(|reply| matches_status_request(&query, reply))
                {
                    let mut states = self.cache.statuses.lock().expect("status cache");
                    for row in reply["records"].as_array().expect("validated status rows") {
                        states.insert(record_key(row).expect("validated status key"), row.clone());
                    }
                }
            }
            // Keep the last good evidence per record, even when a write changes the
            // requested set and the replacement query fails.
            let states = self.cache.statuses.lock().expect("status cache");
            Some(json!({"records":keys.iter().map(|key| &states[key]).collect::<Vec<_>>()}))
        })
    }
}

#[cfg(test)]
#[path = "secret_watch_tests.rs"]
mod tests;
