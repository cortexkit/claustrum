//! `federation.secret_grant_states`: how a vault learns whether the other computers serve
//! the grants it keeps inert copies of, for the Secrets page.
//!
//! The asking side runs when `secret.list` runs in fleet mode. It asks each paired computer
//! it holds copies for whose last report is older than five minutes, all in parallel, and
//! waits at most [`GRANT_STATE_WAIT_LIMIT_MS`] in total. A later answer is still stored for
//! the next listing. Reports live only in daemon memory, keyed by (computer, record id,
//! digest): a restart forgets them, so the first listing after it shows every copy
//! `unconfirmed` until a refresh answers.
//!
//! The answering side is in [`super::ingress`]; this module holds its request grammar.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use credentials_core::{
    agent_secret::SecretError,
    federation::MEMBER_ID_PREFIX,
    store::{
        fleet_records::{
            CopyKey, GrantStateReport, GrantStateReports, RecordKey, ReportedGrantState,
            ShownGroup, MAX_GRANT_STATE_RECORDS,
        },
        EncryptedStore,
    },
};
use serde_json::{json, Value};
use tokio::{
    sync::watch,
    time::{timeout_at, Instant},
};

use super::{
    hub_binding::{computers_by_machine, shown_computers_by_machine},
    ingress::OP_SECRET_GRANT_STATES,
    management_surface,
    remote_read::fed_provider_module,
    shown_grant_states, OutboundClient, RouteCall,
};
use crate::secret_phone::SecretPage;

/// THRESHOLD: the longest one `secret.list` waits, in total, for the targets' answers.
pub const GRANT_STATE_WAIT_LIMIT_MS: u64 = 2_000;

/// How long one asked target may take before its answer is given up. It is longer than the
/// listing's wait so that a late answer still reaches the next listing.
const GRANT_STATE_ANSWER_DEADLINE: Duration = Duration::from_secs(10);

const STATUS_CAPABILITY: &str = "fleet-record-status-guards/v1";
pub(super) const STATUS_METHOD: &str = "callosum.fleet_record_status";
/// THRESHOLD: the most records Connected Devices accepts in one status request.
pub(super) const MAX_RELAY_STATUS_RECORDS: usize = 64;

/// Parse a `federation.secret_grant_states` request: exactly `{records: [{grant_id,
/// record_digest}]}`, 1 to [`MAX_GRANT_STATE_RECORDS`] entries, each a 32-hex record id and
/// a 64-hex digest, with no repeated pair.
pub fn parse_request(params: &Value) -> Result<Vec<RecordKey>, String> {
    let object = params.as_object().ok_or("params must be an object")?;
    if object.len() != 1 {
        return Err("params take exactly `records`".into());
    }
    let records = object
        .get("records")
        .and_then(Value::as_array)
        .ok_or("`records` must be an array")?;
    if records.is_empty() || records.len() > MAX_GRANT_STATE_RECORDS {
        return Err(format!(
            "`records` holds 1 to {MAX_GRANT_STATE_RECORDS} entries"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut keys = Vec::with_capacity(records.len());
    for record in records {
        let key = parse_record(record).ok_or(
            "each record is {grant_id: 32 lowercase hex, record_digest: 64 lowercase hex}",
        )?;
        if !seen.insert(key.clone()) {
            return Err("`records` repeats a record".into());
        }
        keys.push(key);
    }
    Ok(keys)
}

fn parse_record(record: &Value) -> Option<RecordKey> {
    let object = record.as_object()?;
    if object.len() != 2 {
        return None;
    }
    let id = object.get("grant_id")?.as_str()?;
    let digest = object.get("record_digest")?.as_str()?;
    (lower_hex(id, 32) && lower_hex(digest, 64)).then(|| RecordKey {
        id: id.to_owned(),
        digest: digest.to_owned(),
    })
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn request_body(records: &[RecordKey]) -> Value {
    json!({
        "method": OP_SECRET_GRANT_STATES,
        "params": {"records": records.iter().map(|key| json!({
            "grant_id": key.id, "record_digest": key.digest,
        })).collect::<Vec<_>>()},
    })
}

/// One answered record: its key, the reported state, the `sync` member and `local`.
type AnsweredRecord = (RecordKey, ReportedGrantState, Option<Value>, bool);

/// Read an answer to `records`: `{states: [...]}` with one entry per asked record, in the
/// same order. Anything else (a refusal from an older build, a wrong order, an unknown
/// state) is dropped whole, and the copies stay `unconfirmed`.
fn parse_reply(records: &[RecordKey], reply: &Value) -> Option<Vec<AnsweredRecord>> {
    let states = reply.get("states")?.as_array()?;
    if states.len() != records.len() {
        return None;
    }
    records
        .iter()
        .zip(states)
        .map(|(key, entry)| {
            if entry["grant_id"] != key.id.as_str() || entry["record_digest"] != key.digest.as_str()
            {
                return None;
            }
            let state = ReportedGrantState::parse(entry["state"].as_str()?)?;
            let sync = match entry.get("sync") {
                None => None,
                Some(sync) if sync.is_object() => Some(sync.clone()),
                Some(_) => return None,
            };
            let local = match entry.get("local") {
                None => false,
                Some(Value::Bool(true)) if sync.is_none() => true,
                Some(_) => return None,
            };
            Some((key.clone(), state, sync, local))
        })
        .collect()
}

type PendingRemovals = BTreeMap<RecordKey, BTreeSet<String>>;
type StatusLookup<'a> = (&'a RecordKey, &'a BTreeSet<String>);

pub(crate) fn status_request<'a>(records: impl IntoIterator<Item = &'a RecordKey>) -> Value {
    json!({
        "method": STATUS_METHOD,
        "params": {"records": records.into_iter().map(|key| json!({
            "id": key.id, "digest": key.digest,
        })).collect::<Vec<_>>()},
    })
}

pub(crate) fn matches_status_request(request: &Value, reply: &Value) -> bool {
    let Some(records) = request["params"]["records"].as_array() else {
        return false;
    };
    let Some(rows) = reply["records"].as_array() else {
        return false;
    };
    let identities = |values: &[Value]| -> Option<BTreeSet<(String, String)>> {
        values
            .iter()
            .map(|row| {
                Some((
                    row["id"].as_str()?.to_owned(),
                    row["digest"].as_str()?.to_owned(),
                ))
            })
            .collect()
    };
    reply.get("error").is_none()
        && rows.len() == records.len()
        && identities(records).is_some_and(|expected| identities(rows) == Some(expected))
        && rows.iter().all(|row| row["known"].is_boolean())
}

fn parse_status_reply(records: &[StatusLookup<'_>], reply: &Value) -> Option<BTreeSet<CopyKey>> {
    let rows = reply.get("records")?.as_array()?;
    if rows.len() != records.len() || reply.get("error").is_some() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut ended = BTreeSet::new();
    for row in rows {
        let id = row.get("id")?.as_str()?;
        let digest = row.get("digest")?.as_str()?;
        let (key, computers) = records
            .iter()
            .copied()
            .find(|(key, _)| key.id == id && key.digest == digest)?;
        if !seen.insert(key) {
            return None;
        }
        // Connected Devices can return unknown for a grant the vault holds locally, for
        // instance if it has no record container. That row supplies no usable status.
        if row.get("known")?.as_bool()? {
            if row.get("kind")?.as_str()? != "fleet-grant/v1"
                || !row.get("targets_complete")?.as_bool()?
            {
                continue;
            }
            if let Some(targets) = ended_targets(row.get("targets")?, computers) {
                ended.extend(targets.into_iter().map(|computer| CopyKey {
                    computer,
                    key: key.clone(),
                }));
            }
        }
    }
    Some(ended)
}

fn ended_targets(targets: &Value, computers: &BTreeSet<String>) -> Option<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut ended = Vec::new();
    for target in targets.as_array()? {
        let computer = target.get("machine_id")?.as_str()?;
        if !lower_hex(computer, 32) || !seen.insert(computer) {
            return None;
        }
        let state = target.get("state")?.as_str()?;
        let reason = match target.get("reason") {
            Some(reason) => Some(reason.as_str()?),
            None => None,
        };
        if computers.contains(computer)
            && match state {
                "removed" | "expired" | "superseded" => true,
                "refused" => reason.is_some_and(permanent_refusal),
                _ => false,
            }
        {
            if !valid_status_integer(target.get("revision"))
                || !valid_status_integer(target.get("result_at_ms"))
            {
                return None;
            }
            ended.push(computer.to_owned());
        }
    }
    Some(ended)
}

pub(super) fn valid_status_integer(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_u64)
        .is_some_and(|n| (1..=9_007_199_254_740_991).contains(&n))
}

pub(super) fn permanent_refusal(reason: &str) -> bool {
    matches!(
        reason,
        "expired"
            | "signature_invalid"
            | "window_too_long"
            | "record_invalid"
            | "record_not_canonical"
            | "payload_missing"
            | "payload_not_canonical"
            | "payload_digest_mismatch"
            | "signer_form_refused"
            | "fleet_scope_refused"
            | "signer_removed"
            | "keep_existing_not_covered"
            | "display_mismatch"
            | "window_ended"
    )
}

type ShownRosterReply = Pin<Box<dyn Future<Output = Option<BTreeMap<String, String>>> + Send>>;
pub use super::hub_binding::ShownPairings;
type ShownPairingsReply<'a> = Pin<Box<dyn Future<Output = Option<ShownPairings>> + Send + 'a>>;

/// How the refresh reaches the paired computers' vaults. `ask` sends one request and
/// returns its reply body, or `None` when no usable reply came back.
pub trait GrantStateAsker: Send + Sync {
    /// The computers paired now: pairing fingerprint by machine id.
    fn paired(&self) -> Pin<Box<dyn Future<Output = BTreeMap<String, String>> + Send>>;

    /// Strict roster for shown grants only. An unavailable roster is not an empty roster.
    fn shown_paired(&self, _budget: Duration) -> ShownRosterReply {
        Box::pin(async { None })
    }

    fn shown_pairings(&self, budget: Duration) -> ShownPairingsReply<'_> {
        Box::pin(async move {
            self.shown_paired(budget)
                .await
                .map(super::hub_binding::ShownPairings::from_unique)
        })
    }

    fn ask(
        &self,
        member: String,
        request: Value,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>>;

    fn relay_catalog(
        &self,
        _budget: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        Box::pin(async { None })
    }

    fn relay_status(
        &self,
        _request: Value,
        _budget: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        Box::pin(async { None })
    }

    fn relay_status_by(
        &self,
        request: Value,
        limit: Instant,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send + '_>> {
        Box::pin(async move {
            let budget = limit.saturating_duration_since(Instant::now());
            timeout_at(limit, self.relay_status(request, budget))
                .await
                .ok()?
        })
    }
}

/// The daemon's asker: a member-route call over the outbound client.
pub struct OutboundAsker(pub OutboundClient);

impl GrantStateAsker for OutboundAsker {
    fn paired(&self) -> Pin<Box<dyn Future<Output = BTreeMap<String, String>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let call = RouteCall {
                target: management_surface("callosum"),
                prelude: None,
                request: json!({"method": "callosum.peer_keys_read", "params": {}}),
            };
            let reply = client
                .call("callosum", call, GRANT_STATE_ANSWER_DEADLINE)
                .await;
            reply
                .map(|reply| computers_by_machine(&reply))
                .unwrap_or_default()
        })
    }

    fn shown_paired(&self, budget: Duration) -> ShownRosterReply {
        let client = self.0.clone();
        Box::pin(async move {
            let reply = client
                .call(
                    "callosum",
                    RouteCall {
                        target: management_surface("callosum"),
                        prelude: None,
                        request: json!({"method": "callosum.peer_keys_read", "params": {}}),
                    },
                    budget,
                )
                .await
                .ok()?;
            shown_computers_by_machine(&reply)
        })
    }

    fn shown_pairings(&self, budget: Duration) -> ShownPairingsReply<'_> {
        Box::pin(async move {
            let reply = self
                .0
                .call(
                    "callosum",
                    RouteCall {
                        target: management_surface("callosum"),
                        prelude: None,
                        request: json!({"method": "callosum.peer_keys_read", "params": {}}),
                    },
                    budget,
                )
                .await
                .ok()?;
            super::hub_binding::shown_pairings(&reply)
        })
    }

    fn ask(
        &self,
        member: String,
        request: Value,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            client
                .call(
                    &format!("grant-states:{member}"),
                    RouteCall {
                        target: management_surface(&fed_provider_module(&member)),
                        prelude: None,
                        request,
                    },
                    GRANT_STATE_ANSWER_DEADLINE,
                )
                .await
                .ok()
        })
    }

    fn relay_catalog(
        &self,
        budget: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            client
                .control_request(&json!({"op": "catalog.list"}), budget)
                .await
                .ok()
        })
    }

    fn relay_status(
        &self,
        request: Value,
        budget: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            client
                .call(
                    "grant-state-relay",
                    RouteCall {
                        target: management_surface("callosum"),
                        prelude: None,
                        request,
                    },
                    budget,
                )
                .await
                .ok()
        })
    }
}

pub(crate) fn supports_relay(catalog: &Value) -> bool {
    use crate::supervisor_catalog::{module_id, modules, provides};

    let mut callosum = modules(catalog)
        .unwrap_or_default()
        .iter()
        .filter(|entry| module_id(entry) == Some("callosum"));
    let capability = callosum.next().and_then(provides).is_some_and(|caps| {
        caps.iter().all(Value::is_string) && caps.iter().any(|cap| cap == STATUS_CAPABILITY)
    });
    capability && callosum.next().is_none()
}

async fn relayed_ends(
    asker: &dyn GrantStateAsker,
    pending: &PendingRemovals,
    limit: Instant,
) -> BTreeSet<CopyKey> {
    let mut ended = BTreeSet::new();
    let remaining = || limit.saturating_duration_since(Instant::now());
    // Keep only one status call in flight per refresh. The direct member queries run
    // independently; even a relay that never answers cannot extend their page deadline.
    let records: Vec<_> = pending.iter().collect();
    for batch in records.chunks(MAX_RELAY_STATUS_RECORDS) {
        let budget = remaining();
        if budget.is_zero() {
            break;
        }
        let result = asker
            .relay_status_by(status_request(batch.iter().map(|(key, _)| *key)), limit)
            .await;
        if let Some(ends) = result.and_then(|reply| parse_status_reply(batch, &reply)) {
            ended.extend(ends);
        }
    }
    ended
}

async fn relay_page(
    asker: &dyn GrantStateAsker,
    pending: &PendingRemovals,
    snapshot: impl Future<
        Output = (
            Vec<ShownGroup>,
            Vec<credentials_core::store::fleet_records::ShownRevokeProbe>,
        ),
    >,
    store: Arc<EncryptedStore>,
    options: RelayRead<'_>,
    limit: Instant,
) -> (BTreeSet<CopyKey>, shown_grant_states::Evidence, bool) {
    let RelayRead {
        clock,
        machine,
        settle,
    } = options;
    let supports = || async {
        let budget = limit.saturating_duration_since(Instant::now());
        !budget.is_zero()
            && timeout_at(limit, asker.relay_catalog(budget))
                .await
                .ok()
                .flatten()
                .as_ref()
                .is_some_and(supports_relay)
    };
    let (ended, (groups, probes), supported) = if pending.is_empty() {
        let (groups, probes) = snapshot.await;
        if groups.is_empty() && probes.is_empty() {
            return Default::default();
        }
        (BTreeSet::new(), (groups, probes), supports().await)
    } else {
        // A slow candidate snapshot cannot defer any of the checked removal requests.
        let (ended, shown) = tokio::join!(
            async {
                if supports().await {
                    Some(relayed_ends(asker, pending, limit).await)
                } else {
                    None
                }
            },
            snapshot
        );
        let supported = ended.is_some();
        (ended.unwrap_or_default(), shown, supported)
    };
    let pending_shown: Vec<_> = groups
        .iter()
        .filter(|group| group.can_query())
        .flat_map(|group| {
            group
                .members()
                .iter()
                .map(|member| member.grant.key.clone())
        })
        .collect();
    let evidence = if probes.is_empty() {
        if supported {
            shown_grant_states::collect(asker, shown_grant_states::batches(groups), machine, limit)
                .await
        } else {
            Default::default()
        }
    } else {
        let (evidence, roster, applied) = shown_grant_states::collect_with_revokes(
            asker,
            &probes,
            groups,
            machine,
            supported,
            u64::try_from(clock()).unwrap_or_default(),
            limit,
        )
        .await;
        if settle {
            let now = u64::try_from(clock()).unwrap_or_default();
            let task = tokio::task::spawn_blocking(move || {
                shown_grant_states::settle(&store, &probes, roster.as_ref(), &applied, now);
            });
            let _ = timeout_at(limit, task).await;
        }
        evidence
    };
    let still_pending = pending.iter().any(|(key, computers)| {
        computers.iter().any(|computer| {
            !ended.contains(&CopyKey {
                key: key.clone(),
                computer: computer.clone(),
            })
        })
    }) || pending_shown.iter().any(|key| {
        evidence.statuses.get(key)
            != Some(&credentials_core::store::fleet_records::ShownStatus::Ended)
    });
    (ended, evidence, still_pending)
}

pub type GrantStateClock = Arc<dyn Fn() -> i64 + Send + Sync>;

struct RelayRead<'a> {
    clock: &'a GrantStateClock,
    machine: Option<&'a str>,
    settle: bool,
}

pub(super) fn wait_limit() -> Instant {
    Instant::now() + Duration::from_millis(GRANT_STATE_WAIT_LIMIT_MS)
}

async fn paired_for_copies(
    asker: &dyn GrantStateAsker,
    limit: Instant,
) -> BTreeMap<String, String> {
    timeout_at(limit, asker.paired()).await.unwrap_or_default()
}

/// Use the same roster as the Secrets page, without refreshing any grant-state reports.
pub(crate) async fn delete_target_roster(
    store: Arc<EncryptedStore>,
    asker: Arc<dyn GrantStateAsker>,
) -> Result<BTreeMap<String, String>, SecretError> {
    let limit = wait_limit();
    let has_copies = tokio::task::spawn_blocking(move || {
        store
            .fleet_secret_inert_listing()
            .map(|listing| !listing.copies.is_empty())
    })
    .await
    .map_err(|_| SecretError::StoreError)?
    .map_err(|_| SecretError::StoreError)?;
    if !has_copies {
        return Ok(BTreeMap::new());
    }
    Ok(paired_for_copies(asker.as_ref(), limit).await)
}

/// The latest report per copy, held only in daemon memory.
pub struct GrantStateCache {
    reports: Mutex<GrantStateReports>,
    updates: watch::Sender<()>,
}

impl Default for GrantStateCache {
    fn default() -> Self {
        Self {
            reports: Mutex::default(),
            updates: watch::channel(()).0,
        }
    }
}

impl GrantStateCache {
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.updates.subscribe()
    }

    fn reports(&self) -> MutexGuard<'_, GrantStateReports> {
        self.reports.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Store a report as if it had arrived at `report.received_at_ms`. Only tests and
    /// recorded samples call it; the daemon stores the answers its own refresh receives.
    #[cfg(any(test, feature = "test-support"))]
    pub fn insert_for_test(&self, key: CopyKey, report: GrantStateReport) {
        self.reports().insert(key, report);
    }

    /// Refresh stale reports for the copies the Secrets page lists and return the reports
    /// for those copies, with the paired computers' fingerprints by machine id. A copy's
    /// computer that isn't paired now is not asked directly. Relayed ends are returned
    /// separately from the cached direct reports and count only for this listing.
    /// Reports for copies that no longer exist are dropped first, so the
    /// map never holds more entries than there are copies. Without an `asker` (no outbound
    /// client yet) nothing is asked and the stored reports are returned as they are.
    pub async fn refresh(
        self: &Arc<Self>,
        store: Arc<EncryptedStore>,
        asker: Option<Arc<dyn GrantStateAsker>>,
        clock: GrantStateClock,
        machine: Option<String>,
    ) -> SecretPage {
        self.read_page(store, asker, clock, machine, true).await.0
    }

    pub(crate) async fn read_page(
        self: &Arc<Self>,
        store: Arc<EncryptedStore>,
        asker: Option<Arc<dyn GrantStateAsker>>,
        clock: GrantStateClock,
        machine: Option<String>,
        settle: bool,
    ) -> (SecretPage, bool) {
        let limit = wait_limit();
        let listing_store = Arc::clone(&store);
        let listing =
            tokio::task::spawn_blocking(move || listing_store.fleet_secret_inert_listing())
                .await
                .ok()
                .and_then(Result::ok);
        let copies = listing.map(|listing| listing.copies).unwrap_or_default();
        let now = clock();
        let listed: BTreeSet<CopyKey> = copies
            .iter()
            .map(|copy| CopyKey {
                computer: copy.target_computer_id.clone(),
                key: copy.key.clone(),
            })
            .collect();
        let mut stale = BTreeMap::<String, Vec<RecordKey>>::new();
        let mut pending = PendingRemovals::new();
        {
            let mut reports = self.reports();
            reports.retain(|key, _| listed.contains(key));
            for copy in &copies {
                let key = CopyKey {
                    computer: copy.target_computer_id.clone(),
                    key: copy.key.clone(),
                };
                let report = reports.get(&key);
                if copy.removed
                    && copy.expires_at_ms.is_none_or(|end| end > now)
                    && report.is_none_or(|report| report.state != ReportedGrantState::Absent)
                {
                    pending
                        .entry(key.key.clone())
                        .or_default()
                        .insert(key.computer.clone());
                }
                // The ordinary list rechecks a pending removal directly, even if the relay
                // reported an end. A watch shares the observation and reuses a fresh report.
                if report.is_none_or(|report| {
                    !report.fresh_at(now)
                        || (settle && copy.removed && report.state != ReportedGrantState::Absent)
                }) {
                    stale.entry(key.computer).or_default().push(key.key);
                }
            }
        }
        let (paired, (relayed_ends, evidence, still_pending)) = if let Some(asker) = asker {
            let checked = async {
                if listed.is_empty() {
                    BTreeMap::new()
                } else {
                    self.refresh_direct(&asker, clock.clone(), stale, limit)
                        .await
                }
            };
            let snapshot = async {
                let store = Arc::clone(&store);
                match machine.clone() {
                    Some(machine) => timeout_at(
                        limit,
                        tokio::task::spawn_blocking(move || {
                            let groups = store
                                .fleet_shown_groups(
                                    Some(&machine),
                                    u64::try_from(now).unwrap_or_default(),
                                )
                                .unwrap_or_default();
                            let probes = store.fleet_shown_revoke_probes().unwrap_or_default();
                            (groups, probes)
                        }),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default(),
                    None => Default::default(),
                }
            };
            tokio::join!(
                checked,
                relay_page(
                    asker.as_ref(),
                    &pending,
                    snapshot,
                    Arc::clone(&store),
                    RelayRead {
                        clock: &clock,
                        machine: machine.as_deref(),
                        settle
                    },
                    limit
                )
            )
        } else {
            Default::default()
        };
        let reports = self
            .reports()
            .iter()
            .filter(|(key, _)| listed.contains(key))
            .map(|(key, report)| (key.clone(), report.clone()))
            .collect();
        (
            SecretPage {
                machine,
                reports,
                paired,
                relayed_ends,
                shown_groups: evidence.groups,
                shown_statuses: evidence.statuses,
            },
            still_pending,
        )
    }

    async fn refresh_direct(
        self: &Arc<Self>,
        asker: &Arc<dyn GrantStateAsker>,
        clock: GrantStateClock,
        stale: BTreeMap<String, Vec<RecordKey>>,
        limit: Instant,
    ) -> BTreeMap<String, String> {
        // Also without a stale report, because the page names each copy's computer.
        let paired = paired_for_copies(asker.as_ref(), limit).await;
        let mut answers = Vec::new();
        for (computer, records) in stale {
            let Some(fingerprint) = paired.get(&computer) else {
                continue;
            };
            for chunk in records.chunks(MAX_GRANT_STATE_RECORDS) {
                let cache = Arc::clone(self);
                let asker = Arc::clone(asker);
                let clock = Arc::clone(&clock);
                let computer = computer.clone();
                let member = format!("{MEMBER_ID_PREFIX}{fingerprint}");
                let chunk = chunk.to_vec();
                answers.push(tokio::spawn(async move {
                    let Some(reply) = asker.ask(member, request_body(&chunk)).await else {
                        return;
                    };
                    let Some(states) = parse_reply(&chunk, &reply) else {
                        return;
                    };
                    let received_at_ms = clock();
                    let mut reports = cache.reports();
                    let mut changed = false;
                    for (key, state, sync, local) in states {
                        let new = GrantStateReport {
                            state,
                            sync,
                            local,
                            received_at_ms,
                        };
                        let old = reports.insert(
                            CopyKey {
                                computer: computer.clone(),
                                key,
                            },
                            new.clone(),
                        );
                        // The newest report for a name supplies its sync state, so even
                        // an identical answer may move ahead of another grant's report.
                        changed |= old.as_ref() != Some(&new);
                    }
                    if changed {
                        cache.updates.send_replace(());
                    }
                }));
            }
        }
        // Dropping a join handle does not stop its task, so an answer that misses
        // this wait is still stored for the next listing.
        let _ = timeout_at(limit, async {
            for answer in answers {
                let _ = answer.await;
            }
        })
        .await;
        paired
    }
}

#[cfg(test)]
#[path = "secret_grant_states_tests.rs"]
mod tests;
