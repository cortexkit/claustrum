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
    federation::MEMBER_ID_PREFIX,
    store::{
        fleet_records::{
            CopyKey, GrantStateReport, GrantStateReports, RecordKey, ReportedGrantState,
            MAX_GRANT_STATE_RECORDS,
        },
        EncryptedStore,
    },
};
use serde_json::{json, Value};

use super::{
    hub_binding::computers_by_machine, ingress::OP_SECRET_GRANT_STATES, management_surface,
    remote_read::fed_provider_module, OutboundClient, RouteCall,
};

/// THRESHOLD: the longest one `secret.list` waits, in total, for the targets' answers.
pub const GRANT_STATE_WAIT_LIMIT_MS: u64 = 2_000;

/// How long one asked target may take before its answer is given up. It is longer than the
/// listing's wait so that a late answer still reaches the next listing.
const GRANT_STATE_ANSWER_DEADLINE: Duration = Duration::from_secs(10);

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

/// How the refresh reaches the paired computers' vaults. `ask` sends one request and
/// returns its reply body, or `None` when no usable reply came back.
pub trait GrantStateAsker: Send + Sync {
    /// The computers paired now: pairing fingerprint by machine id.
    fn paired(&self) -> Pin<Box<dyn Future<Output = BTreeMap<String, String>> + Send>>;

    fn ask(
        &self,
        member: String,
        request: Value,
    ) -> Pin<Box<dyn Future<Output = Option<Value>> + Send>>;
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
}

pub type GrantStateClock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The latest report per copy, held only in daemon memory.
#[derive(Default)]
pub struct GrantStateCache {
    reports: Mutex<GrantStateReports>,
}

impl GrantStateCache {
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
    /// computer that isn't paired now is not asked.
    /// Reports for copies that no longer exist are dropped first, so the
    /// map never holds more entries than there are copies. Without an `asker` (no outbound
    /// client yet) nothing is asked and the stored reports are returned as they are.
    pub async fn refresh(
        self: &Arc<Self>,
        store: Arc<EncryptedStore>,
        asker: Option<Arc<dyn GrantStateAsker>>,
        clock: GrantStateClock,
    ) -> (GrantStateReports, BTreeMap<String, String>) {
        let limit = tokio::time::Instant::now() + Duration::from_millis(GRANT_STATE_WAIT_LIMIT_MS);
        let listing = tokio::task::spawn_blocking(move || store.fleet_secret_inert_listing())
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
        {
            let mut reports = self.reports();
            reports.retain(|key, _| listed.contains(key));
            for copy in &copies {
                let key = CopyKey {
                    computer: copy.target_computer_id.clone(),
                    key: copy.key.clone(),
                };
                // The page says `removed` only once the target reports the grant gone, so a
                // removed copy is asked about on every listing until it does.
                if reports.get(&key).is_none_or(|report| {
                    !report.fresh_at(now)
                        || (copy.removed && report.state != ReportedGrantState::Absent)
                }) {
                    stale.entry(key.computer).or_default().push(key.key);
                }
            }
        }
        let mut paired = BTreeMap::new();
        if let Some(asker) = asker.filter(|_| !listed.is_empty()) {
            // Also without a stale report, because the page names each copy's computer.
            paired = tokio::time::timeout_at(limit, asker.paired())
                .await
                .unwrap_or_default();
            let mut answers = Vec::new();
            for (computer, records) in stale {
                let Some(fingerprint) = paired.get(&computer) else {
                    continue;
                };
                for chunk in records.chunks(MAX_GRANT_STATE_RECORDS) {
                    let cache = Arc::clone(self);
                    let asker = Arc::clone(&asker);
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
                        for (key, state, sync, local) in states {
                            reports.insert(
                                CopyKey {
                                    computer: computer.clone(),
                                    key,
                                },
                                GrantStateReport {
                                    state,
                                    sync,
                                    local,
                                    received_at_ms,
                                },
                            );
                        }
                    }));
                }
            }
            // Dropping a join handle does not stop its task, so an answer that misses
            // this wait is still stored for the next listing.
            let _ = tokio::time::timeout_at(limit, async {
                for answer in answers {
                    let _ = answer.await;
                }
            })
            .await;
        }
        let reports = self
            .reports()
            .iter()
            .filter(|(key, _)| listed.contains(key))
            .map(|(key, report)| (key.clone(), report.clone()))
            .collect();
        (reports, paired)
    }
}

#[cfg(test)]
#[path = "secret_grant_states_tests.rs"]
mod tests;
