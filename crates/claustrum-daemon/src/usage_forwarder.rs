//! Best-effort, memory-only relay of grant-checked quota readings to insula.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::Notify;

use crate::federation::{management_surface, OutboundClient, RouteCall};

pub(crate) const MAX_USAGE_READING_BYTES: usize = 15_360;
/// How many readings one call carries. A full batch goes out at once.
pub(crate) const MAX_USAGE_BATCH: usize = 16;
/// How many logins may have a reading waiting. All logins of a large vault can report in the
/// same second, and their readings wait here until the batches before them are sent. Bodies
/// of the largest size would take 4 MB; the usual ones are far smaller.
pub(crate) const MAX_PENDING_USAGE: usize = 256;
/// How long an incomplete batch waits for more readings, and how long to wait before the
/// next batch after one that could not be delivered.
pub(crate) const USAGE_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
pub(crate) const USAGE_DELIVERY_DEADLINE: Duration = Duration::from_secs(2);
/// Insula chooses the reasons for which it ignores a reading, and the health report shows
/// them until the vault restarts. So only this many different ones get a count of their own,
/// and only up to this length. The rest are counted together as [`OTHER_REASONS`].
pub(crate) const MAX_IGNORED_REASONS: usize = 16;
pub(crate) const MAX_IGNORED_REASON_BYTES: usize = 64;
pub(crate) const OTHER_REASONS: &str = "other";

pub(crate) fn valid_reading(reading: &Value) -> bool {
    reading.as_object().is_some_and(|object| {
        !object.contains_key("credentialId")
            && !object.contains_key("vouched")
            && serde_json::to_vec(reading).is_ok_and(|bytes| bytes.len() <= MAX_USAGE_READING_BYTES)
    })
}

pub(crate) fn vouched_row(
    mut reading: Map<String, Value>,
    credential_id: &str,
    kind: &str,
    principal_id: &str,
) -> Value {
    reading.insert("credentialId".into(), json!(credential_id));
    reading.insert(
        "vouched".into(),
        json!({"principal": format!("{kind}:{principal_id}"), "credentialId": credential_id}),
    );
    Value::Object(reading)
}

#[derive(Default)]
struct State {
    pending: VecDeque<Value>,
    forwarded: u64,
    dropped: u64,
    ignored: BTreeMap<String, u64>,
    ignored_for_other_reasons: u64,
}

impl State {
    fn count_ignored(&mut self, reason: String) {
        let own_count = reason != OTHER_REASONS
            && reason.len() <= MAX_IGNORED_REASON_BYTES
            && (self.ignored.len() < MAX_IGNORED_REASONS || self.ignored.contains_key(&reason));
        if own_count {
            *self.ignored.entry(reason).or_default() += 1;
        } else {
            self.ignored_for_other_reasons += 1;
        }
    }
}

#[derive(Default)]
pub(crate) struct UsageForwarder {
    state: Mutex<State>,
    /// Signalled while at least one full batch is waiting.
    batch_full: Notify,
}

#[derive(Deserialize)]
pub(crate) struct ObserveReply {
    accepted: usize,
    ignored: Vec<Ignored>,
}

#[derive(Deserialize)]
struct Ignored {
    reason: String,
}

pub(crate) fn decode_reply(reply: Value) -> Result<ObserveReply, serde_json::Error> {
    // OutboundClient unwraps result; accepting the envelope also lets contract vectors
    // exercise this decoder without duplicating transport normalization in the test.
    serde_json::from_value(reply.get("result").cloned().unwrap_or(reply))
}

fn older(incoming: &Value, pending: &Value) -> bool {
    let (Some(incoming), Some(pending)) = (
        incoming.get("observedAtMs").and_then(Value::as_number),
        pending.get("observedAtMs").and_then(Value::as_number),
    ) else {
        // Missing/non-numeric timestamps are still delivered for insula to judge.
        return false;
    };
    if let (Some(a), Some(b)) = (incoming.as_i64(), pending.as_i64()) {
        return a < b;
    }
    if let (Some(a), Some(b)) = (incoming.as_u64(), pending.as_u64()) {
        return a < b;
    }
    incoming.as_f64() < pending.as_f64()
}

impl UsageForwarder {
    pub(crate) fn enqueue(&self, mut row: Value) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = state
            .pending
            .iter()
            .position(|pending| pending["credentialId"] == row["credentialId"])
        {
            state.dropped += 1;
            if let Some(previous) = state
                .pending
                .remove(index)
                .filter(|previous| older(&row, previous))
            {
                row = previous;
            }
        } else if state.pending.len() == MAX_PENDING_USAGE {
            // Evict the least recently received credential so every admitted report
            // can be queued without waiting for a network operation or free capacity.
            state.pending.pop_front();
            state.dropped += 1;
        }
        state.pending.push_back(row);
        if state.pending.len() >= MAX_USAGE_BATCH {
            self.batch_full.notify_one();
        }
    }

    pub(crate) fn metrics(&self) -> Value {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut reasons = json!(state.ignored);
        if state.ignored_for_other_reasons > 0 {
            reasons[OTHER_REASONS] = json!(state.ignored_for_other_reasons);
        }
        json!({
            "usageForwardedRows": state.forwarded,
            "usageDroppedRows": state.dropped,
            "usageIgnoredReasons": reasons,
        })
    }

    /// Count one batch, and say whether insula took it.
    pub(crate) fn record_reply(&self, rows: usize, reply: Option<ObserveReply>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match reply {
            Some(reply) if reply.accepted.checked_add(reply.ignored.len()) == Some(rows) => {
                state.forwarded += rows as u64;
                for ignored in reply.ignored {
                    state.count_ignored(ignored.reason);
                }
                true
            }
            _ => {
                state.dropped += rows as u64;
                false
            }
        }
    }

    /// Take the next batch if at least `at_least` readings are waiting.
    fn take_batch(&self, at_least: usize) -> Option<Vec<Value>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let waiting = state.pending.len();
        (waiting >= at_least).then(|| {
            state
                .pending
                .drain(..waiting.min(MAX_USAGE_BATCH))
                .collect()
        })
    }

    /// Send every full batch, one after the other. `false` when one could not be delivered;
    /// the readings behind it stay in the queue, where newer ones can still replace them.
    async fn flush_full(&self, client: &OutboundClient) -> bool {
        while let Some(rows) = self.take_batch(MAX_USAGE_BATCH) {
            if !self.deliver(client, rows).await {
                return false;
            }
        }
        true
    }

    /// Send everything that is waiting, also an incomplete batch.
    pub(crate) async fn flush(&self, client: &OutboundClient) -> bool {
        if !self.flush_full(client).await {
            return false;
        }
        match self.take_batch(1) {
            Some(rows) => self.deliver(client, rows).await,
            None => true,
        }
    }

    async fn deliver(&self, client: &OutboundClient, rows: Vec<Value>) -> bool {
        // Never hold the queue lock over I/O: reads and reports must not inherit an
        // insula deadline. The rows of a batch are discarded even if its delivery fails.
        let count = rows.len();
        let reply = client
            .call(
                "insula-usage",
                RouteCall {
                    target: management_surface("insula"),
                    prelude: None,
                    request: json!({"method": "usage.observe", "params": {"observations": rows}}),
                },
                USAGE_DELIVERY_DEADLINE,
            )
            .await
            .ok()
            .and_then(|reply| decode_reply(reply).ok());
        self.record_reply(count, reply)
    }

    pub(crate) fn spawn(self: Arc<Self>, client: OutboundClient) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut cadence = tokio::time::interval_at(
                tokio::time::Instant::now() + USAGE_FLUSH_INTERVAL,
                USAGE_FLUSH_INTERVAL,
            );
            cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut delivered = true;
            loop {
                // While insula can't be reached, each attempt costs a batch. Only the cadence
                // starts one then, however many readings come in.
                delivered = tokio::select! {
                    biased;
                    _ = cadence.tick() => self.flush(&client).await,
                    () = self.batch_full.notified(), if delivered => {
                        self.flush_full(&client).await
                    }
                };
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn pending(&self) -> Vec<Value> {
        self.state.lock().unwrap().pending.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_usage_reading_refreshes_eviction_order_without_replacing_the_payload() {
        let forwarder = UsageForwarder::default();
        for id in 0..MAX_PENDING_USAGE {
            forwarder.enqueue(json!({"credentialId": id, "observedAtMs": 10}));
        }
        forwarder.enqueue(json!({"credentialId": 0, "observedAtMs": 9}));
        forwarder.enqueue(json!({"credentialId": MAX_PENDING_USAGE, "observedAtMs": 11}));

        let pending = forwarder.pending();
        assert_eq!(pending.len(), MAX_PENDING_USAGE);
        assert_eq!(
            pending[MAX_PENDING_USAGE - 2],
            json!({"credentialId": 0, "observedAtMs": 10})
        );
        assert!(!pending.iter().any(|row| row["credentialId"] == 1));
    }
}
