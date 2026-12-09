//! File consent cards and consume their settlements through the daemon's outbound client.

use std::{sync::Arc, time::Duration};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use credentials_core::{
    agent_secret::SecretError,
    store::{AccessAnswer, AccessRequestFiling, EncryptedStore},
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use tokio::{task::JoinHandle, time::Instant};

use crate::{
    federation::{management_surface, OutboundClient, RouteCall},
    recovery_passkey_phone::{self, PhoneRequests, Settlement},
    secret_phone::broker_action_clock,
};
// The module tests below drive the store directly with the wall clock.
#[cfg(test)]
use crate::secret_phone::wall_now_ms;

const CALL_TIMEOUT: Duration = Duration::from_secs(20);
const PASS_INTERVAL: Duration = Duration::from_secs(10);

pub(crate) struct Cingulate<'a>(&'a OutboundClient);

impl<'a> Cingulate<'a> {
    pub(crate) fn new(outbound: &'a OutboundClient) -> Self {
        Self(outbound)
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Option<T> {
        let body = self
            .0
            .call(
                "cingulate-access",
                RouteCall {
                    target: management_surface("cingulate"),
                    prelude: None,
                    request: json!({"method": method, "params": params}),
                },
                CALL_TIMEOUT,
            )
            .await
            .ok()?;
        // The outbound client unwraps Response results; an error body can also be
        // returned on that frame type and is not a successful call.
        if body.get("error").is_some() {
            return None;
        }
        serde_json::from_value(body).ok()
    }

    pub(crate) async fn file(
        &self,
        store: &Arc<EncryptedStore>,
        filing: &AccessRequestFiling,
    ) -> bool {
        let result: Option<CardId> = self
            .call(
                "consent.request",
                json!({
                    "kind": "vault_access",
                    "vault_access": {"statement_b64url": filing.statement_b64url},
                }),
            )
            .await;
        let Some(card) = result.filter(|card| !card.elicitation_id.is_empty()) else {
            return false;
        };
        let request_id = filing.request_id.clone();
        let clock = broker_action_clock();
        let _ = store_call(store, move |store| {
            store.record_access_filing(&request_id, &card.elicitation_id, clock)
        })
        .await;
        // The caller reports the filing result. A failed store update leaves the id
        // for the next filing or settlement to recover.
        true
    }

    // Used by recovery.passkey_phone_request with the time remaining on its deadline.
    #[allow(dead_code)]
    pub(crate) async fn file_phone(
        &self,
        filing: recovery_passkey_phone::Filing,
        deadline: Instant,
    ) -> Result<recovery_passkey_phone::Request, recovery_passkey_phone::Refusal> {
        if Instant::now() >= deadline {
            return filing.complete(None, deadline);
        }
        let params = json!({
            "kind": "vault_recovery_passkey",
            "vault_recovery_passkey": {"statement_b64url": filing.statement_b64url},
        });
        let result =
            tokio::time::timeout_at(deadline, self.call::<CardId>("consent.request", params))
                .await
                .ok()
                .flatten()
                .filter(|card| !card.elicitation_id.is_empty());
        filing.complete(result.map(|card| card.elicitation_id), deadline)
    }

    async fn answers(&self, since: i64) -> Option<AnswersPage> {
        let page: AnswersPage = self
            .call("consent.answers", json!({"since": since}))
            .await?;
        if page
            .continuation
            .is_some_and(|next| next != page.cursor || next <= since)
            || page.cursor < since
            || (page.cursor == since && !page.records.is_empty())
        {
            return None;
        }
        Some(page)
    }

    async fn ack(&self, cursor: i64) -> bool {
        self.call::<Ack>("consent.ack", json!({"cursor": cursor}))
            .await
            .is_some_and(|ack| ack.ok)
    }

    async fn withdraw(&self, elicitation_id: &str) -> bool {
        self.call::<CardId>(
            "consent.withdraw",
            json!({"elicitation_id": elicitation_id}),
        )
        .await
        .is_some_and(|card| card.elicitation_id == elicitation_id)
    }
}

#[derive(Deserialize)]
struct CardId {
    elicitation_id: String,
}

#[derive(Deserialize)]
struct Ack {
    ok: bool,
}

#[derive(Deserialize)]
struct AnswersPage {
    records: Vec<AnswerRecord>,
    cursor: i64,
    continuation: Option<i64>,
}

#[derive(Deserialize)]
struct AnswerRecord {
    elicitation_id: String,
    state: String,
    kind: Option<String>,
    answered_choice_id: Option<String>,
    vault_access: Option<Statement>,
    vault_recovery_passkey: Option<Statement>,
    settled_at: Option<i64>,
}

#[derive(Deserialize)]
struct Statement {
    statement_b64url: String,
}

enum DecodedStatement {
    Access(Vec<u8>),
    Phone(Vec<u8>),
    None,
}

impl AnswerRecord {
    fn decode_statement(&self) -> Result<DecodedStatement, base64::DecodeError> {
        match (
            self.kind.as_deref(),
            &self.vault_access,
            &self.vault_recovery_passkey,
        ) {
            (Some("vault_access"), Some(statement), _) => BASE64_URL_SAFE_NO_PAD
                .decode(&statement.statement_b64url)
                .map(DecodedStatement::Access),
            (Some("vault_recovery_passkey"), _, Some(statement)) => BASE64_URL_SAFE_NO_PAD
                .decode(&statement.statement_b64url)
                .map(DecodedStatement::Phone),
            _ => Ok(DecodedStatement::None),
        }
    }

    fn declined(&self) -> bool {
        self.state == "answered" && self.answered_choice_id.as_deref() == Some("decline")
    }

    fn tombstone(&self) -> bool {
        // Only a bodiless expiry can match a request by id alone.
        self.state == "expired"
            && self.kind.is_none()
            && self.vault_access.is_none()
            && self.vault_recovery_passkey.is_none()
            && self.settled_at.is_some()
    }

    fn as_access_answer<'a>(&'a self, statement: &'a DecodedStatement) -> Option<AccessAnswer<'a>> {
        match statement {
            DecodedStatement::Access(statement_bytes) => Some(AccessAnswer::Settled {
                elicitation_id: &self.elicitation_id,
                statement_bytes,
                declined: self.declined(),
            }),
            _ if self.tombstone() => Some(AccessAnswer::Tombstone {
                elicitation_id: &self.elicitation_id,
            }),
            _ => None,
        }
    }

    fn as_phone_settlement<'a>(
        &'a self,
        statement: &'a DecodedStatement,
    ) -> Option<Settlement<'a>> {
        match statement {
            DecodedStatement::Phone(bytes) if self.declined() => Some(Settlement::Declined(bytes)),
            _ if self.tombstone() => Some(Settlement::Tombstone(&self.elicitation_id)),
            _ => None,
        }
    }
}

async fn store_call<T: Send + 'static>(
    store: &Arc<EncryptedStore>,
    operation: impl FnOnce(&EncryptedStore) -> Result<T, SecretError> + Send + 'static,
) -> Result<T, SecretError> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || operation(&store))
        .await
        .map_err(|_| SecretError::StoreError)?
}

// Only the store cursor is durable. A restarted task re-acks a nonzero stored
// cursor before polling, in case the prior task stopped between commit and ack.
async fn read_feed(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
) -> Option<bool> {
    let mut since = store_call(store, EncryptedStore::access_answers_cursor)
        .await
        .ok()?;
    if *acknowledged != Some(since) && cingulate.ack(since).await {
        *acknowledged = Some(since);
    }
    loop {
        let page = cingulate.answers(since).await?;
        let is_final = page.continuation.is_none();
        let cursor = page.cursor;
        let clock = broker_action_clock();
        let phone = Arc::clone(phone);
        store_call(store, move |store| {
            let statements = page
                .records
                .iter()
                .map(AnswerRecord::decode_statement)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| SecretError::StoreError)?;
            // Apply phone settlements before the store advances the durable cursor.
            // Re-reading the page is safe: settlements affect only pending entries.
            phone.apply_settlements(
                page.records
                    .iter()
                    .zip(&statements)
                    .filter_map(|(record, statement)| record.as_phone_settlement(statement)),
            );
            let records: Vec<_> = page
                .records
                .iter()
                .zip(&statements)
                .filter_map(|(record, statement)| record.as_access_answer(statement))
                .collect();
            store.apply_access_answers_page(since, cursor, is_final, &records, clock)
        })
        .await
        .ok()?;

        let acked = cingulate.ack(cursor).await;
        *acknowledged = acked.then_some(cursor);
        if is_final {
            return Some(acked);
        }
        // The decoder checked that continuation equals the cursor just committed.
        since = cursor;
    }
}

async fn run_pass(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
) -> bool {
    phone.advance();
    let caught_up = read_feed(cingulate, store, phone, acknowledged).await == Some(true);
    // Every clock here is the wall clock outside tests; recorded samples fix it. Each
    // is captured on this thread, before the store call moves to the blocking pool.
    let clock = broker_action_clock();
    let swept = store_call(store, move |store| store.sweep_access_requests(clock))
        .await
        .is_ok();
    let clock = broker_action_clock();
    if let Ok(filings) = store_call(store, move |store| store.access_filing_candidates(clock)).await
    {
        for filing in &filings {
            cingulate.file(store, filing).await;
        }
    }
    if let Ok(withdrawals) = store_call(store, EncryptedStore::access_withdrawals).await {
        for withdrawal in withdrawals {
            if cingulate.withdraw(&withdrawal.elicitation_id).await {
                let _ = store_call(store, move |store| {
                    store
                        .close_access_withdrawal(&withdrawal.request_id, &withdrawal.elicitation_id)
                })
                .await;
            }
        }
    }
    for id in phone.withdrawals() {
        if cingulate.withdraw(&id).await {
            phone.confirm_withdrawal(&id);
        }
    }
    let clock = broker_action_clock();
    !caught_up
        || !swept
        || phone.has_work()
        || store_call(store, move |store| store.access_feed_needed(clock))
            .await
            .unwrap_or(true)
}

pub(crate) fn spawn(
    store: Arc<EncryptedStore>,
    outbound: OutboundClient,
    phone: Arc<PhoneRequests>,
) -> JoinHandle<()> {
    tokio::spawn(async move { run(&store, &outbound, &phone, |_| {}).await })
}

async fn run(
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
    mut waiting: impl FnMut(bool),
) {
    let cingulate = Cingulate::new(outbound);
    let mut acknowledged = Some(0);
    loop {
        let mut next = Instant::now() + PASS_INTERVAL;
        let active = run_pass(&cingulate, store, phone, &mut acknowledged).await;
        waiting(active);
        if active {
            let now = Instant::now();
            // A tick elapsed during the pass is discarded, not queued behind it.
            if next <= now {
                next = now + PASS_INTERVAL;
            }
            tokio::select! {
                () = phone.wake().notified() => {},
                () = tokio::time::sleep_until(next) => {},
            }
        } else {
            phone.wake().notified().await;
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/access_cingulate.rs"]
mod tests;
