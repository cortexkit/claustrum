//! File consent cards and consume their settlements through the daemon's outbound client.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use credentials_core::{
    agent_secret::SecretError,
    store::{
        grant_card_record_id, AccessAnswer, AccessRequestFiling, BotGrantProposal,
        BotGrantProposalError, EncryptedStore, GrantCardAnswer, GrantCardFilingOutcome,
        StoreOpError, MAX_SUBJECT_NAME_SCALARS,
    },
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use subc_protocol::manifest::is_display_safe_char;
use tokio::{task::JoinHandle, time::Instant};

use crate::{
    federation::{management_surface, OutboundClient, OutboundError, RouteCall},
    recovery_passkey_phone::{self, PhoneRequests, Settlement},
    recovery_transfer::{approval_pass, PeerEvidence},
    secret_phone::approval_clock,
    secret_switch_preflight::APPROVALS_ROUTE,
};

#[path = "access_cingulate_agent_cards.rs"]
mod agent_cards;
#[path = "access_cingulate_card_check.rs"]
pub(crate) mod card_check;
#[path = "access_cingulate_join.rs"]
pub(crate) mod join;
#[path = "terminal_history.rs"]
mod terminal_history;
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

    pub(crate) async fn call_raw(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, OutboundError> {
        self.call_bounded(method, params, CALL_TIMEOUT).await
    }

    pub(crate) async fn transfer_call(
        &self,
        method: &str,
        params: Value,
        deadline: Instant,
    ) -> Result<Value, OutboundError> {
        self.call_bounded(
            method,
            params,
            deadline.saturating_duration_since(Instant::now()),
        )
        .await
    }

    async fn call_bounded(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, OutboundError> {
        self.0
            .call(
                APPROVALS_ROUTE,
                RouteCall {
                    target: management_surface("cingulate"),
                    prelude: None,
                    request: json!({"method": method, "params": params}),
                },
                timeout,
            )
            .await
    }

    async fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Option<T> {
        let body = self.call_raw(method, params).await.ok()?;
        // The outbound client unwraps Response results; an error body can also be
        // returned on that frame type and is not a successful call.
        if body.get("error").is_some() {
            return None;
        }
        serde_json::from_value(body).ok()
    }

    /// `names` is the store to read the subjects' names from, given only when Approvals
    /// accepts them.
    async fn request_grant(
        &self,
        id: &str,
        record_bytes: Vec<u8>,
        payload_bytes: Vec<u8>,
        names: Option<&Arc<EncryptedStore>>,
    ) -> Result<Value, OutboundError> {
        let mut params = json!({
            "kind": "grant", "dedup_key": id,
            "grant": {
                "record_b64url": BASE64_URL_SAFE_NO_PAD.encode(record_bytes),
                "payload_b64url": BASE64_URL_SAFE_NO_PAD.encode(payload_bytes),
            },
        });
        if let Some(store) = names {
            attach_subject_names(store, &mut params).await;
        }
        // No `expires_in_ms`, on a first filing or a refresh: Approvals then expires
        // the card at the record's `deliver_until_ms` and keeps it on refresh. A
        // lifetime computed on this clock could land past that deadline on
        // Approvals' clock, and Approvals refuses such a card.
        self.call_raw("consent.request", params).await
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
        let clock = approval_clock();
        let _ = store_call(store, move |store| {
            store.record_access_filing(&request_id, &card.elicitation_id, clock)
        })
        .await;
        // The caller reports the filing result. A failed store update leaves the id
        // for the next filing or settlement to recover.
        true
    }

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

    /// One page of answers after `since`. The first page of a read may have a cursor behind
    /// `since`: Approvals then went back to an earlier copy of its store, and the vault goes
    /// on from there. Every page after it has to go forward, so that a read always ends.
    async fn answers(&self, since: i64, is_first: bool) -> Option<AnswersPage> {
        let page: AnswersPage = self
            .call("consent.answers", json!({"since": since}))
            .await?;
        let is_final = page.continuation.is_none();
        let goes_on = match page.cursor.cmp(&since) {
            Ordering::Greater => true,
            Ordering::Equal => is_final && page.records.is_empty(),
            Ordering::Less => is_first && (is_final || !page.records.is_empty()),
        };
        (goes_on && page.continuation.is_none_or(|next| next == page.cursor)).then_some(page)
    }

    async fn ack(&self, cursor: i64) -> bool {
        self.call::<Ack>("consent.ack", json!({"cursor": cursor}))
            .await
            .is_some_and(|ack| ack.ok)
    }

    async fn withdraw(&self, elicitation_id: &str) -> bool {
        self.withdraw_record(elicitation_id).await.is_some()
    }

    /// Withdraw a card and return its record. Withdrawing changes nothing about a card that
    /// the person has already answered.
    async fn withdraw_record(&self, elicitation_id: &str) -> Option<WithdrawReply> {
        self.call::<WithdrawReply>(
            "consent.withdraw",
            json!({"elicitation_id": elicitation_id}),
        )
        .await
        .filter(|card| card.elicitation_id == elicitation_id)
    }
}

/// Add `grant.subject_names` to a grant card: what a person calls each bot and saved key in
/// its rows. The names are read again for each filing and only shown; the signed record and
/// payload bytes stay as they are. A card is filed without the member rather than not at all.
async fn attach_subject_names(store: &Arc<EncryptedStore>, params: &mut Value) {
    let grant = params["grant"].clone();
    let names = card_store_call(store, move |store| subject_names(store, &grant)).await;
    if let Ok(Some(names)) = names {
        params["grant"]["subject_names"] = json!(names);
    }
}

/// The name of every bot and saved key in the card's rows by its exact `subject.id`, or
/// `None` when the card has none, offers alternatives, or one of them has no usable name.
fn subject_names(
    store: &EncryptedStore,
    grant: &Value,
) -> Result<Option<BTreeMap<String, String>>, StoreOpError> {
    let Some(ids) = named_subjects(grant) else {
        return Ok(None);
    };
    let mut names = BTreeMap::new();
    for id in ids {
        let name = match id.split_once(':') {
            Some(("github_app", app_id)) => store.bot_name(app_id)?,
            Some(("credential", key_id)) => crate::connectors::saved_key_text(store, key_id)?,
            _ => None,
        };
        let Some(name) = name.filter(|name| valid_subject_name(name)) else {
            return Ok(None);
        };
        names.insert(id, name);
    }
    Ok((!names.is_empty()).then_some(names))
}

/// The distinct ids of the bot and saved-key subjects in the rows of an ordinary or batch
/// grant card. Secrets already carry their name as their id.
fn named_subjects(grant: &Value) -> Option<BTreeSet<String>> {
    if grant.get("alternatives").is_some() {
        return None;
    }
    let entries = match grant.get("records") {
        Some(records) => records.as_array()?.as_slice(),
        None => std::slice::from_ref(grant),
    };
    let mut ids = BTreeSet::new();
    for entry in entries {
        let payload = BASE64_URL_SAFE_NO_PAD
            .decode(entry["payload_b64url"].as_str()?)
            .ok()?;
        let payload: Value = serde_json::from_slice(&payload).ok()?;
        for row in payload["rows"].as_array()? {
            let subject = &row["subject"];
            if matches!(subject["kind"].as_str()?, "bot" | "credential") {
                ids.insert(subject["id"].as_str()?.to_owned());
            }
        }
    }
    Some(ids)
}

/// Approvals refuses a filing with a name outside these bounds.
fn valid_subject_name(name: &str) -> bool {
    (1..=MAX_SUBJECT_NAME_SCALARS).contains(&name.chars().count())
        && name.chars().all(is_display_safe_char)
}

enum GrantFilingReply {
    Filed(String),
    Unknown,
    Failed,
}

impl GrantFilingReply {
    fn from_result(result: Result<Value, OutboundError>) -> Self {
        match result {
            Ok(body) if body.get("error").is_some() => Self::Failed,
            Ok(body) => match serde_json::from_value::<CardId>(body) {
                Ok(card) if !card.elicitation_id.is_empty() => Self::Filed(card.elicitation_id),
                _ => Self::Unknown,
            },
            Err(OutboundError::Unavailable(_)) => Self::Unknown,
            Err(_) => Self::Failed,
        }
    }

    fn outcome(&self) -> GrantCardFilingOutcome<'_> {
        match self {
            Self::Filed(id) => GrantCardFilingOutcome::Filed(id),
            Self::Unknown => GrantCardFilingOutcome::Unknown,
            Self::Failed => GrantCardFilingOutcome::Failed,
        }
    }
}

pub(crate) async fn file_bot_grant_proposal(
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
    proposal: &mut BotGrantProposal,
    deadline: Instant,
) -> Result<(), BotGrantProposalError> {
    phone.wake().notify_one();
    send_bot_grant_proposal(store, outbound, phone, proposal, deadline).await
}

/// [`file_bot_grant_proposal`] without waking the background task that runs [`run_pass`]. A
/// pass that woke its own task would be followed by the next one without a pause.
async fn send_bot_grant_proposal(
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
    proposal: &mut BotGrantProposal,
    deadline: Instant,
) -> Result<(), BotGrantProposalError> {
    // Serialize attempts so a retry reads the feed after, not during, the previous request.
    let Ok(_filing) = tokio::time::timeout_at(deadline, phone.proposal_filing_lock.lock()).await
    else {
        return Ok(());
    };
    let cingulate = Cingulate::new(outbound);
    if !proposal.ended_grant_ids.is_empty() {
        let ended = &proposal.ended_grant_ids;
        // What the deadline cuts off, the background pass repeats.
        let _ = tokio::time::timeout_at(
            deadline,
            withdraw_bot_cards(&cingulate, store, phone, Some(ended), false),
        )
        .await;
    }
    let id = proposal.grant_id.clone();
    let clock = approval_clock();
    let current = proposal_store_call(store, move |store| {
        store.open_bot_grant_proposal(&id, clock())
    })
    .await?;
    let Some(current) = current else {
        return Ok(());
    };
    proposal.card_id = current.card_id;
    if proposal.card_id.is_some() || Instant::now() >= deadline {
        return Ok(());
    }
    let catalog = outbound
        .control_request(
            &json!({"op":"catalog.list"}),
            deadline
                .saturating_duration_since(Instant::now())
                .min(CALL_TIMEOUT),
        )
        .await;
    if !catalog.as_ref().is_ok_and(grant_cards_advertised) {
        return Ok(());
    }
    let names = catalog
        .as_ref()
        .is_ok_and(subject_names_advertised)
        .then_some(store);
    if current.attempted
        && !matches!(
            tokio::time::timeout_at(deadline, read_feed(&cingulate, store, phone, &mut Some(0)),)
                .await,
            Ok(Some(_))
        )
    {
        // The broker only deduplicates open cards; a settled card's result must be read first.
        return Ok(());
    }
    let id = proposal.grant_id.clone();
    let clock = approval_clock();
    let claim = proposal_store_call(store, move |store| {
        if Instant::now() >= deadline {
            return Ok(None);
        }
        store.claim_bot_grant_filing(&id, clock)
    })
    .await?;
    let Some(claim) = claim else {
        return Ok(());
    };
    let result = tokio::time::timeout_at(
        deadline,
        cingulate.request_grant(
            &proposal.grant_id,
            claim.record_bytes,
            claim.payload_bytes,
            names,
        ),
    )
    .await;
    let outcome = result.map_or(GrantFilingReply::Unknown, card_filing_reply);
    let id = proposal.grant_id.clone();
    let clock = approval_clock();
    proposal.card_id = proposal_store_call(store, move |store| {
        store.record_bot_grant_filing(&id, outcome.outcome(), clock)
    })
    .await?;
    Ok(())
}

/// Take back bot cards that were ended without a new card in their place.
pub(crate) async fn take_back_bot_cards(
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
    ended: &[String],
    deadline: Instant,
) {
    if ended.is_empty() {
        return;
    }
    phone.wake().notify_one();
    let cingulate = Cingulate::new(outbound);
    // What the deadline cuts off, the background pass repeats.
    let _ = tokio::time::timeout_at(deadline, async {
        let _filing = phone.proposal_filing_lock.lock().await;
        withdraw_bot_cards(&cingulate, store, phone, Some(ended), false).await;
    })
    .await;
}

/// Withdraw the bot cards that the vault still owes a withdrawal: the named ones, or all.
/// The caller holds `proposal_filing_lock`, so no filing of these cards is in flight, and
/// may stop this at any point: an entry stays until its card is known to be gone or its
/// delivery deadline has passed. `feed_read` says that the feed has just been read.
async fn withdraw_bot_cards(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    only: Option<&[String]>,
    mut feed_read: bool,
) {
    let clock = approval_clock();
    let Ok(entries) =
        proposal_store_call(store, move |store| store.bot_card_withdrawals(clock())).await
    else {
        return;
    };
    for entry in entries {
        if only.is_some_and(|ids| !ids.contains(&entry.grant_id)) {
            continue;
        }
        let card_id = match entry.card_id {
            Some(card_id) => card_id,
            None => {
                // Approvals recognizes a repeated request only while its card is open, so a
                // settled card's result must be read first.
                if !feed_read {
                    if read_feed(cingulate, store, phone, &mut Some(0))
                        .await
                        .is_none()
                    {
                        continue;
                    }
                    feed_read = true;
                }
                let Some(card_id) = find_lost_bot_card(cingulate, store, &entry.grant_id).await
                else {
                    continue;
                };
                card_id
            }
        };
        let Some(record) = cingulate.withdraw_record(&card_id).await else {
            continue;
        };
        // The answer the person gave first counts. The feed brings it and ends the entry.
        if record.state.as_deref() == Some("answered") {
            continue;
        }
        let grant_id = entry.grant_id;
        let _ = proposal_store_call(store, move |store| {
            store.confirm_bot_card_withdrawal(&grant_id, &card_id)
        })
        .await;
    }
}

/// Learn the id of a card whose filing reply was lost, by sending the same request again:
/// Approvals answers it with the open card.
async fn find_lost_bot_card(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    grant_id: &str,
) -> Option<String> {
    let catalog = cingulate
        .0
        .control_request(&json!({"op":"catalog.list"}), CALL_TIMEOUT)
        .await
        .ok()
        .filter(grant_cards_advertised)?;
    let id = grant_id.to_owned();
    let clock = approval_clock();
    let card = proposal_store_call(store, move |store| store.lost_bot_card(&id, clock()))
        .await
        .ok()??;
    let names = subject_names_advertised(&catalog).then_some(store);
    let reply = card_filing_reply(
        cingulate
            .request_grant(grant_id, card.record_bytes, card.payload_bytes, names)
            .await,
    );
    let id = grant_id.to_owned();
    let clock = approval_clock();
    proposal_store_call(store, move |store| {
        store.record_bot_grant_filing(&id, reply.outcome(), clock)
    })
    .await
    .ok()?
}

async fn proposal_store_call<T: Send + 'static>(
    store: &Arc<EncryptedStore>,
    operation: impl FnOnce(&EncryptedStore) -> Result<T, BotGrantProposalError> + Send + 'static,
) -> Result<T, BotGrantProposalError> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || operation(&store))
        .await
        .map_err(|_| BotGrantProposalError::StoreError)?
}

#[derive(Deserialize)]
struct CardId {
    elicitation_id: String,
}

#[derive(Deserialize)]
struct WithdrawReply {
    elicitation_id: String,
    state: Option<String>,
}

#[derive(Deserialize)]
struct Ack {
    ok: bool,
}

#[derive(Deserialize)]
struct AnswersPage {
    records: Vec<Value>,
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
    grant: Option<GrantStatement>,
    settled_at: Option<i64>,
}

#[derive(Deserialize)]
struct Statement {
    statement_b64url: String,
}

#[derive(Deserialize)]
struct GrantStatement {
    record_b64url: Option<String>,
}

enum DecodedStatement {
    Access(Vec<u8>),
    Phone(Vec<u8>),
    Grant(Option<String>),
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
            (Some("grant"), _, _) => Ok(DecodedStatement::Grant(
                self.grant
                    .as_ref()
                    .and_then(|grant| grant.record_b64url.as_ref())
                    .and_then(|record| BASE64_URL_SAFE_NO_PAD.decode(record).ok())
                    .and_then(|record| grant_card_record_id(&record)),
            )),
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
            && self.grant.is_none()
            && self.settled_at.is_some()
    }

    fn as_grant_answer<'a>(
        &'a self,
        statement: &'a DecodedStatement,
    ) -> Option<GrantCardAnswer<'a>> {
        let card_id = &self.elicitation_id;
        let DecodedStatement::Grant(grant_id) = statement else {
            return self
                .tombstone()
                .then_some(GrantCardAnswer::Tombstone { card_id });
        };
        let grant_id = grant_id.as_deref();
        match (self.state.as_str(), self.answered_choice_id.as_deref()) {
            ("answered", Some(choice @ ("allow" | "decline"))) => Some(GrantCardAnswer::Answered {
                card_id,
                grant_id,
                declined: choice == "decline",
            }),
            ("expired", _) => Some(GrantCardAnswer::Expired { card_id, grant_id }),
            ("withdrawn", _) => Some(GrantCardAnswer::Withdrawn { card_id, grant_id }),
            _ => None,
        }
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

async fn card_store_call<T: Send + 'static>(
    store: &Arc<EncryptedStore>,
    operation: impl FnOnce(&EncryptedStore) -> Result<T, StoreOpError> + Send + 'static,
) -> Result<T, StoreOpError> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || operation(&store))
        .await
        .map_err(|error| StoreOpError::Store(error.to_string()))?
}

async fn read_feed(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
) -> Option<bool> {
    read_feed_with_transfer(
        cingulate,
        store,
        phone,
        acknowledged,
        &mut approval_pass::Feed::default(),
    )
    .await
}

async fn read_feed_with_transfer(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
    transfer: &mut approval_pass::Feed,
) -> Option<bool> {
    let _guard = phone.answers_lock.lock().await;
    let mut since = store_call(store, EncryptedStore::access_answers_cursor)
        .await
        .ok()?;
    if *acknowledged != Some(since) && cingulate.ack(since).await {
        *acknowledged = Some(since);
    }
    let mut is_first = true;
    loop {
        let page = cingulate.answers(since, is_first).await?;
        transfer.extend(&page.records);
        is_first = false;
        let is_final = page.continuation.is_none();
        let cursor = page.cursor;
        let clock = approval_clock();
        let phone = Arc::clone(phone);
        store_call(store, move |store| {
            let answers: Vec<AnswerRecord> = page
                .records
                .iter()
                .cloned()
                .map(serde_json::from_value)
                .collect::<Result<_, _>>()
                .map_err(|_| SecretError::StoreError)?;
            let statements = answers
                .iter()
                .map(AnswerRecord::decode_statement)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| SecretError::StoreError)?;
            // Apply phone settlements before the store advances the durable cursor.
            // Re-reading the page is safe: settlements affect only pending entries.
            phone.apply_settlements(
                answers
                    .iter()
                    .zip(&statements)
                    .filter_map(|(record, statement)| record.as_phone_settlement(statement)),
            );
            let records: Vec<_> = answers
                .iter()
                .zip(&statements)
                .filter_map(|(record, statement)| record.as_access_answer(statement))
                .collect();
            let grants: Vec<_> = answers
                .iter()
                .zip(&statements)
                .filter_map(|(record, statement)| record.as_grant_answer(statement))
                .collect();
            store.apply_consent_answers_page_with_agent_cards(
                since,
                cursor,
                is_final,
                (&records, &grants),
                &page.records,
                clock,
            )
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

/// Whether this computer's Approvals reads the switch's re-approval card: grant rows with
/// secret subjects (declared with the alternatives form, as for agent cards), and for two or
/// more records the batch form.
fn switch_card_advertised(catalog: &Value, batch: bool) -> bool {
    let required: &[&str] = if batch {
        &["grant-card-alternatives/v1", "grant-card-batch/v1"]
    } else {
        &["grant-card-alternatives/v1"]
    };
    catalog["modules"].as_array().is_some_and(|modules| {
        modules.iter().any(|entry| {
            entry["module_id"] == "cingulate"
                && entry["capabilities"]["provides"]
                    .as_array()
                    .is_some_and(|provides| {
                        required
                            .iter()
                            .all(|cap| provides.iter().any(|got| got == *cap))
                    })
        })
    })
}

/// A transient refusal or a lost reply may still have filed the card, so it is recorded as
/// unknown, never as a definitive failure.
fn card_filing_reply(result: Result<Value, OutboundError>) -> GrantFilingReply {
    match result {
        Ok(body) if body.pointer("/error/class").and_then(Value::as_str) == Some("transient") => {
            GrantFilingReply::Unknown
        }
        Err(OutboundError::ModuleRefused { refusal, .. })
            if refusal
                .as_ref()
                .is_some_and(|body| body["class"] == "transient") =>
        {
            GrantFilingReply::Unknown
        }
        Err(OutboundError::Refused { .. }) => GrantFilingReply::Unknown,
        result => GrantFilingReply::from_result(result),
    }
}

/// File the re-approval card of a committed secrets switch, from the body fixed when the
/// run was prepared, with its subjects' names added for display. A filing whose reply was lost is retried only after the feed has been
/// read (`feed_read`), and the feed is read again after the retry's reply, so a card that
/// settled meanwhile is recorded and never filed again.
async fn file_switch_card(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
    feed_read: bool,
) {
    let clock = approval_clock();
    if store_call(store, move |store| store.sweep_secret_switch_cards(clock()))
        .await
        .is_err()
    {
        return;
    }
    let clock = approval_clock();
    let Ok(Some(batch)) = store_call(store, move |store| {
        store.secret_switch_card_pending(clock())
    })
    .await
    else {
        return;
    };
    let catalog = cingulate
        .0
        .control_request(&json!({"op":"catalog.list"}), CALL_TIMEOUT)
        .await;
    if !catalog
        .as_ref()
        .is_ok_and(|catalog| switch_card_advertised(catalog, batch))
    {
        return;
    }
    let clock = approval_clock();
    let Ok(Some(mut attempt)) = store_call(store, move |store| {
        store.claim_secret_switch_card_filing(clock(), feed_read)
    })
    .await
    else {
        return;
    };
    if catalog.as_ref().is_ok_and(subject_names_advertised) {
        attach_subject_names(store, &mut attempt.body).await;
    }
    let reply = card_filing_reply(cingulate.call_raw("consent.request", attempt.body).await);
    let card_key = attempt.card_key;
    let recorded = store_call(store, move |store| {
        store.record_secret_switch_card_filing(&card_key, reply.outcome())
    })
    .await;
    if recorded.is_ok() && attempt.retry {
        read_feed(cingulate, store, phone, acknowledged).await;
    }
}

/// A lost filing reply may have left an already visible question. Recover its id with
/// the same dedup key, then take it back before filing the replacement.
async fn withdraw_switch_cards(cingulate: &Cingulate<'_>, store: &Arc<EncryptedStore>) -> bool {
    let clock = approval_clock();
    let Ok(cards) = store_call(store, move |store| {
        store.secret_switch_card_withdrawals(clock())
    })
    .await
    else {
        return false;
    };
    for mut card in cards {
        if card.card_id.is_none() {
            let catalog = cingulate
                .0
                .control_request(&json!({"op":"catalog.list"}), CALL_TIMEOUT)
                .await;
            if catalog.as_ref().is_ok_and(subject_names_advertised) {
                attach_subject_names(store, &mut card.body).await;
            }
            let reply = card_filing_reply(cingulate.call_raw("consent.request", card.body).await);
            let key = card.card_key.clone();
            match reply {
                GrantFilingReply::Filed(ref id) => card.card_id = Some(id.clone()),
                GrantFilingReply::Unknown => return false,
                _ => {}
            }
            if store_call(store, move |store| {
                store.record_secret_switch_card_filing(&key, reply.outcome())
            })
            .await
            .is_err()
            {
                return false;
            }
        }
        if let Some(id) = card.card_id {
            if !cingulate.withdraw(&id).await {
                return false;
            }
            if store_call(store, move |store| {
                store.confirm_secret_switch_card_withdrawal(&card.card_key)
            })
            .await
            .is_err()
            {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
pub(crate) async fn run_pass(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
) -> bool {
    run_pass_with_transfer(cingulate, store, phone, acknowledged, None).await
}

async fn run_pass_with_transfer(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
    transfer: Option<&approval_pass::Pass>,
) -> bool {
    phone.advance();
    let mut feed = transfer.map(approval_pass::Pass::feed).unwrap_or_default();
    let caught_up = read_feed_with_transfer(cingulate, store, phone, acknowledged, &mut feed).await
        == Some(true);
    let (other, transfer) = tokio::join!(
        tend_other_cards(cingulate, store, phone, acknowledged, caught_up),
        async {
            match transfer {
                Some(pass) => pass.run(feed).await,
                None => false,
            }
        },
    );
    other || transfer
}

async fn tend_other_cards(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
    caught_up: bool,
) -> bool {
    if caught_up {
        card_check::run(cingulate, store, phone, acknowledged).await;
    }
    Box::pin(agent_cards::run_pass(
        cingulate,
        store,
        phone,
        acknowledged,
        caught_up,
    ))
    .await;
    let switch_withdrawn = withdraw_switch_cards(cingulate, store).await;
    if switch_withdrawn {
        file_switch_card(cingulate, store, phone, acknowledged, caught_up).await;
    }
    // Every clock here is the wall clock outside tests; recorded samples fix it. Each
    // is captured on this thread, before the store call moves to the blocking pool.
    let clock = approval_clock();
    let swept = store_call(store, move |store| store.sweep_access_requests(clock))
        .await
        .is_ok();
    let clock = approval_clock();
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
    // A call that files or takes back a bot's card right now does this itself. The next pass
    // repeats what is still owed.
    if let Ok(_filing) = phone.proposal_filing_lock.try_lock() {
        let _ = tokio::time::timeout(
            CALL_TIMEOUT,
            withdraw_bot_cards(cingulate, store, phone, None, caught_up),
        )
        .await;
    }
    for id in phone.withdrawals() {
        if cingulate.withdraw(&id).await {
            phone.confirm_withdrawal(&id);
        }
    }
    let clock = approval_clock();
    !caught_up
        || !swept
        || !switch_withdrawn
        || phone.has_work()
        || store_call(store, move |store| store.access_feed_needed(clock))
            .await
            .unwrap_or(true)
}

pub(crate) fn spawn_workers(
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
    peers: &Arc<PeerEvidence>,
) -> [crate::AbortOnDrop; 2] {
    let history = tokio::spawn(terminal_history::run(Arc::clone(store), outbound.clone()));
    let cards = spawn(
        Arc::clone(store),
        outbound.clone(),
        Arc::clone(phone),
        Arc::clone(peers),
    );
    [crate::AbortOnDrop(history), crate::AbortOnDrop(cards)]
}

pub(crate) fn spawn(
    store: Arc<EncryptedStore>,
    outbound: OutboundClient,
    phone: Arc<PhoneRequests>,
    peers: Arc<PeerEvidence>,
) -> JoinHandle<()> {
    let transfer = approval_pass::Pass::new(Arc::clone(&store), outbound.clone(), peers);
    tokio::spawn(async move {
        run_with_transfer(&store, &outbound, &phone, Some(&transfer), |_| {}).await
    })
}

#[cfg(test)]
async fn run(
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
    waiting: impl FnMut(bool),
) {
    run_with_transfer(store, outbound, phone, None, waiting).await;
}

async fn run_with_transfer(
    store: &Arc<EncryptedStore>,
    outbound: &OutboundClient,
    phone: &Arc<PhoneRequests>,
    transfer: Option<&approval_pass::Pass>,
    mut waiting: impl FnMut(bool),
) {
    let cingulate = Cingulate::new(outbound);
    let mut acknowledged = Some(0);
    loop {
        let started = Instant::now();
        let mut next = started + PASS_INTERVAL;
        let active =
            run_pass_with_transfer(&cingulate, store, phone, &mut acknowledged, transfer).await;
        waiting(active);
        if active {
            let now = Instant::now();
            // A tick elapsed during the pass is discarded, not queued behind it.
            if next <= now {
                next = now + PASS_INTERVAL;
            }
            // Approvals hears that nobody waits for a card at that moment, not with the next
            // ordinary pass after it.
            if let Some(unasked) = store.next_unasked_agent_card(started) {
                next = next.min(unasked);
            }
            tokio::select! {
                () = phone.wake().notified() => {},
                () = recovery_wake(transfer) => {},
                () = tokio::time::sleep_until(next) => {},
            }
        } else {
            tokio::select! {
                () = phone.wake().notified() => {},
                () = recovery_wake(transfer) => {},
            }
        }
    }
}

async fn recovery_wake(transfer: Option<&approval_pass::Pass>) {
    match transfer {
        Some(pass) => pass.woken().await,
        None => std::future::pending().await,
    }
}

fn grant_cards_advertised(catalog: &serde_json::Value) -> bool {
    cingulate_provides(catalog, "grant-payload-v2/v1")
}

/// Whether this computer's Approvals accepts `grant.subject_names` on a grant card. An
/// Approvals without the capability refuses a filing that carries the member.
fn subject_names_advertised(catalog: &serde_json::Value) -> bool {
    cingulate_provides(catalog, "grant-subject-names/v1")
}

fn cingulate_provides(catalog: &serde_json::Value, capability: &str) -> bool {
    catalog
        .get("modules")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|modules| {
            modules.iter().any(|entry| {
                entry["module_id"] == "cingulate"
                    && entry
                        .pointer("/capabilities/provides")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|provides| provides.iter().any(|c| c == capability))
            })
        })
}

#[cfg(test)]
#[path = "../../credentials-module/tests/support/access_cingulate.rs"]
mod tests;
