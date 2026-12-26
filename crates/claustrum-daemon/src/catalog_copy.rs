//! Background reads of the optional Model Catalog. Listings use only the store and
//! Model Catalog's trust file.

use std::{future::Future, sync::Arc, time::Duration};

use credentials_core::{
    admin_ops::AdminOpBody,
    catalog_trust::TrustFile,
    charge_basis::{CatalogClaim, CatalogCopy, CatalogTimelines},
    store::{EncryptedStore, StoreOpError},
};
use fusiform_protocol::{CatalogTrustState, CatalogTrustStatus};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::federation::{OutboundClient, OutboundError, RouteCall};
use subc_protocol::RouteTarget;

const POLL_INTERVAL: Duration = Duration::from_secs(60);
const CALL_DEADLINE: Duration = Duration::from_secs(2);
const TRUST_FILE_INTERVAL: Duration = Duration::from_secs(1);
const CATALOG_COPY_REFRESH_LIMIT_MS: u64 = 24 * 60 * 60 * 1_000;

#[derive(Deserialize)]
struct Status {
    rates_version: u64,
    trust: Option<CatalogTrustStatus>,
}

fn decode_status(reply: Value) -> Option<Status> {
    // Only an absent `trust` identifies an older Model Catalog; `null` says nothing.
    if reply.get("trust").is_some_and(Value::is_null) {
        return None;
    }
    Status::deserialize(reply).ok()
}

/// The trust period a reply was read under, or `None` from an older Model Catalog.
fn decode_trust_id(reply: &Value) -> Result<Option<String>, &'static str> {
    match reply.get("trust_id") {
        None => Ok(None),
        Some(Value::String(id)) => Ok(Some(id.clone())),
        Some(_) => Err(INVALID_PRICES),
    }
}

#[derive(Deserialize)]
struct Prices {
    #[serde(rename = "resolved_at_ms")]
    _resolved_at_ms: i64,
    tier_vocabulary: String,
    unit_policy: String,
    prices: Vec<PriceRow>,
    charge_basis: Vec<MethodClaim>,
    plan_charge_basis: Vec<PlanClaim>,
    #[serde(rename = "quota_pools")]
    _quota_pools: Option<Vec<QuotaPool>>,
    #[serde(rename = "service_tier_models")]
    _service_tier_models: Option<Vec<ServiceTierModels>>,
}

#[derive(Deserialize)]
struct MethodClaim {
    auth_method: String,
    #[serde(flatten)]
    claim: Claim,
}

#[derive(Deserialize)]
struct PlanClaim {
    tier: String,
    #[serde(flatten)]
    claim: Claim,
}

#[derive(Deserialize)]
struct Claim {
    provider_id: String,
    basis: String,
    established_at_ms: u64,
    until_ms: Option<u64>,
    #[serde(rename = "review_by_ms")]
    _review_by_ms: Option<u64>,
    source: Source,
}

#[derive(Deserialize)]
struct Source {
    #[serde(rename = "ref")]
    reference: String,
    quote: String,
    #[serde(rename = "note")]
    _note: Option<String>,
}

impl Claim {
    fn into_claim(self, key: String) -> Option<CatalogClaim> {
        (!self.source.reference.trim().is_empty() && !self.source.quote.trim().is_empty())
            .then_some(CatalogClaim {
                provider_id: self.provider_id,
                key,
                basis: self.basis,
                established_at_ms: self.established_at_ms,
                until_ms: self.until_ms,
            })
    }
}

fn decode_prices(reply: Value) -> Option<CatalogTimelines> {
    let reply = Prices::deserialize(reply).ok()?;
    if reply.tier_vocabulary.trim().is_empty()
        || reply.unit_policy.trim().is_empty()
        || !reply.prices.iter().all(PriceRow::valid)
    {
        return None;
    }
    let plan = reply
        .plan_charge_basis
        .into_iter()
        .map(|plan| plan.claim.into_claim(plan.tier))
        .collect::<Option<_>>()?;
    let method = reply
        .charge_basis
        .into_iter()
        .map(|method| method.claim.into_claim(method.auth_method))
        .collect::<Option<_>>()?;
    CatalogTimelines::new(plan, method)
}

// Price and entitlement data are checked as part of the promised reply, then
// discarded. They are never used as evidence for a charge basis.
#[derive(Deserialize)]
struct PriceRow {
    provider_id: String,
    tier: String,
    price: Option<Price>,
    refusal_reason: Option<String>,
    #[serde(rename = "provider_name")]
    _provider_name: Option<String>,
    #[serde(rename = "name")]
    _name: Option<String>,
    #[serde(rename = "charge_basis")]
    _charge_basis: Option<String>,
    #[serde(rename = "boundary_at_ms")]
    _boundary_at_ms: u64,
    #[serde(rename = "established_by")]
    _established_by: String,
    #[serde(rename = "established_at_ms")]
    _established_at_ms: u64,
    #[serde(rename = "review_by_ms")]
    _review_by_ms: u64,
    #[serde(rename = "source_ref")]
    _source_ref: String,
    #[serde(rename = "quota_value")]
    _quota_value: Option<QuotaValue>,
    #[serde(rename = "service_tiers")]
    _service_tiers: Option<ServiceTiers>,
    #[serde(rename = "concurrency")]
    _concurrency: Option<Concurrency>,
}

impl PriceRow {
    fn valid(&self) -> bool {
        !self.provider_id.trim().is_empty()
            && !self.tier.trim().is_empty()
            && match (&self.price, &self.refusal_reason) {
                (Some(_), None) => true,
                (None, Some(reason)) => !reason.trim().is_empty(),
                _ => false,
            }
    }
}

#[derive(Deserialize)]
struct Price {
    #[serde(rename = "minor_units")]
    _minor_units: u64,
    #[serde(rename = "exponent")]
    _exponent: u64,
    #[serde(rename = "currency")]
    _currency: String,
    #[serde(rename = "period")]
    _period: String,
}

#[derive(Deserialize)]
struct Decimal {
    #[serde(rename = "units")]
    _units: u64,
    #[serde(rename = "exponent")]
    _exponent: u64,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum QuotaValue {
    Measured {
        #[serde(rename = "low")]
        _low: Decimal,
        #[serde(rename = "high")]
        _high: Decimal,
        #[serde(rename = "basis")]
        _basis: String,
        #[serde(rename = "token_mix")]
        _token_mix: String,
        #[serde(rename = "as_of_ms")]
        _as_of_ms: u64,
        #[serde(flatten)]
        _provenance: Provenance,
    },
    NotEstablished {
        #[serde(rename = "refusal_reason")]
        _refusal_reason: String,
        #[serde(rename = "review_by_ms")]
        _review_by_ms: u64,
    },
}

#[derive(Deserialize)]
struct Provenance {
    #[serde(rename = "source_ref")]
    _source_ref: String,
    #[serde(rename = "established_by")]
    _established_by: String,
    #[serde(rename = "review_by_ms")]
    _review_by_ms: u64,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum ServiceTiers {
    Established {
        #[serde(rename = "tiers")]
        _tiers: Vec<ServiceTier>,
        #[serde(rename = "established_at_ms")]
        _established_at_ms: u64,
        #[serde(flatten)]
        _provenance: Provenance,
    },
    NotEstablished {
        #[serde(rename = "refusal_reason")]
        _refusal_reason: String,
        #[serde(rename = "review_by_ms")]
        _review_by_ms: u64,
    },
}

#[derive(Deserialize)]
struct ServiceTier {
    #[serde(rename = "tier")]
    _tier: String,
    #[serde(flatten)]
    _rates: ServiceTierRates,
}

#[derive(Deserialize)]
struct ServiceTierRates {
    #[serde(rename = "included_usage_rate")]
    _included_usage_rate: Decimal,
    #[serde(rename = "credit_rate")]
    _credit_rate: Option<Decimal>,
}

#[derive(Deserialize)]
struct QuotaPool {
    #[serde(rename = "pool_id")]
    _pool_id: String,
    #[serde(flatten)]
    _models: SourcedModels,
}

#[derive(Deserialize)]
struct ServiceTierModels {
    #[serde(rename = "tier")]
    _tier: String,
    #[serde(rename = "mode")]
    _mode: String,
    #[serde(flatten)]
    _rates: ServiceTierRates,
    #[serde(flatten)]
    _models: SourcedModels,
}

#[derive(Deserialize)]
struct SourcedModels {
    #[serde(rename = "provider_id")]
    _provider_id: String,
    #[serde(rename = "models")]
    _models: Vec<String>,
    #[serde(flatten)]
    _evidence: Evidence,
}

#[derive(Deserialize)]
struct Evidence {
    #[serde(rename = "source_ref")]
    _source_ref: String,
    #[serde(rename = "quote")]
    _quote: String,
    #[serde(rename = "established_at_ms")]
    _established_at_ms: u64,
    #[serde(rename = "review_by_ms")]
    _review_by_ms: u64,
}

#[derive(Deserialize)]
struct Concurrency {
    #[serde(rename = "limit")]
    _limit: u64,
    #[serde(rename = "scope")]
    _scope: String,
    #[serde(rename = "per_model")]
    _per_model: Option<std::collections::BTreeMap<String, u64>>,
    #[serde(flatten)]
    _evidence: Evidence,
}

/// A failed call, reduced to the one difference the poller acts on.
pub(crate) trait CallFailure {
    /// Model Catalog refused because its catalog was withdrawn. Every other failure is
    /// an outage and changes nothing about data that is still trusted.
    fn withdrawn(&self) -> bool;
}

impl CallFailure for OutboundError {
    fn withdrawn(&self) -> bool {
        matches!(self, Self::ModuleRefused { code, .. } if code == "catalog_withdrawn")
    }
}

const WITHDRAWN: &str = "Model Catalog withdrew its data";
const TRUST_CHANGED: &str = "catalog trust changed during the read";
const TRUST_NOT_RECORDED: &str = "could not record the catalog trust state";
const INVALID_PRICES: &str = "invalid plan.prices reply";

/// Read the trust file off the async runtime. A withdrawal found there is stored too.
async fn recheck_trust(store: &Arc<EncryptedStore>) -> Result<(TrustFile, u64), &'static str> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || store.recheck_catalog_trust())
        .await
        .map_err(|_| "catalog trust check did not finish")
}

/// Stop using the saved copy because a reply said it was withdrawn.
fn withdraw(store: &EncryptedStore) -> &'static str {
    withdrawal_reason(store.withdraw_catalog_copy())
}

fn withdrawal_reason(recorded: Result<(), StoreOpError>) -> &'static str {
    match recorded {
        Ok(()) => WITHDRAWN,
        Err(_) => "could not record the catalog withdrawal",
    }
}

fn call_failed(
    store: &EncryptedStore,
    failure: &impl CallFailure,
    reason: &'static str,
) -> &'static str {
    if failure.withdrawn() {
        withdraw(store)
    } else {
        reason
    }
}

/// A reply named a trust period although the trust file is missing. An older service's
/// data may no longer be used, and there is no file to check the new period against.
/// A verified period still ends an earlier withdrawal.
fn trust_without_file(store: &EncryptedStore, verified: bool) -> &'static str {
    let trust = store.catalog_trust();
    if trust.note_trust_period(verified) {
        store.wake_catalog_readers();
    }
    match store.record_catalog_trust(verified, trust.generation()) {
        Ok(()) => "catalog trust file missing",
        Err(_) => TRUST_NOT_RECORDED,
    }
}

pub(crate) async fn poll_once<F, E>(
    store: &Arc<EncryptedStore>,
    call: impl FnMut(&'static str, Value) -> F,
) -> Result<(), &'static str>
where
    F: Future<Output = Result<Value, E>>,
    E: CallFailure,
{
    poll_once_with_clock(store, call, crate::callosum_fleet::now_ms).await
}

async fn poll_once_with_clock<F, E>(
    store: &Arc<EncryptedStore>,
    mut call: impl FnMut(&'static str, Value) -> F,
    now_ms: impl Fn() -> u64,
) -> Result<(), &'static str>
where
    F: Future<Output = Result<Value, E>>,
    E: CallFailure,
{
    // `generation` ties every reply below to this read of the trust file.
    let (file, generation) = recheck_trust(store).await?;
    let saved = store
        .catalog_copy_stamp()
        .map_err(|_| "could not read saved catalog version and fetch time")?;
    let trust_seen = saved
        .as_ref()
        .is_some_and(|saved| saved.trust_state.is_some());
    let was_withdrawn = saved.as_ref().is_some_and(|saved| saved.withdrawn());
    let trust_id = match &file {
        TrustFile::Missing => None,
        TrustFile::Unreadable => return Err("catalog trust file unreadable"),
        TrustFile::Trust(trust) if trust.state == CatalogTrustState::Withdrawn => {
            return Err(withdrawal_reason(store.record_catalog_withdrawal()))
        }
        TrustFile::Trust(trust) => {
            let verified = trust.state == CatalogTrustState::Verified;
            // A file that still names the withdrawn period may be out of date. Only
            // status can confirm that one again.
            let lifted = verified
                && saved
                    .as_ref()
                    .is_some_and(|s| s.withdrawn() && s.trust_id.as_ref() != Some(&trust.id));
            if saved.is_some() && (!trust_seen || lifted) {
                store
                    .record_catalog_trust(verified, generation)
                    .map_err(|_| TRUST_NOT_RECORDED)?;
            }
            if !verified {
                return Err("Model Catalog has no verified release yet");
            }
            Some(trust.id.as_str())
        }
    };

    let status = call("catalog.status", json!({"polls": 0}))
        .await
        .map_err(|error| call_failed(store, &error, "catalog.status unavailable"))?;
    let status = decode_status(status).ok_or("invalid catalog.status reply")?;
    match (trust_id, status.trust.map(|status| status.trust)) {
        (_, Some(trust)) if trust.state == CatalogTrustState::Withdrawn => {
            return Err(withdraw(store))
        }
        (Some(id), Some(trust)) if trust.state == CatalogTrustState::Verified && trust.id == id => {
        }
        (Some(_), Some(_)) => return Err(TRUST_CHANGED),
        (Some(_), None) => return Err("catalog.status names no trust period"),
        (None, Some(trust)) => {
            let verified = trust.state == CatalogTrustState::Verified;
            return Err(trust_without_file(store, verified));
        }
        (None, None) => {}
    }

    if trust_id.is_none() {
        if was_withdrawn || store.catalog_trust().revoked() {
            // An older service can't lift a withdrawal it knows nothing about.
            return Err(withdrawal_reason(store.record_catalog_withdrawal()));
        }
        if !trust_seen && store.catalog_trust().accept_legacy_service(generation) {
            store.wake_catalog_readers();
        }
    }

    let rates_version = status.rates_version;
    // plan.prices leaves out future claims. Their start does not bump the version,
    // so an unchanged version can only confirm a copy fetched within the last day.
    // A copy fetched "in the future", while the clock was wrong, counts as too old, or it
    // would be confirmed until the clock gets there. An unchanged version also can't confirm
    // a copy read under another trust period.
    let fetched = if store.catalog_trust().needs_fresh_prices(trust_id)
        || was_withdrawn
        || (trust_id.is_none() && trust_seen)
        || saved.is_none_or(|saved| {
            saved.rates_version != rates_version
                || saved.trust_id.as_deref() != trust_id
                || now_ms()
                    .checked_sub(saved.fetched_at_ms)
                    .is_none_or(|age_ms| age_ms > CATALOG_COPY_REFRESH_LIMIT_MS)
        }) {
        let reply = call("plan.prices", json!({})).await.map_err(|error| {
            if was_withdrawn && trust_id.is_some() && !error.withdrawn() {
                // Status just confirmed this trust period, so the withdrawal is over
                // even though prices must wait. If recording that fails, the next
                // poll reaches the same point.
                store.catalog_trust().note_trust_period(true);
                let _ = store.record_catalog_trust(true, generation);
            }
            call_failed(store, &error, "plan.prices unavailable")
        })?;
        let reply_trust_id = decode_trust_id(&reply)?;
        match (trust_id, reply_trust_id.as_deref()) {
            (None, Some(_)) => return Err(trust_without_file(store, false)),
            (held, read) if held != read => return Err(TRUST_CHANGED),
            _ => {}
        }
        Some(CatalogCopy {
            rates_version,
            trust_id: reply_trust_id,
            fetched_at_ms: now_ms(),
            timelines: decode_prices(reply).ok_or(INVALID_PRICES)?,
        })
    } else {
        None
    };

    // The replies count only if the trust period they were requested in still holds.
    if recheck_trust(store).await? != (file.clone(), generation) {
        return Err(TRUST_CHANGED);
    }
    if let Some(copy) = &fetched {
        let saved = store
            .save_catalog_copy_for(copy, generation)
            .map_err(|_| "could not save catalog copy")?;
        if !saved {
            return Err(TRUST_CHANGED);
        }
    }
    store.confirm_catalog_copy(rates_version, trust_id, now_ms());
    Ok(())
}

/// Follow the trust file between polls. A change wakes the inventory watches, whose
/// rows may lose or regain catalog answers, and asks for a poll at once. For a
/// withdrawal, replacing the saved copy is what wakes them.
pub(crate) async fn follow_trust(store: &Arc<EncryptedStore>, changed: &Notify) {
    let mut cadence = tokio::time::interval(TRUST_FILE_INTERVAL);
    cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last = None;
    loop {
        cadence.tick().await;
        let Ok((file, _)) = recheck_trust(store).await else {
            continue;
        };
        if last.as_ref() == Some(&file) {
            continue;
        }
        if !file.withdrawn() {
            store.wake_catalog_readers();
        } else if store.record_catalog_withdrawal().is_err() {
            // Readers already refuse the copy. Try to record this again at the next check.
            continue;
        }
        // The poller makes its first poll at startup without being asked.
        if last.replace(file).is_some() {
            changed.notify_one();
        }
    }
}

/// Model Catalog serves `catalog.status`, `plan.prices` and `catalog.get` on its
/// tool-provider role; it declares no management surface, so the daemon refuses a
/// route opened to one before the call reaches the module. A tool-provider route
/// carries the tool-call envelope (`name` plus `arguments`); Model Catalog refuses
/// any other body as `bad_request` before it reads the tool.
fn catalog_call(tool: &str, arguments: Value) -> RouteCall {
    RouteCall {
        target: RouteTarget::ToolProvider {
            module_id: "fusiform".to_owned(),
        },
        prelude: None,
        request: json!({"name": tool, "arguments": arguments}),
    }
}

/// Run one tool call on Model Catalog's tool-provider route. Price polling and the
/// gateway coverage check share this so route target and envelope stay identical.
pub(crate) async fn call_fusiform_tool(
    client: &OutboundClient,
    route_key: &str,
    tool: &str,
    arguments: Value,
    deadline: Duration,
) -> Result<Value, OutboundError> {
    client
        .call(route_key, catalog_call(tool, arguments), deadline)
        .await
}

/// The Fusiform provider id of the model vendor a gateway's provider id serves,
/// taken from the model-vendor catalog row (for example `moonshotai`, not the
/// model-family token `moonshot`). `None` for any other operation.
fn gateway_fusiform_provider(op: &AdminOpBody) -> Option<&'static str> {
    let AdminOpBody::GatewayCreate { provider_ids, .. } = op else {
        return None;
    };
    fusiform_provider_of_gateway(provider_ids.first()?)
}

fn fusiform_provider_of_gateway(provider_id: &str) -> Option<&'static str> {
    let vendor = credentials_core::gateway::gateway_provider_vendor(provider_id)?;
    credentials_core::catalog::MODEL_VENDOR_FUSIFORM_IDS
        .iter()
        .find_map(|(candidate, id)| (*candidate == vendor).then_some(*id))
}

/// Whether Model Catalog proves no model uses gateway keys for `provider_id`.
///
/// Model Catalog serves tool refusals as Error frames on the route channel, which
/// `OutboundClient` returns as `ModuleRefused`, and catalog data as a `Response`
/// body. The query asks for `auth_method: "gateway"`; only a refusal carrying code
/// `no_coverage` proves no model uses gateway keys for this provider. A models
/// reply, `unavailable`, any other refusal, an unreadable reply, or a call that
/// never finishes all mean unknown, which stays silent.
async fn gateway_plane_has_no_models(client: &OutboundClient, provider_id: &str) -> bool {
    let call = call_fusiform_tool(
        client,
        "fusiform-gateway-coverage",
        "catalog.get",
        json!({
            "provider_id": provider_id,
            "auth_method": "gateway",
            "fact_prefixes": ["limit.context"],
        }),
        CALL_DEADLINE,
    );
    gateway_plane_has_no_models_from(call).await
}

async fn gateway_plane_has_no_models_from(
    call: impl Future<Output = Result<Value, OutboundError>>,
) -> bool {
    // `OutboundClient::call` bounds each stage of its own work by this deadline;
    // wrapping the whole future also bounds one whose internal timer never fires.
    matches!(
        tokio::time::timeout(CALL_DEADLINE, call).await,
        Ok(Err(OutboundError::ModuleRefused { code, .. })) if code == "no_coverage"
    )
}

/// After an online `admin.gateway_create` has committed and released the
/// credential's admin lock, attach `gateway_model_coverage: "none"` to its result
/// only when Model Catalog answered `no_coverage`.
///
/// Best effort and silent by construction: no outbound client, a non-gateway or
/// failed write, models, an outage, a refusal or the 2-second deadline all leave
/// `reply` untouched and cannot fail or undo the stored key.
pub(crate) async fn attach_gateway_model_coverage(
    client: Option<&OutboundClient>,
    op_body: &str,
    mut reply: Value,
) -> Value {
    if reply.get("stored").and_then(Value::as_bool) != Some(true) {
        return reply;
    }
    let provider_id = serde_json::from_str::<AdminOpBody>(op_body)
        .ok()
        .and_then(|op| gateway_fusiform_provider(&op));
    note_coverage(client, provider_id, &mut reply).await;
    reply
}

/// The same for the desktop's `gateway.create`, whose answer names the new key in `id`.
pub(crate) async fn note_created_gateway(client: Option<&OutboundClient>, reply: &mut Value) {
    let provider_id = reply["id"]
        .as_str()
        .and_then(|id| id.strip_prefix("apikey:"))
        .and_then(fusiform_provider_of_gateway);
    note_coverage(client, provider_id, reply).await;
}

async fn note_coverage(
    client: Option<&OutboundClient>,
    provider_id: Option<&'static str>,
    reply: &mut Value,
) {
    let (Some(client), Some(provider_id)) = (client, provider_id) else {
        return;
    };
    if gateway_plane_has_no_models(client, provider_id).await {
        if let Some(object) = reply.as_object_mut() {
            object.insert(
                credentials_core::gateway::GATEWAY_MODEL_COVERAGE_FIELD.to_owned(),
                Value::String(credentials_core::gateway::GATEWAY_MODEL_COVERAGE_NONE.to_owned()),
            );
        }
    }
}

struct PollOutcome {
    result: Result<(), &'static str>,
    detail: String,
    permanent_route_refusal: bool,
}

fn permanent_route_refusal(error: &OutboundError) -> bool {
    match error {
        OutboundError::Refused { code, .. } => {
            // These daemon route-open refusals are permanent until another module
            // provides the role, even though they are not Callosum federation codes.
            matches!(code.as_str(), "target_unavailable" | "role_not_provided")
                || !error.is_transient()
        }
        _ => false,
    }
}

async fn run_polls<F>(trust_changed: &Notify, mut poll: impl FnMut() -> F)
where
    F: Future<Output = PollOutcome>,
{
    let mut cadence = tokio::time::interval(POLL_INTERVAL);
    cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut permanent_delay = POLL_INTERVAL;
    let mut in_outage = false;
    loop {
        tokio::select! {
            _ = cadence.tick() => {}
            () = trust_changed.notified() => {}
        }
        let outcome = poll().await;
        match &outcome.result {
            Err(reason) if !in_outage => {
                tracing::warn!(target: "claustrum.catalog", reason, detail = outcome.detail, "Model Catalog check failed; saved charge basis claims are used only while trusted");
            }
            Ok(()) if in_outage => {
                tracing::info!(target: "claustrum.catalog", "Model Catalog reachable again; charge basis copy is current");
            }
            _ => {}
        }
        if outcome.permanent_route_refusal {
            // The daemon has definitively refused this route. Stretch only the
            // next poll; transient calls keep the ordinary one-minute cadence.
            cadence.reset_after(permanent_delay);
            permanent_delay = (permanent_delay * 2).min(Duration::from_secs(600));
        } else if outcome.result.is_ok() {
            permanent_delay = POLL_INTERVAL;
            cadence.reset_after(POLL_INTERVAL);
        }
        in_outage = outcome.result.is_err();
    }
}

pub(crate) fn spawn(
    store: Arc<EncryptedStore>,
    client: OutboundClient,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let trust_changed = Notify::new();
        let followed = Arc::clone(&store);
        let polls = run_polls(&trust_changed, move || {
            let store = Arc::clone(&store);
            let client = client.clone();
            async move {
                let last_error = Arc::new(std::sync::Mutex::new(None::<(String, bool)>));
                let result = poll_once(&store, |method, params| {
                    let client = client.clone();
                    let last_error = Arc::clone(&last_error);
                    async move {
                        call_fusiform_tool(
                            &client,
                            "fusiform-plan-prices",
                            method,
                            params,
                            CALL_DEADLINE,
                        )
                        .await
                        .inspect_err(|error| {
                            // Route and module refusals carry daemon or module text, never
                            // a credential, so the detail is safe to log.
                            let permanent_route_refusal = permanent_route_refusal(error);
                            *last_error.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some((format!("{error:?}"), permanent_route_refusal));
                        })
                    }
                })
                .await;
                let (detail, permanent_route_refusal) = last_error
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                    .unwrap_or_default();
                PollOutcome {
                    result,
                    detail,
                    permanent_route_refusal,
                }
            }
        });
        tokio::join!(polls, follow_trust(&followed, &trust_changed));
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_calls_send_model_catalogs_recorded_request_bytes() {
        // The requests the poller sends must equal the ones Model Catalog's own
        // served golden records, envelope included.
        let golden: Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/catalog-plan-prices-source/served-cases.json"
        ))
        .unwrap();
        for (case, tool, arguments) in [
            (
                "catalog.status — signed store release",
                "catalog.status",
                json!({"polls": 0}),
            ),
            (
                "plan.prices — current charge basis",
                "plan.prices",
                json!({}),
            ),
        ] {
            let call = catalog_call(tool, arguments);
            assert!(matches!(
                &call.target,
                RouteTarget::ToolProvider { module_id } if module_id == "fusiform"
            ));
            assert_eq!(call.request, golden[case]["request"], "{case}");
        }
    }

    #[test]
    fn charge_basis_accepts_live_and_golden_model_catalog_replies() {
        let live_status =
            include_str!("../../credentials-module/tests/fixtures/catalog-plan-prices-source/live-catalog-status.json");
        let live_prices =
            include_str!("../../credentials-module/tests/fixtures/catalog-plan-prices-source/live-plan-prices.json");
        let golden: Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/catalog-plan-prices-source/served-cases.json"
        ))
        .unwrap();
        assert_eq!(
            decode_status(serde_json::from_str(live_status).unwrap())
                .unwrap()
                .rates_version,
            1_797_435_826_403
        );
        assert_eq!(
            decode_status(golden["catalog.status — signed store release"]["response"].clone())
                .unwrap()
                .rates_version,
            2_000
        );
        assert_eq!(
            decode_prices(serde_json::from_str(live_prices).unwrap())
                .expect("live reply")
                .counts(),
            (17, 10)
        );
        assert_eq!(
            decode_prices(golden["plan.prices — current charge basis"]["response"].clone())
                .expect("golden reply")
                .counts(),
            (29, 10)
        );
    }

    #[test]
    fn charge_basis_reads_the_entries_that_follow_from_list_prices() {
        use credentials_core::{
            charge_basis::{resolve, ChargeBasis},
            ListAuthMethod,
        };

        let golden: Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/catalog-pay-per-use-v1/served-payloads.json"
        ))
        .unwrap();
        let served = |case: &str| golden[case]["response"].clone();
        let current = served("plan.prices \u{2014} current charge basis");
        let without_review = current["charge_basis"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry.get("review_by_ms").is_none())
            .count();
        assert!(without_review > 0, "the sample no longer shows this form");
        let timelines = decode_prices(current).expect("current reply");
        let basis = |provider: &str, at: u64| {
            resolve(
                None,
                Some(&timelines),
                Some(provider),
                None,
                Some(ListAuthMethod::Apikey),
                at,
            )
            .map(|basis| basis.basis)
        };
        // The rule holds from 23 December 2026, 00:00 UTC on.
        let start = 1_797_984_000_000;
        assert_eq!(basis("nebius", start), Some(ChargeBasis::MeteredApi));
        assert_eq!(basis("nebius", start - 1), None);
        assert_eq!(basis("nano-gpt", start), None);
        decode_prices(served(
            "plan.prices \u{2014} synthetic charge basis timeline",
        ))
        .expect("an entry may end without a successor");
    }

    #[test]
    fn charge_basis_validates_unused_price_data_but_accepts_open_claim_strings() {
        let mut reply: Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/catalog-plan-prices-source/live-plan-prices.json"
        ))
        .unwrap();
        reply["charge_basis"][0]["auth_method"] = json!("");
        reply["plan_charge_basis"][0]["basis"] = json!("future basis");
        assert_eq!(decode_prices(reply.clone()).unwrap().counts(), (17, 10));
        reply["prices"][0]["source_ref"] = json!(true);
        assert!(decode_prices(reply).is_none());
    }

    #[tokio::test]
    async fn charge_basis_refetches_aged_prices_even_when_the_version_is_unchanged() {
        use credentials_core::{
            charge_basis::{resolve, CatalogCopyStatus, ChargeBasis},
            ListAuthMethod,
        };
        use std::future::ready;

        let (_, store, _, _root) = crate::tests::tmp_surface_with_store(149);
        let first_fetch = 1_000;
        let transition = first_fetch + 1;
        let at_limit = first_fetch + 24 * 60 * 60 * 1_000;
        let refetch = at_limit + 1;
        let status = json!({"rates_version":17});
        let source =
            json!({"ref":"https://example.invalid/billing", "quote":"Fixture billing evidence"});
        let before = json!({
            "resolved_at_ms":first_fetch, "tier_vocabulary":"exact keys", "unit_policy":"fixture units", "prices":[],
            "charge_basis":[{"provider_id":"openai", "auth_method":"apikey", "basis":"metered_api", "established_at_ms":1, "source":source}],
            "plan_charge_basis":[],
        });
        let mut after = before.clone();
        after["resolved_at_ms"] = json!(refetch);
        after["charge_basis"][0]["until_ms"] = json!(transition);
        after["charge_basis"].as_array_mut().unwrap().push(json!({
            "provider_id":"openai", "auth_method":"apikey", "basis":"subscription_included",
            "established_at_ms":transition, "source":source,
        }));

        let read_basis = |copy: &CatalogCopy, now| {
            resolve(
                None,
                Some(&copy.timelines),
                Some("openai"),
                None,
                Some(ListAuthMethod::Apikey),
                now,
            )
            .unwrap()
            .basis
        };
        poll_once_with_clock(
            &store,
            |method, _| {
                ready(Ok::<_, ()>(if method == "catalog.status" {
                    status.clone()
                } else {
                    before.clone()
                }))
            },
            || first_fetch,
        )
        .await
        .unwrap();
        poll_once_with_clock(
            &store,
            |method, _| {
                assert_eq!(
                    method, "catalog.status",
                    "exactly 24 hours is not older than the limit"
                );
                ready(Ok::<_, ()>(status.clone()))
            },
            || at_limit,
        )
        .await
        .unwrap();
        let saved = store.catalog_copy().unwrap().unwrap();
        assert_eq!(saved.fetched_at_ms, first_fetch);
        assert_eq!(store.catalog_copy_confirmed_at_ms(&saved), at_limit);
        assert!(CatalogCopyStatus::new(&saved, at_limit, at_limit)
            .notices
            .is_empty());
        assert_eq!(read_basis(&saved, at_limit), ChargeBasis::MeteredApi);

        poll_once_with_clock(
            &store,
            |method, params| {
                ready(Ok::<_, ()>(if method == "catalog.status" {
                    status.clone()
                } else {
                    assert_eq!((method, params), ("plan.prices", json!({})));
                    after.clone()
                }))
            },
            || refetch,
        )
        .await
        .unwrap();
        let saved = store.catalog_copy().unwrap().unwrap();
        assert_eq!(
            read_basis(&saved, refetch),
            ChargeBasis::SubscriptionIncluded
        );
        assert_eq!(saved.rates_version, 17);
        assert_eq!(saved.fetched_at_ms, refetch);
        assert_eq!(store.catalog_copy_confirmed_at_ms(&saved), refetch);

        let next_refetch = refetch + (refetch - first_fetch);
        let invalid = poll_once_with_clock(
            &store,
            |method, _| {
                ready(Ok::<_, ()>(if method == "catalog.status" {
                    status.clone()
                } else {
                    json!({})
                }))
            },
            || next_refetch,
        )
        .await;
        assert_eq!(invalid, Err("invalid plan.prices reply"));
        let saved = store.catalog_copy().unwrap().unwrap();
        assert_eq!(
            read_basis(&saved, next_refetch),
            ChargeBasis::SubscriptionIncluded
        );
        assert_eq!(saved.fetched_at_ms, refetch);
        let confirmed_at_ms = store.catalog_copy_confirmed_at_ms(&saved);
        assert_eq!(confirmed_at_ms, refetch);
        assert_eq!(
            CatalogCopyStatus::new(&saved, confirmed_at_ms, next_refetch).notices,
            ["catalog_copy_stale"]
        );

        // The clock was a year ahead when the copy was fetched, and is right again.
        let set_right = first_fetch;
        poll_once_with_clock(
            &store,
            |method, _| {
                ready(Ok::<_, ()>(if method == "catalog.status" {
                    status.clone()
                } else {
                    after.clone()
                }))
            },
            || set_right,
        )
        .await
        .unwrap();
        let saved = store.catalog_copy().unwrap().unwrap();
        assert_eq!(saved.fetched_at_ms, set_right);
        assert_eq!(store.catalog_copy_confirmed_at_ms(&saved), set_right);
    }
}

#[cfg(test)]
mod permanent_retry_tests {
    use super::*;

    #[test]
    fn only_permanent_daemon_route_refusals_extend_the_poll_delay() {
        for code in [
            "target_unavailable",
            "role_not_provided",
            "fed_unknown_module",
        ] {
            assert!(permanent_route_refusal(&OutboundError::Refused {
                code: code.into(),
                message: "fixture".into(),
            }));
        }
        assert!(!permanent_route_refusal(&OutboundError::Refused {
            code: "route_busy".into(),
            message: "fixture".into(),
        }));
        assert!(!permanent_route_refusal(&OutboundError::ModuleRefused {
            code: "target_unavailable".into(),
            message: "fixture".into(),
            refusal: None,
        }));
        assert!(!permanent_route_refusal(&OutboundError::Unavailable(
            "fixture".into()
        )));
    }

    #[tokio::test(start_paused = true)]
    async fn permanent_route_refusals_double_to_ten_minutes_and_success_resets() {
        use std::{collections::VecDeque, sync::Mutex};
        use tokio::sync::mpsc;

        let refused = || PollOutcome {
            result: Err("catalog.status unavailable"),
            detail: "Refused { code: \"target_unavailable\" }".into(),
            permanent_route_refusal: true,
        };
        let mut scripted = VecDeque::new();
        scripted.extend((0..7).map(|_| refused()));
        scripted.push_back(PollOutcome {
            result: Ok(()),
            detail: String::new(),
            permanent_route_refusal: false,
        });
        scripted.push_back(refused());
        let scripted = Arc::new(Mutex::new(scripted));
        let (attempted, mut attempts) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            run_polls(&Notify::new(), move || {
                let outcome = scripted.lock().unwrap().pop_front().unwrap();
                attempted.send(()).unwrap();
                std::future::ready(outcome)
            })
            .await
        });

        attempts.recv().await.unwrap();
        for seconds in [60, 120, 240, 480, 600, 600] {
            tokio::time::advance(Duration::from_secs(seconds - 1)).await;
            assert!(attempts.try_recv().is_err(), "poll ran before {seconds}s");
            tokio::time::advance(Duration::from_secs(1)).await;
            attempts.recv().await.unwrap();
        }

        // The successful eighth poll follows the capped delay. The refusal after
        // it must start again at the ordinary 60-second poll interval.
        tokio::time::advance(Duration::from_secs(600)).await;
        attempts.recv().await.unwrap();
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(attempts.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        attempts.recv().await.unwrap();

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
}

#[cfg(test)]
impl CallFailure for () {
    fn withdrawn(&self) -> bool {
        false
    }
}

#[cfg(test)]
impl CallFailure for &'static str {
    fn withdrawn(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod gateway_coverage_tests {
    use super::*;
    use credentials_core::{
        admin_auth::{AdminMacKey, TranscriptParts},
        enrollment::decode_lower_hex_32,
        key::{MasterKey, MASTER_KEY_LEN},
        record::{CredentialKind, VaultRecord},
        test_support::TestTempDir,
    };
    use std::{
        net::Ipv4Addr,
        path::{Path, PathBuf},
        sync::{
            atomic::{AtomicU64, Ordering},
            Mutex,
        },
    };
    use subc_protocol::{Flags, Frame, FrameType, Priority};
    use subc_transport::{
        authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
    };
    use tokio::sync::{watch, Notify};

    const CHANNEL: u16 = 41;
    /// Only stops a broken test from hanging the runner; passing runs never reach it.
    const TEST_HANG_GUARD: Duration = Duration::from_secs(30);

    #[derive(Clone)]
    enum FusiformReplyScript {
        Body(FrameType, Value),
        Raw(Vec<u8>),
        DropConnection,
        Silent,
    }

    /// A minimal supervisor/tool router on loopback that speaks the subc handshake,
    /// opens a tool-provider route (or refuses it), and answers `catalog.get` from a
    /// fixed script. Runs on its own OS thread with real time; never touches a network
    /// beyond this loopback listener.
    struct FusiformToolStandIn {
        connection_file: PathBuf,
        opens: Arc<Mutex<Vec<Value>>>,
        requests: Arc<Mutex<Vec<Value>>>,
        request_seen: Arc<Notify>,
        stop: watch::Sender<bool>,
        join: Option<std::thread::JoinHandle<()>>,
        _root: TestTempDir,
    }

    impl FusiformToolStandIn {
        fn start(open_refusal: Option<Value>, script: FusiformReplyScript) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let root = TestTempDir::new(format!(
                "ck-fusiform-standin-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let connection_file = root.join("callosum-connection.json");
            let transport_key = vec![7u8; 32];
            let daemon_id = [11u8; 16];
            connection_file::write_atomic(
                &connection_file,
                &ConnectionInfo {
                    schema: connection_file::SCHEMA_VERSION,
                    wire_version: None,
                    endpoints: vec![Endpoint {
                        host: "127.0.0.1".into(),
                        port,
                    }],
                    key: transport_key.clone(),
                    daemon_id,
                    pid: std::process::id(),
                    daemon_ver: "test".into(),
                },
            )
            .unwrap();

            let opens = Arc::new(Mutex::new(Vec::new()));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let request_seen = Arc::new(Notify::new());
            let (stop, stop_rx) = watch::channel(false);
            let thread_opens = Arc::clone(&opens);
            let thread_requests = Arc::clone(&requests);
            let thread_seen = Arc::clone(&request_seen);
            let join = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let stop_rx = stop_rx;
                    loop {
                        let mut accept_stop = stop_rx.clone();
                        let (mut stream, _) = tokio::select! {
                            _ = accept_stop.changed() => break,
                            accepted = listener.accept() => match accepted {
                                Ok(pair) => pair,
                                Err(_) => break,
                            },
                        };
                        if authenticate_server(
                            &mut stream,
                            &transport_key,
                            &daemon_id,
                            "test",
                            Duration::from_secs(10),
                        )
                        .await
                        .is_err()
                        {
                            continue;
                        }
                        loop {
                            let mut read_stop = stop_rx.clone();
                            let frame = tokio::select! {
                                _ = read_stop.changed() => break,
                                frame = read_frame(&mut stream) => match frame {
                                    Ok(Some(frame)) => frame,
                                    _ => break,
                                },
                            };
                            if frame.header.channel == 0 {
                                let body: Value =
                                    serde_json::from_slice(&frame.body).expect("control JSON");
                                assert_eq!(body["op"], json!("route.open"));
                                thread_opens.lock().unwrap().push(body);
                                let (ty, payload) = match &open_refusal {
                                    Some(error) => {
                                        (FrameType::Error, serde_json::to_vec(error).unwrap())
                                    }
                                    None => (
                                        FrameType::Response,
                                        serde_json::to_vec(
                                            &json!({"result":{"route_channel":7,"route_epoch":1}}),
                                        )
                                        .unwrap(),
                                    ),
                                };
                                let reply = Frame::build(
                                    ty,
                                    Flags::new(false, Priority::Passive, false),
                                    frame.header.channel,
                                    frame.header.epoch,
                                    frame.header.corr,
                                    payload,
                                )
                                .unwrap();
                                if write_frame(&mut stream, &reply).await.is_err() {
                                    break;
                                }
                                continue;
                            }

                            let body: Value =
                                serde_json::from_slice(&frame.body).expect("route request JSON");
                            thread_requests.lock().unwrap().push(body);
                            thread_seen.notify_one();
                            let outgoing = match &script {
                                FusiformReplyScript::Body(ty, body) => {
                                    Some((*ty, serde_json::to_vec(body).unwrap()))
                                }
                                FusiformReplyScript::Raw(bytes) => {
                                    Some((FrameType::Response, bytes.clone()))
                                }
                                FusiformReplyScript::DropConnection => break,
                                FusiformReplyScript::Silent => None,
                            };
                            if let Some((ty, payload)) = outgoing {
                                let reply = Frame::build(
                                    ty,
                                    Flags::new(false, Priority::Passive, false),
                                    frame.header.channel,
                                    frame.header.epoch,
                                    frame.header.corr,
                                    payload,
                                )
                                .unwrap();
                                if write_frame(&mut stream, &reply).await.is_err() {
                                    break;
                                }
                            }
                        }
                        // Dropping `stream` here closes the socket on `DropConnection` too.
                    }
                });
            });
            Self {
                connection_file,
                opens,
                requests,
                request_seen,
                stop,
                join: Some(join),
                _root: root,
            }
        }

        fn connection_file(&self) -> &Path {
            &self.connection_file
        }

        fn request_seen(&self) -> Arc<Notify> {
            Arc::clone(&self.request_seen)
        }

        fn opens(&self) -> Vec<Value> {
            self.opens.lock().unwrap().clone()
        }

        fn requests(&self) -> Vec<Value> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for FusiformToolStandIn {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            if let Some(join) = self.join.take() {
                let ended = join.join();
                // A second panic while a failed test unwinds would end the whole run.
                if !std::thread::panicking() {
                    ended.unwrap();
                }
            }
        }
    }

    struct OnlineRig {
        surface: Arc<crate::read_surface::ReadSurface>,
        admin: Arc<crate::admin_surface::AdminSurface>,
        store: Arc<EncryptedStore>,
        mac_key: AdminMacKey,
        key: MasterKey,
        stand_in: Option<FusiformToolStandIn>,
        _root: TestTempDir,
    }

    impl OnlineRig {
        fn new(stand_in: Option<FusiformToolStandIn>, attach_outbound: bool) -> Self {
            let seed = 200u8;
            let (surface, admin, store, _db_path, root) = crate::tests::scoped_rig_with_db(seed);
            admin.record_bind_at(CHANNEL, 1, subc_protocol::Principal::Direct, "");
            if attach_outbound {
                if let Some(stand_in) = stand_in.as_ref() {
                    let client =
                        OutboundClient::for_daemon(stand_in.connection_file(), "claustrum", None);
                    assert!(admin.home().attach_outbound(client));
                }
            }
            let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
            let mac_key = AdminMacKey::derive(&key);
            Self {
                surface,
                admin,
                store,
                mac_key,
                key,
                stand_in,
                _root: root,
            }
        }

        async fn challenge_and_sign(&self, op_body: &str) -> String {
            let (ty, bytes) = tokio::time::timeout(
                TEST_HANG_GUARD,
                crate::tests::routed_reply(
                    &self.surface,
                    &self.admin,
                    CHANNEL,
                    crate::OP_ADMIN_CHALLENGE,
                    json!({}),
                ),
            )
            .await
            .expect("challenge answered");
            assert_eq!(ty, FrameType::Response);
            let challenge: Value = serde_json::from_slice(&bytes).unwrap();
            let challenge = &challenge["result"];
            let nonce = decode_lower_hex_32(challenge["nonce_hex"].as_str().unwrap()).unwrap();
            let vault_id =
                decode_lower_hex_32(challenge["vault_id_hex"].as_str().unwrap()).unwrap();
            hex_encode(&self.mac_key.sign(&TranscriptParts {
                vault_id: &vault_id,
                key_id: self.key.key_id(),
                nonce: &nonce,
                op_body: op_body.as_bytes(),
            }))
        }

        async fn send_op(&self, op: &Value) -> (FrameType, Value) {
            let op_body = op.to_string();
            let tag = self.challenge_and_sign(&op_body).await;
            let (ty, bytes) = tokio::time::timeout(
                TEST_HANG_GUARD,
                crate::tests::routed_reply(
                    &self.surface,
                    &self.admin,
                    CHANNEL,
                    crate::OP_ADMIN_OP,
                    json!({"op_body": op_body, "tag_hex": tag}),
                ),
            )
            .await
            .expect("admin.op answered");
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            (ty, body)
        }
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn module_refused(code: &str) -> OutboundError {
        OutboundError::ModuleRefused {
            code: code.to_owned(),
            message: format!("fixture {code}"),
            refusal: Some(json!({"code": code, "message": format!("fixture {code}")})),
        }
    }

    fn no_coverage_error_body() -> Value {
        json!({
            "code": "no_coverage",
            "message": "no billing plane declared for (openai, gateway); only declared planes are served",
        })
    }

    fn gateway_op(id: &str, provider_id: &str) -> Value {
        json!({
            "op": "admin.gateway_create",
            "v": 2,
            "id": id,
            "record": VaultRecord::new_static(
                CredentialKind::ApiKey,
                "operator",
                b"gateway-key-canary".to_vec(),
                None,
            ),
            "audit_op": "put",
            "base_url": "http://localhost:4000/v1",
            "auth_header": "authorization",
            "auth_scheme": "bearer",
            "headers": [],
            "provider_ids": [provider_id],
        })
    }

    fn assert_stored_unmarked(rig: &OnlineRig, frame_type: FrameType, body: &Value, id: &str) {
        assert_eq!(frame_type, FrameType::Response, "{body}");
        assert_eq!(body["result"], json!({"stored": true}), "{body}");
        assert_eq!(
            rig.store.get(id).unwrap().payload.expose(),
            b"gateway-key-canary"
        );
    }

    #[test]
    fn gateway_coverage_query_uses_fusiform_tool_envelope_and_provider_id() {
        let arguments = json!({
            "provider_id": "openai",
            "auth_method": "gateway",
            "fact_prefixes": ["limit.context"],
        });
        let call = catalog_call("catalog.get", arguments.clone());
        assert!(matches!(
            &call.target,
            RouteTarget::ToolProvider { module_id } if module_id == "fusiform"
        ));
        assert_eq!(
            call.request,
            json!({"name": "catalog.get", "arguments": arguments})
        );
        // Model Catalog's CatalogGetRequest denies unknown fields and names the
        // filter `provider_id`; `provider` would be refused as `bad_request`.
        assert!(call.request["arguments"].get("provider").is_none());
    }

    #[tokio::test]
    async fn gateway_plane_has_no_models_accepts_only_no_coverage_refusal() {
        use std::future::ready;

        for error in [
            module_refused("no_coverage"),
            OutboundError::ModuleRefused {
                code: "no_coverage".to_owned(),
                message: "fixture".to_owned(),
                refusal: None,
            },
        ] {
            assert!(gateway_plane_has_no_models_from(ready(Err(error))).await);
        }

        // Recorded Model Catalog response shape for a gateway plane with models.
        let models_reply = json!({
            "catalog_version": 0,
            "models": {"anthropic/claude-opus-5-5": {"limit.context": 1_000_000}},
            "plane": {"auth_method": "gateway", "kind": "upstream", "provider_id": "anthropic"},
            "resolved_at_ms": 1_797_886_658_452i64,
            "source": "models.dev",
        });
        let unknown_cases = [
            ("models returned", Ok(models_reply)),
            ("malformed empty object", Ok(json!({}))),
            (
                "code member on a success body is not a refusal frame",
                Ok(json!({"code": "no_coverage", "message": "body"})),
            ),
            ("malformed models member", Ok(json!({"models": null}))),
            (
                "model catalog unavailable refusal code",
                Err(module_refused("unavailable")),
            ),
            (
                "transport unavailable",
                Err(OutboundError::Unavailable("connection closed".into())),
            ),
            (
                "route open refused target_unavailable",
                Err(OutboundError::Refused {
                    code: "target_unavailable".into(),
                    message: "no module".into(),
                }),
            ),
            (
                "route open refused role_not_provided",
                Err(OutboundError::Refused {
                    code: "role_not_provided".into(),
                    message: "no role".into(),
                }),
            ),
            (
                "catalog withdrawn is not no_coverage",
                Err(module_refused("catalog_withdrawn")),
            ),
            (
                "bad_request is not no_coverage",
                Err(module_refused("bad_request")),
            ),
        ];
        for (label, outcome) in unknown_cases {
            assert!(
                !gateway_plane_has_no_models_from(ready(outcome)).await,
                "{label} must mean unknown"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn gateway_plane_has_no_models_deadline_boundaries_use_virtual_clock() {
        use std::future::pending;

        // One millisecond inside the overall limit: the answer still counts.
        let inside = async {
            tokio::time::sleep(CALL_DEADLINE - Duration::from_millis(1)).await;
            Err(module_refused("no_coverage"))
        };
        assert!(gateway_plane_has_no_models_from(inside).await);

        // One millisecond past the overall limit: the timeout wins and stays silent.
        let outside = async {
            tokio::time::sleep(CALL_DEADLINE + Duration::from_millis(1)).await;
            Err(module_refused("no_coverage"))
        };
        assert!(!gateway_plane_has_no_models_from(outside).await);

        // Never arriving: resolves at the deadline as unknown, never later.
        assert!(!gateway_plane_has_no_models_from(pending()).await);
    }

    #[tokio::test]
    async fn the_desktops_gateway_reply_names_a_vendor_without_models() {
        for (id, asked) in [
            ("apikey:openai-gw-acme", true),
            ("apikey:openai", false),
            ("oauth:anthropic", false),
        ] {
            let stand_in = FusiformToolStandIn::start(
                None,
                FusiformReplyScript::Body(FrameType::Error, no_coverage_error_body()),
            );
            let rig = OnlineRig::new(Some(stand_in), true);
            let mut reply = json!({"id": id, "incarnation": "a"});
            note_created_gateway(rig.admin.home().outbound(), &mut reply).await;
            assert_eq!(reply.get("gateway_model_coverage").is_some(), asked, "{id}");
            let requests = rig.stand_in.as_ref().unwrap().requests();
            assert_eq!(requests.len(), usize::from(asked), "{id}");
        }
        let mut refused = json!({"error": {"code": "exists"}});
        note_created_gateway(None, &mut refused).await;
        assert_eq!(refused, json!({"error": {"code": "exists"}}));
    }

    #[tokio::test]
    async fn online_gateway_create_reports_only_no_coverage_and_stores_every_key() {
        // `no_coverage` for OpenAI attaches the member and sends the exact query.
        {
            let stand_in = FusiformToolStandIn::start(
                None,
                FusiformReplyScript::Body(FrameType::Error, no_coverage_error_body()),
            );
            let rig = OnlineRig::new(Some(stand_in), true);
            let (ty, body) = rig
                .send_op(&gateway_op("apikey:openai-gw-acme", "openai-gw-acme"))
                .await;
            assert_eq!(ty, FrameType::Response);
            assert_eq!(
                body["result"],
                json!({"stored": true, "gateway_model_coverage": "none"})
            );
            assert_eq!(
                rig.store
                    .get("apikey:openai-gw-acme")
                    .unwrap()
                    .payload
                    .expose(),
                b"gateway-key-canary"
            );
            let stand_in = rig.stand_in.as_ref().unwrap();
            assert_eq!(
                stand_in.requests(),
                vec![json!({
                    "name": "catalog.get",
                    "arguments": {
                        "provider_id": "openai",
                        "auth_method": "gateway",
                        "fact_prefixes": ["limit.context"],
                    },
                })]
            );
            let opens = stand_in.opens();
            assert_eq!(opens.len(), 1);
            assert_eq!(
                opens[0]["target"],
                serde_json::to_value(RouteTarget::ToolProvider {
                    module_id: "fusiform".into(),
                })
                .unwrap()
            );
        }

        // Moonshot's Fusiform provider id is `moonshotai`, not the family token `moonshot`.
        {
            let stand_in = FusiformToolStandIn::start(
                None,
                FusiformReplyScript::Body(FrameType::Error, no_coverage_error_body()),
            );
            let rig = OnlineRig::new(Some(stand_in), true);
            let (ty, body) = rig
                .send_op(&gateway_op(
                    "apikey:moonshotai-gw-acme",
                    "moonshotai-gw-acme",
                ))
                .await;
            assert_eq!(ty, FrameType::Response);
            assert_eq!(body["result"]["gateway_model_coverage"], json!("none"));
            let requests = rig.stand_in.as_ref().unwrap().requests();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0]["arguments"]["provider_id"], json!("moonshotai"));
            assert_eq!(
                rig.store
                    .get("apikey:moonshotai-gw-acme")
                    .unwrap()
                    .payload
                    .expose(),
                b"gateway-key-canary"
            );
        }

        // A models reply, every other outcome and refusal leave the reply unmarked,
        // while the key is stored in every case.
        let models_reply = json!({
            "catalog_version": 0,
            "models": {"anthropic/claude-opus-5-5": {"limit.context": 1_000_000}},
            "plane": {"auth_method": "gateway", "kind": "upstream", "provider_id": "anthropic"},
            "resolved_at_ms": 1_797_886_658_452i64,
            "source": "models.dev",
        });
        let cases = [
            (
                "models returned",
                None,
                FusiformReplyScript::Body(FrameType::Response, models_reply),
            ),
            (
                "model catalog unavailable refusal code",
                None,
                FusiformReplyScript::Body(
                    FrameType::Error,
                    json!({"code": "unavailable", "message": "catalog warming"}),
                ),
            ),
            (
                "connection dropped",
                None,
                FusiformReplyScript::DropConnection,
            ),
            (
                "truncated JSON on response frame",
                None,
                FusiformReplyScript::Raw(b"{\"models\":".to_vec()),
            ),
            (
                "valid JSON but not a catalog body",
                None,
                FusiformReplyScript::Body(FrameType::Response, json!({"unexpected": true})),
            ),
            (
                "catalog withdrawn refusal",
                None,
                FusiformReplyScript::Body(
                    FrameType::Error,
                    json!({"code": "catalog_withdrawn", "message": "withdrawn"}),
                ),
            ),
            (
                "refused route",
                Some(json!({
                    "code": "target_unavailable",
                    "message": "no module provides fusiform",
                })),
                FusiformReplyScript::Body(FrameType::Error, no_coverage_error_body()),
            ),
        ];
        for (index, (label, open_refusal, script)) in cases.into_iter().enumerate() {
            let stand_in = FusiformToolStandIn::start(open_refusal, script);
            let rig = OnlineRig::new(Some(stand_in), true);
            let id = format!("apikey:openai-gw-case{index}");
            let (ty, body) = rig
                .send_op(&gateway_op(&id, &format!("openai-gw-case{index}")))
                .await;
            assert_stored_unmarked(&rig, ty, &body, &id);
            let requests = rig.stand_in.as_ref().unwrap().requests();
            if label == "refused route" {
                assert!(requests.is_empty(), "{label}: {requests:?}");
            } else {
                assert_eq!(requests.len(), 1, "{label}: {requests:?}");
            }
        }

        // No Fusiform attached to the vault: stored, silent, no route opened.
        {
            let rig = OnlineRig::new(None, false);
            let (ty, body) = rig
                .send_op(&gateway_op(
                    "apikey:openai-gw-no-fusiform",
                    "openai-gw-no-fusiform",
                ))
                .await;
            assert_stored_unmarked(&rig, ty, &body, "apikey:openai-gw-no-fusiform");
        }
        // An outbound-less surface never reaches a running Fusiform stand-in either.
        {
            let stand_in = FusiformToolStandIn::start(
                None,
                FusiformReplyScript::Body(FrameType::Error, no_coverage_error_body()),
            );
            let rig = OnlineRig::new(Some(stand_in), false);
            let (ty, body) = rig
                .send_op(&gateway_op(
                    "apikey:openai-gw-detached",
                    "openai-gw-detached",
                ))
                .await;
            assert_stored_unmarked(&rig, ty, &body, "apikey:openai-gw-detached");
            let stand_in = rig.stand_in.as_ref().unwrap();
            assert!(stand_in.requests().is_empty());
            assert!(stand_in.opens().is_empty());
        }

        // Ordinary non-gateway admin creates never ask Model Catalog about gateway
        // coverage even when a no_coverage script is armed.
        {
            let stand_in = FusiformToolStandIn::start(
                None,
                FusiformReplyScript::Body(FrameType::Error, no_coverage_error_body()),
            );
            let rig = OnlineRig::new(Some(stand_in), true);
            let op = json!({
                "op": "admin.store",
                "v": 1,
                "id": "apikey:ordinary-key",
                "record": VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "operator",
                    b"gateway-key-canary".to_vec(),
                    None,
                ),
                "audit_op": "put",
                "mode": {"kind": "create"},
            });
            let (ty, body) = rig.send_op(&op).await;
            assert_stored_unmarked(&rig, ty, &body, "apikey:ordinary-key");
            assert_eq!(body["result"], json!({"stored": true}));
            let stand_in = rig.stand_in.as_ref().unwrap();
            assert!(stand_in.requests().is_empty());
            assert!(stand_in.opens().is_empty());
        }

        // A refused creation is not a stored key: no Fusiform call and no member.
        {
            let stand_in = FusiformToolStandIn::start(
                None,
                FusiformReplyScript::Body(FrameType::Error, no_coverage_error_body()),
            );
            let rig = OnlineRig::new(Some(stand_in), true);
            let mut op = gateway_op("apikey:openai-gw-refused", "openai-gw-refused");
            op["base_url"] = json!("http://localhost:4000/v1/messages");
            let (ty, body) = rig.send_op(&op).await;
            assert_ne!(ty, FrameType::Response, "{body}");
            assert!(!body.to_string().contains("gateway_model_coverage"));
            assert!(rig.store.get("apikey:openai-gw-refused").is_err());
            let stand_in = rig.stand_in.as_ref().unwrap();
            assert!(stand_in.requests().is_empty());
            assert!(stand_in.opens().is_empty());
        }
    }

    #[tokio::test]
    async fn online_gateway_create_stalled_fusiform_keeps_committed_key_without_waiting() {
        // Start unpaused so real loopback handshake and route.open I/O finish before
        // time is frozen; only the unanswered catalog.get await sees virtual time.
        let stand_in = FusiformToolStandIn::start(None, FusiformReplyScript::Silent);
        let seen = stand_in.request_seen();
        let rig = OnlineRig::new(Some(stand_in), true);
        let op = gateway_op("apikey:openai-gw-stalled", "openai-gw-stalled");
        let op_body = op.to_string();
        let tag = rig.challenge_and_sign(&op_body).await;
        let surface = Arc::clone(&rig.surface);
        let admin = Arc::clone(&rig.admin);
        let mut reply_task = tokio::spawn(async move {
            crate::tests::routed_reply(
                &surface,
                &admin,
                CHANNEL,
                crate::OP_ADMIN_OP,
                json!({"op_body": op_body, "tag_hex": tag}),
            )
            .await
        });

        // Awaited event: Fusiform received catalog.get and is never going to answer.
        tokio::time::timeout(TEST_HANG_GUARD, seen.notified())
            .await
            .expect("catalog.get reached the silent stand-in");

        // The key committed before Fusiform was asked: it is already durable now.
        assert_eq!(
            rig.store
                .get("apikey:openai-gw-stalled")
                .unwrap()
                .payload
                .expose(),
            b"gateway-key-canary"
        );
        assert!(!reply_task.is_finished());

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(5)).await;
        let (ty, bytes) = tokio::time::timeout(Duration::from_secs(1), &mut reply_task)
            .await
            .expect("admin.op replied after the virtual deadline")
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_stored_unmarked(&rig, ty, &body, "apikey:openai-gw-stalled");
        assert_eq!(rig.stand_in.as_ref().unwrap().requests().len(), 1);
    }
}
