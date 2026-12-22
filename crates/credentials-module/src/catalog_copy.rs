//! Background reads of the optional Model Catalog. Listings use only the store and
//! Model Catalog's trust file.

use std::{future::Future, sync::Arc, time::Duration};

use credentials_core::{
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
    // It also can't confirm a copy read under another trust period.
    let fetched = if store.catalog_trust().needs_fresh_prices(trust_id)
        || was_withdrawn
        || (trust_id.is_none() && trust_seen)
        || saved.is_none_or(|saved| {
            saved.rates_version != rates_version
                || saved.trust_id.as_deref() != trust_id
                || now_ms().saturating_sub(saved.fetched_at_ms) > CATALOG_COPY_REFRESH_LIMIT_MS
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

/// Model Catalog serves `catalog.status` and `plan.prices` on its tool-provider
/// role; it declares no management surface, so the daemon refuses a route opened
/// to one before the call reaches the module. A tool-provider route carries the
/// tool-call envelope (`name` plus `arguments`); Model Catalog refuses any other
/// body as `bad_request` before it reads the tool.
fn catalog_call(tool: &str, arguments: Value) -> RouteCall {
    RouteCall {
        target: RouteTarget::ToolProvider {
            module_id: "fusiform".to_owned(),
        },
        prelude: None,
        request: json!({"name": tool, "arguments": arguments}),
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
                        client
                            .call(
                                "fusiform-plan-prices",
                                catalog_call(method, params),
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
            "../tests/fixtures/catalog-plan-prices-source/served-cases.json"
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
            include_str!("../tests/fixtures/catalog-plan-prices-source/live-catalog-status.json");
        let live_prices =
            include_str!("../tests/fixtures/catalog-plan-prices-source/live-plan-prices.json");
        let golden: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/catalog-plan-prices-source/served-cases.json"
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
    fn charge_basis_validates_unused_price_data_but_accepts_open_claim_strings() {
        let mut reply: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/catalog-plan-prices-source/live-plan-prices.json"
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
