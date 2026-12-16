//! Background reads of the optional Model Catalog. Listings use only the store.

use std::{future::Future, sync::Arc, time::Duration};

use credentials_core::{
    charge_basis::{CatalogClaim, CatalogCopy, CatalogTimelines},
    store::EncryptedStore,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::federation::{management_surface, OutboundClient, RouteCall};

const POLL_INTERVAL: Duration = Duration::from_secs(60);
const CALL_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
struct Status {
    rates_version: i64,
}

fn decode_status(reply: Value) -> Option<u64> {
    Status::deserialize(reply)
        .ok()?
        .rates_version
        .try_into()
        .ok()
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

pub(crate) async fn poll_once<F, E>(
    store: &EncryptedStore,
    mut call: impl FnMut(&'static str, Value) -> F,
) -> Result<(), &'static str>
where
    F: Future<Output = Result<Value, E>>,
{
    let status = call("catalog.status", json!({"polls": 0}))
        .await
        .map_err(|_| "catalog.status unavailable")?;
    let rates_version = decode_status(status).ok_or("invalid catalog.status reply")?;
    let saved = store
        .catalog_copy_version()
        .map_err(|_| "could not read saved catalog version")?;
    if saved != Some(rates_version) {
        let reply = call("plan.prices", json!({}))
            .await
            .map_err(|_| "plan.prices unavailable")?;
        let timelines = decode_prices(reply).ok_or("invalid plan.prices reply")?;
        store
            .save_catalog_copy(&CatalogCopy {
                rates_version,
                fetched_at_ms: crate::callosum_fleet::now_ms(),
                timelines,
            })
            .map_err(|_| "could not save catalog copy")?;
    }
    store.confirm_catalog_copy(rates_version, crate::callosum_fleet::now_ms());
    Ok(())
}

pub(crate) fn spawn(
    store: Arc<EncryptedStore>,
    client: OutboundClient,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut cadence = tokio::time::interval(POLL_INTERVAL);
        cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut in_outage = false;
        loop {
            cadence.tick().await;
            let result = poll_once(&store, |method, params| {
                client.call(
                    "fusiform-plan-prices",
                    RouteCall {
                        target: management_surface("fusiform"),
                        prelude: None,
                        request: json!({"method": method, "params": params}),
                    },
                    CALL_DEADLINE,
                )
            })
            .await;
            if let Err(reason) = result {
                if !in_outage {
                    tracing::warn!(target: "claustrum.catalog", reason, "Model Catalog unavailable; retaining saved charge basis claims");
                }
            }
            // Wait for the next cadence even on failure; no retry spins on an absent module.
            in_outage = result.is_err();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
            decode_status(serde_json::from_str(live_status).unwrap()),
            Some(1_797_435_826_403)
        );
        assert_eq!(
            decode_status(golden["catalog.status — signed store release"]["response"].clone()),
            Some(2_000)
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
            (17, 10)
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
}
