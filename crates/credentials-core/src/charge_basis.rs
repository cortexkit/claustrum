//! Resolve a credential's billing basis from local metadata and saved catalog claims.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChargeBasis {
    MeteredApi,
    SubscriptionIncluded,
}

impl ChargeBasis {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "metered_api" => Some(Self::MeteredApi),
            "subscription_included" => Some(Self::SubscriptionIncluded),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MeteredApi => "metered_api",
            Self::SubscriptionIncluded => "subscription_included",
        }
    }
}

const CHARGE_ALLOWANCE_AMOUNT_MAX: usize = 20;
const CHARGE_ALLOWANCE_USD_FRACTION_MAX: usize = 2;
const CHARGE_ALLOWANCE_UNIT_MAX: usize = 32;

/// A monthly credit exactly as entered, without rounding or changing its scale.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "AllowanceFields")]
pub struct ChargeAllowance {
    amount: String,
    unit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowanceFields {
    amount: String,
    unit: String,
}

impl TryFrom<AllowanceFields> for ChargeAllowance {
    type Error = &'static str;

    fn try_from(fields: AllowanceFields) -> Result<Self, Self::Error> {
        Self::new(fields.amount, fields.unit)
    }
}

impl ChargeAllowance {
    pub fn new(amount: String, unit: String) -> Result<Self, &'static str> {
        if unit.len() > CHARGE_ALLOWANCE_UNIT_MAX
            || !unit.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || !unit
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err("allowance unit must be a lowercase catalog token (up to 32 characters)");
        }
        let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        let (whole, fraction) = amount
            .split_once('.')
            .map_or((amount.as_str(), None), |(a, b)| (a, Some(b)));
        if amount.len() > CHARGE_ALLOWANCE_AMOUNT_MAX
            || !digits(whole)
            || (whole.len() > 1 && whole.starts_with('0'))
            || fraction.is_some_and(|part| {
                unit != "usd" || part.len() > CHARGE_ALLOWANCE_USD_FRACTION_MAX || !digits(part)
            })
            || !amount.bytes().any(|b| matches!(b, b'1'..=b'9'))
        {
            return Err("allowance amount must be a positive decimal (up to 20 characters, at most two fractional digits for usd only)");
        }
        Ok(Self { amount, unit })
    }

    pub fn amount(&self) -> &str {
        &self.amount
    }

    pub fn unit(&self) -> &str {
        &self.unit
    }

    pub(crate) fn widens(&self, old: Option<&Self>) -> bool {
        old.is_none_or(|old| self.unit != old.unit || self.hundredths() > old.hundredths())
    }

    fn hundredths(&self) -> u128 {
        let (whole, fraction) = self.amount.split_once('.').unwrap_or((&self.amount, ""));
        // Even a 20-digit whole number fits in u128 when scaled by 100.
        let whole: u128 = whole.parse().expect("validated whole amount");
        let fractional = match fraction.as_bytes() {
            [a, b] => (a - b'0') * 10 + (b - b'0'),
            [a] => (a - b'0') * 10,
            _ => 0,
        };
        whole * 100 + u128::from(fractional)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChargeBasisSource {
    Override,
    Plan,
    Method,
}

impl ChargeBasisSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Override => "override",
            Self::Plan => "plan",
            Self::Method => "method",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedChargeBasis {
    pub basis: ChargeBasis,
    pub source: ChargeBasisSource,
    pub until_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CatalogClaim {
    pub provider_id: String,
    pub key: String,
    pub basis: String,
    pub established_at_ms: u64,
    pub until_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CatalogTimelines {
    plans: Vec<CatalogClaim>,
    methods: Vec<CatalogClaim>,
}

impl CatalogTimelines {
    /// Validate every claim before keeping a new copy, including unrecognised values.
    /// Unknown values may supersede known ones and must not revive the older rule.
    pub fn new(mut plans: Vec<CatalogClaim>, mut methods: Vec<CatalogClaim>) -> Option<Self> {
        fn valid(claims: &mut [CatalogClaim]) -> bool {
            claims.sort_by(|a, b| {
                (&a.provider_id, &a.key, a.established_at_ms).cmp(&(
                    &b.provider_id,
                    &b.key,
                    b.established_at_ms,
                ))
            });
            claims.iter().all(|claim| {
                !claim.provider_id.is_empty()
                    && claim.provider_id.trim() == claim.provider_id
                    && claim
                        .until_ms
                        .is_none_or(|end| end > claim.established_at_ms)
            }) && claims.windows(2).all(|pair| {
                let [a, b] = pair else { unreachable!() };
                (&a.provider_id, &a.key) != (&b.provider_id, &b.key)
                    || a.until_ms.is_some_and(|end| end <= b.established_at_ms)
            })
        }
        (valid(&mut plans) && valid(&mut methods)).then_some(Self { plans, methods })
    }

    #[doc(hidden)]
    pub fn counts(&self) -> (usize, usize) {
        (self.methods.len(), self.plans.len())
    }
}

#[derive(Debug)]
pub struct CatalogCopy {
    pub rates_version: u64,
    /// The trust period Model Catalog named in the prices reply. `None` came from a
    /// Model Catalog without trust periods.
    pub trust_id: Option<String>,
    pub fetched_at_ms: u64,
    pub timelines: CatalogTimelines,
}

const CATALOG_COPY_STALE_LIMIT_MS: u64 = 24 * 60 * 60 * 1_000;

#[derive(Debug, Deserialize, Serialize)]
pub struct CatalogCopyStatus {
    pub catalog_copy_rates_version: u64,
    pub catalog_copy_fetched_at_ms: u64,
    pub catalog_copy_confirmed_at_ms: u64,
    pub catalog_copy_age_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
}

impl CatalogCopyStatus {
    pub fn new(copy: &CatalogCopy, confirmed_at_ms: u64, now_ms: u64) -> Self {
        // A time in the future says that a clock was wrong, not that the copy is new. Its age
        // isn't known, so it counts as too old.
        let known_age_ms = now_ms.checked_sub(confirmed_at_ms);
        let age_ms = known_age_ms.unwrap_or(CATALOG_COPY_STALE_LIMIT_MS + 1);
        Self {
            catalog_copy_rates_version: copy.rates_version,
            catalog_copy_fetched_at_ms: copy.fetched_at_ms,
            catalog_copy_confirmed_at_ms: confirmed_at_ms,
            catalog_copy_age_ms: age_ms,
            notices: (age_ms > CATALOG_COPY_STALE_LIMIT_MS)
                .then(|| "catalog_copy_stale".into())
                .into_iter()
                .collect(),
        }
    }

    pub fn attach(self, report: &mut serde_json::Value) {
        if let (Some(report), serde_json::Value::Object(fields)) =
            (report.as_object_mut(), serde_json::json!(self))
        {
            report.extend(fields);
        }
    }
}

pub fn auth_method(value: &str) -> Option<crate::ListAuthMethod> {
    use crate::ListAuthMethod::*;
    match value {
        "apikey" => Some(Apikey),
        "gateway" => Some(Gateway),
        "chatgpt" => Some(Chatgpt),
        "antigravity" => Some(Antigravity),
        "oauth" => Some(Oauth),
        _ => None,
    }
}

/// No answer is represented by `None`; listing readers interpret the absent fields
/// as unknown. Use exact catalog keys, never display labels or money amounts.
pub fn resolve(
    override_basis: Option<ChargeBasis>,
    catalog: Option<&CatalogTimelines>,
    provider_id: Option<&str>,
    tier: Option<&str>,
    method: Option<crate::ListAuthMethod>,
    now_ms: u64,
) -> Option<ResolvedChargeBasis> {
    if let Some(basis) = override_basis {
        return Some(ResolvedChargeBasis {
            basis,
            source: ChargeBasisSource::Override,
            until_ms: None,
        });
    }
    let catalog = catalog?;
    let provider_id = provider_id?;
    let lookup = |claims: &[CatalogClaim], key: &str, source| {
        let claim = claims.iter().rev().find(|claim| {
            claim.provider_id == provider_id
                && claim.key == key
                && claim.established_at_ms <= now_ms
                && claim.until_ms.is_none_or(|end| end > now_ms)
        })?;
        Some(ResolvedChargeBasis {
            basis: ChargeBasis::from_wire(&claim.basis)?,
            source,
            until_ms: claim.until_ms,
        })
    };
    tier.and_then(|tier| lookup(&catalog.plans, tier, ChargeBasisSource::Plan))
        .or_else(|| {
            lookup(
                &catalog.methods,
                method?.as_str(),
                ChargeBasisSource::Method,
            )
        })
}

#[cfg(test)]
mod tests {
    #[test]
    fn charge_allowance_amount_and_unit_grammar_has_exact_boundaries() {
        use super::ChargeAllowance;
        for (amount, unit) in [
            ("1", "a"),
            ("99999999999999999999", "requests"),
            ("5", "usd"),
            ("0.1", "usd"),
            ("0.01", "usd"),
            ("5.00", "usd"),
            ("12.50", "usd"),
            ("1000", "results_2"),
            ("1", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ] {
            let allowance = ChargeAllowance::new(amount.into(), unit.into()).unwrap();
            assert_eq!((allowance.amount(), allowance.unit()), (amount, unit));
        }
        for (amount, unit) in [
            ("", "usd"),
            ("0", "result"),
            ("0.00", "usd"),
            ("01", "result"),
            ("00.50", "usd"),
            ("1.000", "usd"),
            ("1.0", "token"),
            ("1.", "usd"),
            (".1", "usd"),
            ("+1", "usd"),
            ("-1", "usd"),
            ("1e2", "usd"),
            (" 1", "usd"),
            ("１", "usd"),
            ("999999999999999999999", "result"),
            ("1", ""),
            ("1", "USD"),
            ("1", "_unit"),
            ("1", "2unit"),
            ("1", "bad-unit"),
            ("1", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ] {
            assert!(
                ChargeAllowance::new(amount.into(), unit.into()).is_err(),
                "{amount} {unit}"
            );
        }
    }

    use super::*;
    use crate::ListAuthMethod::Apikey;

    fn claim(key: &str, basis: &str, start: u64, until: Option<u64>) -> CatalogClaim {
        CatalogClaim {
            provider_id: "sample".into(),
            key: key.into(),
            basis: basis.into(),
            established_at_ms: start,
            until_ms: until,
        }
    }

    #[test]
    fn charge_basis_time_boundaries_and_precedence_use_exact_keys() {
        use ChargeBasis::{MeteredApi, SubscriptionIncluded};
        use ChargeBasisSource::{Method, Override, Plan};
        let catalog = CatalogTimelines::new(
            vec![claim("plus", "subscription_included", 10, Some(20))],
            vec![
                claim("apikey", "metered_api", 5, Some(30)),
                claim("apikey", "subscription_included", 30, Some(40)),
            ],
        )
        .unwrap();
        let read = |key, now, override_basis| {
            resolve(
                override_basis,
                Some(&catalog),
                Some("sample"),
                key,
                Some(Apikey),
                now,
            )
            .map(|r| (r.basis, r.source, r.until_ms))
        };
        for (now, expected) in [
            (4, None),
            (5, Some((MeteredApi, Method, Some(30)))),
            (9, Some((MeteredApi, Method, Some(30)))),
            (10, Some((SubscriptionIncluded, Plan, Some(20)))),
            (19, Some((SubscriptionIncluded, Plan, Some(20)))),
            (20, Some((MeteredApi, Method, Some(30)))),
            (30, Some((SubscriptionIncluded, Method, Some(40)))),
            (40, None),
        ] {
            assert_eq!(read(Some("plus"), now, None), expected, "at {now}");
        }
        assert_eq!(
            read(Some("Plus"), 10, None),
            Some((MeteredApi, Method, Some(30)))
        );
        assert_eq!(
            read(Some("plus"), 10, Some(MeteredApi)),
            Some((MeteredApi, Override, None))
        );
        assert_eq!(
            resolve(None, None, Some("sample"), Some("plus"), Some(Apikey), 10),
            None
        );
        assert_eq!(
            resolve(
                None,
                Some(&catalog),
                Some("other"),
                Some("plus"),
                Some(Apikey),
                10
            ),
            None
        );
    }

    #[test]
    fn charge_basis_open_strings_fall_through_without_reviving_previous_claims() {
        let catalog = CatalogTimelines::new(
            vec![
                claim("plus", "future_basis", 10, None),
                claim("plus", "subscription_included", 0, Some(10)),
            ],
            vec![
                claim("apikey", "metered_api", 0, Some(20)),
                claim("apikey", "future_basis", 20, None),
                claim("future_method", "subscription_included", 0, None),
            ],
        )
        .unwrap();
        let read = |method, now| {
            resolve(
                None,
                Some(&catalog),
                Some("sample"),
                Some("plus"),
                auth_method(method),
                now,
            )
        };
        assert_eq!(read("apikey", 9).unwrap().source, ChargeBasisSource::Plan);
        assert_eq!(
            read("apikey", 10).unwrap().source,
            ChargeBasisSource::Method
        );
        assert_eq!(read("apikey", 20), None);
        assert_eq!(read("future_method", 20), None);
    }

    #[test]
    fn charge_basis_stale_notice_ages_the_confirmation_not_the_fetch() {
        let copy = CatalogCopy {
            rates_version: 7,
            trust_id: None,
            fetched_at_ms: 10,
            timelines: CatalogTimelines::new(vec![], vec![]).unwrap(),
        };
        let confirmed = 50;
        let boundary =
            CatalogCopyStatus::new(&copy, confirmed, confirmed + CATALOG_COPY_STALE_LIMIT_MS);
        assert_eq!(boundary.catalog_copy_fetched_at_ms, 10);
        assert_eq!(boundary.catalog_copy_confirmed_at_ms, confirmed);
        assert_eq!(boundary.catalog_copy_age_ms, CATALOG_COPY_STALE_LIMIT_MS);
        assert!(boundary.notices.is_empty());
        assert_eq!(
            CatalogCopyStatus::new(
                &copy,
                confirmed,
                confirmed + CATALOG_COPY_STALE_LIMIT_MS + 1
            )
            .notices,
            ["catalog_copy_stale"]
        );
        let ahead = CatalogCopyStatus::new(&copy, confirmed, confirmed - 1);
        assert_eq!(ahead.notices, ["catalog_copy_stale"], "a wrong clock");
        assert!(ahead.catalog_copy_age_ms > CATALOG_COPY_STALE_LIMIT_MS);
    }
}
