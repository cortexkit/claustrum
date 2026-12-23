//! Provider observations stored beside credential tokens.

use serde::{Deserialize, Serialize};

/// The subscription plan a provider reported, stored encrypted inside the VaultRecord
/// beside its tokens. `raw` is the provider's own value (a ChatGPT `chatgpt_plan_type`,
/// a Claude `rate_limit_tier` or `organization_type`, an xAI `tier` number as text); one
/// the mapping does not recognise is kept in `raw` for diagnosis and gets no `tier`,
/// never a guessed one.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedPlan {
    pub tier: Option<String>,
    pub raw: Option<String>,
    pub observed_at_ms: i64,
}

impl DetectedPlan {
    pub fn observed(raw: Option<String>, tier: Option<&str>) -> Self {
        Self {
            tier: tier.map(str::to_owned),
            raw,
            observed_at_ms: chrono::Utc::now().timestamp_millis(),
        }
    }
}

/// The plan an access token itself reports. `None` for an adapter whose access tokens
/// carry no plan claim the vault reads.
pub fn access_token_plan(refresh_adapter: &str, access_token: &str) -> Option<DetectedPlan> {
    match refresh_adapter {
        "openai" => Some(chatgpt_plan(access_token)),
        "xai" => Some(xai_plan(access_token)),
        _ => None,
    }
}

pub fn chatgpt_plan(access_token: &str) -> DetectedPlan {
    let raw = crate::oauth::decode_jwt_claims(access_token).and_then(|claims| {
        claims
            .get("https://api.openai.com/auth")?
            .get("chatgpt_plan_type")?
            .as_str()
            .map(str::to_owned)
    });
    let tier = match raw.as_deref() {
        Some("pro") => Some("pro_200"),
        Some("prolite") => Some("pro_100"),
        // OpenAI's Pro Max plan, $500 a month; Fusiform prices it as `openai/pro_500`.
        Some("promax") => Some("pro_500"),
        Some("plus") => Some("plus"),
        Some("free") => Some("free"),
        Some("go") => Some("go"),
        Some("edu" | "education") => Some("edu"),
        Some(
            "enterprise"
            | "hc"
            | "ent26"
            | "hc_consumption"
            | "law"
            | "finserv"
            | "enterprise_cbp_automation"
            | "enterprise_cbp_usage_based",
        ) => Some("enterprise"),
        // OpenAI also uses these values, but nothing shows which paid seat each one is:
        // `team`, `self_serve_business_prolite`, `k12`, `business`,
        // `self_serve_business_usage_based`, `edu_plus`, `edu_pro`, `sci`, `sci_plus`,
        // `guest`, `free_workspace`, `quorum`. A guessed tier would price the account
        // wrongly, so they stay unmapped and the daemon warns about them.
        _ => None,
    };
    DetectedPlan::observed(raw, tier)
}

/// xAI numbers its plans in the access token's top-level `tier` claim. Only a JSON
/// number counts as an observation: a string or any other type leaves `raw` empty.
pub fn xai_plan(access_token: &str) -> DetectedPlan {
    let claim = crate::oauth::decode_jwt_claims(access_token)
        .and_then(|claims| claims.get("tier")?.as_number().cloned());
    let tier = match claim.as_ref().and_then(serde_json::Number::as_u64) {
        Some(0) => Some("free"),
        Some(1) => Some("supergrok"),
        Some(3) => Some("x_premium"),
        Some(4) => Some("x_premium_plus"),
        Some(5) => Some("supergrok_heavy"),
        Some(6) => Some("supergrok_lite"),
        Some(7) => Some("supergrok_plus"),
        _ => None,
    };
    DetectedPlan::observed(claim.map(|number| number.to_string()), tier)
}
