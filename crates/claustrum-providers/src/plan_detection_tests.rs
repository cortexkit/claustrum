#![cfg_attr(not(test), allow(dead_code, unused_imports))]

use super::*;
use crate::oauth::OAuthCredential;
use crate::record::VaultRecord;
use crate::refresh_adapters::{fixture::FixtureTransport, HttpResponse};
use base64::Engine;

pub fn jwt(plan: Option<&str>) -> String {
    jwt_with(&match plan {
        Some(plan) => {
            serde_json::json!({"https://api.openai.com/auth": {"chatgpt_plan_type": plan}})
        }
        None => serde_json::json!({}),
    })
}

/// A synthetic xAI access token. `None` leaves the `tier` claim out.
pub fn xai_jwt(tier: Option<serde_json::Value>) -> String {
    jwt_with(&match tier {
        Some(tier) => serde_json::json!({"sub": "fixture-xai-account", "tier": tier}),
        None => serde_json::json!({"sub": "fixture-xai-account"}),
    })
}

fn jwt_with(claims: &serde_json::Value) -> String {
    format!(
        "e30.{}.signature",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(claims).unwrap())
    )
}

/// Plan types OpenAI uses whose seat is unknown, so the vault gives them no tier.
pub const CHATGPT_UNMAPPED: [&str; 12] = [
    "team",
    "self_serve_business_prolite",
    "k12",
    "business",
    "self_serve_business_usage_based",
    "edu_plus",
    "edu_pro",
    "sci",
    "sci_plus",
    "guest",
    "free_workspace",
    "quorum",
];

// The profile fields used for pricing are organization.organization_type and
// organization.rate_limit_tier. This sanitized public example (Claude Code issue
// #48460) pins that nesting, not an independently captured live response.
pub const PROFILE: &[u8] = br#"{"account":{"uuid":"account"},"organization":{"uuid":"org","organization_type":"claude_max","rate_limit_tier":"default_claude_max_20x"}}"#;
pub const ANTHROPIC_TOKENS: &[u8] = br#"{"token_type":"Bearer","access_token":"sk-ant-oat01-new-access","refresh_token":"sk-ant-ort01-new-refresh","expires_in":28800,"scope":"user:profile user:inference"}"#;

#[test]
fn chatgpt_mapping_is_exact_and_unknown_claims_never_guess() {
    for (raw, tier) in [
        (Some("pro"), Some("pro_200")),
        (Some("prolite"), Some("pro_100")),
        (Some("promax"), Some("pro_500")),
        (Some("plus"), Some("plus")),
        (Some("free"), Some("free")),
        (Some("go"), Some("go")),
        (Some("edu"), Some("edu")),
        (Some("education"), Some("edu")),
        (Some("enterprise"), Some("enterprise")),
        (Some("hc"), Some("enterprise")),
        (Some("ent26"), Some("enterprise")),
        (Some("hc_consumption"), Some("enterprise")),
        (Some("law"), Some("enterprise")),
        (Some("finserv"), Some("enterprise")),
        (Some("enterprise_cbp_automation"), Some("enterprise")),
        (Some("enterprise_cbp_usage_based"), Some("enterprise")),
        (Some("Enterprise"), None),
        (Some("enterprise_cbp"), None),
        (Some("pro_500"), None),
        (Some("PRO"), None),
        (Some("PROMAX"), None),
        (Some(""), None),
        (None, None),
    ] {
        let plan = chatgpt_plan(&jwt(raw));
        assert_eq!(plan.tier.as_deref(), tier, "{raw:?}");
        assert_eq!(plan.raw.as_deref(), raw);
        assert!(plan.observed_at_ms > 0);
    }
    for raw in CHATGPT_UNMAPPED {
        let plan = chatgpt_plan(&jwt(Some(raw)));
        assert_eq!(plan.tier, None, "{raw}");
        assert_eq!(plan.raw.as_deref(), Some(raw));
    }
    assert_eq!(chatgpt_plan("not a jwt").tier, None);
}

#[test]
fn xai_mapping_reads_only_known_numbers() {
    use serde_json::json;
    for (claim, raw, tier) in [
        (Some(json!(0)), Some("0"), Some("free")),
        (Some(json!(1)), Some("1"), Some("supergrok")),
        (Some(json!(2)), Some("2"), None),
        (Some(json!(3)), Some("3"), Some("x_premium")),
        (Some(json!(4)), Some("4"), Some("x_premium_plus")),
        (Some(json!(5)), Some("5"), Some("supergrok_heavy")),
        (Some(json!(6)), Some("6"), Some("supergrok_lite")),
        (Some(json!(7)), Some("7"), Some("supergrok_plus")),
        (Some(json!(8)), Some("8"), None),
        (Some(json!(-1)), Some("-1"), None),
        (Some(json!(1.5)), Some("1.5"), None),
        // 2^32 + 5: cut down to 32 bits this would read as 5, a mapped number.
        (Some(json!(4_294_967_301_u64)), Some("4294967301"), None),
        (Some(json!(u64::MAX)), Some("18446744073709551615"), None),
        (Some(json!("5")), None, None),
        (Some(json!("supergrok")), None, None),
        (Some(json!(null)), None, None),
        (Some(json!(true)), None, None),
        (None, None, None),
    ] {
        let plan = xai_plan(&xai_jwt(claim.clone()));
        assert_eq!(plan.tier.as_deref(), tier, "{claim:?}");
        assert_eq!(plan.raw.as_deref(), raw, "{claim:?}");
        assert!(plan.observed_at_ms > 0);
    }
    let opaque = xai_plan("not a jwt");
    assert_eq!((opaque.tier, opaque.raw), (None, None));
}

#[test]
fn xai_login_records_a_plan_only_when_the_token_names_one() {
    use serde_json::json;
    let detected = |claim| record("xai", xai_jwt(claim)).detected_plan;
    let heavy = detected(Some(json!(5))).unwrap();
    assert_eq!(heavy.tier.as_deref(), Some("supergrok_heavy"));
    assert_eq!(heavy.raw.as_deref(), Some("5"));
    let unknown = detected(Some(json!(42))).unwrap();
    assert_eq!(unknown.tier, None);
    assert_eq!(unknown.raw.as_deref(), Some("42"));
    assert_eq!(detected(Some(json!("5"))), None);
    assert_eq!(detected(None), None);
    assert_eq!(
        record("github-copilot", xai_jwt(Some(json!(5)))).detected_plan,
        None
    );
}

#[test]
fn anthropic_mapping_is_exact_not_a_suffix_guess() {
    let max = Some("claude_max");
    let pro = Some("claude_pro");
    for (organization_type, rate_limit, tier) in [
        (max, Some("default_claude_max_20x"), Some("max_20x")),
        (max, Some("default_claude_max_5x"), Some("max_5x")),
        (max, Some("default_claude_pro"), Some("pro")),
        (max, Some("future_max_20x"), None),
        (max, Some("default_claude_max_100x"), None),
        (max, Some(""), None),
        (pro, None, Some("pro")),
        (None, None, None),
        (None, pro, None),
        (Some("default_claude_max_20x"), None, None),
        (Some("default_claude_max_5x"), None, None),
        (Some("default_claude_pro"), None, None),
        (None, Some("unknown"), None),
        (Some("unknown"), None, None),
        (pro, Some("unknown"), None),
    ] {
        let mut profile = serde_json::json!({"organization": {}});
        if let Some(value) = organization_type {
            profile["organization"]["organization_type"] = serde_json::json!(value);
        }
        if let Some(value) = rate_limit {
            profile["organization"]["rate_limit_tier"] = serde_json::json!(value);
        }
        let body = serde_json::to_vec(&profile).unwrap();
        let plan = decode_anthropic_profile(&body).unwrap().plan;
        assert_eq!(plan.tier.as_deref(), tier, "{profile}");
        assert_eq!(plan.raw.as_deref(), rate_limit.or(organization_type));
    }
    assert!(decode_anthropic_profile(br#"{"organization":{"rate_limit_tier":42}}"#).is_err());
}

#[test]
fn claude_company_organisations_never_get_a_personal_plan() {
    for rate_limit in [
        None,
        Some("default_claude_max_5x"),
        Some("default_claude_max_20x"),
        Some("default_claude_pro"),
        Some("future"),
    ] {
        for (organization_type, tier) in [
            ("claude_enterprise", Some("enterprise")),
            ("claude_team", None),
        ] {
            let plan = decode_anthropic_profile(
                &serde_json::to_vec(&serde_json::json!({"organization": {
                    "organization_type": organization_type,
                    "rate_limit_tier": rate_limit,
                }}))
                .unwrap(),
            )
            .unwrap()
            .plan;
            assert_eq!(
                plan.tier.as_deref(),
                tier,
                "{organization_type} {rate_limit:?}"
            );
            assert_eq!(plan.raw.as_deref(), Some(organization_type));
        }
    }
    // A personal Max profile names its organisation type too, and keeps its tier.
    let personal = decode_anthropic_profile(PROFILE).unwrap().plan;
    assert_eq!(personal.tier.as_deref(), Some("max_20x"));
    assert_eq!(personal.raw.as_deref(), Some("default_claude_max_20x"));
}

fn record(adapter: &str, access: String) -> VaultRecord {
    VaultRecord::new_oauth(
        "login",
        adapter,
        OAuthCredential {
            access_token: access.clone().into(),
            refresh_token: "refresh".to_owned().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec!["user:profile".into()],
        },
        access.into_bytes(),
    )
}

#[tokio::test]
async fn chatgpt_login_detects_the_access_token_not_the_id_token() {
    let body = serde_json::to_vec(&serde_json::json!({"access_token":jwt(Some("prolite")),"refresh_token":"refresh","id_token":jwt(Some("pro"))})).unwrap();
    let http = FixtureTransport::ok(200, body);
    let tokens = crate::oauth_login::exchange_authorization_code_form(
        &http,
        crate::refresh_adapters::openai::TOKEN_URL,
        "client",
        "redirect",
        &crate::oauth_login::Callback {
            code: "code".into(),
            state: "state".into(),
            iss: None,
        },
        "state",
        "verifier",
        &[],
        0,
    )
    .await
    .unwrap();
    let mut record = record("openai", tokens.access_token);
    detect_login_plan(&http, &mut record).await.unwrap();
    assert_eq!(
        record.detected_plan.unwrap().tier.as_deref(),
        Some("pro_100")
    );
    assert_eq!(http.requests().len(), 1, "ChatGPT adds no request");
}

#[tokio::test]
async fn anthropic_login_detects_profile_with_the_minted_bearer() {
    let http = FixtureTransport::new(vec![
        Ok(HttpResponse {
            status: 200,
            body: ANTHROPIC_TOKENS.to_vec(),
        }),
        Ok(HttpResponse {
            status: 200,
            body: PROFILE.to_vec(),
        }),
    ]);
    let tokens = crate::oauth_login::exchange_authorization_code(
        &http,
        crate::refresh_adapters::anthropic::LOGIN_TOKEN_URL,
        "client",
        "redirect",
        &crate::oauth_login::Callback {
            code: "code".into(),
            state: "state".into(),
            iss: None,
        },
        "state",
        "verifier",
        0,
    )
    .await
    .unwrap();
    let mut record = record("anthropic", tokens.tokens.access_token);
    detect_login_plan(&http, &mut record).await.unwrap();
    assert_eq!(
        record.detected_plan.unwrap().tier.as_deref(),
        Some("max_20x")
    );
    let requests = http.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].method, "GET");
    assert_eq!(requests[1].url, PROFILE_URL);
    assert_eq!(
        requests[1].headers,
        [(
            "Authorization".into(),
            "Bearer sk-ant-oat01-new-access".into()
        )]
    );
}

#[tokio::test]
async fn anthropic_profile_failure_preserves_login_tokens_and_old_detection() {
    for response in [
        Err(RefreshError::Transport("offline".into())),
        Ok(HttpResponse {
            status: 503,
            body: vec![],
        }),
        Ok(HttpResponse {
            status: 200,
            body: b"invalid".to_vec(),
        }),
    ] {
        let http = FixtureTransport::new(vec![response]);
        let mut record = record("anthropic", "access".into());
        record.detected_plan = Some(decode_anthropic_profile(PROFILE).unwrap().plan);
        let before = record.clone();
        assert!(detect_login_plan(&http, &mut record).await.is_err());
        assert_eq!(record, before);
    }
}
