//! What every adapter does with a successful renewal whose reply is odd in one member.
//! The service has replaced the refresh token by then, so the new tokens must be kept.

use super::*;
use fixture::FixtureTransport;
use serde_json::{json, Value};

/// Adapters whose replies have no `expires_in`, or that never call a token endpoint.
/// Meta refuses an unreadable expiry on purpose: it would otherwise assume one.
const WITHOUT_EXPIRES_IN: &[&str] = &[
    cursor::ADAPTER_NAME,
    devin::ADAPTER_NAME,
    digitalocean::ADAPTER_NAME,
    github_app::ADAPTER_NAME,
    github_copilot::ADAPTER_NAME,
    meta::ADAPTER_NAME,
];

fn adapters() -> Vec<std::sync::Arc<dyn RefreshAdapter>> {
    let adapters: Vec<_> = registered_refresh_adapters(Default::default())
        .into_iter()
        .filter(|adapter| !WITHOUT_EXPIRES_IN.contains(&adapter.name()))
        .collect();
    assert_eq!(adapters.len(), 11, "every registered adapter is classified");
    adapters
}

/// Renew the same stored login with `adapter`, answered with `reply` and status 200.
async fn renew(adapter: &dyn RefreshAdapter, reply: &Value) -> RefreshedTokens {
    let cred = OAuthCredential {
        access_token: "old-access".to_owned().into(),
        refresh_token: "old-refresh".to_owned().into(),
        expires_at_ms: Some(0),
        token_url: "https://mcp.notion.com/token".into(),
        client_id: Some("client".into()),
        client_secret: Some("secret".to_owned().into()),
        mcp_token_auth: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    let http = FixtureTransport::ok(200, reply.to_string());
    adapter
        .refresh_for_record_with_metadata(
            "oauth:notion",
            &cred,
            Some("https://mcp.notion.com/mcp"),
            &http,
        )
        .await
        .unwrap_or_else(|error| panic!("{} refused {reply}: {error}", adapter.name()))
        .0
}

#[tokio::test]
async fn an_odd_expires_in_never_costs_the_renewed_tokens() {
    for adapter in adapters() {
        for (expires_in, known) in [
            (json!(3600), true),
            (json!("3600"), true),
            (json!(3599.5), true),
            (json!("3599.5"), true),
            (json!("soon"), false),
            (json!(""), false),
            (json!(true), false),
            (json!([3600]), false),
            (Value::Null, false),
        ] {
            // Slack reports success as `ok`; every other service ignores it.
            let mut reply = json!({
                "ok": true,
                "access_token": "new-access",
                "refresh_token": "new-refresh",
                "expires_in": expires_in,
            });
            let name = adapter.name();
            let tokens = renew(adapter.as_ref(), &reply).await;
            assert_eq!(tokens.access_token.expose(), "new-access", "{name}");
            assert_eq!(tokens.refresh_token.expose(), "new-refresh", "{name}");
            assert_eq!(tokens.expires_at_ms.is_some(), known, "{name} {expires_in}");

            reply.as_object_mut().unwrap().remove("expires_in");
            let tokens = renew(adapter.as_ref(), &reply).await;
            assert_eq!(tokens.refresh_token.expose(), "new-refresh", "{name}");
            assert_eq!(tokens.expires_at_ms, None, "{name}");
        }
    }
}

#[tokio::test]
async fn an_empty_refresh_token_never_replaces_the_stored_one() {
    for adapter in adapters() {
        // An MCP server that sends an empty one gets a new sign-in instead.
        if [mcp::ADAPTER_NAME, mcp::GENERIC_ADAPTER_NAME].contains(&adapter.name()) {
            continue;
        }
        let reply = json!({
            "ok": true,
            "access_token": "new-access",
            "refresh_token": "",
            "expires_in": 3600,
        });
        let tokens = renew(adapter.as_ref(), &reply).await;
        let name = adapter.name();
        assert_eq!(tokens.access_token.expose(), "new-access", "{name}");
        assert_eq!(tokens.refresh_token.expose(), "old-refresh", "{name}");
    }
}

#[test]
fn expires_in_reads_whole_seconds_or_nothing() {
    #[derive(serde::Deserialize)]
    struct Reply {
        #[serde(default, deserialize_with = "crate::oauth_login::read_expires_in")]
        expires_in: Option<i64>,
    }
    for (raw, seconds) in [
        ("3600", Some(3600)),
        ("3599.5", Some(3599)),
        ("3.6e3", Some(3600)),
        ("\" 3600 \"", Some(3600)),
        ("\"3599.5\"", Some(3599)),
        // The caller treats a negative lifetime as unknown.
        ("-0.5", Some(-1)),
        ("9223372036854775807", Some(i64::MAX)),
        // The largest fraction that is still read, and the first one that isn't.
        ("999999999999.0", Some(999_999_999_999)),
        ("1000000000000.0", None),
        ("1e300", None),
        ("\"NaN\"", None),
        ("\"inf\"", None),
        ("\"\"", None),
        ("{\"seconds\":3600}", None),
    ] {
        let reply: Reply = serde_json::from_str(&format!("{{\"expires_in\":{raw}}}")).unwrap();
        assert_eq!(reply.expires_in, seconds, "{raw}");
    }
}
