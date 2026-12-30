//! Try the first step of a sign-in at MCP servers, with the vault's own code and without a person.
//!
//! Reads one server address per line from stdin and prints one JSON object per line. For each
//! server it does what `ck auth login` does before it opens the browser: discovery, the choice
//! between the published client document and dynamic registration, and the registration. Then it
//! asks the sign-in page whether it takes this client and callback. Nobody signs in, no token is
//! requested and nothing is stored here. A server that registers clients keeps one new, unused
//! client named "CortexKit".
//!
//! With `--dry` nothing is registered: a server that needs it gets `"client":"would_register"`.
//!
//! `cargo run -p claustrum-providers --example mcp_first_step -- [--dry] < addresses.txt`

use std::{
    io::{BufRead, Write},
    sync::atomic::{AtomicBool, Ordering},
    sync::Mutex,
    time::Duration,
};

use claustrum_providers::{
    http::ReqwestTransport,
    oauth_login::{build_authorize_url, generate_pkce, generate_state, LoginError},
    refresh_adapters::{
        mcp::{prepare_generic, GenericLoginError, Resource},
        BoundedHttpResponse, HttpProbeResponse, HttpResponse, HttpTransport,
        OAuthDiscoveryResponse, RefreshError,
    },
};
use serde_json::{json, Value};

/// The vault listens on a free port for each sign-in. Any port shows what a server does with it.
const CALLBACK: &str = "http://127.0.0.1:51234/callback";

/// One server may take this long for all its answers together.
const SERVER_TIME: Duration = Duration::from_secs(45);

/// The vault's transport, but a dry run sends no registration.
struct Transport {
    inner: ReqwestTransport,
    dry: bool,
    held_back: AtomicBool,
    refusal_reason: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl HttpTransport for Transport {
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        // The registration is the only POST; the probe for metadata has its own method below.
        if self.dry {
            self.held_back.store(true, Ordering::Relaxed);
            return Err(RefreshError::Transport("dry run".into()));
        }
        let response = self.inner.post(url, headers, content_type, body).await?;
        if matches!(response.status, 400 | 401 | 403 | 422) {
            *self.refusal_reason.lock().unwrap() = refusal_reason(&response.body);
        }
        Ok(response)
    }

    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        self.inner.get(url, headers).await
    }

    async fn get_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        self.inner.get_bounded(url, headers, max).await
    }

    async fn oauth_discovery(
        &self,
        url: &str,
        probe: bool,
    ) -> Result<OAuthDiscoveryResponse, RefreshError> {
        self.inner.oauth_discovery(url, probe).await
    }

    async fn probe_get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        response_header: Option<&str>,
    ) -> Result<HttpProbeResponse, RefreshError> {
        self.inner.probe_get(url, headers, response_header).await
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let dry = match args.as_slice() {
        [] => false,
        [flag] if flag == "--dry" => true,
        _ => return Err("the only option is --dry".into()),
    };
    let http = Transport {
        inner: ReqwestTransport::new()?,
        dry,
        held_back: AtomicBool::new(false),
        refusal_reason: Mutex::new(None),
    };
    for line in std::io::stdin().lock().lines() {
        let address = line?.trim().to_owned();
        if address.is_empty() {
            continue;
        }
        http.held_back.store(false, Ordering::Relaxed);
        *http.refusal_reason.lock().unwrap() = None;
        let mut row = tokio::time::timeout(SERVER_TIME, first_step(&address, &http))
            .await
            .unwrap_or_else(|_| json!({"refused": "too_slow"}));
        if http.held_back.load(Ordering::Relaxed) {
            row = json!({"step": "registration", "client": "would_register"});
        }
        if let Some(reason) = http.refusal_reason.lock().unwrap().take() {
            row["reason"] = reason.into();
        }
        row["address"] = address.into();
        println!("{row}");
        std::io::stdout().flush()?;
    }
    Ok(())
}

/// Only this probe exposes provider diagnostics; the vault keeps its fixed refusal text.
fn refusal_reason(body: &[u8]) -> Option<String> {
    let reply: Value = serde_json::from_slice(body).ok()?;
    let mut reason = ["error", "error_description"]
        .into_iter()
        .filter_map(|field| reply[field].as_str())
        .collect::<Vec<_>>()
        .join(": ");
    if let Some(secret) = reply["client_secret"].as_str().filter(|s| !s.is_empty()) {
        reason = reason.replace(secret, "[redacted]");
    }
    let reason: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    (!reason.is_empty()).then_some(reason)
}

async fn first_step(address: &str, http: &Transport) -> Value {
    let resource = match Resource::parse(address.to_owned()) {
        Ok(resource) => resource,
        Err(error) => return json!({"step": "address", "refused": error.code()}),
    };
    let client = match prepare_generic(&resource, None, CALLBACK.to_owned(), http).await {
        Ok(client) => client,
        Err(GenericLoginError::Discovery(error)) => {
            return json!({
                "step": "discovery", "refused": error.code(), "detail": error.to_string(),
            })
        }
        Err(GenericLoginError::Registration(LoginError::RegistrationRefused(status))) => {
            return json!({
                "step": "registration", "refused": "registration_refused", "status": status,
            })
        }
        Err(GenericLoginError::Registration(error)) => {
            return json!({
                "step": "registration", "refused": "registration_failed",
                "detail": error.to_string(),
            })
        }
        Err(_) => {
            return json!({"step": "client_document", "refused": "client_document_unavailable"})
        }
    };
    // The address of the published document is itself the client's id.
    let how = if client
        .client_id
        .starts_with("https://account.cortexkit.io/")
    {
        "document"
    } else {
        "registered"
    };
    let mut row = json!({
        "step": "sign_in_page", "issuer": client.issuer(), "client": how, "scope": client.scope(),
    });
    let (Ok(pkce), Ok(state)) = (generate_pkce(), generate_state()) else {
        row["refused"] = "no_randomness".into();
        return row;
    };
    let scope: Vec<_> = client.scope().into_iter().collect();
    let Ok(url) = build_authorize_url(
        &client.authorize_url,
        &client.client_id,
        &client.redirect_uri,
        &scope,
        &pkce.challenge,
        &state,
        &[("resource", client.resource())],
    ) else {
        row["refused"] = "bad_sign_in_address".into();
        return row;
    };
    match http
        .probe_get(
            &url,
            &[("Accept", "text/html"), ("User-Agent", "CortexKit")],
            Some("location"),
        )
        .await
    {
        Ok(reply) => {
            row["status"] = reply.status.into();
            // Some servers don't answer 4xx, but redirect with an error for the program.
            let target = reply
                .header
                .and_then(|value| String::from_utf8(value).ok())
                .and_then(|value| url::Url::parse(&url).ok()?.join(&value).ok());
            if let Some(target) = target {
                row["redirect_host"] = target.host_str().into();
                if let Some((_, error)) = target.query_pairs().find(|(name, _)| name == "error") {
                    row["refused"] = error.into_owned().into();
                }
            }
            if matches!(reply.status, 400..=499) && !matches!(reply.status, 408 | 429) {
                row["refused"] = "sign_in_page_refused".into();
            }
        }
        Err(error) => row["refused"] = format!("unreachable: {error}").into(),
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_reason_keeps_only_bounded_printable_diagnostics() {
        let reply = json!({
            "error": "invalid\n_client",
            "error_description": format!("fixture-secret\u{7} {}", "é".repeat(200)),
            "client_secret": "fixture-secret",
            "unrelated": "not a diagnostic",
        });
        let reason = refusal_reason(reply.to_string().as_bytes()).unwrap();
        assert!(reason.starts_with("invalid_client: [redacted] é"));
        assert_eq!(reason.chars().count(), 200);
        assert_eq!(refusal_reason(b"<html>refused</html>"), None);
    }
}
