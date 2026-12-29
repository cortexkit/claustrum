//! Try the first step of a sign-in at MCP servers, with the vault's own code and without a person.
//!
//! Reads one server address per line from stdin and prints one JSON object per line. For each
//! server it does what `ck auth login` does before it opens the browser: discovery, the choice
//! between the published client document and dynamic registration, and the registration. Then it
//! asks the sign-in page whether it takes this client and callback. Nobody signs in, no token is
//! requested and nothing is stored here. A server that registers clients keeps one new, unused
//! client named "CortexKit".
//!
//! `cargo run -p claustrum-providers --example mcp_first_step < addresses.txt`

use std::io::BufRead;

use claustrum_providers::{
    http::ReqwestTransport,
    oauth_login::{build_authorize_url, generate_pkce, generate_state, LoginError},
    refresh_adapters::{
        mcp::{prepare_generic, GenericLoginError, Resource},
        HttpTransport,
    },
};
use serde_json::{json, Value};

/// The vault listens on a free port for each sign-in. Any port shows what a server does with it.
const CALLBACK: &str = "http://127.0.0.1:51234/callback";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let http = ReqwestTransport::new()?;
    for line in std::io::stdin().lock().lines() {
        let address = line?.trim().to_owned();
        if address.is_empty() {
            continue;
        }
        let mut row = first_step(&address, &http).await;
        row["address"] = address.into();
        println!("{row}");
    }
    Ok(())
}

async fn first_step(address: &str, http: &ReqwestTransport) -> Value {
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
        .probe_get(&url, &[("Accept", "text/html")], Some("location"))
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
