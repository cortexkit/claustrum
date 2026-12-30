//! CLI drivers for login flows that do not fit the ordinary authorization-code table.
//!
//! Keeping these flows here leaves the command router's shared provider table small:
//! Cursor polls a browser challenge, Snowflake needs a dynamic callback port, and
//! DigitalOcean needs an explicit fragment-capture listener.

use credentials_core::oauth::OAuthCredential;
use credentials_core::oauth_login::{generate_pkce, generate_state, Callback, LoginTokens};
use credentials_core::record::VaultRecord;
use credentials_core::refresh_adapters::{cursor, devin, digitalocean, snowflake};
use credentials_core::ReqwestTransport;

use super::browser_login::{self, ApproveOn};
use super::{has_flag, login_id_is_valid, login_listener, optional, CliError};

pub(crate) struct SpecialLogin {
    pub id: String,
    pub record: VaultRecord,
    pub replace: bool,
}

impl SpecialLogin {
    pub fn receipt(&self) -> &'static str {
        if self.replace {
            "replaced"
        } else {
            "stored"
        }
    }
}

fn build_login(
    id: String,
    replace: bool,
    tokens: LoginTokens,
    adapter: &str,
    token_url: String,
    client_id: Option<&str>,
    scopes: &[&str],
) -> SpecialLogin {
    let oauth = OAuthCredential {
        access_token: tokens.access_token.clone().into(),
        refresh_token: tokens.refresh_token.into(),
        expires_at_ms: tokens.expires_at_ms,
        token_url,
        client_id: client_id.map(str::to_owned),
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: scopes.iter().map(|&scope| scope.to_owned()).collect(),
    };
    SpecialLogin {
        id,
        record: VaultRecord::new_oauth("login", adapter, oauth, tokens.access_token.into_bytes()),
        replace,
    }
}

/// Run one of the provider-specific CLI flows. `None` means the ordinary login
/// driver should handle the provider.
pub(crate) fn run(
    provider: &str,
    args: &[String],
    selected_id: Option<&str>,
    selected_replace: bool,
    preflight: &mut dyn FnMut(&str, bool) -> Result<(), CliError>,
) -> Result<Option<SpecialLogin>, CliError> {
    let driver: Driver = match provider {
        "cursor" => run_cursor,
        "devin" => run_devin,
        "snowflake" => run_snowflake,
        "digitalocean" => run_digitalocean,
        _ => return Ok(None),
    };
    // Before the driver touches the vault, a port or a browser. The listener and the link
    // both follow this one answer.
    let location = browser_login::checked_location(args, provider == "digitalocean")?;
    driver(args, location, selected_id, selected_replace, preflight).map(Some)
}

/// The arguments of [`run`] without the provider, and where the login is approved.
type Driver = fn(
    &[String],
    ApproveOn,
    Option<&str>,
    bool,
    &mut dyn FnMut(&str, bool) -> Result<(), CliError>,
) -> Result<SpecialLogin, CliError>;

/// Whether the login gets its answer only from a paste.
fn paste_only(args: &[String], location: ApproveOn) -> bool {
    location == ApproveOn::Other || has_flag(args, "--no-listener")
}

fn run_cursor(
    args: &[String],
    location: ApproveOn,
    selected_id: Option<&str>,
    selected_replace: bool,
    preflight: &mut dyn FnMut(&str, bool) -> Result<(), CliError>,
) -> Result<SpecialLogin, CliError> {
    let id = optional(args, "--id")
        .or_else(|| selected_id.map(str::to_string))
        .unwrap_or_else(|| cursor::DEFAULT_ID.to_string());
    if !login_id_is_valid(cursor::DEFAULT_ID, &id) {
        return Err(CliError::Usage(format!(
            "login --id must be '{}' or a labeled id",
            cursor::DEFAULT_ID
        )));
    }
    let replace = has_flag(args, "--replace") || selected_replace;
    preflight(&id, replace)?;
    let pkce = generate_pkce().map_err(|e| CliError::Io(format!("csprng: {e}")))?;
    let start = cursor::start_login(&pkce)
        .map_err(|e| CliError::Io(format!("building Cursor login URL: {e}")))?;
    browser_login::choose_and_present(
        args,
        location,
        &start.authorize_url,
        Some("the Cursor account"),
    )?;
    println!("Waiting for browser sign-in…");
    let poller = ReqwestTransport::new().map_err(|_| {
        CliError::Io("starting Cursor login poll: Cursor login poll transport failed".into())
    })?;
    let tokens = block_on(cursor::run_cursor_login(
        &poller,
        &start.uuid,
        &start.verifier,
    ))
    .map_err(|e| CliError::Io(e.to_string()))?;
    Ok(build_login(
        id,
        replace,
        tokens,
        cursor::ADAPTER_NAME,
        cursor::TOKEN_URL.to_string(),
        None,
        &[],
    ))
}

fn run_devin(
    args: &[String],
    location: ApproveOn,
    selected_id: Option<&str>,
    selected_replace: bool,
    preflight: &mut dyn FnMut(&str, bool) -> Result<(), CliError>,
) -> Result<SpecialLogin, CliError> {
    let id = optional(args, "--id")
        .or_else(|| selected_id.map(str::to_string))
        .unwrap_or_else(|| devin::DEFAULT_ID.to_string());
    if !login_id_is_valid(devin::DEFAULT_ID, &id) {
        return Err(CliError::Usage(format!(
            "login --id must be '{}' or a labeled id",
            devin::DEFAULT_ID
        )));
    }
    let replace = has_flag(args, "--replace") || selected_replace;
    preflight(&id, replace)?;
    let pkce = generate_pkce().map_err(|e| CliError::Io(format!("csprng: {e}")))?;
    let state = generate_state().map_err(|e| CliError::Io(format!("csprng: {e}")))?;
    let authorize_url = devin::authorize_url(devin::LOGIN_REDIRECT_URI, &state, &pkce.challenge)
        .map_err(|e| CliError::Io(format!("building Devin login URL: {e}")))?;
    let listener = if paste_only(args, location) {
        None
    } else {
        login_listener::loopback_bind_addr(devin::LOGIN_REDIRECT_URI)
            .and_then(|addr| login_listener::capture_callback(&addr))
    };
    let callback = open_and_read_callback(
        args,
        location,
        &authorize_url,
        listener,
        devin::LOGIN_REDIRECT_URI,
        &state,
        "After approving Devin, copy the full callback URL from the browser and paste it here:",
    )?;
    let http = ReqwestTransport::new().map_err(|e| CliError::Io(format!("http: {e}")))?;
    let tokens = block_on(devin::exchange_authorization_code(
        &http,
        &callback,
        &state,
        &pkce.verifier,
        chrono::Utc::now().timestamp_millis(),
    ))
    .map_err(|e| CliError::Io(e.to_string()))?;
    Ok(build_login(
        id,
        replace,
        tokens,
        devin::ADAPTER_NAME,
        devin::TOKEN_URL.to_string(),
        None,
        &[],
    ))
}

fn run_snowflake(
    args: &[String],
    location: ApproveOn,
    selected_id: Option<&str>,
    selected_replace: bool,
    preflight: &mut dyn FnMut(&str, bool) -> Result<(), CliError>,
) -> Result<SpecialLogin, CliError> {
    let selected_account = optional(args, "--id")
        .or_else(|| selected_id.map(str::to_string))
        .and_then(|id| {
            let suffix = id.strip_prefix("oauth:snowflake:")?;
            suffix.split(':').next().map(str::to_owned)
        });
    let account = match optional(args, "--account").or(selected_account) {
        Some(account) => account,
        None => {
            println!("Snowflake account identifier:");
            let mut account = String::new();
            std::io::stdin()
                .read_line(&mut account)
                .map_err(|e| CliError::Io(format!("reading Snowflake account: {e}")))?;
            account.trim().to_string()
        }
    };
    snowflake::validate_account(&account).map_err(account_usage)?;
    let default_id = snowflake::default_id(&account).map_err(account_usage)?;
    let id = optional(args, "--id")
        .or_else(|| selected_id.map(str::to_string))
        .unwrap_or_else(|| default_id.clone());
    snowflake::validate_credential_id(&account, &id).map_err(account_usage)?;

    let replace = has_flag(args, "--replace") || selected_replace;
    preflight(&id, replace)?;

    // Snowflake requires the actual callback port in the authorize URL. Reserve it
    // before opening the browser, then keep the listener alive through the redirect.
    let reserved = login_listener::capture_dynamic_callback().ok_or_else(|| {
        CliError::Io("could not bind a loopback callback port for Snowflake".into())
    })?;
    let port = reserved
        .local_addr()
        .map_err(|e| CliError::Io(format!("reading Snowflake callback port: {e}")))?
        .port();
    let redirect_uri = format!("{}{port}/", snowflake::LOGIN_REDIRECT_PREFIX);
    let pkce = generate_pkce().map_err(|e| CliError::Io(format!("csprng: {e}")))?;
    let state = generate_state().map_err(|e| CliError::Io(format!("csprng: {e}")))?;
    let authorize_url = snowflake::authorize_url(&account, &redirect_uri, &state, &pkce.challenge)
        .map_err(CliError::Io)?;
    let listener = if paste_only(args, location) {
        // Keep the dynamically selected port in the URL, but intentionally release
        // the socket, so that this is a paste-only login as with other providers.
        drop(reserved);
        None
    } else {
        Some(reserved)
    };
    let callback = open_and_read_callback(
        args,
        location,
        &authorize_url,
        listener,
        &redirect_uri,
        &state,
        "After approving Snowflake, copy the full callback URL from the browser and paste it here:",
    )?;
    let token_url = snowflake::token_url(&account).map_err(CliError::Io)?;
    let http = ReqwestTransport::new().map_err(|e| CliError::Io(format!("http: {e}")))?;
    let tokens = block_on(snowflake::exchange_authorization_code(
        &http,
        &token_url,
        &redirect_uri,
        &callback,
        &state,
        &pkce.verifier,
        chrono::Utc::now().timestamp_millis(),
    ))
    .map_err(|e| CliError::Io(e.to_string()))?;
    Ok(build_login(
        id,
        replace,
        tokens,
        snowflake::ADAPTER_NAME,
        token_url,
        Some(snowflake::CLIENT_ID),
        &[],
    ))
}

fn run_digitalocean(
    args: &[String],
    location: ApproveOn,
    selected_id: Option<&str>,
    selected_replace: bool,
    preflight: &mut dyn FnMut(&str, bool) -> Result<(), CliError>,
) -> Result<SpecialLogin, CliError> {
    let id = optional(args, "--id")
        .or_else(|| selected_id.map(str::to_string))
        .unwrap_or_else(|| digitalocean::DEFAULT_ID.to_string());
    if !login_id_is_valid(digitalocean::DEFAULT_ID, &id) {
        return Err(CliError::Usage(format!(
            "login --id must be '{}' or a labeled id",
            digitalocean::DEFAULT_ID
        )));
    }
    let replace = has_flag(args, "--replace") || selected_replace;
    preflight(&id, replace)?;
    let state = generate_state().map_err(|e| CliError::Io(format!("csprng: {e}")))?;
    let authorize_url = digitalocean::authorize_url(&state);
    let listener = if paste_only(args, location) {
        None
    } else {
        Some(
            login_listener::loopback_bind_addr(digitalocean::REDIRECT_URI)
                .and_then(|addr| login_listener::capture_callback(&addr))
                .ok_or_else(|| {
                    CliError::Io(login_listener::port_in_use_message(
                        digitalocean::REDIRECT_URI,
                    ))
                })?,
        )
    };
    browser_login::choose_and_present(args, location, &authorize_url, None)?;
    let tokens = block_on(browser_login::read_fragment(
        listener,
        digitalocean::REDIRECT_URI,
        "After approving DigitalOcean, copy the full callback URL (including the #fragment) and paste it here:",
        &state,
    ))?;
    Ok(build_login(
        id,
        replace,
        tokens,
        digitalocean::ADAPTER_NAME,
        digitalocean::AUTHORIZE_URL.to_string(),
        Some(digitalocean::CLIENT_ID),
        digitalocean::SCOPES,
    ))
}

fn open_and_read_callback(
    args: &[String],
    location: ApproveOn,
    authorize_url: &str,
    listener: Option<login_listener::CallbackListener>,
    redirect_uri: &str,
    expected_state: &str,
    paste_prompt: &str,
) -> Result<Callback, CliError> {
    browser_login::choose_and_present(args, location, authorize_url, None)?;
    block_on(browser_login::read_callback(
        listener,
        redirect_uri,
        paste_prompt,
        expected_state,
    ))
}

fn account_usage(error: String) -> CliError {
    CliError::Usage(format!("{error}\n\n{}", crate::help_verb("login")))
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("single-thread login runtime")
        .block_on(future)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn special_login_records_keep_the_provider_fields_and_token_payload() {
        let snowflake_url = snowflake::token_url("org-account").unwrap();
        let cases = [
            (cursor::ADAPTER_NAME, cursor::TOKEN_URL, None, &[][..]),
            (devin::ADAPTER_NAME, devin::TOKEN_URL, None, &[][..]),
            (
                snowflake::ADAPTER_NAME,
                snowflake_url.as_str(),
                Some(snowflake::CLIENT_ID),
                &[][..],
            ),
            (
                digitalocean::ADAPTER_NAME,
                digitalocean::AUTHORIZE_URL,
                Some(digitalocean::CLIENT_ID),
                digitalocean::SCOPES,
            ),
        ];
        for (adapter, url, client_id, scopes) in cases {
            let id = format!("oauth:{adapter}:fixture");
            let tokens = LoginTokens {
                access_token: "fixture-access".into(),
                refresh_token: "fixture-refresh".into(),
                expires_at_ms: Some(1234),
                id_token: None,
                account: None,
                organization: None,
                scope: Default::default(),
            };
            let login = build_login(
                id.clone(),
                true,
                tokens,
                adapter,
                url.into(),
                client_id,
                scopes,
            );
            let expected = VaultRecord::new_oauth(
                "login",
                adapter,
                OAuthCredential {
                    access_token: "fixture-access".to_owned().into(),
                    refresh_token: "fixture-refresh".to_owned().into(),
                    expires_at_ms: Some(1234),
                    token_url: url.into(),
                    client_id: client_id.map(String::from),
                    client_secret: None,
                    mcp_token_auth: None,
                    service_resource: None,
                    scopes: scopes.iter().copied().map(String::from).collect(),
                },
                b"fixture-access".to_vec(),
            );
            assert_eq!(login.record, expected, "{adapter}");
            assert_eq!(login.id, id);
            assert!(login.replace);
        }
    }

    #[test]
    fn special_login_replacement_receipt_says_replaced() {
        let login = SpecialLogin {
            id: "oauth:snowflake:org-account".into(),
            record: VaultRecord::new_static(
                credentials_core::record::CredentialKind::Opaque,
                "fixture",
                b"fixture".to_vec(),
                None,
            ),
            replace: true,
        };
        assert_eq!(login.receipt(), "replaced");
    }

    #[test]
    fn another_computer_or_the_flag_leaves_only_the_paste() {
        let no_listener = ["--no-listener".to_string()];
        assert!(!paste_only(&[], ApproveOn::This));
        assert!(paste_only(&no_listener, ApproveOn::This));
        assert!(paste_only(&[], ApproveOn::Other));
    }

    #[test]
    fn special_logins_preflight_before_starting_authorization() {
        for provider in ["cursor", "devin", "snowflake", "digitalocean"] {
            // DigitalOcean asks at a terminal where the login is approved.
            let args = ["--account", "org-account", "--approve-on", "this"].map(String::from);
            let mut seen = Vec::new();
            let result = run(provider, &args, None, true, &mut |id, replace| {
                seen.push((id.to_string(), replace));
                Err(CliError::Io("preflight stop".into()))
            });
            assert!(
                matches!(result, Err(CliError::Io(ref error)) if error == "preflight stop"),
                "{provider}"
            );
            assert_eq!(seen.len(), 1, "{provider}");
            assert!(seen[0].1);
        }
    }

    #[test]
    fn snowflake_replace_derives_account_from_selected_id() {
        let mut seen = None;
        let result = run(
            "snowflake",
            &[],
            Some("oauth:snowflake:org-account:work"),
            true,
            &mut |id, _| {
                seen = Some(id.to_string());
                Err(CliError::Io("preflight stop".into()))
            },
        );
        assert!(matches!(result, Err(CliError::Io(ref error)) if error == "preflight stop"));
        assert_eq!(seen.as_deref(), Some("oauth:snowflake:org-account:work"));
    }
}
