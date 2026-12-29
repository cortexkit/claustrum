//! CLI drivers for Google-family and own-client browser login flows.
//!
//! The core crate owns the provider wire helpers; this module owns only the
//! interactive browser/listener and admin-store integration.

use credentials_core::google_login::{GoogleLoginProvider, AUTHORIZE_URL, TOKEN_URL};
use credentials_core::oauth_login::{generate_pkce, generate_state};
use credentials_core::own_client::{self, Error as OwnClientError, Provider as OwnClientProvider};
use credentials_core::refresh_adapters::mcp;

use super::{
    commit_login_admin, has_flag, login_id_is_valid, login_shared, optional, preflight_login,
    CliError, GlobalArgs, LoginMethod,
};

/// Whether a provider flag belongs to one of the Google-family login flows.
pub fn is_provider(provider: &str) -> bool {
    GoogleLoginProvider::parse(provider).is_some()
}

/// Return the default id used by a Google-family provider, for picker and logout
/// metadata without requiring the PKCE-oriented provider table to own this wire.
pub fn default_id(provider: &str) -> Option<&'static str> {
    GoogleLoginProvider::parse(provider).map(GoogleLoginProvider::default_id)
}

/// Keep custom clients and scope requests off other providers' login paths.
pub fn validate_client_flags(args: &[String], provider: &str) -> Result<(), CliError> {
    if OwnClientProvider::parse(provider).is_some() {
        return Ok(());
    }
    if ["--client-id", "--client-secret-file"]
        .iter()
        .any(|flag| has_flag(args, flag))
    {
        return Err(CliError::Usage(
            "--client-id and --client-secret-file require --provider google-workspace or slack"
                .into(),
        ));
    }
    if provider != mcp::GENERIC_ADAPTER_NAME && has_flag(args, "--scope") {
        return Err(CliError::Usage(
            "--scope requires --provider google-workspace, slack or mcp".into(),
        ));
    }
    Ok(())
}

/// Every `--scope` value, in the order given.
pub fn scope_flags(args: &[String]) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == "--scope")
        .map(|pair| pair[1].clone())
        .collect()
}

fn already_exists_message(default_id: &str, id: &str) -> String {
    format!(
        "'{id}' already holds a credential. To replace it, pass --replace (keeps its handles), \
         or use a labeled id like {default_id}:work."
    )
}

/// What to do when a sign-in with the person's own app finds its id taken. `--replace` can't
/// help: a login of the same app and account is replaced without it, and every other
/// credential is refused with it. Whose account the saved login is can't be told here, so the
/// person decides that.
fn own_client_id_taken(
    global: &GlobalArgs,
    args: &[String],
    id: &str,
    provider: OwnClientProvider,
) -> String {
    let same_app = optional(args, "--client-id").is_some_and(|client_id| {
        credentials_core::store::list_meta_read_only(&super::store_path(global))
            .unwrap_or_default()
            .into_iter()
            .find(|(saved_id, _)| saved_id == id)
            .and_then(|(_, meta)| meta.own_client)
            .is_some_and(|saved| saved.client_matches(&client_id))
    });
    let default_id = credentials_core::catalog::login_provider(provider.name())
        .expect("own-client catalog row")
        .default_id;
    if same_app {
        return format!(
            "another sign-in with the same app saved '{id}' in the meantime. This one wasn't \
             saved. If both are for the same account, run the same command again to replace the \
             saved one (keeps its handles). Otherwise run it with a new id: \
             --id {default_id}:<label>"
        );
    }
    format!(
        "'{id}' already holds another credential. Nothing was saved. Run the same command with \
         a new id: --id {default_id}:<label>"
    )
}

/// Drive a Google authorization-code login, commit the resulting record and return its id.
pub fn cmd_login(
    global: &GlobalArgs,
    args: &[String],
    provider: &str,
    id_override: Option<String>,
    replace_override: bool,
) -> Result<String, CliError> {
    let wire = GoogleLoginProvider::parse(provider).expect("caller checked Google provider");
    let id = optional(args, "--id")
        .or(id_override)
        .unwrap_or_else(|| wire.default_id().to_string());
    if !login_id_is_valid(wire.default_id(), &id) {
        return Err(CliError::Usage(format!(
            "login --id must be '{d}' or '{d}:<label>' (a labeled account of the same provider, e.g. '{d}:work') — got '{id}'",
            d = wire.default_id()
        )));
    }

    let approve_on = super::browser_login::approve_on(args)?;
    let replace = has_flag(args, "--replace") || replace_override;
    let preflighted_key = preflight_login(
        global,
        LoginMethod::ProviderSignIn,
        &id,
        replace,
        already_exists_message(wire.default_id(), &id),
    )?;

    let state = generate_state().map_err(|error| CliError::Io(format!("csprng: {error}")))?;
    let (authorize_endpoint, token_endpoint, redirect_uri) =
        (AUTHORIZE_URL, TOKEN_URL, wire.redirect_uri());
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let (authorize_endpoint, token_endpoint, redirect_uri) = (
        super::browser_login::test_endpoint("authorize_url", authorize_endpoint),
        super::browser_login::test_endpoint("token_url", token_endpoint),
        super::browser_login::test_endpoint("redirect_uri", redirect_uri),
    );
    let plan_for = |redirect_uri: &str| {
        login_shared::plan_google_login_wire(wire, authorize_endpoint, redirect_uri, &state)
            .map_err(|error| CliError::Io(format!("building authorize url: {error}")))
    };
    let plan = plan_for(redirect_uri)?;

    let listener = if approve_on == super::browser_login::ApproveOn::Other
        || has_flag(args, "--no-listener")
    {
        None
    } else {
        Some(
            super::login_listener::loopback_bind_addr(redirect_uri)
                .and_then(|address| super::login_listener::capture_callback(&address))
                .ok_or_else(|| {
                    CliError::Io(super::login_listener::port_in_use_message(redirect_uri))
                })?,
        )
    };

    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let plan = {
        let bound_redirect =
            super::browser_login::test_redirect_for_listener(redirect_uri, listener.as_ref())?;
        if bound_redirect != redirect_uri {
            plan_for(bound_redirect)?
        } else {
            plan
        }
    };

    super::browser_login::choose_and_present(args, approve_on, &plan.authorize_url, None)?;
    let callback = super::tokio_block_on(super::browser_login::read_callback(
        listener,
        &plan.redirect_uri,
        plan.paste_prompt,
        &state,
    ))?;

    let http = credentials_core::http::ReqwestTransport::new()
        .map_err(|error| CliError::Io(error.to_string()))?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let record = super::tokio_block_on(login_shared::google_sign_in(
        &http,
        wire,
        token_endpoint,
        &plan,
        &callback,
        &state,
        now_ms,
    ))
    .map_err(|error| CliError::Io(error.to_string()))?;
    if let Some(email) = record.identity.email.as_deref() {
        println!("account: {email}");
    }

    if replace {
        commit_login_admin(
            global,
            super::store_op(
                &id,
                record,
                credentials_core::admin_ops::AdminAuditOp::Login,
                credentials_core::admin_ops::StoreMode::ReplaceUnconditional,
            ),
            preflighted_key,
            args,
        )?;
        println!("logged in and replaced {id}");
        return Ok(id);
    }

    let result = commit_login_admin(
        global,
        super::store_op(
            &id,
            record,
            credentials_core::admin_ops::AdminAuditOp::Login,
            credentials_core::admin_ops::StoreMode::Create,
        ),
        preflighted_key,
        args,
    );
    let already_exists = result.as_ref().is_err_and(CliError::is_already_exists);
    if already_exists {
        return Err(CliError::Usage(already_exists_message(
            wire.default_id(),
            &id,
        )));
    }
    result?;
    println!("logged in and stored {id}");
    Ok(id)
}

pub(super) fn cmd_own_client(
    global: &GlobalArgs,
    args: &[String],
    id: String,
    provider: OwnClientProvider,
) -> Result<(), CliError> {
    let json = has_flag(args, "--json");
    let result = match own_client_login(global, args, &id, provider, json) {
        Ok(Some(reply)) => return super::report::requiredln!("{reply}"),
        result => result.map(|_| ()),
    };
    if let (true, Err(error)) = (json, &result) {
        super::report::requiredln!("{}", own_client_error_reply(error))?;
    }
    // Another sign-in saved the same id while this one waited for the browser. The JSON reply
    // above keeps the code of the refusal; the sentence is for the person.
    result.map_err(|error| {
        if error.is_already_exists() {
            CliError::Usage(own_client_id_taken(global, args, &id, provider))
        } else {
            error
        }
    })
}

pub(super) fn own_client_error_reply(error: &CliError) -> serde_json::Value {
    let (code, class) = match error {
        CliError::OwnClient(error) => (
            error.code(),
            if matches!(error, OwnClientError::Provider) {
                "transient"
            } else {
                "permanent"
            },
        ),
        CliError::Store(error) => (
            error.wire_code().unwrap_or("store_error"),
            error.wire_class().unwrap_or("transient"),
        ),
        CliError::RouteRefused(reason) => reason
            .split_once('/')
            .and_then(|(code, rest)| {
                let class = rest.split(':').next()?;
                (matches!(class, "permanent" | "transient" | "auth_required")
                    && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
                .then_some((code, class))
            })
            .unwrap_or(("store_error", "transient")),
        CliError::Usage(_) => ("invalid_params", "permanent"),
        _ => ("login_failed", "transient"),
    };
    let mut reply = serde_json::json!({"error": {"code": code, "class": class}});
    match error {
        CliError::OwnClient(OwnClientError::ScopeNotGranted(missing))
        | CliError::Store(credentials_core::store::StoreOpError::OwnClientScopeNotGranted(
            missing,
        )) => {
            reply["error"]["missing_scopes"] = serde_json::json!(missing);
        }
        _ => {}
    }
    reply
}

fn own_client_login(
    global: &GlobalArgs,
    args: &[String],
    id: &str,
    provider: OwnClientProvider,
    json: bool,
) -> Result<Option<serde_json::Value>, CliError> {
    use super::{browser_login, login_listener, login_shared};
    use credentials_core::admin_ops::{AdminAuditOp, StoreMode};
    use credentials_core::store::{list_meta_read_only, StoreOpError};

    let wire =
        credentials_core::catalog::login_provider(provider.name()).expect("own-client catalog row");
    if !login_id_is_valid(wire.default_id, id) || has_flag(args, "--device") {
        return Err(CliError::Usage(format!(
            "{} requires a browser and an {}[:<label>] id",
            provider.name(),
            wire.default_id,
        )));
    }
    super::shared_copy_cli::refuse(global, id)?;
    let scopes = scope_flags(args);
    provider
        .requested_scopes(&scopes, &[])
        .map_err(CliError::OwnClient)?;
    let client_flags = match (
        optional(args, "--client-id"),
        optional(args, "--client-secret-file"),
    ) {
        (Some(id), Some(path)) if !id.trim().is_empty() && !path.trim().is_empty() => {
            Some((id, path))
        }
        (None, None) => None,
        _ => return Err(CliError::OwnClient(OwnClientError::ClientRequired)),
    };
    let path = super::store_path(global);
    let previous = if path.exists() {
        list_meta_read_only(&path)
            .map_err(CliError::Store)?
            .into_iter()
            .find(|(row_id, _)| row_id == id)
            .map(|(_, meta)| {
                meta.own_client
                    .ok_or(CliError::Store(StoreOpError::OwnClientIdInUse))
            })
            .transpose()?
    } else {
        None
    };
    if let (Some(meta), Some((client_id, _))) = (&previous, &client_flags) {
        if !meta.client_matches(client_id) {
            return Err(CliError::Store(StoreOpError::OwnClientClientMismatch));
        }
    }
    use std::io::IsTerminal;
    let prompt_client = previous.is_none() && client_flags.is_none();
    if prompt_client && !std::io::stdin().is_terminal() {
        return Err(CliError::OwnClient(OwnClientError::ClientRequired));
    }
    let previous_scopes = previous.as_ref().map(|meta| meta.scopes.as_slice());
    provider
        .requested_scopes(&scopes, previous_scopes.unwrap_or_default())
        .map_err(CliError::OwnClient)?;

    let replace = previous.is_some() || has_flag(args, "--replace");
    let key = preflight_login(
        global,
        LoginMethod::ProviderSignIn,
        id,
        replace,
        own_client_id_taken(global, args, id, provider),
    )?;
    let approve_on = browser_login::approve_on(args)?;
    let capture = approve_on == browser_login::ApproveOn::This && !has_flag(args, "--no-listener");
    let (client, stored_client) = if let Some((client_id, file)) = client_flags {
        if file == "-" && !capture {
            return Err(CliError::Usage("reading the client secret from stdin needs a loopback listener; use --approve-on this".into()));
        }
        let secret = super::credential_cli::read_key_file(&file)?;
        (Some((client_id, secret.into())), None)
    } else if prompt_client {
        let client_id = dialoguer::Input::<String>::new()
            .with_prompt("OAuth app client ID")
            .interact_text()
            .map_err(|error| CliError::Io(error.to_string()))?;
        let secret = browser_login::password(
            &dialoguer::theme::SimpleTheme,
            "OAuth app client secret",
            false,
        )
        .map_err(|error| CliError::Io(error.to_string()))?;
        (Some((client_id, secret.into())), None)
    } else {
        let store = super::open_admin_store(global, true, None).map_err(|error| {
            if matches!(error, CliError::DaemonRunning { .. }) {
                CliError::Usage("give --client-id and --client-secret-file again, or use the Desktop sign-in sheet, which reuses the stored client".into())
            } else {
                error
            }
        })?;
        (
            None,
            Some(
                store
                    .own_client_login_client(id, provider)
                    .map_err(CliError::Store)?,
            ),
        )
    };
    let sign_in =
        own_client::SignIn::new(provider, client, &scopes, previous_scopes, stored_client)
            .map_err(CliError::OwnClient)?;
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let wire = &browser_login::test_wire(wire);
    let userinfo_endpoint = credentials_core::google_workspace::USERINFO_URL;
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let userinfo_endpoint = browser_login::test_endpoint("userinfo_url", userinfo_endpoint);

    let listener = if capture {
        Some(
            login_listener::loopback_bind_addr(wire.redirect_uri)
                .and_then(|address| login_listener::capture_callback(&address))
                .ok_or_else(|| {
                    CliError::Io(login_listener::port_in_use_message(wire.redirect_uri))
                })?,
        )
    } else {
        None
    };
    let redirect = match listener.as_ref() {
        Some(listener) => {
            let port = listener
                .local_addr()
                .map_err(|e| CliError::Io(format!("reading callback address: {e}")))?
                .port();
            login_shared::bound_redirect(wire.redirect_uri, port)
        }
        None => login_shared::bound_redirect(wire.redirect_uri, 54545),
    };
    let pkce = generate_pkce().map_err(|error| CliError::Io(format!("csprng: {error}")))?;
    let state = generate_state().map_err(|error| CliError::Io(format!("csprng: {error}")))?;
    let plan = login_shared::plan_own_client_login_wire(
        wire,
        &sign_in,
        wire.authorize_url,
        redirect,
        &pkce.challenge,
        &state,
    )
    .map_err(|error| CliError::Io(error.to_string()))?;
    let print_progress = |line: &str| {
        if json {
            eprintln!("{line}")
        } else {
            println!("{line}")
        }
    };
    browser_login::choose_and_present_with(
        args,
        approve_on,
        &plan.authorize_url,
        Some(match provider {
            OwnClientProvider::Workspace => "the Google account you want to authorize",
            OwnClientProvider::Slack => "the Slack workspace you want to authorize",
        }),
        print_progress,
    )?;
    let callback = super::tokio_block_on(browser_login::read_callback_with(
        listener,
        &plan.redirect_uri,
        plan.paste_prompt,
        &state,
        print_progress,
    ))?;
    let http = super::login_cli::login_transport()?;
    let record = super::tokio_block_on(sign_in.exchange(
        http.as_ref(),
        wire.token_url,
        userinfo_endpoint,
        &plan.redirect_uri,
        &callback,
        &state,
        &pkce.verifier,
        chrono::Utc::now().timestamp_millis(),
    ))
    .map_err(CliError::OwnClient)?;

    let identity = record.identity.clone();
    let granted = own_client::granted_scopes(&record).expect("new own-client grant");
    let mode = if replace {
        StoreMode::ReplaceUnconditional
    } else {
        StoreMode::Create
    };
    commit_login_admin(
        global,
        super::store_op(id, record, AdminAuditOp::Login, mode),
        key,
        args,
    )?;
    if json {
        let mut reply = serde_json::json!({"id": id, "account_id": identity.account_id, "scopes": granted, "replaced": replace});
        if let Some(email) = identity.email {
            reply["email"] = serde_json::json!(email);
        }
        if let Some(org_name) = identity.org_name {
            reply["org_name"] = serde_json::json!(org_name);
        }
        return Ok(Some(reply));
    } else {
        if let Some(email) = identity.email {
            println!("account: {email}");
        }
        if let Some(org_name) = identity.org_name {
            println!("workspace: {org_name}");
        }
        let action = if replace { "replaced" } else { "stored" };
        println!("logged in and {action} {id}");
    }
    Ok(None)
}
