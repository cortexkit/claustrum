//! Interactive, device, API-key, gateway, and browser login and logout commands.

use super::login_shared::uses_device_login;
use super::media_choice::{MediaChoice, Question};
use super::put_prompt::ProviderPrompt;
#[cfg(all(test, unix))]
use super::spawn_browser;
use super::{
    api_key_login, browser_login, check_deposit_provider_flags, commit_admin, commit_admin_over,
    commit_login_admin, google_login, has_flag, login_listener, login_provider, login_shared,
    optional, parse_credential_id, parse_gateway_header, parse_inventory, preflight_login,
    preflight_login_with_resource, print_unknown_charge_basis_note, provider_id_flags,
    provider_login, put_prompt, request_admin_status, shared_copy_cli, store_op, tokio_block_on,
    AdminAuditOp, AdminOpBody, CliError, CredentialKind, DeviceKind, GlobalArgs, LoginMethod,
    LoginProvider, RecordIdentity, StoreMode, VaultRecord, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2,
};
#[cfg(test)]
use super::{help_verb, parse_plan_since, usage_short, windows_browser_command};
use credentials_core::catalog::{
    new_sign_in_offered, sign_in_warning, ExchangeWire, SignInWarning, PLAN_RULES_SHOWN,
};
use credentials_core::device_flow::{DeviceClock, SystemDeviceClock};
use credentials_core::granted_scopes::{self, MoreAccess};
use credentials_core::refresh_adapters::{mcp, HttpTransport};
use credentials_core::shared_copy::SharedCopy;
use credentials_core::store::StoreOpError;
use std::time::Duration;
use tokio::time::Instant;

struct LoginClock {
    fixed_wall_ms: Option<i64>,
}

impl LoginClock {
    fn new() -> Result<Self, CliError> {
        #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
        if let Some(value) = std::env::var_os("CK_AUTH_TEST_LOGIN_WALL_MS") {
            let fixed_wall_ms = value.to_str().and_then(|value| value.parse::<i64>().ok());
            return fixed_wall_ms
                .map(|ms| Self {
                    fixed_wall_ms: Some(ms),
                })
                .ok_or_else(|| CliError::Usage("invalid test login clock".into()));
        }
        Ok(Self {
            fixed_wall_ms: None,
        })
    }

    fn wall_ms_or(&self, system: impl FnOnce() -> i64) -> i64 {
        self.fixed_wall_ms.unwrap_or_else(system)
    }
}

#[async_trait::async_trait]
impl DeviceClock for LoginClock {
    fn now(&self) -> Instant {
        SystemDeviceClock.now()
    }

    fn now_ms(&self) -> i64 {
        self.wall_ms_or(|| SystemDeviceClock.now_ms())
    }

    async fn sleep(&self, duration: Duration) {
        SystemDeviceClock.sleep(duration).await;
    }

    async fn sleep_until(&self, deadline: Instant) {
        SystemDeviceClock.sleep_until(deadline).await;
    }
}

pub(super) fn login_transport() -> Result<Box<dyn HttpTransport>, CliError> {
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    if let Some(path) = std::env::var_os("CK_AUTH_TEST_LOGIN_REPLIES") {
        return reply_replay::from_path(path.into());
    }
    credentials_core::http::ReqwestTransport::new()
        .map(|http| Box::new(http) as Box<dyn HttpTransport>)
        .map_err(|e| CliError::Io(e.to_string()))
}

/// The scopes that `--scope` adds to an existing MCP sign-in, or `None` for an ordinary
/// one.
fn scopes_to_add(args: &[String], replace: bool) -> Result<Option<Vec<String>>, CliError> {
    let added = google_login::scope_flags(args);
    if added.is_empty() {
        return Ok(None);
    }
    if !replace {
        return Err(CliError::Usage(
            "--scope adds to an existing MCP sign-in; pass --replace with it".into(),
        ));
    }
    if !granted_scopes::valid_request(&added) {
        return Err(CliError::Usage(format!(
            "--scope takes at most {} different OAuth scope names, {} KiB together, \
             without spaces, quotes or backslashes",
            granted_scopes::MAX_REQUESTED_SCOPES,
            granted_scopes::MAX_REQUESTED_SCOPE_BYTES / 1024,
        )));
    }
    Ok(Some(added))
}

/// Read the recorded grant from non-secret local metadata, so that this also works
/// while the CortexKit service holds the vault.
fn more_access(global: &GlobalArgs, id: &str, added: Vec<String>) -> Result<MoreAccess, CliError> {
    let granted = credentials_core::store::list_meta_read_only(&super::store_path(global))
        .map_err(CliError::Store)?
        .into_iter()
        .find(|(stored_id, _)| stored_id == id)
        .ok_or(CliError::Store(StoreOpError::NotFound))?
        .1
        .mcp_granted_scopes;
    Ok(MoreAccess { granted, added })
}

/// Name the lost permissions before the vault is asked to save: its refusal carries no
/// names. The vault still compares again, against the grant it holds by then.
fn report_lost_scopes(more: &MoreAccess, record: &VaultRecord) -> Result<(), CliError> {
    let missing = granted_scopes::missing(
        more.granted.as_deref().unwrap_or_default(),
        granted_scopes::for_mcp_record(record).unwrap_or_default(),
        |scope| scope,
    );
    if missing.is_empty() {
        return Ok(());
    }
    println!("missing from the new sign-in: {}", missing.join(" "));
    Err(CliError::Store(StoreOpError::McpScopeNotGranted(missing)))
}

fn mcp_login_error(error: mcp::GenericLoginError) -> CliError {
    let message = match error {
        mcp::GenericLoginError::DocumentChanged { received_sha256 } => format!(
            "The CortexKit client file changed unexpectedly (received SHA-256: {received_sha256}); sign-in refused."
        ),
        mcp::GenericLoginError::DocumentUnavailable => {
            "The CortexKit client file could not be reached. Try again.".into()
        }
        error => error.to_string(),
    };
    CliError::Io(message)
}

#[cfg(all(debug_assertions, any(test, feature = "test-support")))]
mod reply_replay {
    use super::{CliError, HttpTransport};
    use credentials_core::refresh_adapters::{HttpResponse, RefreshError};
    use std::{collections::VecDeque, path::PathBuf, sync::Mutex};

    #[derive(serde::Deserialize)]
    struct Reply {
        method: String,
        url: String,
        status: u16,
        body: serde_json::Value,
    }

    struct Replay(Mutex<VecDeque<Reply>>);

    pub(super) fn from_path(path: PathBuf) -> Result<Box<dyn HttpTransport>, CliError> {
        let bytes = std::fs::read(path)
            .map_err(|_| CliError::Io("could not read recorded login replies".into()))?;
        let replies = serde_json::from_slice(&bytes)
            .map_err(|_| CliError::Usage("invalid recorded login replies".into()))?;
        Ok(Box::new(Replay(Mutex::new(replies))))
    }

    impl Replay {
        fn response(&self, method: &str, url: &str) -> HttpResponse {
            let reply = self.0.lock().unwrap().pop_front();
            let reply = reply
                .filter(|reply| reply.method == method && reply.url == url)
                .expect("login request has no matching recorded reply");
            HttpResponse {
                status: reply.status,
                body: serde_json::to_vec(&reply.body).expect("encode recorded response body"),
            }
        }
    }

    impl Drop for Replay {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                assert!(
                    self.0.get_mut().unwrap().is_empty(),
                    "unused recorded login replies"
                );
            }
        }
    }

    #[async_trait::async_trait]
    impl HttpTransport for Replay {
        async fn get(&self, url: &str, _: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
            Ok(self.response("GET", url))
        }

        async fn post(
            &self,
            url: &str,
            _: &[(&str, &str)],
            _: &str,
            _: Vec<u8>,
        ) -> Result<HttpResponse, RefreshError> {
            Ok(self.response("POST", url))
        }

        async fn put(
            &self,
            url: &str,
            _: &[(&str, &str)],
            _: &str,
            _: Vec<u8>,
        ) -> Result<HttpResponse, RefreshError> {
            Ok(self.response("PUT", url))
        }

        async fn patch(
            &self,
            url: &str,
            _: &[(&str, &str)],
            _: &str,
            _: Vec<u8>,
        ) -> Result<HttpResponse, RefreshError> {
            Ok(self.response("PATCH", url))
        }
    }
}

// Vault-native first-party OAuth login uses the shared core catalog so the CLI,
// creation defaults, reclassification, and scoped listings resolve the same entries.

/// The default credential id for a bare `--provider <name>` login (no `--id`, no
/// interactive pick). OAuth/subscription logins WIN for the three names that also
/// have an api-key row (openai → chatgpt:openai, xai → oauth:xai, google →
/// oauth:google): a bare `login --provider <name>` means the subscription login,
/// and that name's api-key credential is reached with an explicit `--id apikey:<name>`.
fn default_login_id(provider: &str) -> String {
    // A provider whose sign-in is no longer offered means its API key.
    if let Some(wire) = login_provider(provider).filter(|wire| new_sign_in_offered(wire.default_id))
    {
        return wire.default_id.to_string();
    }
    if let Some(id) = google_login::default_id(provider).filter(|id| new_sign_in_offered(id)) {
        return id.to_string();
    }
    if let Some(p) = api_key_login::API_KEY_PROVIDERS
        .iter()
        .find(|p| p.key == provider)
    {
        return p.default_id.to_string();
    }
    // Unknown provider: return it unchanged so the dispatch's final login_provider
    // lookup produces the proper "unknown provider" error.
    provider.to_string()
}

pub(super) use credentials_core::oauth_login::login_id_is_valid;

/// The login providers offered by the interactive picker, in display order. The
/// display name is the subscription the operator recognizes; the key is what
/// `login_provider()` resolves.
const LOGIN_PICKER_ROWS: &[(&str, &str)] = &[
    ("anthropic", "Anthropic (Claude Pro/Max)"),
    ("openai", "ChatGPT (Codex subscription)"),
    ("xai", "xAI (Grok)"),
    ("github-copilot", "GitHub Copilot"),
    ("kimi", "Kimi Code"),
    ("meta", "Meta Muse (coding subscription)"),
    ("google", "Google Gemini CLI (Code Assist)"),
    ("antigravity", "Antigravity (Gemini 3)"),
    ("cursor", "Cursor"),
    ("devin", "Devin"),
    ("snowflake", "Snowflake Cortex"),
    ("digitalocean", "DigitalOcean GenAI"),
    ("notion", "Notion"),
    ("linear", "Linear"),
    ("atlassian", "Atlassian"),
    ("canva", "Canva"),
    ("stripe", "Stripe"),
    ("vercel", "Vercel"),
    ("figma", "Figma"),
    ("supabase", "Supabase"),
    ("slack", "Slack"),
];

/// What the interactive flow decided beyond the provider: an id override (labeled
/// account) and/or replace mode.
struct InteractiveChoice {
    provider: String,
    id_override: Option<String>,
    replace: bool,
}

/// Best-effort credential inventory for the picker's state indicators and the
/// add-vs-replace prompt: the authenticated `admin.status` read (running daemon or
/// offline lease). `None` when unavailable (unbootstrapped vault, locked keychain) —
/// the picker then simply shows no indicators; login itself will surface real errors.
fn inventory_for_picker(global: &GlobalArgs) -> Option<Vec<(String, String)>> {
    let result = commit_admin(
        global,
        AdminOpBody::Status {
            v: ADMIN_OP_SCHEMA_V1,
        },
    )
    .ok()?;
    let mut logins = picker_inventory(&result, chrono::Utc::now().timestamp_millis())?;
    logins.extend(
        shared_copy_cli::listed(global)
            .iter()
            .map(|copy| (copy.credential_id.clone(), state_elsewhere(copy))),
    );
    logins.sort_by(|a, b| a.0.cmp(&b.0));
    Some(logins)
}

/// What the picker says of a login that lives on another computer, in place of a state. No
/// state of a login of this vault looks like it.
fn state_elsewhere(copy: &SharedCopy) -> String {
    let ended = if copy.needs_sign_in {
        ", needs signing in again"
    } else {
        ""
    };
    format!("{ELSEWHERE}{}{ended}", copy.computer())
}

const ELSEWHERE: &str = "on ";

/// The id and the state to show for each row of an `admin.status` report at the time
/// `now_ms`. A login that can't be renewed stays `active` in the store after its end until a
/// program reads it, but it needs a new sign-in from then on.
fn picker_inventory(result: &serde_json::Value, now_ms: i64) -> Option<Vec<(String, String)>> {
    Some(
        result["credentials"]
            .as_array()?
            .iter()
            .filter_map(|row| {
                let id = row["id"].as_str()?;
                let state = row["state"].as_str()?;
                // The picker lists only ids that name a provider, and such a login has an
                // end date only if it is from that provider.
                let whose = credentials_core::health::provider_named_by(id)
                    .map(|provider| provider.adapter_name);
                let over = row["token_ends_at_ms"]
                    .as_i64()
                    .is_some_and(|end| end <= now_ms)
                    && credentials_core::health::over_at_its_end(whose);
                let shown = if state == "active" && over {
                    "needs_reauth"
                } else {
                    state
                };
                Some((id.to_owned(), shown.to_owned()))
            })
            .collect(),
    )
}

/// The ids and states belonging to one login provider: the default id and its labeled
/// accounts, also those that no longer work, because a new login can replace them.
fn provider_logins<'a>(
    inventory: &'a [(String, String)],
    default_id: &str,
) -> Vec<(&'a str, &'a str)> {
    inventory
        .iter()
        .map(|(id, state)| (id.as_str(), state.as_str()))
        .filter(|(id, _)| *id == default_id || id.starts_with(&format!("{default_id}:")))
        .collect()
}

/// A provider's line in the picker, with what is already saved for it.
fn picker_line(name: &str, logins: &[(&str, &str)]) -> String {
    match logins {
        [] => name.to_owned(),
        [(_, state)] => format!("{name}  ● {}", login_state_text(state)),
        more => format!("{name}  ● {} accounts", more.len()),
    }
}

fn login_state_text(state: &str) -> &str {
    match state {
        elsewhere if elsewhere.starts_with(ELSEWHERE) => elsewhere,
        "active" => "logged in",
        "retired" => "signed out",
        "needs_reauth" => "needs signing in again",
        _ => "can't be read",
    }
}

/// The choices for a provider with saved logins: another account first, then a new sign-in to
/// each login in the order of `logins`. For a login on another computer the answer to that is
/// where and how to do it.
fn account_choices(default_id: &str, logins: &[(&str, &str)]) -> Vec<String> {
    let mut choices = vec![format!(
        "Add another account (a new labeled id like {default_id}:work)"
    )];
    choices.extend(logins.iter().map(|(id, state)| {
        if state.starts_with(ELSEWHERE) {
            return format!("Sign in to {id} again  ● {state}");
        }
        let state = login_state_text(state);
        format!("Replace {id}  ● {state} (re-login; keeps its handles)")
    }));
    choices
}

pub(super) fn sign_in_warning_text(warning: &SignInWarning) -> String {
    format!(
        "{}\n{}: {}",
        warning.text, warning.rules.title, warning.rules.url
    )
}

/// Show a provider's rule against using its plan here, and let the person decide.
/// Returns `false` when they take the API key instead.
///
/// Without a terminal nobody can answer, so the sign-in needs `--sign-in-anyway`.
fn accept_sign_in_warning(args: &[String], warning: &SignInWarning) -> Result<bool, CliError> {
    let text = sign_in_warning_text(warning);
    if has_flag(args, "--sign-in-anyway") {
        println!("{text}\n");
        return Ok(true);
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let key = parse_credential_id(warning.instead);
        return Err(CliError::Usage(format!(
            "{text}\n\
             To use an API key: ck auth login --provider {} --id {}\n\
             To sign in with the plan without being asked, add --sign-in-anyway",
            key.provider, warning.instead
        )));
    }
    println!("{text}\n");
    let choice = dialoguer::Select::with_theme(&dialoguer::theme::ColorfulTheme::default())
        .with_prompt("How do you want to go on?")
        .items(["Use an API key instead", "Sign in anyway"])
        .default(0)
        .interact()
        .map_err(|error| CliError::Usage(format!("sign-in cancelled: {error}")))?;
    Ok(choice == 1)
}

fn login_replace(args: &[String], interactive_replace: bool) -> bool {
    has_flag(args, "--replace") || interactive_replace
}

fn new_login_id(provider: &str, default_id: &str, label: Option<&str>) -> Option<String> {
    // Snowflake ids are derived from the account entered by the operator, not labels.
    if provider == "snowflake" {
        return None;
    }
    Some(label.map_or_else(
        || default_id.to_string(),
        |label| format!("{default_id}:{label}"),
    ))
}

const OTHER_API_KEY_PROVIDER: &str = "__other_api_key__";
const COMPANY_AI_GATEWAY: &str = "__company_ai_gateway__";

/// Every row the interactive login picker offers, as (provider key, display name,
/// default id): OAuth/device logins, API-key catalog rows, gateway, then custom.
fn login_picker_rows() -> Vec<(String, String, String)> {
    let mut rows = Vec::new();
    for &(key, name) in LOGIN_PICKER_ROWS {
        let wire = login_provider(key).expect("picker rows are valid providers");
        if !new_sign_in_offered(wire.default_id) {
            continue;
        }
        rows.push((
            key.to_string(),
            name.to_string(),
            wire.default_id.to_string(),
        ));
    }
    for provider in api_key_login::API_KEY_PROVIDERS {
        rows.push((
            provider.key.to_string(),
            provider.display_name.to_string(),
            provider.default_id.to_string(),
        ));
    }
    rows.push((
        COMPANY_AI_GATEWAY.to_string(),
        "Company AI gateway (LiteLLM, Portkey, Cloudflare)".to_string(),
        String::new(),
    ));
    rows.push((
        OTHER_API_KEY_PROVIDER.to_string(),
        "Other API key provider…".to_string(),
        String::new(),
    ));
    rows
}

fn pick_login_interactively(
    global: &GlobalArgs,
    args: &[String],
) -> Result<InteractiveChoice, CliError> {
    use dialoguer::{theme::ColorfulTheme, FuzzySelect, Input, Select};

    let inventory = inventory_for_picker(global).unwrap_or_default();
    let combined_rows = login_picker_rows();
    let items: Vec<String> = combined_rows
        .iter()
        .map(|(_key, name, default_id)| picker_line(name, &provider_logins(&inventory, default_id)))
        .collect();

    let theme = ColorfulTheme::default();
    let pick = FuzzySelect::with_theme(&theme)
        .with_prompt("Select provider to login (type to search)")
        .items(&items)
        .default(0)
        .interact()
        .map_err(|e| {
            CliError::Usage(format!(
                "interactive login needs a terminal ({e}); run `ck auth login` with a TTY, \
                 or pass --provider <name>"
            ))
        })?;
    let (provider, _, default_id) = &combined_rows[pick];
    if provider == OTHER_API_KEY_PROVIDER || provider == COMPANY_AI_GATEWAY {
        return Ok(InteractiveChoice {
            provider: provider.clone(),
            id_override: None,
            replace: false,
        });
    }
    google_login::validate_client_flags(args, provider)?;
    let default_id = default_id.as_str();
    let existing = provider_logins(&inventory, default_id);

    if existing.is_empty() {
        // Carry the picked row's default id so the dispatch keys on the credential
        // METHOD, not the provider name: openai/xai/google each name BOTH an OAuth
        // login (chatgpt:openai / oauth:xai / oauth:google) and an api-key row
        // (apikey:*), so the provider string alone cannot say which the operator
        // picked — the resolved id can.
        return Ok(InteractiveChoice {
            provider: provider.clone(),
            id_override: new_login_id(provider, default_id, None),
            replace: false,
        });
    }

    // The account already exists: make the multi-account path a menu, not a flag.
    let action = Select::with_theme(&theme)
        .with_prompt("This provider already has a credential")
        .items(account_choices(default_id, &existing))
        .default(0)
        .interact()
        .map_err(|e| CliError::Usage(format!("interactive login cancelled: {e}")))?;

    if action == 0 {
        if provider == "snowflake" {
            return Ok(InteractiveChoice {
                provider: provider.clone(),
                id_override: None,
                replace: false,
            });
        }
        let label: String = Input::with_theme(&theme)
            .with_prompt("Label for the new account (e.g. work, personal, gmail)")
            .validate_with(|s: &String| {
                if s.is_empty() || s.contains(':') || s.contains(char::is_whitespace) {
                    Err("label must be non-empty, without ':' or spaces")
                } else {
                    Ok(())
                }
            })
            .interact_text()
            .map_err(|e| CliError::Usage(format!("interactive login cancelled: {e}")))?;
        Ok(InteractiveChoice {
            id_override: new_login_id(provider, default_id, Some(&label)),
            provider: provider.clone(),
            replace: false,
        })
    } else {
        Ok(InteractiveChoice {
            id_override: Some(existing[action - 1].0.to_string()),
            provider: provider.clone(),
            replace: true,
        })
    }
}

fn cmd_device_login(
    global: &GlobalArgs,
    args: &[String],
    provider: &str,
    id: &str,
    wire: &LoginProvider,
    replace: bool,
) -> Result<(), CliError> {
    use login_shared::{DeviceRecordError, StartDeviceError};

    let preflighted_key = preflight_login(
        global,
        LoginMethod::ProviderSignIn,
        id,
        replace,
        format!("'{id}' already holds a credential; use --replace or a labeled id"),
    )?;

    let http = login_transport()?;
    let http = http.as_ref();
    let clock = LoginClock::new()?;
    let Some(kind) = wire.device else {
        return Err(CliError::Usage(format!(
            "provider '{provider}' does not support device login"
        )));
    };
    let tokens = tokio_block_on(async {
        let auth = login_shared::authorize_device(http, kind, &global.data_dir, &clock, &|| false)
            .await
            .map_err(|error| match error {
                StartDeviceError::Flow(error) => device_login_error(error),
                StartDeviceError::KimiDeviceId(error) => {
                    CliError::Io(format!("Kimi device id: {error}"))
                }
            })?;
        println!("Enter this code: {}", auth.user_code);
        println!("Verification URL: {}", auth.verification_uri);
        if let Some(complete) = auth.verification_uri_complete.as_deref() {
            println!("Direct verification URL: {complete}");
        }
        auth.poll(http, &clock, &|| false)
            .await
            .map_err(device_login_error)
    })?;

    let presence = |present| if present { "present" } else { "absent" };
    if matches!(kind, DeviceKind::Meta) {
        println!(
            "Meta device-token response: refresh token {}; expiry field {}",
            presence(tokens.refresh_token.is_some()),
            presence(tokens.expiry_field_present)
        );
    }
    let completed = tokio_block_on(login_shared::device_record(
        wire,
        kind,
        tokens,
        http,
        &|| false,
    ))
    .map_err(|error| match error {
        DeviceRecordError::Cancelled => {
            device_login_error(credentials_core::device_flow::DeviceFlowError::Cancelled)
        }
        DeviceRecordError::MissingRefreshToken => CliError::Io(format!(
            "{} device flow returned no refresh token",
            wire.key
        )),
        DeviceRecordError::Meta(error) => CliError::Io(format!("Meta Muse login failed: {error}")),
        DeviceRecordError::Copilot(error) => CliError::Io(error.to_string()),
    })?;
    if let Some(present) = completed.meta_key_expiry_field_present {
        println!("Meta key response: expiry field {}", presence(present));
    }
    if let Some(identity) = completed.reported_identity.as_ref() {
        print_login_identity(wire.key, identity);
    }
    let record = completed.record;
    if replace {
        commit_login_admin(
            global,
            store_op(
                id,
                record,
                AdminAuditOp::Login,
                StoreMode::ReplaceUnconditional,
            ),
            preflighted_key,
            args,
        )?;
        println!("logged in and replaced {id}");
    } else {
        let result = commit_login_admin(
            global,
            store_op(id, record, AdminAuditOp::Login, StoreMode::Create),
            preflighted_key,
            args,
        );
        if result.as_ref().is_err_and(CliError::is_already_exists) {
            return Err(CliError::Usage(format!(
                "'{id}' already holds a credential; use --replace or a labeled id"
            )));
        }
        result?;
        println!("logged in and stored {id}");
    }
    Ok(())
}

fn device_login_error(error: credentials_core::device_flow::DeviceFlowError) -> CliError {
    use credentials_core::device_flow::{DeviceExpiry, DeviceFlowError, DeviceProviderError};
    use credentials_core::oauth_login::LoginError;

    let legacy = match error {
        DeviceFlowError::ProviderDenied => "access_denied",
        DeviceFlowError::Expired(DeviceExpiry::Deadline) => "device authorization expired",
        DeviceFlowError::Expired(DeviceExpiry::ProviderToken) => "expired_token",
        DeviceFlowError::Cancelled => "device authorization cancelled",
        DeviceFlowError::ProviderError(error) => {
            let login_error = match error {
                DeviceProviderError::Transport => {
                    LoginError::Transport("device flow transport failure".into())
                }
                DeviceProviderError::Http => {
                    LoginError::Transport("device flow HTTP failure".into())
                }
                DeviceProviderError::AuthorizationStatus(status) => {
                    LoginError::Status(status, "device authorization request was rejected".into())
                }
                DeviceProviderError::AuthorizationDecode => {
                    LoginError::Decode("device authorization response was not valid JSON".into())
                }
                DeviceProviderError::PollTransport => LoginError::Transport(
                    "device token polling failed three consecutive times".into(),
                ),
                DeviceProviderError::PollStatus(status) => LoginError::Status(
                    status,
                    "device token polling failed three consecutive times".into(),
                ),
                DeviceProviderError::ExchangeTimeout => {
                    LoginError::Transport("device code exchange timed out".into())
                }
                DeviceProviderError::ExchangeStatus(status) => {
                    LoginError::Status(status, "device code exchange was rejected".into())
                }
                DeviceProviderError::ExchangeDecode => {
                    LoginError::Decode("device code exchange did not return tokens".into())
                }
                DeviceProviderError::LifetimeOutOfRange => {
                    return CliError::Io(
                        "device login failed: device authorization lifetime is out of range".into(),
                    );
                }
                DeviceProviderError::Unsupported => {
                    return CliError::Io(
                        "device login failed: device provider returned an unsupported error".into(),
                    );
                }
            };
            return CliError::Io(login_error.to_string());
        }
    };
    CliError::Io(format!("device login failed: {legacy}"))
}

fn print_login_identity(provider: &str, identity: &RecordIdentity) {
    if provider == "openai" {
        match identity.account_id.as_deref() {
            Some(account) => println!("chatgpt account id: {account}"),
            None => println!(
                "WARNING: the minted token carries no chatgpt_account_id claim; \
                 the ChatGPT wire family will refuse it — is this a ChatGPT-subscription account?"
            ),
        }
    }
    if let Some(email) = identity.email.as_deref() {
        match identity.org_name.as_deref() {
            Some(org) => println!("account: {email} · {org}"),
            None => println!("account: {email}"),
        }
    }
}

struct OtherApiKeyChoice {
    key: put_prompt::ApiKeyName,
    replace: bool,
}

fn pick_other_api_key(global: &GlobalArgs) -> Result<Option<OtherApiKeyChoice>, CliError> {
    let theme = dialoguer::theme::ColorfulTheme::default();
    let key = put_prompt::api_key_name(&theme)?;
    let inventory = parse_inventory(&request_admin_status(global)?)?;
    let replace = inventory.iter().any(|row| row.2 == key.id());
    if replace && !put_prompt::confirm_replacement(&theme, key.id())? {
        return Ok(None);
    }
    Ok(Some(OtherApiKeyChoice { key, replace }))
}

fn cmd_other_api_key_login(
    global: &GlobalArgs,
    args: &[String],
    choice: &OtherApiKeyChoice,
) -> Result<Option<String>, CliError> {
    let id = choice.key.id();
    let replace = choice.replace;
    let preflighted_key = preflight_login(
        global,
        LoginMethod::StaticKey,
        id,
        replace,
        format!("{id} already holds a credential."),
    )?;
    let ProviderPrompt::Proceed { media_picked } =
        put_prompt::provider(global, id, replace, false)?
    else {
        return Ok(None);
    };
    let media = if replace {
        MediaChoice::default()
    } else {
        MediaChoice::for_create(global, id, Question::Key, media_picked)?
    };
    println!("{}", api_key_login::NO_FREE_CHECK_MESSAGE);
    let name = choice.key.name();
    let prompt = format!("Enter API key for {name}");
    let key = super::browser_login::password(&dialoguer::theme::SimpleTheme, &prompt, false)
        .map_err(|e| CliError::Io(format!("reading API key: {e}")))?;
    let record = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "login",
        key.trim().as_bytes().to_vec(),
        None,
    );
    let op = if replace {
        store_op(
            id,
            record,
            AdminAuditOp::Overwrite,
            StoreMode::ReplaceUnconditional,
        )
    } else {
        media.create_op(id, record, AdminAuditOp::Put)
    };
    let result = commit_login_admin(global, op, preflighted_key, args)?;
    media.print_hint(id, &result);
    println!(
        "logged in and {} {id}",
        if replace { "replaced" } else { "stored" }
    );
    print_unknown_charge_basis_note(global, id);
    Ok(Some(id.to_string()))
}

fn print_unchecked_api_key_note(reason: &str) {
    println!("NOTE: storing this API key without checking it: {reason}.");
}

fn gateway_kind_choices() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    credentials_core::gateway::GATEWAY_KINDS
        .iter()
        .map(|kind| (kind.name, kind.auth_header, kind.auth_scheme))
        .chain([("Other", "", "")])
}

fn cmd_gateway_login(global: &GlobalArgs, args: &[String]) -> Result<Option<String>, CliError> {
    use credentials_core::gateway::{
        gateway_login_vendors, normalize_gateway_base_url, normalize_gateway_header_name,
        sort_gateway_headers, validate_gateway_settings, GatewayAuth, GatewaySettings,
    };
    use dialoguer::{
        theme::{ColorfulTheme, SimpleTheme},
        Confirm, Input, Select,
    };

    if !args.is_empty() {
        return Err(CliError::Usage(
            "gateway login uses the interactive prompts, not login flags; \
             use `ck auth put` for scripted gateway enrollment"
                .into(),
        ));
    }
    let cancelled = |e| CliError::Usage(format!("interactive gateway login cancelled: {e}"));
    let theme = ColorfulTheme::default();
    let kinds: Vec<_> = gateway_kind_choices().collect();
    let kind = Select::with_theme(&theme)
        .with_prompt("Gateway kind")
        .items(kinds.iter().map(|(name, _, _)| *name))
        .default(0)
        .interact()
        .map_err(cancelled)?;
    let (_, header, scheme) = kinds[kind];
    let mut settings = GatewaySettings {
        base_url: "http://localhost".into(),
        auth: GatewayAuth {
            header: header.into(),
            scheme: scheme.into(),
        },
        headers: Vec::new(),
    };
    // Use a valid placeholder id until the vendor and name prompts. Every field
    // is checked by the store's validator, including partially collected settings.
    let preview_id = "apikey:anthropic-gw-preview";
    let preview_providers = vec!["anthropic-gw-preview".to_string()];
    if header.is_empty() {
        settings.auth.scheme = "bearer".into();
        let header: String = Input::with_theme(&theme)
            .with_prompt("Key header name")
            .validate_with(|value: &String| {
                let mut candidate = settings.clone();
                candidate.auth.header = normalize_gateway_header_name(value);
                validate_gateway_settings(preview_id, &candidate, &preview_providers).map(|_| ())
            })
            .interact_text()
            .map_err(cancelled)?;
        settings.auth.header = normalize_gateway_header_name(&header);
        let schemes = ["bearer", "raw"];
        let scheme = Select::with_theme(&theme)
            .with_prompt("Key header scheme")
            .items(schemes)
            .default(0)
            .interact()
            .map_err(cancelled)?;
        settings.auth.scheme = schemes[scheme].into();
    }
    let base_url: String = Input::with_theme(&theme)
        .with_prompt("Gateway base URL")
        .validate_with(|value: &String| {
            let mut candidate = settings.clone();
            candidate.base_url = normalize_gateway_base_url(value);
            validate_gateway_settings(preview_id, &candidate, &preview_providers).map(|_| ())
        })
        .interact_text()
        .map_err(cancelled)?;
    settings.base_url = normalize_gateway_base_url(&base_url);
    println!("Fixed headers must be non-secret; enter name=value, or an empty line to finish.");
    loop {
        let mut candidate = settings.clone();
        let line: String = Input::with_theme(&theme)
            .with_prompt("Fixed header (empty to finish)")
            .allow_empty(true)
            .validate_with(|value: &String| {
                if value.is_empty() {
                    return Ok(());
                }
                let mut next = settings.clone();
                next.headers.push(parse_gateway_header(value)?);
                sort_gateway_headers(&mut next.headers);
                validate_gateway_settings(preview_id, &next, &preview_providers)
                    .map_err(CliError::Store)?;
                candidate = next;
                Ok::<_, CliError>(())
            })
            .interact_text()
            .map_err(cancelled)?;
        if line.is_empty() {
            break;
        }
        settings = candidate;
    }
    let vendors = gateway_login_vendors();
    let vendor = Select::with_theme(&theme)
        .with_prompt("Whose models does the gateway serve?")
        .items(vendors.iter().map(|vendor| vendor.id))
        .default(0)
        .interact()
        .map_err(cancelled)?;
    let (id, provider_ids, preflighted_key) = loop {
        let name: String = Input::with_theme(&theme)
            .with_prompt("Gateway name (lowercase letters, digits, hyphens; starts with a letter)")
            .validate_with(|name: &String| {
                let provider = format!("{}-gw-{name}", vendors[vendor].id);
                validate_gateway_settings(&format!("apikey:{provider}"), &settings, &[provider])
                    .map(|_| ())
            })
            .interact_text()
            .map_err(cancelled)?;
        let provider = format!("{}-gw-{name}", vendors[vendor].id);
        let id = format!("apikey:{provider}");
        match preflight_login(
            global,
            LoginMethod::StaticKey,
            &id,
            false,
            format!("{id} already exists; choose another name."),
        ) {
            Ok(key) => break (id, vec![provider], key),
            Err(CliError::Usage(message)) => println!("{message}"),
            Err(error) if shared_copy_cli::is_refusal(&error) => println!("{error}"),
            Err(error) => return Err(error),
        }
    };
    println!("{}", api_key_login::NO_FREE_CHECK_MESSAGE);
    let key = super::browser_login::password(&SimpleTheme, "Enter gateway API key", false)
        .map_err(|e| CliError::Io(format!("reading gateway API key: {e}")))?;
    println!("Credential: {id}");
    println!("Base URL: {}", settings.base_url);
    println!(
        "Key auth: {} ({})",
        settings.auth.header, settings.auth.scheme
    );
    println!("Category: llm-gateway");
    for header in &settings.headers {
        println!("Fixed header: {}={}", header.name, header.value);
    }
    if !Confirm::with_theme(&theme)
        .with_prompt("Store this gateway credential?")
        .default(false)
        .interact()
        .map_err(cancelled)?
    {
        println!("Gateway login cancelled; nothing stored.");
        return Ok(None);
    }
    let record = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "login",
        key.trim().as_bytes().to_vec(),
        None,
    );
    print_unchecked_api_key_note("company gateways have no shared free key-check endpoint");
    commit_admin_over(
        global,
        AdminOpBody::GatewayCreate {
            this_computer_only: None,
            v: ADMIN_OP_SCHEMA_V2,
            id: id.clone(),
            record: Box::new(record),
            audit_op: AdminAuditOp::Put,
            base_url: settings.base_url,
            auth_header: settings.auth.header,
            auth_scheme: settings.auth.scheme,
            headers: settings.headers,
            provider_ids,
        },
        Some(preflighted_key),
        super::admin_client::commit_sign_in,
    )?;
    println!("logged in and stored {id}");
    print_unknown_charge_basis_note(global, &id);
    Ok(Some(id))
}

/// Sign in and store the credential. Returns its id, or `None` when the person decided
/// not to store one.
pub(super) fn cmd_login(global: &GlobalArgs, args: &[String]) -> Result<Option<String>, CliError> {
    let explicit_ids = provider_id_flags(args)?;
    let explicit_id = optional(args, "--id");
    // Refuse own-client flags before entering another provider's login flow.
    if let Some(provider) = optional(args, "--provider") {
        google_login::validate_client_flags(args, &provider)?;
    }
    let resource = match (
        optional(args, "--provider").as_deref(),
        optional(args, "--resource"),
    ) {
        (Some(mcp::GENERIC_ADAPTER_NAME), Some(url)) => Some(
            mcp::Resource::parse(url)
                .map_err(|error| CliError::Usage(format!("{}: {error}", error.code())))?,
        ),
        (Some(mcp::GENERIC_ADAPTER_NAME), None) => {
            return Err(CliError::Usage(
                "login --provider mcp needs --resource <server-url>".into(),
            ))
        }
        (_, Some(_)) => return Err(CliError::Usage("--resource requires --provider mcp".into())),
        (_, None) => None,
    };
    check_deposit_provider_flags(explicit_id.as_deref(), &explicit_ids)?;
    use credentials_core::oauth_login::{generate_pkce, generate_state};

    // With --provider the flow is fully flag-driven (scriptable); without it, the
    // interactive picker owns provider + id + replace selection.
    let interactive = match optional(args, "--provider") {
        Some(provider) => InteractiveChoice {
            provider,
            id_override: None,
            replace: false,
        },
        None if !std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
            return Err(CliError::Usage(
                "login without a terminal needs --provider <name>".into(),
            ));
        }
        None => pick_login_interactively(global, args)?,
    };
    if optional(args, "--provider").is_none() && interactive.provider == COMPANY_AI_GATEWAY {
        return cmd_gateway_login(global, args);
    }
    let from_other =
        optional(args, "--provider").is_none() && interactive.provider == OTHER_API_KEY_PROVIDER;
    let other = if from_other {
        let Some(choice) = pick_other_api_key(global)? else {
            return Ok(None);
        };
        Some(choice)
    } else {
        None
    };
    let picked_id = other
        .as_ref()
        .map(|choice| choice.key.id())
        .or(interactive.id_override.as_deref());
    if let (Some(explicit), Some(picked)) = (explicit_id.as_deref(), picked_id) {
        if explicit != picked {
            return Err(CliError::Usage(format!(
                "login picker selected '{picked}', but --id names '{explicit}'"
            )));
        }
    }
    let provider = match &other {
        Some(choice) => parse_credential_id(choice.key.id()).provider.to_string(),
        None => interactive.provider.clone(),
    };
    google_login::validate_client_flags(args, &provider)?;
    let own_client = credentials_core::own_client::Provider::parse(&provider);
    if own_client.is_none() && has_flag(args, "--json") {
        return Err(CliError::Usage(
            "login --json requires --provider google-workspace or slack".into(),
        ));
    }

    // Resolve the target credential id BEFORE routing so the dispatch can key on the
    // credential METHOD, not the bare provider name. openai/xai/google each name both
    // an OAuth login (chatgpt:openai / oauth:xai / oauth:google) and an api-key row
    // (apikey:*). Use the supplied or picked id (which must agree when both are
    // present), or the provider default when neither is set.
    // Route to the api-key branch when the provider has ONLY an
    // api-key login, OR it has both AND the resolved id is explicitly an `apikey:` id.
    // (Gating purely on the id's method would send a malformed `--id zai` for an
    // api-key-only provider to the "unknown provider" path instead of the helpful
    // id-rail error.)
    let target_id = explicit_id
        .as_deref()
        .or(picked_id)
        .map(str::to_owned)
        .or_else(|| resource.as_ref().map(mcp::default_id))
        .unwrap_or_else(|| default_login_id(&provider));
    let has_oauth_login =
        login_provider(&provider).is_some() || google_login::is_provider(&provider);
    let apikey_row = api_key_login::API_KEY_PROVIDERS
        .iter()
        .find(|p| p.key == provider);
    let route_api_key =
        apikey_row.is_some() && (!has_oauth_login || target_id.starts_with("apikey:"));

    // `--account-id` is checked here, before any prompt, preflight or network call, so
    // a script that passes it to the wrong provider, or passes a malformed id, fails
    // without side effects. Only an API-key row with an `account_id_prompt` takes one;
    // every other login (OAuth, device, browser) would otherwise ignore it silently.
    let account_id_flag = optional(args, "--account-id").map(|v| v.trim().to_string());
    if let Some(flag) = account_id_flag.as_deref() {
        match apikey_row.filter(|_| route_api_key) {
            Some(row) => {
                api_key_login::check_account_id(row, Some(flag)).map_err(CliError::Usage)?
            }
            None => {
                return Err(CliError::Usage(format!(
                    "--account-id does not apply to '{provider}': only providers whose login \
                     asks for an account id take one"
                )))
            }
        }
    }

    if let Some(choice) = other.as_ref().filter(|_| apikey_row.is_none()) {
        return cmd_other_api_key_login(global, args, choice);
    }

    if let Some(provider) = own_client {
        google_login::cmd_own_client(global, args, target_id.clone(), provider)?;
        return Ok(Some(target_id));
    }

    // Before the question about the provider's rules, whose answer would be for nothing.
    shared_copy_cli::refuse(global, &target_id)?;

    if !route_api_key && !login_replace(args, interactive.replace) {
        if login_provider(&provider).is_some_and(|wire| !new_sign_in_offered(wire.default_id)) {
            return Err(CliError::Usage(format!(
                "Google doesn't allow this sign-in in other programs, so new ones aren't offered. \
                 Use an API key: ck auth login --provider {provider}"
            )));
        }
        let warning = sign_in_warning(&default_login_id(&provider));
        if let Some(warning) = warning.filter(|_| PLAN_RULES_SHOWN) {
            if !accept_sign_in_warning(args, warning)? {
                let key = parse_credential_id(warning.instead);
                return cmd_login(
                    global,
                    &["--provider", &key.provider, "--id", warning.instead].map(str::to_owned),
                );
            }
        }
    }

    if !route_api_key && google_login::is_provider(&provider) {
        return google_login::cmd_login(
            global,
            args,
            &provider,
            interactive.id_override,
            interactive.replace,
        )
        .map(Some);
    }

    if route_api_key {
        let p = apikey_row.expect("route_api_key implies an api-key row");
        let id = target_id.clone();
        if !login_id_is_valid(p.default_id, &id) {
            return Err(CliError::Usage(format!(
                "login --id must be '{d}' or '{d}:<label>' (a labeled account of the same \
                 provider, e.g. '{d}:work') — got '{id}'",
                d = p.default_id
            )));
        }

        let replace = match &other {
            Some(choice) => choice.replace,
            None => login_replace(args, interactive.replace),
        };
        let preflighted_key = preflight_login(
            global,
            LoginMethod::StaticKey,
            &id,
            replace,
            format!(
                "'{id}' already holds a credential.\n\
                 To add ANOTHER account for this provider:  login --provider {provider} --id {d}:<label>\n\
                 (e.g. --id {d}:work — each labeled id is an independent credential)\n\
                 To REPLACE the existing credential:        login --provider {provider} --replace\n\
                 (keeps the id, its handles, and bumps record_version)",
                d = p.default_id
            ),
        )?;

        if matches!(
            p.validation,
            api_key_login::KeyValidation::Unvalidated { .. }
        ) {
            println!("{}", api_key_login::NO_FREE_CHECK_MESSAGE);
        }
        let media = if replace {
            MediaChoice::default()
        } else {
            MediaChoice::for_create(global, &id, Question::Key, false)?
        };
        let key = if let Some(path) = optional(args, "--payload-file") {
            super::credential_cli::read_key_file(&path)?
        } else {
            let note = if put_prompt::is_terminal() && !has_flag(args, "--json") {
                p.note()
            } else {
                None
            };
            if let Some(note) = note {
                eprintln!("{note}");
            }
            let prompt = format!(
                "Enter API key for {} ({}; dashboard: {})",
                p.display_name, p.placeholder, p.dashboard_url
            );
            super::browser_login::password(&dialoguer::theme::SimpleTheme, &prompt, false)
                .map_err(|e| CliError::Io(format!("reading API key: {e}")))?
        };

        // The account id is NOT secret, so it is read as visible input, after the key.
        // It is checked against the row's format before the probe below, which builds
        // its URL from it.
        let account_id = match (p.account_id_prompt, account_id_flag) {
            (None, _) => None,
            (Some(_), Some(flag)) => Some(flag),
            (Some(prompt), None) => {
                let value: String = dialoguer::Input::new()
                    .with_prompt(prompt.label)
                    .interact_text()
                    .map_err(|e| {
                        CliError::Usage(format!(
                            "reading the account id: {e}; pass --account-id <id> when \
                             running without a terminal"
                        ))
                    })?;
                Some(value.trim().to_string())
            }
        };
        api_key_login::check_account_id(p, account_id.as_deref()).map_err(CliError::Usage)?;
        let key = p
            .key_for_storage(&key)
            .map_err(|message| CliError::Usage(message.into()))?;
        // The D-ID pair rule above already refuses empty input with its own message.
        // A pasted key that is empty or only whitespace must not reach the online
        // check below: refuse it first with the store's own zero-byte refusal, the
        // same refusal (and exit code) the store would return had it sealed the key.
        if key.trim().is_empty() {
            return Err(CliError::Store(api_key_login::empty_payload_refusal()));
        }

        if !matches!(
            p.validation,
            api_key_login::KeyValidation::Unvalidated { .. }
        ) {
            println!("Validating API key...");
        }
        let http = login_transport()?;
        let outcome = tokio_block_on(api_key_login::check_login_key(
            http.as_ref(),
            p,
            &key,
            account_id.as_deref(),
        ))
        .map_err(CliError::Usage)?;
        match outcome {
            api_key_login::ValidationOutcome::Valid => {
                println!("API key is valid.");
            }
            api_key_login::ValidationOutcome::Invalid(err) => {
                return Err(CliError::Usage(format!("API key validation failed: {err}")));
            }
            api_key_login::ValidationOutcome::Warning(warn) => {
                println!("WARNING: API key validation could not be completed: {warn}. Storing the key anyway.");
            }
            api_key_login::ValidationOutcome::Unchecked(reason) => {
                print_unchecked_api_key_note(reason);
            }
        }

        let record = login_shared::api_key_record(key.into_owned(), account_id);

        if replace {
            commit_login_admin(
                global,
                store_op(
                    &id,
                    record,
                    AdminAuditOp::Overwrite,
                    StoreMode::ReplaceUnconditional,
                ),
                preflighted_key,
                args,
            )?;
            println!("logged in and replaced {id}");
        } else {
            let result = commit_login_admin(
                global,
                media.create_op(&id, record, AdminAuditOp::Put),
                preflighted_key,
                args,
            );
            let already_exists = result.as_ref().is_err_and(CliError::is_already_exists);
            if already_exists {
                return Err(CliError::Usage(format!(
                    "'{id}' already holds a credential.\n\
                     To add ANOTHER account for this provider:  login --provider {p} --id {d}:<label>\n\
                     (e.g. --id {d}:work — each labeled id is an independent credential)\n\
                     To REPLACE the existing credential:        login --provider {p} --replace\n\
                     (keeps the id, its handles, and bumps record_version)",
                    p = provider,
                    d = p.default_id
                )));
            }
            media.print_hint(&id, &result?);
            println!("logged in and stored {id}");
        }
        print_unknown_charge_basis_note(global, &id);

        // No follow-up hint: consumers reach a new key through their category or exact
        // grant, so pointing at `mint-handle` here steered operators to the legacy path.
        return Ok(Some(id));
    }

    let special_exists =
        |id: &str| format!("'{id}' already holds a credential; use --replace or a labeled id");
    // The proprietary browser-poll / callback flows (Cursor, Devin, Snowflake,
    // DigitalOcean) run their own driver, which returns None for any other provider.
    let mut special_key = None;
    if let Some(special) = provider_login::run(
        &provider,
        args,
        interactive.id_override.as_deref(),
        interactive.replace,
        &mut |id, replace| {
            special_key = Some(preflight_login(
                global,
                LoginMethod::ProviderSignIn,
                id,
                replace,
                special_exists(id),
            )?);
            Ok(())
        },
    )? {
        let mode = if special.replace {
            StoreMode::ReplaceUnconditional
        } else {
            StoreMode::Create
        };
        let receipt = special.receipt();
        let result = commit_login_admin(
            global,
            store_op(&special.id, special.record, AdminAuditOp::Login, mode),
            special_key.expect("special login ran preflight"),
            args,
        );
        if result.as_ref().is_err_and(CliError::is_already_exists) {
            return Err(CliError::Usage(special_exists(&special.id)));
        }
        result?;
        println!("logged in and {receipt} {}", special.id);
        return Ok(Some(special.id));
    }

    // Each provider's auth-code wire is checked against that provider's own
    // documentation before it is added to login_provider().
    let Some(wire) = login_provider(&provider) else {
        return Err(CliError::Usage(format!(
            "unknown --provider '{provider}'; run `ck auth login` with no flags \
             to pick from the full provider list"
        )));
    };
    // The method-resolved target id (same precedence as the api-key branch).
    let id = target_id;
    // Multi-account rail: --id must be the provider's default id or a labeled
    // sub-account of it (`<default_id>:<label>`). A free-form id here would silently
    // create a mis-keyed credential (wrong method segment ⇒ wrong adapter routing,
    // ugly inventory) — the exact footgun this validation exists to close.
    if !login_id_is_valid(wire.default_id, &id)
        || (resource.is_some()
            && credentials_core::store::validate_deposit_credential_id(&id).is_err())
    {
        return Err(CliError::Usage(format!(
            "login --id must be '{d}' or '{d}:<label>' (a labeled account of the same \
             provider, e.g. '{d}:work') — got '{id}'",
            d = wire.default_id
        )));
    }

    let requested_device = has_flag(args, "--device");
    if requested_device && wire.device.is_none() {
        return Err(CliError::Usage(format!(
            "provider '{provider}' has no device login; omit --device"
        )));
    }
    if uses_device_login(wire, requested_device) {
        cmd_device_login(
            global,
            args,
            &provider,
            &id,
            wire,
            login_replace(args, interactive.replace),
        )?;
        return Ok(Some(id));
    }

    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let wire = &browser_login::test_wire(wire);
    let approve_on = browser_login::approve_on(args)?;
    let replace = login_replace(args, interactive.replace);
    let added_scopes = scopes_to_add(args, replace)?;
    let already_exists_message = if resource.is_some() {
        format!("'{id}' already holds a login for this server. Pass --replace with the same --resource and id, or give a different --id.")
    } else {
        format!(
            "'{id}' already holds a credential.\n\
             To add ANOTHER account for this provider:  login --provider {provider} --id {d}:<label>\n\
             (e.g. --id {d}:work — each labeled id is an independent credential)\n\
             To REPLACE the existing credential:        login --provider {provider} --replace\n\
             (keeps the id, its handles, and bumps record_version)",
            d = wire.default_id
        )
    };
    let preflighted_key = preflight_login_with_resource(
        global,
        LoginMethod::ProviderSignIn,
        &id,
        replace,
        already_exists_message.clone(),
        resource.as_ref().map(mcp::Resource::as_str),
    )?;
    let more = added_scopes
        .map(|added| more_access(global, &id, added))
        .transpose()?;

    // Generate the PKCE pair and the random state from the operating system's secure
    // random generator (state is independent of the verifier), pick the wire, build the
    // authorize URL, and present it to the operator.
    let pkce = generate_pkce().map_err(|e| CliError::Io(format!("csprng: {e}")))?;
    let state = generate_state().map_err(|e| CliError::Io(format!("csprng: {e}")))?;
    // An OIDC provider (xAI) requires a fresh per-flow nonce in the authorize request;
    // it is freshly random per login and appended as an extra authorize param. The vault does
    // not consume the id_token, so the nonce is not verified — it only satisfies the
    // provider's authorize contract.
    let nonce = if wire.needs_oidc_nonce {
        Some(generate_state().map_err(|e| CliError::Io(format!("csprng: {e}")))?)
    } else {
        None
    };
    let mut authorize_params: Vec<(&str, &str)> = wire.extra_authorize_params.to_vec();
    if let Some(nonce) = nonce.as_deref() {
        authorize_params.push(("nonce", nonce));
    }

    // Bind before building the URL: providers with a code-display redirect use it
    // when there is no listener. Explicitly choosing this computer overrides the
    // headless default, but --no-listener still disables the socket.
    let listener =
        if approve_on == browser_login::ApproveOn::Other || has_flag(args, "--no-listener") {
            None
        } else {
            login_listener::loopback_bind_addr(wire.redirect_uri)
                .and_then(|addr| login_listener::capture_callback(&addr))
        };
    #[cfg(all(debug_assertions, any(test, feature = "test-support")))]
    let wire = &browser_login::test_wire_for_listener(wire, listener.as_ref())?;

    // ONE redirect for the whole flow. The token exchange replays the redirect, and
    // the provider refuses the exchange unless it byte-matches the one in the
    // authorize URL — a refusal that lands AFTER the operator has already approved in
    // the browser, which is the most expensive place to fail. So the authorize URL
    // and both exchange arms below read this plan, and nothing past here works out a
    // redirect of its own.
    let mcp_target = match (wire.exchange, resource.as_ref()) {
        (ExchangeWire::HostedMcp(profile), _) => Some(login_shared::McpTarget::Hosted(profile)),
        (ExchangeWire::GenericMcp, Some(resource)) => {
            Some(login_shared::McpTarget::Generic(resource, more.as_ref()))
        }
        _ => None,
    };
    let mcp_http = if mcp_target.is_some() {
        Some(login_transport()?)
    } else {
        None
    };
    let plan = if let (Some(mcp_target), Some(http)) = (mcp_target, &mcp_http) {
        let addr = listener
            .as_ref()
            .map(|listener| listener.local_addr())
            .transpose()
            .map_err(|e| CliError::Io(format!("reading callback listener address: {e}")))?;
        tokio_block_on(login_shared::plan_mcp_login_wire(
            wire,
            mcp_target,
            addr,
            &pkce.challenge,
            &state,
            http.as_ref(),
        ))
        .map_err(mcp_login_error)?
    } else {
        login_shared::plan_login_wire(
            wire,
            listener.is_some(),
            &pkce.challenge,
            &state,
            &authorize_params,
        )
        .map_err(|e| CliError::Io(format!("building authorize url: {e}")))?
    };

    browser_login::choose_and_present(args, approve_on, &plan.authorize_url, None)?;
    let callback = tokio_block_on(browser_login::read_callback(
        listener,
        &plan.redirect_uri,
        plan.paste_prompt,
        &state,
    ))?;

    // Exchange the code for tokens over the provider's wire. State is validated
    // inside (before any network call), so a forged/stale callback is refused up
    // front.
    let http = mcp_http.map_or_else(login_transport, Ok)?;
    let http = http.as_ref();
    let now_ms = LoginClock::new()?.wall_ms_or(|| chrono::Utc::now().timestamp_millis());
    let tokens = tokio_block_on(login_shared::exchange_code(
        http, wire, &plan, &callback, &state, &pkce, now_ms,
    ))
    .map_err(|e| CliError::Io(e.to_string()))?;

    let login_shared::BrowserRecord {
        mut record,
        identity,
        long_lived_not_granted,
    } = login_shared::browser_record(wire, &plan, tokens);
    print_login_identity(&provider, &identity);
    if long_lived_not_granted {
        println!(
            "NOTE: Claude didn't grant a sign-in for a year. The vault renews this one, but \
             Claude ends it after about four weeks. Then sign in again."
        );
    }
    if tokio_block_on(login_shared::browser_plan_unavailable(
        http,
        wire,
        &mut record,
    )) {
        println!(
            "NOTE: subscription profile unavailable; storing login without a newly detected tier."
        );
    }

    // Login records a distinct `Login` audit op (not `Import`) so forensics can tell
    // a native mint from a foreign import. `--replace` overwrites an existing id (the
    // dual-custody migration: swap the imported token for the vault-minted one; the
    // handle survives). With `--subc` the commit rides the RUNNING module, so a
    // re-login needs no daemon stop at all (the zero-downtime path).
    if replace {
        if let Some(more) = &more {
            report_lost_scopes(more, &record)?;
        }
        let op = store_op(
            &id,
            record,
            AdminAuditOp::Login,
            StoreMode::ReplaceUnconditional,
        );
        let op = if more.is_some() {
            login_shared::keep_granted_scopes(op)
        } else {
            op
        };
        commit_login_admin(global, op, preflighted_key, args)?;
        println!("logged in and replaced {id}");
    } else {
        let result = commit_login_admin(
            global,
            store_op(&id, record, AdminAuditOp::Login, StoreMode::Create),
            preflighted_key,
            args,
        );
        // The create-only refusal must not be a dead end: name both ways forward
        // (another account under a label, or swapping this credential). The route
        // path surfaces the same refusal as a RouteRefused string, so match both.
        let already_exists = result.as_ref().is_err_and(CliError::is_already_exists);
        if already_exists {
            if resource.is_some() {
                return Err(CliError::Usage(already_exists_message));
            }
            return Err(CliError::Usage(format!(
                "'{id}' already holds a credential.\n\
                 To add ANOTHER account for this provider:  login --provider {p} --id {d}:<label>\n\
                 (e.g. --id {d}:work — each labeled id is an independent credential)\n\
                 To REPLACE the existing credential:        login --provider {p} --replace\n\
                 (keeps the id, its handles, and bumps record_version)",
                p = provider,
                d = wire.default_id
            )));
        }
        result?;
        println!("logged in and stored {id}");
    }
    Ok(Some(id))
}

/// `logout` = stop serving a credential, reversibly: retire + revoke all its handles
/// (the compound atomic op), keeping the row and its audit chain. Re-login
/// restores it (`login --provider <p> --replace`). Deliberately NOT a delete — a
/// logout must never destroy an audit trail. `--provider <p>` resolves to the same
/// default id `login --provider <p>` writes, except Snowflake, where all account ids
/// are retired. `--id` names any credential directly.
pub(super) fn cmd_logout(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = match (optional(args, "--id"), optional(args, "--provider")) {
        (Some(_), Some(_)) => {
            return Err(CliError::Usage(
                "pass only one of --id or --provider".to_string(),
            ))
        }
        (Some(id), None) => id,
        // Resolve the same way `login` does (OAuth/subscription wins for openai/
        // xai/google, which each also have an api-key row): `logout --provider openai`
        // targets the ChatGPT subscription credential, and the api-key one is reached
        // with `logout --id apikey:openai`. A provider with no known login is rejected.
        (None, Some(provider)) => {
            let id = default_login_id(&provider);
            if id == provider {
                return Err(CliError::Usage(format!(
                    "unknown login provider '{provider}'; pass --id <id> for other credentials"
                )));
            }
            id
        }
        (None, None) => {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                return logout_interactively(global);
            }
            return Err(CliError::Usage(
                "--provider <p> or --id <id> is required\nRun `ck auth logout` in a terminal to choose a credential from a picker.".to_string(),
            ));
        }
    };
    let ids = if optional(args, "--provider").as_deref() == Some("snowflake") {
        let status = request_admin_status(global)?;
        parse_inventory(&status)?
            .into_iter()
            .filter_map(|(_, _, id, _, _)| id.starts_with("oauth:snowflake:").then_some(id))
            .collect::<Vec<_>>()
    } else {
        vec![id]
    };
    if ids.is_empty() {
        println!("no Snowflake credentials are present: nothing changed");
    }
    for id in ids {
        logout_id(global, &id)?;
    }
    Ok(())
}

fn logout_interactively(global: &GlobalArgs) -> Result<(), CliError> {
    use dialoguer::{theme::ColorfulTheme, Confirm, FuzzySelect};

    let status = request_admin_status(global)?;
    let mut credentials: Vec<_> = parse_inventory(&status)?
        .into_iter()
        .filter(|(state, _, id, _, _)| {
            matches!(state.as_str(), "active" | "needs_reauth")
                // Vault-held keys are infrastructure, not login sessions. Require an
                // explicit id so a fuzzy selection cannot retire one by accident.
                && !id.starts_with("signing:")
                && !id.starts_with("kem:")
        })
        .collect();
    credentials.sort_by(|a, b| a.2.cmp(&b.2));
    if credentials.is_empty() {
        println!("No credentials are eligible for interactive logout.");
        return Ok(());
    }

    let items: Vec<_> = credentials
        .iter()
        .map(|(state, _, id, _, _)| format!("{id}  ({state})"))
        .collect();
    let theme = ColorfulTheme::default();
    let prompt_error = |error| CliError::Io(format!("interactive logout cancelled: {error}"));
    let selected = FuzzySelect::with_theme(&theme)
        .with_prompt("Select a credential to log out (type to search)")
        .items(&items)
        .default(0)
        .interact()
        .map_err(prompt_error)?;
    let id = &credentials[selected].2;
    println!("Logging out {id} stops it serving now and revokes all its capability handles.");
    println!("`ck auth reactivate --id {id}` or logging in again restores the credential,");
    println!("but revoked handles stay revoked.");
    if !Confirm::with_theme(&theme)
        .with_prompt(format!("Log out {id}?"))
        .default(false)
        .interact()
        .map_err(prompt_error)?
    {
        println!("Logout cancelled; nothing changed.");
        return Ok(());
    }
    logout_id(global, id)
}

fn logout_id(global: &GlobalArgs, id: &str) -> Result<(), CliError> {
    let result = commit_admin(
        global,
        AdminOpBody::Logout {
            v: ADMIN_OP_SCHEMA_V1,
            id: id.to_string(),
        },
    )?;
    let revoked = result["handles_revoked"].as_u64().unwrap_or(0);
    let state_changed = result["state_changed"].as_bool().unwrap_or(true);
    let intent_cleared = result["intent_cleared"].as_bool().unwrap_or(false);

    if state_changed {
        println!("logged out {id}: retired, stopped serving, revoked {revoked} handle(s)");
        println!(
            "  reversible: `login --provider <p> --replace` or `reactivate --id {id}` restores it."
        );
        println!("  it stays listed as retired, but is not counted as a degraded health signal.");
    } else if intent_cleared || revoked > 0 {
        println!("logged out {id}: stopped serving, revoked {revoked} handle(s)");
        println!("  its lifecycle state did not change; inspect `ck auth status` for the recorded state.");
    } else {
        println!("{id} was already retired, absent, or corrupt: nothing changed");
        println!(
            "  retired rows stay listed because logout is reversible; remove deletes the row."
        );
    }
    Ok(())
}

#[cfg(test)]
mod login_regressions {
    use super::*;

    #[test]
    fn the_picker_says_logged_in_only_for_a_login_that_works() {
        use credentials_core::{
            record::CredentialKind, resolver::KeySource, test_support::TestTempDir, VaultRecord,
        };

        let root = TestTempDir::new("login-picker-states");
        let global = GlobalArgs {
            custody: crate::custody_for(&root.join("vault")),
            data_dir: root.join("vault"),
            key_source: KeySource::OperatorPath {
                path: root.join("master.key"),
            },
            subc_conn: None,
        };
        crate::run_args(
            vec![
                "bootstrap".into(),
                "--data-dir".into(),
                global.data_dir.display().to_string(),
                "--key-path".into(),
                root.join("master.key").display().to_string(),
            ],
            "test",
        )
        .unwrap();
        let store = crate::open_for_admin(&global, false).unwrap();
        for id in [
            "apikey:zai",
            "apikey:deepseek",
            "apikey:openai",
            "apikey:xai",
            "apikey:xai:work",
        ] {
            let record =
                VaultRecord::new_static(CredentialKind::ApiKey, "test", b"k".to_vec(), None);
            store.create(id, &record).unwrap();
        }
        store.invalidate("apikey:openai").unwrap();
        drop(store);
        logout_id(&global, "apikey:deepseek").unwrap();
        logout_id(&global, "apikey:xai").unwrap();

        let inventory = inventory_for_picker(&global).unwrap();
        for (id, line) in [
            ("apikey:zai", "Name  ● logged in"),
            ("apikey:deepseek", "Name  ● signed out"),
            ("apikey:openai", "Name  ● needs signing in again"),
            ("apikey:xai", "Name  ● 2 accounts"),
            ("apikey:groq", "Name"),
        ] {
            assert_eq!(
                picker_line("Name", &provider_logins(&inventory, id)),
                line,
                "{id}"
            );
        }
        // The menu still offers to replace an account that is signed out.
        assert_eq!(
            provider_logins(&inventory, "apikey:deepseek"),
            [("apikey:deepseek", "retired")]
        );
        assert_eq!(
            picker_line("Name", &[("apikey:zai", "corrupt")]),
            "Name  ● can't be read"
        );
        // With several accounts, each choice says how that account is.
        assert_eq!(
            account_choices("apikey:xai", &provider_logins(&inventory, "apikey:xai")),
            [
                "Add another account (a new labeled id like apikey:xai:work)",
                "Replace apikey:xai  ● signed out (re-login; keeps its handles)",
                "Replace apikey:xai:work  ● logged in (re-login; keeps its handles)",
            ]
        );
        assert_eq!(
            account_choices(
                "apikey:xai",
                &[
                    ("apikey:xai", "active"),
                    ("apikey:xai:work", "needs_reauth")
                ]
            )[1..],
            [
                "Replace apikey:xai  ● logged in (re-login; keeps its handles)",
                "Replace apikey:xai:work  ● needs signing in again (re-login; keeps its handles)",
            ]
        );
    }

    #[test]
    fn the_picker_offers_a_shared_login_as_one_that_lives_elsewhere() {
        let logins = [
            ("oauth:anthropic", "on Mac Studio, needs signing in again"),
            ("oauth:anthropic:work", "active"),
        ];
        assert_eq!(
            picker_line("Name", &logins[..1]),
            "Name  ● on Mac Studio, needs signing in again"
        );
        assert_eq!(
            account_choices("oauth:anthropic", &logins),
            [
                "Add another account (a new labeled id like oauth:anthropic:work)",
                "Sign in to oauth:anthropic again  ● on Mac Studio, needs signing in again",
                "Replace oauth:anthropic:work  ● logged in (re-login; keeps its handles)",
            ]
        );
    }

    #[test]
    fn the_picker_asks_for_a_new_sign_in_once_a_login_that_cannot_be_renewed_has_ended() {
        const NOW: i64 = 1_924_992_000_000;
        let row = |id: &str, state: &str, ends_at_ms: i64| serde_json::json!({"id": id, "state": state, "token_ends_at_ms": ends_at_ms});
        let report = serde_json::json!({"credentials": [
            row("oauth:digitalocean", "active", NOW + 1),
            row("oauth:digitalocean:work", "active", NOW),
            row("oauth:digitalocean:old", "retired", NOW),
            // The vault serves a one-year Claude token until Anthropic refuses it.
            row("oauth:anthropic", "active", NOW - 1),
            {"id": "oauth:devin", "state": "active"},
        ]});
        let inventory = picker_inventory(&report, NOW).unwrap();
        assert_eq!(
            account_choices(
                "oauth:digitalocean",
                &provider_logins(&inventory, "oauth:digitalocean")
            )[1..],
            [
                "Replace oauth:digitalocean  ● logged in (re-login; keeps its handles)",
                "Replace oauth:digitalocean:work  ● needs signing in again (re-login; keeps its handles)",
                "Replace oauth:digitalocean:old  ● signed out (re-login; keeps its handles)",
            ]
        );
        for (id, line) in [
            ("oauth:anthropic", "Name  ● logged in"),
            ("oauth:devin", "Name  ● logged in"),
        ] {
            assert_eq!(
                picker_line("Name", &provider_logins(&inventory, id)),
                line,
                "{id}"
            );
        }
        let ended = picker_inventory(&report, NOW + 1).unwrap();
        assert!(ended.contains(&("oauth:digitalocean".into(), "needs_reauth".into())));
    }

    #[test]
    fn typed_device_outcomes_keep_legacy_cli_diagnostics() {
        use credentials_core::device_flow::{DeviceExpiry, DeviceFlowError, DeviceProviderError};

        for (error, expected) in [
            (DeviceFlowError::ProviderDenied, "device login failed: access_denied"),
            (DeviceFlowError::Expired(DeviceExpiry::ProviderToken), "device login failed: expired_token"),
            (DeviceFlowError::Expired(DeviceExpiry::Deadline), "device login failed: device authorization expired"),
            (DeviceProviderError::PollStatus(503).into(), "login token exchange failed (503): device token polling failed three consecutive times"),
            (DeviceProviderError::AuthorizationDecode.into(), "login response decode error: device authorization response was not valid JSON"),
            (DeviceProviderError::ExchangeTimeout.into(), "login transport error: device code exchange timed out"),
        ] {
            assert!(matches!(device_login_error(error), CliError::Io(message) if message == expected));
        }
    }

    #[test]
    fn snowflake_new_accounts_defer_id_until_account_is_known() {
        assert_eq!(new_login_id("snowflake", "oauth:snowflake", None), None);
        assert_eq!(
            new_login_id("snowflake", "oauth:snowflake", Some("work")),
            None
        );
        assert_eq!(
            new_login_id("openai", "apikey:openai", None).as_deref(),
            Some("apikey:openai")
        );
    }

    #[test]
    fn interactive_replace_is_forwarded_to_login_drivers() {
        assert!(login_replace(&[], true));
        assert!(!login_replace(&[], false));
        assert!(login_replace(&["--replace".into()], false));
    }

    #[test]
    fn gateway_login_vendor_menu_and_kind_presets_match_the_contract() {
        assert_eq!(
            credentials_core::gateway::gateway_login_vendors()
                .into_iter()
                .map(|vendor| vendor.id)
                .collect::<Vec<_>>(),
            [
                "anthropic",
                "alibaba",
                "deepseek",
                "google",
                "inception",
                "meta",
                "minimax",
                "mistral",
                "moonshotai",
                "nvidia",
                "openai",
                "perplexity",
                "stepfun-ai",
                "xai",
                "xiaomi",
                "zhipuai",
            ]
        );
        assert_eq!(
            gateway_kind_choices().collect::<Vec<_>>(),
            [
                ("LiteLLM", "authorization", "bearer"),
                ("Portkey", "x-portkey-api-key", "raw"),
                ("Cloudflare AI Gateway", "cf-aig-authorization", "bearer"),
                ("Other", "", ""),
            ]
        );
        let help = help_verb("login");
        assert!(help.contains("Gateway enrollment is picker-only"));
        assert!(usage_short().contains("picker also enrolls gateways"));
    }

    #[test]
    fn set_plan_help_and_verb_row_describe_the_optional_start_date() {
        let help = help_verb("set-plan");
        for text in [
            "--since",
            "YYYY-MM-DD",
            "RFC 3339",
            "epoch ms",
            "midnight UTC",
            "omitting it clears",
        ] {
            assert!(help.contains(text), "missing {text}: {help}");
        }
        assert!(help.lines().all(|line| line.len() <= 80), "{help}");
        assert!(usage_short()
            .lines()
            .any(|line| line.contains("set-plan") && line.contains("start date")));
    }

    #[test]
    fn charge_basis_help_and_verb_row_describe_the_override() {
        let help = help_verb("set-charge-basis");
        for member in [
            "--id",
            "--basis",
            "--clear",
            "--allowance",
            "--unit",
            "metered_api",
            "subscription_included",
            "Careful and Locked",
        ] {
            assert!(help.contains(member), "missing {member}: {help}");
        }
        assert!(help.lines().all(|line| line.len() <= 80), "{help}");
        assert!(usage_short().lines().any(
            |line| line.contains("set-charge-basis") && line.contains("monthly free allowance")
        ));
    }

    #[test]
    fn set_plan_since_parses_dates_offsets_and_epoch_milliseconds() {
        for value in [
            "2025-01-01",
            "2025-01-01T00:00:00Z",
            "2025-01-01T01:00:00+01:00",
            "1735689600000",
        ] {
            assert_eq!(parse_plan_since(value).unwrap(), 1_735_689_600_000);
        }
        for value in [
            "",
            "0",
            "-1",
            "1.5",
            "2025-02-30",
            "2025-01-01T00:00:00",
            "9999-01-01",
            "9007199254740992",
        ] {
            assert!(parse_plan_since(value).is_err(), "{value}");
        }
    }

    /// The picker is the only way an operator who runs a bare `ck auth login` reaches a
    /// provider, so a catalog row it does not list is unreachable interactively.
    #[test]
    fn the_login_picker_offers_cloudflare_workers_ai() {
        let rows = login_picker_rows();
        assert!(
            rows.iter()
                .any(|(key, name, default_id)| key == "cloudflare-workers-ai"
                    && name == "Cloudflare Workers AI"
                    && default_id == "apikey:cloudflare-workers-ai"),
            "picker rows: {rows:?}"
        );
    }

    #[test]
    fn the_login_picker_offers_all_hosted_mcp_profiles() {
        let rows = login_picker_rows();
        for (key, name, id) in [
            ("notion", "Notion", "oauth:notion"),
            ("linear", "Linear", "oauth:linear"),
            ("atlassian", "Atlassian", "oauth:atlassian"),
            ("canva", "Canva", "oauth:canva"),
            ("stripe", "Stripe", "oauth:stripe"),
            ("vercel", "Vercel", "oauth:vercel"),
            ("figma", "Figma", "oauth:figma"),
            ("supabase", "Supabase", "oauth:supabase"),
        ] {
            assert!(rows.contains(&(key.into(), name.into(), id.into())));
            assert_eq!(default_login_id(key), id);
        }
    }

    #[test]
    fn the_login_picker_offers_slack_own_client_sign_in() {
        assert!(login_picker_rows().contains(&(
            "slack".into(),
            "Slack".into(),
            "oauth:slack".into()
        )));
        assert_eq!(default_login_id("slack"), "oauth:slack");
    }

    #[test]
    fn the_login_picker_keeps_all_rows_and_appends_other_api_key_provider() {
        let rows = login_picker_rows();
        let expected: Vec<_> = LOGIN_PICKER_ROWS
            .iter()
            .map(|(key, name)| {
                (
                    key.to_string(),
                    name.to_string(),
                    login_provider(key).unwrap().default_id.to_string(),
                )
            })
            .chain(api_key_login::API_KEY_PROVIDERS.iter().map(|row| {
                (
                    row.key.to_string(),
                    row.display_name.to_string(),
                    row.default_id.to_string(),
                )
            }))
            .collect();
        assert_eq!(&rows[..rows.len() - 2], expected);
        assert_eq!(
            rows[rows.len() - 2],
            (
                COMPANY_AI_GATEWAY.to_string(),
                "Company AI gateway (LiteLLM, Portkey, Cloudflare)".to_string(),
                String::new(),
            )
        );
        assert!(rows.contains(&(
            "elevenlabs".into(),
            "ElevenLabs".into(),
            "apikey:elevenlabs".into(),
        )));
        for (key, name) in [
            ("iteracompute", "IteraCompute"),
            ("kilo", "Kilo Gateway"),
            ("minimax-cn", "MiniMax (minimax.cn)"),
            ("mixlayer", "Mixlayer"),
            ("moark", "Moark"),
            ("model-oracle-ai", "Model Oracle AI"),
            ("modular", "Modular"),
            ("moonshotai-cn", "Moonshot AI (China)"),
            ("morph", "Morph"),
            ("munito", "Munito AI"),
            ("munito-eu", "Munito AI (EU)"),
            ("nan", "NaN"),
            ("nearai", "NEAR AI Cloud"),
            ("nebius", "Nebius Token Factory"),
            ("neuralwatt", "Neuralwatt"),
            ("ofox", "Ofox"),
            ("opper", "Opper"),
            ("orcarouter", "OrcaRouter"),
            ("ovhcloud", "OVHcloud AI Endpoints"),
            ("pareto", "Pareto Inference"),
            ("pendra", "Pendra"),
            ("perplexity-agent", "Perplexity Agent"),
            ("pioneer", "Pioneer"),
            ("poe", "Poe"),
            ("prime", "Prime Inference"),
            ("privatemode-ai", "Privatemode AI"),
            ("qiniu-ai", "Qiniu"),
            ("reflection", "Reflection"),
            ("requesty", "Requesty"),
            ("runinfra", "RunInfra"),
            ("salad-cloud", "SaladCloud AI Gateway"),
            ("sambanova", "SambaNova"),
            ("sarvam", "Sarvam AI"),
            ("standardcompute", "Standard Compute"),
            ("stepfun-cn", "StepFun (China)"),
            ("stepfun-ai-step-plan", "StepFun Step Plan (Global)"),
            ("stepfun-step-plan", "StepFun Step Plan (China)"),
            ("subconscious", "Subconscious"),
            ("submodel", "submodel"),
            ("tempr", "Tempr Gateway"),
            ("tensorx", "TensorX"),
            ("the-grid-ai", "The Grid AI"),
            ("thinkingmachines", "Thinking Machines"),
            ("tinfoil", "Tinfoil"),
            ("tokengo", "TokenGo"),
            ("trustedrouter", "TrustedRouter"),
            ("unorouter", "UnoRouter"),
            ("upstage", "Upstage"),
            ("vivgrid", "Vivgrid"),
            ("volcengine", "Volcengine Ark"),
            ("vultr", "Vultr"),
            ("wallaby", "Wallaby"),
            ("wally", "Wally"),
            ("wandb", "CoreWeave"),
            ("xiaomi", "Xiaomi (Standard API)"),
            ("xpersona", "Xpersona"),
            ("zai-api", "Z.AI (Standard API)"),
            ("zeldoc", "Zeldoc"),
            ("zenifra", "Zenifra"),
            ("zhipuai", "Zhipu AI (Standard API)"),
            ("modelis", "Modelis"),
            ("modelscope", "ModelScope"),
            ("poolside", "Poolside"),
            ("regolo-ai", "Regolo AI"),
            ("scaleway", "Scaleway"),
            ("sensenova", "SenseNova (China)"),
            ("stackit", "STACKIT"),
            ("vancine", "Vancine"),
            ("volcengine-coding-plan", "Volcengine Ark Coding Plan"),
            ("byteplus", "BytePlus ModelArk"),
        ] {
            assert!(rows.contains(&(key.into(), name.into(), format!("apikey:{key}"),)));
        }
        assert_eq!(
            rows.last().unwrap(),
            &(
                OTHER_API_KEY_PROVIDER.to_string(),
                "Other API key provider…".to_string(),
                String::new(),
            )
        );
    }

    #[test]
    fn windows_browser_argv_preserves_the_entire_url() {
        let url = "https://example.com/authorize?client_id=public&state=test&redirect_uri=http%3A%2F%2Flocalhost";
        let command = windows_browser_command(url);
        assert_eq!(command.get_program(), "rundll32");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["url.dll,FileProtocolHandler", url]
        );
    }

    #[cfg(unix)]
    #[test]
    fn browser_launcher_returns_without_waiting_for_exit() {
        let start = std::time::Instant::now();
        let mut command = std::process::Command::new("sleep");
        command.arg("2");
        let mut child = spawn_browser(&mut command).unwrap();
        let elapsed = start.elapsed();
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "waited {elapsed:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login_shared::device_oauth_record;

    #[test]
    fn openai_and_xai_device_records_keep_account_email() {
        use base64::Engine as _;
        let jwt = |claims: &[u8]| {
            let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims);
            format!("e30.{body}.sig")
        };
        for (provider, id_claims) in [
            ("openai", br#"{"email":"account@example.invalid","https://api.openai.com/auth":{"chatgpt_account_id":"fixture-account"}}"#.as_slice()),
            ("xai", br#"{"email":"account@example.invalid"}"#.as_slice()),
        ] {
            let record = device_oauth_record(
                login_provider(provider).unwrap(),
                credentials_core::device_flow::DeviceTokens {
                    access_token: jwt(br#"{"sub":"fixture-account"}"#),
                    refresh_token: Some("fixture-refresh".into()),
                    id_token: Some(jwt(id_claims)),
                    expires_at_ms: None,
                    expiry_field_present: false,
                },
            )
            .unwrap();
            assert_eq!(
                record.identity.email.as_deref(),
                Some("account@example.invalid")
            );
            assert_eq!(record.identity.account_id.as_deref(), Some("fixture-account"));
        }
    }

    /// The multi-account rail: a login id is the provider default or one labeled
    /// sub-account — any free-form id (e.g. a bare account name) would create a
    /// mis-keyed credential, so it is refused before any browser or network work.
    #[test]
    fn login_id_validation_accepts_default_and_labels_only() {
        // The default id and labeled accounts pass.
        assert!(login_id_is_valid("oauth:anthropic", "oauth:anthropic"));
        assert!(login_id_is_valid("oauth:anthropic", "oauth:anthropic:work"));
        assert!(login_id_is_valid("chatgpt:openai", "chatgpt:openai:gmail"));
        assert!(login_id_is_valid("copilot:github", "copilot:github:work"));
        assert!(login_id_is_valid("oauth:kimi", "oauth:kimi:personal"));
        // Free-form ids are refused (a bare label is not a credential id).
        assert!(!login_id_is_valid("oauth:anthropic", "personal"));
        assert!(!login_id_is_valid("oauth:anthropic", "oauth:xai"));
        // Empty or nested labels are refused.
        assert!(!login_id_is_valid("oauth:anthropic", "oauth:anthropic:"));
        assert!(!login_id_is_valid("oauth:anthropic", "oauth:anthropic:a:b"));
        // A prefix without the separator is refused (not a label).
        assert!(!login_id_is_valid("oauth:anthropic", "oauth:anthropicx"));
    }

    #[test]
    fn google_login_provider_rows_pin_ids_redirects_and_fallback_ports() {
        let gemini = login_provider("google").expect("Gemini CLI row");
        assert_eq!(gemini.default_id, "oauth:google");
        assert_eq!(gemini.redirect_uri, "http://127.0.0.1:8085/oauth2callback");
        assert!(gemini.paste_prompt.contains("8085"));
        assert_eq!(gemini.scopes, credentials_core::google_login::SCOPES);

        let antigravity = login_provider("antigravity").expect("Antigravity row");
        assert_eq!(antigravity.default_id, "antigravity:google");
        assert_eq!(antigravity.redirect_uri, "http://127.0.0.1:51121/callback");
        assert!(antigravity.paste_prompt.contains("51121"));
        assert!(LOGIN_PICKER_ROWS.contains(&("google", "Google Gemini CLI (Code Assist)")));
        assert!(LOGIN_PICKER_ROWS.contains(&("antigravity", "Antigravity (Gemini 3)")));
    }

    #[test]
    fn test_api_key_registration_and_id_rail() {
        // apikey:zai:work passes the id rail for zai (default_id = apikey:zai)
        assert!(login_id_is_valid("apikey:zai", "apikey:zai:work"));
        // --id zai fails it
        assert!(!login_id_is_valid("apikey:zai", "zai"));

        // Check that zai is in API_KEY_PROVIDERS
        let zai_provider = api_key_login::API_KEY_PROVIDERS
            .iter()
            .find(|p| p.key == "zai");
        assert!(zai_provider.is_some());
        let zai = zai_provider.unwrap();
        assert_eq!(zai.default_id, "apikey:zai");

        let kiro = api_key_login::API_KEY_PROVIDERS
            .iter()
            .find(|p| p.key == "kiro")
            .unwrap();
        assert_eq!(default_login_id("kiro"), "apikey:kiro");
        assert_eq!(kiro.default_id, "apikey:kiro");
        assert!(login_id_is_valid(kiro.default_id, "apikey:kiro:work"));
        assert!(!login_id_is_valid(kiro.default_id, "apikey:openai"));
    }

    #[test]
    fn collision_provider_names_default_to_the_oauth_login() {
        // openai / xai / google each name BOTH an OAuth login and an api-key row.
        // A bare `--provider <name>` login must resolve to the OAuth/subscription
        // credential (the "login" semantic), NOT the api-key row — the regression
        // that shadowed the ChatGPT login behind apikey:openai.
        assert_eq!(default_login_id("openai"), "chatgpt:openai");
        assert_eq!(default_login_id("xai"), "oauth:xai");
        assert_eq!(default_login_id("google"), "oauth:google");
        assert_eq!(default_login_id("antigravity"), "antigravity:google");
        assert_eq!(default_login_id("meta"), "oauth:meta");
    }

    /// A login row without a static or discoverable authorize URL must reach the
    /// device flow without `--device`, rather than try to build a URL from "".
    #[test]
    fn every_device_only_login_row_routes_to_the_device_flow() {
        let mut device_only = Vec::new();
        for row in credentials_core::catalog::LOGIN_PROVIDERS {
            if matches!(
                row.exchange,
                ExchangeWire::HostedMcp(_) | ExchangeWire::GenericMcp
            ) {
                assert!(row.device.is_none(), "{}", row.key);
                assert!(!uses_device_login(row, false), "{}", row.key);
            } else if row.authorize_url.is_empty() {
                assert!(
                    row.device.is_some(),
                    "{}: no authorize URL and no device login, so it cannot log in",
                    row.key
                );
                assert!(uses_device_login(row, false), "{}", row.key);
                device_only.push(row.key);
            } else {
                assert!(!uses_device_login(row, false), "{}", row.key);
                assert!(uses_device_login(row, true), "{}", row.key);
            }
        }
        assert_eq!(device_only, ["github-copilot", "kimi", "meta"]);
        assert!(LOGIN_PICKER_ROWS.contains(&("meta", "Meta Muse (coding subscription)")));
        // anthropic has an api-key row too; the bare name stays the subscription login.
        assert_eq!(default_login_id("anthropic"), "oauth:anthropic");
        // api-key-only providers resolve to their apikey: id.
        assert_eq!(default_login_id("zai"), "apikey:zai");
        assert_eq!(default_login_id("openrouter"), "apikey:openrouter");
        // The routing discriminator: the OAuth defaults are NOT api-key ids, so the
        // dispatch sends them to the OAuth path; the api-key-only ones ARE.
        assert!(!default_login_id("openai").starts_with("apikey:"));
        assert!(!default_login_id("xai").starts_with("apikey:"));
        assert!(default_login_id("zai").starts_with("apikey:"));
        // An unknown provider returns itself unchanged (so the dispatch surfaces the
        // proper "unknown provider" error rather than mis-routing).
        assert_eq!(
            default_login_id("nope-not-a-provider"),
            "nope-not-a-provider"
        );
    }
}
