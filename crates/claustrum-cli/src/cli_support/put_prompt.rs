//! Terminal-only input for manually deposited credentials. Secret values never
//! enter the argument list; `cmd_put` sends them through its usual store path.

use std::io::IsTerminal;

use credentials_core::deposit_cookie::valid_deposit_cookie_id;
use credentials_core::store::validate_deposit_credential_id;
use dialoguer::{theme::ColorfulTheme, Confirm, Input, MultiSelect, Select};

use super::{
    api_key_login, login_shared::api_key_id, parse_inventory, request_admin_status, CliError,
    GlobalArgs, ParsedOptions,
};

const KINDS: [&str; 4] = ["API key", "Cookie", "DSN", "Opaque secret"];

pub(super) fn is_terminal() -> bool {
    std::io::stdin().is_terminal()
}

fn prompt_error(error: dialoguer::Error) -> CliError {
    CliError::Io(format!("interactive put cancelled: {error}"))
}

/// Keep the validated name and id together so callers need neither to recover the
/// name from an assumed prefix nor to fill in a missing id.
pub(super) struct ApiKeyName {
    name: String,
    id: String,
}

impl ApiKeyName {
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) fn into_id(self) -> String {
        self.id
    }
}

pub(super) fn api_key_name(theme: &ColorfulTheme) -> Result<ApiKeyName, CliError> {
    let value: String = Input::with_theme(theme)
        .with_prompt("Provider name (optionally provider:label)")
        .validate_with(|value: &String| api_key_id(value).map(|_| ()))
        .interact_text()
        .map_err(prompt_error)?;
    let id = api_key_id(&value).map_err(CliError::Usage)?;
    Ok(ApiKeyName { name: value, id })
}

pub(super) fn confirm_replacement(theme: &ColorfulTheme, id: &str) -> Result<bool, CliError> {
    eprintln!("{id} already holds a credential.");
    Confirm::with_theme(theme)
        .with_prompt("Replace it?")
        .default(false)
        .interact()
        .map_err(prompt_error)
}

fn cookie_id(domain: &str, account: &str) -> Result<String, String> {
    if !valid_deposit_cookie_id(&format!("cookie:{domain}:account")) {
        return Err("use a lowercase site domain, such as example.com (no URL or path)".into());
    }
    let id = format!("cookie:{domain}:{account}");
    if !valid_deposit_cookie_id(&id) {
        return Err(
            "use an account label of 1-64 letters, digits or ._@+- within a valid cookie id".into(),
        );
    }
    validate_deposit_credential_id(&id).map_err(|error| error.to_string())?;
    Ok(id)
}

fn manual_id(id: &str) -> Result<String, String> {
    credentials_core::catalog::validate_mcp_remote_key_id(id)?;
    validate_deposit_credential_id(id).map_err(|error| error.to_string())?;
    Ok(id.to_string())
}

fn name(theme: &ColorfulTheme, kind: usize) -> Result<String, CliError> {
    match kind {
        0 => api_key_name(theme).map(ApiKeyName::into_id),
        1 => {
            let domain: String = Input::with_theme(theme)
                .with_prompt("Site domain")
                .validate_with(|value: &String| cookie_id(value, "account").map(|_| ()))
                .interact_text()
                .map_err(prompt_error)?;
            let account: String = Input::with_theme(theme)
                .with_prompt("Account label")
                .validate_with(|value: &String| cookie_id(&domain, value).map(|_| ()))
                .interact_text()
                .map_err(prompt_error)?;
            cookie_id(&domain, &account).map_err(CliError::Usage)
        }
        _ => Input::with_theme(theme)
            .with_prompt("Credential id (no required prefix)")
            .validate_with(|value: &String| manual_id(value).map(|_| ()))
            .interact_text()
            .map_err(prompt_error),
    }
}

/// Resolve only missing metadata. Explicit id and payload sources preserve the
/// noninteractive command, even when a script happens to inherit a terminal.
pub(super) fn prepare(global: &GlobalArgs, options: &mut ParsedOptions) -> Result<bool, CliError> {
    if !is_terminal()
        || (options.optional("--id").is_some() && options.optional("--payload-file").is_some())
    {
        return Ok(true);
    }
    let theme = ColorfulTheme::default();
    let id = match options.optional("--id") {
        Some(id) => id,
        None => {
            let kind = match options.optional("--kind").as_deref() {
                Some("api_key") => 0,
                Some("dsn") => 2,
                Some("opaque") => 3,
                Some(_) => return Err(CliError::Usage("--kind must be api_key|dsn|opaque".into())),
                None => {
                    eprintln!("For generated keys use ck auth mint-signing-key / mint-kem-key; for OAuth use ck auth login.");
                    Select::with_theme(&theme)
                        .with_prompt("Credential kind")
                        .items(KINDS)
                        .default(0)
                        .interact()
                        .map_err(prompt_error)?
                }
            };
            let id = name(&theme, kind)?;
            if kind == 0 {
                let parsed = super::parse_credential_id(&id);
                if api_key_login::API_KEY_PROVIDERS
                    .iter()
                    .any(|row| row.key == parsed.provider)
                {
                    eprintln!("ck auth login checks the key against the provider where a check is available.");
                    if !Confirm::with_theme(&theme)
                        .with_prompt("Continue storing it unchecked?")
                        .default(false)
                        .interact()
                        .map_err(prompt_error)?
                    {
                        println!("ck auth login --provider {}", parsed.provider);
                        return Ok(false);
                    }
                }
            }
            options.values.insert("--id".into(), id.clone());
            if options.optional("--kind").is_none() && kind != 1 {
                options.values.insert(
                    "--kind".into(),
                    ["api_key", "", "dsn", "opaque"][kind].into(),
                );
            }
            id
        }
    };

    if !super::has_gateway_flags(options)
        && options.optional("--category").is_none()
        && !options.has_flag("--replace")
        && options.optional("--expected-hash").is_none()
    {
        let inventory = parse_inventory(&request_admin_status(global)?)?;
        if inventory.iter().any(|row| row.2 == id) {
            if !confirm_replacement(&theme, &id)? {
                return Ok(false);
            }
            options.bools.insert("--replace".into());
        }
    }
    Ok(true)
}

pub(super) fn payload(is_cookie: bool, note: Option<&str>) -> Result<Vec<u8>, CliError> {
    // Callers reach here only for a hidden prompt at a terminal; never for a file or pipe.
    if let Some(note) = note.filter(|note| !note.is_empty()) {
        eprintln!("{note}");
    }
    loop {
        let value =
            super::browser_login::password(&ColorfulTheme::default(), "Value (hidden)", true)
                .map_err(prompt_error)?;
        let value = if is_cookie {
            value.as_str()
        } else {
            value.trim()
        };
        if !value.is_empty() {
            return Ok(value.as_bytes().to_vec());
        }
        eprintln!("Value must not be empty.");
    }
}

pub(super) enum ProviderPrompt {
    Proceed { media_picked: bool },
    Cancel,
}

/// Resolve an unknown API-key service before reading any secret bytes.
pub(super) fn provider(
    global: &GlobalArgs,
    id: &str,
    replacing: bool,
    has_explicit_categories: bool,
) -> Result<ProviderPrompt, CliError> {
    use credentials_core::store::{
        api_key_service, check_replacement_kind_read_only, registered_providers_read_only,
        RegisteredProvider, StoreOpError,
    };

    let unchanged = ProviderPrompt::Proceed {
        media_picked: false,
    };
    let Some(service) = api_key_service(id) else {
        return Ok(unchanged);
    };
    if service.contains("-gw-") {
        return Ok(unchanged);
    }
    if service == credentials_core::catalog::MCP_REMOTE_SERVICE
        || credentials_core::catalog::provider(id).is_some()
    {
        return Ok(unchanged);
    }
    let registered =
        registered_providers_read_only(&super::store_path(global)).map_err(CliError::Store)?;
    if RegisteredProvider::for_id(&registered, id).is_some() {
        return Ok(unchanged);
    }
    if has_explicit_categories || !is_terminal() {
        eprintln!("Unknown provider {service}; use ck auth provider set --service {service} to choose defaults for future keys.");
        return Ok(unchanged);
    }
    if replacing {
        // Don't ask to save settings for a replacement already known to be invalid.
        // If the read can't establish the kind, let the write transaction decide.
        if let Ok(key) = super::resolve_store_key(global) {
            let kind = credentials_core::record::CredentialKind::ApiKey;
            if let Err(error @ StoreOpError::KindMismatch { .. }) =
                check_replacement_kind_read_only(&super::store_path(global), &key, id, kind)
            {
                return Err(CliError::Store(error));
            }
        }
    }
    let theme = ColorfulTheme::default();
    eprintln!("Provider {service} is unknown. Choose the groups whose modules may read its keys.");
    eprintln!(
        "Choose none to keep it private: only a module you grant this key by name can read it."
    );
    eprintln!(
        "Without llm-provider, no Fonso runs models with it and Usage Limits can't show its balance."
    );
    // `llm-gateway` is not offered: gateway keys get it from `admin.gateway_create`,
    // and the registry refuses it as a default for ordinary keys.
    let groups: Vec<_> = credentials_core::catalog::CredentialCategory::ALL
        .iter()
        .filter(|category| **category != credentials_core::catalog::CredentialCategory::LlmGateway)
        .map(|category| category.as_str())
        .collect();
    let labels: Vec<_> = groups
        .iter()
        .map(|group| {
            let name = credentials_core::store::DECLARED_GRANT_CATEGORY_NAMES
                .iter()
                .find_map(|(category, name)| (*category == *group).then_some(*name))
                .unwrap_or(group);
            format!("{group}: {name}")
        })
        .collect();
    let selected = MultiSelect::with_theme(&theme)
        .with_prompt("Groups for this provider (space to select, enter to finish; none is fine)")
        .items(&labels)
        .interact()
        .map_err(prompt_error)?;
    if selected.is_empty() {
        eprintln!("No groups chosen. To let one module read this key, run ck auth grant --principal reserved:<module> --selector-kind exact --selector {id} --operation read");
    }
    let categories: Vec<_> = selected
        .into_iter()
        .map(|index| groups[index].to_string())
        .collect();
    let media_picked = categories.iter().any(|category| {
        category == credentials_core::catalog::CredentialCategory::MediaProvider.as_str()
    });
    eprintln!("Routing provider ids tell routing which models the key may serve. A wrong id sends work to a key that refuses it; empty is the safe answer.");
    let raw: String = Input::with_theme(&theme)
        .with_prompt("Which models may this key run? Leave empty if unsure.")
        .allow_empty(true)
        .validate_with(|value: &String| {
            let ids = routing_ids(value);
            super::check_cli_provider_ids(&ids, true).map_err(|error| error.to_string())
        })
        .interact_text()
        .map_err(prompt_error)?;
    let raw_hosts: String = Input::with_theme(&theme)
        .with_prompt("Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.")
        .allow_empty(true)
        .interact_text()
        .map_err(prompt_error)?;
    let hosts = if raw_hosts.trim().is_empty() {
        Vec::new()
    } else {
        vec![raw_hosts]
    };
    let (auth_header, auth_scheme) = if hosts.is_empty() {
        (None, None)
    } else {
        let header: String = Input::with_theme(&theme)
            .with_prompt("Which request header carries the key?")
            .interact_text()
            .map_err(prompt_error)?;
        let scheme = Select::with_theme(&theme)
            .with_prompt("Is the key sent as 'Bearer <key>' or by itself?")
            .items(["Bearer <key>", "The key by itself"])
            .default(0)
            .interact()
            .map_err(prompt_error)?;
        (
            Some(header),
            Some(if scheme == 0 { "bearer" } else { "raw" }.to_string()),
        )
    };
    let fusiform_id: String = Input::with_theme(&theme)
        .with_prompt("Which provider is this in Fusiform's list? Leave empty if unsure.")
        .allow_empty(true)
        .interact_text()
        .map_err(prompt_error)?;
    let op = super::provider_set_op(
        service.to_string(),
        categories,
        routing_ids(&raw),
        credentials_core::store::RegisteredProviderSettings {
            hosts,
            auth_header,
            auth_scheme,
            fusiform_provider_id: if fusiform_id.trim().is_empty() {
                None
            } else {
                Some(fusiform_id.trim().to_string())
            },
        },
    )?;
    if !Confirm::with_theme(&theme)
        .with_prompt("Save these provider settings and continue?")
        .default(false)
        .interact()
        .map_err(prompt_error)?
    {
        return Ok(ProviderPrompt::Cancel);
    }
    super::commit_admin(global, op)?;
    Ok(ProviderPrompt::Proceed { media_picked })
}

fn routing_ids(raw: &str) -> Vec<String> {
    if raw.trim().is_empty() {
        Vec::new()
    } else {
        raw.split(',').map(|id| id.trim().to_string()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_names_follow_the_existing_login_id_shape() {
        assert_eq!(api_key_id("daytona").unwrap(), "apikey:daytona");
        assert_eq!(api_key_id("probe:one").unwrap(), "apikey:probe:one");
        for service in ["CUSTOM", "custom.vendor", "éclair"] {
            assert_eq!(api_key_id(service).unwrap(), format!("apikey:{service}"));
        }
        for bad in [
            "",
            ":work",
            "probe:",
            "probe:one:two",
            "probe one",
            "probe|one",
            "probe\nline",
            "probe\u{1b}control",
        ] {
            assert!(api_key_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cookie_names_use_the_vault_domain_and_account_validator() {
        assert_eq!(
            cookie_id("example.com", "work+one").unwrap(),
            "cookie:example.com:work+one"
        );
        for domain in [
            "",
            "localhost",
            "Example.com",
            "https://example.com",
            "-a.com",
            "a..com",
        ] {
            assert!(cookie_id(domain, "work").is_err(), "{domain}");
        }
        for account in ["", "work:one", "work one", "work/one", "work|one"] {
            assert!(cookie_id("example.com", account).is_err(), "{account}");
        }
        assert!(cookie_id("example.com", &"a".repeat(64)).is_ok());
        assert!(cookie_id("example.com", &"a".repeat(65)).is_err());
    }

    #[test]
    fn dsn_and_opaque_ids_keep_the_existing_deposit_grammar() {
        for id in ["database", "dsn:database", "opaque:deploy"] {
            assert_eq!(manual_id(id).unwrap(), id);
        }
        for id in ["category:llm", "database|other"] {
            assert!(manual_id(id).is_err(), "{id}");
        }
    }
}
