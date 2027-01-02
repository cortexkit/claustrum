//! Credential deposit, import, identity, category, and lifecycle commands.

use super::media_choice::{MediaChoice, Question};
use super::put_prompt::ProviderPrompt;
use super::{
    check_deposit_provider_flags, commit_admin, commit_import_replacement,
    created_id_is_already_reachable, decode_hash, default_refresh_adapter, deposit_provider_ids,
    finish_provider_deposit, github_apps, has_flag, hex_lower, import_picker, login_cli,
    no_covering_grant_note, optional, parse_credential_id, print_missing_provider_note,
    print_unknown_charge_basis_note, provider_id_flags, provider_id_values, put_prompt, required,
    shared_copy_cli, store_op, AccountSwitch, AdminAuditOp, AdminOpBody, AuthMethod, CliError,
    CredentialKind, GlobalArgs, ParsedOptions, RecordIdentity, SetCategoryMode, SetProvidersMode,
    StoreMode, VaultRecord, ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2, ADMIN_OP_SCHEMA_V3,
};
use credentials_core::catalog::{field_key_provider_for_credential, FieldKeyProvider};
use credentials_core::gateway::{
    gateway_provider_vendor, normalize_gateway_base_url, normalize_gateway_header_name,
    sort_gateway_headers, GatewayHeader, GatewaySettings,
};
use credentials_core::secret::Secret;
use ring::rand::{SecureRandom, SystemRandom};

const MIN_GENERATE_HEX_BYTES: usize = 16;
const MAX_GENERATE_HEX_BYTES: usize = 256;

// Largest put payload the CLI reads from a file or stdin. 512 KiB leaves room
// for the admin envelope under the 1 MiB `MAX_OP_BODY_LEN` cap online.
const MAX_PUT_PAYLOAD: usize = 524_288;

pub(super) fn has_gateway_flags(options: &ParsedOptions) -> bool {
    [
        "--gateway-base-url",
        "--gateway-auth-header",
        "--gateway-auth-scheme",
        "--gateway-header",
    ]
    .iter()
    .any(|flag| options.optional(flag).is_some())
}

fn put_option_values<'a>(args: &'a [String], name: &'static str) -> impl Iterator<Item = &'a str> {
    let mut args = args.iter().map(String::as_str);
    std::iter::from_fn(move || {
        // The parser preserves each flag-value pair. In particular, a filename
        // spelled like a flag must still be skipped as the value of --payload-file.
        while let Some(flag) = args.next() {
            if matches!(flag, "--replace" | "--this-computer-only") {
                continue;
            }
            let value = args.next()?;
            if flag == name {
                return Some(value);
            }
        }
        None
    })
}

fn put_gateway_settings(
    args: &[String],
    options: &ParsedOptions,
) -> Result<Option<GatewaySettings>, CliError> {
    use credentials_core::gateway::GatewayAuth;

    if !has_gateway_flags(options) {
        return Ok(None);
    }
    if options.has_flag("--replace") || options.optional("--expected-hash").is_some() {
        return Err(CliError::Usage(
            "gateway flags cannot be used with --replace or --expected-hash".into(),
        ));
    }
    let base_url = options.required("--gateway-base-url")?;
    let auth_header = options.required("--gateway-auth-header")?;
    let auth_scheme = options.required("--gateway-auth-scheme")?;
    let base_url = normalize_gateway_base_url(&base_url);
    let mut headers = put_option_values(args, "--gateway-header")
        .map(parse_gateway_header)
        .collect::<Result<Vec<_>, _>>()?;
    sort_gateway_headers(&mut headers);
    Ok(Some(GatewaySettings {
        base_url,
        auth: GatewayAuth {
            header: normalize_gateway_header_name(&auth_header),
            scheme: auth_scheme,
        },
        headers,
    }))
}

pub(super) fn parse_gateway_header(value: &str) -> Result<GatewayHeader, CliError> {
    let (name, value) = value
        .split_once('=')
        .ok_or_else(|| CliError::Usage("--gateway-header needs name=value".into()))?;
    Ok(GatewayHeader::normalized(name, value))
}

fn put_generate_hex(options: &ParsedOptions) -> Result<Option<usize>, CliError> {
    let Some(size) = options.optional("--generate-hex") else {
        return Ok(None);
    };
    for flag in ["--payload-file", "--replace", "--expected-hash"] {
        if options.optional(flag).is_some() || options.has_flag(flag) {
            return Err(CliError::Usage(format!(
                "--generate-hex cannot be used with {flag}"
            )));
        }
    }
    if has_gateway_flags(options) {
        return Err(CliError::Usage(
            "--generate-hex cannot be used with gateway flags".into(),
        ));
    }
    let id = options.optional("--id").ok_or_else(|| {
        CliError::Usage("--generate-hex requires --id and does not prompt for input".into())
    })?;
    if matches!(parse_credential_id(&id).method, Some(AuthMethod::Cookie))
        || id.starts_with("github_app:")
        || !matches!(
            options.optional("--kind").as_deref(),
            None | Some("api_key" | "opaque")
        )
    {
        return Err(CliError::Usage(
            "--generate-hex is only for api_key or opaque records, not cookie ids or github_app deposits"
                .into(),
        ));
    }
    let size = size
        .parse::<usize>()
        .ok()
        .filter(|n| (MIN_GENERATE_HEX_BYTES..=MAX_GENERATE_HEX_BYTES).contains(n))
        .ok_or_else(|| {
            CliError::Usage(format!(
                "--generate-hex requires an integer from {MIN_GENERATE_HEX_BYTES} to {MAX_GENERATE_HEX_BYTES} (bytes)"
            ))
        })?;
    Ok(Some(size))
}

fn put_categories(args: &[String], options: &ParsedOptions) -> Result<Vec<String>, CliError> {
    if options.optional("--category").is_none() {
        return Ok(Vec::new());
    }
    for flag in ["--replace", "--expected-hash"] {
        if options.optional(flag).is_some() || options.has_flag(flag) {
            return Err(CliError::Usage(format!(
                "--category cannot be used with {flag}; use ck auth set-category to change categories"
            )));
        }
    }
    if has_gateway_flags(options) {
        return Err(CliError::Usage(
            "--category cannot be used with gateway flags".into(),
        ));
    }
    put_option_values(args, "--category")
        .map(|name| {
            if credentials_core::catalog::valid_category_name(name) {
                Ok(name.to_owned())
            } else {
                Err(CliError::Usage(format!("invalid --category name '{name}'")))
            }
        })
        .collect()
}

fn generate_hex_payload(n: usize) -> Result<Vec<u8>, CliError> {
    let mut random = Secret::new(vec![0; n]).into_inner();
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| CliError::Io("OS randomness unavailable".into()))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut payload = Secret::new(vec![0; n * 2]).into_inner();
    for (&byte, pair) in random.iter().zip(payload.as_chunks_mut::<2>().0) {
        pair[0] = HEX[(byte >> 4) as usize];
        pair[1] = HEX[(byte & 0xf) as usize];
    }
    // The caller moves this allocation directly into the record's secret payload.
    Ok(std::mem::take(&mut *payload))
}

fn read_capped_payload_bytes(path: &str) -> Result<Vec<u8>, CliError> {
    use std::io::Read;

    // Keep the in-flight bytes in the scrubbing secret buffer and never echo them.
    // A literal "-" reads stdin so a relay credential never needs a temp file.
    let mut buf = Secret::new(Vec::with_capacity(MAX_PUT_PAYLOAD + 1)).into_inner();
    if path == "-" {
        std::io::stdin()
            .take(MAX_PUT_PAYLOAD as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("reading stdin: {e}")))?;
    } else {
        std::fs::File::open(path)
            .map_err(|e| CliError::Io(format!("reading {path}: {e}")))?
            .take(MAX_PUT_PAYLOAD as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("reading {path}: {e}")))?;
    }
    if buf.len() > MAX_PUT_PAYLOAD {
        return Err(CliError::Io(
            "payload exceeds the 512 KiB put cap (524288 bytes)".into(),
        ));
    }
    Ok(std::mem::take(&mut *buf))
}

fn read_put_payload(
    options: &ParsedOptions,
    id: &str,
    is_cookie: bool,
) -> Result<Vec<u8>, CliError> {
    // Keep secret bytes out of argv: read a file or stdin, or use the hidden prompt.
    // Ordinary key files lose surrounding whitespace, but a cookie header is sent
    // verbatim upstream, so its bytes cannot be trimmed or normalized.
    match options.optional("--payload-file") {
        Some(path) if is_cookie => read_capped_payload_bytes(&path),
        Some(path) => Ok(read_key_file(&path)?.into_bytes()),
        None if put_prompt::is_terminal() => {
            let note = if !is_cookie
                && options.optional("--kind").is_none_or(|kind| kind == "api_key")
            {
                credentials_core::catalog::api_key_provider_for_credential(id)
                    .and_then(|row| row.note())
            } else {
                None
            };
            put_prompt::payload(is_cookie, note)
        }
        None => Err(CliError::Usage(
            "--payload-file <path> is required without a terminal for the hidden interactive prompt".to_string(),
        )),
    }
}

/// A key with named fields, such as a chat bot's tokens, in the form that its module reads.
/// A file holds a JSON object of the fields, or the plain token if there is only one.
fn read_field_key(options: &ParsedOptions, row: &FieldKeyProvider) -> Result<Vec<u8>, CliError> {
    if options
        .optional("--kind")
        .is_some_and(|kind| kind != "api_key")
        || options.optional("--generate-hex").is_some()
    {
        return Err(CliError::Usage(format!(
            "a {} key is an api_key with the service's own tokens; omit --kind and --generate-hex",
            row.display_name
        )));
    }
    let mut fields = serde_json::Map::new();
    if let Some(path) = options.optional("--payload-file") {
        let text = Secret::new(read_key_file(&path)?);
        match (serde_json::from_str(text.expose()), row.fields) {
            (Ok(serde_json::Value::Object(object)), _) => fields = object,
            (_, [only]) => {
                fields.insert(only.name.into(), text.expose().as_str().into());
            }
            _ => return Err(field_key_form(row)),
        }
    } else if put_prompt::is_terminal() {
        for field in row.fields {
            let value =
                super::browser_login::password(&dialoguer::theme::SimpleTheme, field.label, false)
                    .map_err(|error| CliError::Io(format!("reading the key: {error}")))?;
            fields.insert(field.name.into(), value.into());
        }
    } else {
        return Err(CliError::Usage(
            "--payload-file <path> is required without a terminal for the hidden interactive prompt".into(),
        ));
    }
    credentials_core::store::prepare_field_key_fields(row, fields).map_err(|refusal| {
        let wrong = refusal["error"]["field"].as_str();
        match row.fields.iter().find(|field| Some(field.name) == wrong) {
            Some(field) => CliError::Usage(format!(
                "{}: this isn't a token of that kind. Nothing was saved. Copy it again from the service.",
                field.label
            )),
            None => field_key_form(row),
        }
    })
}

fn field_key_form(row: &FieldKeyProvider) -> CliError {
    let form: serde_json::Map<_, _> = row
        .fields
        .iter()
        .map(|field| (field.name.to_owned(), "…".into()))
        .collect();
    CliError::Usage(format!(
        "a {} key needs a JSON object with exactly these fields: {}",
        row.display_name,
        serde_json::Value::Object(form)
    ))
}

/// The post-create note when Model Catalog proved it has no models for this
/// vendor's gateway plane yet. Only an exact `gateway_model_coverage: "none"`
/// member in the daemon's create result qualifies: an older daemon omits the
/// member, and unknown answers never carry it, so both stay silent. The vendor's
/// display name comes from the model-vendor catalog row its provider id resolves to.
fn gateway_no_models_note(
    vendor: Option<credentials_core::ModelVendor>,
    reply: &serde_json::Value,
) -> Option<String> {
    use credentials_core::gateway::{GATEWAY_MODEL_COVERAGE_FIELD, GATEWAY_MODEL_COVERAGE_NONE};
    if reply
        .get(GATEWAY_MODEL_COVERAGE_FIELD)
        .and_then(serde_json::Value::as_str)
        != Some(GATEWAY_MODEL_COVERAGE_NONE)
    {
        return None;
    }
    let vendor = vendor?;
    Some(format!(
        "Note: no model uses {} gateway keys yet, so this key has no effect until the model list supports them.",
        vendor.display_name()
    ))
}

/// What a `put` asks the vault to do with its record.
struct PutIntent {
    write: PutWrite,
    /// Keep the key on this computer, out of sync. For a replacement this also deletes it
    /// from the other computers.
    this_computer_only: bool,
}

enum PutWrite {
    /// Give the new key its default groups.
    Create,
    /// As `Create`, with the person's answer on whether voice and media may use the key.
    CreateWithMedia(bool),
    /// Give the new key these groups instead of its defaults.
    CreateWithCategories(Vec<String>),
    CreateGateway {
        settings: GatewaySettings,
        provider_ids: Vec<String>,
    },
    /// Replace only if the saved value still has this hash.
    ReplaceKnown {
        expected_hash_hex: String,
    },
    ReplaceAny,
}

impl PutIntent {
    /// The request for this write. Its name and version tell an older vault that it cannot
    /// do what was asked, so each write uses the lowest version that carries it.
    fn into_op(self, id: String, record: VaultRecord) -> AdminOpBody {
        let record = Box::new(record);
        let marked = self.this_computer_only;
        let this_computer_only = marked.then_some(true);
        match self.write {
            PutWrite::Create => AdminOpBody::Store {
                v: if marked {
                    ADMIN_OP_SCHEMA_V2
                } else {
                    ADMIN_OP_SCHEMA_V1
                },
                id,
                record,
                audit_op: AdminAuditOp::Put,
                mode: StoreMode::Create,
                this_computer_only,
                items: None,
            },
            PutWrite::CreateWithMedia(media) => AdminOpBody::StoreWithMediaChoice {
                v: if marked {
                    ADMIN_OP_SCHEMA_V3
                } else {
                    ADMIN_OP_SCHEMA_V2
                },
                id,
                record,
                audit_op: AdminAuditOp::Put,
                mode: StoreMode::Create,
                media,
                this_computer_only,
                items: None,
            },
            PutWrite::CreateWithCategories(categories) => AdminOpBody::StoreWithCategories {
                v: if marked {
                    ADMIN_OP_SCHEMA_V2
                } else {
                    ADMIN_OP_SCHEMA_V1
                },
                id,
                record,
                categories,
                this_computer_only,
            },
            PutWrite::CreateGateway {
                settings,
                provider_ids,
            } => AdminOpBody::GatewayCreate {
                v: if marked {
                    ADMIN_OP_SCHEMA_V3
                } else {
                    ADMIN_OP_SCHEMA_V2
                },
                id,
                record,
                audit_op: AdminAuditOp::Put,
                base_url: settings.base_url,
                auth_header: settings.auth.header,
                auth_scheme: settings.auth.scheme,
                headers: settings.headers,
                provider_ids,
                this_computer_only,
            },
            PutWrite::ReplaceKnown { expected_hash_hex } => AdminOpBody::Store {
                v: if marked {
                    ADMIN_OP_SCHEMA_V3
                } else {
                    ADMIN_OP_SCHEMA_V1
                },
                id,
                record,
                audit_op: AdminAuditOp::Overwrite,
                mode: StoreMode::ReplaceCas { expected_hash_hex },
                this_computer_only,
                items: None,
            },
            // The request of an unmarked replacement has no member for the mark.
            // `admin.store` v3 replaces the same way and keeps the saved account, too.
            PutWrite::ReplaceAny if marked => AdminOpBody::Store {
                v: ADMIN_OP_SCHEMA_V3,
                id,
                record,
                audit_op: AdminAuditOp::Overwrite,
                mode: StoreMode::ReplaceUnconditional,
                this_computer_only,
                items: None,
            },
            PutWrite::ReplaceAny => store_op(
                &id,
                *record,
                AdminAuditOp::Overwrite,
                StoreMode::ReplaceUnconditional,
            ),
        }
    }
}

pub(super) fn cmd_put(
    global: &GlobalArgs,
    args: &[String],
    mut options: ParsedOptions,
) -> Result<(), CliError> {
    let generate_hex = put_generate_hex(&options)?;
    let categories = put_categories(args, &options)?;
    if let Some(id) = options.optional("--id") {
        credentials_core::catalog::validate_mcp_remote_key_id(&id)
            .map_err(|message| CliError::Usage(message.into()))?;
        credentials_core::store::check_github_app_companion_id(&id).map_err(CliError::Store)?;
    }
    let gateway = put_gateway_settings(args, &options)?;
    let explicit_ids = if gateway.is_some() {
        provider_id_values(args)?
    } else {
        let ids = provider_id_flags(args)?;
        check_deposit_provider_flags(options.optional("--id").as_deref(), &ids)?;
        ids
    };
    // Generated secrets are create-only: skip the prompt that offers to replace an existing id.
    if generate_hex.is_none() && !put_prompt::prepare(global, &mut options)? {
        return Ok(());
    }
    let id = options.required("--id")?;
    credentials_core::store::check_github_app_companion_id(&id).map_err(CliError::Store)?;
    shared_copy_cli::refuse(global, &id)?;
    let parsed = parse_credential_id(&id);
    let is_cookie = matches!(parsed.method, Some(AuthMethod::Cookie));
    if !categories.is_empty() && (is_cookie || id.starts_with("github_app:")) {
        return Err(CliError::Usage(
            "--category cannot be used with cookie ids or github_app deposits".into(),
        ));
    }
    if let Some(settings) = &gateway {
        credentials_core::gateway::validate_gateway_settings(&id, settings, &explicit_ids)
            .map_err(CliError::Store)?;
    } else {
        check_deposit_provider_flags(Some(&id), &explicit_ids)?;
    }
    let replace = options.has_flag("--replace");
    let this_computer_only = options.has_flag("--this-computer-only");
    let cas = options.optional("--expected-hash");
    let provider_mode = if !replace && cas.is_none() && !explicit_ids.is_empty() {
        SetProvidersMode::Set
    } else {
        SetProvidersMode::Add
    };
    let media_picked = if generate_hex.is_none()
        && options
            .optional("--kind")
            .is_none_or(|kind| kind == "api_key")
    {
        match put_prompt::provider(global, &id, replace ^ cas.is_some(), !categories.is_empty())? {
            ProviderPrompt::Proceed { media_picked } => media_picked,
            ProviderPrompt::Cancel => return Ok(()),
        }
    } else {
        false
    };
    // The prompt can register provider defaults. Resolve them after it returns
    // so the CLI can add them to a vault that saves only the key on creation.
    let ids = if gateway.is_some() {
        explicit_ids
    } else {
        deposit_provider_ids(global, &id, explicit_ids)?
    };
    if matches!(parsed.method, Some(AuthMethod::Signing)) {
        return Err(CliError::Usage(
            "signing keys must be generated with mint-signing-key, not put".to_string(),
        ));
    }
    let media = if gateway.is_none() && categories.is_empty() && !replace && cas.is_none() {
        MediaChoice::for_create(global, &id, Question::Key, media_picked)?
    } else {
        MediaChoice::default()
    };
    let payload = if let Some(row) = field_key_provider_for_credential(&id) {
        read_field_key(&options, row)?
    } else if generate_hex.is_none() {
        read_put_payload(&options, &id, is_cookie)?
    } else {
        Vec::new()
    };
    // A GitHub App deposit is the one `put` that must NOT produce a static record.
    //
    // The App private key is a DURABLE credential that mints short-lived installation
    // tokens -- structurally the refresh-token/access-token relationship, so it belongs
    // in the OAuth shape where the engine's single-flight, expiry and version-CAS
    // machinery already lives. Stored static instead, `credential.get` serves the PEM
    // verbatim; a consumer then puts newline-laden key material into an HTTP header and
    // fails before the wire.
    //
    // `--client-id` is what selects the shape, because the adapter cannot mint without
    // it: it is the App JWT's `iss`. Requiring it here means a github_app record cannot
    // be created in a state that can never serve.
    let client_id = options.optional("--client-id");
    let is_github_app = id.starts_with("github_app:");
    match (&client_id, is_github_app) {
        (Some(_), false) => {
            return Err(CliError::Usage(
                "--client-id applies only to a github_app:<slug> id".to_string(),
            ))
        }
        (None, true) => {
            return Err(CliError::Usage(
                "a github_app deposit needs --client-id <app client id> (the App JWT issuer); \
                 without it the record can never mint a token"
                    .to_string(),
            ))
        }
        _ => {}
    }

    let kind = if is_cookie {
        if options.optional("--kind").is_some() {
            return Err(CliError::Usage(
                "cookie:<domain> determines the cookie kind; do not pass --kind".to_string(),
            ));
        }
        CredentialKind::Cookie
    } else {
        match options.optional("--kind").as_deref() {
            None | Some("api_key") => CredentialKind::ApiKey,
            Some("dsn") => CredentialKind::Dsn,
            Some("opaque") => CredentialKind::Opaque,
            Some(other) => {
                return Err(CliError::Usage(format!(
                "--kind must be api_key|dsn|opaque (oauth records come via import), got '{other}'"
            )))
            }
        }
    };
    let expires_at_ms = if is_cookie {
        if options.optional("--expires-ms").is_some() {
            return Err(CliError::Usage(
                "cookie credentials do not carry an expiry; omit --expires-ms".to_string(),
            ));
        }
        None
    } else {
        options
            .optional("--expires-ms")
            .map(|s| s.parse::<i64>())
            .transpose()
            .map_err(|e| CliError::Usage(format!("--expires-ms not an integer: {e}")))?
    };

    let record = match client_id {
        Some(client_id) => {
            // Empty access_token on purpose: `is_stale` short-circuits an empty access
            // token to stale, so the FIRST get mints rather than serving nothing. The
            // empty payload is legal here for the same reason it is legal for a
            // refresh-only OAuth import -- the non-empty-payload invariant guards
            // records that have no way to fill themselves, and this one refreshes.
            //
            // token_url stays empty because this adapter pins GitHub's endpoints as
            // constants rather than reading them off the record.
            let oauth = credentials_core::oauth::OAuthCredential {
                access_token: String::new().into(),
                refresh_token: String::from_utf8(payload)
                    .map_err(|_| {
                        CliError::Usage("the App private key must be UTF-8 PEM text".to_string())
                    })?
                    .into(),
                expires_at_ms: None,
                token_url: String::new(),
                client_id: Some(client_id),
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: Vec::new(),
            };
            github_apps::check_deposit(&id, &oauth)?;
            VaultRecord::new_oauth("operator", "github_app", oauth, Vec::new())
        }
        None if kind == CredentialKind::Cookie => VaultRecord::new_cookie("operator", payload),
        None => VaultRecord::new_static(
            kind,
            "operator",
            match generate_hex {
                Some(n) => generate_hex_payload(n)?,
                None => payload,
            },
            expires_at_ms,
        ),
    };
    let commit_put = |write: PutWrite| {
        let intent = PutIntent {
            write,
            this_computer_only,
        };
        commit_admin(global, intent.into_op(id.clone(), record))
    };
    if let Some(settings) = gateway {
        let vendor = ids
            .first()
            .and_then(|provider_id| gateway_provider_vendor(provider_id));
        let reply = commit_put(PutWrite::CreateGateway {
            settings,
            provider_ids: ids,
        })?;
        println!("created {id}");
        // Advice on stderr, verdict on stdout: a script reading stdout still gets
        // only `created <id>` while an operator sees the note right after it.
        if let Some(note) = gateway_no_models_note(vendor, &reply) {
            eprintln!("{note}");
        }
        print_unknown_charge_basis_note(global, &id);
        return Ok(());
    }
    // CREATE-ONLY by default. An overwrite is either an explicit --expected-hash CAS
    // (concurrency-safe: fails if the record changed under you) or --replace
    // (unconditional: bumps record_version, keeps existing handles). --replace is the
    // routine rotation path for a static key — the operator pastes the new key from
    // the provider console and the record_version bump invalidates every consumer's
    // cache. The two are mutually exclusive: a CAS is a targeted overwrite, --replace
    // is a deliberate blind one.
    let finish_providers = || finish_provider_deposit(global, &id, provider_mode, &ids);
    match (cas, replace) {
        (Some(_), true) => {
            return Err(CliError::Usage(
                "pass only one of --expected-hash (CAS) or --replace (unconditional)".to_string(),
            ));
        }
        (Some(hex), false) => {
            let expected = decode_hash(&hex)?;
            commit_put(PutWrite::ReplaceKnown {
                expected_hash_hex: hex_lower(&expected),
            })?;
            finish_providers()?;
            println!("overwrote {id} (CAS ok)");
        }
        (None, true) => {
            commit_put(PutWrite::ReplaceAny)?;
            finish_providers()?;
            println!("replaced {id} (unconditional)");
        }
        (None, false) => {
            let result = commit_put(match media.answer() {
                _ if !categories.is_empty() => PutWrite::CreateWithCategories(categories),
                Some(media) => PutWrite::CreateWithMedia(media),
                None => PutWrite::Create,
            })?;
            finish_providers()?;
            media.print_hint(&id, &result);
            println!("created {id}");
            // SAID ONLY ON THE CREATE ARM, and only when nothing already reaches the id.
            //
            // A deposit is not a delivery. The vault now holds the material and no
            // consumer can ask for it until a grant covers it: modules and enrolled
            // consumers read under a grant, and only the operator can decide who that
            // should be.
            //
            // So the operator is the only party who can close it, and this is the one
            // moment they are standing in the flow.
            //
            // WHY A LINE HERE RATHER THAN A GAUGE IN `list` OR HEALTH: measured on the
            // live vault, 4 of 4 credentials with no handle and no covering grant are
            // DELIBERATELY unreachable -- a signing root whose handle exists only inside
            // a ceremony window, and three deploy-time sources of record consumed by
            // `wrangler secret put` and never over the route plane. A standing alarm
            // would be wrong every time it fired, and the first thing anyone would do is
            // stop reading it. A statement at the moment of the act is honest for those
            // too: depositing the manifest root DOES leave it unreachable until a
            // ceremony mints one.
            //
            // Create-only by construction: `StoreMode::Create` fails if the id exists,
            // so there cannot be a surviving handle from a previous deposit. On the
            // replace arms handles are deliberately kept, and printing this there would
            // be false.
            // ADVICE ON STDERR, VERDICT ON STDOUT -- this file's existing convention,
            // most closely the mint advisory ("(minted handle for …)"), which puts the
            // datum on stdout and the note beside it on stderr.
            //
            // This was on stdout, so the LAST line of a successful put was advice and a
            // caller had to tail past it to find `created <id>`. An operator reads both
            // either way; a script capturing stdout now gets the verdict alone.
            if !created_id_is_already_reachable(global, &id) {
                eprintln!("{}", no_covering_grant_note(&id));
            }
        }
    }
    if ids.is_empty() {
        print_missing_provider_note(global, &id);
    }
    if kind == CredentialKind::ApiKey {
        print_unknown_charge_basis_note(global, &id);
    }
    Ok(())
}

pub(super) fn cmd_this_computer_only(
    global: &GlobalArgs,
    options: ParsedOptions,
) -> Result<(), CliError> {
    let credential_id = options.required("--id")?;
    let this_computer_only = !options.has_flag("--off");
    let result = commit_admin(
        global,
        AdminOpBody::SetThisComputerOnly {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: credential_id.clone(),
            this_computer_only,
            incarnation: None,
            items: None,
        },
    )?;
    if result["this_computer_only"].as_bool() != Some(this_computer_only) {
        return Err(CliError::LocalFailure(
            "this-computer-only returned an invalid result".into(),
        ));
    }
    println!("{credential_id}: this_computer_only={this_computer_only}");
    Ok(())
}

#[derive(Default)]
pub(super) struct IdentityFlags {
    clear: bool,
    account_id: Option<String>,
    email: Option<String>,
    org_name: Option<String>,
}

fn identity_flags(
    args: &[String],
    clear_flag: &str,
    require_account_id: bool,
) -> Result<IdentityFlags, CliError> {
    let flags = IdentityFlags {
        clear: has_flag(args, clear_flag),
        account_id: optional(args, "--account-id"),
        email: optional(args, "--email"),
        org_name: optional(args, "--org-name"),
    };
    let has_identity_fields =
        flags.account_id.is_some() || flags.email.is_some() || flags.org_name.is_some();
    if flags.clear && has_identity_fields {
        return Err(CliError::Usage(format!(
            "{clear_flag} is mutually exclusive with --account-id, --email, and --org-name"
        )));
    }
    if flags.clear {
        return Ok(flags);
    }
    let Some(account_id) = flags.account_id.as_deref() else {
        if has_identity_fields || require_account_id {
            return Err(CliError::Usage(
                "--account-id is required when setting identity metadata".to_string(),
            ));
        }
        return Ok(flags);
    };
    if account_id.trim().is_empty() {
        return Err(CliError::Usage(
            "--account-id must not be empty".to_string(),
        ));
    }
    if account_id.chars().any(char::is_control) {
        return Err(CliError::Usage(
            "--account-id must not contain control characters".to_string(),
        ));
    }
    if account_id.len() > 256 {
        return Err(CliError::Usage(
            "--account-id must be at most 256 bytes".to_string(),
        ));
    }
    Ok(flags)
}

/// Refuse a login of one provider under an id that names another one. Everything that knows
/// only the id would take it for the other provider's, and a new sign-in to that id would
/// then replace it. An adapter or an id that the catalog doesn't know stays allowed.
fn refuse_id_of_another_provider(id: &str, adapter: &str) -> Result<(), CliError> {
    use credentials_core::health::{provider_named_by, provider_of_adapter};

    let known = credentials_core::LOGIN_PROVIDERS
        .iter()
        .any(|provider| provider.adapter_name == adapter);
    let Some(named) = provider_named_by(id).filter(|named| known && named.adapter_name != adapter)
    else {
        return Ok(());
    };
    let name = |provider: &credentials_core::LoginProvider| {
        provider.connector_display_name.unwrap_or(provider.key)
    };
    let (whose, fitting) = match provider_of_adapter(adapter) {
        Some(provider) => (
            format!("a {} login", name(provider)),
            format!("--id {0} or --id {0}:<label>", provider.default_id),
        ),
        None => (
            "a login of another provider".to_owned(),
            "an id of its own provider".to_owned(),
        ),
    };
    Err(CliError::Usage(format!(
        "the id '{id}' is for {}, but --adapter {adapter} makes this {whose}. Nothing was \
         imported. Use {fitting}.",
        name(named)
    )))
}

/// Convert one isolated harness entry into the vault record used by both import forms.
/// Identity is deliberately returned as metadata so attachment remains a separate step.
pub(super) fn build_import_record(
    source: &str,
    entry_payload: &[u8],
    id: &str,
    provider_selection: Option<&str>,
    adapter_override: Option<String>,
) -> Result<(VaultRecord, Option<String>), CliError> {
    let parsed = parse_credential_id(id);
    if matches!(parsed.method, Some(AuthMethod::Signing)) {
        return Err(CliError::Usage(
            "signing keys must be generated with mint-signing-key, not imported".to_string(),
        ));
    }
    if matches!(parsed.method, Some(AuthMethod::ApiKey)) {
        let provider = provider_selection.unwrap_or(&parsed.provider);
        let key = credentials_core::oauth::import_api_key(source, entry_payload, provider)
            .map_err(|error| CliError::Usage(format!("api-key import: {error}")))?;
        return Ok((
            VaultRecord::new_static(CredentialKind::ApiKey, source, key, None),
            None,
        ));
    }

    let mut imported_email = None;
    let oauth = if source == "antigravity" {
        credentials_core::oauth::import_antigravity_account(entry_payload, provider_selection).map(
            |imported| {
                imported_email = imported.email;
                imported.oauth
            },
        )
    } else {
        match provider_selection {
            Some(provider) => credentials_core::oauth::OAuthCredential::import_provider(
                source,
                entry_payload,
                provider,
            ),
            None => credentials_core::oauth::OAuthCredential::import(source, entry_payload),
        }
    }
    .map_err(|error| CliError::Usage(format!("import parse: {error}")))?;
    let adapter = adapter_override
        .or_else(|| default_refresh_adapter(parsed.method, &parsed.provider))
        .ok_or_else(|| {
            CliError::Usage(format!(
                "no refresh adapter for id '{id}'; pass --adapter <name>"
            ))
        })?;
    refuse_id_of_another_provider(id, &adapter)?;
    let payload =
        credentials_core::secret::SecretBytes::new(oauth.access_token.expose().as_bytes().to_vec());
    Ok((
        VaultRecord::new_oauth(source, adapter, oauth, payload),
        imported_email,
    ))
}

/// Apply the import identity policy after record construction. Keeping this separate
/// ensures the picker and flag form attach antigravity identity in the same order.
pub(super) fn attach_import_identity(
    record: VaultRecord,
    requested_identity: IdentityFlags,
    imported_email: Option<String>,
) -> VaultRecord {
    if requested_identity.clear {
        return record;
    }
    match requested_identity.account_id {
        Some(account_id) => record.with_identity(RecordIdentity {
            account_id: Some(account_id),
            email: requested_identity.email.or(imported_email),
            org_name: requested_identity.org_name,
            ..Default::default()
        }),
        None => match imported_email {
            // THE EMAIL BECOMES THE ACCOUNT ID BECAUSE AN EMAIL-ONLY IDENTITY IS DROPPED.
            // `RecordIdentity::normalized` discards an identity with no account_id, so a
            // harness that gives us an address and no subject would otherwise import with
            // no identity at all, and several such accounts would render as
            // indistinguishable unlabelled rows.
            //
            // The consequence is real and belongs here rather than in a commit message: a
            // consumer's account column then holds an email for this provider and a UUID
            // for every other. That is admissible because `account_id` is contractually
            // the PROVIDER's identifier with the provider's own shape, and for Google an
            // address is a truer account identity than anything else we hold -- but a
            // consumer validating UUID shape breaks on a real value, not a missing one.
            // docs/wire-contract-v1.md states the opacity rule for exactly this reason.
            Some(email) => record.with_identity(RecordIdentity {
                account_id: Some(email.clone()),
                email: Some(email),
                org_name: None,
                ..Default::default()
            }),
            None => record,
        },
    }
}

/// What to say after a Claude login was imported. Only a sign-in of the vault's own can last a
/// year, and nothing else tells the person when the imported one ends.
pub(super) fn imported_claude_note(id: &str, record: &VaultRecord) -> Option<String> {
    if !record.is_claude_login() || record.is_long_lived() {
        return None;
    }
    let command = credentials_core::health::sign_in_command(id, "anthropic", None, true)
        .unwrap_or_else(|| "ck auth login --provider anthropic".into());
    Some(format!(
        "Claude ends this sign-in after about four weeks. For one that lasts a year, sign in \
         again: {command}"
    ))
}

pub(super) fn cmd_import(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    if args.is_empty() {
        return import_picker::run(global);
    }

    let source = required(args, "--source")?;
    let id = required(args, "--id")?;
    let json_path = required(args, "--json")?;
    shared_copy_cli::refuse(global, &id)?;
    let requested_identity = identity_flags(args, "--clear-identity", false)?;
    let clear_identity = requested_identity.clear;
    let raw =
        std::fs::read(&json_path).map_err(|e| CliError::Io(format!("reading {json_path}: {e}")))?;
    let provider_selection = optional(args, "--provider");
    let (record, imported_email) = build_import_record(
        &source,
        &raw,
        &id,
        provider_selection.as_deref(),
        optional(args, "--adapter"),
    )?;
    let record = attach_import_identity(record, requested_identity, imported_email);
    let claude_note = imported_claude_note(&id, &record);

    // `--replace` overwrites an existing credential in any state (re-seal at version+1,
    // reset to active, keep the handle), for fixing a credential imported from the wrong
    // source. Only a login of another account needs a yes first. Without `--replace`,
    // import is CREATE-ONLY (an existing id is an error), so a fresh credential can never
    // be silently clobbered.
    if has_flag(args, "--replace") {
        commit_import_replacement(
            global,
            AdminOpBody::StoreWithIdentityPolicy {
                items: None,
                v: ADMIN_OP_SCHEMA_V1,
                id: id.clone(),
                record: Box::new(record),
                audit_op: AdminAuditOp::Import,
                clear_identity,
                keep_granted_scopes: None,
                replace_account: None,
            },
            AccountSwitch::for_import(args),
        )?;
        println!("replaced {id}");
    } else {
        // Scripts use this form, so it informs and doesn't ask.
        let warning = credentials_core::catalog::sign_in_warning_for_id(&id);
        if let Some(warning) = warning.filter(|_| credentials_core::catalog::PLAN_RULES_SHOWN) {
            eprintln!("{}", login_cli::sign_in_warning_text(warning));
        }
        let media = MediaChoice::for_create(global, &id, Question::Import, false)?;
        let result = commit_admin(global, media.create_op(&id, record, AdminAuditOp::Import))?;
        media.print_hint(&id, &result);
        println!("imported {id}");
        // The provider comes from the catalog row that the ID matches. Without one the
        // sign-in is saved, but nothing that picks a model by provider ever finds it.
        if credentials_core::catalog::provider(&id).is_none() {
            eprintln!(
                "The vault doesn't know the ID {id}, so no provider is saved with it. To use it \
                 for models, name one: ck auth set-providers --id {id} --set <provider>"
            );
        }
    }
    if let Some(note) = claude_note {
        eprintln!("{note}");
    }
    Ok(())
}

pub(super) fn cmd_set_identity(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = args
        .first()
        .filter(|arg| !arg.starts_with("--"))
        .cloned()
        .ok_or_else(|| {
            CliError::Usage("set-identity requires a positional <credential-id>".to_string())
        })?;
    let requested = identity_flags(args, "--clear", true)?;
    let identity = if requested.clear {
        RecordIdentity::default()
    } else {
        RecordIdentity {
            account_id: requested.account_id,
            email: requested.email,
            org_name: requested.org_name,
            ..Default::default()
        }
    };
    commit_admin(
        global,
        AdminOpBody::SetIdentity {
            v: ADMIN_OP_SCHEMA_V1,
            id: id.clone(),
            identity,
        },
    )?;
    println!("updated identity for {id}");
    Ok(())
}

pub(super) fn cmd_set_category(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let credential_id = args
        .first()
        .filter(|value| !value.starts_with("--"))
        .ok_or_else(|| {
            CliError::Usage("set-category requires a positional <credential-id>".into())
        })?
        .clone();
    let modes = [
        ("--set", SetCategoryMode::Set),
        ("--add", SetCategoryMode::Add),
        ("--remove", SetCategoryMode::Remove),
    ];
    let mode_count = args
        .iter()
        .filter(|value| modes.iter().any(|(flag, _)| value == flag))
        .count();
    let selected: Vec<_> = modes
        .iter()
        .filter_map(|(flag, mode)| optional(args, flag).map(|value| (*mode, value)))
        .collect();
    if mode_count != 1 || selected.len() != 1 {
        return Err(CliError::Usage(
            "set-category requires exactly one of --set, --add, or --remove".into(),
        ));
    }
    let (mode, raw) = &selected[0];
    let categories = if raw.is_empty() {
        Vec::new()
    } else {
        raw.split(',').map(str::to_string).collect()
    };
    commit_admin(
        global,
        AdminOpBody::SetCategory {
            items: None,
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: credential_id.clone(),
            mode: *mode,
            categories,
        },
    )?;
    println!("updated categories for {credential_id}");
    Ok(())
}

pub(super) fn cmd_reclassify(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    if !has_flag(args, "--from-registry") {
        return Err(CliError::Usage(
            "reclassify requires --from-registry".into(),
        ));
    }
    let result = commit_admin(
        global,
        AdminOpBody::Reclassify {
            v: ADMIN_OP_SCHEMA_V2,
            force: has_flag(args, "--force"),
        },
    )?;
    let changed = result
        .get("credentials_reclassified")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    println!("reclassified {changed} credential(s)");
    Ok(())
}

pub(super) fn cmd_invalidate(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = required(args, "--id")?;
    // The compound invalidate is atomic: needs_reauth + clear intent + revoke all
    // handles in one fenced transaction (so a live relay can't split the halves).
    let result = commit_admin(
        global,
        AdminOpBody::Invalidate {
            v: ADMIN_OP_SCHEMA_V1,
            id: id.clone(),
        },
    )?;
    let revoked = result["handles_revoked"].as_u64().unwrap_or(0);
    // READ `state_changed`, WHICH THE ADMIN OP SENDS FOR EXACTLY THIS. Without it the
    // line claimed "invalidated <id>" for an id that does not exist, is already
    // needs_reauth, or is retired -- and `handles_revoked` cannot stand in, because a
    // credential with no handles reports zero whether it was live or already dead.
    //
    // Same false-assurance shape as revoke-handle: the operator is told a credential was
    // stopped when nothing was. `logout` already reports this correctly; this is the
    // sibling that did not.
    //
    // Absent (older daemon) falls back to the previous wording rather than claiming
    // nothing changed -- absent and false mean different things.
    match result.get("state_changed") {
        Some(serde_json::Value::Bool(false)) => println!(
            "{id} was already needs_reauth, retired, absent, or corrupt: nothing changed\n  \
             revoked {revoked} handle(s) regardless — revocation is idempotent."
        ),
        _ => println!("invalidated {id}; revoked {revoked} handle(s)"),
    }
    Ok(())
}

/// `reactivate` = clear `needs_reauth` or `retired` back to active WITHOUT replacing
/// the secret.
///
/// The repair is for a wrong lifecycle verdict, not for a credential whose stored
/// material is damaged. It exists because that state was otherwise unrecoverable for
/// material the vault holds
/// the only copy of: a GitHub App key is shredded after deposit by custody rule, so
/// `put --replace` has no PEM to read and no login flow can re-mint one, and a mistaken
/// consumer report could force an operator back to a browser to repair bytes that were
/// never damaged.
///
/// Refuses from `corrupt` by design -- that is a claim about our own bytes, which this
/// vault verified itself, and clearing it would return known-broken material to service.
/// A token key is the exception: the store opens its fields again before it decides.
pub(super) fn cmd_reactivate(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = required(args, "--id")?;
    let result = commit_admin(
        global,
        AdminOpBody::Reactivate {
            v: ADMIN_OP_SCHEMA_V1,
            id: id.clone(),
        },
    )?;
    if result["state_changed"].as_bool().unwrap_or(false) {
        println!("reactivated {id}: serving verdict cleared, material untouched");
        println!("  the next use verifies it; if the credential really is dead it returns to");
        println!("  needs_reauth on its own, so a wrong call costs one failed request.");
    } else {
        // A no-op has two causes and the operator needs to know WHICH, because one is
        // benign and the other means they reached for the wrong verb.
        println!("reactivated nothing: {id} was already active, unknown, or corrupt.");
        println!("  Corrupt is refused here because the stored bytes themselves don't open,");
        println!("  and only storing the credential again fixes that.");
    }
    Ok(())
}

/// `remove` = PERMANENTLY delete a credential row (+ its intent and handle rows) in
/// one audited fenced transaction. The audit chain keeps the full history — removal
/// deletes serving state, never forensics. The permanent sibling of `logout`: use it
/// to retire an account or clean up a mistakenly created id. Takes `--id` only (no
/// `--provider` shorthand: a permanent delete should name its exact target).
pub(super) fn cmd_remove(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let id = required(args, "--id")?;
    let result = commit_admin(
        global,
        AdminOpBody::Remove {
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: id.clone(),
        },
    )?;
    if result["lost_login"] == true {
        println!(
            "{id} went with a computer that is no longer paired; it isn't listed here any more"
        );
        return Ok(());
    }
    // Absent on a daemon older than the field: print the old line rather than
    // claiming a count we did not get.
    let handles = result["handles_deleted"].as_u64();
    match handles {
        Some(n) => println!(
            "removed {id}: row, refresh intent, and {n} handle(s) deleted (audit history kept)"
        ),
        None => {
            println!("removed {id}: row, refresh intent, and handles deleted (audit history kept)")
        }
    }
    // NAME THE CONSEQUENCE THE VAULT CANNOT ACT ON. Handles are bearer
    // capabilities: nothing records who holds one, so removal cannot notify the
    // holder and their next fetch gets a bare `not_found`. The operator is the only
    // party who knows which consumers were given one, and this is the last moment
    // that knowledge is actionable. Observed live: a removed credential left a
    // stale entry in a consumer's handle file, and that one dangling entry blinded
    // its three healthy sibling accounts until the consumer noticed independently.
    if handles.is_some_and(|n| n > 0) {
        println!("  those handle(s) no longer resolve for whoever holds them.");
        println!("  the vault cannot tell them: a handle records no holder. if you gave");
        println!("  one to a consumer, drop it from that consumer's config now.");
    }
    Ok(())
}

pub(super) fn read_key_file(path: &str) -> Result<String, CliError> {
    let bytes = read_capped_payload_bytes(path)?;
    let label = if path == "-" {
        "stdin".into()
    } else {
        path.to_owned()
    };
    let raw = String::from_utf8(bytes)
        .map_err(|error| CliError::Io(format!("reading {label}: {error}")))?;
    Ok(raw.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::{build_import_record, gateway_no_models_note};
    use credentials_core::ModelVendor;
    use serde_json::json;

    #[test]
    fn an_import_is_refused_when_its_id_names_another_provider_than_its_adapter() {
        let entry = br#"{"refresh":"synthetic-refresh","access":"synthetic-access","expires":1924992000000}"#;
        let import = |id: &str, adapter: Option<&str>| {
            build_import_record("opencode", entry, id, None, adapter.map(str::to_owned))
                .map(|(record, _)| record.refresh_adapter.unwrap())
                .map_err(|error| error.to_string())
        };
        assert_eq!(
            import("oauth:digitalocean:work", Some("devin")).unwrap_err(),
            "the id 'oauth:digitalocean:work' is for DigitalOcean, but --adapter devin makes \
             this a Devin login. Nothing was imported. Use --id oauth:devin or --id \
             oauth:devin:<label>."
        );
        // The older form of an id names its provider too.
        assert!(import("devin:work", Some("anthropic"))
            .unwrap_err()
            .contains("--id oauth:anthropic:<label>"));
        assert!(import("oauth:devin", Some("hosted-mcp"))
            .unwrap_err()
            .ends_with("Use an id of its own provider."));
        for (id, adapter, stored) in [
            ("oauth:devin:work", Some("devin"), "devin"),
            ("oauth:anthropic", None, "anthropic"),
            ("a name of my own", Some("devin"), "devin"),
            ("oauth:devin", Some("no-such-adapter"), "no-such-adapter"),
        ] {
            assert_eq!(import(id, adapter).as_deref(), Ok(stored), "{id}");
        }
    }

    #[test]
    fn gateway_no_models_note_uses_catalog_display_name_and_requires_none() {
        let none = json!({"stored": true, "gateway_model_coverage": "none"});
        assert_eq!(
            gateway_no_models_note(Some(ModelVendor::OpenAI), &none).as_deref(),
            Some("Note: no model uses OpenAI gateway keys yet, so this key has no effect until the model list supports them.")
        );
        assert_eq!(
            gateway_no_models_note(Some(ModelVendor::Moonshot), &none).as_deref(),
            Some("Note: no model uses Moonshot AI gateway keys yet, so this key has no effect until the model list supports them.")
        );
        assert_eq!(
            gateway_no_models_note(Some(ModelVendor::XAI), &none).as_deref(),
            Some("Note: no model uses xAI gateway keys yet, so this key has no effect until the model list supports them.")
        );
        // Resolved through the provider id a gateway command actually carries.
        let moonshot_vendor =
            credentials_core::gateway::gateway_provider_vendor("moonshotai-gw-acme");
        assert_eq!(moonshot_vendor, Some(ModelVendor::Moonshot));

        for reply in [
            json!({"stored": true}), // older daemon: member absent
            json!({"stored": true, "gateway_model_coverage": "models"}),
            json!({"stored": true, "gateway_model_coverage": "unknown"}),
            json!({"stored": true, "gateway_model_coverage": null}),
            json!({"stored": true, "gateway_model_coverage": true}),
        ] {
            assert!(
                gateway_no_models_note(Some(ModelVendor::OpenAI), &reply).is_none(),
                "{reply}"
            );
        }
        // Never claim a vendor we cannot name from the provider id.
        assert!(gateway_no_models_note(None, &none).is_none());
    }
}
