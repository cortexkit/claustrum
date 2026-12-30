//! Operator controls for the independently opt-in phone channel and for agent secrets.
//!
//! The write verbs build one admin op. Plain writes use the admin MAC keyed by the
//! master key when the daemon is up, and the single-writer lease when it is not.
//! Revoking a grant shown in a remote report needs the running vault. The inventory
//! reads take no lease; shared permissions come from the running vault's Secrets page.
//!
//! MATERIAL HANDLING IS THE RULE THAT SHAPES THIS FILE. `put` reads the secret from a
//! mode-0600 file or from a prompt, never from a flag: an argv value is visible to every
//! process on the machine and lands in shell history, and this command's whole purpose is
//! to place a credential the operator does not want to leak. A refusal names the path and
//! the rule that failed, never a byte of what was read.
use super::report::reportln;
use crate::{
    commit_admin, optional, required, resolve_store_key, status_cli, store_path, CliError,
    GlobalArgs,
};
use base64::Engine;
use claustrum_outbound::admin_refusal::AdminRefusal;
use credentials_core::admin_ops::{
    AdminOpBody, SecretHomeTarget, SecretPutBody, SecretRevokeGrantRequest, ADMIN_OP_SCHEMA_V1,
    ADMIN_OP_SCHEMA_V2, ADMIN_OP_SCHEMA_V3,
};
use credentials_core::agent_secret::{
    self, SecretPut, SecretRule, UnusableKeyReason, ValidationError,
};

#[path = "secret_copies_cli.rs"]
mod copies;
#[path = "secret_edit_cli.rs"]
mod edit;
#[path = "secret_permissions.rs"]
mod permissions;
#[path = "secret_program_cli.rs"]
pub(crate) mod program;

const BEARER: &str = "authorization_bearer";
const NO_TABLES: &str = "no Fonso secret tables yet";
const NO_SECRETS: &str = "no Fonso secrets stored";
const NO_SECRET_GRANTS: &str = "no Fonso secret grants";

pub fn cmd_secret(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let Some((verb, rest)) = args.split_first() else {
        return Err(CliError::Usage(help_text().to_string()));
    };
    match verb.as_str() {
        "phone-gate" => phone_gate(global, rest),
        "multi-host" => multi_host(global, rest),
        "basic-auth" => basic_auth(global, rest),
        "local-programs" => local_programs(global, rest),
        "desktop-confirm" => super::desktop_confirm_cli::setting(global, rest),
        "put" => put(global, rest),
        "edit" => edit::run(global, rest),
        "program" => program::run(global, rest),
        "list" => list(global, rest),
        "copies-check" | "copies" => copies::run(global, verb, rest),
        "grants" => grants(global, rest),
        "delete" => delete(global, rest),
        "revoke" => revoke(global, rest),
        "home" => home(global, rest),
        "switch" => super::secret_switch_cli::cmd_switch(global, rest),
        "this-computer-only" => this_computer_only(global, rest),
        other => Err(CliError::Usage(format!(
            "unknown secret verb '{other}'\n\n{}",
            help_text()
        ))),
    }
}

/// The flags `secret put` takes, and nothing else. One table serves the guard, the
/// dispatcher's awareness of a flag's value, and the CLI's page-versus-parser check.
fn put_flags() -> &'static [&'static str] {
    &[
        "--kind",
        "--name",
        "--host",
        "--rule",
        "--path-prefix",
        "--location",
        "--origin",
        "--material-file",
        "--program",
        "--use",
        "--target",
    ]
}

/// The flags `secret revoke` takes: the grant ID or the full shown reference.
const REVOKE_FLAGS: &[&str] = &["--grant-id"];

/// The flags `secret delete` takes: the name, as an alternative to the positional operand,
/// and the computer of a sudo password that belongs to another one.
const DELETE_FLAGS: &[&str] = &["--name", "--computer"];

/// The flags `secret this-computer-only` takes: the name only.
const THIS_COMPUTER_ONLY_FLAGS: &[&str] = &["--name"];

/// Valueless flags, per verb. Kept apart from the value tables so a value flag can
/// never swallow one of these as its value.
pub(crate) fn bool_flags(verb: &str) -> &'static [&'static str] {
    match verb {
        "put" => &["--programs-only", "--this-computer-only"],
        "edit" => &["--new-value"],
        "copies-check" | "copies" => &["--json"],
        "this-computer-only" => &["--off"],
        _ => &[],
    }
}

pub(crate) fn flag_spec(verb: &str) -> Option<(&'static [&'static str], bool)> {
    Some(match verb {
        "phone-gate" | "multi-host" | "basic-auth" | "local-programs" | "desktop-confirm" => {
            (&[], true)
        }
        "delete" => (DELETE_FLAGS, true),
        "this-computer-only" => (THIS_COMPUTER_ONLY_FLAGS, false),
        "put" => (put_flags(), true),
        "edit" => (edit::VALUE_FLAGS, true),
        "revoke" => (REVOKE_FLAGS, false),
        "list" | "grants" => (&[], false),
        "copies-check" => (&["--fingerprint"], false),
        "copies" => (&["--check"], false),
        _ => return None,
    })
}

/// Refuse an unknown or misplaced flag on one `ck auth secret <verb>` invocation.
///
/// The dispatcher's shared argument check sees only the verb name `secret`, and a flag's
/// value may be any word, so it cannot judge a secret invocation. This does, against the
/// table for the verb actually named, and it names the flags that verb takes — a typo such
/// as `secret put --locaton header:X` would otherwise store the key under the bearer
/// default with nothing on screen to say why.
pub fn guard_args(args: &[String]) -> Result<(), CliError> {
    let Some((verb, rest)) = args.split_first() else {
        return Ok(());
    };
    if verb == "switch" {
        return super::secret_switch_cli::guard_args(rest);
    }
    if verb == "program" {
        return program::guard_args(rest);
    }
    let Some((value_flags, positional)) = flag_spec(verb) else {
        // `home` and unknown verbs are checked at dispatch.
        return Ok(());
    };
    // A positional operand, when the verb takes one, is the first token unless that token is
    // a flag: `put --name ops-key ...` names the secret with the flag instead.
    let mut i = usize::from(positional && rest.first().is_some_and(|arg| !arg.starts_with("--")));
    while let Some(arg) = args_or(rest, i) {
        if verb == "edit" {
            let annotation = edit::copied_annotation_words(&rest[i..]);
            if annotation != 0 {
                i += annotation;
                continue;
            }
        }
        if bool_flags(verb).contains(&arg.as_str()) {
            i += 1;
            continue;
        }
        if value_flags.contains(&arg.as_str()) {
            match args_or(rest, i + 1) {
                Some(value) if !value.starts_with("--") => {
                    i += 2;
                    continue;
                }
                _ => {
                    return Err(CliError::Usage(format!(
                        "{arg} needs a value for 'secret {verb}'\n\n{}",
                        help_text()
                    )));
                }
            }
        }
        // A token in a flag position is named only when it looks like a flag, which the
        // operator typed on purpose. Anything else may be a secret that reached the command
        // line by mistake, and repeating it would put it in the terminal, the scrollback
        // and any captured transcript: the same leak as reading it from argv.
        let description = if verb != "edit" && arg.starts_with("--") {
            format!("unexpected argument '{arg}'")
        } else {
            format!("unexpected argument at position {}", i + 1)
        };
        return Err(CliError::Usage(format!(
            "{description} for 'secret {verb}'; it takes {}\n\n{}",
            if value_flags.is_empty() {
                "no flags".to_string()
            } else {
                format!("only {}", value_flags.join(", "))
            },
            help_text()
        )));
    }
    let _ = rest;
    Ok(())
}

fn args_or(args: &[String], index: usize) -> Option<&String> {
    args.get(index)
}

/// The page `ck auth help secret` prints. Every listed verb and flag is one this module
/// accepts, because a printed shape the parser refuses is worse than no listing.
pub fn help_text() -> &'static str {
    "ck auth secret <verb> [flags]\n\
     \n\
      \x20 --kind <kind>                api-key, site-login or local-program\n\
      \x20 --name <name>                put, edit or delete can take the name first\n\
      \x20 --host <host[:port]>         api key: the approved host or IP address\n\
      \x20 --rule <host[:port][/path]>  api key: repeat for each approved rule\n\
      \x20 --path-prefix <path>         api key: prefix without a trailing /\n\
      \x20 --location <where>           api key: where to put it; the default\n\
      \x20                             is authorization_bearer\n\
      \x20 --origin <https://host>      site login: repeat for each origin\n\
      \x20 --material-file <path>       read the material from a 0600 file\n\
      \x20 --new-value                  edit: prompt for a replacement value\n\
      \x20 --program <sudo>             local program that receives the value\n\
      \x20 --use <use>                  optional; must match --program\n\
      \x20 --target <user>              repeat for each approved local user\n\
      \x20 --computer <id or name>      delete: a sudo password of this other computer\n\
      \x20 --grant-id <id-or-reference> revoke one grant\n\
      \x20 --programs-only             api key: no website or --location\n\
       \x20 --fingerprint <hex>          copies-check: the paired computer\n\
       \x20 --check <id>                 copies: the check ID from copies-check\n\
       \x20 --json                       copies-check and copies: JSON output\n\
      \x20 --this-computer-only         put: keep the new secret on this computer\n\
      \x20 --off                        this-computer-only: let the secret sync\n\
      \x20                             again\n\
      \n\
      VERBS\n\
      put creates a secret. edit changes websites or replaces a value.\n\
       See ck auth help secret edit for the website flags.\n\
      list shows secrets, scopes and permissions. grants shows\n\
      who has each permission. delete removes a secret with its grants and pending\n\
      requests. revoke ends one grant. home set <member-id>|self names the\n\
      vault that holds Fonso secrets, home unset clears it, and home show prints it.\n\
      program list|add|confirm|remove manages where an API key can be used.\n\
      switch dry-run|status|start moves this vault's secret permissions to\n\
      device-signed fleet records; see ck auth help secret switch.\n\
      this-computer-only keeps a secret on this computer only, or lets it sync\n\
      again.\n\
       copies-check takes evidence before removing a computer. copies lists the\n\
       saved names to check after the account confirms the removal.\n\
      \n\
      SWITCHES\n\
      These five are on unless you turn them off. One you turn off stays off.\n\
      \x20 phone-gate on|off|status       approve requests and save secrets from your\n\
      \x20                                paired phone, or approve in the Alfonso app\n\
      \x20                                on a paired computer; this also needs\n\
      \x20                                ck auth federation mapping, on by default\n\
      \x20 desktop-confirm on|off|status  approve requests in the Alfonso app on this\n\
      \x20                                computer, after you verify it's you\n\
      \x20 multi-host on|off|status       create secrets for several hosts or sites,\n\
      \x20                                or with a wildcard\n\
      \x20 local-programs on|off|status   use secrets in programs on this computer,\n\
      \x20                                such as sudo\n\
      \x20 basic-auth on|off|status       create secrets for HTTP Basic sign-in, at\n\
      \x20                                the location authorization_basic:<user>\n\
      \n\
      NOTES\n\
      A website service key must have at least 16 characters.\n\
      A programs-only API key must be one line of UTF-8, 1 to 1,024 bytes.\n\
      put --this-computer-only creates a secret that never syncs. On a synced\n\
      secret, this-computer-only --name <name> keeps the value here and deletes\n\
      it from your other computers; --off lets it sync again. Marking a synced\n\
      secret and clearing the mark both need confirmation at Careful and Locked.\n\
      A sudo password syncs like other secrets, but only the computer it was saved\n\
      on can use it. list shows the ones of your other computers and where they\n\
      work. delete --name <name> --computer <id> removes one everywhere. Set\n\
      this-computer-only on the computer that the password belongs to.\n\
      The material is never read from a flag. Without --material-file, a site login\n\
      is prompted for username, password and an optional otpauth URI, and an api key\n\
      for its key bytes; nothing is echoed. The file holds the same plaintext a\n\
      phone deposit carries: the key bytes, or username, password and otpauth on\n\
      separate lines. A file that is not mode 0600 is refused, naming the path and\n\
      the rule.\n\
      Scope flags and names are checked before reading material or contacting the\n\
      daemon. Write a path prefix without a trailing /, for example /v1/items.\n\
      Use --rule or --host/--path-prefix, never both. One exact rule or one origin\n\
      keeps the legacy scope; wildcards or multiple entries need multi-host on.\n\
      A host may have a port, as in nas.home.example:8443, or be an IP address, as\n\
      in 192.0.2.10 or [2001:db8::1]:8443. Leave out port 443. The service must\n\
      have a certificate this computer trusts.\n\
      \n\
      Secrets are addressed by name only (1-64 bytes of A-Z a-z 0-9 . _ -) and\n\
      never by a credential id. Names are create-only: a second put of a name is\n\
      refused, and reusing a name means deleting it first. Writes use the admin MAC\n\
      online or the offline lease. For shared permissions, list and grants need\n\
      the running vault. With it stopped, list still shows the saved keys.\n\
      Remote reports have an unknown signer. To start removal, pass the full\n\
      shown: reference to revoke --grant-id. This needs the running vault.\n\
      phone-gate status, multi-host status and home show read without a lease.\n\
      home set <member-id> needs the running vault to check the pairing. It fails\n\
      while this vault still holds secrets, grants or pending requests."
}

fn phone_gate(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let Some(action) = args.first() else {
        return Err(CliError::Usage(
            "secret phone-gate takes on, off or status".into(),
        ));
    };
    if action == "status" {
        let db = store_path(global);
        if !db.exists() {
            reportln!("member mapping off\nphone setting off")?;
            return Ok(());
        }
        let [member, phone] = credentials_core::store::secret_phone_gate_status_read_only(&db)
            .map_err(|_| CliError::Usage("cannot read phone gate settings".into()))?;
        reportln!("member mapping {member}\nphone setting {phone}")?;
        return Ok(());
    }
    let enabled = match action.as_str() {
        "on" => true,
        "off" => false,
        _ => {
            return Err(CliError::Usage(
                "secret phone-gate takes on, off or status".into(),
            ))
        }
    };
    commit_admin(
        global,
        AdminOpBody::SecretPhoneGateSet {
            v: ADMIN_OP_SCHEMA_V2,
            enabled,
        },
    )?;
    println!("phone setting {}", if enabled { "on" } else { "off" });
    Ok(())
}

fn multi_host(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let [action] = args else {
        return Err(CliError::Usage(
            "secret multi-host takes on, off or status".into(),
        ));
    };
    if action == "status" {
        let status =
            credentials_core::store::secret_multi_host_status_read_only(&store_path(global))
                .map_err(|_| CliError::Usage("cannot read multi-host setting".into()))?;
        reportln!("multi-host setting {status}")?;
        return Ok(());
    }
    let enabled = match action.as_str() {
        "on" => true,
        "off" => false,
        _ => {
            return Err(CliError::Usage(
                "secret multi-host takes on, off or status".into(),
            ))
        }
    };
    commit_admin(
        global,
        AdminOpBody::SecretMultiHostSet {
            v: ADMIN_OP_SCHEMA_V2,
            enabled,
        },
    )?;
    println!("multi-host setting {}", if enabled { "on" } else { "off" });
    Ok(())
}

fn basic_auth(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let [action] = args else {
        return Err(CliError::Usage(
            "secret basic-auth takes on, off or status".into(),
        ));
    };
    if action == "status" {
        let status =
            credentials_core::store::secret_basic_auth_status_read_only(&store_path(global))
                .map_err(|_| CliError::Usage("cannot read basic-auth setting".into()))?;
        reportln!("basic-auth setting {status}")?;
        return Ok(());
    }
    let enabled = match action.as_str() {
        "on" => true,
        "off" => false,
        _ => {
            return Err(CliError::Usage(
                "secret basic-auth takes on, off or status".into(),
            ))
        }
    };
    commit_admin(
        global,
        AdminOpBody::SecretBasicAuthSet {
            v: ADMIN_OP_SCHEMA_V2,
            enabled,
        },
    )?;
    println!("basic-auth setting {}", if enabled { "on" } else { "off" });
    Ok(())
}

fn local_programs(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let [action] = args else {
        return Err(CliError::Usage(
            "secret local-programs takes on, off or status".into(),
        ));
    };
    if action == "status" {
        let status =
            credentials_core::store::secret_local_programs_status_read_only(&store_path(global))
                .map_err(|_| CliError::Usage("cannot read local-programs setting".into()))?;
        reportln!("local-programs setting {status}")?;
        return Ok(());
    }
    let enabled = match action.as_str() {
        "on" => true,
        "off" => false,
        _ => {
            return Err(CliError::Usage(
                "secret local-programs takes on, off or status".into(),
            ))
        }
    };
    commit_admin(
        global,
        AdminOpBody::SecretLocalProgramsSet {
            v: ADMIN_OP_SCHEMA_V2,
            enabled,
        },
    )?;
    println!(
        "local-programs setting {}",
        if enabled { "on" } else { "off" }
    );
    Ok(())
}

/// What the operator supplied, already split into the kind's plaintext fields.
enum Material {
    ApiKey(Vec<u8>),
    SiteLogin {
        username: String,
        password: String,
        otpauth: Option<String>,
    },
}

fn put(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let kind = required(args, "--kind")?;
    let programs_only = args.iter().any(|arg| arg == "--programs-only");
    let this_computer_only = args
        .iter()
        .any(|arg| arg == "--this-computer-only")
        .then_some(true);
    let name = secret_name(args)?;
    agent_secret::validate_name(&name).map_err(|error| {
        put_field_error(
            "--name",
            error,
            "must start with an ASCII letter or digit and contain only ASCII letters, digits, '.', '_' or '-'",
            &format!("must be at most {} bytes", agent_secret::MAX_SECRET_NAME_BYTES),
        )
    })?;
    if programs_only {
        if kind != "api-key" {
            return Err(CliError::Usage(
                "--programs-only is only for an api key".into(),
            ));
        }
        if args.iter().any(|arg| {
            matches!(
                arg.as_str(),
                "--host" | "--rule" | "--path-prefix" | "--origin" | "--location"
            )
        }) {
            return Err(CliError::Usage(
                "--programs-only cannot be combined with --host, --rule, --path-prefix, --origin or --location".into(),
            ));
        }
    }
    let optional_plain = |flag: &str| -> Result<Option<String>, CliError> {
        match optional(args, flag) {
            None => Ok(None),
            Some(value) if value.starts_with("--") => Err(CliError::Usage(format!(
                "{flag} needs a value\n\n{}",
                help_text()
            ))),
            Some(value) => Ok(Some(value)),
        }
    };
    let mut host = optional_plain("--host")?;
    let mut path_prefix = optional_plain("--path-prefix")?;
    let rule_values = repeated(args, "--rule");
    let origin_values = repeated(args, "--origin");
    let mut origin = None;
    let mut rules = None;
    let mut origins = None;
    let program = optional_plain("--program")?;
    let mut local_use = optional_plain("--use")?;
    let target_values = repeated(args, "--target");
    let mut targets = None;
    let location = optional_plain("--location")?.unwrap_or_else(|| BEARER.to_owned());

    // Refuse a scope the kind cannot carry before reading anything at all, so a bad
    // invocation never touches the material or the terminal.
    if kind != "local-program"
        && (program.is_some() || local_use.is_some() || !target_values.is_empty())
    {
        return Err(CliError::Usage(
            "--program, --use and --target are only for local-program".into(),
        ));
    }
    match kind.as_str() {
        "local-program" => {
            if host.is_some()
                || path_prefix.is_some()
                || !rule_values.is_empty()
                || !origin_values.is_empty()
                || optional(args, "--location").is_some()
            {
                return Err(CliError::Usage(
                    "a local program takes --program, --use and --target, not HTTPS scope flags"
                        .into(),
                ));
            }
            let program = program
                .as_deref()
                .ok_or_else(|| CliError::Usage("a local program requires --program".into()))?;
            let program: agent_secret::LocalProgram =
                serde_json::from_value(serde_json::json!(program))
                    .map_err(|_| CliError::Usage("--program must be sudo".into()))?;
            let expected = match program {
                agent_secret::LocalProgram::Sudo => {
                    agent_secret::LocalProgramUse::SudoPassword.as_str()
                }
            };
            let use_name = local_use.get_or_insert_with(|| expected.to_owned());
            let entries: Vec<_> = target_values
                .iter()
                .map(|value| match program {
                    agent_secret::LocalProgram::Sudo => serde_json::json!({"user": value}),
                })
                .collect();
            let fields =
                serde_json::json!({"program": program, "use": use_name, "targets": entries});
            agent_secret::SecretScope::from_input("local_program", &fields, None).map_err(|e| {
                put_field_error(
                    "--target",
                    e,
                    "requires a matching program/use and distinct, valid targets",
                    "exceeds the target-count or target-byte limit",
                )
            })?;
            targets = Some(serde_json::json!(entries));
        }
        "api-key" if programs_only => {}
        "api-key" => {
            if !origin_values.is_empty() {
                return Err(CliError::Usage(
                    "--origin is only for a site login, not an api key".into(),
                ));
            }
            if !rule_values.is_empty() {
                if host.is_some() || path_prefix.is_some() {
                    return Err(CliError::Usage(
                        "--rule cannot be combined with --host or --path-prefix".into(),
                    ));
                }
                let entries: Vec<SecretRule> = rule_values
                    .iter()
                    .map(|value| parse_rule_arg("--rule", value))
                    .collect::<Result<_, CliError>>()?;
                let fields = rule_input(entries);
                agent_secret::SecretScope::from_input("agent_api_key", &fields, Some(BEARER))
                    .map_err(|error| put_field_error(
                        "--rule", error,
                        &format!("requires lowercase DNS hosts or IP addresses with an optional port and path prefix, no duplicate rules, and wildcards only as '*.' over a non-public suffix; prefixes must not end with '/'; {REFUSED_ADDRESSES}"),
                        "exceeds the rule-count, host-byte or prefix-byte limit",
                    ))?;
                if let Some(entries) = fields.get("rules") {
                    rules = Some(entries.clone());
                } else {
                    host = fields["host"].as_str().map(str::to_owned);
                    path_prefix = fields
                        .get("path_prefix")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                }
                validate_api_key_location(&location)?;
            } else {
                let address = host.as_deref().ok_or_else(|| {
                    CliError::Usage("an api key requires --host or --rule".into())
                })?;
                let (name, port) = split_address("--host", address)?;
                let name = name.to_owned();
                validate_api_key_scope(&name, path_prefix.as_deref(), &location)?;
                if let Some(port) = port {
                    let mut rule = serde_json::json!({"host": name, "port": port});
                    if let Some(prefix) = path_prefix.take() {
                        rule["path_prefix"] = prefix.into();
                    }
                    rules = Some(serde_json::json!([rule]));
                    host = None;
                } else {
                    host = Some(name);
                }
            }
        }
        "site-login" => {
            if !rule_values.is_empty() {
                return Err(CliError::Usage(
                    "--rule is only for an api key, not a site login".into(),
                ));
            }
            if host.is_some() || path_prefix.is_some() || optional(args, "--location").is_some() {
                return Err(CliError::Usage(
                    "a site login takes only --origin, never --host, --path-prefix or --location"
                        .into(),
                ));
            }
            let Some(first) = origin_values.first() else {
                return Err(CliError::Usage("a site login requires --origin".into()));
            };
            let validation = if origin_values.len() == 1 {
                origin = Some((*first).to_owned());
                agent_secret::canonical_origin(first).map(|_| ())
            } else {
                let values = serde_json::json!(origin_values);
                let result = agent_secret::SecretScope::from_input(
                    "site_login",
                    &serde_json::json!({"origins": values}),
                    None,
                )
                .map(|_| ());
                origins = Some(values);
                result
            };
            validation.map_err(|error| {
                put_field_error(
                    "--origin",
                    error,
                    "must be https:// followed by a plain lowercase DNS host name, optionally with :443; no user information, path, query, fragment or other port; repeated origins must be distinct",
                    &format!("host must be at most {} bytes and the origin count must not exceed the scope limit", agent_secret::MAX_SECRET_HOST_BYTES),
                )
            })?;
        }
        other => {
            return Err(CliError::Usage(format!(
                "the kind must be api-key or site-login, not '{other}'"
            )))
        }
    }

    let material_file = optional(args, "--material-file");
    #[cfg(windows)]
    let others_can_read = material_file.as_deref().is_some_and(others_can_read);
    let material = match material_file {
        Some(path) => read_material_file(&path, &kind)?,
        None => prompt_material(
            if kind == "local-program" {
                local_use.as_deref().expect("validated local use")
            } else {
                &kind
            },
            false,
        )?,
    };
    let (op_kind, host, origin) = match kind.as_str() {
        "api-key" => ("agent_api_key", host, None),
        "local-program" => ("local_program", None, None),
        _ => ("site_login", None, origin),
    };
    let material_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(frame_plaintext(&material).expose());
    let body = if programs_only {
        SecretPutBody::programs_only(name.clone(), material_b64url, this_computer_only)
    } else {
        // A legacy put uses v3 only for a marked create.
        let version = this_computer_only.map_or(ADMIN_OP_SCHEMA_V2, |_| ADMIN_OP_SCHEMA_V3);
        SecretPutBody::legacy(
            version,
            SecretPut {
                kind: op_kind.to_owned(),
                name: name.clone(),
                host,
                path_prefix,
                port: None,
                location: (op_kind == "agent_api_key").then_some(location),
                origin,
                rules,
                origins,
                program,
                r#use: local_use,
                targets,
                material_b64url,
            },
            this_computer_only,
        )
    };
    let reply = commit_admin(global, AdminOpBody::SecretPut(body)).map_err(explain_put_refusal)?;
    // Only the incarnation is reported: it is a random id, and comparing it with
    // `secret list` tells the operator which record this put created.
    println!(
        "stored secret {name} (incarnation {})",
        reply["incarnation"].as_str().unwrap_or("unknown")
    );
    #[cfg(windows)]
    if others_can_read {
        eprintln!(
            "Other people with an account on this computer can read the file you gave. \
             The secret is saved, so delete that file."
        );
    }
    Ok(())
}

/// Whether Windows says for certain that other accounts have access to the file. Many
/// ordinary files there are open to others, so this gives a hint and refuses nothing.
/// When the owner or an unusual rule leaves the answer open, it is false.
#[cfg(windows)]
fn others_can_read(path: &str) -> bool {
    std::fs::File::open(path)
        .and_then(|file| subc_os::windows_acl::verify_owner_only(&file))
        .is_err_and(|error| {
            [
                "DACL grants access to another user or group",
                "null DACL grants unrestricted access",
            ]
            .contains(&error.to_string().as_str())
        })
}

fn explain_put_refusal(error: CliError) -> CliError {
    use UnusableKeyReason::{PlaceholderText, TooShort, UnsendableCharacter};
    let reason = match error.admin_refusal() {
        Some(AdminRefusal::SecretPortUnsupported) => {
            return CliError::Usage(agent_secret::SECRET_PORT_UNSUPPORTED_MESSAGE.into());
        }
        Some(AdminRefusal::SecretKeyUnusable(reason)) => reason,
        _ => return error,
    };
    let message = match reason {
        TooShort => format!(
            "This key is too short. A Fonso can only use service keys with at least {} characters. Nothing was saved. Did you paste the whole key?",
            TooShort.min_length().expect("minimum for a short key")
        ),
        PlaceholderText => "This is a placeholder, not a key. Nothing was saved.".into(),
        UnsendableCharacter => "This key has a character that can't be sent in a web request, for example a line break or an accent. Nothing was saved.".into(),
    };
    CliError::Usage(message)
}

fn repeated<'a>(args: &'a [String], flag: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
        .collect()
}

fn put_field_error(flag: &str, error: ValidationError, rule: &str, limit: &str) -> CliError {
    let reason = match error {
        ValidationError::InvalidParams => rule,
        ValidationError::LimitExceeded => limit,
    };
    CliError::Usage(format!("{flag} {reason}"))
}

const REFUSED_ADDRESSES: &str = "this computer, link-local and multicast addresses are not allowed, and neither are names made only of numbers";

fn parse_rule_arg(flag: &str, value: &str) -> Result<SecretRule, CliError> {
    let (address, path_prefix) = value.find('/').map_or((value, None), |at| {
        (&value[..at], Some(value[at..].to_owned()))
    });
    let (host, port) = split_address(flag, address)?;
    Ok(SecretRule {
        host: host.into(),
        path_prefix,
        port,
    })
}

fn rule_input(rules: Vec<SecretRule>) -> serde_json::Value {
    match rules.as_slice() {
        // A lone exact rule uses the flat form. Keep a port in a list of one so an
        // older vault refuses the rule rather than ignoring a port beside `host`.
        [rule] if rule.port.is_none() && !rule.host.contains('*') => serde_json::json!(rule),
        _ => serde_json::json!({"rules": rules}),
    }
}

fn listed_rule(rule: &SecretRule) -> String {
    let suffix = if rule.path_prefix.as_deref().is_none_or(str::is_empty) {
        " (every path)"
    } else {
        ""
    };
    format!("rule={}{suffix}", rule.shown())
}

/// Split an address as a person writes it, `host`, `host:port` or `[IPv6]:port`, into the
/// host as data carries it and the port. The shared scope parser decides on the host.
fn split_address<'a>(flag: &str, address: &'a str) -> Result<(&'a str, Option<u16>), CliError> {
    let refused = |rule: &str| Err(CliError::Usage(format!("{flag} {rule}")));
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let Some((host, rest)) = rest.split_once(']') else {
            return refused("has an IPv6 address without the closing ']'");
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return refused("may use '[' and ']' only around an IPv6 address");
        }
        match rest.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if rest.is_empty() => (host, None),
            None => return refused("must have ':' and a port, or nothing, after ']'"),
        }
    } else {
        match address.split_once(':') {
            // Without brackets nobody can tell a port from the last part of the address.
            Some((_, rest)) if rest.contains(':') => {
                return refused("must have brackets around an IPv6 address: [2001:db8::1]")
            }
            Some((host, port)) => (host, Some(port)),
            None => (address, None),
        }
    };
    let Some(port) = port else {
        return Ok((host, None));
    };
    let digits = port.bytes().all(|b| b.is_ascii_digit()) && !port.starts_with('0');
    match port.parse::<u16>() {
        Ok(agent_secret::DEFAULT_SECRET_PORT) if digits => {
            refused("must leave out port 443, which is the usual one")
        }
        Ok(port) if digits => Ok((host, Some(port))),
        _ => refused("must have a port from 1 to 65535"),
    }
}

/// Diagnose scope fields before reading material, contacting a daemon or acquiring the
/// vault's writer lease.
fn validate_api_key_scope(
    host: &str,
    path_prefix: Option<&str>,
    location: &str,
) -> Result<(), CliError> {
    agent_secret::validate_host(host).map_err(|error| {
        put_field_error(
            "--host",
            error,
            &format!("must be a plain lowercase DNS host name (letters, digits and hyphens in nonempty labels; no leading or trailing hyphens, trailing dot, scheme or path) or an IP address in its usual spelling, with an optional port; {REFUSED_ADDRESSES}"),
            &format!("must be at most {} bytes", agent_secret::MAX_SECRET_HOST_BYTES),
        )
    })?;
    if let Some(prefix) = path_prefix {
        agent_secret::validate_path_prefix(prefix).map_err(|error| {
            let mut rule = "must start with '/', must not end with '/', and must not contain '//' or characters outside RFC 3986 path characters; no dot segments; percent escapes must encode printable ASCII other than space, '/', '.', '%', backslash or ';'".to_owned();
            if prefix.ends_with('/') && agent_secret::validate_path(prefix).is_ok() {
                if prefix == "/" {
                    rule.push_str("; omit --path-prefix to cover all paths");
                } else {
                    rule.push_str(&format!("; use {}", prefix.trim_end_matches('/')));
                }
            }
            put_field_error(
                "--path-prefix",
                error,
                &rule,
                &format!("must be at most {} bytes", agent_secret::MAX_SECRET_PATH_PREFIX_BYTES),
            )
        })?;
    }
    validate_api_key_location(location)
}

fn validate_api_key_location(location: &str) -> Result<(), CliError> {
    agent_secret::validate_location(location).map_err(|error| {
        put_field_error(
            "--location",
            error,
            "must be authorization_bearer, header:<HTTP token> (not Host, Cookie, Content-Length or Authorization), query:<ASCII letters, digits, '.', '_' or '-'>, or json_pointer:</...> (printable ASCII without spaces, with only ~0 and ~1 escapes); values must be nonempty",
            &format!(
                "header and query names must be at most {} and {} bytes respectively; JSON pointers must be at most {} bytes",
                agent_secret::MAX_SECRET_HEADER_BYTES,
                agent_secret::MAX_SECRET_QUERY_BYTES,
                agent_secret::MAX_SECRET_POINTER_BYTES,
            ),
        )
    })
}

/// Read the material file, refusing a mode other than 0600 or a body that is not the kind's
/// plaintext. Every message names the path and the rule and never the content.
fn read_material_file(path: &str, kind: &str) -> Result<Material, CliError> {
    let metadata = std::fs::metadata(path)
        .map_err(|_| CliError::Usage(format!("cannot read material file {path}")))?;
    if !metadata.is_file() {
        return Err(CliError::Usage(format!(
            "material file {path} is not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(CliError::Usage(format!(
                "material file {path} is mode {:04o}; it must be 0600 so no other user can read it",
                metadata.mode() & 0o777
            )));
        }
    }
    let text = std::fs::read_to_string(path)
        .map_err(|_| CliError::Usage(format!("material file {path} is not readable UTF-8 text")))?;
    // A trailing newline is the editor's, not the operator's; anything else is content.
    parse_material(crate::line_end::cut(&text), kind).map_err(|rule| {
        CliError::Usage(format!(
            "material file {path} does not hold a {kind} payload: {rule}"
        ))
    })
}

/// The file layout: one field per line for a site login (username, password, and an
/// optional `otpauth://` line), or the whole trimmed body as the api key.
fn parse_material(text: &str, kind: &str) -> Result<Material, &'static str> {
    match kind {
        "api-key" | "local-program" => {
            if text.is_empty() {
                return Err("the key is empty");
            }
            Ok(Material::ApiKey(text.as_bytes().to_vec()))
        }
        _ => {
            let mut lines = crate::line_end::lines(text);
            let username = lines.next().unwrap_or_default();
            let password = lines.next().unwrap_or_default();
            if username.is_empty() || password.is_empty() {
                return Err("expected a username line, then a password line");
            }
            let otpauth = lines.next().filter(|line| !line.is_empty());
            if lines.next().is_some() {
                return Err("expected at most three lines: username, password, otpauth://");
            }
            Ok(Material::SiteLogin {
                username: username.to_owned(),
                password: password.to_owned(),
                otpauth: otpauth.map(str::to_owned),
            })
        }
    }
}

/// One line of piped or visible input.
fn read_field(mut input: impl std::io::BufRead) -> Result<String, CliError> {
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|_| CliError::Usage("cannot read from stdin".into()))?;
    Ok(crate::line_end::cut(&line).to_owned())
}

/// `edit` asks for a new value of a saved secret. Nobody can read a login back, so a field
/// left empty there stays as it is.
fn prompt_material(kind: &str, edit: bool) -> Result<Material, CliError> {
    use std::io::IsTerminal;
    // At a terminal a secret field is read with echo off, so the key never appears on
    // screen, in scrollback or in a captured transcript. Piped input has no echo to turn
    // off and is read one line per field.
    let interactive = std::io::stdin().is_terminal();
    let prompt = |label: &str, secret: bool| -> Result<String, CliError> {
        if interactive && secret {
            return crate::browser_login::password(&dialoguer::theme::SimpleTheme, label, true)
                .map_err(|_| CliError::Usage("cannot read from the terminal".into()));
        }
        eprint!("{label}: ");
        let _ = std::io::Write::flush(&mut std::io::stderr());
        read_field(std::io::stdin().lock())
    };
    match kind {
        "api-key" | "sudo_password" => {
            let label = match kind {
                "sudo_password" => "sudo password",
                _ => "API key",
            };
            let key = prompt(label, true)?;
            if key.is_empty() {
                return Err(CliError::Usage("the key is empty".into()));
            }
            Ok(Material::ApiKey(key.into_bytes()))
        }
        _ => {
            let labels = if edit {
                [
                    "Username (leave empty to keep it)",
                    "New password (leave empty to keep it)",
                    "otpauth:// URI (leave empty to keep it)",
                ]
            } else {
                ["Username", "Password", "otpauth:// URI (optional)"]
            };
            let username = prompt(labels[0], false)?;
            let password = prompt(labels[1], true)?;
            // The otpauth URI carries the TOTP seed, so it is as secret as the password.
            let otpauth = prompt(labels[2], true)?;
            if edit {
                if username.is_empty() && password.is_empty() && otpauth.is_empty() {
                    return Err(CliError::Usage("nothing to change was entered".into()));
                }
            } else if username.is_empty() || password.is_empty() {
                return Err(CliError::Usage(
                    "a site login needs a username and a password".into(),
                ));
            }
            Ok(Material::SiteLogin {
                username,
                password,
                otpauth: (!otpauth.is_empty()).then_some(otpauth),
            })
        }
    }
}

/// Encode the same u64-length-prefixed plaintext a phone deposit carries, so one validator
/// (`decode_deposit_plaintext`) checks both doors.
fn frame_plaintext(material: &Material) -> credentials_core::secret::Secret<Vec<u8>> {
    use credentials_core::agent_secret::push_field;
    let mut out = Vec::new();
    push_field(
        &mut out,
        credentials_core::agent_secret::DEPOSIT_PLAINTEXT_TAG,
    );
    match material {
        Material::ApiKey(key) => push_field(&mut out, key),
        Material::SiteLogin {
            username,
            password,
            otpauth,
        } => {
            for field in [
                username.as_bytes(),
                password.as_bytes(),
                otpauth.as_deref().unwrap_or("").as_bytes(),
            ] {
                push_field(&mut out, field);
            }
        }
    }
    credentials_core::secret::Secret::new(out)
}

/// The secret name: positional for `put`, `edit` and `delete`, or `--name`. Both at once is a
/// mistake worth naming, because the two could differ.
fn secret_name(args: &[String]) -> Result<String, CliError> {
    let positional = args.first().filter(|arg| !arg.starts_with("--")).cloned();
    match (positional, optional(args, "--name")) {
        (Some(name), None) => Ok(name),
        (None, Some(name)) => Ok(name),
        (Some(_), Some(_)) => Err(CliError::Usage(
            "name the secret once, positionally or with --name".into(),
        )),
        (None, None) => Err(CliError::Usage(format!(
            "the secret name is required\n\n{}",
            help_text()
        ))),
    }
}

fn list(global: &GlobalArgs, _args: &[String]) -> Result<(), CliError> {
    let db = listing_path(global)?;
    let key = match resolve_store_key(global) {
        Ok(key) => Some(key),
        Err(CliError::MasterKey(_)) => None,
        Err(error) => return Err(error),
    };
    let Some(mut listing) =
        credentials_core::store::agent_secret_inventory_read_only(&db, key.as_ref())
            .map_err(CliError::Store)?
    else {
        reportln!("{NO_TABLES}")?;
        return Ok(());
    };
    let permissions = permissions::Permissions::read(global, &mut listing, key.as_ref(), true)
        .unwrap_or_else(|message| {
            eprintln!("{message} Showing saved items without permissions.");
            permissions::clear_local(&mut listing);
            permissions::Permissions::default()
        });
    // Read from the same store file; the listing itself does not carry the mark.
    let local_only = credentials_core::store::this_computer_only_secret_names_read_only(&db)
        .map_err(CliError::Store)?;
    let stamp = |at_ms: i64| match chrono::DateTime::from_timestamp_millis(at_ms) {
        Some(at) => at.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        None => at_ms.to_string(),
    };
    // Say so when nothing is stored: silent output would look the same as a verb that
    // failed to read the store, and the pre-migration case already prints its own line.
    if listing.secrets.is_empty()
        && listing.other_computers.is_empty()
        && listing.ssh_keys.is_empty()
        && listing.phones.is_empty()
        && permissions.is_empty()
    {
        reportln!("{NO_SECRETS}")?;
    }
    let names = computer_names(&db).unwrap_or_default();
    for secret in &listing.secrets {
        let columns = (
            secret.host.as_deref(),
            secret.path_prefix.as_deref(),
            secret.location.as_deref(),
            secret.origin.as_deref(),
            secret.scope_json.as_deref(),
        );
        let (host, prefix, location, origin, scope_json) = columns;
        let stored = agent_secret::SecretScope::from_columns(
            &secret.kind,
            host,
            prefix,
            location,
            origin,
            scope_json,
        );
        let refused = agent_secret::SecretScope::address_refused(
            &secret.kind,
            host,
            prefix,
            location,
            origin,
            scope_json,
        );
        let scope = match stored {
            Ok(agent_secret::SecretScope::ApiKey {
                host,
                path_prefix,
                location,
            }) => format!(
                "{} location={location}",
                listed_rule(&SecretRule {
                    host,
                    path_prefix,
                    port: None
                })
            ),
            Ok(agent_secret::SecretScope::SiteLogin { origin }) => format!("origin={origin}"),
            Ok(agent_secret::SecretScope::ApiKeyRules { rules, location }) => {
                let mut tokens: Vec<String> = rules.iter().map(listed_rule).collect();
                tokens.push(format!("location={location}"));
                tokens.join(" ")
            }
            Ok(agent_secret::SecretScope::SiteLoginOrigins { origins }) => origins
                .iter()
                .map(|origin| format!("origin={origin}"))
                .collect::<Vec<_>>()
                .join(" "),
            Ok(scope @ agent_secret::SecretScope::LocalProgram { .. }) => {
                local_program_tokens(&scope)
            }
            Ok(agent_secret::SecretScope::ProgramsOnly) => "scope=programs-only".into(),
            Err(_) if refused => "scope=address-refused".into(),
            Err(_) => "scope=unreadable".into(),
        };
        reportln!(
            "{} {} {} {scope}{}",
            secret.name,
            secret.kind,
            if refused { "corrupt" } else { &secret.state },
            if local_only.contains(&secret.name) {
                "  (this computer only)"
            } else {
                ""
            }
        )?;
        if refused {
            reportln!("  This key can't be used: its address isn't allowed any more. Delete it and save it again.")?;
        }
        if secret.state == "other_computer" {
            reportln!("  This password came here with the vault of another computer and works only there. Delete it and save the one of this computer.")?;
        }
        if let Some(conflict) = &secret.sync_conflict {
            status_cli::print_sync_conflict("secret", &secret.name, conflict)?;
        }
        if let Some(sync) = &secret.sync {
            print_sync_items(sync, &stamp)?;
        }
        permissions.print_under(&secret.name)?;
        for grant in &secret.grants {
            print_list_grant(grant, &stamp)?;
        }
        for grant in &secret.flow_grants {
            // A flow grant lists the installed version that owns it in place of an asking
            // scope, and prints its approved methods where an agent grant prints coverage.
            // Its duration is always `version`, so it needs no column of its own.
            reportln!(
                "  grant {} {} version{}{}",
                grant.grant_id,
                flow_holder(grant),
                match &grant.methods {
                    Some(methods) => format!(" methods={}", methods.join(",")),
                    None => String::new(),
                },
                asking_member(grant.asking_member_id.as_deref())
            )?;
        }
        if let Some(line) = permissions.remote_hint(&secret.name, &names) {
            reportln!("{line}")?;
        }
    }
    if !listing.other_computers.is_empty() {
        for secret in &listing.other_computers {
            reportln!(
                "{} {} active {} computer={}  (works only on {})",
                secret.name,
                secret.scope.kind(),
                local_program_tokens(&secret.scope),
                super::shown_grants::computer_with_name(&secret.computer, &names, true),
                names.get(&secret.computer).map_or_else(
                    || "that computer".to_owned(),
                    |name| name.escape_debug().to_string()
                )
            )?;
            if secret.sync_conflict.is_some() {
                reportln!("  Your computers have different values of it. Choose one on the computer it works on, or delete it.")?;
            }
            print_sync_items(&secret.sync, &stamp)?;
        }
    }
    for key in &listing.ssh_keys {
        reportln!("ssh-key {} {}", key.credential_id, key.fingerprint)?;
        for grant in &key.grants {
            print_list_grant(grant, &stamp)?;
        }
    }
    permissions.print(true, &names)?;
    // Phone keys are reported by their LAST OBSERVED pairing, never by a check made now:
    // this verb does not check the pairing at all, so "superseded" means a lookup saw
    // something else, not that the pairing is known to be dead.
    for phone in &listing.phones {
        let state = match (phone.unobserved, phone.current_since_ms) {
            (true, _) => "unobserved".to_owned(),
            (false, Some(at)) => format!("current as of {}", stamp(at)),
            (false, None) => "superseded".to_owned(),
        };
        reportln!(
            "phone {} pairing {} {state}",
            phone.fingerprint,
            phone.pairing_id
        )?;
    }
    if key.is_none() && status_cli::sync_conflicts_may_exist(&db) {
        reportln!("{}", status_cli::SYNC_CONFLICTS_NEED_KEY)?;
    }
    Ok(())
}

fn local_program_tokens(scope: &agent_secret::SecretScope) -> String {
    let agent_secret::SecretScope::LocalProgram {
        program,
        r#use,
        targets,
    } = scope
    else {
        return "scope=unreadable".into();
    };
    let mut tokens = vec![format!(
        "program={} use={}",
        program.as_str(),
        r#use.as_str()
    )];
    tokens.extend(targets.iter().map(|target| match target {
        agent_secret::LocalProgramTarget::Sudo { user } => format!("target={user}"),
    }));
    tokens.join(" ")
}

fn print_sync_items(
    sync: &credentials_core::store::SyncInventory,
    stamp: &impl Fn(i64) -> String,
) -> Result<(), CliError> {
    for item in &sync.items {
        let in_use = if item.in_use { " (in use)" } else { "" };
        reportln!(
            "  sync {}:{} owner={} created={}{}",
            item.item_id,
            item.version,
            item.owner,
            stamp(item.created_at_ms),
            in_use
        )?;
    }
    Ok(())
}

fn print_list_grant(
    grant: &credentials_core::store::OperatorGrantRow,
    stamp: &impl Fn(i64) -> String,
) -> Result<(), CliError> {
    reportln!(
        "  grant {} {}/{}:{} {} {}{}{}",
        grant.grant_id,
        grant.scope_owner,
        grant.scope_kind,
        grant.scope_ref,
        grant.coverage,
        match grant.expires_at_ms {
            Some(expiry) => format!("{} until {}", grant.duration, stamp(expiry)),
            None => grant.duration.clone(),
        },
        asking_member(grant.asking_member_id.as_deref()),
        local_use_suffix(grant)
    )
}

fn local_use_suffix(grant: &credentials_core::store::OperatorGrantRow) -> String {
    grant
        .local_use
        .as_ref()
        .map(|local| format!(" local_use={local}"))
        .unwrap_or_default()
}

/// How the operator names the holder of a flow grant: one installed flow version.
///
/// Written as `flow:<flow_id>@<version>/<install_id>`, the form the install card and
/// basal's own logs use, so an operator can match a grant against the install that runs it.
fn flow_holder(grant: &credentials_core::store::OperatorFlowGrantRow) -> String {
    format!(
        "flow:{}@{}/{}",
        grant.flow_id, grant.flow_version, grant.flow_install_id
    )
}

/// The ` asking_member=<id>` suffix for a grant another computer asked for, and nothing
/// for a grant made on this vault, so a single-computer vault prints what it always did.
fn asking_member(id: Option<&str>) -> String {
    id.map(|id| format!(" asking_member={id}"))
        .unwrap_or_default()
}

fn grants(global: &GlobalArgs, _args: &[String]) -> Result<(), CliError> {
    let Some(mut listing) = read_listing(global)? else {
        reportln!("{NO_TABLES}")?;
        return Ok(());
    };
    let permissions =
        permissions::Permissions::read(global, &mut listing, None, false).map_err(CliError::Io)?;
    if listing
        .secrets
        .iter()
        .all(|secret| secret.grants.is_empty() && secret.flow_grants.is_empty())
        && listing.ssh_keys.iter().all(|key| key.grants.is_empty())
        && permissions.is_empty()
    {
        reportln!("{NO_SECRET_GRANTS}")?;
    }
    for secret in &listing.secrets {
        for grant in &secret.grants {
            print_grant(grant, &format!("secret|{}", secret.name))?;
        }
        for grant in &secret.flow_grants {
            // A flow grant never expires, so its expiry is the same "none" a permanent
            // agent grant prints, and its methods take the coverage column's place.
            reportln!(
                "{} secret|{} {} version{} expiry=none last_use={}{}",
                grant.grant_id,
                secret.name,
                flow_holder(grant),
                match &grant.methods {
                    Some(methods) => format!(" methods={}", methods.join(",")),
                    None => String::new(),
                },
                grant
                    .last_use_ms
                    .map(|at| at.to_string())
                    .unwrap_or_else(|| "never".into()),
                asking_member(grant.asking_member_id.as_deref())
            )?;
        }
    }
    for key in &listing.ssh_keys {
        for grant in &key.grants {
            print_grant(grant, &format!("{} {}", key.credential_id, key.fingerprint))?;
        }
    }
    let names = computer_names(&store_path(global)).unwrap_or_default();
    permissions.print(false, &names)
}

fn print_grant(
    grant: &credentials_core::store::OperatorGrantRow,
    subject: &str,
) -> Result<(), CliError> {
    reportln!(
        "{} {} {}/{}:{} {} {} expiry={} last_use={}{}{}",
        grant.grant_id,
        subject,
        grant.scope_owner,
        grant.scope_kind,
        grant.scope_ref,
        grant.coverage,
        grant.duration,
        grant
            .expires_at_ms
            .map(|at| at.to_string())
            .unwrap_or_else(|| "none".into()),
        grant
            .last_use_ms
            .map(|at| at.to_string())
            .unwrap_or_else(|| "never".into()),
        asking_member(grant.asking_member_id.as_deref()),
        local_use_suffix(grant)
    )
}

fn read_listing(
    global: &GlobalArgs,
) -> Result<Option<credentials_core::store::OperatorSecretListing>, CliError> {
    credentials_core::store::list_agent_secrets_read_only(&listing_path(global)?)
        .map_err(CliError::Store)
}

fn listing_path(global: &GlobalArgs) -> Result<std::path::PathBuf, CliError> {
    let db = store_path(global);
    if !db.exists() {
        return Err(CliError::Usage(format!(
            "no vault at {} (run 'ck auth bootstrap' first)",
            global.data_dir.display()
        )));
    }
    Ok(db)
}

fn delete(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let name = secret_name(args)?;
    let (computer, items) = match optional(args, "--computer") {
        Some(given) => {
            let secret = other_computers_secret(global, &name, &given)?;
            eprintln!("This change removes the value on all your computers.");
            let items = secret.sync.reviewed_items();
            (Some(secret.computer), Some(items))
        }
        None => (None, None),
    };
    commit_admin(
        global,
        AdminOpBody::SecretDelete {
            items,
            computer: computer.clone(),
            v: ADMIN_OP_SCHEMA_V2,
            name: name.clone(),
        },
    )?;
    match computer {
        Some(computer) => println!("deleted secret {name} of {computer}"),
        None => println!("deleted secret {name}"),
    }
    Ok(())
}

/// What the person called their computers, by `fed-computer:` id.
pub(super) fn computer_names(
    db: &std::path::Path,
) -> Result<std::collections::BTreeMap<String, String>, CliError> {
    let conn = credentials_core::usable::open_store_read_only(db)
        .map_err(|error| CliError::Io(error.to_string()))?;
    credentials_core::store::computer_names_read_only(&conn).map_err(CliError::Store)
}

/// The sudo password `name` of the other computer that `given` names, by the id that `list`
/// prints, with or without its prefix, or by the name the person gave that computer.
fn other_computers_secret(
    global: &GlobalArgs,
    name: &str,
    given: &str,
) -> Result<credentials_core::store::OtherComputerSecret, CliError> {
    let db = listing_path(global)?;
    let key = resolve_store_key(global)?;
    let listed = credentials_core::store::agent_secret_inventory_read_only(&db, Some(&key))
        .map_err(CliError::Store)?
        .map(|listing| listing.other_computers)
        .unwrap_or_default();
    let names = computer_names(&db)?;
    let id = given.strip_prefix("fed-computer:").unwrap_or(given);
    let mut found = listed.into_iter().filter(|secret| {
        secret.name == name
            && (secret.computer.strip_prefix("fed-computer:") == Some(id)
                || secret.machine == id
                || names
                    .get(&secret.computer)
                    .is_some_and(|known| known == given))
    });
    let secret = found.next().ok_or_else(|| {
        CliError::Usage(format!(
            "no secret {name} of that computer; ck auth secret list shows the ones of your other computers"
        ))
    })?;
    if found.next().is_some() {
        return Err(CliError::Usage(
            "two of your computers have that name; give the computer=... id from ck auth secret list"
                .into(),
        ));
    }
    Ok(secret)
}

/// `ck auth secret this-computer-only --name <name> [--off]`. Setting the mark on a
/// synced secret also deletes it from the other computers; the commit path reads the
/// current sync item set itself and says so before sending.
fn this_computer_only(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let name = required(args, "--name")?;
    agent_secret::validate_name(&name).map_err(|error| {
        put_field_error(
            "--name",
            error,
            "must start with an ASCII letter or digit and contain only ASCII letters, digits, '.', '_' or '-'",
            &format!("must be at most {} bytes", agent_secret::MAX_SECRET_NAME_BYTES),
        )
    })?;
    let this_computer_only = !args.iter().any(|arg| arg == "--off");
    let result = commit_admin(
        global,
        AdminOpBody::SecretSetThisComputerOnly {
            v: ADMIN_OP_SCHEMA_V1,
            name: name.clone(),
            this_computer_only,
            incarnation: None,
            items: None,
        },
    )?;
    if result["this_computer_only"].as_bool() != Some(this_computer_only) {
        return Err(CliError::LocalFailure(
            "secret this-computer-only returned an invalid result".into(),
        ));
    }
    println!("secret {name}: this_computer_only={this_computer_only}");
    Ok(())
}

fn revoke(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let grant_id = required(args, "--grant-id")?;
    if let Some(shown) = super::shown_grants::parse_reference(&grant_id)? {
        return super::shown_grants::revoke(global, shown);
    }
    let reply = commit_admin(
        global,
        AdminOpBody::SecretRevokeGrant {
            v: ADMIN_OP_SCHEMA_V2,
            request: SecretRevokeGrantRequest::Plain {
                grant_id: grant_id.clone(),
            },
        },
    )?;
    match reply["outcome"].as_str() {
        Some("revoked") => println!("revoked grant {grant_id}"),
        // A grant that is gone is the operator's answer, not a failure: an expired grant
        // and an unknown id mean the same thing to whoever asked.
        _ => println!("no live grant {grant_id}"),
    }
    Ok(())
}

/// `ck auth secret home show | set <member-id>|self | unset`.
///
/// `show` reads the store without the daemon or the lease. `set self` and
/// `unset` are local writes that also run offline; `set <member-id>` needs the daemon,
/// because only callosum can say whether that member is paired.
fn home(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let usage = || CliError::Usage("secret home takes show, set <member-id>|self, or unset".into());
    let target = match args {
        [action] if action == "show" => return home_show(global),
        [action] if action == "unset" => SecretHomeTarget::Unset,
        [action, value] if action == "set" && value == "self" => SecretHomeTarget::ThisVault,
        [action, value] if action == "set" && !value.starts_with("--") => {
            SecretHomeTarget::Member(value.clone())
        }
        _ => return Err(usage()),
    };
    let reply = commit_admin(
        global,
        AdminOpBody::SecretHomeSet {
            v: ADMIN_OP_SCHEMA_V2,
            home: target,
        },
    )?;
    println!(
        "secrets.home_member {}{}",
        reply["home_member"].as_str().unwrap_or("unset"),
        if reply["changed"] == serde_json::Value::Bool(false) {
            " (unchanged)"
        } else {
            ""
        }
    );
    Ok(())
}

/// Print the stored setting and the role it resolves to with the live self id.
fn home_show(global: &GlobalArgs) -> Result<(), CliError> {
    let db = store_path(global);
    let status = if db.exists() {
        credentials_core::store::secret_home_read_only(&db).map_err(CliError::Store)?
    } else {
        credentials_core::store::SecretHomeStatus {
            setting: None,
            role: credentials_core::store::SecretHomeRole::Single,
        }
    };
    reportln!(
        "secrets.home_member {}\nrole {}",
        status.setting.as_deref().unwrap_or("unset"),
        status.role.as_str()
    )?;
    Ok(())
}

#[cfg(test)]
mod address_tests {
    use super::*;
    use credentials_core::store::StoreOpError;

    #[test]
    fn an_address_splits_into_the_host_as_data_carries_it_and_the_port() {
        for (address, host, port) in [
            ("nas.home.example", "nas.home.example", None),
            ("nas.home.example:8443", "nas.home.example", Some(8443)),
            ("192.0.2.10:1", "192.0.2.10", Some(1)),
            ("[2001:db8::1]", "2001:db8::1", None),
            ("[2001:db8::1]:65535", "2001:db8::1", Some(65535)),
        ] {
            assert_eq!(
                split_address("--host", address).unwrap(),
                (host, port),
                "{address}"
            );
        }
        for (address, reason) in [
            ("x.test:443", "must leave out port 443"),
            ("x.test:0", "must have a port from 1 to 65535"),
            ("x.test:65536", "must have a port from 1 to 65535"),
            ("x.test:08443", "must have a port from 1 to 65535"),
            ("x.test:+80", "must have a port from 1 to 65535"),
            ("x.test:", "must have a port from 1 to 65535"),
            ("2001:db8::1", "must have brackets around an IPv6 address"),
            ("[2001:db8::1", "without the closing ']'"),
            ("[x.test]:80", "only around an IPv6 address"),
            ("[2001:db8::1]80", "after ']'"),
        ] {
            let refused = split_address("--rule", address).unwrap_err().to_string();
            assert!(
                refused.contains("--rule") && refused.contains(reason),
                "{address}: {refused}"
            );
        }
    }

    #[test]
    fn an_approvals_without_ports_is_explained_in_plain_words_on_both_paths() {
        let online = CliError::RouteRefused("secret_port_unsupported/permanent".into());
        for error in [CliError::Store(StoreOpError::SecretPortUnsupported), online] {
            assert!(explain_put_refusal(error).to_string().contains(
                "Approvals on this computer can't show a port yet. Update CortexKit, then try again. Nothing was saved."
            ));
        }
    }

    #[test]
    fn a_key_that_can_never_work_is_explained_in_plain_words_on_both_paths() {
        for (reason, refusal, shown) in [
            (
                UnusableKeyReason::TooShort,
                "secret_key_unusable/permanent: reason=too_short min_length=16",
                "This key is too short. A Fonso can only use service keys with at least 16 characters.",
            ),
            (
                UnusableKeyReason::PlaceholderText,
                "secret_key_unusable/permanent: reason=placeholder_text",
                "This is a placeholder, not a key.",
            ),
            (
                UnusableKeyReason::UnsendableCharacter,
                "secret_key_unusable/permanent: reason=unsendable_character",
                "This key has a character that can't be sent in a web request",
            ),
        ] {
            for error in [
                CliError::Store(StoreOpError::SecretKeyUnusable(reason)),
                CliError::RouteRefused(refusal.into()),
            ] {
                let error = explain_put_refusal(error).to_string();
                assert!(error.contains(shown), "{error}");
            }
        }
        let unrelated = "store error: secret_port_unsupported/permanent".to_owned();
        assert!(matches!(
            explain_put_refusal(CliError::RouteRefused(unrelated.clone())),
            CliError::RouteRefused(message) if message == unrelated
        ));
    }
}

#[cfg(test)]
mod line_end_tests {
    use super::*;

    fn fields(material: Material) -> Vec<String> {
        match material {
            Material::ApiKey(key) => vec![String::from_utf8(key).unwrap()],
            Material::SiteLogin {
                username,
                password,
                otpauth,
            } => [Some(username), Some(password), otpauth]
                .into_iter()
                .flatten()
                .collect(),
        }
    }

    #[test]
    fn a_windows_line_end_never_gets_into_a_secret() {
        let root = credentials_core::test_support::TestTempDir::new(format!(
            "material-line-ends-{}",
            std::process::id()
        ));
        let file = root.join("material");
        let read = |text: &str, kind: &str| {
            std::fs::write(&file, text).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            fields(read_material_file(file.to_str().unwrap(), kind).unwrap())
        };
        let login = "ann\r\npass\rword\r\notpauth://totp/x";
        for end in ["", "\n", "\r\n"] {
            assert_eq!(
                read(&format!("{login}{end}"), "site-login"),
                ["ann", "pass\rword", "otpauth://totp/x"]
            );
            // Inside a key it stays, also when the key has several lines.
            assert_eq!(read(&format!("one\r\ntwo{end}"), "api-key"), ["one\r\ntwo"]);
        }
        assert_eq!(read("key\r", "api-key"), ["key\r"]);
    }

    #[test]
    fn piped_fields_end_at_either_line_end() {
        let mut input = std::io::Cursor::new("ann\r\npa\rss\nlast\r");
        let mut next = || read_field(&mut input).unwrap();
        assert_eq!(
            [next(), next(), next(), next()],
            ["ann", "pa\rss", "last\r", ""]
        );
    }
}
