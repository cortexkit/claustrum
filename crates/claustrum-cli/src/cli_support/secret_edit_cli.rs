use base64::Engine;
use credentials_core::{
    admin_ops::{AdminOpBody, SecretEditArgs, ADMIN_OP_SCHEMA_V1},
    agent_secret::{self, SecretRule, SecretScope, UnusableKeyReason, ValidationError},
    store::{StoreOpError, SyncInventory},
};
use serde_json::{json, Value};

use super::{
    frame_plaintext, listed_rule, local_program_tokens, parse_rule_arg, prompt_material, repeated,
};
use crate::cli_support::report::reportln;
use crate::{
    admin_client::{self, RouteCommit},
    optional, resolver_config, CliError, GlobalArgs,
};

pub(super) const VALUE_FLAGS: &[&str] = &[
    "--name",
    "--add-host",
    "--remove-host",
    "--add-origin",
    "--remove-origin",
    "--location",
];

const EVERY_PATH: &str = "(every path)";

pub(super) fn copied_annotation_words(args: &[String]) -> usize {
    match args {
        [arg, ..] if arg == EVERY_PATH => 1,
        [first, second, ..] if first == "(every" && second == "path)" => 2,
        _ => 0,
    }
}

pub(super) fn run(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let name = super::secret_name(args)?;
    agent_secret::validate_name(&name)
        .map_err(|_| CliError::Usage("invalid secret name".into()))?;
    let new_value = args.iter().any(|arg| arg == "--new-value");
    let change = Changes::from_args(args);
    if change.is_empty() && change.location.is_none() && !new_value {
        return Err(CliError::Usage(
            "specify a website change or --new-value".into(),
        ));
    }

    // Both calls must use the live vault. The write must not fall back to an offline lease,
    // even if the vault stops after the list succeeds and the material has been entered.
    let conn = global.subc_conn.as_ref().ok_or_else(requires_vault)?;
    let page = route_reply(admin_client::secret_list(global, conn, None))?;
    let row = listed_row(&page, &name)?;
    let live_scope = listed_scope(row)?;
    if args
        .iter()
        .enumerate()
        .any(|(i, arg)| arg.contains(EVERY_PATH) || copied_annotation_words(&args[i..]) != 0)
    {
        return Err(
            CliError::Usage("leave out '(every path)'; copy only the rule itself".into())
                .with_hint(scope_lines(&live_scope).join("\n")),
        );
    }
    let scope = change.apply(&live_scope)?;
    let revision = row["revision"]
        .as_u64()
        .filter(|v| *v > 0)
        .ok_or_else(bad_reply)?;
    let incarnation = row["incarnation"]
        .as_str()
        .ok_or_else(bad_reply)?
        .to_owned();
    let items = row
        .get("sync")
        .map(|sync| {
            serde_json::from_value::<SyncInventory>(sync.clone()).map(|sync| sync.reviewed_items())
        })
        .transpose()
        .map_err(|_| bad_reply())?
        .filter(|items| !items.is_empty());
    let edit_id = agent_secret::request_id(chrono::Utc::now().timestamp_millis())
        .map_err(|_| CliError::LocalFailure("could not make a secret edit ID".into()))?;
    let material_b64url = if new_value {
        let kind = match &live_scope {
            SecretScope::LocalProgram { r#use, .. } => r#use.as_str(),
            SecretScope::SiteLogin { .. } | SecretScope::SiteLoginOrigins { .. } => "site-login",
            _ => "api-key",
        };
        let material = prompt_material(kind, true)?;
        Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(frame_plaintext(&material).expose()),
        )
    } else {
        None
    };
    let op = AdminOpBody::SecretEdit(SecretEditArgs {
        v: ADMIN_OP_SCHEMA_V1,
        edit_id,
        name: name.clone(),
        incarnation,
        revision,
        scope,
        material_b64url,
        items,
    });
    let reply = route_reply(admin_client::commit(
        &global.data_dir,
        &resolver_config(global),
        &global.custody,
        conn,
        &op,
        None,
    ))?;
    if !matches!(reply["status"].as_str(), Some("edited" | "already_edited")) {
        return Err(bad_reply());
    }
    drop(op);

    let current = route_reply(admin_client::secret_list(global, conn, None))
        .and_then(|page| listed_scope(listed_row(&page, &name)?))
        .map_err(|error| {
            error.with_hint("The edit succeeded, but the updated list could not be read.".into())
        })?;
    reportln!("secret {name}:")?;
    for line in scope_lines(&current) {
        reportln!("  {line}")?;
    }
    Ok(())
}

fn requires_vault() -> CliError {
    CliError::LocalFailure("start the vault module before editing a saved secret".into())
}

fn bad_reply() -> CliError {
    CliError::LocalFailure("the vault returned an invalid secret edit or list result".into())
}

fn last_website() -> CliError {
    CliError::route_refused("last_website/permanent".into()).with_hint(
        "A saved key needs at least one website. Save a new key instead, or delete this one."
            .into(),
    )
}

fn route_reply(outcome: RouteCommit) -> Result<Value, CliError> {
    match outcome {
        RouteCommit::Committed(body) => {
            if let Some(error) = body.get("error") {
                let word = |key: &str| {
                    error[key]
                        .as_str()
                        .filter(|s| {
                            !s.is_empty() && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                        })
                        .ok_or_else(bad_reply)
                };
                let code = word("code")?;
                let class = word("class")?;
                let refusal = CliError::route_refused(format!("{code}/{class}"));
                return Err(match code {
                    "last_website" => last_website(),
                    "row_changed" => refusal.with_hint(
                        "The secret changed. Check its current rules before trying again.".into(),
                    ),
                    "secret_key_unusable" if class == "permanent" => {
                        explain_unusable_key(error, refusal)
                    }
                    _ => super::explain_put_refusal(refusal),
                });
            }
            Ok(body)
        }
        RouteCommit::NoLiveModule(_) => Err(requires_vault()),
        RouteCommit::VaultClosed(message) => Err(CliError::VaultClosed(message)),
        RouteCommit::VaultRestarting(message) => Err(CliError::VaultRestarting(message)),
        RouteCommit::LocalFailure(message) => Err(CliError::LocalFailure(message)),
        RouteCommit::Indeterminate(message) => Err(CliError::RouteIndeterminate(message)),
        RouteCommit::Refused(message) => Err(CliError::route_refused(message)),
    }
}

fn explain_unusable_key(error: &Value, fallback: CliError) -> CliError {
    use UnusableKeyReason::{PlaceholderText, TooShort, UnsendableCharacter};
    [TooShort, PlaceholderText, UnsendableCharacter]
        .into_iter()
        .find(|reason| error["reason"].as_str() == Some(reason.as_str()))
        .map_or(fallback, |reason| {
            super::explain_put_refusal(CliError::Store(StoreOpError::SecretKeyUnusable(reason)))
        })
}

fn listed_row<'a>(page: &'a Value, name: &str) -> Result<&'a Value, CliError> {
    let rows = page["secrets"].as_array().ok_or_else(bad_reply)?;
    rows.iter()
        .chain(page["program_secrets"].as_array().into_iter().flatten())
        .find(|row| row["name"] == name && row["state"] == "active")
        .ok_or_else(|| CliError::route_refused("not_found/permanent".into()))
}

fn listed_scope(row: &Value) -> Result<SecretScope, CliError> {
    let kind = row["kind"].as_str().ok_or_else(bad_reply)?;
    match kind {
        "agent_api_key"
            if row.get("location").is_none()
                && row.get("host").is_none()
                && row.get("rules").is_none() =>
        {
            Ok(SecretScope::ProgramsOnly)
        }
        "agent_api_key" | "site_login" => SecretScope::from_use(kind, row),
        "local_program" => SecretScope::from_input(
            kind,
            &json!({"program": row["program"], "use": row["use"], "targets": row["targets"]}),
            None,
        ),
        _ => return Err(bad_reply()),
    }
    .map_err(|_| bad_reply())
}

fn scope_lines(scope: &SecretScope) -> Vec<String> {
    match scope {
        SecretScope::ApiKey {
            host, path_prefix, ..
        } => {
            vec![listed_rule(&flat_rule(host, path_prefix))]
        }
        SecretScope::ApiKeyRules { rules, .. } => rules.iter().map(listed_rule).collect(),
        SecretScope::SiteLogin { origin } => vec![format!("origin={origin}")],
        SecretScope::SiteLoginOrigins { origins } => origins
            .iter()
            .map(|origin| format!("origin={origin}"))
            .collect(),
        SecretScope::LocalProgram { .. } => vec![local_program_tokens(scope)],
        SecretScope::ProgramsOnly => vec!["scope=programs-only".into()],
    }
}

fn flat_rule(host: &str, path_prefix: &Option<String>) -> SecretRule {
    SecretRule {
        host: host.into(),
        path_prefix: path_prefix.clone(),
        port: None,
    }
}

struct Changes<'a> {
    add_host: Vec<&'a str>,
    remove_host: Vec<&'a str>,
    add_origin: Vec<&'a str>,
    remove_origin: Vec<&'a str>,
    location: Option<String>,
}

impl<'a> Changes<'a> {
    fn from_args(args: &'a [String]) -> Self {
        Self {
            add_host: repeated(args, "--add-host"),
            remove_host: repeated(args, "--remove-host"),
            add_origin: repeated(args, "--add-origin"),
            remove_origin: repeated(args, "--remove-origin"),
            location: optional(args, "--location"),
        }
    }

    fn is_empty(&self) -> bool {
        !self.has_hosts() && !self.has_origins()
    }

    fn has_hosts(&self) -> bool {
        !self.add_host.is_empty() || !self.remove_host.is_empty()
    }

    fn has_origins(&self) -> bool {
        !self.add_origin.is_empty() || !self.remove_origin.is_empty()
    }

    fn apply(&self, live: &SecretScope) -> Result<Option<Value>, CliError> {
        if self.location.is_some()
            && (!matches!(live, SecretScope::ProgramsOnly) || self.add_host.is_empty())
        {
            return Err(CliError::Usage(
                "--location is only for adding the first website to a programs-only key.".into(),
            ));
        }
        if self.is_empty() {
            return Ok(None);
        }
        let (mut fields, location) = match live {
            SecretScope::ApiKey {
                host,
                path_prefix,
                location,
            } if !self.has_origins() => (
                self.hosts(vec![flat_rule(host, path_prefix)], live)?,
                Some(location.as_str()),
            ),
            SecretScope::ApiKeyRules { rules, location } if !self.has_origins() => {
                (self.hosts(rules.clone(), live)?, Some(location.as_str()))
            }
            SecretScope::SiteLogin { origin } if !self.has_hosts() => {
                (self.origins(vec![origin.clone()], live)?, None)
            }
            SecretScope::SiteLoginOrigins { origins } if !self.has_hosts() => {
                (self.origins(origins.clone(), live)?, None)
            }
            SecretScope::ProgramsOnly if !self.has_origins() => {
                let location = self.location.as_deref().unwrap_or(super::BEARER);
                super::validate_api_key_location(location)?;
                (self.hosts(Vec::new(), live)?, Some(location))
            }
            SecretScope::LocalProgram { .. } => {
                return Err(CliError::Usage("this secret takes --new-value only".into()));
            }
            _ => {
                return Err(CliError::Usage(
                    "host flags are for API keys; origin flags are for site logins".into(),
                ))
            }
        };
        if !matches!(live, SecretScope::ProgramsOnly)
            && ["rules", "origins"]
                .iter()
                .any(|field| fields[*field].as_array().is_some_and(Vec::is_empty))
        {
            return Err(last_website());
        }
        SecretScope::from_input(live.kind(), &fields, location).map_err(|error| {
            let reason = match error {
                ValidationError::InvalidParams => "the resulting list must have at least one valid, distinct website rule or origin",
                ValidationError::LimitExceeded => "the resulting list exceeds a scope limit",
            };
            CliError::Usage(reason.into())
        })?;
        if matches!(live, SecretScope::ProgramsOnly) {
            fields["location"] = json!(location);
        }
        Ok(Some(fields))
    }

    fn hosts(&self, mut rules: Vec<SecretRule>, live: &SecretScope) -> Result<Value, CliError> {
        remove(
            &mut rules,
            &self.remove_host,
            |rule| rule.shown(),
            "--remove-host",
            live,
        )?;
        for rule in &self.add_host {
            rules.push(parse_rule_arg("--add-host", rule)?);
        }
        Ok(super::rule_input(rules))
    }

    fn origins(&self, mut origins: Vec<String>, live: &SecretScope) -> Result<Value, CliError> {
        remove(
            &mut origins,
            &self.remove_origin,
            String::clone,
            "--remove-origin",
            live,
        )?;
        origins.extend(self.add_origin.iter().map(|origin| (*origin).to_owned()));
        Ok(match origins.as_slice() {
            [origin] => json!({"origin": origin}),
            _ => json!({"origins": origins}),
        })
    }
}

fn remove<T>(
    entries: &mut Vec<T>,
    removals: &[&str],
    shown: impl Fn(&T) -> String,
    flag: &str,
    live: &SecretScope,
) -> Result<(), CliError> {
    for wanted in removals {
        // Match the whole printed destination, not a host or path that merely overlaps it.
        let mut matches = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| shown(entry) == *wanted);
        if let (Some((index, _)), None) = (matches.next(), matches.next()) {
            entries.remove(index);
        } else {
            return Err(
                CliError::Usage(format!("{flag} must name exactly one whole listed rule"))
                    .with_hint(scope_lines(live).join("\n")),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<crate::Invocation, CliError> {
        crate::parse_invocation(args.iter().map(|arg| (*arg).into()).collect())
    }

    #[test]
    fn secret_edit_only_selects_active_rows() {
        for list in ["secrets", "program_secrets"] {
            let mut page = json!({"secrets": [], "program_secrets": []});
            page[list] = json!([{"name": "fixture", "state": "corrupt"}]);
            let error = listed_row(&page, "fixture").unwrap_err();
            assert!(error.to_string().contains("not_found/permanent"));

            page[list][0]["state"] = json!("active");
            assert_eq!(listed_row(&page, "fixture").unwrap(), &page[list][0]);
        }
    }

    #[test]
    fn secret_edit_plans_repeated_whole_rules_and_keeps_other_rules() {
        let live = listed_scope(&json!({"kind":"agent_api_key", "location":"header:X-Key",
            "rules":[{"host":"2001:db8::1", "path_prefix":"", "port":8443},
                     {"host":"x.test", "path_prefix":"/one"}, {"host":"x.test", "path_prefix":"/two"},
                     {"host":"y.test", "path_prefix":""}]
        })).unwrap();
        let invocation = parse(&[
            "secret",
            "edit",
            "--name",
            "fixture",
            "--remove-host",
            "x.test/one",
            "--remove-host",
            "[2001:db8::1]:8443",
            "--add-host",
            "[2001:db8::1]:8443/next",
            "--add-host",
            "x.test/three",
            "--new-value",
        ])
        .unwrap();
        let planned = Changes::from_args(&invocation.args[1..])
            .apply(&live)
            .unwrap()
            .unwrap();
        assert_eq!(
            planned,
            json!({"rules":[{"host":"x.test","path_prefix":"/two"}, {"host":"y.test"},
            {"host":"2001:db8::1","port":8443,"path_prefix":"/next"}, {"host":"x.test","path_prefix":"/three"}]})
        );

        let partial = ["--remove-host".into(), "x.test".into()];
        let error = Changes::from_args(&partial)
            .apply(&live)
            .unwrap_err()
            .to_string();
        assert!(error.contains("must name exactly one whole listed rule"));
        assert!(error.contains("rule=[2001:db8::1]:8443 (every path)\nrule=x.test/one\nrule=x.test/two\nrule=y.test (every path)"));

        let remove_three = [
            "--remove-host",
            "[2001:db8::1]:8443",
            "--remove-host",
            "x.test/one",
            "--remove-host",
            "x.test/two",
        ]
        .map(str::to_owned);
        assert_eq!(
            Changes::from_args(&remove_three).apply(&live).unwrap(),
            Some(json!({"host":"y.test"}))
        );
    }

    #[test]
    fn secret_edit_plans_origin_removals_against_the_list() {
        let live = listed_scope(
            &json!({"kind":"site_login", "origins":["https://x.test", "https://y.test:443"]}),
        )
        .unwrap();
        let invocation = parse(&[
            "secret",
            "edit",
            "--name",
            "fixture",
            "--remove-origin",
            "https://x.test",
            "--add-origin",
            "https://z.test",
        ])
        .unwrap();
        assert_eq!(
            Changes::from_args(&invocation.args[1..])
                .apply(&live)
                .unwrap(),
            Some(json!({"origins":["https://y.test:443", "https://z.test"]}))
        );
        let partial = ["--remove-origin".into(), "https://y.test".into()];
        let error = Changes::from_args(&partial)
            .apply(&live)
            .unwrap_err()
            .to_string();
        assert!(error.contains("origin=https://y.test:443"));

        let remove = ["--remove-origin".into(), "https://y.test:443".into()];
        assert_eq!(
            Changes::from_args(&remove).apply(&live).unwrap(),
            Some(json!({"origin":"https://x.test"}))
        );
    }

    #[test]
    fn secret_edit_first_website_has_a_location_and_uses_either_name_form() {
        for (name, flags, location) in [
            (&["fixture"][..], &[][..], "authorization_bearer"),
            (
                &["--name", "fixture"][..],
                &["--location", "header:X-Key"][..],
                "header:X-Key",
            ),
        ] {
            let mut args = vec!["secret", "edit"];
            args.extend_from_slice(name);
            args.extend(["--add-host", "x.test/one"]);
            args.extend_from_slice(flags);
            let invocation = parse(&args).unwrap();
            let args = &invocation.args[1..];
            assert_eq!(super::super::secret_name(args).unwrap(), "fixture");
            let change = Changes::from_args(args);
            assert_eq!(
                change.apply(&SecretScope::ProgramsOnly).unwrap(),
                Some(json!({"host":"x.test", "path_prefix":"/one", "location":location}))
            );
        }

        let live = listed_scope(&json!({"kind":"agent_api_key", "location":"header:X-Key",
            "host":"x.test"}))
        .unwrap();
        let flags = ["--add-host", "x.test/one", "--location", "header:Other"].map(str::to_owned);
        let error = Changes::from_args(&flags).apply(&live).unwrap_err();
        assert!(matches!(error, CliError::Usage(_)));
        assert!(error
            .to_string()
            .contains("only for adding the first website"));
    }

    #[test]
    fn secret_edit_last_website_is_a_permanent_refusal_for_both_kinds() {
        for (row, flag, value) in [
            (
                json!({"kind":"agent_api_key", "host":"x.test", "location":"header:X-Key"}),
                "--remove-host",
                "x.test",
            ),
            (
                json!({"kind":"site_login", "origin":"https://x.test"}),
                "--remove-origin",
                "https://x.test",
            ),
        ] {
            let args = [flag, value].map(str::to_owned);
            let error = Changes::from_args(&args)
                .apply(&listed_scope(&row).unwrap())
                .unwrap_err()
                .to_string();
            assert!(error.contains("last_website/permanent"), "{error}");
            assert!(error.contains("A saved key needs at least one website. Save a new key instead, or delete this one."), "{error}");
        }
    }

    #[test]
    fn secret_edit_reports_the_same_unusable_key_reason_as_put() {
        let body = agent_secret::SecretError::UnusableKey(UnusableKeyReason::TooShort).body();
        let error = route_reply(RouteCommit::Committed(body)).unwrap_err();
        assert!(error.to_string().contains("This key is too short."));
    }

    #[test]
    fn secret_edit_arguments_never_echo_value_and_help_names_the_live_prompt() {
        for pasted in [
            "fixture-not-a-flag",
            "--new-value=fixture-not-a-flag",
            "--fixture-not-a-flag",
        ] {
            for name in [&["--name", "row"][..], &["row"][..]] {
                let mut args = vec!["secret", "edit"];
                args.extend_from_slice(name);
                args.extend(["--new-value", pasted]);
                let Err(error) = parse(&args) else {
                    panic!("a value was accepted from an argument");
                };
                assert!(!error.to_string().contains("fixture-not-a-flag"));
            }
        }
        assert!(parse(&[
            "secret",
            "edit",
            "--name",
            "row",
            "--remove-host",
            "x.test",
            "(every",
            "path)"
        ])
        .is_ok());
        let help = crate::help_verb("secret edit");
        assert!(help.lines().all(|line| line.chars().count() <= 80));
        assert!(help.contains("The running vault asks you to verify it's you"));
    }
}
