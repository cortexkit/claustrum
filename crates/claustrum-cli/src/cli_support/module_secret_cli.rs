//! Metadata-only operator commands for module-owned secrets.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};

use credentials_core::admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2};
use credentials_core::store::module_secrets::validate_module_secret_name;

use crate::{
    admin_client::{self, RouteCommit},
    cli_support::report::reportln,
    commit_admin, resolver_config, CliError, GlobalArgs,
};

pub(crate) fn bool_flags(verb: &str) -> &'static [&'static str] {
    if verb == "set-aside" {
        &["--json"]
    } else {
        &[]
    }
}

pub(crate) fn value_flags(verb: &str) -> Option<&'static [&'static str]> {
    Some(match verb {
        "list" => &["--module"],
        "delete" => &["--module", "--name", "--confirm"],
        "move" => &["--from", "--to"],
        "put-back" => &["--module", "--name"],
        "set-aside" => &["--module", "--name", "--expected-version"],
        _ => return None,
    })
}

fn parse(args: &[String]) -> Result<(AdminOpBody, Option<String>), CliError> {
    let Some((verb, rest)) = args.split_first() else {
        return Err(CliError::Usage(help_text(None)));
    };
    let flags = value_flags(verb).ok_or_else(|| CliError::Usage(help_text(None)))?;
    let mut values = BTreeMap::new();
    let mut json = false;
    let mut iter = rest.iter();
    while let Some(flag) = iter.next() {
        if bool_flags(verb).contains(&flag.as_str()) && !json {
            json = true;
            continue;
        }
        if !flags.contains(&flag.as_str()) || values.contains_key(flag.as_str()) {
            return Err(CliError::Usage(format!(
                "unexpected or repeated argument for module-secret {verb}\n\n{}",
                help_text(Some(verb))
            )));
        }
        let value = iter
            .next()
            .filter(|value| !value.starts_with("--"))
            .ok_or_else(|| CliError::Usage(format!("{flag} requires a value")))?;
        if !matches!(flag.as_str(), "--confirm" | "--expected-version") {
            validate_module_secret_name(value).map_err(|_| {
                CliError::Usage(format!(
                    "invalid_params: {flag} must match [a-z0-9][a-z0-9._-]{{0,63}}"
                ))
            })?;
        }
        values.insert(flag.as_str(), value.clone());
    }
    let required = |flag| {
        values
            .get(flag)
            .cloned()
            .ok_or_else(|| CliError::Usage(format!("{flag} is required")))
    };
    let v = ADMIN_OP_SCHEMA_V2;
    let op = match verb.as_str() {
        "list" => AdminOpBody::ModuleSecretList {
            v,
            module: values.get("--module").cloned(),
        },
        "delete" => AdminOpBody::ModuleSecretDelete {
            v,
            module: required("--module")?,
            name: required("--name")?,
        },
        "move" => AdminOpBody::ModuleSecretMove {
            v,
            from: required("--from")?,
            to: required("--to")?,
        },
        "put-back" => AdminOpBody::ModuleSecretPutBack {
            v,
            module: required("--module")?,
            name: required("--name")?,
        },
        "set-aside" => AdminOpBody::ModuleSecretSetAside {
            v,
            module: required("--module")?,
            name: required("--name")?,
            expected_version: required("--expected-version")?
                .parse::<u64>()
                .ok()
                .filter(|version| *version != 0)
                .ok_or_else(|| {
                    CliError::Usage("--expected-version must be an integer of at least 1".into())
                })?,
        },
        _ => unreachable!("verb validated above"),
    };
    Ok((op, values.get("--confirm").cloned()))
}

pub fn guard_args(args: &[String]) -> Result<(), CliError> {
    parse(args).map(|_| ())
}

pub fn cmd_module_secret(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let (op, confirm) = parse(args)?;
    if matches!(op, AdminOpBody::ModuleSecretSetAside { .. }) {
        return set_aside(global, &op, args.iter().any(|arg| arg == "--json"));
    }
    if let AdminOpBody::ModuleSecretDelete { module, name, .. } = &op {
        let expected = format!("{module}:{name}");
        if let Some(confirm) = confirm {
            if confirm != expected {
                return Err(CliError::Usage(
                    "confirmation does not match module:name".into(),
                ));
            }
        } else {
            // Piped input must not accidentally authorize deletion; unattended callers
            // must identify the exact item with --confirm instead.
            if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
                return Err(CliError::Usage(
                    "non-terminal delete requires --confirm <module>:<name>".into(),
                ));
            }
            eprint!("Delete module secret {expected}, even if protected? Type {expected}: ");
            std::io::stderr()
                .flush()
                .map_err(|e| CliError::Io(e.to_string()))?;
            let mut answer = String::new();
            std::io::stdin()
                .read_line(&mut answer)
                .map_err(|e| CliError::Io(e.to_string()))?;
            if crate::line_end::cut(&answer) != expected {
                return Err(CliError::Usage(
                    "confirmation does not match module:name".into(),
                ));
            }
        }
    }
    let list = matches!(op, AdminOpBody::ModuleSecretList { .. });
    let put_back = matches!(op, AdminOpBody::ModuleSecretPutBack { .. });
    let result = commit_admin(global, op)?;
    if list {
        reportln!("MODULE\tNAME\tVERSION\tPROTECTED\tSTATE\tUPDATED")?;
        let items = result["items"]
            .as_array()
            .ok_or_else(|| CliError::Io("invalid module-secret list reply".into()))?;
        for item in items {
            reportln!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                item["module"].as_str().unwrap_or(""),
                item["name"].as_str().unwrap_or(""),
                item["version"],
                item["protected"],
                item["state"].as_str().unwrap_or(""),
                item["updated_at_ms"]
            )?;
        }
    } else if put_back {
        match result.get("set_aside") {
            Some(serde_json::Value::String(name)) => {
                println!(
                    "put back Connected Devices identity; set aside current identity as {name}"
                );
            }
            Some(serde_json::Value::Null) => println!("put back Connected Devices identity"),
            _ => return Err(CliError::Io("invalid module-secret put-back reply".into())),
        }
    } else if let Some(moved) = result.get("moved") {
        println!("moved {moved} module secrets");
    } else {
        println!("deleted module secret");
    }
    Ok(())
}

fn set_aside(global: &GlobalArgs, op: &AdminOpBody, json: bool) -> Result<(), CliError> {
    let outcome = global.subc_conn.as_ref().map(|conn| {
        admin_client::commit(
            &global.data_dir,
            &resolver_config(global),
            &global.custody,
            conn,
            op,
            None,
        )
    });
    let (error, code, class) = match outcome {
        Some(RouteCommit::Committed(body)) => {
            if let Some(name) = body["set_aside"].as_str() {
                if json {
                    reportln!("{{\"set_aside\":{}}}", body["set_aside"])?;
                } else {
                    reportln!("set aside Connected Devices identity as {name}")?;
                }
                return Ok(());
            }
            (
                CliError::Io("invalid module-secret set-aside reply".into()),
                "invalid_reply".into(),
                "transient",
            )
        }
        Some(RouteCommit::Refused(message)) => {
            let (code, class) = message
                .split(':')
                .next()
                .and_then(|reason| reason.split_once('/'))
                .filter(|(code, _)| {
                    !code.is_empty() && code.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                })
                .and_then(|(code, class)| match class {
                    "permanent" => Some((code.to_owned(), "permanent")),
                    "transient" => Some((code.to_owned(), "transient")),
                    _ => None,
                })
                .unwrap_or_else(|| ("admin_refused".into(), "permanent"));
            (CliError::route_refused(message), code, class)
        }
        None | Some(RouteCommit::NoLiveModule(_)) => (
            CliError::LocalFailure(
                "start the vault module before setting aside a Connected Devices identity".into(),
            ),
            "approval_unavailable".into(),
            "transient",
        ),
        Some(RouteCommit::VaultClosed(message)) => (
            CliError::VaultClosed(message),
            "vault_locked".into(),
            "transient",
        ),
        Some(RouteCommit::VaultRestarting(message)) => (
            CliError::VaultRestarting(message),
            "approval_unavailable".into(),
            "transient",
        ),
        Some(RouteCommit::LocalFailure(message)) => (
            CliError::LocalFailure(message),
            "local_failure".into(),
            "transient",
        ),
        Some(RouteCommit::Indeterminate(message)) => (
            CliError::RouteIndeterminate(message),
            "indeterminate".into(),
            "transient",
        ),
    };
    if json {
        reportln!("{{\"error\":{{\"code\":\"{code}\",\"class\":\"{class}\"}}}}")?;
        return Err(CliError::Reported(error.exit_code()));
    }
    Err(error)
}

pub fn help_text(verb: Option<&str>) -> String {
    let body = match verb {
        Some("list") => {
            "ck auth module-secret list [--module <id>]\n\
            \n\
            \x20 --module <id>  show only this module (default: all modules)\n\
            \n\
            Columns: module, name, version, protected, state, updated time (epoch ms).\n\
            Sorted by module then name. Values are never printed."
        }
        Some("delete") => {
            "ck auth module-secret delete --module <id> --name <name>\n\
            \x20                            [--confirm <id>:<name>]\n\
            \n\
            \x20 --module <id>          owning module\n\
            \x20 --name <name>          item to delete, including protected items\n\
            \x20 --confirm <id>:<name>  exact confirmation; required without a terminal\n\
            \n\
            Without --confirm, a terminal asks you to type <id>:<name>.\n\
            Missing items are refused as not_found. Values are never printed."
        }
        Some("move") => {
            "ck auth module-secret move --from <old id> --to <new id>\n\
            \n\
            \x20 --from <old id>  source module\n\
            \x20 --to <new id>    destination module\n\
            \n\
            Rename a module's entire secret space in one transaction.\n\
            The source must be nonempty; the destination must be empty and different.\n\
            Corrupt or locked items refuse the whole move. Values are never printed."
        }
        Some("put-back") => {
            "ck auth module-secret put-back --module callosum --name identity.before-<n>\n\
            \n\
            \x20 --module callosum           owning module\n\
            \x20 --name identity.before-<n>  protected identity to put back\n\
            \n\
            Put back a Connected Devices identity, setting aside the current one if any.\n\
            Stop Connected Devices first and put its matching before-<date> folder back.\n\
            Values are never printed."
        }
        Some("set-aside") => {
            "ck auth module-secret set-aside --module callosum --name identity\n\
            \x20                               --expected-version <n> [--json]\n\
            \n\
            \x20 --expected-version <n>  current version (an integer of at least 1)\n\
            \x20 --json                  print one JSON result, including refusals\n\
            \n\
            Set aside the current Connected Devices identity after asking you.\n\
            Every pairing on this computer ends. Values are never printed.\n\
            Requires the running vault; there is no offline confirmation."
        }
        _ => {
            "ck auth module-secret <verb>\n\
            \n\
            \x20 list      list module-secret metadata, optionally for one module\n\
            \x20 delete    delete one item, including a protected item, with confirmation\n\
            \x20 move      move all items to a new module id for a module rename\n\
            \x20 set-aside set aside the current Connected Devices identity\n\
            \x20 put-back  put back a Connected Devices identity that was set aside\n\
            \n\
            Run ck auth help module-secret <verb> for flags. Values are never printed."
        }
    };
    if verb == Some("set-aside") {
        return body.into();
    }
    format!(
        "{body}\n\n\
        Module ids and names match [a-z0-9][a-z0-9._-]{{0,63}}.\n\
        Set-aside requires the running vault. Other verbs may use the offline lease."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_secret_put_back_parses_as_the_signed_operator_body() {
        let args = [
            "put-back",
            "--module",
            "callosum",
            "--name",
            "identity.before-1",
        ]
        .map(str::to_owned);
        let (op, confirm) = parse(&args).unwrap();
        assert!(confirm.is_none());
        assert_eq!(
            serde_json::to_value(op).unwrap(),
            serde_json::json!({
                "v": ADMIN_OP_SCHEMA_V2,
                "op":"admin.module_secret_put_back",
                "module":"callosum",
                "name":"identity.before-1",
            })
        );
    }

    #[test]
    fn module_secret_set_aside_requires_a_positive_version_in_its_signed_body() {
        let mut args = [
            "set-aside",
            "--module",
            "callosum",
            "--name",
            "identity",
            "--json",
        ]
        .map(str::to_owned)
        .to_vec();
        assert!(parse(&args).is_err());
        args.extend(["--expected-version".into(), "0".into()]);
        assert!(parse(&args).is_err());
        *args.last_mut().unwrap() = "1".into();
        assert_eq!(
            serde_json::to_value(parse(&args).unwrap().0).unwrap(),
            serde_json::json!({
                "v": ADMIN_OP_SCHEMA_V2,
                "op": "admin.module_secret_set_aside",
                "module": "callosum",
                "name": "identity",
                "expected_version": 1,
            })
        );
    }
}
