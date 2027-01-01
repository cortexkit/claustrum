//! Operator status and reconciliation of the vault's own GitHub relay key.

use crate::{cli_support::report::reportln, commit_admin, CliError, GlobalArgs};
use credentials_core::{
    admin_ops::{AdminOpBody, RelayKeyAction, RelayKeyArgs},
    store::RelaySource,
    valid_ulid,
};
use serde_json::Value;
use std::process::ExitCode;

pub(crate) const HELP: &str = "ck auth relay-key <source> ensure|replace|status [--json]\n\
    \n\
    Show or repair this computer's key for GitHub events. Sources: github and\n\
    github-apps. This command is for ck account relay and for support.\n\
    \n\
    ensure   Look for a good own key and make one if needed.\n\
    replace  End this computer's own key and make a new one.\n\
    status   Read what the running vault already knows; make no network call.\n\
    \n\
    The vault never asks for approval or prints the key. A look waits at most\n\
    60 seconds. --json prints one result object, including on exit 4 or 1.\n\
    \n\
    Exit  State or reason\n\
       0  own, off\n\
       4  waiting, unreachable, limit\n\
       1  no_account, not_declared, not_connected, refused\n";

fn parse(args: &[String]) -> Result<(RelayKeyArgs, bool), CliError> {
    let invalid = || {
        CliError::Usage(
            "usage: ck auth relay-key <github|github-apps> ensure|replace|status [--json]".into(),
        )
    };
    let mut operands = args
        .iter()
        .map(String::as_str)
        .filter(|arg| *arg != "--json");
    let source = match operands.next() {
        Some("github") => RelaySource::Github,
        Some("github-apps") => RelaySource::GithubApps,
        _ => return Err(invalid()),
    };
    let action = match operands.next() {
        Some("ensure") => RelayKeyAction::Ensure,
        Some("replace") => RelayKeyAction::Replace,
        Some("status") => RelayKeyAction::Status,
        _ => return Err(invalid()),
    };
    let json = args.iter().filter(|arg| arg.as_str() == "--json").count();
    if operands.next().is_some() || json > 1 {
        return Err(invalid());
    }
    Ok((
        RelayKeyArgs {
            v: 1,
            source,
            action,
        },
        json == 1,
    ))
}

pub(crate) fn guard_args(args: &[String]) -> Result<(), CliError> {
    parse(args).map(|_| ())
}

pub(crate) fn cmd(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let (args, json) = parse(args)?;
    if global.subc_conn.is_none() {
        return Err(CliError::Usage("relay-key needs the running vault".into()));
    }
    let result = commit_admin(global, AdminOpBody::RelayKey(args))?;
    let (line, exit) = render(args.source, &result, json)
        .ok_or_else(|| CliError::Io("invalid relay-key reply".into()))?;
    reportln!("{line}")?;
    if exit == 0 {
        Ok(())
    } else {
        Err(CliError::Reported(ExitCode::from(exit)))
    }
}

fn render(source: RelaySource, result: &Value, json: bool) -> Option<(String, u8)> {
    let fields = result.as_object()?;
    if result["v"] != 1 || result["source"].as_str()? != source.as_str() {
        return None;
    }
    let shared = result["shared"].as_bool()?;
    let (description, exit) = match result["state"].as_str()? {
        "own" if fields.len() == 5 => {
            let id = result["credential_id"]
                .as_str()
                .filter(|id| valid_ulid(id))?;
            (format!("this computer's key is ready ({id})"), 0)
        }
        "off" if fields.len() == 4 => ("switched off for the account".into(), 0),
        state @ ("shared_only" | "none")
            if fields.len() == 5 && shared == (state == "shared_only") =>
        {
            let (why, code) = match result["reason"].as_str()? {
                "waiting" => ("waiting for the next look", 4),
                "unreachable" => ("the relay or account could not be reached", 4),
                "limit" => ("the relay has no room for another key yet", 4),
                "no_account" => ("this computer is not signed in to an account", 1),
                "not_declared" => ("Service Connections has not asked for its own key", 1),
                "not_connected" => ("the source is not connected", 1),
                "refused" => ("the account service or relay refused the request", 1),
                _ => return None,
            };
            let state = if shared {
                "using the shared key"
            } else {
                "no usable key"
            };
            (format!("{state}: {why}"), code)
        }
        _ => return None,
    };
    let line = if json {
        serde_json::to_string(result).ok()?
    } else {
        format!("{}: {description}", source.as_str())
    };
    Some((line, exit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn relay_key_args_are_checked_before_vault_access() {
        for args in [
            "relay-key github status --json",
            "relay-key github-apps ensure",
            "relay-key github replace",
        ] {
            assert!(
                crate::parse_invocation(args.split_ascii_whitespace().map(str::to_owned).collect())
                    .is_ok(),
                "valid relay-key arguments refused: {args}"
            );
        }
        assert_eq!(
            crate::requested_help(&["relay-key".into(), "--help".into()])
                .unwrap()
                .unwrap(),
            HELP
        );
        for args in [
            "relay-key github",
            "relay-key other status",
            "relay-key github rotate",
            "relay-key github status --json --json",
            "relay-key github status ckwr_synthetic-secret",
        ] {
            let error =
                crate::parse_invocation(args.split_ascii_whitespace().map(str::to_owned).collect())
                    .unwrap_err();
            assert!(!error.to_string().contains("ckwr_synthetic-secret"));
        }
        assert!(HELP.lines().all(|line| line.len() <= 80));
    }

    #[test]
    fn relay_key_json_uses_all_exit_codes_and_refuses_a_secret_in_any_field() {
        let source = RelaySource::Github;
        let own = json!({"v":1,"source":"github","state":"own","shared":true,"credential_id":"01J00000000000000000000005"});
        assert_eq!(render(source, &own, true), Some((own.to_string(), 0)));
        let off = json!({"v":1,"source":"github","state":"off","shared":true});
        assert_eq!(render(source, &off, true), Some((off.to_string(), 0)));
        for (reason, exit) in [
            ("limit", 4),
            ("waiting", 4),
            ("unreachable", 4),
            ("no_account", 1),
            ("not_declared", 1),
            ("not_connected", 1),
            ("refused", 1),
        ] {
            let row =
                json!({"v":1,"source":"github","state":"none","shared":false,"reason":reason});
            assert_eq!(render(source, &row, true), Some((row.to_string(), exit)));
        }
        let mut bad = own.clone();
        bad["credential_id"] = json!("ckwr_synthetic-secret");
        assert!(render(source, &bad, true).is_none());
        let mut bad = own;
        bad["payload"] = json!("ckwr_synthetic-secret");
        assert!(render(source, &bad, true).is_none());
    }

    #[test]
    fn relay_key_cli_wire_recording() {
        let id = "01J00000000000000000000005";
        let mut recording = String::new();
        for (action, row) in [
            (
                "ensure",
                json!({"v":1,"source":"github","state":"own","shared":true,"credential_id":id}),
            ),
            (
                "status",
                json!({"v":1,"source":"github","state":"off","shared":true}),
            ),
            (
                "replace",
                json!({"v":1,"source":"github","state":"shared_only","shared":true,"reason":"limit"}),
            ),
            (
                "ensure",
                json!({"v":1,"source":"github","state":"none","shared":false,"reason":"not_declared"}),
            ),
        ] {
            let (line, exit) = render(RelaySource::Github, &row, true).unwrap();
            recording.push_str(&format!("{}\n", json!({"argv":["relay-key","github",action,"--json"],"exit":exit,"stdout":format!("{line}\n")})));
        }
        const RELATIVE: &str = "../credentials-module/tests/fixtures/relay-own-key-v1/cli.jsonl";
        if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
            std::fs::write(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(RELATIVE),
                &recording,
            )
            .unwrap();
        } else {
            assert_eq!(
                recording,
                include_str!(
                    "../../../credentials-module/tests/fixtures/relay-own-key-v1/cli.jsonl"
                )
            );
        }
    }
}
