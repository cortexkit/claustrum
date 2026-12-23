//! Generate and publish agent policies through the master-key admin surface.
use crate::{commit_admin, CliError, GlobalArgs};
use credentials_core::admin_ops::{
    AdminOpBody, AgentPolicyMigrateDryRunArgs, AgentPolicyMigrationArgs, ADMIN_OP_SCHEMA_V2,
    ADMIN_OP_SCHEMA_V3,
};
use credentials_core::agent_policy::AgentPolicyEnvelope;
use credentials_core::gh_manifest::ManifestValue;
use credentials_core::store::{MigrationStatus, MigrationWithdrawalRetry};
use std::fmt::Write as _;
use std::path::Path;

use super::manifest_cli::{
    nothing_to_sign, positive_version, publish_envelope, value, write_private_file, SIGNING_HELP,
};

pub(crate) fn value_flags(verb: &str) -> Option<&'static [&'static str]> {
    Some(match verb {
        "sign" => &["--file", "--manifest-version", "--approver"],
        "list" => &[],
        "export" => &["--version"],
        "derive" => &[
            "--manifest-version",
            "--identities",
            "--out",
            "--rules-release",
        ],
        _ => return None,
    })
}

pub fn guard_args(args: &[String]) -> Result<(), CliError> {
    let Some((verb, rest)) = args.split_first() else {
        return Err(CliError::Usage(help_text(None)));
    };
    if verb == "migrate" {
        return match rest {
            [verb] if crate::command_paths::children("policy migrate").contains(&verb.as_str()) => {
                Ok(())
            }
            [verb, json] if matches!(verb.as_str(), "dry-run" | "status") && json == "--json" => {
                Ok(())
            }
            _ => Err(CliError::Usage(help_text(Some("migrate")))),
        };
    }
    let flags = value_flags(verb).ok_or_else(|| CliError::Usage(help_text(None)))?;
    let mut seen = std::collections::HashSet::new();
    for pair in rest.chunks(2) {
        let flag = &pair[0];
        if !flags.contains(&flag.as_str()) || !seen.insert(flag.as_str()) {
            return Err(CliError::Usage(format!(
                "unexpected or repeated argument '{flag}'\n\n{}",
                help_text(Some(verb))
            )));
        }
        if pair.len() != 2 || pair[1].is_empty() || pair[1].starts_with("--") {
            return Err(CliError::Usage(format!("{flag} requires a value")));
        }
    }
    for flag in flags {
        if *flag != "--rules-release" && !seen.contains(flag) {
            return Err(CliError::Usage(format!(
                "missing {flag}\n\n{}",
                help_text(Some(verb))
            )));
        }
    }
    if flags.contains(&"--manifest-version") {
        positive_version(rest, "--manifest-version")?;
    }
    if flags.contains(&"--version") {
        positive_version(rest, "--version")?;
    }
    Ok(())
}

pub fn cmd_policy(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    guard_args(args)?;
    let (verb, rest) = args.split_first().unwrap();
    let v = ADMIN_OP_SCHEMA_V2;
    let op = match verb.as_str() {
        "sign" => AdminOpBody::AgentPolicySign {
            v,
            policy_bytes: read_text(&value(rest, "--file"))?,
            manifest_version: positive_version(rest, "--manifest-version")?,
            approver: value(rest, "--approver"),
        },
        "list" => AdminOpBody::AgentPolicyList { v },
        "migrate" => match rest[0].as_str() {
            "dry-run" => AdminOpBody::AgentPolicyMigrateDryRun(AgentPolicyMigrateDryRunArgs { v }),
            "status" => AdminOpBody::AgentPolicyMigrateStatus(AgentPolicyMigrationArgs { v }),
            "start" => AdminOpBody::AgentPolicyMigrateStart(AgentPolicyMigrationArgs { v }),
            "cancel" => AdminOpBody::AgentPolicyMigrateCancel(AgentPolicyMigrationArgs { v }),
            _ => unreachable!(),
        },
        "export" => AdminOpBody::AgentPolicyExport {
            v,
            version: positive_version(rest, "--version")?,
        },
        "derive" => {
            let text = read_text(&value(rest, "--identities"))?;
            let invalid = || {
                CliError::Usage(
                    "identities must be a JSON object mapping Fonsos to GitHub App credential IDs"
                        .into(),
                )
            };
            let ManifestValue::Object(entries) =
                serde_json::from_str(&text).map_err(|_| invalid())?
            else {
                return Err(invalid());
            };
            let identities = entries
                .into_iter()
                .map(|(agent, id)| match id {
                    ManifestValue::String(id) => Ok((agent, id)),
                    _ => Err(invalid()),
                })
                .collect::<Result<_, _>>()?;
            let rules_release =
                rest.as_chunks::<2>().0.iter().find_map(|[flag, release]| {
                    (flag == "--rules-release").then(|| release.clone())
                });
            AdminOpBody::AgentPolicyDerive {
                v: if rules_release.is_some() {
                    ADMIN_OP_SCHEMA_V3
                } else {
                    v
                },
                manifest_version: positive_version(rest, "--manifest-version")?,
                identities,
                rules_release,
            }
        }
        _ => unreachable!(),
    };
    let signs = matches!(verb.as_str(), "sign" | "derive")
        || (verb == "migrate" && matches!(rest[0].as_str(), "dry-run" | "start"));
    let result = commit_admin(global, op);
    let result = if signs {
        result.map_err(nothing_to_sign)?
    } else {
        result?
    };
    if verb == "migrate" && rest[0] == "status" && rest.len() == 1 {
        let status: MigrationStatus = serde_json::from_value(result)
            .map_err(|error| CliError::Io(format!("invalid policy migration status: {error}")))?;
        print!("{}", render_migration_status(&status));
        return Ok(());
    }
    if verb == "migrate" && rest[0] == "dry-run" {
        let ready = result["ready"].as_bool().ok_or_else(|| {
            CliError::Io("policy migrate dry-run returned no readiness result".into())
        })?;
        let report = if rest.last().is_some_and(|arg| arg == "--json") {
            serde_json::to_string(&result)
        } else {
            serde_json::to_string_pretty(&result)
        }
        .expect("JSON admin result");
        println!("{report}");
        return if ready {
            Ok(())
        } else {
            Err(CliError::PolicyMigrationNotReady)
        };
    }
    if verb == "derive" {
        let text = result
            .as_str()
            .ok_or_else(|| CliError::Io("policy derive returned no policy text".into()))?;
        let path = value(rest, "--out");
        // Give a filename without a directory an explicit parent for sync after rename.
        let destination = Path::new(&path);
        let destination = if destination.components().count() == 1 {
            Path::new(".").join(destination)
        } else {
            destination.to_path_buf()
        };
        return write_private_file(&destination, text.as_bytes())
            .map_err(|error| CliError::Io(format!("{path}: {error}")));
    }
    let publication = match verb.as_str() {
        "sign" => Some((
            result["version"].as_i64().ok_or_else(|| {
                CliError::Io(
                    "policy sign returned no stored version; use policy list and export".into(),
                )
            })?,
            &result["envelope"],
        )),
        "export" => Some((positive_version(rest, "--version")?, &result)),
        _ => None,
    };
    if let Some((version, envelope)) = publication {
        let publish = || {
            let envelope: AgentPolicyEnvelope = serde_json::from_value(envelope.clone())?;
            publish_envelope(&global.data_dir.join("signed-policies"), version, &envelope)
        };
        publish().map_err(|error| CliError::Io(format!(
            "policy version {version} is stored, but its envelope file could not be written: {error}; recover with `ck auth policy export --version {version}`"
        )))?;
    }
    println!(
        "{}",
        serde_json::to_string(&result).expect("JSON admin result")
    );
    Ok(())
}

fn render_migration_status(status: &MigrationStatus) -> String {
    let version = status.policy_version.map(|version| version.to_string());
    let mut text = format!("phase: {}\n", status.phase);
    for (field, value) in [
        ("policy version", version.as_deref()),
        ("policy sha256", status.policy_sha256.as_deref()),
        ("grant id", status.grant_id.as_deref()),
        ("filing", status.filing.as_deref()),
        ("card state", status.card_state.as_deref()),
        ("delivery state", status.delivery_state.as_deref()),
    ] {
        writeln!(text, "{field}: {}", value.unwrap_or("-")).expect("write to String");
    }
    writeln!(text, "withdrawals:").expect("write to String");
    for entry in &status.withdrawals {
        let w = &entry.withdrawal;
        let result = match entry.retry_result {
            Some(MigrationWithdrawalRetry::Withdrawn) => "withdrawn",
            Some(MigrationWithdrawalRetry::RetryFailed) => "retry failed",
            None => "not attempted",
        };
        writeln!(
            text,
            "  {}, card {}, drop after {} ms: {result}",
            w.grant_id,
            w.card_id.as_deref().unwrap_or("unknown"),
            w.drop_after_ms
        )
        .expect("write to String");
    }
    writeln!(text, "other digests:").expect("write to String");
    for entry in &status.other_digests {
        writeln!(text, "  {}: {}", entry.digest, entry.delivery_state).expect("write to String");
    }
    text
}

fn read_text(path: &str) -> Result<String, CliError> {
    std::fs::read_to_string(path).map_err(|error| CliError::Io(format!("{path}: {error}")))
}

pub fn help_text(verb: Option<&str>) -> String {
    let page = match verb {
        Some("migrate") => return format!("ck auth policy migrate <verb>\n\n  dry-run [--json]  check whether the signed policy fits grants\n  start             freeze the signed policy and file its approval card\n  status [--json]   show the batch, delivery and pending withdrawals\n  cancel            retire a frozen batch and withdraw its card\n\n{SIGNING_HELP}\nRun ck auth help policy migrate <verb> for that verb's page."),
        Some("migrate dry-run") => return format!("ck auth policy migrate dry-run [--json]\n\n  --json  print the dry-run report as one JSON object\n\nNOTES\nCheck whether the signed policy fits grants without writing or filing a card.\nUse the master-key admin path. An offline run has no fleet machine identity.\nExit 0 if ready, or 1 if not ready.\n{SIGNING_HELP}"),
        Some("migrate start") => return format!("ck auth policy migrate start\n\nFreeze the signed policy and file an approval card, or resume a frozen batch.\nRequires the running vault and the master key. Check the frozen version with\nck auth policy migrate status before approving. If the batch has closed,\ncancel it before starting again.\n{SIGNING_HELP}"),
        Some("migrate status") => return "ck auth policy migrate status [--json]\n\n  --json  print the migration status as one JSON object\n\nShow the frozen policy, card, signed record and withdrawal states.\nThe running vault retries withdrawal of known cards for cancelled batches.\nAn offline read shows the stored status without contacting the card service.\nBoth paths require the master key.".into(),
        Some("migrate cancel") => return "ck auth policy migrate cancel\n\nRetire a frozen batch and try to withdraw its card. Cancel cannot undo a\ncompleted switch. Requires the running vault and the master key.".into(),
        Some("sign") => "ck auth policy sign --file <policy.json> --manifest-version <M>\n  --approver <name>\n\n  --file <policy.json>    exact canonical policy bytes to approve and sign\n  --manifest-version <M>  newest stored manifest (must be unpaired)\n  --approver <name>       approver recorded in the audit chain\n\nNOTES\nApproval, signing and retention commit before the envelope file is written.",
        Some("list") => "ck auth policy list\n\nNOTES\nPrint JSON policies in ascending order, with the head and active versions.\nThe active policy is paired with the ready manifest.",
        Some("export") => "ck auth policy export --version <P>\n\n  --version <P>  stored policy version whose envelope file is rewritten\n\nNOTES\nExport signs nothing and works for inactive versions.",
        Some("derive") => "ck auth policy derive --manifest-version <M> --identities <file>\n  --out <policy.json> [--rules-release <release>]\n\n  --manifest-version <M>     newest stored manifest (must be unpaired)\n  --identities <file>        JSON map of Fonso names to github_app:<slug> IDs\n  --out <policy.json>        write the unsigned canonical policy on success\n  --rules-release <release>  use all GitHub rules from an embedded release\n\nNOTES\nWithout this flag, derive keeps the head's rules or uses the default.\nDerive writes no vault or audit row.",
        _ => "ck auth policy <verb> [flags]\n\n  --file <policy.json>    sign: exact canonical policy bytes\n  --manifest-version <M>  sign or derive: newest unpaired manifest\n  --approver <name>       sign: who approves those bytes\n  --version <P>           export: stored policy version to recover\n  --identities <file>     derive: JSON map of Fonso names to App IDs\n  --out <policy.json>     derive: output file\n  --rules-release <release>  derive: select an embedded GitHub rules release\n\nNOTES\nVerbs: sign, list, export, derive, migrate.\nRun ck auth help policy <verb> for that verb's page.",
    };
    let old_vaults_only = match verb {
        Some("list" | "export") => String::new(),
        _ => format!("{SIGNING_HELP}\n"),
    };
    format!("{page}\n{old_vaults_only}Commands use the master-key admin path. Migrate start and cancel need the\nrunning vault; other commands also work under the offline lease.\nSign and export write signed-policies/v<P>-envelope.json at mode 0600\nthrough a temporary file and rename. Recover a lost envelope with export.")
}
