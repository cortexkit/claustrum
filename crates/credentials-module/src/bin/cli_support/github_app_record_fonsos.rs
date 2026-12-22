//! `ck auth github-app record-fonsos`: record which Fonso each hand-saved GitHub App
//! belongs to, as the active signed bot permission policy already states it.
use std::io::IsTerminal;
use std::process::ExitCode;

use credentials_core::admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V1};
use dialoguer::Confirm;
use serde::Deserialize;
use serde_json::Value;

use crate::{commit_admin, CliError, GlobalArgs};

pub(super) const SWITCHES: &[&str] = &["--dry-run", "--json", "--yes"];

pub(super) const HELP: &str = "ck auth github-app record-fonsos [--dry-run] [--json] [--yes]\n\n\
\x20 --dry-run  show what would be recorded; write nothing\n\
\x20 --json     print the report as one JSON object\n\
\x20 --yes      record without asking; required without a terminal\n\n\
NOTES\n\
A Fonso is your long-lived AI partner. `ck auth github-app create` records\n\
which Fonso an App belongs to; an App saved by hand has none recorded. This\n\
fills in the missing ones from the active signed bot permission policy, which\n\
already pairs each App with one Fonso. You need it before\n\
`ck auth policy migrate dry-run`, and before moving a Fonso with such an App\n\
to another computer.\n\
A recorded Fonso is never replaced. An App that cannot be recorded is listed\n\
with the reason, and the others are still recorded. Exit 1 if any is refused.\n\
Works through the running vault, or offline under its lease.";

#[derive(Deserialize)]
struct Report {
    dry_run: bool,
    recorded: usize,
    already_recorded: usize,
    refused: usize,
    apps: Vec<App>,
}

#[derive(Deserialize)]
struct App {
    credential_id: String,
    agent: String,
    outcome: String,
    reason: Option<String>,
    conflicts_with: Option<String>,
}

pub(super) fn cmd(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    for (index, arg) in args.iter().enumerate() {
        if !SWITCHES.contains(&arg.as_str()) || args[..index].contains(arg) {
            return Err(CliError::Usage(format!(
                "unexpected or repeated argument '{}'\n\n{HELP}",
                arg.escape_debug()
            )));
        }
    }
    let has = |flag: &str| args.iter().any(|arg| arg == flag);
    let (dry_run, yes) = (has("--dry-run"), has("--yes"));
    if !dry_run && !yes {
        // Piped input must not answer the question by accident.
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err(CliError::Usage(
                "non-terminal record-fonsos requires --yes; check it with --dry-run first".into(),
            ));
        }
        let (_, plan) = send(global, true)?;
        eprint!("{}", render(&plan));
        if plan.recorded > 0
            && !Confirm::new()
                .with_prompt("Record these Fonsos?")
                .default(false)
                .interact()
                .map_err(|error| CliError::Io(format!("could not confirm: {error}")))?
        {
            eprintln!("Nothing was recorded.");
            return Ok(());
        }
    }
    let (value, report) = send(global, dry_run)?;
    if has("--json") {
        println!("{value}");
    } else {
        print!("{}", render(&report));
    }
    if report.refused > 0 {
        return Err(CliError::Reported(ExitCode::FAILURE));
    }
    Ok(())
}

fn send(global: &GlobalArgs, dry_run: bool) -> Result<(Value, Report), CliError> {
    let value = commit_admin(
        global,
        AdminOpBody::GitHubAppRecordFonsos {
            v: ADMIN_OP_SCHEMA_V1,
            dry_run,
        },
    )
    .map_err(explain_refusal)?;
    let report = Report::deserialize(&value)
        .map_err(|error| CliError::Io(format!("invalid record-fonsos report: {error}")))?;
    if report.dry_run != dry_run {
        return Err(CliError::Io(
            "the vault answered record-fonsos with the wrong kind of report".into(),
        ));
    }
    Ok((value, report))
}

/// The refusals of the whole command, each with what to do about it.
fn explain_refusal(error: CliError) -> CliError {
    let text = error.to_string();
    let hint = [
        (
            "policy_frozen",
            "A move of bot permissions to fleet grants is in progress. Finish it, or run\n\
             `ck auth policy migrate cancel`, then try again.",
        ),
        (
            "grants_mode",
            "Bot permissions already moved to fleet grants, so no signed policy is in use.",
        ),
        (
            "policy_not_converged",
            "Check `ck auth policy list` and `ck auth manifest list`, and wait until every\n\
             computer reports a signed policy.",
        ),
        (
            "policy_unavailable",
            "The active policy is not signed by this vault's current policy key. Check\n\
             `ck auth policy-root show` and `ck auth policy list`.",
        ),
    ]
    .into_iter()
    .find_map(|(code, hint)| text.contains(code).then_some(hint));
    match hint {
        Some(hint) => error.with_hint(hint.into()),
        None => error,
    }
}

fn render(report: &Report) -> String {
    let mut out = String::new();
    let mut section = |title: &str, count: usize, outcome: &str| {
        out.push_str(&format!("{title}: {count}\n"));
        // An App that already has its owner needs no attention, so only count those.
        for app in report
            .apps
            .iter()
            .filter(|app| app.outcome == outcome && outcome != "already_recorded")
        {
            out.push_str(&format!(
                "  {}, Fonso {}{}\n",
                app.credential_id.escape_debug(),
                app.agent.escape_debug(),
                app.reason
                    .as_deref()
                    .map(|reason| format!(
                        "\n    {reason}: {}",
                        explain(reason, app.conflicts_with.as_deref())
                    ))
                    .unwrap_or_default()
            ));
        }
    };
    let recorded = if report.dry_run {
        "would be recorded"
    } else {
        "recorded"
    };
    section(recorded, report.recorded, "recorded");
    section(
        "already recorded",
        report.already_recorded,
        "already_recorded",
    );
    section("refused", report.refused, "refused");
    out
}

fn explain(reason: &str, conflicts_with: Option<&str>) -> String {
    let other = conflicts_with.unwrap_or("another one").escape_debug();
    match reason {
        "owner_differs" => {
            format!("this App is already recorded for Fonso {other}, and that is kept")
        }
        "agent_has_other_app" => format!("this Fonso already has the App {other}"),
        "app_missing" => "this vault has no such App".into(),
        "app_not_active" => "the App is not active in this vault".into(),
        "app_identity_missing" => {
            "the App's id and slug are not known yet; let the vault refresh it once".into()
        }
        "app_install_pending" => "GitHub has not confirmed the App's installation".into(),
        "app_key_unusable" => "the App's private key or client id is missing or unusable".into(),
        "agent_invalid" => "the policy names a Fonso by something other than its id".into(),
        "agent_move_in_progress" => "the Fonso is being moved; try again when it is done".into(),
        "agent_held_elsewhere" => "this Fonso now lives on another computer".into(),
        "policy_app_has_two_agents" => "the policy names two Fonsos for this App".into(),
        "policy_agent_has_two_apps" => "the policy names two Apps for this Fonso".into(),
        _ => "the vault refused this App".into(),
    }
}
