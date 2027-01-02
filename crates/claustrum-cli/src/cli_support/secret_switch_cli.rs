//! `ck auth secret switch dry-run|status|start`: move this vault's secret permissions
//! from forwarding to device-signed fleet records, through the master-key admin path.
//!
//! `dry-run` and `start` need the running vault: its readiness checks read Approvals,
//! Connected Devices, Agents and Projects and the sync writer's state. `status` reads
//! only the store, so it also works under the offline lease. `start` cannot be undone,
//! so it shows the dry run's plan and asks first; without a terminal it needs `--yes`.
use std::io::{IsTerminal, Write as _};

use claustrum_outbound::switch_readers::READERS;
use credentials_core::admin_ops::{
    AdminOpBody, SecretSwitchArgs, SecretSwitchStatusArgs, ADMIN_OP_SCHEMA_V2,
};
use credentials_core::store::fleet_records::{AutomaticSwitchHold, AutomaticSwitchState};
use serde_json::Value;

use super::report::{self, reportln};
use crate::{admin_client, commit_admin, resolver_config, store_path, CliError, GlobalArgs};

const CONFIRM_READER: &str = "--confirm-reader";

/// The flags each `secret switch` verb takes, as (value flags, switches), for the
/// argument scanner; `None` for any other path.
pub(crate) fn flag_spec(path: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match path {
        "secret switch dry-run" => (&[CONFIRM_READER], &["--json"]),
        "secret switch start" => (&[CONFIRM_READER], &["--json", "--yes"]),
        "secret switch status" => (&[], &["--json"]),
        _ => return None,
    })
}

/// Refuse a missing or unknown verb, a flag the verb does not take, a repeated switch,
/// or a reader id the vault does not list. `args` follows `switch`.
pub(crate) fn guard_args(args: &[String]) -> Result<(), CliError> {
    let Some((verb, rest)) = args.split_first() else {
        return Err(CliError::Usage(help_text("secret switch")));
    };
    let path = format!("secret switch {verb}");
    let Some((values, switches)) = flag_spec(&path) else {
        return Err(CliError::Usage(help_text("secret switch")));
    };
    let usage = |message: String| CliError::Usage(format!("{message}\n\n{}", help_text(&path)));
    let mut seen = Vec::new();
    let mut tokens = rest.iter();
    while let Some(token) = tokens.next() {
        if values.contains(&token.as_str()) {
            let Some(id) = tokens.next() else {
                return Err(usage(format!("{token} requires a value")));
            };
            if !READERS.iter().any(|(known, _)| known == id) {
                return Err(usage(format!(
                    "{token} takes one of: {}",
                    READERS.map(|(id, _)| id).join(", ")
                )));
            }
        } else if switches.contains(&token.as_str()) && !seen.contains(&token) {
            seen.push(token);
        } else {
            return Err(usage(format!(
                "unexpected or repeated argument '{}' for '{path}'",
                token.escape_debug()
            )));
        }
    }
    Ok(())
}

pub fn cmd_switch(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    guard_args(args)?;
    let (verb, rest) = args.split_first().expect("guarded");
    let json = rest.iter().any(|arg| arg == "--json");
    let readers: Vec<String> = rest
        .windows(2)
        .filter(|pair| pair[0] == CONFIRM_READER)
        .map(|pair| pair[1].clone())
        .collect();
    match verb.as_str() {
        "status" => {
            let status = commit_admin(
                global,
                AdminOpBody::SecretSwitchStatus(SecretSwitchStatusArgs {
                    v: ADMIN_OP_SCHEMA_V2,
                }),
            )?;
            write_read_only_report(&status, json, render_status)?;
            let waiting = credentials_core::usable::open_store_read_only(&store_path(global))
                .ok()
                .filter(|_| !json)
                .and_then(|db| automatic_move_line(&db, Some(global)));
            if let Some(line) = waiting {
                reportln!("{line}")?;
            }
            Ok(())
        }
        "dry-run" => {
            let report = dry_run(global, readers)?;
            write_read_only_report(&report, json, render_plan)?;
            ready(&report)
        }
        _ => {
            let yes = rest.iter().any(|arg| arg == "--yes");
            let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
            if !yes && !interactive {
                return Err(CliError::Usage(
                    "non-terminal start requires --yes; read ck auth secret switch dry-run first"
                        .into(),
                ));
            }
            let plan = dry_run(global, readers.clone())?;
            eprint!("{}", render_plan(&plan));
            ready(&plan)?;
            if !yes && !confirm()? {
                return Err(CliError::Usage("switch cancelled; nothing changed".into()));
            }
            let reply = commit_admin(
                global,
                AdminOpBody::SecretSwitchStart(SecretSwitchArgs {
                    v: ADMIN_OP_SCHEMA_V2,
                    confirmed_readers: readers,
                }),
            )
            .map_err(explain_refusal)?;
            if json {
                write_json(&reply)
            } else {
                print!("{}", render_started(&reply));
                Ok(())
            }
        }
    }
}

fn dry_run(global: &GlobalArgs, readers: Vec<String>) -> Result<Value, CliError> {
    commit_admin(
        global,
        AdminOpBody::SecretSwitchDryRun(SecretSwitchArgs {
            v: ADMIN_OP_SCHEMA_V2,
            confirmed_readers: readers,
        }),
    )
}

enum LiveReadiness {
    Clear,
    Switched,
    Blocked(Value),
    Unchecked(String),
}

/// Ask the running vault about its readiness, confirming the readers for its own move.
fn running_vault_readiness(global: &GlobalArgs) -> LiveReadiness {
    let op = AdminOpBody::SecretSwitchDryRun(SecretSwitchArgs {
        v: ADMIN_OP_SCHEMA_V2,
        confirmed_readers: READERS.iter().map(|(id, _)| (*id).to_owned()).collect(),
    });
    let Some(connection) = global.subc_conn.as_deref() else {
        return LiveReadiness::Unchecked("no connection to the running vault".into());
    };
    live_readiness(admin_client::commit(
        &global.data_dir,
        &resolver_config(global),
        &global.custody,
        connection,
        &op,
        None,
    ))
}

fn live_readiness(outcome: admin_client::RouteCommit) -> LiveReadiness {
    use admin_client::RouteCommit;
    match outcome {
        RouteCommit::Committed(mut report) => match report["ready"].as_bool() {
            Some(true) if report.get("refusal").is_some_and(Value::is_null) => LiveReadiness::Clear,
            Some(false) if report["refusal"]["code"].as_str().is_some() => {
                let refusal = report["refusal"].take();
                if refusal["code"] == "already_switched" {
                    LiveReadiness::Switched
                } else if matches!(
                    refusal["code"].as_str(),
                    Some("store_error" | "apps_unreadable")
                ) {
                    LiveReadiness::Unchecked(explain(text(&refusal["code"]), &refusal))
                } else if waits_for(&refusal) {
                    LiveReadiness::Blocked(refusal)
                } else {
                    // The readiness checks passed. Only the plan for the command failed,
                    // and the vault's own move doesn't need it.
                    LiveReadiness::Clear
                }
            }
            _ => LiveReadiness::Unchecked(
                "secret switch dry-run returned no readiness result".into(),
            ),
        },
        RouteCommit::NoLiveModule(reason)
        | RouteCommit::VaultRestarting(reason)
        | RouteCommit::VaultClosed(reason)
        | RouteCommit::Refused(reason)
        | RouteCommit::LocalFailure(reason)
        | RouteCommit::Indeterminate(reason) => LiveReadiness::Unchecked(reason),
    }
}

/// Whether something outside the vault can keep it from moving, now or when the vault itself
/// is ready, or keep the person's own command from moving it.
fn asks_the_running_vault(state: AutomaticSwitchState) -> bool {
    match state {
        AutomaticSwitchState::Switched => false,
        AutomaticSwitchState::Held(AutomaticSwitchHold::PermissionsHeld { .. }) => true,
        AutomaticSwitchState::Held(hold) => hold.ends_by_itself(),
        AutomaticSwitchState::Clear => true,
    }
}

/// Whether the vault waits for what `refusal` names. Only the command needs the live Fonsos
/// and puts permissions on a card, and a vault that has switched since then waits for nothing.
fn waits_for(refusal: &Value) -> bool {
    refusal["code"].as_str().is_some_and(|code| {
        !matches!(
            code,
            "agent_heads_unavailable"
                | "already_switched"
                | "batch_too_large"
                | "inventory_changed"
        )
    })
}

fn ready(report: &Value) -> Result<(), CliError> {
    match report["ready"].as_bool() {
        Some(true) => Ok(()),
        Some(false) => Err(CliError::SecretSwitchNotReady),
        None => Err(CliError::Io(
            "secret switch dry-run returned no readiness result".into(),
        )),
    }
}

fn write_read_only_report(
    report: &Value,
    json: bool,
    render: fn(&Value) -> String,
) -> Result<(), CliError> {
    if json {
        write_json(report)
    } else {
        report::text(format_args!("{}", render(report)))
    }
}

fn write_json(report: &Value) -> Result<(), CliError> {
    report::requiredln!(
        "{}",
        serde_json::to_string(report).expect("JSON admin result")
    )
}

fn confirm() -> Result<bool, CliError> {
    eprint!("Switch this vault's secret permissions to fleet? This cannot be undone. [y/N] ");
    std::io::stderr()
        .flush()
        .map_err(|error| CliError::Io(error.to_string()))?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|error| CliError::Io(error.to_string()))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("-")
}

/// Why the vault can't switch while `module` can't wait for a card the vault files itself.
fn unready_sender_sentence(module: &str) -> String {
    let name = match module {
        "aft" => "Agent Foundational Toolkit",
        "cerebellum" => "Browser and Computer Use",
        other => other,
    };
    format!(
        "{name} on this computer can't wait for the vault's approval card yet. \
         Update CortexKit, then try again."
    )
}

/// Why the vault can't switch while an app of `kind` would not show the card of a first use.
/// `name` is the device's, if the vault knows it.
fn unready_app_sentence(kind: &str, name: Option<&str>) -> String {
    let named = name.map(|name| format!("Alfonso on {name}"));
    let (app, update) = match kind {
        "desktop" => ("Alfonso on this computer", "Update it, then try again."),
        "phone" => (
            "Alfonso on one of your phones",
            "Update it there, or remove the phone if you no longer use it.",
        ),
        "other_computer" => (
            "Alfonso on another of your computers",
            "Update it there, or remove the computer if you no longer use it.",
        ),
        _ => (
            "An app that answers your cards",
            "Update Alfonso on this computer and on your phone, then try again.",
        ),
    };
    let app = named.as_deref().unwrap_or(app);
    format!("{app} can't show the vault's new cards yet. {update}")
}

/// What failed and what the operator does about it, for a refusal `code` with the
/// members the report or the route names.
fn explain(code: &str, detail: &Value) -> String {
    let named = |key: &str| {
        detail[key]
            .as_str()
            .unwrap_or("a paired computer")
            .to_owned()
    };
    let line: String = match code {
        "readers_unconfirmed" => {
            let mut lines = String::from(
                "Confirm each installed reader below is in place, then pass its id:\n",
            );
            for id in detail["readers"].as_array().into_iter().flatten() {
                let id = text(id);
                let sentence = READERS
                    .iter()
                    .find(|(known, _)| *known == id)
                    .map_or("an installed reader", |(_, sentence)| sentence);
                lines.push_str(&format!("  {id}: {sentence}\n    {CONFIRM_READER} {id}\n"));
            }
            return lines;
        }
        "store_error" => "This vault's state could not be read.".into(),
        "remote_setup_incomplete" => "This vault's secret home setup is incomplete.".into(),
        "home_not_switched" => format!(
            "The vault holding the secrets, {}, has not reported fleet yet. Switch it\nfirst.",
            named("home_member")
        ),
        "secrets_sync_disabled" => "Secrets sync is off on this vault.".into(),
        "approvals_capability_missing" => format!(
            "Approvals does not declare {}. Update Approvals.",
            text(&detail["capability"])
        ),
        "sender_capability_missing" => unready_sender_sentence(text(&detail["module"])),
        "apps_unreadable" => {
            "Approvals could not say whether your apps can show the vault's new cards. Try again."
                .into()
        }
        "apps_not_seen" => "No app that answers your cards has connected yet.".into(),
        "apps_feature_missing" => {
            unready_app_sentence(text(&detail["kind"]), detail["name"].as_str())
        }
        "fleet_delivery_not_ready" if detail["computer"].is_string() => {
            "Connected Devices hasn't said yet that this vault has everything from your other\ncomputers. If one of them is off for good, run `ck callosum use-shared-permissions`."
                .into()
        }
        "fleet_delivery_not_ready" => {
            "Connected Devices can't be read. Wait until it runs, then run again.".into()
        }
        "sync_not_live" => format!(
            "Sync with {} is not current. Wait for it, then run again.",
            named("computer")
        ),
        "already_switched" => "This vault has already switched.".into(),
        "batch_too_large" => format!(
            "{} permissions map, more than one card holds.",
            detail["mappable"]
        ),
        "no_current_fleet" => "This vault has no current fleet to address records in.".into(),
        "inventory_changed" => "The permissions changed during the switch. Run it again.".into(),
        "agent_heads_unavailable" => {
            "Agents and Projects could not list the live Fonsos. Try again.".into()
        }
        "machine_id_unavailable" => "This computer has no fleet machine id yet.".into(),
        _ => format!("Refused: {code}."),
    };
    line + "\n"
}

/// Explain a refused start in the same words as a dry run, keeping the error and its
/// exit code. The refusal arrives as `code/class` with optional `key=value` details.
fn explain_refusal(error: CliError) -> CliError {
    let CliError::RouteRefused(message) = &error else {
        return error;
    };
    let (head, detail) = message.split_once(": ").unwrap_or((message, ""));
    let Some((code, _)) = head.split_once('/') else {
        return error;
    };
    let mut fields = serde_json::Map::new();
    // A device's name comes last and may contain spaces.
    let (detail, name) = match detail.split_once(" name=") {
        Some((detail, name)) => (detail, Some(name)),
        None => (detail, None),
    };
    if let Some(name) = name {
        fields.insert("name".into(), name.into());
    }
    for (key, value) in detail
        .split_whitespace()
        .filter_map(|pair| pair.split_once('='))
    {
        let value = match key {
            "readers" => Value::from(value.split(',').collect::<Vec<_>>()),
            "remedy_member" => {
                for key in ["home_member", "computer"] {
                    fields.insert(key.into(), value.into());
                }
                continue;
            }
            _ => value.into(),
        };
        fields.insert(key.into(), value);
    }
    let hint = explain(code, &Value::Object(fields));
    error.with_hint(hint.trim_end().to_owned())
}

fn render_plan(report: &Value) -> String {
    let mut out = String::new();
    let ready = report["ready"] == true;
    out.push_str(&format!("ready: {}\n", if ready { "yes" } else { "no" }));
    if report["switched"] == true {
        out.push_str(&format!(
            "switched: yes, catch-up {}\n",
            text(&report["catch_up"])
        ));
    }
    if let Some(code) = report["refusal"]["code"].as_str() {
        out.push_str(&format!("refused: {code}\n"));
        out.push_str(&explain(code, &report["refusal"]));
    }
    if let Some(holder) = report["holder"].as_bool() {
        out.push_str(&format!(
            "holds the secrets: {}\n",
            if holder { "yes" } else { "no" }
        ));
    }
    out.push_str(&render_peers(&report["peers"]));
    out.push_str("readers:\n");
    for reader in report["readers"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {} {}: {}\n",
            if reader["confirmed"] == true {
                "[x]"
            } else {
                "[ ]"
            },
            text(&reader["id"]),
            text(&reader["sentence"])
        ));
    }
    out.push_str(&render_inventory(report));
    out
}

fn render_peers(peers: &Value) -> String {
    let mut out = String::from("paired vaults:\n");
    for peer in peers.as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {}: {}\n",
            text(&peer["member_id"]),
            text(&peer["mode"])
        ));
    }
    out
}

fn render_inventory(report: &Value) -> String {
    let mut out = String::new();
    if let Some(role) = report["role"].as_str() {
        out.push_str(&format!("role: {role}\n"));
    }
    if let Some(permissions) = report["permissions"].as_array() {
        out.push_str("permissions:\n");
        for row in permissions {
            let outcome = if row["mapped"] == true {
                match row["display_name"].as_str() {
                    Some(name) => format!("re-approve for {name}"),
                    None => "re-approve".into(),
                }
            } else {
                format!("retire, unmappable ({})", text(&row["reason"]))
            };
            out.push_str(&format!(
                "  {} {}: {outcome}\n",
                text(&row["grant_id"]),
                text(&row["table"])
            ));
        }
    }
    let card = &report["card"];
    if let Some(kind) = card["kind"].as_str() {
        out.push_str(&format!(
            "card: {kind}, {} records, due by {} ms\n",
            card["records"], card["deadline_ms"]
        ));
    }
    out
}

fn render_started(report: &Value) -> String {
    let retired = &report["retired"];
    let count = |key: &str| retired[key].as_array().map_or(0, Vec::len);
    let mut out = String::from("switched: this vault's secret permissions are now fleet\n");
    out.push_str(&format!(
        "retired grants: {} secret, {} flow secret, {} saved key\n",
        count("secret_grants"),
        count("secret_flow_grants"),
        count("flow_entry_grants")
    ));
    out.push_str(&format!(
        "consumed requests: {}\n",
        report["consumed_requests"].as_array().map_or(0, Vec::len)
    ));
    out.push_str(&render_inventory(report));
    out.push_str("Approvals files the re-approval card; answer it to restore the\n");
    out.push_str("permissions it lists. Check with ck auth secret switch status.\n");
    out
}

fn render_status(status: &Value) -> String {
    let mut out = format!(
        "mode: {}\ncatch-up: {}\n",
        text(&status["mode"]),
        text(&status["catch_up"])
    );
    let card = &status["card"];
    if card.is_null() {
        out.push_str("card: none\n");
    } else {
        out.push_str(&format!(
            "card: {}, {}, id {}, due by {} ms\n",
            if card["batch"] == true {
                "batch"
            } else {
                "single"
            },
            text(&card["state"]),
            text(&card["card_id"]),
            card["deadline_ms"]
        ));
    }
    out.push_str(&render_peers(&status["peers"]));
    out
}

/// One sentence for a vault that has not moved by itself: why, and what to run. `None` once
/// it has moved, or when a store from an older version cannot tell. `running` is given while
/// the vault runs, so that it can say what is still missing outside of it.
pub(crate) fn automatic_move_line(
    db: &rusqlite::Connection,
    running: Option<&GlobalArgs>,
) -> Option<String> {
    let state = automatic_state(db)?;
    let readiness = running
        .filter(|_| asks_the_running_vault(state))
        .map(running_vault_readiness);
    explain_live_automatic(state, readiness)
}

fn explain_live_automatic(
    state: AutomaticSwitchState,
    readiness: Option<LiveReadiness>,
) -> Option<String> {
    // Whether the records have arrived is known only to the running vault: it depends on the
    // key book it holds now. The store alone always reads as "not yet", so its answer wins.
    let state = match (state, &readiness) {
        (
            AutomaticSwitchState::Held(AutomaticSwitchHold::NothingDelivered),
            Some(LiveReadiness::Clear | LiveReadiness::Blocked(_)),
        ) => AutomaticSwitchState::Clear,
        _ => state,
    };
    match readiness {
        Some(LiveReadiness::Switched) => None,
        Some(LiveReadiness::Clear) if state == AutomaticSwitchState::Clear => Some(
            "The vault found no blockers. It checks again automatically every five minutes.".into(),
        ),
        Some(LiveReadiness::Blocked(refusal)) => explain_automatic(state, Some(&refusal)),
        Some(LiveReadiness::Unchecked(reason)) => {
            if matches!(
                state,
                AutomaticSwitchState::Held(AutomaticSwitchHold::RunInProgress)
            ) {
                return explain_automatic(state, None);
            }
            let failure = format!(
                "The vault's readiness could not be checked: {}",
                reason.trim().replace('\n', " ")
            );
            if state == AutomaticSwitchState::Clear {
                Some(failure)
            } else {
                explain_automatic(state, None).map(|line| format!("{line}. {failure}"))
            }
        }
        _ => explain_automatic(state, None),
    }
}

fn automatic_state(db: &rusqlite::Connection) -> Option<AutomaticSwitchState> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64);
    AutomaticSwitchState::read(db, now).ok()
}

/// What must end first in `hold`, when `refusal` names something else that the vault will still
/// wait for then. `None` when the hold alone explains why the vault has not moved.
fn ends_first(hold: AutomaticSwitchHold, refusal: &Value) -> Option<String> {
    use AutomaticSwitchHold as Hold;
    // Until the group of computers has its name and its records, these say the same as the hold.
    let same_as_hold = match refusal["code"].as_str() {
        Some("fleet_delivery_not_ready") => refusal["computer"].is_string(),
        code => code == Some("no_current_fleet"),
    };
    Some(match hold {
        Hold::PermissionsEnding { count: 1, .. } => "1 temporary permission must end first".into(),
        Hold::PermissionsEnding { count, .. } => {
            format!("{count} temporary permissions must end first")
        }
        Hold::RequestOpen { .. } => "the open secret requests must be answered or end first".into(),
        Hold::RunInProgress => "a switch that was started must finish first".into(),
        Hold::FleetUnnamed if !same_as_hold => {
            "Agents and Projects must name your group of computers first".into()
        }
        Hold::NothingDelivered if !same_as_hold => {
            "Connected Devices must deliver your computers' records here first".into()
        }
        _ => return None,
    })
}

/// `refusal` is what the running vault still waits for, when that is known.
fn explain_automatic(state: AutomaticSwitchState, refusal: Option<&Value>) -> Option<String> {
    use AutomaticSwitchHold as Hold;
    let sentence = |refusal: &Value| {
        explain(text(&refusal["code"]), refusal)
            .trim_end()
            .replace('\n', " ")
    };
    if let (AutomaticSwitchState::Held(hold), Some(refusal)) = (state, refusal) {
        if let Hold::PermissionsHeld { count } = hold {
            // The person's command would refuse now, so what is missing comes first.
            return Some(format!(
                "your other computers can't see or revoke this computer's secret permissions yet, and this is still missing: {} \
                 After that, {count} old permission{} your approval again.",
                sentence(refusal),
                if count == 1 { " needs" } else { "s need" },
            ));
        }
        if let Some(first) = ends_first(hold, refusal) {
            return Some(format!(
                "your other computers can't see or revoke this computer's secret permissions yet, because {first}, and then this \
                 is still missing: {}",
                sentence(refusal)
            ));
        }
    }
    let reason = match state {
        AutomaticSwitchState::Switched => return None,
        AutomaticSwitchState::Clear => match refusal {
            Some(refusal) => sentence(refusal),
            None => "the vault changes that by itself when Approvals, Connected Devices and your \
                 paired computers are ready; ck auth secret switch dry-run shows what is missing"
                .to_owned(),
        },
        AutomaticSwitchState::Held(hold) => match hold {
            Hold::PermissionsHeld { count } => format!(
                "the vault did not change that by itself, because {count} old permission{} would \
                 stop until you approve {} again; to change it, run \
                 ck auth secret switch dry-run and then ck auth secret switch start",
                if count == 1 { "" } else { "s" },
                if count == 1 { "it" } else { "them" },
            ),
            Hold::PermissionsEnding { .. } => {
                "the vault changes that by itself when the last temporary permission has ended; \
                 to change it now, run ck auth secret switch start"
                    .to_owned()
            }
            Hold::RunInProgress => "a switch was started and is not finished; if this stays, run \
                 ck auth secret switch start again"
                .to_owned(),
            Hold::RequestOpen { .. } => {
                "the vault changes that by itself when the open secret requests are answered or \
                 have ended; to change it now, run ck auth secret switch start"
                    .to_owned()
            }
            Hold::SecretHomeUnusable => {
                "the vault cannot change that, because the secret home setting is not complete; \
                 run ck auth secret home show"
                    .to_owned()
            }
            Hold::SecretsSyncOff => {
                "the vault cannot change that while secrets_sync is false; set it to true in the \
                 vault's settings"
                    .to_owned()
            }
            Hold::FleetUnnamed => {
                "the vault changes that by itself after Agents and Projects has named your group \
                 of computers; on a first computer, ck projects log enable starts that"
                    .to_owned()
            }
            Hold::NothingDelivered => {
                "the vault changes that by itself after Connected Devices has delivered your \
                 computers' records here once; if this stays, restart Connected Devices"
                    .to_owned()
            }
        },
    };
    Some(format!(
        "your other computers can't see or revoke this computer's secret permissions yet: {reason}"
    ))
}

/// The help page for `path`: `secret switch` or one of its verbs.
pub(crate) fn help_text(path: &str) -> String {
    let readers = "Readers to confirm:\n".to_owned()
        + &READERS
            .iter()
            .map(|(id, _)| format!("  {id}\n"))
            .collect::<String>();
    match path {
        "secret switch dry-run" => format!(
            "ck auth secret switch dry-run [--confirm-reader <id>]... [--json]\n\
             \n\
             \x20 --confirm-reader <id>  confirm an installed reader (repeatable)\n\
             \x20 --json                 print the report as one JSON object\n\
             \n\
             NOTES\n\
             Run the readiness checks and show what start would do: each\n\
             permission it re-approves or retires and the card it leaves.\n\
             Writes nothing. Needs the running vault and the master key.\n\
             Exit 0 if start would run, or 1 if not.\n\
             {readers}"
        ),
        "secret switch start" => format!(
            "ck auth secret switch start [--confirm-reader <id>]... [--yes] [--json]\n\
             \n\
             \x20 --confirm-reader <id>  confirm an installed reader (repeatable)\n\
             \x20 --yes                  do not ask; for scripts, after dry-run\n\
             \x20 --json                 print the result as one JSON object\n\
             \n\
             NOTES\n\
             Start cannot be undone. It shows the dry-run plan and asks first;\n\
             without a terminal it refuses unless --yes is given. --yes skips\n\
             only the question: every check still runs. On success the old\n\
             permissions are retired and Approvals files one card to re-approve\n\
             them. Needs the running vault and the master key.\n\
             {readers}"
        ),
        "secret switch status" => "ck auth secret switch status [--json]\n\
             \n\
             \x20 --json  print the status as one JSON object\n\
             \n\
             NOTES\n\
             Show this vault's mode and catch-up state, its re-approval card,\n\
             and each paired vault's mode from its verified sync key entry.\n\
             A vault without old permissions moves to fleet by itself. If this\n\
             one has not, a line says why or when it checks again.\n\
             Works online or under the offline lease; needs the master key."
            .into(),
        _ => "ck auth secret switch <dry-run|status|start>\n\
             \n\
             \x20 dry-run  check readiness and show the plan; writes nothing\n\
             \x20 start    switch this vault to fleet secret permissions\n\
             \x20 status   show this vault's and each paired vault's mode\n\
             \n\
             NOTES\n\
             A vault without old secret permissions switches by itself.\n\
             Switch the vault that holds the secrets first; switch each other computer\n\
             once that vault reports fleet. Run ck auth help secret switch <verb>\n\
             for that verb's page."
            .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hint(message: &str) -> String {
        match explain_refusal(CliError::RouteRefused(message.into())) {
            CliError::WithHint { error, hint } => {
                assert!(matches!(*error, CliError::RouteRefused(ref m) if m == message));
                hint
            }
            other => panic!("expected a hint, got {other:?}"),
        }
    }

    #[test]
    fn a_refused_start_names_each_missing_reader_with_its_sentence_and_flag() {
        let hint = hint(
            "readers_unconfirmed/permanent: readers=cingulate-grant-0.4.0,secret-vocabulary-v1",
        );
        for (id, sentence) in &READERS[..2] {
            assert!(hint.contains(&format!("  {id}: {sentence}\n")), "{hint}");
            assert!(hint.contains(&format!("--confirm-reader {id}")), "{hint}");
        }
        for (id, _) in &READERS[2..] {
            assert!(!hint.contains(id), "{hint}");
        }
    }

    #[test]
    fn a_refused_start_names_the_check_that_failed() {
        let home = "fed-computer:22222222222222222222222222222222";
        assert!(hint(&format!(
            "home_not_switched/permanent: remedy_member={home}"
        ))
        .contains(home));
        assert!(
            hint("approvals_capability_missing/permanent: capability=grant-card-batch/v1")
                .contains("grant-card-batch/v1")
        );
        // Anything else is left as the route said it.
        assert!(matches!(
            explain_refusal(CliError::Io("x".into())),
            CliError::Io(_)
        ));
    }

    #[test]
    fn a_vault_that_has_not_moved_says_why_and_what_to_run_in_one_sentence() {
        use AutomaticSwitchHold as Hold;
        for (hold, named) in [
            (
                Hold::PermissionsHeld { count: 1 },
                "1 old permission would stop",
            ),
            (
                Hold::PermissionsHeld { count: 3 },
                "3 old permissions would stop",
            ),
            (
                Hold::PermissionsHeld { count: 3 },
                "ck auth secret switch start",
            ),
            (
                Hold::PermissionsEnding {
                    count: 1,
                    ends_at_ms: 1,
                },
                "temporary permission has ended",
            ),
            (Hold::RunInProgress, "ck auth secret switch start again"),
            (Hold::RequestOpen { ends_at_ms: 1 }, "open secret requests"),
            (Hold::SecretHomeUnusable, "ck auth secret home show"),
            (Hold::SecretsSyncOff, "secrets_sync"),
            (Hold::FleetUnnamed, "Agents and Projects"),
            (Hold::NothingDelivered, "Connected Devices"),
        ] {
            let line = explain_automatic(AutomaticSwitchState::Held(hold), None).unwrap();
            assert!(line.contains(named), "{named:?} in {line:?}");
            assert!(!line.contains('\n') && !line.contains(". "), "{line:?}");
        }
        assert!(explain_automatic(AutomaticSwitchState::Clear, None)
            .unwrap()
            .contains("ck auth secret switch dry-run"));
        assert_eq!(
            explain_automatic(AutomaticSwitchState::Switched, None),
            None
        );
    }

    #[test]
    fn live_clear_status_explains_the_automatic_check_interval() {
        let line = explain_live_automatic(
            AutomaticSwitchState::Clear,
            Some(live_readiness(admin_client::RouteCommit::Committed(
                serde_json::json!({"ready": true, "refusal": null}),
            ))),
        )
        .unwrap();
        assert_eq!(
            line,
            "The vault found no blockers. It checks again automatically every five minutes."
        );
        assert!(!line.contains("dry-run"));
        // The CLI cannot depend on the daemon; pin the daemon's interval alongside the text.
        let daemon = include_str!("../../../claustrum-daemon/src/automatic_secret_switch.rs");
        assert!(daemon.contains("const CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);"));
    }

    #[test]
    fn live_failed_check_never_claims_no_blockers() {
        use admin_client::RouteCommit;
        let failures = [
            RouteCommit::NoLiveModule("daemon unreachable".into()),
            RouteCommit::VaultRestarting("vault restarting".into()),
            RouteCommit::VaultClosed("vault locked".into()),
            RouteCommit::Refused("route refused".into()),
            RouteCommit::LocalFailure("local failure".into()),
            RouteCommit::Indeterminate("timed out".into()),
            RouteCommit::Committed(serde_json::json!({"unexpected": true})),
            RouteCommit::Committed(serde_json::json!({"ready": true})),
            RouteCommit::Committed(serde_json::json!({"ready": false, "refusal": null})),
            RouteCommit::Committed(
                serde_json::json!({"ready": false, "refusal": {"code": "store_error"}}),
            ),
        ];
        for failure in failures {
            let line =
                explain_live_automatic(AutomaticSwitchState::Clear, Some(live_readiness(failure)))
                    .unwrap();
            assert!(line.contains("readiness could not be checked"), "{line}");
            assert!(!line.contains("no blockers"), "{line}");
        }
        let line = explain_live_automatic(
            AutomaticSwitchState::Clear,
            Some(live_readiness(RouteCommit::Indeterminate(
                "timed out".into(),
            ))),
        )
        .unwrap();
        assert!(line.contains("timed out"), "{line}");
    }

    #[test]
    fn the_running_vault_decides_whether_the_records_have_arrived() {
        let state = AutomaticSwitchState::Held(AutomaticSwitchHold::NothingDelivered);
        let clear = explain_live_automatic(state, Some(LiveReadiness::Clear)).unwrap();
        assert!(clear.contains("no blockers"), "{clear}");
        let blocked = |refusal| {
            let answer = admin_client::RouteCommit::Committed(
                serde_json::json!({"ready": false, "refusal": refusal}),
            );
            explain_live_automatic(state, Some(live_readiness(answer))).unwrap()
        };
        let app = blocked(
            serde_json::json!({"code": "apps_feature_missing", "kind": "phone", "name": "My phone"}),
        );
        assert!(app.contains("Alfonso on My phone"), "{app}");
        assert!(!app.contains("must deliver"), "{app}");
        let records = blocked(serde_json::json!({"code": "fleet_delivery_not_ready"}));
        assert!(records.contains("Connected Devices"), "{records}");
        // Without an answer from the vault, the store's reading stays.
        let unchecked =
            explain_live_automatic(state, Some(LiveReadiness::Unchecked("timed out".into())))
                .unwrap();
        assert!(unchecked.contains("Connected Devices"), "{unchecked}");
    }

    #[test]
    fn live_blocker_keeps_the_named_app() {
        let readiness = live_readiness(admin_client::RouteCommit::Committed(serde_json::json!({
            "ready": false, "refusal": {"code": "apps_feature_missing", "kind": "phone", "name": "My phone"}
        })));
        let line = explain_live_automatic(AutomaticSwitchState::Clear, Some(readiness)).unwrap();
        assert!(line.contains("Alfonso on My phone"), "{line}");
        assert!(!line.contains("no blockers"), "{line}");
    }

    #[test]
    fn live_switched_and_switch_in_progress_keep_their_existing_text() {
        assert_eq!(
            explain_live_automatic(AutomaticSwitchState::Switched, None),
            None
        );
        assert_eq!(
            explain_live_automatic(
                AutomaticSwitchState::Clear,
                Some(live_readiness(admin_client::RouteCommit::Committed(
                    serde_json::json!({"ready": false, "refusal": {"code": "already_switched"}}),
                )))
            ),
            None
        );
        let state = AutomaticSwitchState::Held(AutomaticSwitchHold::RunInProgress);
        let line =
            explain_live_automatic(state, Some(LiveReadiness::Unchecked("timed out".into())));
        assert_eq!(line, explain_automatic(state, None));
    }

    #[test]
    fn a_program_that_is_not_ready_is_named_in_the_same_words_by_every_verb() {
        let sender = |name: &str| {
            format!(
                "{name} on this computer can't wait for the vault's approval card yet. \
                 Update CortexKit, then try again."
            )
        };
        let app = |kind: &str| format!("apps_feature_missing/permanent: kind={kind} feature=x");
        for (refused, sentence) in [
            (
                "sender_capability_missing/permanent: module=aft \
                 capability=secret-use-fleet/v1"
                    .to_owned(),
                sender("Agent Foundational Toolkit"),
            ),
            (
                "sender_capability_missing/permanent: module=cerebellum \
                 capability=secret-use-fleet/v1"
                    .to_owned(),
                sender("Browser and Computer Use"),
            ),
            (
                "apps_not_seen/transient".to_owned(),
                "No app that answers your cards has connected yet.".to_owned(),
            ),
            (
                app("desktop"),
                "Alfonso on this computer can't show the vault's new cards yet. Update it, \
                 then try again."
                    .to_owned(),
            ),
            (
                app("phone"),
                "Alfonso on one of your phones can't show the vault's new cards yet. Update it \
                 there, or remove the phone if you no longer use it."
                    .to_owned(),
            ),
            (
                app("other_computer"),
                "Alfonso on another of your computers can't show the vault's new cards yet. \
                 Update it there, or remove the computer if you no longer use it."
                    .to_owned(),
            ),
            (
                app("phone") + " name=Ufuk's old iPhone",
                "Alfonso on Ufuk's old iPhone can't show the vault's new cards yet. Update it \
                 there, or remove the phone if you no longer use it."
                    .to_owned(),
            ),
        ] {
            assert_eq!(hint(&refused), sentence);
            // The report of a dry run holds the same members.
            let (head, detail) = refused.split_once(": ").unwrap_or((&refused, ""));
            let mut refusal = serde_json::json!({"code": head.split_once('/').unwrap().0});
            let (detail, name) = detail.split_once(" name=").unwrap_or((detail, ""));
            for (key, value) in detail.split(' ').filter_map(|pair| pair.split_once('=')) {
                refusal[key] = value.into();
            }
            if !name.is_empty() {
                refusal["name"] = name.into();
            }
            assert!(waits_for(&refusal));
            assert!(
                render_plan(&serde_json::json!({"ready": false, "refusal": refusal}))
                    .contains(&format!("{sentence}\n"))
            );
            assert_eq!(
                explain_automatic(AutomaticSwitchState::Clear, Some(&refusal)).unwrap(),
                format!("your other computers can't see or revoke this computer's secret permissions yet: {sentence}")
            );
        }
        for code in [
            "agent_heads_unavailable",
            "already_switched",
            "batch_too_large",
            "inventory_changed",
        ] {
            assert!(!waits_for(&serde_json::json!({"code": code})));
        }
        assert!(!waits_for(&Value::Null));
    }

    #[test]
    fn a_vault_that_waits_for_an_end_also_names_what_is_missing_after_it() {
        use AutomaticSwitchHold as Hold;
        let approvals = serde_json::json!({"code": "approvals_capability_missing",
            "capability": "consent-app-features/v1"});
        let undelivered = serde_json::json!({"code": "fleet_delivery_not_ready",
            "computer": "fed-computer:11"});
        let ending = |count| Hold::PermissionsEnding {
            count,
            ends_at_ms: 1,
        };
        for (hold, first) in [
            (ending(1), "1 temporary permission must end first"),
            (ending(3), "3 temporary permissions must end first"),
            (
                Hold::RequestOpen { ends_at_ms: 1 },
                "the open secret requests must be answered or end first",
            ),
            (
                Hold::RunInProgress,
                "a switch that was started must finish first",
            ),
            (
                Hold::FleetUnnamed,
                "Agents and Projects must name your group of computers first",
            ),
            (
                Hold::NothingDelivered,
                "Connected Devices must deliver your computers' records here first",
            ),
        ] {
            let state = AutomaticSwitchState::Held(hold);
            assert!(asks_the_running_vault(state));
            assert_eq!(
                explain_automatic(state, Some(&approvals)).unwrap(),
                format!(
                    "your other computers can't see or revoke this computer's secret permissions yet, because {first}, and then \
                     this is still missing: Approvals does not declare consent-app-features/v1. \
                     Update Approvals."
                )
            );
        }
        // What the hold itself says is not repeated.
        for hold in [Hold::FleetUnnamed, Hold::NothingDelivered] {
            let state = AutomaticSwitchState::Held(hold);
            assert_eq!(
                explain_automatic(state, Some(&undelivered)),
                explain_automatic(state, None)
            );
        }
        // These need somebody's command or setting, which their own words name.
        for hold in [Hold::SecretHomeUnusable, Hold::SecretsSyncOff] {
            assert!(!asks_the_running_vault(AutomaticSwitchState::Held(hold)));
        }
        // What would refuse the person's command comes before the command.
        for (count, again) in [(1, "1 old permission needs"), (2, "2 old permissions need")] {
            let held = AutomaticSwitchState::Held(Hold::PermissionsHeld { count });
            assert!(asks_the_running_vault(held));
            let refusal = serde_json::json!({"code": "sender_capability_missing",
                "module": "cerebellum", "capability": "secret-use-fleet/v1"});
            assert_eq!(
                explain_automatic(held, Some(&refusal)).unwrap(),
                format!(
                    "your other computers can't see or revoke this computer's secret permissions yet, and this is still missing: \
                     Browser and Computer Use on this computer can't wait for the vault's \
                     approval card yet. Update CortexKit, then try again. After that, {again} \
                     your approval again."
                )
            );
        }
        assert!(asks_the_running_vault(AutomaticSwitchState::Clear));
        assert!(!asks_the_running_vault(AutomaticSwitchState::Switched));
    }

    #[test]
    fn a_dry_run_report_renders_the_refusal_readers_and_card() {
        let report = serde_json::json!({
            "ready": false, "switched": false, "catch_up": null, "holder": true,
            "refusal": {"code": "readers_unconfirmed", "readers": ["phone-secret-home-mode"]},
            "peers": [{"member_id": "fed-computer:11", "mode": "unknown"}],
            "readers": [{"id": "phone-secret-home-mode", "sentence": "s", "confirmed": false}],
            "role": "single",
            "permissions": [
                {"grant_id": "g1", "table": "secret_grants", "mapped": true, "display_name": "Head"},
                {"grant_id": "g2", "table": "secret_grants", "mapped": false, "reason": "no_head"}
            ],
            "card": {"kind": "single", "records": 1, "deadline_ms": 5, "rows": ["g1"]},
        });
        let text = render_plan(&report);
        for expected in [
            "ready: no\n",
            "refused: readers_unconfirmed\n",
            "--confirm-reader phone-secret-home-mode\n",
            "  fed-computer:11: unknown\n",
            "  g1 secret_grants: re-approve for Head\n",
            "  g2 secret_grants: retire, unmappable (no_head)\n",
            "card: single, 1 records, due by 5 ms\n",
        ] {
            assert!(text.contains(expected), "{expected:?} in\n{text}");
        }
    }
}
