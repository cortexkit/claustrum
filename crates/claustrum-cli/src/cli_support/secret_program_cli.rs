//! Saved API-key programs. Only the running vault can add or confirm a place.

use crate::cli_support::report::{reportln, requiredln};
use crate::{
    admin_client, default_data_home, open_for_admin_with_key, ApprovalRefusal, CliError, GlobalArgs,
};
use admin_client::RouteCommit;
use credentials_core::store::secret_program_places::{
    cached_program_inventory_read_only, AdminSecretProgramOp as Op, ProgramPlaceOperationError,
    SecretProgramPlaceOwner,
};
use serde_json::{json, Value};
use std::path::Path;

const MACHINE_ID_UNAVAILABLE: &str =
    "This computer's id can't be read, so its programs aren't listed.";

enum Action<'a> {
    List { name: Option<&'a str>, json: bool },
    Add { name: &'a str, path: &'a str },
    Confirm { name: &'a str, program: &'a str },
    Remove { name: &'a str, program: &'a str },
}

fn parse(args: &[String]) -> Result<Action<'_>, CliError> {
    let usage = || CliError::Usage("see `ck auth secret program --help`".into());
    let Some((verb, rest)) = args.split_first() else {
        return Err(usage());
    };
    let action = match (verb.as_str(), rest) {
        ("list", []) => Action::List {
            name: None,
            json: false,
        },
        ("list", [flag]) if flag == "--json" => Action::List {
            name: None,
            json: true,
        },
        ("list", [name]) => Action::List {
            name: Some(name),
            json: false,
        },
        ("list", [flag, name]) if flag == "--json" => Action::List {
            name: Some(name),
            json: true,
        },
        ("list", [name, flag]) if flag == "--json" => Action::List {
            name: Some(name),
            json: true,
        },
        ("add", [name, path]) => Action::Add { name, path },
        ("confirm", [name, program]) => Action::Confirm { name, program },
        ("remove", [name, program]) => Action::Remove { name, program },
        _ => return Err(usage()),
    };
    let name = match action {
        Action::List { name, .. } => name,
        Action::Add { name, .. } | Action::Confirm { name, .. } | Action::Remove { name, .. } => {
            Some(name)
        }
    };
    if name.is_some_and(|name| credentials_core::agent_secret::validate_name(name).is_err()) {
        return Err(CliError::Usage(
            "secret name must be 1-64 bytes of A-Z a-z 0-9 . _ -".into(),
        ));
    }
    Ok(action)
}

pub(super) fn guard_args(args: &[String]) -> Result<(), CliError> {
    parse(args).map(|_| ())
}

pub(super) fn run(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    match parse(args)? {
        Action::List { name, json } => match live_page(global)? {
            Some(page) => show(&page, name, json, false),
            None => {
                let machine = credentials_core::machine_id::read_machine_id(&default_data_home());
                if machine.is_none() {
                    eprintln!("{MACHINE_ID_UNAVAILABLE}");
                }
                show(
                    &offline_page(global, machine.as_deref())?,
                    name,
                    json,
                    machine.is_none(),
                )
            }
        },
        Action::Add { name, path } => update(global, name, path, false),
        Action::Confirm { name, program } => update(global, name, program, true),
        Action::Remove { name, program } => remove(global, name, program),
    }
}

fn live_page(global: &GlobalArgs) -> Result<Option<Value>, CliError> {
    global.subc_conn.as_ref().map_or(Ok(None), |conn| {
        route_reply(admin_client::secret_list(global, conn, None), false)
    })
}

fn send(global: &GlobalArgs, op: &Op, confirm: bool) -> Result<Option<Value>, CliError> {
    global.subc_conn.as_ref().map_or(Ok(None), |conn| {
        route_reply(admin_client::secret_program(global, conn, op), confirm)
    })
}

fn route_reply(outcome: RouteCommit, confirm: bool) -> Result<Option<Value>, CliError> {
    match outcome {
        RouteCommit::Committed(value) => Ok(Some(value)),
        RouteCommit::NoLiveModule(_) => Ok(None),
        RouteCommit::VaultClosed(message) => Err(CliError::VaultClosed(message)),
        RouteCommit::VaultRestarting(message) => Err(CliError::VaultRestarting(message)),
        RouteCommit::LocalFailure(message) => Err(CliError::LocalFailure(message)),
        RouteCommit::Indeterminate(message) => Err(CliError::RouteIndeterminate(message)),
        RouteCommit::Refused(message) => {
            let next = next_step(&message, confirm);
            let error = CliError::route_refused(message);
            Err(match next {
                Some(next) => error.with_hint(next.into()),
                None => error,
            })
        }
    }
}

/// What a refusal means for the person, and what to do about it. The reasons for a file come
/// from the rule that the vault shares with Code Tools.
fn next_step(refusal: &str, confirm: bool) -> Option<&'static str> {
    Some(match refusal {
        "limit_exceeded/permanent: reason=question_too_long" if confirm => {
            "Remove this program, then add it using a shorter path."
        }
        "limit_exceeded/permanent: reason=question_too_long" => {
            "Add the program using a shorter path."
        }
        "limit_exceeded/permanent: reason=too_many_programs" => {
            "This password has the most programs it can have. Remove one of them first."
        }
        "program_changed/permanent" => {
            "The file has changed since you saw it. Check it, then run the command again."
        }
        "program_value_unusable/permanent" => {
            "Only a password of one line can go to a program. Give this one a new value with `ck auth secret edit`."
        }
        _ => match refusal.strip_prefix("program_refused/permanent: reason=")? {
            "missing" => "There is no file at this path.",
            "not_absolute" => "Give the full path of the program.",
            "not_a_file" => "This isn't a file. Give the path of the program itself.",
            "not_executable" => "This file can't be run as a program. Give the path of the program itself.",
            "script" => {
                "This is a script, so another program runs it and would get the password. Choose the program that needs the password."
            }
            "not_a_program" => "This file isn't a program for this kind of computer.",
            "raises_rights" => {
                "This program runs with more rights than you have. A saved password can't go to it."
            }
            "shell" | "interpreter" => {
                "This program runs any commands it gets, so they could read the password. Choose the program that needs the password."
            }
            "runs_programs" => {
                "This program starts other programs, and they could read the password. Choose the program that needs the password."
            }
            "passes_input_on" => {
                "This program passes on what it reads, so it would give the password away. Choose the program that needs the password."
            }
            "unreadable" => "The vault can't read this file. Check who may read it, then try again.",
            "too_large" => "This file is too large for the vault to check.",
            "path_unsafe" => {
                "The path of this file has characters that can't be shown safely. Use a file with an ordinary path."
            }
            _ => return None,
        },
    })
}

fn offline_page(global: &GlobalArgs, machine: Option<&str>) -> Result<Value, CliError> {
    cached_program_inventory_read_only(&super::listing_path(global)?, machine)
        .map_err(CliError::Store)
}

fn with_vault(reply: Option<Value>) -> Result<Value, CliError> {
    reply.ok_or(CliError::Approval(ApprovalRefusal::RequiresVault))
}

fn rows<'a>(page: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    page[key].as_array().into_iter().flatten()
}

fn secret_row<'a>(page: &'a Value, name: &str) -> Result<&'a Value, CliError> {
    let row = rows(page, "secrets")
        .chain(rows(page, "program_secrets"))
        .find(|row| row["name"] == name && row["state"] != "other_computer")
        .ok_or_else(not_found)?;
    if row["kind"] != "agent_api_key" {
        return Err(CliError::Usage("only an API key can have programs".into()));
    }
    Ok(row)
}

fn find_place<'a>(row: &'a Value, program: &str) -> Option<&'a Value> {
    rows(row, "programs").find(|place| place["path"] == program || place["place_id"] == program)
}

fn not_found() -> CliError {
    CliError::Io("refused: not_found/permanent".into())
}

fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str, CliError> {
    row[key]
        .as_str()
        .ok_or_else(|| CliError::Io(format!("the vault's program reply lacks {key}")))
}

fn update(global: &GlobalArgs, name: &str, program: &str, confirm: bool) -> Result<(), CliError> {
    let page = with_vault(live_page(global)?)?;
    let row = secret_row(&page, name)?;
    let (path, place) = if confirm {
        let place = find_place(row, program).ok_or_else(not_found)?;
        (field(place, "path")?.to_owned(), Some(place))
    } else {
        let path = Path::new(program);
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|error| CliError::Io(error.to_string()))?
                .join(path)
        };
        let path = absolute
            .into_os_string()
            .into_string()
            .map_err(|_| CliError::Usage("program path must be UTF-8".into()))?;
        let place = find_place(row, &path);
        (path, place)
    };
    let checked = with_vault(send(
        global,
        &Op::Check {
            v: 1,
            path: path.clone(),
        },
        false,
    )?)?;
    let file = field(&checked, "file")?;
    let sha256 = field(&checked, "sha256")?;
    let unchanged = place.is_some_and(|p| {
        p["file"] == file && p["sha256"] == sha256 && p["size"] == checked["size"]
    });
    let incarnation = field(row, "incarnation")?.to_owned();
    let display = if path == file {
        path.clone()
    } else {
        format!("{path} ({file})")
    };
    if !unchanged {
        if confirm {
            requiredln!("{display} has changed. Allow this version to get the saved password \"{name}\" on this computer?")?;
        } else {
            requiredln!("Allow {display} to get the saved password \"{name}\" on this computer?")?;
        }
        requiredln!("SHA-256: {sha256}")?;
    }
    let op = if let (true, Some(place)) = (confirm, place) {
        Op::Confirm {
            v: 1,
            name: name.into(),
            incarnation,
            place_id: field(place, "place_id")?.into(),
            file: file.into(),
            sha256: sha256.into(),
        }
    } else {
        Op::Add {
            v: 1,
            name: name.into(),
            incarnation,
            path,
            file: file.into(),
            sha256: sha256.into(),
        }
    };
    with_vault(send(global, &op, confirm)?)?;
    if unchanged {
        reportln!("Already allowed.")
    } else {
        let action = if confirm { "Confirmed" } else { "Added" };
        reportln!(
            "{action}. Each time a Fonso wants to run it with this password, you're asked first."
        )
    }
}

fn remove(global: &GlobalArgs, name: &str, program: &str) -> Result<(), CliError> {
    if let Some(page) = live_page(global)? {
        let row = secret_row(&page, name)?;
        let Some(place) = find_place(row, program) else {
            return remove_receipt(false);
        };
        let op = Op::Remove {
            v: 1,
            name: name.into(),
            incarnation: field(row, "incarnation")?.into(),
            place_id: field(place, "place_id")?.into(),
        };
        if let Some(reply) = send(global, &op, false)? {
            return reply["removed"]
                .as_bool()
                .ok_or_else(|| CliError::Io("invalid program removal reply".into()))
                .and_then(remove_receipt);
        }
    }
    let machine = credentials_core::machine_id::read_machine_id(&default_data_home());
    remove_receipt(remove_offline(global, name, program, machine.as_deref())?)
}

fn remove_offline(
    global: &GlobalArgs,
    name: &str,
    program: &str,
    machine: Option<&str>,
) -> Result<bool, CliError> {
    let machine =
        machine.ok_or_else(|| CliError::Io("refused: secret_setup_incomplete/permanent".into()))?;
    let page = offline_page(global, Some(machine))?;
    let row = secret_row(&page, name)?;
    let Some(place) = find_place(row, program) else {
        return Ok(false);
    };
    let store = open_for_admin_with_key(global, true, None)?;
    store
        .remove_secret_program_audited(
            SecretProgramPlaceOwner {
                machine_id: Some(machine),
                name,
                incarnation: field(row, "incarnation")?,
            },
            field(place, "place_id")?,
            "offline-cli",
            true,
            || true,
        )
        .map_err(offline_refusal)
}

fn offline_refusal(error: ProgramPlaceOperationError) -> CliError {
    CliError::Io(format!("refused: {}/{}", error.code(), error.class()))
}

fn remove_receipt(removed: bool) -> Result<(), CliError> {
    reportln!(
        "{}",
        if removed {
            "Removed."
        } else {
            "No such program."
        }
    )
}

fn show(page: &Value, name: Option<&str>, as_json: bool, show_empty: bool) -> Result<(), CliError> {
    if let Some(name) = name {
        secret_row(page, name)?;
    }
    let mut listing = json!({"secrets": []});
    let mut shown = false;
    for array in ["secrets", "program_secrets"] {
        let mut selected = Vec::new();
        for row in rows(page, array).filter(|row| row["kind"] == "agent_api_key") {
            let key = field(row, "name")?;
            let include = name.map_or_else(
                || {
                    show_empty
                        || array == "program_secrets"
                        || rows(row, "programs").next().is_some()
                },
                |name| key == name,
            );
            if !include {
                continue;
            }
            if as_json {
                selected.push(row);
            } else {
                show_row(row, key)?;
                shown = true;
            }
        }
        if !selected.is_empty() {
            listing[array] = json!(selected);
        }
    }
    if as_json {
        requiredln!("{listing}")
    } else if !shown {
        reportln!("No programs listed on this computer.")
    } else {
        Ok(())
    }
}

fn show_row(row: &Value, key: &str) -> Result<(), CliError> {
    reportln!("{key}:")?;
    if rows(row, "programs").next().is_none() {
        reportln!("  No programs listed on this computer.")?;
    }
    for place in rows(row, "programs") {
        let path = field(place, "path")?;
        let file = field(place, "file")?;
        let state = match field(place, "state")? {
            "ok" => "ready".into(),
            "changed" => "changed since you allowed it".into(),
            "missing" => "not found".into(),
            "refused" => format!("can't be used ({})", reason_text(place["reason"].as_str())),
            _ => {
                return Err(CliError::Io(
                    "unknown program state in the vault's list".into(),
                ))
            }
        };
        if path == file {
            reportln!("  {path}: {state}")?;
        } else {
            reportln!("  {path} ({file}): {state}")?;
        }
        if place["state"] == "changed" {
            let quoted = path.replace('\'', "'\\''");
            reportln!("    ck auth secret program confirm {key} '{quoted}'")?;
        }
    }
    Ok(())
}

fn reason_text(reason: Option<&str>) -> String {
    match reason {
        Some("path_unsafe") => "the resolved path isn't safe to display".into(),
        Some("unreadable") => "the vault couldn't read the file".into(),
        Some("too_large") => "the file is too large".into(),
        Some("shell") => "the file is a shell".into(),
        Some("script") => "the file is a script".into(),
        Some(reason) => reason.replace('_', " "),
        None => "the vault refused it".into(),
    }
}

#[cfg(test)]
#[test]
fn secret_program_terminal_refusals_keep_exit_codes_and_name_shorter_paths() {
    use std::process::ExitCode;

    for (reply, code) in [
        ("approval_declined/permanent", 7),
        ("approval_unavailable/transient: reason=app_only", 8),
        (
            "approval_unavailable/transient: reason=unsupported_platform",
            8,
        ),
    ] {
        let error = route_reply(RouteCommit::Refused(reply.into()), false).unwrap_err();
        assert_eq!(error.exit_code(), ExitCode::from(code));
    }
    for (confirm, hint) in [
        (false, "Add the program using a shorter path."),
        (
            true,
            "Remove this program, then add it using a shorter path.",
        ),
    ] {
        let reply = "limit_exceeded/permanent: reason=question_too_long";
        let error = route_reply(RouteCommit::Refused(reply.into()), confirm).unwrap_err();
        assert_eq!(error.to_string().lines().last(), Some(hint));
    }
}

#[cfg(test)]
#[test]
fn every_refused_program_gets_a_sentence_for_the_person() {
    use credentials_core::program_place_reading::ProgramRefusal;

    let mut sentences = std::collections::BTreeSet::new();
    for reason in [
        "missing",
        "unreadable",
        "too_large",
        "path_unsafe",
        "not_absolute",
        "not_a_file",
        "not_executable",
        "script",
        "not_a_program",
        "raises_rights",
        "shell",
        "interpreter",
        "runs_programs",
        "passes_input_on",
    ] {
        // The names are the vault's own, so a renamed reason fails here.
        assert_eq!(
            ProgramRefusal::from_code(reason).map(ProgramRefusal::code),
            Some(reason)
        );
        let reply = format!("program_refused/permanent: reason={reason}");
        let error = route_reply(RouteCommit::Refused(reply.clone()), false).unwrap_err();
        let shown = error.to_string();
        assert!(!shown.lines().last().unwrap().contains(&reply), "{reason}");
        sentences.insert(shown.lines().last().unwrap().to_owned());
    }
    // Only a shell and an interpreter share theirs.
    assert_eq!(sentences.len(), 13);

    for reply in [
        "program_changed/permanent",
        "program_value_unusable/permanent",
        "limit_exceeded/permanent: reason=too_many_programs",
    ] {
        assert!(next_step(reply, false).is_some(), "{reply}");
    }
    for unknown in [
        "program_refused/permanent: reason=later",
        "row_changed/permanent",
    ] {
        assert!(next_step(unknown, false).is_none(), "{unknown}");
    }
}
