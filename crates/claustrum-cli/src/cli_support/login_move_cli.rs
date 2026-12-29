//! `ck auth move`: let another of the person's computers hold a sign-in from now on.
//!
//! The vault does the work after this command has ended. The command only says where
//! each sign-in stands, including when a vault can't move it.

use credentials_core::admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V2};
use credentials_core::store::{
    leaving_login_replacement_read_only, leaving_logins_read_only, login_move_message,
    other_live_handles_read_only, LeavingLogin, ReplacementLoginBlock,
};
use serde_json::{json, Value};
use std::process::ExitCode;

use crate::status_cli::inventory_auth;
use crate::{
    commit_admin, format_ts_ms, has_flag, optional, parse_inventory, request_admin_status,
    store_path, CliError, GlobalArgs,
};

const USAGE: &str = "move needs --to <computer> and --id <id> or --all, or --cancel and --id <id>";
const NEEDS_REAUTH: &str = "needs_reauth";

/// What the arguments ask for.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    /// `None` means every sign-in.
    id: Option<String>,
    /// `None` cancels.
    to: Option<String>,
    drop_handles: bool,
}

fn request(args: &[String]) -> Result<Request, CliError> {
    let id = optional(args, "--id");
    let to = optional(args, "--to");
    let drop_handles = has_flag(args, "--drop-handles");
    let cancel = has_flag(args, "--cancel");
    let one_target = id.is_some() != has_flag(args, "--all");
    let one_way = cancel != to.is_some() && !(cancel && drop_handles);
    if !one_target || !one_way {
        return Err(CliError::Usage(USAGE.into()));
    }
    Ok(Request {
        id,
        to,
        drop_handles,
    })
}

/// Every sign-in that this vault holds, or every one on its way for a cancel.
fn all_ids(global: &GlobalArgs, cancel: bool) -> Result<Vec<String>, CliError> {
    if cancel {
        let db = credentials_core::usable::open_store_read_only(&store_path(global))
            .map_err(|error| CliError::Io(error.to_string()))?;
        let leaving = leaving_logins_read_only(&db).map_err(CliError::Store)?;
        return Ok(leaving.into_iter().map(|row| row.credential_id).collect());
    }
    let auth = inventory_auth(global)?;
    Ok(parse_inventory(&request_admin_status(global)?)?
        .into_iter()
        .filter(|(state, _, id, ..)| {
            state == "active"
                && auth
                    .get(id)
                    .and_then(|entry| entry.refresh_adapter.as_deref())
                    .is_some_and(|adapter| adapter != "github_app")
        })
        .map(|(_, _, id, ..)| id)
        .collect())
}

/// The code, class and text of a refusal, which the vault writes as
/// `<code>/<class>: <text>`.
fn refusal(message: &str) -> Option<(&str, &str, Option<&str>)> {
    let (head, text) = match message.split_once(": ") {
        Some((head, text)) => (head, Some(text)),
        None => (message, None),
    };
    let (code, class) = head.split_once('/')?;
    let word =
        |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    (word(code) && word(class)).then_some((code, class, text))
}

fn move_block_lines(block: Option<ReplacementLoginBlock>) -> Vec<String> {
    match block {
        Some(block) => vec![
            format!("  {}", block.message()),
            "  This computer won't send it again.".into(),
        ],
        None => vec!["  One of the two computers can't move this sign-in now.".into()],
    }
}

/// The lines for a sign-in whose move the vault answered.
fn answer_lines(
    answer: &Value,
    computer: &str,
    replacement: impl FnOnce(&str) -> Result<Option<ReplacementLoginBlock>, CliError>,
) -> Result<Vec<String>, CliError> {
    let text = |field: &str| answer[field].as_str().unwrap_or_default();
    let credential_id = text("credential_id");
    let id = credential_id.escape_debug();
    let computer = computer.escape_debug();
    Ok(match text("state") {
        "moved" => vec![format!("{id}: {computer} holds it from now on.")],
        "cancelled" => vec![format!("{id}: stopped. This computer keeps it.")],
        "replaced" => vec![format!(
            "{id}: you signed in again meanwhile, so it stays on this computer."
        )],
        _ if text("code") == NEEDS_REAUTH => {
            let mut lines = vec![format!("{id}: the move to {computer} isn't finished.")];
            lines.extend(move_block_lines(replacement(credential_id)?));
            lines.push(format!("  To stop it: ck auth move --cancel --id {id}"));
            lines
        }
        _ => {
            let mut lines = vec![format!(
                "{id}: on its way to {computer}. This computer keeps trying."
            )];
            lines.extend(login_move_message(text("code")).map(|why| format!("  {why}")));
            lines.push(format!("  To stop it: ck auth move --cancel --id {id}"));
            lines
        }
    })
}

/// What `ck auth status` says about a sign-in on its way.
pub(super) fn status_lines(
    db: &rusqlite::Connection,
    leaving: &LeavingLogin,
) -> Result<Vec<String>, CliError> {
    let id = leaving.credential_id.escape_debug();
    let mut lines = vec![format!(
        "{id} is on its way to {} since {}. To stop it: ck auth move --cancel --id {id}",
        leaving.to.escape_debug(),
        format_ts_ms(leaving.since_ms),
    )];
    if leaving.last_code.as_deref() == Some(NEEDS_REAUTH) {
        let block = leaving_login_replacement_read_only(db, &leaving.credential_id)
            .map_err(CliError::Store)?;
        lines.extend(move_block_lines(block));
    } else {
        let why = leaving.last_code.as_deref().and_then(login_move_message);
        lines.extend(why.map(|why| format!("  {why}")));
    }
    Ok(lines)
}

/// What `ck auth status --json` says about it.
pub(super) fn status_json(leaving: &LeavingLogin) -> Value {
    let mut row = json!({
        "credential_id": leaving.credential_id,
        "to": leaving.to,
        "since_ms": leaving.since_ms,
    });
    if let Some(code) = &leaving.last_code {
        row["code"] = json!(code);
    }
    row
}

pub fn cmd_move(global: &GlobalArgs, args: &[String]) -> Result<(), CliError> {
    let Request {
        id,
        to,
        drop_handles,
    } = request(args)?;
    let as_json = has_flag(args, "--json");
    let ids = match id {
        Some(id) => vec![id],
        None => all_ids(global, to.is_none())?,
    };
    let mut answers = Vec::new();
    let mut refused = false;
    for id in ids {
        let op = match &to {
            Some(to) => AdminOpBody::LoginMove {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: id.clone(),
                to: to.clone(),
                drop_handles,
            },
            None => AdminOpBody::LoginMoveCancel {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: id.clone(),
            },
        };
        let message = match commit_admin(global, op) {
            Ok(answer) => {
                if !as_json {
                    let member = answer["to"].as_str().unwrap_or_default();
                    let lines = answer_lines(&answer, to.as_deref().unwrap_or(member), |id| {
                        let db =
                            credentials_core::usable::open_store_read_only(&store_path(global))
                                .map_err(|error| CliError::Io(error.to_string()))?;
                        leaving_login_replacement_read_only(&db, id).map_err(CliError::Store)
                    })?;
                    for line in lines {
                        println!("{line}");
                    }
                }
                answers.push(answer);
                continue;
            }
            Err(CliError::RouteRefused(message)) => message,
            // The person said no, or nothing can be asked. The next one would end alike.
            Err(error) => return Err(error),
        };
        let Some((code, class, text)) = refusal(&message) else {
            return Err(CliError::RouteRefused(message));
        };
        refused = true;
        answers.push(json!({
            "credential_id": id,
            "error": { "code": code, "class": class, "message": text },
        }));
        if !as_json {
            eprintln!("{}: {}", id.escape_debug(), text.unwrap_or(code));
            if code == "login_move_handles_exist" {
                print_handles(global, &id);
            }
        }
    }
    if as_json {
        super::report::requiredln!("{}", json!({ "v": 1, "moves": answers }))?;
    } else if answers.is_empty() {
        println!(
            "no sign-in to {}",
            if to.is_some() { "move" } else { "stop" }
        );
    }
    if refused {
        return Err(CliError::Reported(ExitCode::FAILURE));
    }
    Ok(())
}

fn print_handles(global: &GlobalArgs, id: &str) {
    for (hash, minted) in
        other_live_handles_read_only(&store_path(global), id, "").unwrap_or_default()
    {
        eprintln!("  handle {hash}, made {}", format_ts_ms(minted));
    }
    eprintln!("  To move it and end these handles, add --drop-handles.");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &str) -> Option<Request> {
        let args: Vec<String> = args.split_whitespace().map(str::to_owned).collect();
        request(&args).ok()
    }

    #[test]
    fn move_takes_one_target_and_one_way() {
        let asked = parse("--id oauth:work --to studio --drop-handles").unwrap();
        assert_eq!(asked.id.as_deref(), Some("oauth:work"));
        assert_eq!(asked.to.as_deref(), Some("studio"));
        assert!(asked.drop_handles);
        assert_eq!(parse("--all --to studio").unwrap().id, None);
        assert_eq!(parse("--cancel --id oauth:work").unwrap().to, None);
        assert!(parse("--cancel --all").is_some());
        for wrong in [
            "",
            "--id oauth:work",
            "--to studio",
            "--all",
            "--cancel",
            "--id oauth:work --all --to studio",
            "--cancel --id oauth:work --to studio",
            "--cancel --id oauth:work --drop-handles",
        ] {
            assert_eq!(parse(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_refusal_is_read_with_and_without_its_text() {
        assert_eq!(
            refusal("home_unreachable/transient: That computer isn't on."),
            Some((
                "home_unreachable",
                "transient",
                Some("That computer isn't on.")
            ))
        );
        assert_eq!(
            refusal("needs_reauth/auth_required"),
            Some(("needs_reauth", "auth_required", None))
        );
        assert_eq!(refusal("bad MAC"), None);
        assert_eq!(refusal("disk I/O error: /tmp/x"), None);
    }

    #[test]
    fn each_end_of_a_move_reads_as_a_sentence() {
        let answer = |state: &str| json!({"credential_id": "oauth:work", "state": state});
        fn no_lookup(_: &str) -> Result<Option<ReplacementLoginBlock>, CliError> {
            panic!("this answer doesn't need to read the replacement ledger");
        }
        assert_eq!(
            answer_lines(&answer("moved"), "Mac Studio", no_lookup).unwrap(),
            ["oauth:work: Mac Studio holds it from now on."]
        );
        assert_eq!(
            answer_lines(&answer("cancelled"), "x", no_lookup).unwrap(),
            ["oauth:work: stopped. This computer keeps it."]
        );
        let mut open = answer("moving");
        open["code"] = json!("home_unreachable");
        assert_eq!(
            answer_lines(&open, "Mac Studio", no_lookup).unwrap(),
            [
                "oauth:work: on its way to Mac Studio. This computer keeps trying.",
                "  That computer isn't on right now, or doesn't share its sign-ins with this one.",
                "  To stop it: ck auth move --cancel --id oauth:work",
            ]
        );
    }

    #[test]
    fn status_names_a_sign_in_on_its_way_and_why_it_waits() {
        let leaving = LeavingLogin {
            credential_id: "oauth:work".into(),
            to: "fed-computer:0123456789abcdef0123456789abcdef".into(),
            since_ms: 1_800_000_000_000,
            last_code: Some("vault_update_needed".into()),
        };
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let lines = status_lines(&db, &leaving).unwrap();
        assert!(lines[0].starts_with(
            "oauth:work is on its way to fed-computer:0123456789abcdef0123456789abcdef since "
        ));
        assert!(lines[0].ends_with("To stop it: ck auth move --cancel --id oauth:work"));
        assert_eq!(lines[1], "  Update CortexKit on that computer first.");
        assert_eq!(status_json(&leaving)["code"], "vault_update_needed");
    }

    fn open_move_fixture() -> (rusqlite::Connection, LeavingLogin) {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE cortexkit_schema_version (namespace TEXT, version INTEGER);
             INSERT INTO cortexkit_schema_version VALUES ('credentials', 100);
             CREATE TABLE credentials (credential_id TEXT, incarnation TEXT, sign_in_id TEXT);
             INSERT INTO credentials VALUES ('oauth:work', 'incarnation', 'sign-in');
             CREATE TABLE login_moves (credential_id TEXT, incarnation TEXT, direction TEXT, state TEXT);
             INSERT INTO login_moves VALUES ('oauth:work', 'incarnation', 'out', 'leaving');",
        ).unwrap();
        let leaving = LeavingLogin {
            credential_id: "oauth:work".into(),
            to: "Mac Studio".into(),
            since_ms: 0,
            last_code: Some(NEEDS_REAUTH.into()),
        };
        (db, leaving)
    }

    fn committed_replacement_schema(db: &rusqlite::Connection) {
        db.execute(
            "INSERT INTO cortexkit_schema_version VALUES ('credentials', ?1)",
            [credentials_core::store::newest_migration_version()],
        )
        .unwrap();
        db.execute_batch(
            "CREATE TABLE replacement_ledger (state TEXT, at_ms INTEGER);
             CREATE TABLE replacement_sign_in_fence (sign_in_id TEXT);",
        )
        .unwrap();
    }

    fn open_answer(
        db: &rusqlite::Connection,
        leaving: &LeavingLogin,
    ) -> Result<Vec<String>, CliError> {
        let answer = json!({
            "credential_id": leaving.credential_id,
            "state": "moving",
            "code": leaving.last_code,
        });
        answer_lines(&answer, &leaving.to, |id| {
            leaving_login_replacement_read_only(db, id).map_err(CliError::Store)
        })
    }

    #[test]
    fn a_move_that_needs_reauth_names_only_a_committed_local_cause() {
        let (db, leaving) = open_move_fixture();
        let assert_output = |why: &str, local: bool| {
            let mut answer = vec!["oauth:work: the move to Mac Studio isn't finished.", why];
            let mut status = vec![
                "oauth:work is on its way to Mac Studio since 1970-01-01 00:00:00. To stop it: ck auth move --cancel --id oauth:work",
                why,
            ];
            if local {
                answer.push("  This computer won't send it again.");
                status.push("  This computer won't send it again.");
            }
            answer.push("  To stop it: ck auth move --cancel --id oauth:work");
            assert_eq!(open_answer(&db, &leaving).unwrap(), answer);
            assert_eq!(status_lines(&db, &leaving).unwrap(), status);
        };

        let unknown = "  One of the two computers can't move this sign-in now.";
        assert_output(unknown, false);
        committed_replacement_schema(&db);
        // The move code alone cannot distinguish a pending local hold from a remote refusal.
        assert_output(unknown, false);

        db.execute_batch(
            "INSERT INTO replacement_ledger VALUES ('replaced', 10);
             INSERT INTO replacement_sign_in_fence VALUES ('sign-in');",
        )
        .unwrap();
        assert_output(
            "  This computer was replaced. Keep it as a new computer before signing in again.",
            true,
        );
        db.execute_batch("UPDATE replacement_ledger SET state = 'kept';")
            .unwrap();
        assert_output("  Sign in again on this computer.", true);

        db.execute_batch("UPDATE credentials SET sign_in_id = NULL;")
            .unwrap();
        assert_output(unknown, false);
        db.execute_batch("INSERT INTO replacement_sign_in_fence VALUES ('incarnation');")
            .unwrap();
        assert_output("  Sign in again on this computer.", true);
    }

    #[test]
    fn current_schema_move_refusal_does_not_hide_unreadable_replacement_state() {
        let (db, leaving) = open_move_fixture();
        committed_replacement_schema(&db);
        for table in ["replacement_ledger", "replacement_sign_in_fence"] {
            db.execute_batch(&format!("ALTER TABLE {table} RENAME TO unavailable;"))
                .unwrap();
            assert!(matches!(
                open_answer(&db, &leaving),
                Err(CliError::Store(_))
            ));
            assert!(matches!(
                status_lines(&db, &leaving),
                Err(CliError::Store(_))
            ));
            db.execute_batch(&format!("ALTER TABLE unavailable RENAME TO {table};"))
                .unwrap();
        }
    }
}
