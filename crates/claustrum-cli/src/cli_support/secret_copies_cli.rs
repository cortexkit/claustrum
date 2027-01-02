use serde_json::{json, Value};

use crate::{
    admin_client::{self, RouteCommit},
    report::requiredln,
    CliError, GlobalArgs,
};

const INCOMPLETE: &str = "This list may be incomplete. Check other computers too.";
const NO_NAMES: &str = "CortexKit can't tell which keys or passwords were on that computer.";

pub(super) fn run(global: &GlobalArgs, verb: &str, args: &[String]) -> Result<(), CliError> {
    let (op, flag, field) = if verb == "copies-check" {
        ("secret.copies_check", "--fingerprint", "fingerprint")
    } else {
        ("secret.copies", "--check", "check_id")
    };
    let mut ids = args
        .windows(2)
        .filter_map(|pair| (pair[0] == flag).then_some(pair[1].as_str()));
    let id = ids
        .next()
        .filter(|id| credentials_core::federation::is_lower_hex_16_bytes(id));
    let Some(id) = id.filter(|_| ids.next().is_none()) else {
        return Err(CliError::Usage(format!(
            "Give {flag} once with 32 lowercase hex characters."
        )));
    };
    let Some(conn) = global.subc_conn.as_deref() else {
        return Err(CliError::Io("This check needs the running vault.".into()));
    };
    let reply = match admin_client::secret_copies(global, conn, json!({"op":op, "v":2, (field):id}))
    {
        RouteCommit::Committed(body) => body,
        RouteCommit::VaultClosed(message) => return Err(CliError::VaultClosed(message)),
        RouteCommit::VaultRestarting(message) => return Err(CliError::Io(message)),
        RouteCommit::Refused(message) | RouteCommit::LocalFailure(message) => {
            return Err(CliError::Io(message));
        }
        _ => {
            return Err(CliError::Io(
                "The running vault could not answer this check.".into(),
            ))
        }
    };
    if let Some(code) = reply["error"]["code"].as_str() {
        return Err(CliError::Io(format!("{}: {NO_NAMES}", code.escape_debug())));
    }
    if args.iter().any(|arg| arg == "--json") {
        requiredln!("{reply}")?;
        return Ok(());
    }
    if verb == "copies-check" {
        if let Some(id) = reply["check_id"].as_str() {
            requiredln!("{}", id.escape_debug())?;
        } else {
            requiredln!("{NO_NAMES}")?;
        }
        return Ok(());
    }
    requiredln!("{}", render(&reply)?)?;
    Ok(())
}

fn render(reply: &Value) -> Result<String, CliError> {
    let rows = reply["items"]
        .as_array()
        .ok_or_else(|| CliError::Io("The vault did not return a readable checklist.".into()))?;
    if rows.is_empty() {
        return Ok(NO_NAMES.to_owned());
    }
    let mut lines = vec!["Keys and passwords to change".to_owned()];
    for row in rows {
        let name = row["name"]
            .as_str()
            .ok_or_else(|| CliError::Io("The vault did not return a readable checklist.".into()))?;
        let mut line = match row["label"].as_str() {
            Some(label) => format!("  {} ({})", label.escape_debug(), name.escape_debug()),
            None => format!("  {}", name.escape_debug()),
        };
        if let Some(computer) = row["computer"].as_str() {
            line.push_str(&format!(" (on {})", computer.escape_debug()));
        }
        lines.push(line);
        if let Some(source) = row["id"].as_str().and_then(|id| id.strip_prefix("relay:")) {
            if matches!(source, "github" | "github-apps") {
                lines.push(format!("    CortexKit ends this shared key by itself once each of your other computers has its own. To end it now, run `ck account relay connect {source} --rotate` on the computer where you connected GitHub."));
            }
        }
    }
    lines.push(INCOMPLETE.to_owned());
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_checklist_says_what_a_person_calls_each_key() {
        let body = json!({"items": [
            {"domain":"credential","id":"apikey:openai:build","name":"apikey:openai:build","label":"OpenAI","kind":"api_key"},
            {"domain":"credential","id":"relay:github","name":"relay:github","label":"GitHub connection of your CortexKit account","kind":"opaque"},
            {"domain":"credential","id":"relay:github-apps","name":"relay:github-apps","label":"Bots","kind":"opaque"},
            {"domain":"credential","id":"relay:other","name":"relay:other","kind":"opaque"},
            {"domain":"credential","id":"opaque:own","name":"opaque:own","kind":"opaque"},
        ], "more":false});
        assert_eq!(
            render(&body).unwrap(),
            "Keys and passwords to change\n  OpenAI (apikey:openai:build)\n  GitHub connection of your CortexKit account (relay:github)\n    CortexKit ends this shared key by itself once each of your other computers has its own. To end it now, run `ck account relay connect github --rotate` on the computer where you connected GitHub.\n  Bots (relay:github-apps)\n    CortexKit ends this shared key by itself once each of your other computers has its own. To end it now, run `ck account relay connect github-apps --rotate` on the computer where you connected GitHub.\n  relay:other\n  opaque:own\nThis list may be incomplete. Check other computers too."
        );
    }

    #[test]
    fn copies_checklist_names_the_computer_and_never_promises_an_all_clear() {
        assert_eq!(
            render(&json!({"items": [], "more":false})).unwrap(),
            "CortexKit can't tell which keys or passwords were on that computer."
        );
        let body = json!({"items": [{"domain":"secret","name":"sudo","kind":"local_program","computer":"Studio"}], "more":false});
        assert_eq!(render(&body).unwrap(), "Keys and passwords to change\n  sudo (on Studio)\nThis list may be incomplete. Check other computers too.");
    }
}
