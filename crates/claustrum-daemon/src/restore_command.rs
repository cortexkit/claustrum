//! `ck-claustrum restore`: hand a restore step from `ck restore` to the running vault.

use std::{ffi::OsString, io, path::PathBuf, process::ExitCode, time::Duration};

use claustrum_outbound::outbound::{management_surface, OutboundClient, RouteCall};
use cortexkit_restore::{
    answer::{codes, Answer, AnswerResult},
    call::Call,
};
use credentials_core::contract::MODULE_ID;
use serde::Deserialize;
use serde_json::json;

use crate::managed_restore::{ManagedCall, Params, WrongCall, STEP};

/// THRESHOLD: `ck` ends a program that says nothing for five minutes.
const STEP_TIME: Duration = Duration::from_secs(280);

pub(super) fn run(args: &[OsString]) -> ExitCode {
    let call = match Call::parse(args.iter().cloned()).map_err(WrongCall::from) {
        Ok(call) => call,
        Err(wrong) => return wrong_call(&wrong),
    };
    let answer = if call.is_here() {
        // A restore only adds what is missing, so there is never anything to lose here.
        Answer::new(AnswerResult::Nothing, "Nothing here would be deleted.")
    } else {
        if let Err(wrong) = ManagedCall::try_from(&call) {
            return wrong_call(&wrong);
        }
        let Some(params) = Params::from_call(&call) else {
            return wrong_call(&WrongCall::Unsupported);
        };
        std::env::var_os("SUBC_CONNECTION_FILE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .and_then(|connection| submit(connection, params))
            .unwrap_or_else(no_answer)
    };
    match answer.write_to(&mut io::stdout().lock()) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) | Err(_) => ExitCode::FAILURE,
    }
}

fn wrong_call(wrong: &WrongCall) -> ExitCode {
    eprintln!("{wrong}");
    ExitCode::from(2)
}

/// The vault asks the service about the run. Without its answer nobody has done that.
fn no_answer() -> Answer {
    Answer::refused(codes::RUN_UNKNOWN, "The running vault did not answer.")
}

fn submit(connection: PathBuf, params: Params) -> Option<Answer> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    // A direct local client, even when the parent's environment still carries a
    // supervised module's identity.
    let client = OutboundClient::new(&connection, None);
    let call = RouteCall {
        target: management_surface(MODULE_ID),
        prelude: None,
        request: json!({"method": STEP, "params": params}),
    };
    let body = runtime
        .block_on(client.call_raw("restore-step", call, STEP_TIME))
        .ok()?;
    read_answer(body.expose())
}

fn read_answer(body: &[u8]) -> Option<Answer> {
    #[derive(Deserialize)]
    struct Reply {
        result: serde_json::Value,
    }
    let Reply { result } = serde_json::from_slice(body).ok()?;
    if result["error"]["code"] == "vault_locked" {
        let causes = cortexkit_causes::Causes::new(vec![crate::causes::fact(
            crate::causes::code!("vault_locked"),
        )])
        .expect("fixed vault cause");
        return Some(Answer::refused("vault_locked", "The vault is locked.").with_causes(&causes));
    }
    serde_json::from_value::<Answer>(result)
        .ok()
        .filter(|answer| answer.validate().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vault_reply_becomes_the_answer_and_anything_else_none() {
        let placed = json!({"result": {"result":"placed","code":"placed","sentence":"One came back.",
            "comes_back":[{"what":"credentials","count":1}]}});
        let answer = read_answer(placed.to_string().as_bytes()).unwrap();
        assert_eq!(answer.result, AnswerResult::Placed);
        assert_eq!(answer.exit_code(), 0);

        let locked = json!({"result": {"error":{"code":"vault_locked","class":"transient"}}});
        let answer = read_answer(locked.to_string().as_bytes()).unwrap();
        assert_eq!(answer.exit_code(), 1);
        assert_eq!(answer.code, "vault_locked");

        for other in [
            json!({"result": {"error":{"code":"not_found","class":"permanent"}}}),
            json!({"error": "refused"}),
            json!({"result": {"result":"placed","code":"placed"}}),
        ] {
            assert!(
                read_answer(other.to_string().as_bytes()).is_none(),
                "{other}"
            );
        }
        assert_eq!(no_answer().code, "run_unknown");
    }
}
