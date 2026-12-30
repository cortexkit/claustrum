//! Hand recovery words from a private stdin pipe to the running vault.

use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use claustrum_outbound::outbound::{management_surface, OutboundClient, RouteCall};
use credentials_core::{contract::MODULE_ID, secret::SecretBytes};
use serde::Serialize;

use crate::restore_key_route::{words_line, EntryAnswer, ENTER, WORDS_MAX_BYTES};

pub(super) fn run(args: &[OsString]) -> ExitCode {
    if args.len() != 1 || args[0] != "--stdin" {
        return ExitCode::from(2);
    }
    let answer = std::env::var_os("SUBC_CONNECTION_FILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .map_or_else(EntryAnswer::unavailable, invoke);
    write_line(&answer, io::stdout().lock())
}

fn invoke(path: PathBuf) -> EntryAnswer {
    if io::stdin().is_terminal()
        || subc_os::protect_current_thread().is_err()
        || credentials_core::harden_process().is_err()
    {
        return EntryAnswer::unavailable();
    }
    let Ok(stdin) = stdin_file() else {
        return EntryAnswer::unavailable();
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return EntryAnswer::unavailable();
    };
    let Ok(input) = bounded_input(stdin) else {
        return EntryAnswer::refused("recovery_key_wrong");
    };
    let Some(words) = std::str::from_utf8(input.expose())
        .ok()
        .and_then(words_line)
    else {
        return EntryAnswer::refused("recovery_key_wrong");
    };
    runtime.block_on(submit(&path, words))
}

// Duplicate stdin instead of reading through std's process-wide buffered stdin.
#[cfg(unix)]
fn stdin_file() -> io::Result<std::fs::File> {
    use std::os::fd::AsFd;
    io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(std::fs::File::from)
}

#[cfg(windows)]
fn stdin_file() -> io::Result<std::fs::File> {
    use std::os::windows::io::AsHandle;
    io::stdin()
        .as_handle()
        .try_clone_to_owned()
        .map(std::fs::File::from)
}

fn bounded_input(mut source: impl Read) -> Result<SecretBytes, ()> {
    let mut buffer = SecretBytes::new(vec![0; WORDS_MAX_BYTES + 1]).into_inner();
    let mut used = 0;
    loop {
        match source.read(&mut buffer[used..]) {
            Ok(0) => break,
            Ok(n) => used += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
        if used > WORDS_MAX_BYTES {
            return Err(());
        }
    }
    buffer.truncate(used);
    Ok(SecretBytes::new(std::mem::take(&mut *buffer)))
}

async fn submit(path: &Path, words: &str) -> EntryAnswer {
    #[derive(Serialize)]
    struct Request<'a> {
        method: &'static str,
        params: Params<'a>,
    }
    #[derive(Serialize)]
    struct Params<'a> {
        words: &'a str,
    }
    // The helper is a direct local client, even when its parent's environment
    // still carries a supervised module's identity.
    let client = OutboundClient::new(path, None);
    let call = RouteCall {
        target: management_surface(MODULE_ID),
        prelude: None,
        request: Request {
            method: ENTER,
            params: Params { words },
        },
    };
    client
        .call_serialized("restore-key-stdin", call, Duration::from_secs(60))
        .await
        .map_or_else(
            |_| EntryAnswer::unavailable(),
            |body| EntryAnswer::from_route(body.expose()),
        )
}

pub(super) fn write_line(answer: &EntryAnswer, mut out: impl Write) -> ExitCode {
    #[derive(Serialize)]
    struct Line<'a> {
        result: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        needs_key_id: Option<&'a str>,
    }
    let (line, exit) = match answer {
        EntryAnswer::Accepted => (
            Line {
                result: "accepted",
                code: None,
                needs_key_id: None,
            },
            ExitCode::SUCCESS,
        ),
        EntryAnswer::Refused(code, hint) => (
            Line {
                result: "refused",
                code: Some(code),
                needs_key_id: hint.as_deref(),
            },
            ExitCode::FAILURE,
        ),
    };
    if serde_json::to_writer(&mut out, &line).is_err()
        || out.write_all(b"\n").is_err()
        || out.flush().is_err()
    {
        return ExitCode::FAILURE;
    }
    exit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_key_stdin_accepts_4096_bytes_and_refuses_4097() {
        let accepted = " ".repeat(4094) + "\r\n";
        let refused = " ".repeat(4095) + "\r\n";
        assert!(bounded_input(accepted.as_bytes()).is_ok());
        assert!(bounded_input(refused.as_bytes()).is_err());
        assert!(words_line(&accepted).is_some());
        assert!(words_line(&refused).is_none());
        assert_eq!(words_line("ONE two\r\n"), Some("ONE two"));
        assert_eq!(words_line("ONE two\n"), Some("ONE two"));
        assert_eq!(words_line("ONE two"), Some("ONE two"));
        assert_eq!(words_line("one\ntwo\n"), None);
    }
}
