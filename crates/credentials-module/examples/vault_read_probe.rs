#![forbid(unsafe_code)]

//! `vault_read_probe` — read a credential from a LIVE vault daemon by handle.
//!
//! A hand-driving consumer for the credential vault: it authenticates as a client
//! over the subc loopback handshake, waits for the vault module to appear in the
//! catalog, opens a route to its ManagementSurface, and issues `credential.get`
//! for a capability handle — printing whether the payload came back, without ever
//! printing the secret itself. It is the operator-facing twin of the e2e harness's
//! consumer driver, useful for verifying a real vault end-to-end.
//!
//! Usage:
//!   cargo run -p credentials-module --example vault_read_probe -- \
//!     --subc <connection-file> --handle <ckh_...>
//!   Prefer --handle-file <path> to keep the handle out of argv.
//!
//! Enrollment (add --subc <connection-file> to each invocation):
//!   --enroll-propose <name> --enroll-secret-out <new-path>
//!   --enroll-poll <id> --enroll-secret-file <path>
//!     --enrollment-token-out <new-path>
//!   --scoped-id <credential-id> --enrollment-token-file <path>
//!
//! Input files must be nonempty; one trailing newline is removed. Output files
//! are created new with mode 0600. The legacy --enroll-secret <hex> and
//! --enrollment-token <token> flags still work, but cannot be combined with their
//! file forms. Without the output flags, enrollment secrets still go to stderr.
//!
//! It deliberately does NOT print the credential payload bytes (only its length),
//! so running it against a real credential does not splash the
//! token across a terminal or log.
//! On Unix, `--payload-out` hands the raw bytes to a separate pipe and refuses files and terminals.

use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use credentials_core::http::ensure_tls_provider;
use serde_json::{json, Value};
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{net::TcpStream, time::Instant};

const MODULE_ID: &str = "claustrum";
const SETUP_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(15);

fn argument_error(error: String) -> ! {
    eprintln!("vault_read_probe: {error}");
    std::process::exit(2);
}

fn required_path(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<PathBuf, String> {
    args.next()
        .map(PathBuf::from)
        .ok_or_else(|| format!("{flag} needs a path"))
}

#[derive(Default)]
struct PayloadOutArgs {
    path: Option<PathBuf>,
    other_mode: bool,
}

impl PayloadOutArgs {
    fn parse_flag(
        &mut self,
        flag: &str,
        args: &mut impl Iterator<Item = String>,
    ) -> Result<bool, String> {
        match flag {
            "--payload-out" => {
                self.path = Some(required_path(args, flag)?);
                Ok(true)
            }
            // Only allow options that leave the request and reporting on a plain read.
            "--subc"
            | "--as-module"
            | "--handle"
            | "--handle-file"
            | "--force-refresh"
            | "--min-ttl-ms"
            | "--scoped-id"
            | "--scoped-min-ttl-ms"
            | "--enrollment-token"
            | "--enrollment-token-file" => Ok(false),
            _ => {
                self.other_mode = true;
                Ok(false)
            }
        }
    }

    fn destination(self, has_handle: bool, has_id: bool) -> Result<Option<PathBuf>, String> {
        if self.path.is_some() && (has_handle == has_id || self.other_mode) {
            return Err(
                "--payload-out is only for one plain read, by --handle, --handle-file or --scoped-id"
                    .into(),
            );
        }
        Ok(self.path)
    }
}

#[cfg(unix)]
fn open_payload_out(path: &Path) -> Result<File, String> {
    use std::os::fd::AsFd;

    open_payload_out_with_stdio(path, [std::io::stdout().as_fd(), std::io::stderr().as_fd()])
}

#[cfg(unix)]
fn open_payload_out_with_stdio(
    path: &Path,
    stdio: [std::os::fd::BorrowedFd<'_>; 2],
) -> Result<File, String> {
    use std::{
        fs::OpenOptions,
        io::IsTerminal,
        os::unix::fs::{FileTypeExt, MetadataExt},
    };

    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| format!("cannot open --payload-out {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect --payload-out {}: {error}", path.display()))?;
    if file.is_terminal() || !metadata.file_type().is_fifo() {
        return Err(format!(
            "--payload-out {} must be a pipe, not a file or terminal",
            path.display()
        ));
    }

    // A redirected stdout or stderr can also be a pipe, even through a different path.
    for fd in stdio {
        let stream = fd
            .try_clone_to_owned()
            .map(File::from)
            .and_then(|file| file.metadata())
            .map_err(|error| {
                format!("cannot check --payload-out against stdout/stderr: {error}")
            })?;
        if (metadata.dev(), metadata.ino()) == (stream.dev(), stream.ino()) {
            return Err("--payload-out must not point to stdout or stderr".into());
        }
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_payload_out(_path: &Path) -> Result<File, String> {
    Err("--payload-out is only supported on Unix".into())
}

fn secret_input(
    value: Option<String>,
    path: Option<PathBuf>,
    flag: &str,
    file_flag: &str,
) -> Result<Option<String>, String> {
    match (value, path) {
        // Silently choosing either form could send a different bearer secret
        // than the caller intended, making a local mistake look like a vault refusal.
        (Some(_), Some(_)) => Err(format!("pass {flag} OR {file_flag}, not both")),
        (Some(value), None) => Ok(Some(value)),
        (None, Some(path)) => {
            let raw = std::fs::read_to_string(&path)
                .map_err(|error| format!("cannot read {file_flag} {}: {error}", path.display()))?;
            // Accept one editor/shell line ending without changing other secret bytes.
            let value = raw
                .strip_suffix("\r\n")
                .or_else(|| raw.strip_suffix('\n'))
                .unwrap_or(&raw);
            if value.is_empty() {
                return Err(format!("{file_flag} {} is empty", path.display()));
            }
            Ok(Some(value.to_string()))
        }
        (None, None) => Ok(None),
    }
}

fn write_secret_file(path: &Path, secret: &str) -> Result<(), String> {
    #[cfg(unix)]
    let opened = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    };
    #[cfg(windows)]
    let opened = subc_os::windows_acl::create_private_file(path);
    let mut file =
        opened.map_err(|error| format!("cannot create secret file {}: {error}", path.display()))?;
    file.write_all(secret.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("cannot write secret file {}: {error}", path.display()))
}

fn request_secret_output(secret: &str, path: Option<&Path>) -> Result<String, String> {
    if let Some(path) = path {
        write_secret_file(path, secret)?;
        Ok(format!(
            "[probe] request_secret written to {}",
            path.display()
        ))
    } else {
        Ok(format!(
            "[probe] request_secret (keep, needed to poll): {secret}"
        ))
    }
}

fn enrollment_poll_output(mut reply: Value, path: Option<&Path>) -> Result<String, String> {
    if let Some(path) = path {
        if let Some(token) = reply
            .get_mut("result")
            .and_then(|result| result.get_mut("token"))
        {
            let value = token
                .as_str()
                .ok_or("enroll_poll returned a non-string token")?;
            write_secret_file(path, value)?;
            *token = json!(format!("<written to {}>", path.display()));
        }
    }
    Ok(serde_json::to_string(&reply).unwrap_or_default())
}

const HELP: &str = "usage: vault_read_probe --subc <connection-file> [options]

Exercise credential and enrollment requests against a running vault.

  --subc <path>                supervisor connection file
  --as-module <id>             connect as this module
  --handle <handle>            credential handle (prefer --handle-file)
  --handle-file <path>         read the handle from a private file
  --payload-out <path>         send the bytes of one plain read to a Unix pipe
  --force-refresh              refresh the credential even if it is still fresh
  --describe                   show credential metadata instead of its value
  --min-ttl-ms <ms>            refresh if less than this lifetime remains
  --show-account-id            show just the account id claim from the token
  --show-claims                show the token claims, not the token itself
  --status                     check the state of a credential by handle
  --status-id <id>             check the state by credential id (repeatable)
  --scoped-id <id>             use the caller's grants to address a credential
  --scoped-min-ttl-ms <ms>      minimum remaining lifetime for a read by id
  --list-scoped                list credentials the caller can access by id
  --watch-scoped <seconds>      listen for changes to that list for this long
  --wire                       show raw read replies with the payload removed
  --sign <text>                sign these bytes instead of reading a credential
  --sign-file <path>            sign the exact bytes in this file
  --public-key                 show the credential's public signing key
  --open-fields <path>          open a message from this file; needs --scoped-id
  --seal-fields <path>          seal a message from this file; needs --scoped-id
  --report-auth-failure        report a rejection; needs --record-version
  --provider-status <status>   HTTP status to report (default: 401)
  --record-version <number>    credential version that was rejected
  --reporter-source <name>     label the source of the rejection report
  --anthropic-headers          check the models endpoint and show header details
  --meta-models <model>         list Meta models and send one test request
  --meta-cache <model>          send Meta cache probes and report usage
  --enroll-propose <name>       request enrollment under this consumer name
  --enroll-poll <id>            poll this enrollment request
  --enroll-secret <secret>     poll secret (prefer --enroll-secret-file)
  --enroll-secret-file <path>  read the request secret from a private file
  --enroll-secret-out <path>   save the new request secret in a private file
  --enrollment-token <token>   consumer token (prefer --enrollment-token-file)
  --enrollment-token-file <path>  read the consumer token from a private file
  --enrollment-token-out <path>   save the issued token in a private file
  --help, -h                   show this usage and exit";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    ensure_tls_provider();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{HELP}");
        return;
    }
    let mut subc: Option<PathBuf> = None;
    let mut handle: Option<String> = None;
    let mut handle_file: Option<PathBuf> = None;
    let mut payload_out_args = PayloadOutArgs::default();
    let mut force_refresh = false;
    let mut describe = false;
    let mut min_ttl_ms: Option<i64> = None;
    let mut show_account_id = false;
    let mut show_claims = false;
    let mut report_auth_failure = false;
    let mut status = false;
    let mut reporter_source: Option<String> = None;
    // Repeatable: `--status-id A --status-id B` compares two scoped answers in ONE bind,
    // because the anti-enumeration property is about whether two bodies agree.
    let mut status_ids: Option<Vec<String>> = None;
    let mut scoped_id: Option<String> = None;
    let mut list_scoped = false;
    let mut watch_scoped_secs: Option<u64> = None;
    let mut wire = false;
    let mut as_module: Option<String> = None;
    let mut enroll_propose: Option<String> = None;
    let mut enroll_poll: Option<String> = None;
    let mut enroll_secret: Option<String> = None;
    let mut enroll_secret_file: Option<PathBuf> = None;
    let mut enroll_secret_out: Option<PathBuf> = None;
    let mut enrollment_token: Option<String> = None;
    let mut enrollment_token_file: Option<PathBuf> = None;
    let mut enrollment_token_out: Option<PathBuf> = None;
    let mut scoped_min_ttl_ms: Option<i64> = None;
    let mut sign_payload: Option<String> = None;
    let mut sign_file: Option<PathBuf> = None;
    let mut public_key = false;
    let mut open_fields: Option<PathBuf> = None;
    let mut seal_fields: Option<PathBuf> = None;
    let mut provider_status: u16 = 401;
    let mut record_version: Option<u64> = None;
    let mut anthropic_headers = false;
    let mut meta_models: Option<String> = None;
    let mut meta_cache: Option<String> = None;

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if payload_out_args
            .parse_flag(&arg, &mut args)
            .unwrap_or_else(|error| argument_error(error))
        {
            continue;
        }
        match arg.as_str() {
            "--subc" => subc = args.next().map(PathBuf::from),
            "--handle" => handle = args.next(),
            // Read the handle from a file instead of the command line. A capability handle
            // is a bearer secret: `--handle ckh_...` puts it in argv, which means shell
            // history, `ps` output for any local user, CI logs, and -- when an agent runs
            // the probe -- the tool transcript, which leaves the machine. The file form
            // keeps it in a mode-600 file the process reads itself, so the secret never
            // appears in a place that is copied by default.
            "--handle-file" => handle_file = args.next().map(PathBuf::from),
            // Force a refresh-on-read regardless of the token's recorded expiry. This
            // makes the "google's token is dead, the vault refreshes it live" proof
            // DETERMINISTIC: without it, a credential whose auth.json carried no
            // `expires` is treated as not-stale and served as-is (no refresh), so an
            // empty google access token would come back empty and look like a failure.
            "--force-refresh" => force_refresh = true,
            "--describe" => describe = true,
            // Sends ONE `GET https://api.anthropic.com/v1/models` with the served key and
            // prints only the status and response header NAMES, plus the values of headers
            // naming an organization, workspace or project. Used to learn whether Anthropic
            // reveals which workspace an API key belongs to. The key itself is never printed.
            "--anthropic-headers" => anthropic_headers = true,
            // With the served Meta inference key: `GET https://api.meta.ai/v1/models`, printing
            // only model ids, then ONE minimal request to the named model, printing its
            // status and any error message. The key itself is never printed.
            "--meta-models" => meta_models = args.next(),
            // With the served Meta key: sends the same ~5k-token input twice without a
            // `prompt_cache_key`, then twice with one, printing each call's raw `usage`
            // block. Tells whether Meta caches prompts and whether it needs the key.
            "--meta-cache" => meta_cache = args.next(),
            // Refresh if the token has less than this many ms of life left.
            "--min-ttl-ms" => {
                min_ttl_ms = args.next().and_then(|v| v.parse().ok());
            }
            // Decode the served payload AS a JWT client-side and print ONLY the
            // non-secret ChatGPT account-id claim. Useful when the daemon predates
            // the GetResult.account_id field: the payload already carries the claim,
            // so the probe can surface it without printing the token.
            "--show-account-id" => show_account_id = true,
            // Decode the served payload AS a JWT and print its full claims object
            // (pretty JSON). The claims are the token's non-secret self-description
            // (issuer, audience, scopes, account bindings, expiry); the token itself
            // — header+signature, the actual bearer secret — is never printed. For
            // diffing two grants' claim sets during entitlement forensics.
            "--show-claims" => show_claims = true,
            // Send `credential.report_auth_failure` INSTEAD of a get, reporting the
            // given provider status against the given record_version.
            //
            // This exists so the report path can be exercised against a running vault
            // at all. It otherwise has no client: the only way to produce a report is a
            // consumer meeting a real provider 401, so the vault's handling of one was
            // covered by unit tests and by nothing live.
            //
            // Reporting a version the store has already moved past is the SAFE way to
            // drive it: the invalidate is version-gated, so a stale version changes
            // nothing, while the surrounding diagnostics still record the observation.
            // Point it at a disposable credential regardless -- a report at the CURRENT
            // version will mark that credential needs_reauth, which is the whole point
            // of the call.
            "--report-auth-failure" => report_auth_failure = true,
            // Exercise `credential.sign` / `credential.public_key` over the wire.
            //
            // These are route ops with NO CLI verb -- they exist for consumers, so
            // nothing an operator can run proves they answer. That gap is not
            // theoretical: the deploy that shipped them passed every acceptance leg
            // (hashes, identifiers, inode, serving count, fenced write) while these two
            // surfaces had never been called once. `scripts/accept-deploy.sh` says so
            // itself -- it asks whether the right bytes are in the right place, never
            // whether a behaviour is reachable.
            "--status" => status = true,
            "--reporter-source" => {
                reporter_source = args.next();
            }
            "--as-module" => {
                let Some(id) = args.next() else {
                    eprintln!("vault_read_probe: --as-module needs a module id");
                    std::process::exit(2);
                };
                as_module = Some(id);
            }
            "--enroll-propose" => {
                let Some(name) = args.next() else {
                    eprintln!("vault_read_probe: --enroll-propose needs a consumer name");
                    std::process::exit(2);
                };
                enroll_propose = Some(name);
            }
            "--enroll-poll" => {
                let Some(id) = args.next() else {
                    eprintln!("vault_read_probe: --enroll-poll needs a request id");
                    std::process::exit(2);
                };
                enroll_poll = Some(id);
            }
            "--enroll-secret" => {
                let Some(secret) = args.next() else {
                    eprintln!("vault_read_probe: --enroll-secret needs the request secret");
                    std::process::exit(2);
                };
                enroll_secret = Some(secret);
            }
            "--enroll-secret-file" => {
                enroll_secret_file = Some(
                    required_path(&mut args, &arg).unwrap_or_else(|error| argument_error(error)),
                );
            }
            "--enroll-secret-out" => {
                enroll_secret_out = Some(
                    required_path(&mut args, &arg).unwrap_or_else(|error| argument_error(error)),
                );
            }
            "--enrollment-token-file" => {
                enrollment_token_file = Some(
                    required_path(&mut args, &arg).unwrap_or_else(|error| argument_error(error)),
                );
            }
            "--enrollment-token-out" => {
                enrollment_token_out = Some(
                    required_path(&mut args, &arg).unwrap_or_else(|error| argument_error(error)),
                );
            }
            "--enrollment-token" => {
                let Some(token) = args.next() else {
                    eprintln!("vault_read_probe: --enrollment-token needs a token");
                    std::process::exit(2);
                };
                enrollment_token = Some(token);
            }
            // THE OP A CONSUMER SPENDS MOST, and it had no probe arm until the
            // anthropic-auth seat asked for a live acceptance that exercises it. That
            // absence is how `list_scoped` shipped querying grants under a hardcoded
            // `reserved` kind: nothing an operator could run would have shown it.
            "--list-scoped" => list_scoped = true,
            // Hold an `auth.watch_scoped` subscription for this many seconds, printing
            // each notice and how the watch ended. The caller's `list_scoped` view is
            // printed first, so the seq-1 notice can be compared against it.
            "--watch-scoped" => {
                watch_scoped_secs = Some(
                    args.next()
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or_else(|| {
                            argument_error("--watch-scoped needs a number of seconds".into())
                        }),
                );
            }
            // Print each scoped reply as the exact JSON the daemon served, with the
            // payload bytes replaced. Consumers pin real wire bytes in their fixtures;
            // a description of the reply is not a substitute for its keys and values.
            "--wire" => wire = true,
            "--scoped-id" => {
                let Some(id) = args.next() else {
                    eprintln!("vault_read_probe: --scoped-id needs a credential id");
                    std::process::exit(2);
                };
                scoped_id = Some(id);
            }
            "--scoped-min-ttl-ms" => {
                let Some(raw) = args.next() else {
                    eprintln!("vault_read_probe: --scoped-min-ttl-ms needs a value");
                    std::process::exit(2);
                };
                match raw.parse::<i64>() {
                    Ok(ms) => scoped_min_ttl_ms = Some(ms),
                    Err(_) => {
                        eprintln!("vault_read_probe: --scoped-min-ttl-ms must be an integer");
                        std::process::exit(2);
                    }
                }
            }
            "--status-id" => {
                let id = args.next().unwrap_or_else(|| {
                    eprintln!("vault_read_probe: --status-id needs a credential id");
                    std::process::exit(2);
                });
                status_ids.get_or_insert_with(Vec::new).push(id);
            }
            "--sign" => sign_payload = args.next(),
            // SIGN THE FILE'S EXACT BYTES, never a shell-quoted copy of them.
            //
            // `--sign` takes its payload through argv, which is a one-byte mutation
            // channel: quoting, escaping and newline handling all sit between the file an
            // approver hashed and the bytes the vault signs. For a 4872-byte JSON
            // manifest that is not theoretical, and it defeats the SHA gate the ceremony
            // opens with — the approval would bind bytes H while the signature covers
            // something else, and both would look correct.
            "--sign-file" => {
                sign_file = Some(
                    required_path(&mut args, &arg).unwrap_or_else(|error| argument_error(error)),
                );
            }
            "--public-key" => public_key = true,
            "--open-fields" => open_fields = args.next().map(PathBuf::from),
            // A JSON file with `recipient_public_key_b64`, `info_b64`, `aad_b64` and
            // `plaintext_b64`, sent as one `credential.seal` for `--scoped-id`. An optional
            // `phone` seals an alert with that phone's secret.
            "--seal-fields" => seal_fields = args.next().map(PathBuf::from),
            "--provider-status" => {
                provider_status = args.next().and_then(|v| v.parse().ok()).unwrap_or(401);
            }
            "--record-version" => {
                record_version = args.next().and_then(|v| v.parse().ok());
            }
            other => {
                eprintln!(
                    "vault_read_probe: unexpected arg {other:?}; see `vault_read_probe --help`"
                );
                std::process::exit(2);
            }
        }
    }

    let payload_out_path = payload_out_args
        .destination(
            handle.is_some() || handle_file.is_some(),
            scoped_id.is_some(),
        )
        .unwrap_or_else(|error| argument_error(error));
    let sign_payload_bytes = sign_file.map(|path| {
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    });
    let subc = subc.unwrap_or_else(|| {
        eprintln!("vault_read_probe: --subc <connection-file> is required");
        std::process::exit(2);
    });
    let enroll_secret = secret_input(
        enroll_secret,
        enroll_secret_file,
        "--enroll-secret",
        "--enroll-secret-file",
    )
    .unwrap_or_else(|error| argument_error(error));
    let enrollment_token = secret_input(
        enrollment_token,
        enrollment_token_file,
        "--enrollment-token",
        "--enrollment-token-file",
    )
    .unwrap_or_else(|error| argument_error(error));
    if enroll_secret_out.is_some() && enroll_propose.is_none() {
        argument_error("--enroll-secret-out needs --enroll-propose".into());
    }
    if enrollment_token_out.is_some() && enroll_poll.is_none() {
        argument_error("--enrollment-token-out needs --enroll-poll".into());
    }
    let handle = secret_input(handle, handle_file, "--handle", "--handle-file")
        .unwrap_or_else(|error| argument_error(error));
    let handle = match handle {
        Some(value) => value,
        None if scoped_id.is_some()
            || status_ids.is_some()
            || list_scoped
            || open_fields.is_some()
            || seal_fields.is_some()
            || enroll_propose.is_some()
            || enroll_poll.is_some() =>
        {
            // GRANT-ADDRESSED ARMS NEED NO HANDLE, and requiring one would misrepresent
            // the surface: `get_scoped` and scoped `status` are authorized by the
            // caller's grants, and the whole point of the cutover this probe exercises is
            // that a consumer stops holding capabilities at all. Demanding one here would
            // have meant the only way to test the handle-free path was to hold a handle.
            String::new()
        }
        None => {
            eprintln!(
                "vault_read_probe: --handle <ckh_...> or --handle-file <path> is required \
                 (grant-addressed arms --scoped-id / --status-id need no handle)"
            );
            std::process::exit(2);
        }
    };

    // Name the candidate locations rather than panicking with the path we were handed.
    // An empty or wrong `--subc` produced `Io { op: "stat", path: "" }`, which tells the
    // operator nothing about where the file actually lives -- and there are three
    // possible homes depending on how the supervisor was started, so guessing is the
    // expected failure rather than a careless one.
    if subc.as_os_str().is_empty() {
        eprintln!(
            "vault_read_probe: --subc <connection-file> was empty.\n\
             The supervisor writes it to one of:\n\
             \x20 $XDG_RUNTIME_DIR/subc-connection.json   (unset on stock macOS)\n\
             \x20 ~/.local/share/cortexkit/run/subc-connection.json\n\
             \x20 <temp>/subc-<user-token>.connection.json  (the macOS default)"
        );
        std::process::exit(2);
    }
    let payload_out = payload_out_path
        .as_deref()
        .map(open_payload_out)
        .transpose()
        .unwrap_or_else(|error| argument_error(error));
    let conn = match connection_file::read(&subc) {
        Ok(conn) => conn,
        Err(err) => {
            eprintln!(
                "vault_read_probe: cannot read connection file {}: {err}",
                subc.display()
            );
            eprintln!(
                "  If the daemon is running, the file is most likely at\n\
                 \x20 ~/.local/share/cortexkit/run/subc-connection.json\n\
                 \x20 or <temp>/subc-<user-token>.connection.json"
            );
            std::process::exit(2);
        }
    };
    let endpoint = conn
        .endpoints
        .first()
        .expect("connection file has an endpoint");
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .expect("connect to daemon");
    authenticate_client(&mut stream, &conn, Duration::from_secs(2))
        .await
        .expect("client handshake");
    eprintln!(
        "[probe] authenticated to {}:{}",
        endpoint.host, endpoint.port
    );

    wait_for_catalog(&mut stream).await;
    eprintln!("[probe] vault module '{MODULE_ID}' is catalog-live");

    let (route_channel, route_epoch) = route_open(&mut stream, as_module.as_deref()).await;
    eprintln!("[probe] route.open -> route_channel={route_channel} route_epoch={route_epoch}");

    if let Some(secs) = watch_scoped_secs {
        watch_scoped(
            &mut stream,
            route_channel,
            route_epoch,
            enrollment_token.as_deref(),
            Duration::from_secs(secs),
        )
        .await;
        return;
    }

    if list_scoped {
        let body = credential_list_scoped(
            &mut stream,
            route_channel,
            route_epoch,
            enrollment_token.as_deref(),
        )
        .await;
        let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
        if wire {
            println!("{}", redacted_wire(&parsed));
        }
        let rows = parsed["result"]["credentials"].as_array();
        match rows {
            Some(rows) => {
                eprintln!("[probe] list_scoped -> {} row(s)", rows.len());
                for row in rows {
                    // `serves` is the CANONICAL routing axis, not the id spelling:
                    // apikey:openrouter serves Anthropic models and contains no
                    // "anthropic" anywhere in its id.
                    eprintln!(
                        "  {}  adapter={}  account={}  ops={}  categories={}  serves={}  state={}  v{}",
                        // The field is `id` here, NOT `credential_id`. `get` and `status`
                        // echo `credential_id` for binding verification; an inventory row
                        // IS the credential, so it does not need to name the concept
                        // twice. Reading the wrong key printed "?" for every row and said
                        // nothing about why.
                        row["id"].as_str().unwrap_or("?"),
                        // ABSENT AND EMPTY ARE DIFFERENT ANSWERS. A static key speaks no
                        // refresh protocol, so the field is omitted; rendering "-" for
                        // that and a name otherwise is what lets an operator see which
                        // rows a native-protocol consumer may actually use.
                        row["refresh_adapter"].as_str().unwrap_or("-"),
                        // Identity is what separates a covered row from a bare id: a
                        // `list` or `read` grant returns it, a sign/open-only grant does
                        // not. Without this column the probe cannot show whether a
                        // metadata-only `list` grant actually carries identity, which is
                        // the whole point of that grant. `account_id` is not a secret.
                        row["account_id"].as_str().unwrap_or("-"),
                        row["operations"],
                        row["categories"],
                        row["serves"],
                        row["state"].as_str().unwrap_or("?"),
                        row["record_version"]
                    );
                }
            }
            None => eprintln!(
                "[probe] list_scoped -> {}",
                serde_json::to_string(&parsed).unwrap_or_default()
            ),
        }
        return;
    }

    if report_auth_failure {
        let version = record_version.unwrap_or_else(|| {
            eprintln!(
                "vault_read_probe: --record-version <n> is required with \
                 --report-auth-failure (the vault refuses a versionless report)"
            );
            std::process::exit(2);
        });
        let body = credential_report_auth_failure(
            &mut stream,
            route_channel,
            route_epoch,
            ReportAddress {
                handle: &handle,
                credential_id: scoped_id.as_deref(),
                enrollment_token: enrollment_token.as_deref(),
            },
            provider_status,
            version,
            reporter_source.as_deref(),
        )
        .await;
        let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
        eprintln!(
            "[probe] report_auth_failure status={provider_status} record_version={version} -> {}",
            serde_json::to_string(&parsed).unwrap_or_default()
        );
        return;
    }

    if let Some(path) = seal_fields {
        let id = scoped_id
            .as_deref()
            .expect("--seal-fields requires --scoped-id");
        let fields: Value = serde_json::from_slice(&std::fs::read(path).expect("read seal fields"))
            .expect("seal fields JSON");
        let mut params = json!({
            "credential_id": id,
            "recipient_public_key_b64": fields["recipient_public_key_b64"],
            "info_b64": fields["info_b64"],
            "aad_b64": fields["aad_b64"],
            "plaintext_b64": fields["plaintext_b64"],
            "enrollment_token": enrollment_token,
        });
        if let Some(phone) = fields.get("phone") {
            params["phone"] = phone.clone();
        }
        let frame = Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            route_channel,
            route_epoch,
            92,
            serde_json::to_vec(&json!({ "method": "credential.seal", "params": params }))
                .expect("encode seal request"),
        )
        .expect("build seal request");
        write_frame(&mut stream, &frame)
            .await
            .expect("send seal request");
        loop {
            let reply = read_frame_timeout(&mut stream).await;
            if reply.header.corr == 92
                && matches!(reply.header.ty, FrameType::Response | FrameType::Error)
            {
                println!("{}", String::from_utf8_lossy(&reply.body));
                break;
            }
        }
        return;
    }

    if let Some(path) = open_fields {
        let id = scoped_id
            .as_deref()
            .expect("--open-fields requires --scoped-id");
        let fields: Value = serde_json::from_slice(&std::fs::read(path).expect("read seal fields"))
            .expect("seal fields JSON");
        for corr in [90, 91] {
            let frame = Frame::build(
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                route_channel,
                route_epoch,
                corr,
                serde_json::to_vec(&json!({ "method": "credential.open", "params": {
                    "credential_id": id,
                    "enc_b64": fields["enc_b64"],
                    "ciphertext_b64": fields["ciphertext_b64"],
                    "info_b64": fields["info_b64"],
                    "aad_b64": fields["aad_b64"],
                    "enrollment_token": enrollment_token,
                }}))
                .expect("encode open request"),
            )
            .expect("build open request");
            write_frame(&mut stream, &frame)
                .await
                .expect("send open request");
            loop {
                let reply = read_frame_timeout(&mut stream).await;
                if reply.header.corr == corr
                    && matches!(reply.header.ty, FrameType::Response | FrameType::Error)
                {
                    println!("{}", String::from_utf8_lossy(&reply.body));
                    break;
                }
            }
        }
        return;
    }

    if public_key
        || status
        || status_ids.is_some()
        || scoped_id.is_some()
        || enroll_propose.is_some()
        || enroll_poll.is_some()
        || sign_payload.is_some()
        || sign_payload_bytes.is_some()
    {
        // Both halves in one run when both are asked for, because the useful assertion
        // is that they AGREE: a signature that verifies under the returned key proves
        // the two ops name the same keypair. Either alone proves only that an op
        // answered, which is the weaker claim that let this gap exist.
        if status {
            let body = credential_status(
                &mut stream,
                route_channel,
                route_epoch,
                &handle,
                None,
                None,
                12,
            )
            .await;
            let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
            eprintln!(
                "[probe] status -> {}",
                serde_json::to_string(&parsed).unwrap_or_default()
            );
        }
        // Two ids, one bind, printed together: the property is a COMPARISON, and a probe
        // that printed one body per invocation would leave the operator eyeballing two
        // runs for equality -- which is how a difference gets missed.
        if let Some(ids) = status_ids.as_ref() {
            let mut bodies: Vec<String> = Vec::new();
            for (n, id) in ids.iter().enumerate() {
                // Distinct correlation ids so the reply matcher cannot pair the second
                // answer with the first frame -- which would make two different bodies
                // read as identical, the exact way this comparison could lie.
                let corr = 40u64 + n as u64;
                let body = credential_status(
                    &mut stream,
                    route_channel,
                    route_epoch,
                    &handle,
                    Some(id),
                    enrollment_token.as_deref(),
                    corr,
                )
                .await;
                let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
                let rendered = serde_json::to_string(&parsed).unwrap_or_default();
                eprintln!("[probe] status(id={id}) -> {rendered}");
                bodies.push(rendered);
            }
            if bodies.len() >= 2 {
                let identical = bodies.windows(2).all(|w| w[0] == w[1]);
                eprintln!(
                    "[probe] scoped-status bodies identical: {identical}  <- must be true \
                     for ids this principal cannot reach; a difference is an enumeration \
                     oracle, not a cosmetic one"
                );
            }
        }
        if let Some(name) = enroll_propose.as_ref() {
            // The request secret is MINTED HERE and only its hash is sent. That asymmetry
            // is what stops a squatter who proposed a name it does not hold from
            // collecting the token even if an operator approves by mistake: the poll is
            // authenticated by the secret, which never left this process.
            // Entropy from the clock plus the pid, then hashed by the CORE's own
            // function rather than a re-derivation here. A probe that re-implemented the
            // domain separator could disagree with the vault and the disagreement would
            // present as "the ceremony is broken" rather than "the probe is wrong".
            // A CALLER-SUPPLIED SECRET MAKES THE RESUME TESTABLE. Without
            // `--enroll-secret` this arm mints a fresh secret from the clock and pid on
            // every run, so a second propose is a DIFFERENT caller by construction and can
            // only ever demonstrate `pending_exists`. Re-running it looks like the resume
            // is broken; it is the probe asking a different question.
            //
            // Measured during the live acceptance: I passed `--enroll-secret`, got
            // `pending_exists`, and nearly reported the just-landed resume as not working.
            // The flag was parsed and then read only by the poll arm.
            let seed = match enroll_secret.as_ref() {
                Some(supplied) => supplied.clone(),
                None => format!(
                    "{}-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .expect("clock")
                        .as_nanos(),
                    name
                ),
            };
            let secret_hex = credentials_core::enrollment::enrollment_secret_hash(
                &credentials_core::enrollment::enrollment_secret_hash(&{
                    use std::collections::hash_map::DefaultHasher;
                    use std::hash::{Hash, Hasher};
                    let mut h = DefaultHasher::new();
                    seed.hash(&mut h);
                    format!(
                        "{:016x}{:016x}{:016x}{:016x}",
                        h.finish(),
                        h.finish().rotate_left(17),
                        h.finish().rotate_left(31),
                        h.finish().rotate_left(47)
                    )
                })
                .expect("seed is 32 hex bytes"),
            )
            .expect("hash is 32 hex bytes");
            let hash = credentials_core::enrollment::enrollment_secret_hash(&secret_hex)
                .expect("secret is 32 hex bytes");
            // Save before sending the proposal, so a local file error cannot
            // leave a pending enrollment whose request secret was never saved.
            let secret_output = request_secret_output(&secret_hex, enroll_secret_out.as_deref())
                .unwrap_or_else(|error| argument_error(error));
            let body = enroll_call(
                &mut stream,
                route_channel,
                route_epoch,
                "auth.enroll_propose",
                json!({ "proposed_name": name, "request_secret_hash": hash }),
                60,
            )
            .await;
            let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
            eprintln!(
                "[probe] enroll_propose({name}) -> {}",
                serde_json::to_string(&parsed).unwrap_or_default()
            );
            eprintln!("{secret_output}");
        }
        if let Some(request_id) = enroll_poll.as_ref() {
            let Some(secret) = enroll_secret.as_ref() else {
                eprintln!(
                    "vault_read_probe: --enroll-poll needs --enroll-secret or --enroll-secret-file"
                );
                std::process::exit(2);
            };
            let body = enroll_call(
                &mut stream,
                route_channel,
                route_epoch,
                "auth.enroll_poll",
                json!({ "request_id": request_id, "request_secret": secret }),
                61,
            )
            .await;
            let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
            eprintln!(
                "[probe] enroll_poll -> {}",
                enrollment_poll_output(parsed, enrollment_token_out.as_deref())
                    .unwrap_or_else(|error| argument_error(error))
            );
        }
        if let Some(id) = scoped_id.as_ref() {
            let body = credential_get_scoped(
                &mut stream,
                route_channel,
                route_epoch,
                id,
                scoped_min_ttl_ms,
                enrollment_token.as_deref(),
                50,
            )
            .await;
            if let Some(destination) = payload_out {
                if let Err(error) = write_payload_out(destination, &body) {
                    eprintln!("vault_read_probe: {error}");
                    std::process::exit(1);
                }
            }
            let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
            if wire {
                println!("{}", redacted_wire(&parsed));
            }
            // Print only the length, never the payload: this arm is run against
            // production credentials and its output lands in a terminal scrollback.
            let served = parsed.pointer("/result/payload").and_then(Value::as_array);
            match served {
                Some(bytes) => {
                    let raw: Vec<u8> = bytes
                        .iter()
                        .filter_map(Value::as_u64)
                        .map(|b| b as u8)
                        .collect();
                    eprintln!(
                        "[probe] get_scoped(id={id}) -> {}, credential_id={}",
                        payload_summary(&raw),
                        parsed
                            .pointer("/result/credential_id")
                            .and_then(Value::as_str)
                            .unwrap_or("<absent>")
                    );
                }
                None => eprintln!(
                    "[probe] get_scoped(id={id}) -> {}",
                    serde_json::to_string(&parsed).unwrap_or_default()
                ),
            }
        }
        if public_key {
            // With --scoped-id the key is addressed by id under the caller's grant, as a
            // module or enrolled consumer reads it (Callosum reads `kem:mac-push:1` this
            // way); without it, by capability handle.
            let params = match scoped_id.as_deref() {
                Some(id) => json!({ "credential_id": id, "enrollment_token": enrollment_token }),
                None => json!({ "handle": handle }),
            };
            let body = credential_public_key(&mut stream, route_channel, route_epoch, params).await;
            let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
            eprintln!(
                "[probe] public_key -> {}",
                serde_json::to_string(&parsed).unwrap_or_default()
            );
        }
        // File bytes take precedence and are used VERBATIM; the argv string keeps its
        // existing behaviour for short ad-hoc payloads.
        let to_sign: Option<Vec<u8>> =
            sign_payload_bytes.or_else(|| sign_payload.map(|p| p.into_bytes()));
        if let Some(payload) = to_sign {
            let body =
                credential_sign(&mut stream, route_channel, route_epoch, &handle, &payload).await;
            let parsed: Value = serde_json::from_slice(&body.body).unwrap_or(Value::Null);
            eprintln!(
                "[probe] sign({} bytes) -> {}",
                payload.len(),
                serde_json::to_string(&parsed).unwrap_or_default()
            );
        }
        return;
    }

    let body = credential_get(
        &mut stream,
        route_channel,
        route_epoch,
        &handle,
        force_refresh,
        min_ttl_ms,
    )
    .await;
    if let Some(destination) = payload_out {
        if let Err(error) = write_payload_out(destination, &body) {
            eprintln!("vault_read_probe: {error}");
            std::process::exit(1);
        }
    }
    report(&body, show_account_id, show_claims, describe);
    if let Some(model) = meta_cache.as_deref() {
        match served_payload(&body) {
            Some(key) => probe_meta_cache(&key, model).await,
            None => println!("   meta-cache: no payload served, nothing sent"),
        }
    }
    if let Some(model) = meta_models.as_deref() {
        match served_payload(&body) {
            Some(key) => print_meta_models(&key, model).await,
            None => println!("   meta-models: no payload served, nothing sent"),
        }
    }
    if anthropic_headers {
        match served_payload(&body) {
            Some(key) => print_anthropic_headers(&key).await,
            None => println!("   anthropic-headers: no payload served, nothing sent"),
        }
    }
}

/// Send `credential.public_key`.
///
/// This op exists precisely BECAUSE `credential.get` returns the record payload
/// verbatim, and for a signing-key record that payload IS the private PKCS#8. A
/// consumer that wants to publish a verifier key must have a route that cannot carry
/// private bytes, and this is it.
/// Ask `credential.status` about a handle.
///
/// THE PROBE COULD NOT REACH THIS OP AT ALL until 2026-08-27, which is the same
/// instrument gap found that morning for `sign` and `public_key`: an op with no CLI
/// verb is one nothing an operator runs ever touches, so it goes unexercised while
/// every surface reachable from a terminal gets proven on every deploy.
///
/// It exists here specifically to compare `status` against the VERB on the same handle.
/// A status surface that disagrees with the operation it describes is worse than no
/// status surface — it tells a caller the thing will work and the call then refuses.
/// `--status-id` addresses `status` the way `get_scoped` is addressed, and it exists
/// because A NEW ADDRESSING NEEDS ITS PROBE ARM IN THE SAME CHANGE. Without it the
/// deploy that shipped scoped status could not be acceptance-tested at all from an
/// operator terminal -- the identical gap the comment above records for `sign` and
/// `public_key`, reintroduced one addressing later.
///
/// From an UNGRANTED bind it exercises the anti-enumeration property rather than the
/// happy path: an uncovered id and an unknown id must return BYTE-IDENTICAL bodies. If
/// they ever differ, the surface has become an oracle for which credential ids exist,
/// which is a stop-the-deploy finding rather than a cosmetic one. The happy path needs
/// the granted principal and belongs to that consumer's seat.
/// Drive one enrollment ceremony step.
///
/// THE PROBE BINDS AS `Principal::Direct`, WHICH EVERY SCOPED OP REFUSES. That is not a
/// limitation to work around — it is the exact situation enrollment exists for, and it is
/// why a `--scoped-id` run without a token correctly answers `not_found`. A host-launched
/// consumer has no launch nonce and can never have one; the ceremony is how it acquires a
/// name the vault's grants can reach.
///
/// So these three arms make the probe the first thing on this host that can exercise the
/// campaign end to end: propose, wait for a master-key approval, poll, then spend.
async fn enroll_call(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    method: &str,
    params: Value,
    corr: u64,
) -> Frame {
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        corr,
        serde_json::to_vec(&json!({ "method": method, "params": params })).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

/// Exercise `credential.get_scoped` — the grant-addressed fetch.
///
/// THIS ARM EXISTS BECAUSE THE OP HAD NO OPERATOR EXERCISE PATH AT ALL. It shipped in
/// v0.1.3, gained an `enrollment_token` parameter, then a `min_ttl_ms` parameter, and
/// across all three changes no tool on this host could call it. Its first live request
/// anywhere will be a consumer's, which means "it works" rested entirely on tests written
/// against the behaviour their author imagined.
///
/// `min_ttl_ms` is optional here rather than defaulted: a probe that always sent a floor
/// could not distinguish "the op honours a demand" from "the op applies one of its own",
/// and an absent demand is the shape most callers send.
async fn credential_get_scoped(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    credential_id: &str,
    min_ttl_ms: Option<i64>,
    enrollment_token: Option<&str>,
    corr: u64,
) -> Frame {
    let mut params = json!({ "credential_id": credential_id });
    if let Some(ms) = min_ttl_ms {
        params["min_ttl_ms"] = json!(ms);
    }
    if let Some(token) = enrollment_token {
        params["enrollment_token"] = json!(token);
    }
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        corr,
        serde_json::to_vec(&json!({
            "method": "credential.get_scoped",
            "params": params,
        }))
        .unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

async fn credential_status(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    handle: &str,
    credential_id: Option<&str>,
    enrollment_token: Option<&str>,
    corr: u64,
) -> Frame {
    let mut params = match credential_id {
        Some(id) => json!({ "credential_id": id }),
        None => json!({ "handle": handle }),
    };
    // Sent only when given, and only beside an id: an enrolled consumer has no bus identity,
    // so the token is what the vault authorizes a scoped status against. Without this arm
    // the deploy that shipped the field had no way to prove it was live.
    if let (Some(token), Some(_)) = (enrollment_token, credential_id) {
        params["enrollment_token"] = json!(token);
    }
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        corr,
        serde_json::to_vec(&json!({
            "method": "credential.status",
            "params": params,
        }))
        .unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

async fn credential_public_key(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    params: Value,
) -> Frame {
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        11,
        serde_json::to_vec(&json!({
            "method": "credential.public_key",
            "params": params,
        }))
        .unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == 11
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

/// Send `credential.sign`.
///
/// The payload is base64 on the wire because JSON cannot carry raw bytes, but the
/// vault signs the DECODED bytes. That distinction is load-bearing: signing the
/// encoded text would break the moment a caller re-encoded with different padding,
/// which is the canonicalization mismatch this whole design avoids by carrying exact
/// bytes end to end.
async fn credential_sign(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    handle: &str,
    payload: &[u8],
) -> Frame {
    use base64::Engine as _;
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        12,
        serde_json::to_vec(&json!({
            "method": "credential.sign",
            "params": {
                "handle": handle,
                "payload_b64": base64::engine::general_purpose::STANDARD.encode(payload),
            },
        }))
        .unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == 12
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

async fn control_rpc(stream: &mut TcpStream, corr: u64, body: Value) -> Frame {
    // Channel-0 control frames carry the reserved epoch 0 (wire v2 §3.1).
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.channel == 0
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            && frame.header.corr == corr
        {
            return frame;
        }
    }
}

async fn read_frame_timeout(stream: &mut TcpStream) -> Frame {
    tokio::time::timeout(READ_TIMEOUT, async {
        read_frame(stream)
            .await
            .unwrap()
            .expect("connection should stay open")
    })
    .await
    .expect("timed out waiting for a frame")
}

async fn wait_for_catalog(stream: &mut TcpStream) {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let mut corr = 1000;
    loop {
        let frame = control_rpc(stream, corr, json!({ "op": "catalog.list" })).await;
        let value: Value = serde_json::from_slice(&frame.body).unwrap();
        let present = value["modules"]
            .as_array()
            .map(|ms| {
                ms.iter().any(|m| {
                    m["module_id"] == MODULE_ID && (m["state"].is_null() || m["state"] == "running")
                })
            })
            .unwrap_or(false);
        if present {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "vault module did not appear in catalog within {SETUP_TIMEOUT:?}"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Open a route, optionally claiming a supervised launch.
///
/// `consumer_identity` IS WHAT DECIDES THE PRINCIPAL, and nothing in this repository has
/// ever sent one. Read at `subc-daemon/src/control.rs::route_open_principal`: a
/// `route.open` presenting `{ module_id, launch_nonce }` that the supervisor validates is
/// stamped `Principal::Reserved`; ABSENT IDENTITY IS `Direct` BY CONSTRUCTION, silently.
/// It is not a property of being supervised — a supervised module that does not send it
/// is Direct like anyone else.
///
/// Until this arm existed, every `Principal::Reserved` in this repository's tests was
/// hand-constructed and injected past the transport via `admin.record_bind(channel,
/// Principal::Reserved { .. })` — 29 such call sites. Those tests prove the authorization
/// logic is correct GIVEN a Reserved principal and say nothing about whether one can
/// arrive. The scoped surface shipped, was documented as working, and had a consumer
/// migration guide written for it before anything asked the transport that question.
///
/// So this arm is the missing half of the exercise path: `--as-module <id>` claims a
/// launch with the nonce the supervisor injected, and a scoped call can then be
/// authorized by a GRANT rather than by a bearer token.
///
/// MEASURED WITH A NEGATIVE CONTROL, because the dangerous failure would be silent: a
/// route.open carrying a WRONG nonce is answered with an ERROR FRAME and the route never
/// opens. It is NOT downgraded to `Direct`. That matters — a silent downgrade would make
/// a forged claim indistinguishable from no claim, and a consumer whose nonce had gone
/// stale would see scoped refusals and go looking at its grants.
async fn route_open(stream: &mut TcpStream, as_module: Option<&str>) -> (u16, u32) {
    let target = RouteTarget::ManagementSurface {
        module_id: MODULE_ID.to_string(),
    };
    // BindIdentity carries only client-supplied harness/session labels. A route's
    // project comes from its session scope, and the probe opens no scope.
    let identity = BindIdentity::new("vault-read-probe", "probe-1");
    let mut body = json!({ "op": "route.open", "target": target, "identity": identity });
    if let Some(module_id) = as_module {
        // The nonce comes from the environment the supervisor injected, never from a
        // flag: a nonce an operator can type is a nonce an operator can guess wrong, and
        // the failure would be a refused route rather than anything legible.
        let launch_nonce = std::env::var("SUBC_LAUNCH_NONCE").unwrap_or_else(|_| {
            eprintln!(
                "vault_read_probe: --as-module needs SUBC_LAUNCH_NONCE in the environment. \
                 Only a supervisor-spawned process has one; run this from inside a \
                 supervised module, or omit the flag to bind as Direct."
            );
            std::process::exit(2);
        });
        body["consumer_identity"] = json!({
            "module_id": module_id,
            "launch_nonce": launch_nonce,
        });
    }
    let frame = control_rpc(stream, 1, body).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "route.open refused. With --as-module this means the launch claim was REJECTED \
         (wrong or stale SUBC_LAUNCH_NONCE, or a module id the supervisor did not spawn); \
         the daemon refuses rather than downgrading to Direct. Body: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    // Wire v2: route identity is (channel, epoch); both are stamped on every frame.
    (
        value["route_channel"].as_u64().unwrap() as u16,
        value["route_epoch"].as_u64().unwrap() as u32,
    )
}

/// Send `credential.report_auth_failure`. See the `--report-auth-failure` arm for why
/// this exists and why a stale `record_version` is the safe way to drive it.
/// Report a served credential dead.
///
/// THREE ADDRESSING SHAPES, and the third is why this arm exists: `handle` for an
/// anonymous bearer, `credential_id` for a supervised caller holding a `Read` grant, and
/// `credential_id` + `enrollment_token` for a host-launched consumer that holds neither.
/// Until the token was accepted here, an enrolled consumer could discover a credential and
/// fetch it and then had NO WAY TO SAY IT WAS DEAD -- the recovery loop broken for exactly
/// the caller enrollment creates.
/// How the caller is addressing the report. A struct rather than three more parameters,
/// because the three are mutually constrained -- a token is meaningless without an id, and
/// an id with a handle is refused -- and separate arguments let a caller express
/// combinations the vault rejects.
struct ReportAddress<'a> {
    handle: &'a str,
    credential_id: Option<&'a str>,
    enrollment_token: Option<&'a str>,
}

/// Enumerate what the caller's own grants cover.
///
/// EMPTY PARAMS ARE NOT ALLOWED TO BE ABSENT: the op decodes `params: {}` and rejects an
/// absent or null params object, so a caller cannot accidentally ask a different question
/// by omitting it.
async fn credential_list_scoped(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    enrollment_token: Option<&str>,
) -> Frame {
    let mut params = json!({});
    if let Some(token) = enrollment_token {
        params["enrollment_token"] = json!(token);
    }
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        9_001,
        serde_json::to_vec(&json!({
            "method": "credential.list_scoped",
            "params": params,
        }))
        .unwrap(),
    )
    .expect("build list_scoped frame");
    write_frame(stream, &frame).await.unwrap();
    // MATCH ON corr, like every other caller here: the daemon multiplexes, so the next
    // frame on the wire is not necessarily the answer to this question.
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == 9_001
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

/// Print the caller's `list_scoped` view, then hold an `auth.watch_scoped` subscription
/// for `hold`, printing every notice and how the watch ended. The vault answers the
/// subscription on its request's correlation with `STREAM_DATA` notices, and ends it
/// with a refusal `RESPONSE`, `STREAM_END`, or (on an older vault) an `ERROR`.
async fn watch_scoped(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    enrollment_token: Option<&str>,
    hold: Duration,
) {
    let listed = credential_list_scoped(stream, route_channel, route_epoch, enrollment_token).await;
    let listed: Value = serde_json::from_slice(&listed.body).unwrap_or(Value::Null);
    println!(
        "[probe] list_scoped view={}",
        listed["result"]["view"].as_str().unwrap_or("-")
    );
    let mut params = json!({});
    if let Some(token) = enrollment_token {
        params["enrollment_token"] = json!(token);
    }
    const CORR: u64 = 9_101;
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        CORR,
        serde_json::to_vec(&json!({ "method": "auth.watch_scoped", "params": params })).unwrap(),
    )
    .expect("build watch_scoped frame");
    write_frame(stream, &frame).await.unwrap();
    let started = Instant::now();
    let deadline = started + hold;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            println!("[probe] watch held {}s, still open", hold.as_secs());
            return;
        }
        let frame = match tokio::time::timeout(remaining, read_frame(stream)).await {
            Err(_) => continue,
            Ok(Ok(Some(frame))) => frame,
            Ok(_) => {
                println!("[probe] connection closed");
                return;
            }
        };
        if frame.header.corr != CORR {
            continue;
        }
        let at = started.elapsed().as_secs_f64();
        let body = String::from_utf8_lossy(&frame.body);
        match frame.header.ty {
            FrameType::StreamData => println!("[probe] +{at:.1}s notice {body}"),
            other => {
                println!("[probe] +{at:.1}s ended {other:?} {body}");
                return;
            }
        }
    }
}

async fn credential_report_auth_failure(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    address: ReportAddress<'_>,
    provider_status: u16,
    record_version: u64,
    reporter_source: Option<&str>,
) -> Frame {
    let mut params = json!({
        "provider_status": provider_status,
        "record_version": record_version,
    });
    // EXACTLY ONE ADDRESS. `handle` and `credential_id` together are refused by the vault
    // as `not_found` -- two addresses is a caller that does not know what it is holding.
    match address.credential_id {
        Some(id) => {
            params["credential_id"] = json!(id);
            if let Some(token) = address.enrollment_token {
                params["enrollment_token"] = json!(token);
            }
        }
        None => params["handle"] = json!(address.handle),
    }
    // Absent unless asked for, because ABSENT IS THE CONTRACT for every consumer that
    // predates the field: a probe that always sent it would prove the accepting path
    // and say nothing about whether omitting it still works.
    if let Some(src) = reporter_source {
        params["reporter_source"] = json!(src);
    }
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        8,
        serde_json::to_vec(&json!({
            "method": "credential.report_auth_failure",
            "params": params,
        }))
        .unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == 8
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

async fn credential_get(
    stream: &mut TcpStream,
    route_channel: u16,
    route_epoch: u32,
    handle: &str,
    force_refresh: bool,
    min_ttl_ms: Option<i64>,
) -> Frame {
    let mut params = json!({ "handle": handle, "force_refresh": force_refresh });
    if let Some(ttl) = min_ttl_ms {
        params["min_ttl_ms"] = json!(ttl);
    }
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        7,
        serde_json::to_vec(&json!({ "method": "credential.get", "params": params })).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == 7
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

/// Decode a JWT access-token payload client-side and pull the non-secret ChatGPT
/// account-id claim (`"https://api.openai.com/auth".chatgpt_account_id`). This is
/// the same claim path the vault's own `account_id_for_adapter` uses; duplicated
/// here because the example must work against a daemon predating that field.
fn chatgpt_account_id_from_payload(payload: &[u8]) -> Option<String> {
    let claims = jwt_claims_from_payload(payload)?;
    claims
        .get("https://api.openai.com/auth")?
        .get("chatgpt_account_id")?
        .as_str()
        .map(str::to_string)
}

/// Decode a JWT's claims segment (payload part only — never the signature).
fn jwt_claims_from_payload(payload: &[u8]) -> Option<Value> {
    let token = std::str::from_utf8(payload).ok()?;
    let claims_b64 = token.split('.').nth(1)?;
    let claims_json = base64url_decode(claims_b64)?;
    serde_json::from_slice(&claims_json).ok()
}

/// Minimal unpadded base64url decoder (RFC 4648 §5) — dependency-free so the
/// example stays a pure consumer of the wire.
fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a') as u32 + 26),
            b'0'..=b'9' => Some((b - b'0') as u32 + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        for (i, &b) in chunk.iter().enumerate() {
            acc |= val(b)? << (18 - 6 * i);
        }
        let n = chunk.len();
        if n >= 2 {
            out.push((acc >> 16) as u8);
        }
        if n >= 3 {
            out.push((acc >> 8) as u8);
        }
        if n == 4 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Describe a served payload's SHAPE without ever printing it.
///
/// WHY THIS EXISTS. A consumer asked what `oauth:cursor` carries, because their lane
/// builds a cookie header from Cursor's `<sub>%3A%3A<accessToken>` session token and a
/// bare OAuth access token cannot feed it. That is answerable without disclosing a byte —
/// separators, segment counts and encodings are structure, not secret — but there was no
/// arm for it, and the alternatives were both bad: print the payload, or let the consumer
/// guess and route a credential to a lane that cannot read it.
///
/// EVERY LINE HERE MUST STAY NON-DISCLOSING. Lengths, counts, and the presence of fixed
/// separators are safe. Anything that echoes a SUBSTRING of the payload is not, however
/// short — a prefix is exactly what an attacker wants. The one deliberate exception is the
/// JWT header, which is an unauthenticated public field by construction and is what tells
/// a reader whether the rest is a token at all.
fn describe_shape(raw: &[u8]) -> String {
    let text = match std::str::from_utf8(raw) {
        Ok(text) => text,
        Err(_) => return format!("{} bytes, not valid utf-8 (opaque binary)", raw.len()),
    };
    let mut notes: Vec<String> = vec![format!("{} bytes utf-8", text.len())];

    // Cursor's session-token separator, url-encoded and raw. Named rather than generic
    // because the question that produced this arm was about exactly this shape.
    for (needle, label) in [("%3A%3A", "%3A%3A"), ("::", "::")] {
        let count = text.matches(needle).count();
        if count > 0 {
            notes.push(format!("contains '{label}' x{count}"));
        }
    }

    let dots = text.matches('.').count();
    if dots == 2 && !text.contains(' ') {
        notes.push("3 dot-separated segments (jwt-shaped)".to_owned());
    }
    if text.starts_with('{') && serde_json::from_str::<Value>(text).is_ok() {
        notes.push("parses as json".to_owned());
    }
    if text.starts_with("sk-") {
        notes.push("starts with the 'sk-' api-key convention".to_owned());
    }
    notes.push(format!(
        "charset: {}",
        if text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.~%:".contains(&b))
        {
            "url-safe"
        } else {
            "mixed"
        }
    ));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        });
    notes.extend(describe_cookie_jwts(text, now_ms));
    notes.join(", ")
}

/// For a Cookie-header payload (`name=value; name=value`), name each cookie whose VALUE is
/// a JWT and say how far its `exp` is from now. This answers whether a deposited browser
/// session carries a token-stated expiry at all, which decides whether reading `exp` at
/// deposit time has anything to read.
///
/// Non-disclosing by the rule above: cookie NAMES are chosen by the site and authenticate
/// nothing, and an `exp` offset is a time, not a credential. No value byte is printed.
/// A JWT here means three dot-separated base64url segments whose payload decodes as a JSON
/// object with an integer `exp`; anything else is not reported, so silence means "no
/// token-stated expiry found", never "no cookies".
fn describe_cookie_jwts(text: &str, now_ms: i64) -> Vec<String> {
    if !text.contains('=') {
        return Vec::new();
    }
    let pairs: Vec<(&str, &str)> = text
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .collect();
    let mut notes = vec![format!("cookie pairs: {}", pairs.len())];
    for (name, value) in pairs {
        let segments: Vec<&str> = value.trim_matches('"').split('.').collect();
        if segments.len() != 3 {
            continue;
        }
        let Some(payload) = base64url_decode(segments[1].trim_end_matches('=')) else {
            continue;
        };
        let Some(exp) = serde_json::from_slice::<Value>(&payload)
            .ok()
            .and_then(|claims| claims.get("exp").and_then(Value::as_i64))
        else {
            continue;
        };
        let delta_min = (exp.saturating_mul(1000) - now_ms) / 60_000;
        notes.push(if delta_min >= 0 {
            format!("cookie '{name}' is a jwt, exp in {delta_min}m")
        } else {
            format!("cookie '{name}' is a jwt, exp {}m ago", -delta_min)
        });
    }
    notes
}

/// A reply as the daemon served it, with `result.payload` (the only secret any scoped
/// reply carries) replaced by its length. Every other key and value is kept exactly,
/// absent keys included, so the output can be pinned as a consumer's wire fixture.
fn redacted_wire(reply: &Value) -> String {
    let mut reply = reply.clone();
    if let Some(payload) = reply.pointer_mut("/result/payload") {
        let len = payload.as_array().map_or(0, Vec::len);
        *payload = Value::String(format!("<redacted payload: {len} bytes>"));
    }
    serde_json::to_string(&reply).unwrap_or_default()
}

fn payload_summary(bytes: &[u8]) -> String {
    // Unkeyed fingerprints would let a diagnostic reader check guesses of short secrets.
    format!("{} byte(s) (content withheld)", bytes.len())
}

/// The served payload bytes of a successful read, or None.
fn served_payload(frame: &Frame) -> Option<Vec<u8>> {
    if frame.header.ty != FrameType::Response {
        return None;
    }
    let value: Value = serde_json::from_slice(&frame.body).ok()?;
    let result = value.get("result")?;
    if result.get("error").is_some() {
        return None;
    }
    result
        .get("payload")?
        .as_array()?
        .iter()
        .map(|byte| u8::try_from(byte.as_u64()?).ok())
        .collect()
}

/// Why there is no payload. Only the code and class of a refusal are repeated, and only if
/// they look like ones: a reply that carries something else may hold secret bytes.
fn missing_payload(frame: &Frame) -> String {
    let value: Value = serde_json::from_slice(&frame.body).unwrap_or_default();
    let error = value.pointer("/result/error").unwrap_or(&value);
    let word = |name: &str| {
        error[name].as_str().filter(|word| {
            word.len() <= 64 && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
    };
    let Some(code) = word("code") else {
        return "the vault did not return a valid payload".into();
    };
    let class = word("class").map_or(String::new(), |class| format!(" ({class})"));
    let meaning = if code == "not_found" {
        ": this caller has no permission for it, or there is no such entry"
    } else {
        ""
    };
    format!("the vault refused with {code}{class}{meaning}")
}

fn write_payload_out(mut destination: File, frame: &Frame) -> Result<(), String> {
    let payload = served_payload(frame).ok_or_else(|| missing_payload(frame))?;
    destination
        .write_all(&payload)
        .and_then(|()| destination.flush())
        .map_err(|error| format!("cannot write --payload-out: {error}"))
}

/// Header names whose VALUES are printed. Everything else prints its name only, so a
/// header that echoed the key could never reach the terminal.
fn shown_header_value(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["organization", "workspace", "project"]
        .iter()
        .any(|word| name.contains(word))
}

async fn print_anthropic_headers(key: &[u8]) {
    ensure_tls_provider();
    let Ok(key) = std::str::from_utf8(key) else {
        println!("   anthropic-headers: payload is not UTF-8, nothing sent");
        return;
    };
    let tls = match credentials_core::http::tls_client_config(&["h2", "http/1.1"]) {
        Ok(tls) => tls,
        Err(error) => {
            println!("   anthropic-headers: could not configure TLS: {error}");
            return;
        }
    };
    let client = match reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            println!("   anthropic-headers: could not build HTTP client: {error}");
            return;
        }
    };
    let response = client
        .get("https://api.anthropic.com/v1/models")
        .header("x-api-key", key.trim())
        .header("anthropic-version", "2023-06-01")
        .header("user-agent", "claustrum-vault-read-probe")
        .send()
        .await;
    match response {
        Ok(response) => {
            println!(
                "   anthropic-headers: status {}",
                response.status().as_u16()
            );
            let mut names: Vec<_> = response.headers().keys().map(|k| k.as_str()).collect();
            names.sort_unstable();
            names.dedup();
            for name in names {
                if shown_header_value(name) {
                    let value = response.headers().get(name).and_then(|v| v.to_str().ok());
                    println!("     {name}: {}", value.unwrap_or("<non-text>"));
                } else {
                    println!("     {name}");
                }
            }
        }
        // A transport error string can carry the URL but never the header value.
        Err(error) => println!("   anthropic-headers: request failed: {error}"),
    }
}

async fn probe_meta_cache(key: &[u8], model: &str) {
    ensure_tls_provider();
    let Ok(key) = std::str::from_utf8(key) else {
        println!("   meta-cache: payload is not UTF-8, nothing sent");
        return;
    };
    let auth = format!("Bearer {}", key.trim());
    let tls = match credentials_core::http::tls_client_config(&["h2", "http/1.1"]) {
        Ok(tls) => tls,
        Err(error) => {
            println!("   meta-cache: could not configure TLS: {error}");
            return;
        }
    };
    let client = match reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            println!("   meta-cache: could not build HTTP client: {error}");
            return;
        }
    };
    // A fixed, deterministic prefix well over 4k tokens; a run nonce keeps it from
    // matching any earlier probe's cache entry, so a hit can only come from this run.
    let nonce = std::process::id();
    let mut input = format!("Cache probe run {nonce}. Reference text follows.\n");
    for i in 0..600 {
        input.push_str(&format!(
            "Line {i}: the vault keeps one refresh holder per rotating credential. "
        ));
    }
    input.push_str("\nReply with the single word: ok");
    for (label, cache_key) in [("no key", None), ("with key", Some("probe-1"))] {
        for call in 1..=2 {
            let mut body = serde_json::json!({
                "model": model,
                "input": input,
                "max_output_tokens": 16,
            });
            if let Some(cache_key) = cache_key {
                body["prompt_cache_key"] = serde_json::json!(cache_key);
            }
            match client
                .post("https://api.meta.ai/v1/responses")
                .header("authorization", &auth)
                .header("user-agent", "claustrum-vault-read-probe")
                .json(&body)
                .send()
                .await
            {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let body: Value = response.json().await.unwrap_or(Value::Null);
                    let usage = body.get("usage").cloned().unwrap_or(Value::Null);
                    let error = body.get("error").filter(|e| !e.is_null());
                    println!(
                        "   meta-cache: {label} call {call} at {} status {status} usage {usage}{}",
                        chrono_free_now(),
                        error.map(|e| format!(" error {e}")).unwrap_or_default()
                    );
                }
                Err(error) => println!("   meta-cache: {label} call {call} failed: {error}"),
            }
        }
    }
}

/// Unix seconds, so each call's line carries when it ran without a date dependency.
fn chrono_free_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn print_meta_models(key: &[u8], model: &str) {
    ensure_tls_provider();
    let Ok(key) = std::str::from_utf8(key) else {
        println!("   meta-models: payload is not UTF-8, nothing sent");
        return;
    };
    let tls = match credentials_core::http::tls_client_config(&["h2", "http/1.1"]) {
        Ok(tls) => tls,
        Err(error) => {
            println!("   meta-models: could not configure TLS: {error}");
            return;
        }
    };
    let client = match reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            println!("   meta-models: could not build HTTP client: {error}");
            return;
        }
    };
    let auth = format!("Bearer {}", key.trim());
    match client
        .get("https://api.meta.ai/v1/models")
        .header("authorization", &auth)
        .header("user-agent", "claustrum-vault-read-probe")
        .send()
        .await
    {
        Ok(response) => {
            let status = response.status().as_u16();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            let mut ids: Vec<&str> = body
                .get("data")
                .and_then(Value::as_array)
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| row.get("id")?.as_str())
                        .collect()
                })
                .unwrap_or_default();
            ids.sort_unstable();
            println!(
                "   meta-models: GET /v1/models status {status}, {} model(s)",
                ids.len()
            );
            for id in ids {
                println!("     {id}");
            }
        }
        Err(error) => println!("   meta-models: request failed: {error}"),
    }
    match client
        .post("https://api.meta.ai/v1/responses")
        .header("authorization", &auth)
        .header("user-agent", "claustrum-vault-read-probe")
        .json(&serde_json::json!({ "model": model, "input": "Reply with the single word: ok", "max_output_tokens": 16 }))
        .send()
        .await
    {
        Ok(response) => {
            let status = response.status().as_u16();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            let error = body.get("error").map(|e| e.get("message").unwrap_or(e).to_string());
            println!(
                "   meta-models: POST /v1/responses model={model} status {status}{}",
                error.map(|e| format!(", error: {e}")).unwrap_or_default()
            );
        }
        Err(error) => println!("   meta-models: request failed: {error}"),
    }
}

fn report(frame: &Frame, show_account_id: bool, show_claims: bool, describe: bool) {
    match frame.header.ty {
        FrameType::Response => {
            let value: Value = serde_json::from_slice(&frame.body).unwrap_or(Value::Null);
            // The read surface wraps the result as `{ "result": { "payload": [u8...] } }`.
            // Show only the payload length, not its content or a guessable fingerprint.
            let payload = value
                .get("result")
                .and_then(|r| r.get("payload"))
                .and_then(|p| p.as_array());
            match payload {
                Some(arr) => {
                    let bytes: Vec<u8> = arr
                        .iter()
                        .filter_map(|b| b.as_u64().map(|n| n as u8))
                        .collect();
                    println!("OK credential.get returned a Response.");
                    println!("   payload: {}", payload_summary(&bytes));
                    // Opt-in, because a consumer integrating a new lane needs the SHAPE
                    // and nobody running a routine deploy check does. Off by default so
                    // the common path stays a length only.
                    if describe {
                        println!("   shape: {}", describe_shape(&bytes));
                    }
                    // Non-secret metadata, printed verbatim. `account_id` plus
                    // `record_version` is the routing binding; `credential_id` is printed
                    // only so a deploy can verify the operator's handle-to-manifest binding,
                    // never as another routing key.
                    //
                    // `email` AND `org_name` ARE HERE BECAUSE THEIR ABSENCE WAS UNREADABLE.
                    // The read surface serves three identity fields and this list carried
                    // one, so a record with an email and no `account_id` -- the exact shape
                    // `RecordIdentity::is_servable` exists to reject, which makes a consumer
                    // collapse its per-account labels into one unlabelled row -- rendered
                    // here IDENTICALLY to a record with no identity at all. A consumer
                    // reported that collapse from downstream and this probe could not
                    // confirm or refute the cause, which is the one job it has on a deploy.
                    let result = value.get("result");
                    for key in [
                        "credential_id",
                        "record_version",
                        "account_id",
                        "email",
                        "org_name",
                        "project_id",
                    ] {
                        if let Some(v) = result.and_then(|r| r.get(key)) {
                            println!("   {key}: {v}");
                        }
                    }
                    // THE SERVED EXPIRY, PRINTED EVEN WHEN NULL. Consumers refresh a token early
                    // only when the vault serves an expiry with it, so a null here means no
                    // consumer will refresh it before it dies. When the payload is a JWT, its
                    // own `exp` is printed beside the served value so a stored expiry that has
                    // drifted from the token's real one shows up as two different numbers.
                    match result.and_then(|r| r.get("expires_at_ms")) {
                        Some(Value::Number(ms)) => println!("   expires_at_ms (served): {ms}"),
                        Some(Value::Null) | None => {
                            println!("   expires_at_ms (served): null -- no early refresh possible")
                        }
                        Some(other) => println!("   expires_at_ms (served): unexpected {other}"),
                    }
                    if let Some(exp) = jwt_claims_from_payload(&bytes)
                        .and_then(|claims| claims.get("exp").and_then(Value::as_i64))
                    {
                        println!(
                            "   token exp (from the JWT, ms): {}",
                            exp.saturating_mul(1000)
                        );
                    }
                    if show_account_id {
                        match chatgpt_account_id_from_payload(&bytes) {
                            Some(account) => println!("   chatgpt account id (client-side decode): {account}"),
                            None => println!("   chatgpt account id: none (payload is not a JWT carrying the claim)"),
                        }
                    }
                    if show_claims {
                        match jwt_claims_from_payload(&bytes) {
                            Some(claims) => println!(
                                "   claims:\n{}",
                                serde_json::to_string_pretty(&claims).unwrap_or_default()
                            ),
                            None => println!("   claims: payload is not a decodable JWT"),
                        }
                    }
                }
                None => {
                    println!("OK Response, but no result.payload array found.");
                    println!(
                        "   result.error = {}",
                        value
                            .get("result")
                            .and_then(|r| r.get("error"))
                            .cloned()
                            .unwrap_or(Value::Null)
                    );
                }
            }
        }
        FrameType::Error => {
            println!(
                "ERROR credential.get returned an Error frame: {}",
                String::from_utf8_lossy(&frame.body)
            );
            std::process::exit(1);
        }
        ty => {
            println!("UNEXPECTED terminal frame {ty:?}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::describe_cookie_jwts;
    use credentials_core::test_support::TestTempDir;

    #[test]
    fn enrollment_secret_inputs_refuse_both_forms_before_reading_files() {
        let root = TestTempDir::new("probe-input-conflicts");
        for (flag, file_flag) in [
            ("--enroll-secret", "--enroll-secret-file"),
            ("--enrollment-token", "--enrollment-token-file"),
            ("--handle", "--handle-file"),
        ] {
            let error = super::secret_input(
                Some("test-only-bearer".into()),
                Some(root.join("missing")),
                flag,
                file_flag,
            )
            .unwrap_err();
            assert_eq!(error, format!("pass {flag} OR {file_flag}, not both"));
            assert!(!error.contains("test-only-bearer"));
            assert_eq!(
                super::secret_input(Some("test-only-bearer".into()), None, flag, file_flag)
                    .unwrap(),
                Some("test-only-bearer".into())
            );
        }
    }

    #[test]
    fn enrollment_secret_files_refuse_empty_and_trim_only_one_line_ending() {
        let root = TestTempDir::new("probe-input-files");
        let path = root.join("input");
        for file_flag in [
            "--enroll-secret-file",
            "--enrollment-token-file",
            "--handle-file",
        ] {
            for raw in ["", "\n", "\r\n"] {
                std::fs::write(&path, raw).unwrap();
                let error = super::secret_input(None, Some(path.clone()), "--unused", file_flag)
                    .unwrap_err();
                assert_eq!(error, format!("{file_flag} {} is empty", path.display()));
            }
            for (raw, expected) in [
                ("test-value\n", "test-value"),
                ("test-value\r\n", "test-value"),
                ("test-value\n\n", "test-value\n"),
                (" test-value \n", " test-value "),
                ("test-value", "test-value"),
            ] {
                std::fs::write(&path, raw).unwrap();
                assert_eq!(
                    super::secret_input(None, Some(path.clone()), "--unused", file_flag)
                        .unwrap()
                        .as_deref(),
                    Some(expected)
                );
            }
            assert!(
                super::secret_input(None, Some(root.join("missing")), "--unused", file_flag)
                    .unwrap_err()
                    .contains("cannot read")
            );
        }
    }

    #[test]
    fn enrollment_file_flags_require_paths() {
        for flag in [
            "--enroll-secret-file",
            "--enrollment-token-file",
            "--enroll-secret-out",
            "--enrollment-token-out",
        ] {
            assert_eq!(
                super::required_path(&mut std::iter::empty(), flag).unwrap_err(),
                format!("{flag} needs a path")
            );
            assert_eq!(
                super::required_path(&mut ["test-path".into()].into_iter(), flag).unwrap(),
                std::path::PathBuf::from("test-path")
            );
        }
    }

    #[test]
    fn enrollment_output_files_are_private_and_omit_secrets_from_messages() {
        let root = TestTempDir::new("probe-output-private");
        let secret_path = root.join("request-secret");
        let message =
            super::request_secret_output("test-request-secret", Some(&secret_path)).unwrap();
        assert_eq!(
            message,
            format!(
                "[probe] request_secret written to {}",
                secret_path.display()
            )
        );
        assert!(!message.contains("test-request-secret"));
        assert_eq!(
            std::fs::read_to_string(&secret_path).unwrap(),
            "test-request-secret"
        );

        let token_path = root.join("enrollment-token");
        let reply = serde_json::json!({"result": {"status": "approved", "name": "consumer", "token": "test-enrollment-token", "token_generation": 1}});
        let output = super::enrollment_poll_output(reply.clone(), Some(&token_path)).unwrap();
        assert!(!output.contains("test-enrollment-token"));
        let mut expected = reply.clone();
        expected["result"]["token"] =
            serde_json::json!(format!("<written to {}>", token_path.display()));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&output).unwrap(),
            expected
        );
        assert_eq!(
            std::fs::read_to_string(&token_path).unwrap(),
            "test-enrollment-token"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&secret_path, &token_path] {
                assert_eq!(
                    std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        assert_eq!(
            super::request_secret_output("test-request-secret", None).unwrap(),
            "[probe] request_secret (keep, needed to poll): test-request-secret"
        );
        assert_eq!(
            super::enrollment_poll_output(reply.clone(), None).unwrap(),
            serde_json::to_string(&reply).unwrap()
        );
    }

    #[test]
    fn enrollment_output_files_refuse_existing_files_without_overwriting() {
        let root = TestTempDir::new("probe-output-exists");
        let path = root.join("existing");
        std::fs::write(&path, "keep-existing").unwrap();
        assert!(super::request_secret_output("new-secret", Some(&path))
            .unwrap_err()
            .contains("cannot create secret file"));
        let reply = serde_json::json!({"result": {"status": "approved", "token": "new-token"}});
        assert!(super::enrollment_poll_output(reply, Some(&path))
            .unwrap_err()
            .contains("cannot create secret file"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep-existing");
    }

    #[test]
    fn enrollment_poll_pending_does_not_create_a_token_file() {
        let root = TestTempDir::new("probe-poll-pending");
        let path = root.join("token");
        for reply in [
            serde_json::json!({"result": {"status": "pending"}}),
            serde_json::json!({"error": {"code": "not_found"}}),
        ] {
            assert_eq!(
                super::enrollment_poll_output(reply.clone(), Some(&path)).unwrap(),
                serde_json::to_string(&reply).unwrap()
            );
            assert!(!path.exists());
        }
    }

    #[test]
    fn payload_out_rejects_other_modes_and_requires_one_credential() {
        use super::PayloadOutArgs;

        let usage =
            "--payload-out is only for one plain read, by --handle, --handle-file or --scoped-id";
        for flag in [
            "--describe",
            "--wire",
            "--status",
            "--status-id",
            "--list-scoped",
            "--watch-scoped",
            "--show-account-id",
            "--show-claims",
            "--sign",
            "--sign-file",
            "--public-key",
            "--open-fields",
            "--seal-fields",
            "--report-auth-failure",
            "--enroll-propose",
            "--meta-models",
            "--meta-cache",
            "--anthropic-headers",
        ] {
            let mut parsed = PayloadOutArgs::default();
            assert!(!parsed.parse_flag(flag, &mut std::iter::empty()).unwrap());
            assert!(parsed
                .parse_flag("--payload-out", &mut std::iter::once("pipe".into()))
                .unwrap());
            assert_eq!(
                parsed.destination(true, false).unwrap_err(),
                usage,
                "{flag}"
            );
        }

        let mut parsed = PayloadOutArgs::default();
        assert_eq!(
            parsed
                .parse_flag("--payload-out", &mut std::iter::empty())
                .unwrap_err(),
            "--payload-out needs a path"
        );
        parsed
            .parse_flag("--payload-out", &mut std::iter::once("pipe".into()))
            .unwrap();
        assert_eq!(parsed.destination(false, false).unwrap_err(), usage);
        let both = PayloadOutArgs {
            path: Some("pipe".into()),
            other_mode: false,
        };
        assert_eq!(both.destination(true, true).unwrap_err(), usage);
    }

    #[test]
    fn payload_out_accepts_plain_handle_read_options() {
        for handle_flag in ["--handle", "--handle-file"] {
            let mut parsed = super::PayloadOutArgs::default();
            for flag in [
                "--subc",
                "--as-module",
                handle_flag,
                "--force-refresh",
                "--min-ttl-ms",
            ] {
                assert!(!parsed.parse_flag(flag, &mut std::iter::empty()).unwrap());
            }
            let mut paths = ["pipe".into(), "--subc".into()].into_iter();
            assert!(parsed.parse_flag("--payload-out", &mut paths).unwrap());
            assert_eq!(paths.next().as_deref(), Some("--subc"));
            assert_eq!(
                parsed.destination(true, false).unwrap(),
                Some("pipe".into())
            );
        }
    }

    #[test]
    fn payload_out_accepts_a_plain_read_by_id() {
        for token_flag in ["--enrollment-token", "--enrollment-token-file"] {
            let mut parsed = super::PayloadOutArgs::default();
            for flag in ["--subc", "--scoped-id", token_flag, "--scoped-min-ttl-ms"] {
                assert!(!parsed.parse_flag(flag, &mut std::iter::empty()).unwrap());
            }
            assert!(parsed
                .parse_flag("--payload-out", &mut std::iter::once("pipe".into()))
                .unwrap());
            assert_eq!(
                parsed.destination(false, true).unwrap(),
                Some("pipe".into())
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn payload_out_refuses_files_directories_and_missing_paths() {
        use super::open_payload_out;

        let root = TestTempDir::new("probe-payload-out-paths");
        let existing = root.join("existing");
        std::fs::write(&existing, b"keep these bytes").unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&existing, &alias).unwrap();
        for path in [&existing, &alias] {
            assert!(open_payload_out(path)
                .unwrap_err()
                .contains("must be a pipe"));
        }
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep these bytes");

        let directory = root.join("directory");
        std::fs::create_dir(&directory).unwrap();
        assert!(open_payload_out(&directory).is_err());

        let missing = root.join("missing");
        assert!(open_payload_out(&missing)
            .unwrap_err()
            .contains("cannot open --payload-out"));
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn payload_out_refuses_pipes_aliasing_stdout_or_stderr() {
        use std::{
            io::pipe,
            os::fd::{AsFd, AsRawFd},
            path::PathBuf,
        };

        let (_reader, writer) = pipe().unwrap();
        let (_other_reader, other_writer) = pipe().unwrap();
        let path = PathBuf::from(format!("/dev/fd/{}", writer.as_raw_fd()));
        for stdio in [
            [writer.as_fd(), other_writer.as_fd()],
            [other_writer.as_fd(), writer.as_fd()],
        ] {
            assert_eq!(
                super::open_payload_out_with_stdio(&path, stdio).unwrap_err(),
                "--payload-out must not point to stdout or stderr"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn payload_out_writes_exact_bytes_only_for_a_successful_read() {
        use super::{open_payload_out, write_payload_out, Flags, Frame, FrameType, Priority};
        use std::{
            io::{pipe, Read},
            os::fd::AsRawFd,
            path::PathBuf,
        };

        let payload = br#"{"result":{"payload":[0,128,255,10,1]}}"#;
        for (frame_type, body, expected) in [
            (
                FrameType::Response,
                payload.as_slice(),
                Some([0, 128, 255, 10, 1]),
            ),
            (FrameType::Error, payload.as_slice(), None),
            (
                FrameType::Response,
                br#"{"result":{"error":"refused"}}"#.as_slice(),
                None,
            ),
            (
                FrameType::Response,
                br#"{"result":{"payload":[0,256]}}"#.as_slice(),
                None,
            ),
        ] {
            let (mut reader, writer) = pipe().unwrap();
            let path = PathBuf::from(format!("/dev/fd/{}", writer.as_raw_fd()));
            let destination = open_payload_out(&path).unwrap();
            let frame = Frame::build(
                frame_type,
                Flags::new(false, Priority::Interactive, false),
                1,
                1,
                7,
                body.to_vec(),
            )
            .unwrap();
            assert_eq!(
                write_payload_out(destination, &frame).is_ok(),
                expected.is_some()
            );
            drop(writer);
            let mut raw = Vec::new();
            reader.read_to_end(&mut raw).unwrap();
            assert_eq!(raw, expected.as_ref().map_or(&[][..], <[u8; 5]>::as_slice));
        }
    }

    #[test]
    fn a_refused_read_names_the_code_and_nothing_else_of_the_reply() {
        use super::{missing_payload, Flags, Frame, FrameType, Priority};
        let said = |body: &str| {
            let flags = Flags::new(false, Priority::Interactive, false);
            let body = body.as_bytes().to_vec();
            missing_payload(&Frame::build(FrameType::Response, flags, 1, 1, 7, body).unwrap())
        };
        assert_eq!(
            said(r#"{"result":{"error":{"code":"not_found","class":"permanent"}}}"#),
            "the vault refused with not_found (permanent): \
             this caller has no permission for it, or there is no such entry"
        );
        assert_eq!(
            said(r#"{"code":"route_busy","message":"canary"}"#),
            "the vault refused with route_busy"
        );
        for other in [
            r#"{"result":{"payload":[99,97,110,256]}}"#,
            r#"{"result":{"error":{"code":"Canary 1"}}}"#,
            "canary",
        ] {
            assert_eq!(said(other), "the vault did not return a valid payload");
        }
    }

    #[test]
    fn payload_diagnostics_show_length_only() {
        assert_eq!(super::payload_summary(b"a"), "1 byte(s) (content withheld)");
        assert_eq!(super::payload_summary(b"b"), "1 byte(s) (content withheld)");
    }

    /// The payload bytes never reach the output; every other key, and its value, does.
    #[test]
    fn wire_output_replaces_only_the_payload() {
        let reply = serde_json::json!({"result": {
            "payload": [115, 101, 99, 114, 101, 116],
            "project_id": "proj-1",
            "record_version": 7,
        }});
        let out = super::redacted_wire(&reply);
        assert!(
            out.contains("\"payload\":\"<redacted payload: 6 bytes>\""),
            "{out}"
        );
        assert!(!out.contains("115"), "payload bytes leaked: {out}");
        assert!(out.contains("\"project_id\":\"proj-1\"") && out.contains("\"record_version\":7"));
        // A reply without a payload (a list_scoped inventory, a refusal) is unchanged.
        let list = serde_json::json!({"result": {"credentials": [{"id": "x", "type": "oauth"}]}});
        assert_eq!(
            super::redacted_wire(&list),
            serde_json::to_string(&list).unwrap()
        );
    }

    fn jwt_with_exp(exp_secs: i64) -> String {
        use base64::Engine as _;
        let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!(
            "{}.{}.sig",
            b64(r#"{"alg":"HS256"}"#),
            b64(&format!(r#"{{"exp":{exp_secs}}}"#))
        )
    }

    /// The JWT-valued cookie is named with its offset; the opaque one and a three-segment
    /// value without an `exp` are not, and no value byte appears in any note.
    #[test]
    fn names_only_the_cookies_that_carry_a_jwt_exp() {
        let now_ms = 1_000_000_000_000;
        let token = jwt_with_exp(now_ms / 1000 + 3600);
        let header = format!("sid=opaque123; _token={token}; v=a.b.c");
        let notes = describe_cookie_jwts(&header, now_ms);
        assert_eq!(
            notes,
            vec![
                "cookie pairs: 3".to_string(),
                "cookie '_token' is a jwt, exp in 60m".to_string(),
            ]
        );
        assert!(notes
            .iter()
            .all(|note| !note.contains("opaque123") && !note.contains(&token)));
    }

    #[test]
    fn reports_a_past_exp_and_ignores_non_cookie_payloads() {
        let now_ms = 1_000_000_000_000;
        let past = format!("a={}", jwt_with_exp(now_ms / 1000 - 120));
        assert_eq!(
            describe_cookie_jwts(&past, now_ms),
            vec![
                "cookie pairs: 1".to_string(),
                "cookie 'a' is a jwt, exp 2m ago".to_string()
            ]
        );
        assert!(describe_cookie_jwts("sk-plain-api-key", now_ms).is_empty());
    }
}
