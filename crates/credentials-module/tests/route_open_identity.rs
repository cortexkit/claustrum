//! `ck auth` run from a supervised module's shell must not present that module's
//! identity on `route.open`.
//!
//! Such a shell inherits the supervisor's `SUBC_MODULE_ID`, its one-time launch
//! nonce and the nonce descriptor variables. subc's own clients (subc-client-rs, and
//! the TS client unless told `consumerIdentity: null`) fill `route.open`'s
//! `consumer_identity` from those variables when none is given, which would let the
//! CLI open its route as the supervised module. `ck auth`'s route client builds the
//! request itself and never reads them; this proves it with the variables really set.
//!
//! The supervised environment is set only on the `ck-auth` child. Mutating the test
//! process's environment could race threads reading it or affect other tests.
//! The standalone harness lists and counts this check like a libtest target.
#![forbid(unsafe_code)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "common/route_daemon.rs"]
mod route_daemon;

use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{test_support::TestTempDir, MODULE_ID};
use serde_json::{json, Value};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{read_frame, write_frame};

const TEST_NAME: &str = "ck_auth_route_open_carries_no_consumer_identity_from_a_supervised_shell";
const SUPERVISOR_NONCE: &str = "nonce-of-the-supervising-module";
const CHALLENGE_REFUSAL: &str = "test vault did not issue an admin challenge";

fn main() {
    // The test-count gate reads libtest's summary format.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--list") {
        println!("{TEST_NAME}: test");
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|arg| !arg.starts_with('-')).collect();
    if !filters.is_empty() && !filters.iter().any(|f| TEST_NAME.contains(f.as_str())) {
        println!("test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s");
        return;
    }

    let started = std::time::Instant::now();
    check_route_open();
    println!("test {TEST_NAME} ... ok");
    println!(
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in {:.2}s",
        started.elapsed().as_secs_f64()
    );
}

fn check_route_open() {
    let root = TestTempDir::new("route-open-identity");
    let peer = route_daemon::spawn_route_server(&root, |mut stream| async move {
        for expected in ["catalog.list", "route.open", "admin.challenge"] {
            let request = read_frame(&mut stream).await.unwrap().expect(expected);
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let (ty, reply) = match expected {
                "catalog.list" => {
                    assert_eq!(body["op"], expected);
                    (
                        FrameType::Response,
                        json!({"modules": [{"module_id": MODULE_ID}]}),
                    )
                }
                "route.open" => {
                    assert_eq!(body["op"], expected);
                    let mut keys: Vec<_> = body
                        .as_object()
                        .unwrap()
                        .keys()
                        .map(String::as_str)
                        .collect();
                    keys.sort_unstable();
                    assert_eq!(
                        keys,
                        ["identity", "op", "target"],
                        "unexpected route.open fields"
                    );
                    assert!(!body.to_string().contains(SUPERVISOR_NONCE), "nonce leaked");
                    (
                        FrameType::Response,
                        json!({"route_channel": 7, "route_epoch": 3}),
                    )
                }
                _ => {
                    assert_eq!(body["method"], expected);
                    // Stop the read before it needs a master key or local store.
                    (FrameType::Error, json!({"message": CHALLENGE_REFUSAL}))
                }
            };
            let response = Frame::build(
                ty,
                Flags::new(false, Priority::Passive, false),
                request.header.channel,
                request.header.epoch,
                request.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            )
            .unwrap();
            write_frame(&mut stream, &response).await.unwrap();
        }
    });
    let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
    isolated_cli::isolate(&mut command);
    isolated_cli::assert_isolated(&command);
    let output = command
        .env(subc_protocol::SUBC_MODULE_ID_ENV, MODULE_ID)
        .env(subc_protocol::SUBC_LAUNCH_NONCE_ENV, SUPERVISOR_NONCE)
        .env(subc_os::LAUNCH_NONCE_FD_ENV, "3")
        .env(subc_os::LAUNCH_NONCE_PIPE_ENV, "1")
        .arg("--data-dir")
        .arg(root.canonicalize().unwrap())
        .arg("--subc")
        .arg(&peer.connection)
        .args(["status", "--json"])
        .output()
        .unwrap();
    drop(peer);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(CHALLENGE_REFUSAL), "{stderr}");
}
