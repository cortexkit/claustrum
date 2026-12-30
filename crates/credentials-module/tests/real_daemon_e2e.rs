#![forbid(unsafe_code)]

//! Real-daemon supervision proof for the credential vault (part of the §13 ship
//! gate).
//!
//! The STANDALONE `ck-subc` daemon binary (package subc-core) reads a `subc.jsonc` that marks the vault
//! module `reserved: true` and configures a sqlite storage section, spawns +
//! supervises `credentials-module` as a child it owns (injecting `SUBC_MODULE_ID`
//! and the one-time `SUBC_LAUNCH_NONCE` the reserved module echoes), and we drive
//! `credential.get` end-to-end against a credential the admin CLI seeded.
//!
//! Setup uses the real `ck-auth` binary to bootstrap a master key (an
//! operator key path OUTSIDE the data tree), put a credential, and mint a handle —
//! exactly the operator flow — then the daemon serves a read for that handle. This
//! proves the whole stack: reserved-module launch-nonce registration, the boot
//! gate (resolve key → migrate → reconcile → serve), handle resolution, and the
//! read surface, through a real supervising daemon.
//!
//! `#[ignore]` by default: it builds the `ck-subc` daemon in the sibling repo and binds
//! loopback ports. Run with
//! `cargo test -p credentials-module --test real_daemon_e2e -- --ignored --nocapture`.
//! Set `CRED_SUBCONSCIOUS_ROOT` to an isolated supervisor checkout instead of the sibling.

mod common;

#[path = "support/payload_file.rs"]
mod payload_file;
use payload_file::payload_file;

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::OnceLock,
    time::Duration,
};

use tokio::process::{Child, Command};

use common::{
    connect_consumer, control_rpc, count_alarm_rows, credential_get, credential_get_many,
    credential_report_auth_failure, raw_route_request, route_open, unique_temp_dir,
    wait_for_catalog, MODULE_ID, SETUP_TIMEOUT,
};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::resolver::{KeySource, ResolverConfig};
use credentials_core::store::EncryptedStore;
use credentials_core::test_support::TestTempDir;
use serde_json::{json, Value};
use subc_protocol::FrameType;
use subc_transport::connection_file;

const SUBCONSCIOUS_REL: &str = "../../../subconscious";

/// A real `ck-subc` daemon process plus its isolated rig dir; killed on drop.
struct RealDaemon {
    child: Child,
    rig: TestTempDir,
    connection_file: PathBuf,
}

impl Drop for RealDaemon {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

/// The anti-masking environment switch. When set (CI sets `CRED_REQUIRE_DAEMON=1`),
/// a missing or unbuildable sibling subc-core is a HARD FAILURE, not a silent skip —
/// so a real-daemon ship-gate test can never silently zero-out in CI (e.g. if the
/// sibling checkout or the subc-core build breaks, CI must go red, not green-by-skip).
/// Unset (a local run without the sibling), the e2e gracefully skips.
const REQUIRE_DAEMON_ENV: &str = "CRED_REQUIRE_DAEMON";

/// Point the suite at a specific `ck-claustrum` instead of the one cargo just built.
///
/// WHY AN OVERRIDE IS NEEDED AT ALL: `CARGO_BIN_EXE_*` resolves per-profile and cargo
/// rebuilds before running, so `cargo test` — with or without `--release` — always
/// spawns a binary it produced for the test run, never a staged one. Proven by
/// deleting the staged file and watching all arms pass. That makes a green suite
/// evidence about the SOURCE and no evidence at all about the bytes being shipped,
/// which is the reassuring reading that has to be closed rather than documented:
/// nothing else exercises a release artifact before it replaces a production daemon,
/// and a binary that panics at startup would first announce itself as an outage.
///
/// With this set, the same eight arms drive the exact file. Used by
/// `scripts/release-build.sh` after staging.
const DAEMON_BIN_ENV: &str = "CRED_DAEMON_BIN";

/// The daemon binary the suite should exercise.
///
/// REFUSES a path that does not exist rather than falling back to the built one: a
/// typo'd override that silently tested the wrong binary would report exactly the
/// green the caller was hoping for, which is worse than the gap it closes.
/// Point the suite at a specific `ck-auth`, for the same reason as [`DAEMON_BIN_ENV`].
///
/// The pair matters as a pair. Verifying a staged daemon while driving it with a
/// cargo-built CLI proves neither artifact: the two are deployed together, and the
/// wire between them is exactly where a mismatched build would show.
const CLI_BIN_ENV: &str = "CRED_CLI_BIN";

/// The `ck-auth` the suite should exercise. Refuses a bad override rather than
/// falling back, for the reason given on [`daemon_binary`].
fn cli_binary() -> PathBuf {
    binary_override(CLI_BIN_ENV, env!("CARGO_BIN_EXE_ck-auth"))
}

fn daemon_binary() -> PathBuf {
    binary_override(DAEMON_BIN_ENV, env!("CARGO_BIN_EXE_ck-claustrum"))
}

/// Resolve one binary from an env override, or fall back to the cargo-built default.
///
/// REFUSES a path that does not exist rather than falling back: a typo'd override that
/// silently tested the cargo-built binary would report exactly the green the caller was
/// hoping for, which is worse than the gap it closes -- a wrong shape reading as an
/// absence, with a deploy gate attached.
fn binary_override(var: &str, built: &str) -> PathBuf {
    match std::env::var_os(var) {
        Some(raw) => {
            let path = PathBuf::from(raw);
            assert!(
                path.is_file(),
                "{var} points at {} which is not a file — refusing to fall back to the \
                 cargo-built binary, because a silent fallback would report the staged \
                 artifact as verified when it was never run",
                path.display()
            );
            path
        }
        None => PathBuf::from(built),
    }
}

fn require_daemon() -> bool {
    // CI forces it on, so the ship gate cannot zero out to green on a runner even if
    // the workflow's explicit setting is ever dropped.
    //
    // Locally the default stays permissive, because a contributor without the sibling
    // checkout should get a skip rather than a failure they cannot act on. That is a
    // real cost: THE ENVIRONMENT WHERE A WRONG RESULT IS CAUGHT BY REVIEW IS THE
    // HARDENED ONE, and the environment where someone reasons alone at speed is the
    // one allowed to lie. Accepted here only because the local skip is narrow --
    // `build_subc_core` BUILDS the sibling rather than requiring it prebuilt, so the
    // routine "binary not built" case cannot trigger it and only a missing checkout
    // can. Set the variable explicitly whenever a green run is going to be used as
    // evidence.
    if std::env::var_os("CI").is_some_and(|v| v == "true") {
        return true;
    }
    std::env::var_os(REQUIRE_DAEMON_ENV).is_some_and(|v| !v.is_empty() && v != "0")
}

/// The notice a skipped arm prints, naming the switch that would make it a failure.
///
/// Every skip here reports `ok` to the test runner, so this line is the ONLY thing
/// distinguishing a test that passed from one that never ran. Shared rather than
/// written per arm: two of the three used to omit the switch entirely, and a reader
/// who happened to hit one of those was told a test was skipped without being told
/// how to stop that happening.
fn skip_notice(arm: &str) -> String {
    format!(
        "SKIPPING {arm}: sibling subc-core unavailable. This reports `ok` \
         — set {REQUIRE_DAEMON_ENV}=1 to make it a failure instead."
    )
}

/// Which condition is forcing the gate, for a panic message that would otherwise
/// name the wrong cause.
///
/// The gate has two triggers, and a message hard-coding one of them is wrong half
/// the time — a failure text that misnames its own cause sends the reader to check
/// an environment variable that is not set.
fn why_required() -> &'static str {
    if std::env::var_os("CI").is_some_and(|v| v == "true") {
        "CI=true"
    } else {
        REQUIRE_DAEMON_ENV
    }
}

/// Resolve the sibling subconscious checkout, or `None` if it is not present.
/// `None` + `REQUIRE_DAEMON_ENV` set ⇒ panic (CI must not skip silently).
fn subconscious_root() -> Option<PathBuf> {
    let override_root = std::env::var_os("CRED_SUBCONSCIOUS_ROOT");
    let path = override_root
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(SUBCONSCIOUS_REL));
    match path.canonicalize() {
        Ok(root) => Some(root),
        Err(e) => {
            if override_root.is_some() {
                panic!(
                    "CRED_SUBCONSCIOUS_ROOT points at {} which cannot be resolved ({e}) — \
                     refusing to fall back to the sibling supervisor checkout",
                    path.display()
                );
            }
            if require_daemon() {
                panic!(
                    "the real-daemon gate is required ({}) but the sibling subconscious \
                     checkout is missing at {} ({e}) — the real-daemon ship-gate test \
                     must not be skipped",
                    why_required(),
                    path.display()
                );
            }
            None
        }
    }
}

/// Build the subc daemon in the sibling and return its binary path, or `None` to
/// skip. A build failure with `REQUIRE_DAEMON_ENV` set is a hard panic (no silent
/// skip). The daemon EXE is `ck-subc` (fleet ck-* naming; the PACKAGE stays
/// subc-core) — building by explicit bin name also guards against silently running
/// a stale binary left under the old name in the sibling's target dir.
fn build_subc_core() -> Option<PathBuf> {
    // All rigs in this process use the same checkout and binary. Serialize the
    // build even when tests run in parallel, and reuse both success and skip.
    static BINARY: OnceLock<Result<Option<PathBuf>, String>> = OnceLock::new();
    let result = BINARY.get_or_init(|| {
        let Some(root) = subconscious_root() else {
            return Ok(None);
        };
        let status = common::nested_cargo()
            .current_dir(&root)
            .args(["build", "--bin", "ck-subc"])
            .status()
            .expect("run cargo build for ck-subc");
        if !status.success() {
            return Err(format!(
                "the real-daemon gate is required ({}) but building ck-subc failed",
                why_required()
            ));
        }
        let bin = root.join("target/debug/ck-subc");
        assert!(bin.exists(), "ck-subc binary missing at {}", bin.display());
        Ok(Some(bin))
    });
    match result {
        Ok(bin) => bin.clone(),
        Err(error) if require_daemon() => panic!("{error}"),
        Err(_) => None,
    }
}

/// Run the admin CLI with the given args; panics with stderr on failure. Returns
/// stdout.
fn run_cli(args: &[&str]) -> String {
    let out = run_cli_raw(args);
    assert!(
        out.status.success(),
        "ck-auth {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Run the admin CLI without asserting success — for tests that need to inspect the
/// exit code / stderr (e.g. the offline path refusing while the daemon is up).
fn run_cli_raw(args: &[&str]) -> std::process::Output {
    let bin = cli_binary();
    dev_command(ckdev_binary(&bin))
        .args(args)
        .output()
        .expect("run ck-auth")
}

/// The seeded credential's handle and the rig, returned so the test can drive a get.
struct SeededVault {
    daemon: RealDaemon,
    handle: String,
    payload: Vec<u8>,
    /// The vault's sqlite path, for reading durable audit/alarm rows AFTER the
    /// daemon is stopped (it holds the single-writer lease while alive).
    db_path: PathBuf,
    /// The seeded credential id, for admin-path ops that name it.
    credential_id: String,
    /// The data dir + operator key path, so a test can run admin CLI ops (offline or
    /// via `--subc`) against the same vault the daemon supervises.
    data_dir: String,
    key_path: String,
}

impl SeededVault {
    /// Stop the supervising daemon (and its child module), releasing the vault's
    /// single-writer lease so the audit_log can be read directly. Waits for the
    /// child to exit so the lease is actually free.
    async fn stop_daemon(&mut self) {
        let _ = self.daemon.child.start_kill();
        let _ = self.daemon.child.wait().await;
        // Give the OS a moment to release the advisory lease the killed tree held.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Bootstrap + seed a vault via the CLI, then spawn a real subc-core supervising the
/// reserved vault module against it. Returns `None` when the sibling subc-core is
/// unavailable AND the run is not requiring the daemon (a graceful local skip); the
/// anti-masking guard inside `build_subc_core` panics instead when
/// `CRED_REQUIRE_DAEMON` is set, so CI can never skip silently.
async fn start_seeded_vault() -> Option<SeededVault> {
    // Default seeding: the operator `put`s a static api-key credential.
    start_vault_with_seed(|ctx| {
        run_cli(&[
            "put",
            "--id",
            "operator:test",
            "--payload-file",
            &payload_file("the-secret-bytes"),
            "--data-dir",
            &ctx.data_dir,
            "--key-path",
            &ctx.key_path,
        ]);
        ("operator:test".to_string(), b"the-secret-bytes".to_vec())
    })
    .await
}

/// The operator-flow context handed to a seed closure: the resolved data dir and
/// operator key path (as strings, ready for CLI args). The closure runs the
/// credential-seeding CLI commands (put / import) and returns the credential id it
/// seeded plus the plaintext bytes a `credential.get` should return for it.
struct SeedCtx {
    data_dir: String,
    key_path: String,
}

/// Bootstrap a throwaway master key, run a caller-supplied seeding step (put or
/// import), mint a handle for the seeded credential, then spawn a real subc-core
/// supervising the reserved vault against it. This shared setup is used by both the
/// default `put` flow and the `import --source opencode` test, so neither duplicates
/// the harness.
async fn start_vault_with_seed<F>(seed: F) -> Option<SeededVault>
where
    F: FnOnce(&SeedCtx) -> (String, Vec<u8>),
{
    start_vault_with_seed_and_config(seed, |_, _| {}).await
}

async fn start_vault_with_seed_and_config<F, C>(seed: F, configure: C) -> Option<SeededVault>
where
    F: FnOnce(&SeedCtx) -> (String, Vec<u8>),
    C: FnOnce(&mut Value, &Path),
{
    let subc_core = build_subc_core()?;
    let credentials_module = daemon_binary();
    assert!(credentials_module.exists());

    let rig = unique_temp_dir("cred-real-daemon");
    let subc_core = ckdev_binary(&subc_core);
    let credentials_module = ckdev_binary(&credentials_module);
    let config_dir = rig.join("config/cortexkit");
    let runtime_dir = rig.join("runtime");
    let data_home = rig.join("data");
    let secrets_dir = rig.join("secrets");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&data_home).unwrap();
    std::fs::create_dir_all(&secrets_dir).unwrap();

    // subc resolves storage to <data_home>/cortexkit/<module_id>/store.db; the CLI
    // must seed into that SAME data dir. The operator key path lives OUTSIDE it.
    let data_dir = data_home.join("cortexkit").join(MODULE_ID);
    std::fs::create_dir_all(&data_dir).unwrap();
    let key_path = secrets_dir.join("master.key");

    let data_dir_s = data_dir.to_string_lossy().to_string();
    let key_path_s = key_path.to_string_lossy().to_string();

    // Bootstrap a master key, run the caller's seeding step, mint a handle for the
    // seeded credential (the operator flow). The handle's raw value is the CLI stdout.
    run_cli(&[
        "bootstrap",
        "--data-dir",
        &data_dir_s,
        "--key-path",
        &key_path_s,
    ]);
    let (credential_id, payload) = seed(&SeedCtx {
        data_dir: data_dir_s.clone(),
        key_path: key_path_s.clone(),
    });
    let handle = run_cli(&[
        "mint-handle",
        "--id",
        &credential_id,
        "--data-dir",
        &data_dir_s,
        "--key-path",
        &key_path_s,
    ]);
    assert!(handle.starts_with("ckh_"), "minted handle: {handle}");

    // The subc.jsonc: a storage section + the vault module marked reserved, with the
    // operator key path passed via env so the daemon resolves the same key the CLI
    // provisioned. `registration_channel: true` is the gated production setting: the
    // daemon then accepts the vault only over the channel it hands over, never by nonce.
    let mut subc_jsonc = serde_json::json!({
        "version": 1,
        "storage": { "backend": "sqlite", "data_home": data_home },
        "modules": {
            MODULE_ID: {
                "program": credentials_module,
                "args": [],
                "reserved": true,
                "registration_channel": true,
                "env": { "CK_MASTER_KEY_PATH": key_path }
            }
        }
    });
    configure(&mut subc_jsonc, &rig);
    std::fs::write(
        config_dir.join("subc.jsonc"),
        serde_json::to_vec_pretty(&subc_jsonc).unwrap(),
    )
    .unwrap();

    // PAY THE FIRST-EXEC COST BEFORE THE CLOCK STARTS.
    //
    // On macOS the first execution of a freshly-linked unsigned binary is evaluated by
    // syspolicyd, and the cost scales with machine load. MEASURED 2026-08-15 on this
    // 20MB debug artifact: 73 SECONDS COLD, 0 SECONDS WARM, back to back at load ~10.
    // The readiness window below is 15s, so a rebuilt supervisor could not possibly
    // make it -- every arm failed at the barrier while the binary was perfectly good.
    //
    // `--version` is the right warm-up because subc-core answers it before tracing,
    // bootstrap, the singleton lock, or any port bind (subc-core/src/main.rs), so it
    // cannot claim the start-lock or publish anything. It executes the image and
    // exits, which is exactly the part that is slow.
    //
    // This is NOT a disguised timeout bump: the cost is real and is paid either way.
    // Moving it outside the measured window means the barrier measures SUPERVISOR
    // READINESS rather than the operating system's opinion of a new file, so a
    // failure still means something.
    //
    // BOTH BINARIES, and the second one is the one I missed first time. Warming only
    // the supervisor moved the failure from "did not publish a connection file" to
    // "module did not appear in catalog" -- because the supervisor then spawns the
    // equally-fresh MODULE binary, which pays the identical toll inside the next
    // window. Two cold artifacts, two barriers; warming one just relocates the
    // symptom, which is how a partial fix passes for a diagnosis.
    //
    // The status is deliberately discarded: this is best-effort warming, and if an
    // exec genuinely cannot run, the barrier below fails with a message that names
    // what it observed. Swallowing here cannot hide a real failure, only a redundant
    // report of one.
    // Warm the exact development copies the rig runs (blocking std commands, so each
    // exec completes before the supervisor starts).
    for mut warm in [
        std::process::Command::new(&subc_core),
        std::process::Command::new(&credentials_module),
    ] {
        let _ = warm
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    let mut child = Command::new(&subc_core)
        .env("XDG_CONFIG_HOME", rig.join("config"))
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .env("XDG_DATA_HOME", &data_home)
        .env("SUBC_PORT", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn real subc-core daemon");

    let connection_file = runtime_dir.join("subc-connection.json");
    let deadline = tokio::time::Instant::now() + SETUP_TIMEOUT;
    while !connection_file.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            // NAME WHAT DISCRIMINATES. This fires identically when subc-core crashed at
            // startup, when it was built wrong, and when the machine was merely too
            // busy to get it running inside the window -- and the last one is the
            // common case on a shared box, where it reads as "the release artifact is
            // broken" and can block a deploy that is actually fine. Observed at load
            // average 6-9, where an ordinarily 5-second suite took 81s and this arm
            // timed out while the same artifacts passed on a quieter rerun.
            "subc-core did not publish a connection file within {SETUP_TIMEOUT:?}\n\
             supervisor process alive: {}\n\
             1-minute load average: {}\n\
             (this is the SUPERVISOR's readiness, not the vault binary's -- a high load\n\
              average with the process alive means contention, not a bad artifact.\n\
              The first-exec/Gatekeeper cost is paid before this clock starts, so it\n\
              is NOT a candidate cause here -- measured at 73s cold on a rebuilt\n\
              supervisor, which is why the warm-up above exists.)",
            matches!(child.try_wait(), Ok(None)),
            std::fs::read_to_string("/proc/loadavg")
                .ok()
                .and_then(|s| s.split_whitespace().next().map(str::to_string))
                .unwrap_or_else(|| {
                    // macOS has no /proc; uptime is the portable-enough fallback and
                    // this is a diagnostic, not an assertion input.
                    std::process::Command::new("uptime")
                        .output()
                        .ok()
                        .and_then(|o| String::from_utf8(o.stdout).ok())
                        .and_then(|s| {
                            s.split("load averages:")
                                .nth(1)
                                .map(|t| t.trim().to_string())
                        })
                        .unwrap_or_else(|| "unknown".to_string())
                })
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    Some(SeededVault {
        daemon: RealDaemon {
            child,
            rig,
            connection_file,
        },
        handle,
        payload,
        db_path: data_dir.join("store.db"),
        credential_id,
        data_dir: data_dir_s,
        key_path: key_path_s,
    })
}

/// Start a seeded vault or, when the sibling subc-core is unavailable in a non-CI
/// run, return `None` so the test skips gracefully. A macro so the `return` exits
/// the calling test.
macro_rules! seeded_or_skip {
    () => {
        match start_seeded_vault().await {
            Some(v) => v,
            None => {
                eprintln!("{}", skip_notice("real-daemon e2e"));
                return;
            }
        }
    };
}

/// The full supervision proof: a real subc-core supervises the reserved vault
/// module, it boots through the gate and registers, and credential.get on a minted
/// handle returns the seeded payload end-to-end.
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn real_subc_core_supervises_vault_and_serves_credential_get() {
    let seeded = seeded_or_skip!();
    let mut consumer = connect_consumer(&seeded.daemon.connection_file).await;

    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;

    let provenance = control_rpc(
        &mut consumer,
        9001,
        json!({
            "op": "supervisor.provenance", "module_id": MODULE_ID,
        }),
    )
    .await;
    let daemon_version = connection_file::read(&seeded.daemon.connection_file)
        .expect("connection file")
        .daemon_ver;
    assert_eq!(provenance.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&provenance.body).unwrap();
    let entry = body["modules"]
        .as_array()
        .expect("provenance modules")
        .iter()
        .find(|entry| entry["module_id"] == MODULE_ID)
        .expect("vault provenance");
    let observed = subc_control::SupervisorModuleProvenanceExt::read_from(entry).unwrap();
    // `registration_declaration` is not asserted: the daemon fills it from its stamped
    // configuration gate, which this unstamped test daemon does not run, so it reads
    // nothing about the vault.
    if observed.registration.is_some() {
        assert_eq!(
            observed.registration,
            Some(subc_control::RegistrationMethod::Channel),
            "a channel-capable daemon must observe channel registration, not a nonce fallback"
        );
        assert!(
            entry["module_declared"]["build"]
                .get("launch_nonce_source")
                .is_none(),
            "channel registration must not claim to have read a nonce"
        );
    } else {
        eprintln!("daemon {daemon_version} predates registration channel observations");
    }

    let route_channel = route_open(&mut consumer, 1).await;

    let response = credential_get(&mut consumer, route_channel, 2, &seeded.handle).await;
    let result = &response["result"];
    let payload = result["payload"]
        .as_array()
        .expect("credential.get must return a payload byte array");
    let bytes: Vec<u8> = payload.iter().map(|v| v.as_u64().unwrap() as u8).collect();
    assert_eq!(
        bytes, seeded.payload,
        "served the seeded credential payload"
    );
}

/// Run with `--features consumer-e2e` so Cargo builds the test-only SDK module.
#[cfg(feature = "consumer-e2e")]
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn claim_bound_sdk_consumer_reads_vault_through_rust_resolver() {
    const CONSUMER: &str = "claustrum-client-probe";
    let Some(seeded) = start_vault_with_seed_and_config(
        |ctx| {
            run_cli(&[
                "put",
                "--id",
                "operator:test",
                "--payload-file",
                &payload_file("the-secret-bytes"),
                "--data-dir",
                &ctx.data_dir,
                "--key-path",
                &ctx.key_path,
            ]);
            run_cli(&[
                "grant",
                "--principal",
                "reserved:claustrum-client-probe",
                "--selector-kind",
                "exact",
                "--selector",
                "operator:test",
                "--operation",
                "read",
                "--data-dir",
                &ctx.data_dir,
                "--key-path",
                &ctx.key_path,
            ]);
            ("operator:test".into(), b"the-secret-bytes".to_vec())
        },
        |config, _rig| {
            config["modules"][CONSUMER] = json!({
                "program": env!("CARGO_BIN_EXE_ckdev-claustrum-consumer"),
                "args": [], "reserved": true, "registration_channel": true,
            });
        },
    )
    .await
    else {
        eprintln!("{}", skip_notice("claim-bound SDK consumer"));
        return;
    };
    let mut driver = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut driver, MODULE_ID, SETUP_TIMEOUT).await;
    wait_for_catalog(&mut driver, CONSUMER, SETUP_TIMEOUT).await;

    let provenance = control_rpc(
        &mut driver,
        9001,
        json!({
            "op":"supervisor.provenance", "module_id":CONSUMER,
        }),
    )
    .await;
    assert_eq!(provenance.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&provenance.body).unwrap();
    let entry = body["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["module_id"] == CONSUMER)
        .expect("consumer provenance");
    assert_eq!(
        subc_control::SupervisorModuleProvenanceExt::read_from(entry)
            .unwrap()
            .registration,
        Some(subc_control::RegistrationMethod::Channel)
    );
    assert!(entry["module_declared"]["build"]
        .get("launch_nonce_source")
        .is_none());

    let opened = control_rpc(
        &mut driver,
        9002,
        json!({
            "op":"route.open", "target":{"kind":"management_surface","module_id":CONSUMER},
            "identity":{"harness":"credentials-e2e","session":"sdk-consumer"},
        }),
    )
    .await;
    assert_eq!(opened.header.ty, FrameType::Response);
    let route: Value = serde_json::from_slice(&opened.body).unwrap();
    let result = raw_route_request(
        &mut driver,
        common::Route {
            channel: route["route_channel"].as_u64().unwrap().try_into().unwrap(),
            epoch: route["route_epoch"].as_u64().unwrap().try_into().unwrap(),
        },
        9003,
        json!({"method":"probe.read","params":{}}),
    )
    .await;
    assert_eq!(result, json!({"claim_bound_read":true}));
}

/// Callosum's routes normally speak for other computers. The vault's member-mapping
/// setting decides how it reads them, and a damaged setting fails closed. In each of
/// the three states (off, on, unreadable) Callosum's own module-secret calls must
/// still reach its own space. Admission needs only the daemon's attestation that the
/// caller is that module itself (`claim: own`), not the daemon's first-party mark.
/// Neither probe holds credential grants: module-secret access depends only on the
/// attested module's private space.
#[cfg(feature = "consumer-e2e")]
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn module_secret_sdk_callosum_round_trips_with_each_mapping_gate() {
    const OTHER: &str = "module-secret-other-probe";
    for (gate, value) in [
        ("off", rusqlite::types::Value::Text("false".into())),
        ("on", rusqlite::types::Value::Text("true".into())),
        ("unreadable", rusqlite::types::Value::Blob(vec![0xff])),
    ] {
        let Some(seeded) = start_vault_with_seed_and_config(
            |ctx| {
                run_cli(&[
                    "put",
                    "--id",
                    "operator:test",
                    "--payload-file",
                    &payload_file("unrelated-credential"),
                    "--data-dir",
                    &ctx.data_dir,
                    "--key-path",
                    &ctx.key_path,
                ]);
                // A BLOB is a valid SQLite cell but cannot be read as the setting's
                // String type. Only this gate row is damaged; the vault stays usable.
                let conn =
                    rusqlite::Connection::open(Path::new(&ctx.data_dir).join("store.db")).unwrap();
                conn.execute(
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0)",
                    rusqlite::params![credentials_core::federation::MEMBER_MAPPING_SETTING, value],
                )
                .unwrap();
                let read = conn.query_row(
                    "SELECT value FROM settings WHERE name = ?1",
                    [credentials_core::federation::MEMBER_MAPPING_SETTING],
                    |row| row.get::<_, String>(0),
                );
                match gate {
                    "off" => assert_eq!(read.unwrap(), "false"),
                    "on" => assert_eq!(read.unwrap(), "true"),
                    _ => assert!(
                        read.is_err(),
                        "the unreadable arm must really fail the gate read"
                    ),
                }
                ("operator:test".into(), b"unrelated-credential".to_vec())
            },
            |config, _rig| {
                for module in ["callosum", OTHER] {
                    config["modules"][module] = json!({
                        "program": env!("CARGO_BIN_EXE_ckdev-claustrum-consumer"),
                        "args": [], "reserved": true, "registration_channel": true,
                    });
                }
            },
        )
        .await
        else {
            eprintln!("{}", skip_notice("module-secret SDK consumer"));
            return;
        };
        let mut driver = connect_consumer(&seeded.daemon.connection_file).await;
        for module in [MODULE_ID, "callosum", OTHER] {
            wait_for_catalog(&mut driver, module, SETUP_TIMEOUT).await;
        }
        for (index, (module, phase)) in [
            ("callosum", "put-get"),
            (OTHER, "isolated"),
            ("callosum", "delete"),
        ]
        .into_iter()
        .enumerate()
        {
            let corr = 9100 + index as u64 * 2;
            let opened = control_rpc(
                &mut driver,
                corr,
                json!({
                    "op":"route.open", "target":{"kind":"management_surface","module_id":module},
                    "identity":{"harness":"credentials-e2e","session":"module-secret-probe"},
                }),
            )
            .await;
            assert_eq!(
                opened.header.ty,
                FrameType::Response,
                "probe route in gate {gate}"
            );
            let route: Value = serde_json::from_slice(&opened.body).unwrap();
            let result = raw_route_request(
                &mut driver,
                common::Route {
                    channel: route["route_channel"].as_u64().unwrap().try_into().unwrap(),
                    epoch: route["route_epoch"].as_u64().unwrap().try_into().unwrap(),
                },
                corr + 1,
                json!({"method":"probe.module-secret","params":{"phase":phase}}),
            )
            .await;
            assert_eq!(
                result,
                json!({"module_secret_probe":true}),
                "{module} {phase} in gate {gate}"
            );
        }
    }
}

/// THE DEPLOY REACHABILITY PROBE for stale-not-dead: a report against a REFRESHABLE
/// credential must leave it ACTIVE, not latch it.
///
/// This is the one leg of the acceptance ladder that can tell the new binary from the
/// old one. Every other leg — staged-equals-deployed digests, pinned codesign
/// identifiers, running-image inode, serving count, fenced write round trip — asks
/// whether the right BYTES are in the right place, and answers identically for a
/// binary that latches and one that marks stale.
///
/// The failure it catches is SILENT: an old binary latching a reported credential
/// looks exactly like a healthy vault correctly reporting a dead one. There is no
/// error, no alarm, and no missing row — only a credential that went dark when it did
/// not have to.
///
/// Run it against a STAGED binary before placement:
///     CRED_REQUIRE_DAEMON=1 \
///     CRED_DAEMON_BIN=target/staged/<rev>/ck-claustrum \
///     CRED_CLI_BIN=target/staged/<rev>/ck-auth \
///     cargo test -p credentials-module --test real_daemon_e2e -- --ignored
///
/// WHAT THIS DELIBERATELY DOES NOT ASSERT: that the next `get` returns fresh bytes at
/// a bumped version. That needs a real upstream token exchange, which a disposable
/// vault cannot perform, and a probe that cannot run is worse than a narrower one that
/// can. The refresh-attempt half is covered by the merged unit and engine tests; what
/// only a live binary can answer is whether the report still latches, and that is what
/// this asserts.
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn a_report_leaves_a_refreshable_credential_active_rather_than_latching() {
    // Seed refreshable material directly, before the daemon takes the writer lease.
    // This probe tests stale-report routing, not GitHub identity or network access;
    // checked deposits require a real App key and an authenticated installations list.
    let seeded = match start_vault_with_seed(|ctx| {
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: std::path::Path::new(&ctx.data_dir)
                    .join("store.db")
                    .to_string_lossy()
                    .into_owned(),
            },
        };
        let key = credentials_core::resolver::resolve(
            &ResolverConfig {
                data_dir: PathBuf::from(&ctx.data_dir),
                source: KeySource::OperatorPath {
                    path: PathBuf::from(&ctx.key_path),
                },
            },
            None,
        )
        .unwrap();
        let sqlite = open_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        let store = EncryptedStore::open(sqlite, key).unwrap();
        let oauth = credentials_core::oauth::OAuthCredential {
            access_token: String::new().into(),
            refresh_token: "probe-private-key".to_string().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: Some("Iv1.deployprobe".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        };
        store
            .create(
                "github_app:deploy-probe",
                &credentials_core::record::VaultRecord::new_oauth(
                    "operator",
                    "github_app",
                    oauth,
                    Vec::new(),
                ),
            )
            .unwrap();
        ("github_app:deploy-probe".to_string(), Vec::new())
    })
    .await
    {
        Some(v) => v,
        None => return,
    };

    let mut consumer = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;
    let route = route_open(&mut consumer, 1).await;

    // Report at the CURRENT version: the arm that used to latch.
    let response =
        credential_report_auth_failure(&mut consumer, route, 2, &seeded.handle, 401, 1).await;
    assert!(
        response.get("error").is_none(),
        "the report itself must succeed: {response}"
    );

    // THE DISCRIMINATOR. An old binary leaves this credential needs_reauth.
    // `--subc` deliberately: the daemon holds the single-writer lease while it runs,
    // so the offline path refuses. This routes the query through the live module,
    // which is also the honest thing for a probe — it asks the RUNNING binary.
    let conn = seeded.daemon.connection_file.to_str().unwrap().to_string();
    let listing = run_cli(&[
        "list",
        "--subc",
        &conn,
        "--data-dir",
        &seeded.data_dir,
        "--key-path",
        &seeded.key_path,
    ]);
    // Assert on the credential's OWN LINE rather than a contiguous substring: `list`
    // pads state and version into columns, so "active <id>" is never adjacent and a
    // naive contains() fails against a perfectly correct vault.
    let row = listing
        .lines()
        .find(|l| l.contains("github_app:deploy-probe"))
        .unwrap_or("<the seeded credential is missing from the listing entirely>");
    assert!(
        row.contains("active"),
        "a reported REFRESHABLE credential must stay active for the next get to \
         refresh it; a latch here means the deployed binary predates stale-not-dead. \
         row was: {row}"
    );

    // And the positive half: the stale arm ran, rather than nothing happening at all.
    let events = run_cli(&[
        "events",
        "--data-dir",
        &seeded.data_dir,
        "--key-path",
        &seeded.key_path,
    ]);
    assert!(
        events.contains("consumer_report_stale"),
        "auth_events must name the stale arm, not the latch arm. events were:\n{events}"
    );
}

/// The module-driven admin path end-to-end: while the daemon holds the lease, the
/// OFFLINE CLI access is refused (DaemonRunning, exit 3), while `list --subc` and
/// the same write with `--subc` succeed through the running module (master-key
/// challenge-response over the route plane). The write is then observable via a live
/// `credential.get`.
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn real_daemon_admin_op_over_route_while_offline_refused() {
    let mut seeded = seeded_or_skip!();
    let conn = seeded.daemon.connection_file.to_string_lossy().to_string();

    // Wait until the vault module is catalog-live BEFORE asserting the offline
    // refusal: the single-writer lease is taken during the module's boot (after the
    // daemon publishes its connection file), so a check that races boot could catch
    // the lease still free. Catalog-live proves the module booted and holds it.
    let mut consumer = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;

    // 1) A grant is created and listed through the running daemon. Both commands use
    //    the real CLI binary, so this proves the route carries the additive admin.status
    //    grant inventory rather than only exercising the store helper directly.
    run_cli(&[
        "grant",
        "--principal",
        "prefrontal-core",
        "--selector-kind",
        "exact",
        "--selector",
        "operator:",
        "--operation",
        "read",
        "--data-dir",
        &seeded.data_dir,
        "--key-path",
        &seeded.key_path,
        "--subc",
        &conn,
    ]);
    let online_grants = run_cli(&[
        "grants",
        "--data-dir",
        &seeded.data_dir,
        "--key-path",
        &seeded.key_path,
        "--subc",
        &conn,
    ]);
    assert!(
        online_grants.contains("reserved")
            && online_grants.contains("prefrontal-core")
            && online_grants.contains("operator:")
            && online_grants.contains("read"),
        "online grants must list the grant just minted: {online_grants}"
    );

    // 2) The online list uses authenticated admin.status rather than trying to open
    //    the database itself. If cmd_list regresses to open_for_admin this command exits
    //    3 while the daemon owns the lease, so this is a non-vacuous route-path proof.
    let listed = run_cli(&[
        "list",
        "--data-dir",
        &seeded.data_dir,
        "--key-path",
        &seeded.key_path,
        "--subc",
        &conn,
    ]);
    assert!(
        listed.contains("active") && listed.contains(&seeded.credential_id),
        "online list must print the seeded inventory row, got: {listed}"
    );
    assert!(
        !listed.contains("vault:"),
        "list must retain compact inventory-only output, got: {listed}"
    );

    // 2) The offline path is structurally refused while the daemon holds the lease:
    //    it cannot take the single-writer lease. Exit code 3 (DaemonRunning).
    let offline = run_cli_raw(&[
        "mint-handle",
        "--id",
        &seeded.credential_id,
        "--data-dir",
        &seeded.data_dir,
        "--key-path",
        &seeded.key_path,
    ]);
    assert_eq!(
        offline.status.code(),
        Some(3),
        "offline admin write must be refused (DaemonRunning) while the daemon holds the lease; stderr: {}",
        String::from_utf8_lossy(&offline.stderr)
    );

    // 3) The SAME op with --subc commits through the running module. This exercises
    //    the whole authenticated admin path: direct-principal bind, admin.challenge,
    //    keychain/operator-key resolution by the returned key_id, the op-body MAC,
    //    admin.op, and the fenced+audited store write — with zero downtime.
    let minted = run_cli(&[
        "mint-handle",
        "--id",
        &seeded.credential_id,
        "--data-dir",
        &seeded.data_dir,
        "--key-path",
        &seeded.key_path,
        "--subc",
        &conn,
    ]);
    assert!(
        minted.starts_with("ckh_"),
        "route-committed mint-handle returns a fresh handle, got: {minted}"
    );

    // 4) The route-minted handle is REAL: a live credential.get resolves it to the
    //    seeded payload, proving the write landed in the daemon's own store. Reuse
    //    the consumer connection opened above (already catalog-confirmed).
    let route_channel = route_open(&mut consumer, 1).await;
    let response = credential_get(&mut consumer, route_channel, 2, &minted).await;
    let payload = response["result"]["payload"]
        .as_array()
        .expect("the route-minted handle resolves to a payload");
    let bytes: Vec<u8> = payload.iter().map(|v| v.as_u64().unwrap() as u8).collect();
    assert_eq!(
        bytes, seeded.payload,
        "the route-minted handle serves the seeded credential"
    );

    // Once the daemon is stopped, the same read follows the offline lease path. The
    // bytes printed must remain identical: routing changes where admin.status runs, not
    // the grant rows an operator sees.
    seeded.stop_daemon().await;
    let offline_grants = run_cli(&[
        "grants",
        "--data-dir",
        &seeded.data_dir,
        "--key-path",
        &seeded.key_path,
    ]);
    assert_eq!(
        offline_grants, online_grants,
        "online and offline grants listings must match for identical state"
    );
}

/// An UNKNOWN handle returns a fail-closed not_found through the real daemon.
///
/// This asserts ONE arm. The anti-enumeration property is that an unknown handle and a
/// REVOKED one are indistinguishable, and a single arm cannot establish that -- a daemon
/// returning a distinct `revoked` code would pass this test while leaking which handles
/// once existed. The pair is proven where the mechanism lives, in the store's
/// `handle_mint_resolve_revoke`: both cases go through one query whose WHERE clause
/// carries `revoked = 0`, so an absent row and a revoked row are the same result with no
/// branch to get wrong. What this test adds is that the wire path does not reintroduce a
/// distinction after resolution.
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn real_daemon_unknown_handle_is_not_found() {
    let seeded = seeded_or_skip!();
    let mut consumer = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;

    let route_channel = route_open(&mut consumer, 1).await;

    let response = credential_get(&mut consumer, route_channel, 2, "ckh_unknown_handle").await;
    assert_eq!(
        response["result"]["error"]["code"], "not_found",
        "an unknown handle is a uniform not_found"
    );
    // THE CLASS, on the wire, in the same body as the code.
    //
    // This is the pair a consumer branches on, and it was asserted at neither layer:
    // the classification table pins ReadError::NotFound.class() internally, and this
    // arm pinned the code. Neither established that a consumer RECEIVES both together
    // -- which is the whole of the guarantee ck-quota reaps configuration on, and they
    // were told to branch on the class rather than the code.
    //
    // The shape has to be exercised where it is promised: an internal mapping test and
    // a wire test of a DIFFERENT code are both true and neither covers this.
    assert_eq!(
        response["result"]["error"]["class"], "permanent",
        "the class must ride the same body as the code: a consumer branching on class \
         alone is what the error-class contract asks for, and a destructive consumer \
         acts on exactly this pair"
    );
}

/// Malicious-local-client, on the wire: an over-cap `get_many` is REJECTED (not
/// truncated) by the live daemon over the real connection file.
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn real_daemon_over_cap_get_many_is_rejected() {
    let seeded = seeded_or_skip!();
    let mut consumer = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;

    let route_channel = route_open(&mut consumer, 1).await;

    // 9 handles in one get_many exceeds the cap of 8: the whole call is rejected
    // with too_many_items, NOT silently truncated to 8.
    let handles: Vec<&str> = (0..9).map(|_| "ckh_whatever").collect();
    let response = credential_get_many(&mut consumer, route_channel, 2, &handles).await;
    let results = response["results"].as_array().expect("results array");
    assert_eq!(
        results.len(),
        1,
        "over-cap returns a single error, not 9 outcomes"
    );
    assert_eq!(
        results[0]["error"]["code"], "too_many_items",
        "over-cap get_many is rejected, not truncated"
    );
}

/// Malicious-local-client, on the wire: a connection that sweeps many distinct
/// credentials fast trips the fetch-rate anomaly detector, which raises a DURABLE
/// audit alarm row — asserted by reading the audit_log after stopping the daemon.
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn real_daemon_fetch_sweep_raises_durable_alarm() {
    let mut seeded = seeded_or_skip!();
    let mut consumer = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;

    let route_channel = route_open(&mut consumer, 1).await;

    // NEGATIVE CONTROL, on a SEPARATE CONNECTION: a handful of probes is under the
    // distinct ceiling and must raise nothing. The limiter is connection-scoped and
    // alarms once per flagged connection, so this only discriminates from its own
    // connection — probing here on the sweeping one would be masked by that single
    // alarm. Without it, `alarms >= 1` below is equally satisfied by a limiter that
    // flags EVERY probe, which is a permanently-firing detector rather than a working
    // one and looks identical from the sweep alone.
    let mut quiet = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut quiet, MODULE_ID, SETUP_TIMEOUT).await;
    let quiet_channel = route_open(&mut quiet, 1).await;
    for i in 0..4u32 {
        let handle = format!("ckh_quiet_{i}");
        let _ = credential_get(&mut quiet, quiet_channel, 900 + i as u64, &handle).await;
    }

    // Sweep many DISTINCT handles fast (the default distinct ceiling is 16). Each is
    // unknown (resolves not_found), but the fetch-rate detector keys on the spread of
    // distinct credential probes on this connection, so > ceiling distinct probes
    // trips the anomaly. The handles must be distinct so the DISTINCT spread climbs.
    for i in 0..40u32 {
        let handle = format!("ckh_sweep_{i}");
        let _ = credential_get(&mut consumer, route_channel, 100 + i as u64, &handle).await;
    }

    // Stop the daemon to release the lease, then read the durable alarm rows.
    seeded.stop_daemon().await;
    let alarms = count_alarm_rows(&seeded.db_path, "fetch_rate_anomaly");
    assert!(
        alarms >= 1,
        "a fetch sweep over the ceiling must raise at least one durable fetch_rate_anomaly alarm row, got {alarms}"
    );
    // The detector is connection-scoped and fires ONCE per flagged connection, so the
    // under-ceiling connection contributed nothing: exactly one alarm, from the sweep.
    // A flag-everything limiter would have produced one for the quiet connection too.
    assert_eq!(
        alarms, 1,
        "only the sweeping connection may raise an alarm; the under-ceiling one must stay silent"
    );
}

/// Malicious-local-client, on the wire: a malformed route request (not a valid
/// method envelope) is answered with a typed wire error, never crashing the daemon
/// (a later valid request still succeeds on a fresh connection).
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn real_daemon_malformed_request_is_typed_error_not_crash() {
    let seeded = seeded_or_skip!();
    let mut consumer = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;

    let route_channel = route_open(&mut consumer, 1).await;

    // An unknown method is a typed wire error, not a panic/disconnect.
    let frame = common::raw_route_frame(
        &mut consumer,
        route_channel,
        2,
        serde_json::json!({ "method": "credential.delete_everything", "params": {} }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        subc_protocol::FrameType::Error,
        "unknown method => typed wire error"
    );

    // The daemon is still alive: a valid status request still succeeds.
    let response = raw_route_request(
        &mut consumer,
        route_channel,
        3,
        serde_json::json!({ "method": "credential.status", "params": {} }),
    )
    .await;
    assert_eq!(
        response["result"]["ready"], true,
        "daemon still serving after malformed input"
    );
}

/// Operator dogfood on a DISPOSABLE FIXTURE — the exact real operator flow, but on a
/// fake auth.json (no real credential, throwaway operator-path key, never the
/// The DAEMON's boot gate resolves a dangling refresh intent and records WHY.
///
/// Every other proof of this path reconciles IN-TEST: the kill-9 conformance test
/// spawns a real helper and SIGKILLs it, then constructs its own `RefreshEngine` and
/// calls `reconcile`. That proves the engine, not the daemon — a boot gate that never
/// ran reconciliation would pass it. This is the arm that drives the real binary.
///
/// Offline by construction, which is what keeps it cheap: reconciliation never calls
/// the rotating refresh endpoint, and the optional `non_mutating_check` is a trait
/// default returning `None` that no shipped adapter overrides. So a dangling intent
/// resolves to `needs_reauth` with reason `no_validity_check` and no provider is
/// contacted.
///
/// ACCEPTANCE: delete the `record_reconciliation_reasons` call from `build_surface`
/// and this test must fail. If it still passes, it is proving the function rather
/// than the daemon, which is the exact defect it exists to close.
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn real_daemon_boot_gate_records_why_a_dangling_intent_forced_reauth() {
    const FAKE_ACCESS: &str = "boot-gate-access-NOT-REAL";
    const FAKE_REFRESH: &str = "boot-gate-refresh-NOT-REAL";
    let fixture = serde_json::json!({
        "refresh": FAKE_REFRESH,
        "access": FAKE_ACCESS,
        "expires": 1_999_999_999_000i64,
    });

    let seeded = match start_vault_with_seed(|ctx| {
        let json_path = std::path::Path::new(&ctx.key_path)
            .parent()
            .unwrap()
            .join("boot-gate-auth.json");
        std::fs::write(&json_path, serde_json::to_vec(&fixture).unwrap()).unwrap();
        run_cli(&[
            "import",
            "--source",
            "opencode",
            "--id",
            "opencode:anthropic",
            "--json",
            &json_path.to_string_lossy(),
            "--data-dir",
            &ctx.data_dir,
            "--key-path",
            &ctx.key_path,
        ]);

        // Leave a DANGLING INTENT: exactly what a crash between the refresh's two
        // transactions leaves behind (intent written, commit never reached). No CLI
        // verb writes one, so the seed opens the store directly — this closure runs
        // BEFORE the supervisor spawns, so the single-writer lease is free.
        //
        // The hash must MATCH the stored refresh token: a mismatch takes the
        // corruption-guard branch and yields `hash_mismatch` instead of the
        // ordinary interrupted-rotation reason this test is about.
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: std::path::Path::new(&ctx.data_dir)
                    .join("store.db")
                    .to_string_lossy()
                    .into_owned(),
            },
        };
        let sqlite = open_sqlite(&descriptor).expect("open store for seeding");
        let key = credentials_core::resolver::resolve(
            &ResolverConfig {
                data_dir: PathBuf::from(&ctx.data_dir),
                source: KeySource::OperatorPath {
                    path: PathBuf::from(&ctx.key_path),
                },
            },
            None,
        )
        .expect("resolve the operator key");
        let store = EncryptedStore::open(sqlite, key).expect("open encrypted store");
        store
            .open_intent(
                "opencode:anthropic",
                1,
                &credentials_core::store::refresh_token_hash(FAKE_REFRESH),
            )
            .expect("seed a dangling intent");

        (
            "opencode:anthropic".to_string(),
            FAKE_ACCESS.as_bytes().to_vec(),
        )
    })
    .await
    {
        Some(v) => v,
        None => {
            eprintln!("{}", skip_notice("boot-gate arm"));
            return;
        }
    };

    // POLL FOR THE ROW RATHER THAN BARRIER ON CATALOG-LIVE.
    //
    // Catalog-live looks like the right barrier and is NOT: the module sends HELLO
    // (main.rs:225) BEFORE `build_surface` runs the boot gate (main.rs:230), so it can
    // answer the catalog while reconciliation is still in flight. A single read after
    // `wait_for_catalog` passed alone and failed under the parallel suite -- timing
    // luck, reported as "the boot gate recorded no reason", which reads as a missing
    // feature rather than a race.
    //
    // The supervisor's connection file is weaker still: it appears before the module
    // has started. So the honest barrier is the ROW ITSELF, bounded by the same setup
    // timeout the rest of the rig uses.
    let deadline = tokio::time::Instant::now() + SETUP_TIMEOUT;
    let boot = loop {
        let events = credentials_core::store::read_auth_events_read_only(&seeded.db_path, 10)
            .expect("read auth events from the running vault");
        if let Some(e) = events.iter().find(|e| e.kind == "reconcile_needs_reauth") {
            break e.clone();
        }
        if tokio::time::Instant::now() >= deadline {
            // SAY WHICH FAILURE THIS IS. A bare "no reason recorded" reads as an
            // ABSENCE and points at the recording path -- but a barrier that fired too
            // early produces the identical text, so the next reader hunts a bug that
            // may not exist.
            //
            // The intent row discriminates: still present means the daemon never
            // reconciled (did not start, or slower than the timeout); cleared means it
            // DID reconcile and recorded nothing, which is the defect under test.
            let intent_remains = intent_count(&seeded.db_path, "opencode:anthropic") > 0;
            panic!(
                "no boot-gate reason within {SETUP_TIMEOUT:?}. Dangling intent still \
                 present: {intent_remains}. If TRUE the daemon never reconciled \
                 (start-up or timing, NOT the recording path); if FALSE it reconciled \
                 and recorded nothing, which is the defect under test. rows: {events:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(boot.credential_id, "opencode:anthropic");
    assert_eq!(
        boot.detail.as_deref(),
        Some("no_validity_check"),
        "the reason must name the CAUSE -- the audit chain's entry for this is a \
         generic invalidate that cannot distinguish it from any other"
    );

    // The credential itself really was invalidated, so the recorded reason describes
    // something that happened rather than sitting beside a healthy row. Read the state
    // directly rather than through `ck auth list`, which takes the single-writer lease
    // the running daemon holds and would refuse -- correctly.
    let conn = rusqlite::Connection::open_with_flags(
        format!("file:{}?mode=ro", seeded.db_path.display()),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .expect("open the live vault read-only");
    let state: String = conn
        .query_row(
            "SELECT state FROM credentials WHERE credential_id = ?1",
            rusqlite::params!["opencode:anthropic"],
            |r| r.get(0),
        )
        .expect("read the reconciled credential");
    assert_eq!(
        state, "needs_reauth",
        "the boot gate must have invalidated the credential it recorded a reason for"
    );

    // And the intent is GONE: reconciliation resolves the dangling intent rather than
    // leaving it for the next boot to find again.
    assert_eq!(
        intent_count(&seeded.db_path, "opencode:anthropic"),
        0,
        "the dangling intent must be cleared, not carried"
    );
}

/// Count a credential's dangling refresh intents, lease-free against a RUNNING vault.
///
/// Used as an assertion and — more importantly — inside the poll's timeout message,
/// where it separates "the daemon never reconciled" from "it reconciled and recorded
/// nothing". Those two produce identical symptoms and call for opposite
/// investigations.
fn intent_count(db_path: &Path, credential_id: &str) -> i64 {
    let conn = rusqlite::Connection::open_with_flags(
        format!("file:{}?mode=ro", db_path.display()),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .expect("open the live vault read-only");
    conn.query_row(
        "SELECT COUNT(*) FROM refresh_intent WHERE credential_id = ?1",
        rusqlite::params![credential_id],
        |r| r.get(0),
    )
    .expect("count intents")
}

/// keychain). Proves the import path end-to-end: `ck-auth import --source
/// opencode` of an auth.json-shaped fixture, mint a handle, then drive
/// `credential.get` through the REAL supervised daemon and assert the IMPORTED
/// access token round-trips, plus `verify-audit` reports the chain intact. It
/// rehearses the operator flow in docs/operator-runbook.md on a fixture, so the same
/// flow on a real auth.json is known-good before it is ever run.
#[tokio::test]
#[ignore = "builds subc-core in ../subconscious and binds loopback ports"]
async fn fixture_dogfood_import_opencode_round_trips_through_real_daemon() {
    // A fake opencode auth.json entry: the shared {refresh, access, expires} shape
    // the importer parses. Plainly fake values — no real secret.
    const FAKE_ACCESS: &str = "fixture-access-token-NOT-REAL";
    let fixture = serde_json::json!({
        "refresh": "fixture-refresh-token-NOT-REAL",
        "access": FAKE_ACCESS,
        "expires": 1_999_999_999_000i64,
    });

    let mut seeded = match start_vault_with_seed(|ctx| {
        // Write the fixture auth.json into a temp path (alongside the operator key
        // dir's parent — any path works; it is read once by the CLI).
        let json_path = std::path::Path::new(&ctx.key_path)
            .parent()
            .unwrap()
            .join("opencode-auth.json");
        std::fs::write(&json_path, serde_json::to_vec(&fixture).unwrap()).unwrap();
        // The real operator command: import the opencode credential.
        run_cli(&[
            "import",
            "--source",
            "opencode",
            "--id",
            "opencode:anthropic",
            "--json",
            &json_path.to_string_lossy(),
            "--data-dir",
            &ctx.data_dir,
            "--key-path",
            &ctx.key_path,
        ]);
        // credential.get returns the OAuth credential's access token as the payload
        // (VaultRecord::new_oauth stores the access token bytes as the payload).
        (
            "opencode:anthropic".to_string(),
            FAKE_ACCESS.as_bytes().to_vec(),
        )
    })
    .await
    {
        Some(v) => v,
        None => {
            eprintln!("{}", skip_notice("fixture dogfood"));
            return;
        }
    };

    let mut consumer = connect_consumer(&seeded.daemon.connection_file).await;
    wait_for_catalog(&mut consumer, MODULE_ID, SETUP_TIMEOUT).await;
    let route_channel = route_open(&mut consumer, 1).await;

    // The consumer reads the imported credential by its minted handle, over the
    // route channel, through the real supervised daemon.
    let response = credential_get(&mut consumer, route_channel, 2, &seeded.handle).await;
    let payload = response["result"]["payload"]
        .as_array()
        .expect("credential.get returns a payload");
    let bytes: Vec<u8> = payload.iter().map(|v| v.as_u64().unwrap() as u8).collect();
    assert_eq!(
        bytes, seeded.payload,
        "the imported opencode access token round-trips through the real daemon"
    );

    // Stop the daemon, then prove the audit chain is intact via the CLI's
    // verify-audit (the operator's final check; see docs/operator-runbook.md).
    seeded.stop_daemon().await;
    let data_dir = seeded
        .db_path
        .parent()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let key_path = seeded
        .daemon
        .rig
        .join("secrets/master.key")
        .to_string_lossy()
        .to_string();
    let verify = dev_command(ckdev_binary(cli_binary()))
        .args([
            "verify-audit",
            "--data-dir",
            &data_dir,
            "--key-path",
            &key_path,
        ])
        .output()
        .expect("run verify-audit");
    assert!(
        verify.status.success(),
        "verify-audit must report the chain intact: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    assert!(String::from_utf8_lossy(&verify.stdout).contains("intact"));
}
