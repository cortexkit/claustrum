//! Keep `ck-auth` test runs away from the developer's real vault.
//!
//! Without `--data-dir`, `ck-auth` finds the vault from the XDG directories, HOME or
//! Windows app-data folders, and finds a running daemon from TMPDIR. A test that left out `--data-dir` therefore
//! opened the developer's live vault and read its master key from the keychain; it was
//! caught because the vault's `key-source` record appeared before any build that writes
//! it had been deployed. Every command these suites build goes through [`isolate`], so
//! a missing flag now lands in an empty scratch home instead.
//!
//! The scratch home lives in cargo's per-target temp directory, so `cargo clean`
//! removes it and nothing is left in the system temp directory. A test that needs a
//! different location (for example, discovery tests) sets the variables again after
//! calling [`isolate`]; the later value wins.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The scratch home every isolated command uses. It never holds a vault unless a test
/// puts one there itself.
pub fn scratch_home() -> PathBuf {
    let home = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ck-auth-isolated-home");
    std::fs::create_dir_all(home.join("tmp")).expect("create the isolated test home");
    home
}

/// A session-bus address that nothing listens on. Removing `DBUS_SESSION_BUS_ADDRESS`
/// is not enough: with it unset, zbus falls back to `$XDG_RUNTIME_DIR/bus`, and with
/// that unset too, to `/run/user/<effective user id>/bus`. On a Linux desktop that is the user's
/// real session bus, so a bootstrap without `--key-path` would store a master key in
/// their keyring. Pointing the variable at a missing socket makes the Secret Service
/// unreachable for every isolated command.
pub fn unreachable_session_bus() -> String {
    session_bus_in(&scratch_home())
}

fn session_bus_in(home: &Path) -> String {
    format!("unix:path={}", home.join("no-session-bus").display())
}

/// Names the program that a test build of `ck-auth` runs for `systemd-creds`.
pub const SYSTEMD_CREDS: &str = "CK_TEST_SYSTEMD_CREDS";

/// Point every location `ck-auth` discovers on its own at the scratch home, and drop
/// the variables that would select a real master key, a real daemon connection or the
/// user's keyring.
pub fn isolate(command: &mut Command) -> &mut Command {
    isolate_in(command, &scratch_home())
}

/// Use a test-private home when asserting that a command didn't create anything.
pub fn isolate_in<'a>(command: &'a mut Command, home: &Path) -> &'a mut Command {
    let tmp = home.join("tmp");
    std::fs::create_dir_all(&tmp).expect("create the isolated test home");
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_DATA_HOME", home.join("share"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("APPDATA", home.join("appdata"))
        .env("LOCALAPPDATA", home.join("localappdata"))
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .env_remove("XDG_RUNTIME_DIR")
        .env("DBUS_SESSION_BUS_ADDRESS", session_bus_in(home))
        .env_remove("DBUS_SESSION_BUS_PID")
        // No systemd either, so that a test finds the same ways of keeping a key on every
        // Linux. A test that needs this one puts a stand-in at the path afterwards.
        .env(SYSTEMD_CREDS, home.join("no-systemd-creds"))
        .env_remove("CK_MASTER_KEY_PATH")
        .env_remove("SUBC_CONNECTION_FILE")
        .env_remove("CK_AUTH_TEST_LOGIN_WALL_MS")
        .env_remove("CK_AUTH_TEST_LOGIN_REPLIES")
}

/// Assert that `command` would not see the real home. Each suite runs this against its
/// own command builder, so dropping [`isolate`] from a builder fails a named test.
pub fn assert_isolated(command: &Command) {
    let home = command
        .get_envs()
        .find(|(key, _)| *key == "HOME")
        .and_then(|(_, value)| value.map(PathBuf::from))
        .expect("the ck-auth test command must set HOME");
    assert_eq!(home, scratch_home(), "ck-auth test command is not isolated");
    for (name, dir) in [("APPDATA", "appdata"), ("LOCALAPPDATA", "localappdata")] {
        let expected = home.join(dir);
        assert!(
            command
                .get_envs()
                .any(|(key, value)| key == name && value == Some(expected.as_os_str())),
            "ck-auth test command must isolate {name}"
        );
    }
    let bus = command
        .get_envs()
        .find(|(key, _)| *key == "DBUS_SESSION_BUS_ADDRESS")
        .and_then(|(_, value)| value.map(|v| v.to_string_lossy().into_owned()));
    assert_eq!(
        bus.as_deref(),
        Some(unreachable_session_bus().as_str()),
        "ck-auth test command must not reach the user's session bus"
    );
    for removed in ["CK_MASTER_KEY_PATH", "SUBC_CONNECTION_FILE"] {
        assert!(
            command
                .get_envs()
                .any(|(key, value)| key == removed && value.is_none()),
            "ck-auth test command must clear {removed}"
        );
    }
}
