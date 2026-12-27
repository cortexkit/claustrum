//! Unit tests supply a private home for each child process. Integration tests can also
//! use the shared test home under Cargo's temporary directory (`CARGO_TARGET_TMPDIR`).

use std::{path::Path, process::Command};

pub(super) fn session_bus_in(home: &Path) -> String {
    format!("unix:path={}", home.join("no-session-bus").display())
}

/// Names the program that a test build of `ck-auth` runs for `systemd-creds`.
pub const SYSTEMD_CREDS: &str = "CK_TEST_SYSTEMD_CREDS";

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
