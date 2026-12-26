#![forbid(unsafe_code)]

//! The program `ck-claustrum`: the Credential Vault's daemon, which is the library
//! `claustrum-daemon`. The library protects the process before it opens anything, so
//! nothing may stand before the call.

fn main() -> std::process::ExitCode {
    claustrum_daemon::main(env!("CARGO_PKG_VERSION"))
}
