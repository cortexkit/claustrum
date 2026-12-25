#![forbid(unsafe_code)]

//! The program `ck-claustrum`: the Credential Vault's daemon, which is the library
//! `claustrum-daemon`. Its first act there protects the process, so nothing may come
//! before the call.

fn main() -> std::process::ExitCode {
    claustrum_daemon::main(env!("CARGO_PKG_VERSION"))
}
