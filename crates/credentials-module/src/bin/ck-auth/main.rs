#![forbid(unsafe_code)]

//! The program `ck-auth`: the operator command `ck auth`, which is the library
//! `claustrum-cli`. The library protects the process before it reads anything, so nothing
//! may stand before the call.

fn main() -> std::process::ExitCode {
    claustrum_cli::main(env!("CARGO_PKG_VERSION"))
}
