#![forbid(unsafe_code)]

//! The program `ck-auth`: the operator command `ck auth`, which is the library
//! `claustrum-cli`. Its first act there protects the process, so nothing may come
//! before the call.

fn main() -> std::process::ExitCode {
    claustrum_cli::main(env!("CARGO_PKG_VERSION"))
}
