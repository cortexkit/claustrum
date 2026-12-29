//! Stdout for nonsecret, read-only reports and help. A reader can stop early
//! without changing the command's result. Prompts, progress, receipts for
//! writes, and secret or one-time output must not use this path.

use cortexkit_cli_output::{write_all, Report};
use std::cell::RefCell;
use std::fmt;
use std::io::{self, Write};

use crate::CliError;

thread_local! {
    // Keep the closed-pipe state across report lines without holding a stdout lock
    // while the command reads the vault or checks the rest of the report.
    static STDOUT: RefCell<Report<io::Stdout>> = RefCell::new(Report::new(io::stdout()));
}

pub(crate) fn begin_invocation() {
    STDOUT.replace(Report::new(io::stdout()));
}

fn stdout(write: impl FnOnce(&mut Report<io::Stdout>) -> io::Result<()>) -> Result<(), CliError> {
    STDOUT
        .with_borrow_mut(|out| write(out).and_then(|()| out.flush()))
        .map_err(|error| CliError::Io(format!("could not write report to stdout: {error}")))
}

pub(crate) fn text(args: fmt::Arguments<'_>) -> Result<(), CliError> {
    stdout(|out| out.write_fmt(args))
}

pub(crate) fn line(args: fmt::Arguments<'_>) -> Result<(), CliError> {
    stdout(|out| writeln!(out, "{args}"))
}

pub(crate) fn required(bytes: &[u8]) -> Result<(), CliError> {
    write_all(bytes).map_err(|error| CliError::Io(format!("could not write to stdout: {error}")))
}

macro_rules! reportln {
    () => { $crate::cli_support::report::line(format_args!("")) };
    ($($arg:tt)*) => { $crate::cli_support::report::line(format_args!($($arg)*)) };
}

pub(crate) use reportln;

macro_rules! requiredln {
    ($($arg:tt)*) => { $crate::cli_support::report::required(format!("{}\n", format_args!($($arg)*)).as_bytes()) };
}

pub(crate) use requiredln;
