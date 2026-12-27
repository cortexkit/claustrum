//! Stdout for nonsecret, read-only reports and help. A reader can stop early
//! without changing the command's result. Prompts, progress, receipts for
//! writes, and secret or one-time output must not use this path.

use std::fmt;
use std::io::{self, Write};

use crate::CliError;

fn stdout(write: impl FnOnce(&mut io::StdoutLock<'_>) -> io::Result<()>) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    match write(&mut out).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(CliError::Io(format!(
            "could not write report to stdout: {error}"
        ))),
    }
}

pub(crate) fn text(args: fmt::Arguments<'_>) -> Result<(), CliError> {
    stdout(|out| out.write_fmt(args))
}

pub(crate) fn line(args: fmt::Arguments<'_>) -> Result<(), CliError> {
    stdout(|out| writeln!(out, "{args}"))
}

macro_rules! reportln {
    () => { $crate::cli_support::report::line(format_args!("")) };
    ($($arg:tt)*) => { $crate::cli_support::report::line(format_args!($($arg)*)) };
}

pub(crate) use reportln;
