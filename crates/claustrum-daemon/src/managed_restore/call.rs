use std::{fmt, path::Path};

use cortexkit_restore::call::{Call, CallError, CallKind, EXIT_WRONG_CALL};
use cortexkit_restore::run::Phase;

/// A locally valid managed call. This does not establish that the service knows the run.
pub(super) struct ManagedCall<'a> {
    phase: Phase,
    folder: &'a Path,
    run: &'a str,
}

impl ManagedCall<'_> {
    pub(super) fn phase(&self) -> Phase {
        self.phase
    }

    pub(super) fn folder(&self) -> &Path {
        self.folder
    }

    pub(super) fn run(&self) -> &str {
        self.run
    }
}

impl fmt::Debug for ManagedCall<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedCall")
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl<'a> TryFrom<&'a Call> for ManagedCall<'a> {
    type Error = WrongCall;

    fn try_from(call: &'a Call) -> Result<Self, Self::Error> {
        let (phase, folder) = match &call.kind {
            CallKind::Check { folder } => (Phase::Check, folder),
            CallKind::TakeOver {
                folder,
                replace: false,
            } => (Phase::Place, folder),
            CallKind::TakeOver { replace: true, .. } | CallKind::Undo { .. } | CallKind::Here => {
                return Err(WrongCall::Unsupported);
            }
        };
        let run = call.run.as_deref().ok_or(WrongCall::MissingRun)?;
        Ok(Self { phase, folder, run })
    }
}

/// A local syntax error, with no restore answer to write to stdout.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum WrongCall {
    MissingRun,
    Unsupported,
}

impl WrongCall {
    pub(super) fn exit_code(&self) -> i32 {
        EXIT_WRONG_CALL
    }

    pub(super) fn stderr_reason(&self) -> &'static str {
        match self {
            Self::MissingRun => "Managed restore requires --run.",
            Self::Unsupported => "Managed restore supports only checking or placing with --run.",
        }
    }
}

impl From<CallError> for WrongCall {
    fn from(_: CallError) -> Self {
        // The shared parser can echo raw arguments, so do not retain its error text.
        Self::Unsupported
    }
}

impl fmt::Display for WrongCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.stderr_reason())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOLDER: &str = "prepared/synthetic-folder";
    const RUN: &str = "synthetic-run-not-looked-up";
    const UNKNOWN_FLAG: &str = "--synthetic-private-argument";
    const UNSUPPORTED_REASON: &str =
        "Managed restore supports only checking or placing with --run.";

    #[test]
    fn managed_check_and_place_preserve_the_supplied_run_and_folder() {
        for (args, phase) in [
            (
                &[FOLDER, "--check", "--run", RUN, "--json"][..],
                Phase::Check,
            ),
            (&[FOLDER, "--run", RUN][..], Phase::Place),
        ] {
            let parsed = Call::parse(args.iter().copied()).unwrap();
            let call = ManagedCall::try_from(&parsed).unwrap();
            assert_eq!(call.phase(), phase);
            assert_eq!(call.folder(), Path::new(FOLDER));
            assert_eq!(call.run(), RUN);
            assert_redacted(&format!("{call:?}"));
        }
    }

    #[test]
    fn a_missing_run_is_a_local_wrong_call() {
        for args in [&[FOLDER, "--check"][..], &[FOLDER][..]] {
            assert_wrong_call(
                args,
                WrongCall::MissingRun,
                "Managed restore requires --run.",
            );
        }
    }

    #[test]
    fn replace_undo_and_here_are_not_managed_calls() {
        for args in [
            &[FOLDER, "--replace"][..],
            &["--undo", FOLDER, "--run", RUN][..],
            &["--here", "--run", RUN][..],
        ] {
            assert_wrong_call(args, WrongCall::Unsupported, UNSUPPORTED_REASON);
        }
    }

    #[test]
    fn parser_failures_do_not_expose_raw_arguments() {
        for args in [
            &[FOLDER, "--run", RUN, UNKNOWN_FLAG][..],
            &[FOLDER, "--run", ""][..],
            &[FOLDER, "--run"][..],
            &[FOLDER, "--replace", "--run", RUN][..],
        ] {
            assert_wrong_call(args, WrongCall::Unsupported, UNSUPPORTED_REASON);
        }
    }

    fn assert_wrong_call(args: &[&str], expected: WrongCall, reason: &str) {
        let error = Call::parse(args.iter().copied())
            .map_err(WrongCall::from)
            .and_then(|parsed| ManagedCall::try_from(&parsed).map(|_| ()))
            .unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.exit_code(), 2);
        assert_eq!(error.stderr_reason(), reason);
        assert_eq!(error.to_string(), reason);
        assert_redacted(error.stderr_reason());
        assert_redacted(&error.to_string());
        assert_redacted(&format!("{error:?}"));
    }

    fn assert_redacted(output: &str) {
        for sentinel in [FOLDER, RUN, UNKNOWN_FLAG] {
            assert!(!output.contains(sentinel));
        }
    }
}
