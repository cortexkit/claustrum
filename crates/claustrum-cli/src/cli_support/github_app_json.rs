//! `ck auth github-app create --json`: one JSON object per line on stdout, for the program
//! that started the command. The last line is `done` or `refused`.
//!
//! Nothing here opens, copies or reads anything: that program opens the two links. Every
//! word on a line is chosen here from typed steps and codes, so no text from the vault,
//! GitHub or the relay can reach the reader.

use std::{io::Write, process::ExitCode, time::Duration};

use credentials_core::admin_ops::AdminOpBody;
use serde::Serialize;

use super::{create, CreateArgs, Notices, Progress, Refused};
use crate::{admin_client::RouteCommit, browser_login::PastedLines, CliError};

/// For a failure that has no code of its own in [`REFUSALS`].
pub(super) const UNNAMED_FAILURE: &str = "github_app_failed";

/// Every code that `refused` can have, with the first sentence of its message. A sentence
/// names no command, no link and no text from elsewhere.
const REFUSALS: &[(&str, &str)] = &[
    (
        "agent_held_elsewhere",
        "This Fonso lives on another computer.",
    ),
    ("agent_invalid", "The Fonso's ID isn't valid."),
    (
        "agent_residence_unknown",
        "It isn't known yet where this Fonso lives.",
    ),
    ("approval_declined", "The check that it's you was declined."),
    (
        "approval_stale",
        "The check that it's you no longer counts.",
    ),
    (
        "approval_unavailable",
        "The check that it's you couldn't be made.",
    ),
    (
        "audit_write_failed",
        "The vault couldn't record the change.",
    ),
    (
        "bot_user_unavailable",
        "GitHub didn't confirm the bot's account.",
    ),
    (
        "caller_forbidden",
        "Agents and Projects refused the vault's request.",
    ),
    (
        "create_not_finished",
        "GitHub didn't send back a usable answer.",
    ),
    (
        "fleet_unnamed",
        "This computer has no shared list of Fonsos and projects yet.",
    ),
    (
        "github_app_agent_exists",
        "The vault already has the key of a bot for this Fonso.",
    ),
    (
        "github_app_code_invalid",
        "GitHub didn't accept the code for the new bot.",
    ),
    (
        "github_app_conversion_unknown",
        "The answer about the new bot was lost or unclear.",
    ),
    (UNNAMED_FAILURE, "The bot couldn't be finished."),
    (
        "github_app_inactive",
        "The bot is switched off in the vault.",
    ),
    (
        "github_app_no_relay",
        "This bot has no place for its notices.",
    ),
    (
        "github_app_rotation_pending",
        "The bot's webhook secret is still being changed.",
    ),
    (
        "github_app_install_mismatch",
        "GitHub reported a different bot.",
    ),
    ("github_app_unsaved", "The vault couldn't save the bot."),
    (
        "github_identity_conflict",
        "This Fonso already has another GitHub identity.",
    ),
    ("gone", "There is no active Fonso with this ID."),
    (
        "identity_replace_unsupported",
        "Agents and Projects on this computer can't replace a bot yet.",
    ),
    (
        "identity_unavailable",
        "Agents and Projects couldn't look up or update this Fonso.",
    ),
    (
        "install_not_finished",
        "GitHub didn't confirm the installation in time.",
    ),
    ("invalid_params", "The request isn't valid."),
    ("invalid_state", "The Fonso is moving to another computer."),
    (
        "machine_id_missing",
        "This computer has no ID from CortexKit yet.",
    ),
    (
        "multiple_installations",
        "The bot is installed more than once at GitHub.",
    ),
    ("not_found", "The vault no longer has this bot."),
    (
        "policy_unavailable",
        "The vault couldn't read its rules for bots.",
    ),
    (
        "relay_app_mismatch",
        "The place for this bot's notices belongs to another bot.",
    ),
    (
        "relay_registration_failed",
        "GitHub's notices don't reach this bot.",
    ),
    (
        "relay_reply_invalid",
        "The service for GitHub's notices gave no usable answer.",
    ),
    (
        "relay_request_refused",
        "The service for GitHub's notices refused the request.",
    ),
    (
        "relay_slot_expired",
        "The place for this bot's notices ran out.",
    ),
    (
        "relay_slot_limit",
        "This account has no room for the notices of another bot.",
    ),
    (
        "relay_unavailable",
        "A service that the vault needs didn't answer.",
    ),
    (
        "relay_unavailable_for_account",
        "This account can't use the service for GitHub's notices.",
    ),
    (
        "vault_unavailable",
        "The vault didn't answer or can't work right now.",
    ),
];

pub(super) fn known_code(code: &str) -> &'static str {
    REFUSALS
        .iter()
        .find(|(known, _)| *known == code)
        .map_or(UNNAMED_FAILURE, |(known, _)| known)
}

fn sentence(code: &str) -> &'static str {
    REFUSALS
        .iter()
        .find(|(known, _)| *known == code)
        .map_or("The bot couldn't be finished.", |(_, sentence)| sentence)
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Line<'a> {
    Open {
        step: &'static str,
        url: &'a str,
        /// Only the create link is private: whoever opens it sees the filled-in form.
        #[serde(skip_serializing_if = "Option::is_none")]
        sensitive: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        replaces: Option<Replaced>,
    },
    Created {
        slug: &'a str,
        name: &'a str,
    },
    Installed {
        slug: &'a str,
    },
    Done {
        slug: &'a str,
        notices: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        notice_issue: Option<&'static str>,
    },
    #[serde(rename = "done")]
    RetryDone {
        slug: &'a str,
    },
    Refused {
        code: &'static str,
        message: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        slug: Option<&'a str>,
    },
}

/// The earlier bot whose place the new one takes: its slug, or `true` if it has no valid one.
#[derive(Serialize)]
#[serde(untagged)]
enum Replaced {
    Slug(String),
    Unnamed(bool),
}

/// How far this run is known to have come. A refusal says it, because the reader has to tell
/// "nothing happened" from "a bot may exist" and "a bot is saved".
enum Stage {
    BeforeGitHub,
    AtGitHub,
    Saved(String),
    Installed(String),
}

struct JsonLines<W> {
    out: W,
    /// Nobody reads the lines any more.
    closed: bool,
    stage: Stage,
    replaces: Option<Replaced>,
}

impl<W: Write> JsonLines<W> {
    fn new(out: W) -> Self {
        Self {
            out,
            closed: false,
            stage: Stage::BeforeGitHub,
            replaces: None,
        }
    }

    /// The reader waits for each line, so it leaves at once. If it can't, the creation ends:
    /// its error exits 1, and the vault gets no further request.
    fn write(&mut self, line: &Line<'_>) -> Result<(), Refused> {
        let mut bytes = serde_json::to_vec(line).expect("strings and booleans always serialize");
        bytes.push(b'\n');
        let written = self.out.write_all(&bytes).and_then(|()| self.out.flush());
        written.map_err(|_| {
            self.closed = true;
            Refused::new(UNNAMED_FAILURE, CliError::Reported(ExitCode::FAILURE))
        })
    }

    fn show(&mut self, progress: Progress<'_>) -> Result<(), Refused> {
        match progress {
            Progress::Replaces(old) => {
                self.replaces =
                    Some(old.map_or(Replaced::Unnamed(true), |slug| Replaced::Slug(slug.into())));
                Ok(())
            }
            // `done` reports both, once it is known that the bot works.
            Progress::WithoutRelay | Progress::RelayNotRegistered(_) => Ok(()),
            Progress::IdentityRecorded => Ok(()),
            Progress::OpenCreate(url) => {
                if !is_start_page(url) {
                    return Err(Refused::new(
                        UNNAMED_FAILURE,
                        CliError::Reported(ExitCode::FAILURE),
                    ));
                }
                self.stage = Stage::AtGitHub;
                let replaces = self.replaces.take();
                self.write(&Line::Open {
                    step: "create",
                    url,
                    sensitive: Some(true),
                    replaces,
                })
            }
            Progress::AlreadySaved(slug) => {
                self.stage = Stage::Saved(slug.into());
                Ok(())
            }
            Progress::Created { slug, name, .. } => {
                self.stage = Stage::Saved(slug.into());
                self.write(&Line::Created { slug, name })
            }
            Progress::OpenInstall(url) => self.write(&Line::Open {
                step: "install",
                url,
                sensitive: None,
                replaces: None,
            }),
            Progress::Installed(slug) => {
                self.stage = Stage::Installed(slug.into());
                self.write(&Line::Installed { slug })
            }
            Progress::Done { slug, notices } => {
                let (notices, notice_issue) = match notices {
                    Notices::NoDestination => (None, Some("no_relay")),
                    Notices::Connection(connected) => (connected, None),
                    Notices::Unknown => (None, None),
                };
                self.write(&Line::Done {
                    slug,
                    notices,
                    notice_issue,
                })
            }
        }
    }

    /// Write the last line of a run that didn't finish. The returned error prints nothing
    /// more and keeps the exit code.
    fn refuse(&mut self, refused: Refused) -> CliError {
        let Refused {
            code,
            unsaved,
            error,
        } = refused;
        let exit = error.exit_code();
        if self.closed {
            return CliError::Reported(exit);
        }
        let (place, saved) = match &self.stage {
            // The requested App was missing at the start or removed during installation.
            _ if code == "not_found" => ("Check GitHub before you start again.", None),
            Stage::BeforeGitHub => ("GitHub wasn't opened.", None),
            Stage::AtGitHub => (
                "The bot may exist at GitHub all the same. Check there before you start again.",
                None,
            ),
            Stage::Saved(slug) => ("The bot is saved here.", Some(slug.clone())),
            Stage::Installed(slug) => (
                "The bot is saved here and installed at GitHub.",
                Some(slug.clone()),
            ),
        };
        let slug = saved.or(unsaved);
        let message = format!("{} {place}", sentence(code));
        let line = Line::Refused {
            code,
            message: &message,
            slug: slug.as_deref(),
        };
        match self.write(&line) {
            Ok(()) => CliError::Reported(exit),
            Err(unread) => unread.into(),
        }
    }
}

/// The page of this run's own listener, and nothing else.
fn is_start_page(url: &str) -> bool {
    url.strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix("/start"))
        .is_some_and(|port| {
            port.parse::<u16>()
                .is_ok_and(|n| n > 0 && n.to_string() == port)
        })
}

/// Report a failure that came before any step.
pub(super) fn refuse(out: impl Write, refused: Refused) -> CliError {
    JsonLines::new(out).refuse(refused)
}

pub(super) fn refuse_retry(out: impl Write, refused: Refused) -> CliError {
    let mut lines = JsonLines::new(out);
    let exit = refused.error.exit_code();
    let line = Line::Refused {
        code: refused.code,
        message: sentence(refused.code),
        slug: None,
    };
    match lines.write(&line) {
        Ok(()) => CliError::Reported(exit),
        Err(unread) => unread.into(),
    }
}

pub(super) fn retry_done(out: impl Write, slug: &str) -> Result<(), CliError> {
    JsonLines::new(out)
        .write(&Line::RetryDone { slug })
        .map_err(Into::into)
}

pub(super) fn run_create(
    args: &CreateArgs,
    commit: impl FnMut(AdminOpBody) -> RouteCommit,
    display_name: impl FnOnce(&str) -> Result<String, Refused>,
    poll: impl FnMut(AdminOpBody, Duration) -> Option<RouteCommit>,
    notices: impl FnOnce() -> Option<bool>,
    out: impl Write,
) -> Result<(), CliError> {
    let mut lines = JsonLines::new(out);
    create(
        args,
        commit,
        display_name,
        poll,
        // Launchers may start the command without input, so its end means nothing.
        PastedLines::none,
        notices,
        |progress| lines.show(progress),
    )
    .map_err(|refused| lines.refuse(refused))
}

#[cfg(test)]
#[path = "github_app_json_tests.rs"]
mod tests;
