//! Finishes moves of a Fonso's GitHub App that nobody drives any more.
//!
//! The module Agents and Projects (`entorhinal`) drives a move: it calls the vault on both
//! computers until the move is done or aborted. A vault restored from a backup made in the
//! middle of a move has that move open again, while Agents and Projects may have finished
//! or forgotten it. Then the App stays frozen on the computer the Fonso left, and on the
//! other one the staged App keeps the vault from creating any new App.
//!
//! So at each start the vault asks Agents and Projects about the moves that were already
//! open in its store. It finishes a move only on a clear answer: the staged App can hold the
//! last copy of the App's private key. And it makes an App live only where the Fonso lives
//! now. That this one move is done or aborted isn't enough: the Fonso can have moved on since
//! the backup, and then its App would be live on two computers. A move that begins after the
//! start is never looked at.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use credentials_core::store::{
    agent_moves::{MoveSide, OpenMove, Settlement},
    EncryptedStore,
};
use serde_json::{json, Value};
use tokio::time::sleep;

use crate::{
    agent_move,
    agent_move_writes::AgentAppWrites,
    agent_residence::Residence,
    federation::{management_surface, OutboundClient, OutboundError, RouteCall, ADMIN_OP_BUDGET},
};

/// The pause before Agents and Projects is asked a second time.
const FIRST_PAUSE: Duration = Duration::from_secs(10);
/// THRESHOLD: the longest pause between two rounds of questions.
const MAX_MOVE_PAUSE: Duration = Duration::from_secs(5 * 60);

/// The steps of a move that Agents and Projects still works on.
const OPEN_STEPS: [&str; 11] = [
    "preparing",
    "exported",
    "sealed",
    "published",
    "releasing",
    "picked_up",
    "imported",
    "staged",
    "claimed",
    "activating",
    "activated",
];

/// Agents and Projects on this computer.
#[async_trait]
pub(super) trait AgentsAndProjects: Send + Sync {
    async fn ask(&self, method: &'static str, params: Value) -> Result<Value, OutboundError>;
}

#[async_trait]
impl AgentsAndProjects for OutboundClient {
    async fn ask(&self, method: &'static str, params: Value) -> Result<Value, OutboundError> {
        self.call(
            "entorhinal-agent-moves",
            RouteCall {
                target: management_surface("entorhinal"),
                prelude: None,
                request: json!({"method": method, "params": params}),
            },
            ADMIN_OP_BUDGET,
        )
        .await
    }
}

enum Answer {
    Reply(Value),
    Refused(String),
    /// Nobody answered, or only for now.
    NotNow,
}

async fn ask(agents: &impl AgentsAndProjects, method: &'static str, params: Value) -> Answer {
    match agents.ask(method, params).await {
        // The daemon sends this for a request it dropped, for example during a restart.
        Ok(reply) if reply == json!({"outcome": "cancelled"}) => Answer::NotNow,
        Ok(reply) => Answer::Reply(reply),
        Err(OutboundError::ModuleRefused {
            code,
            refusal: Some(_),
            ..
        }) if !matches!(
            code.as_str(),
            // Its store isn't open yet, or a read failed.
            "unavailable" | "storage_unavailable" | "storage_error"
        ) =>
        {
            Answer::Refused(code)
        }
        Err(_) => Answer::NotNow,
    }
}

/// What to do with one open move. The text says why, for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Settle(Settlement, &'static str),
    /// It is certain that the vault has nothing to do.
    Leave(&'static str),
    /// Nobody can say what became of the move, and asking again won't help.
    Unclear(&'static str),
    AskAgain(&'static str),
}

const NO_ANSWER: Verdict = Verdict::AskAgain("Agents and Projects did not answer");
const REFUSED: Verdict = Verdict::Unclear("Agents and Projects refused the question");
const UNREADABLE: Verdict = Verdict::Unclear("the answer of Agents and Projects was not readable");

async fn judge(agents: &impl AgentsAndProjects, open: &OpenMove) -> Verdict {
    let cut = json!({"cut_id": open.cut_id});
    match ask(agents, "agent.move_status", cut).await {
        Answer::NotNow => NO_ANSWER,
        Answer::Refused(code) if code == "unknown_move" => archive_or_restore(agents, open).await,
        Answer::Refused(_) => REFUSED,
        Answer::Reply(status) => {
            // An answer about the other half of the move says nothing about this one.
            if status["side"].as_str() != Some(open.side.as_str()) {
                return UNREADABLE;
            }
            match (open.side, status["step"].as_str()) {
                // Dropping the staged copy makes nothing live.
                (MoveSide::Receiver, Some("aborted")) => {
                    Verdict::Settle(Settlement::Abort, "the move was aborted")
                }
                (MoveSide::Source, Some("aborted"))
                | (MoveSide::Receiver, Some("done" | "taken_over")) => {
                    by_residence(agents, open).await
                }
                (MoveSide::Source, Some("released" | "taken_over")) => {
                    Verdict::Leave("the Fonso has left this computer")
                }
                (_, Some(step)) if OPEN_STEPS.contains(&step) => {
                    Verdict::Leave("Agents and Projects is still working on it")
                }
                _ => UNREADABLE,
            }
        }
    }
}

/// The vault keeps an archive or a restore of a Fonso like a move, but `agent.move_status`
/// answers `unknown_move` for them even while they run, and `agent.where` doesn't show them.
/// Without this second question an ordinary restart of the vault would abort a running
/// archive or restore, and a restore would lose its staged private key.
async fn archive_or_restore(agents: &impl AgentsAndProjects, open: &OpenMove) -> Verdict {
    let method = match open.side {
        MoveSide::Source => "agent.archive_status",
        MoveSide::Receiver => "agent.restore_status",
    };
    match ask(agents, method, json!({"cut_id": open.cut_id})).await {
        Answer::NotNow => NO_ANSWER,
        Answer::Refused(code) if code == "unknown_cut" => by_residence(agents, open).await,
        Answer::Refused(_) => REFUSED,
        Answer::Reply(status) => match (open.side, status["state"]["kind"].as_str()) {
            (MoveSide::Source, Some("done")) => Verdict::Leave("the Fonso is archived"),
            (MoveSide::Receiver, Some("done")) => by_residence(agents, open).await,
            (_, Some("failed")) => match by_residence(agents, open).await {
                Verdict::Settle(Settlement::Activate, _) => {
                    Verdict::Unclear("the restore failed, but the Fonso lives here")
                }
                verdict => verdict,
            },
            (_, Some(_)) => Verdict::Leave("Agents and Projects is still working on it"),
            (_, None) => UNREADABLE,
        },
    }
}

/// Decide by where the Fonsos live now. Every way to make an App live goes through here.
async fn by_residence(agents: &impl AgentsAndProjects, open: &OpenMove) -> Verdict {
    let mut all_here = None;
    for agent in &open.agents {
        let place = match ask(agents, "agent.where", json!({"agent_id": agent})).await {
            Answer::NotNow => return NO_ANSWER,
            Answer::Refused(_) => {
                return Verdict::Unclear("Agents and Projects can't say where the Fonso lives")
            }
            Answer::Reply(place) => place,
        };
        let here = match Residence::read(&place) {
            Residence::HeldHere => true,
            Residence::Elsewhere => false,
            Residence::Unconfirmed => {
                return Verdict::AskAgain("where the Fonso lives is not confirmed yet")
            }
            Residence::Unknown => return Verdict::Unclear("where the Fonso lives is unknown"),
            Residence::Moving => return Verdict::Unclear("the Fonso is in another move"),
            // A computer that doesn't share its Fonsos has no moves. An open move there is a
            // contradiction, so it stays open.
            Residence::Unshared | Residence::NoHolder => {
                return Verdict::Unclear("no computer holds the Fonso")
            }
        };
        if *all_here.get_or_insert(here) != here {
            return Verdict::Unclear("the Fonsos of this move live on different computers");
        }
    }
    match (open.side, all_here) {
        (MoveSide::Source, Some(true)) => {
            Verdict::Settle(Settlement::Abort, "the Fonso still lives here")
        }
        (MoveSide::Source, Some(false)) => Verdict::Leave("the Fonso no longer lives here"),
        (MoveSide::Receiver, Some(true)) => {
            Verdict::Settle(Settlement::Activate, "the Fonso lives here")
        }
        (MoveSide::Receiver, Some(false)) => {
            Verdict::Settle(Settlement::Abort, "the Fonso does not live here")
        }
        (_, None) => UNREADABLE,
    }
}

/// The moves that are open in the store now. Call it before the first request is served.
pub(super) async fn open_moves(
    store: &Arc<EncryptedStore>,
) -> Result<Vec<OpenMove>, crate::ModuleError> {
    let store = Arc::clone(store);
    match tokio::task::spawn_blocking(move || store.open_agent_moves()).await {
        Ok(Ok(open)) => Ok(open),
        Ok(Err(error)) if error.is_damaged() => Err(crate::ModuleError::DamagedStore),
        _ => {
            tracing::warn!(target: "claustrum", "could not read the open moves of GitHub Apps; trying again at the next start");
            Ok(Vec::new())
        }
    }
}

struct Waiting {
    open: OpenMove,
    /// The reason in the last log line, so that a long wait writes one line, not one a round.
    logged: Option<&'static str>,
}

/// Ask about each of these moves until none is left to ask about.
pub(super) async fn run(
    open: Vec<OpenMove>,
    store: Arc<EncryptedStore>,
    writes: AgentAppWrites,
    agents: impl AgentsAndProjects,
) {
    let mut waiting: Vec<_> = open
        .into_iter()
        .map(|open| Waiting { open, logged: None })
        .collect();
    let mut pause = FIRST_PAUSE;
    loop {
        let mut again = Vec::new();
        for mut item in waiting {
            let verdict = match judge(&agents, &item.open).await {
                Verdict::Settle(settlement, why) => {
                    settle(&item.open, settlement, why, &store, &writes).await
                }
                verdict => verdict,
            };
            match verdict {
                // The outcome is logged and nothing is left to do.
                Verdict::Settle(..) => {}
                Verdict::Leave(why) => log_done(&item.open, "left alone", why),
                Verdict::Unclear(why) => log_open(&item.open, false, why),
                Verdict::AskAgain(why) => {
                    if item.logged != Some(why) {
                        log_open(&item.open, true, why);
                        item.logged = Some(why);
                    }
                    again.push(item);
                }
            }
        }
        if again.is_empty() {
            return;
        }
        waiting = again;
        sleep(pause).await;
        pause = longer(pause);
    }
}

fn longer(pause: Duration) -> Duration {
    (pause * 2).min(MAX_MOVE_PAUSE)
}

async fn settle(
    open: &OpenMove,
    settlement: Settlement,
    why: &'static str,
    store: &Arc<EncryptedStore>,
    writes: &AgentAppWrites,
) -> Verdict {
    let settled = agent_move::settle(open, settlement, store, writes).await;
    writes.announce_move();
    match settled {
        Ok(true) => {
            let done = match settlement {
                Settlement::Activate => "activated",
                Settlement::Abort => "aborted",
            };
            log_done(open, done, why);
            Verdict::Settle(settlement, why)
        }
        Ok(false) => Verdict::Leave("Agents and Projects finished it in the meantime"),
        Err(error) if error.code.retryable() => {
            Verdict::AskAgain("the vault can't finish the move right now")
        }
        Err(_) => Verdict::Unclear("the vault can't finish the move safely"),
    }
}

fn log_done(open: &OpenMove, outcome: &str, why: &str) {
    tracing::info!(
        target: "claustrum",
        cut_id = %open.cut_id,
        side = open.side.as_str(),
        outcome,
        why,
        "looked at a GitHub App's move that was open at the start"
    );
}

fn log_open(open: &OpenMove, asks_again: bool, why: &str) {
    tracing::warn!(
        target: "claustrum",
        cut_id = %open.cut_id,
        side = open.side.as_str(),
        asks_again,
        why,
        "a GitHub App's move that was open at the start stays open"
    );
}

#[cfg(test)]
#[path = "agent_move_settle_tests.rs"]
mod tests;
