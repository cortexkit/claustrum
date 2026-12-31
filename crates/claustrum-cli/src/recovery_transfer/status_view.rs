//! Read-only transfer status for `ck auth status`.

use super::{reply, status, words};
use crate::{admin_client, resolver_config, GlobalArgs};
use credentials_core::{
    recovery_transfer::offer_display_ids,
    store::{
        RecoveryTransferProgress, RecoveryTransferProgressCode, RecoveryTransferProgressState,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Deserialize)]
pub(crate) struct View {
    boot_id: String,
    offers: Vec<reply::Offer>,
    pub conflict: bool,
    #[serde(deserialize_with = "reply::nullable")]
    pub progress: Option<Progress>,
    // Human hints use the live request if it is valid. Status JSON does not depend on it.
    #[serde(default)]
    transfer: Value,
}

pub(crate) fn read(global: &GlobalArgs) -> Option<View> {
    let connection = global.subc_conn.as_ref()?;
    let admin_client::RouteCommit::Committed(value) = admin_client::commit(
        &global.data_dir,
        &resolver_config(global),
        &global.custody,
        connection,
        &status(None, None),
        None,
    ) else {
        return None;
    };
    let view: View = serde_json::from_value(value).ok()?;
    reply::valid_id(&view.boot_id).then_some(view)
}

impl View {
    /// The offers that would give this computer a key it doesn't use yet, not `kept`.
    pub(crate) fn offer_lines<'a>(
        &'a self,
        kept: Option<&'a str>,
    ) -> impl Iterator<Item = String> + 'a {
        self.offers
            .iter()
            .filter(move |offer| offer.valid() && kept != Some(offer.recovery_key_id.as_str()))
            .filter_map(|offer| {
                let (from, to) =
                    offer_display_ids(&offer.sender.computer, &offer.receiver.computer)?;
                Some(format!(
                    "Recovery key available (names used here): {} to {}, key ID {}.",
                    words::display_computer(&offer.sender.name, from),
                    words::display_computer(&offer.receiver.name, to),
                    offer.recovery_key_id,
                ))
            })
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Progress {
    request_id: String,
    state: State,
    expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<Code>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Requesting,
    Waiting,
    Approved,
    Committing,
    Stored,
    Declined,
    Expired,
    Cancelled,
    Failed,
    Interrupted,
    Unfinished,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Code {
    Recorded(RecoveryTransferProgressCode),
    Interrupted(InterruptedCode),
}

#[derive(Deserialize, Serialize)]
enum InterruptedCode {
    #[serde(rename = "recovery_transfer_interrupted")]
    RecoveryTransferInterrupted,
}

impl Progress {
    pub(crate) fn recorded_final(db: &rusqlite::Connection) -> Option<Self> {
        let progress = RecoveryTransferProgress::read(db).ok().flatten()?;
        let state = match progress.state {
            // A read without the vault cannot distinguish a live attempt from one left by a
            // previous process. Report only recorded outcomes, without interpreting the boot ID.
            RecoveryTransferProgressState::Requesting
            | RecoveryTransferProgressState::Committing => {
                return None;
            }
            RecoveryTransferProgressState::Stored => State::Stored,
            RecoveryTransferProgressState::Declined => State::Declined,
            RecoveryTransferProgressState::Expired => State::Expired,
            RecoveryTransferProgressState::Cancelled => State::Cancelled,
            RecoveryTransferProgressState::Failed => State::Failed,
            RecoveryTransferProgressState::Unfinished => State::Unfinished,
        };
        Some(Self {
            request_id: progress.request_id,
            state,
            expires_at_ms: progress.expires_at_ms,
            code: progress.code.map(Code::Recorded),
        })
    }

    pub(crate) fn lines(&self, view: Option<&View>) -> impl Iterator<Item = String> {
        let current = view
            .and_then(|view| reply::Attempt::deserialize(&view.transfer).ok())
            .filter(|attempt| attempt.request_id == self.request_id && attempt.valid());
        let computer = current
            .as_ref()
            .and_then(|attempt| words::other_computer(&attempt.sender, &attempt.receiver));
        let reason = |code: &str| {
            let retry = current
                .as_ref()
                .and_then(|attempt| attempt.retry_at_ms)
                .and_then(words::deadline);
            words::refusal(code, computer.as_deref(), retry.as_deref())
        };
        let line = match self.state {
            State::Requesting => "Recovery key transfer: asking the other computer.".into(),
            State::Waiting => "Recovery key transfer: filed and waiting for approval.".into(),
            State::Approved => "Recovery key transfer: approved; the key is not yet kept.".into(),
            State::Committing => "Recovery key transfer: keeping the key.".into(),
            State::Stored => format!(
                "Recovery key transfer: the key was imported from {}.",
                computer.as_deref().unwrap_or("your other computer")
            ),
            State::Declined => reason("recovery_transfer_declined"),
            State::Expired => reason("recovery_transfer_expired"),
            State::Cancelled => reason("recovery_transfer_cancelled"),
            State::Interrupted => reason("recovery_transfer_interrupted"),
            State::Unfinished => reason("recovery_change_unfinished"),
            State::Failed => {
                let code = self
                    .code
                    .as_ref()
                    .and_then(|code| serde_json::to_value(code).ok());
                reason(code.as_ref().and_then(Value::as_str).unwrap_or("unknown"))
            }
        };
        let next = match self.state {
            State::Waiting => current.as_ref().and_then(words::answer_line),
            State::Declined => Some(words::ASK_AGAIN.into()),
            _ => None,
        };
        std::iter::once(line).chain(next)
    }
}
