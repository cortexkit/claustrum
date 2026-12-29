//! Read-only transfer status for `ck auth status`.

use super::{reply, status};
use crate::{admin_client, resolver_config, GlobalArgs};
use credentials_core::{
    recovery_transfer::offer_display_ids,
    store::{
        RecoveryTransferProgress, RecoveryTransferProgressCode, RecoveryTransferProgressState,
    },
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub(crate) struct View {
    boot_id: String,
    offers: Vec<reply::Offer>,
    pub conflict: bool,
    #[serde(deserialize_with = "reply::nullable")]
    pub progress: Option<Progress>,
}

pub(crate) fn read(global: &GlobalArgs) -> Option<View> {
    let connection = global.subc_conn.as_ref()?;
    let admin_client::RouteCommit::Committed(value) = admin_client::commit(
        &global.data_dir,
        &resolver_config(global),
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
    pub(crate) fn offer_lines(&self) -> impl Iterator<Item = String> + '_ {
        self.offers
            .iter()
            .filter(|offer| offer.valid())
            .filter_map(|offer| {
                let (from, to) =
                    offer_display_ids(&offer.sender.computer, &offer.receiver.computer)?;
                Some(format!(
                    "Recovery key offer (names used here): {} ({from}) to {} ({to}), key ID {}.",
                    escaped_name(&offer.sender.name),
                    escaped_name(&offer.receiver.name),
                    offer.recovery_key_id,
                ))
            })
    }
}

pub(super) fn escaped_name(name: &str) -> String {
    let mut escaped = String::new();
    for ch in name.chars() {
        if ch.is_control() {
            escaped.extend(ch.escape_debug());
        } else {
            escaped.push(ch);
        }
    }
    escaped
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

    pub(crate) fn line(&self) -> &'static str {
        match self.state {
            State::Requesting => "Recovery key transfer: asking the other computer.",
            State::Waiting => "Recovery key transfer: filed and waiting for approval.",
            State::Approved => "Recovery key transfer: approved; the key is not yet kept.",
            State::Committing => "Recovery key transfer: keeping the key.",
            State::Stored => "Recovery key transfer: an earlier import completed.",
            State::Declined => "Recovery key transfer: declined.",
            State::Expired => "Recovery key transfer: expired.",
            State::Cancelled => "Recovery key transfer: cancelled here.",
            State::Failed => "Recovery key transfer: failed.",
            State::Interrupted => "Recovery key transfer: interrupted by a vault restart.",
            State::Unfinished => "Recovery key transfer: unfinished; check the local recovery key and pending change before trying again.",
        }
    }
}
