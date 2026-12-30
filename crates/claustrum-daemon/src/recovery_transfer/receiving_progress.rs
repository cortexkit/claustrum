//! Nonsecret status only: nothing here can resume an attempt or acknowledge an import.

use credentials_core::{
    recovery_transfer::RefusalCode,
    store::{
        EncryptedStore, RecoveryTransferProgress, RecoveryTransferProgressCode as Code,
        RecoveryTransferProgressState as Saved,
    },
};
use serde_json::{json, Value};

use super::{Failure, Phase, Report};

pub(super) fn start(store: &EncryptedStore, boot_id: &str, report: &Report) -> Result<(), Failure> {
    store
        .start_recovery_transfer_progress(&RecoveryTransferProgress {
            request_id: report.request_id.clone(),
            boot_id: boot_id.to_owned(),
            recovery_key_id: report.recovery_key_id.clone(),
            state: Saved::Requesting,
            expires_at_ms: report.expires_at_ms,
            code: None,
        })
        .map_err(|_| Failure::Store)
}

pub(super) fn committing(store: &EncryptedStore, report: &Report) -> Result<(), Failure> {
    match store.update_recovery_transfer_progress(
        &report.request_id,
        Saved::Committing,
        report.expires_at_ms,
        None,
    ) {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(Failure::Store),
    }
}

pub(super) fn save_final(store: &EncryptedStore, report: &Report) -> Result<bool, Failure> {
    let (state, code) = final_phase(report).ok_or(Failure::Store)?;
    store
        .update_recovery_transfer_progress(&report.request_id, state, report.expires_at_ms, code)
        .map_err(|_| Failure::Store)
}

fn final_phase(report: &Report) -> Option<(Saved, Option<Code>)> {
    if report.cancel_unconfirmed {
        return Some((Saved::Cancelled, None));
    }
    Some(match report.phase {
        Phase::Imported => (Saved::Stored, None),
        Phase::Declined => (Saved::Declined, Some(Code::RecoveryTransferDeclined)),
        Phase::Expired => (Saved::Expired, Some(Code::RecoveryTransferExpired)),
        Phase::Cancelled => (Saved::Cancelled, None),
        Phase::Failed => (Saved::Failed, Some(failed_code(report.failure.as_ref()))),
        Phase::Unfinished => (Saved::Unfinished, Some(Code::RecoveryChangeUnfinished)),
        _ => return None,
    })
}

pub(in crate::recovery_transfer) fn failed_code(failure: Option<&Failure>) -> Code {
    match failure {
        Some(Failure::Peer(refused)) => Code::Peer(refused.code),
        Some(Failure::SenderUnavailable) => Code::TransferSenderUnavailable,
        Some(Failure::SenderChanged) => Code::TransferSenderChanged,
        Some(Failure::InvalidReply) => Code::TransferReplyInvalid,
        Some(Failure::UpdateNeeded) => Code::VaultUpdateNeeded,
        Some(Failure::ComputerRemoved) => Code::TransferComputerRemoved,
        Some(Failure::KeyChanged) => Code::RecoveryKeyChanged,
        _ => Code::Peer(RefusalCode::StoreError),
    }
}

pub(super) fn live(report: &Report) -> Value {
    let (state, code) = match final_phase(report) {
        Some((state, code)) => (json!(state), code),
        None => (
            json!(match report.phase {
                Phase::Requesting => "requesting",
                Phase::Waiting => "waiting",
                Phase::Approved => "approved",
                Phase::Committing => "committing",
                _ => unreachable!("final phase was classified"),
            }),
            None,
        ),
    };
    view(
        &report.request_id,
        report.expires_at_ms,
        state,
        code.map(|code| json!(code)),
    )
}

pub(super) fn recorded(store: &EncryptedStore) -> Result<Option<Value>, Failure> {
    let progress = store
        .recovery_transfer_progress()
        .map_err(|_| Failure::Store)?;
    Ok(progress.map(|progress| {
        // Even a matching boot ID cannot prove that the private receiving key still exists.
        let (state, code) = match progress.state {
            Saved::Requesting => (
                json!("interrupted"),
                Some(json!("recovery_transfer_interrupted")),
            ),
            Saved::Committing => (
                json!(Saved::Unfinished),
                Some(json!(Code::RecoveryChangeUnfinished)),
            ),
            state => (json!(state), progress.code.map(|code| json!(code))),
        };
        view(&progress.request_id, progress.expires_at_ms, state, code)
    }))
}

fn view(request_id: &str, expires_at_ms: u64, state: Value, code: Option<Value>) -> Value {
    let mut value =
        json!({"request_id": request_id, "expires_at_ms": expires_at_ms, "state": state});
    if let Some(code) = code {
        value["code"] = code;
    }
    value
}
