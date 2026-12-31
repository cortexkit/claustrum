//! Operator-facing text for asking another computer for its recovery key.

use super::reply::{giver_code, Attempt, LocalCode, Phase};
use chrono::{DateTime, Local, TimeZone, Utc};
use credentials_core::recovery_transfer::{
    offer_display_ids, AnswerAt, Endpoint, RefusalCode, TRANSFER_VALIDITY_LIMIT_MS,
};

pub(super) const ASK_AGAIN: &str =
    "Run `ck auth recovery-key import --from-other-computer` to ask again.";

fn escaped_name(name: &str) -> String {
    name.escape_debug().to_string()
}

pub(crate) fn display_computer(name: &str, suffix: &str) -> String {
    format!("{} ({suffix})", escaped_name(name))
}

pub(super) fn other_computer(sender: &Endpoint, receiver: &Endpoint) -> Option<String> {
    let (from, _) = offer_display_ids(&sender.computer, &receiver.computer)?;
    Some(display_computer(&sender.name, from))
}

pub(super) fn answer_line(attempt: &Attempt) -> Option<String> {
    if !matches!(attempt.state, Phase::Waiting) || !attempt.live() {
        return None;
    }
    let computer = other_computer(&attempt.sender, &attempt.receiver)?;
    answer_at(
        attempt.answer_at?,
        &computer,
        deadline(attempt.expires_at_ms).as_deref(),
    )
}

pub(crate) fn deadline(at_ms: u64) -> Option<String> {
    deadline_at(at_ms, Utc::now().timestamp_millis(), &Local)
}

fn deadline_at(at_ms: u64, now_ms: i64, zone: &impl TimeZone) -> Option<String> {
    let at = i64::try_from(at_ms).ok()?;
    // The other computer's clock cannot give a reliable countdown outside the request window.
    let ahead = u64::try_from(at.checked_sub(now_ms)?).ok()?;
    if ahead > TRANSFER_VALIDITY_LIMIT_MS {
        return None;
    }
    let time = DateTime::from_timestamp_millis(at)?
        .with_timezone(zone)
        .fixed_offset();
    Some(time.format("%-d %B, %H:%M UTC%:z").to_string())
}

pub(crate) fn answer_at(at: AnswerAt, computer: &str, until: Option<&str>) -> Option<String> {
    let place = match (at.local_desktop, at.phone) {
        (true, false) => format!("on {computer}"),
        (false, true) => format!("on a phone connected to {computer}"),
        (true, true) => format!("on {computer} or on a phone connected to it"),
        (false, false) => return None,
    };
    Some(match until {
        Some(until) => format!("Answer {place} by {until}."),
        None => format!("Answer {place}."),
    })
}

pub(crate) fn refusal(code: &str, computer: Option<&str>, retry: Option<&str>) -> String {
    let computer = computer.unwrap_or("the other computer");
    let sentence = if let Some(code) = LocalCode::parse(code) {
        local_refusal(code, computer)
    } else if let Some(code) = giver_code(code) {
        giver_refusal(code, computer, retry)
    } else {
        "The vault gave a reason this command doesn't recognize; run `ck auth status` before trying again.".into()
    };
    format!("{sentence} ({})", code.escape_debug())
}

pub(super) fn offers_other_import(code: &str) -> bool {
    use LocalCode::*;
    if let Some(code) = LocalCode::parse(code) {
        matches!(
            code,
            ApprovalUnavailable
                | AccountPasswordMissing
                | TransferNameUnusable
                | TransferComputerRemoved
                | TransferReplyInvalid
                | TransferSenderChanged
                | TransferSenderUnavailable
                | VaultUpdateNeeded
                | RecoveryNoApprover
                | RecoveryPeerUnreachable
                | RecoveryNoOffer
                | RecoveryOfferUnusable
                | RecoveryOffersUnknown
                | RecoveryKeyNotOffered
                | RecoveryTransferExpired
        )
    } else {
        use RefusalCode::*;
        matches!(
            giver_code(code),
            Some(
                NotFound
                    | TransferVersion
                    | TransferProcessChanged
                    | TransferBindingChanged
                    | TransferExpired
                    | TransferClock
                    | TransferKeyUnavailable
                    | TransferNoReader
                    | TransferApprovalsUnavailable
                    | TransferCapacity
            )
        )
    }
}

fn local_refusal(code: LocalCode, computer: &str) -> String {
    use LocalCode::*;
    match code {
        InvalidParams => invalid_params().into(),
        StoreError => store_error().into(),
        ApprovalDeclined => approval_declined().into(),
        ApprovalUnavailable => approval_unavailable().into(),
        AccountPasswordMissing => account_password_missing().into(),
        TransferNameUnusable => transfer_name_unusable(computer),
        TransferComputerRemoved => transfer_computer_removed(),
        TransferReplyInvalid => transfer_reply_invalid(computer),
        TransferSenderChanged => transfer_sender_changed(computer),
        TransferSenderUnavailable => recovery_peer_unreachable(computer),
        VaultUpdateNeeded => vault_update_needed(computer),
        VaultLocked => vault_locked().into(),
        VaultNotRunning => vault_not_running().into(),
        AdminRefused => admin_refused().into(),
        RecoveryBusy => recovery_busy().into(),
        RecoveryKeyExists => recovery_key_exists().into(),
        RecoveryKeyUnreadable => recovery_key_unreadable().into(),
        RecoveryKeyChanged => recovery_key_changed().into(),
        RecoveryChangeUnfinished => recovery_change_unfinished().into(),
        RecoveryNoApprover => recovery_no_approver(computer),
        RecoveryPeerUnreachable => recovery_peer_unreachable(computer),
        RecoveryNoOffer => recovery_no_offer().into(),
        RecoveryOfferUnusable => recovery_offer_unusable().into(),
        RecoveryOffersUnknown => recovery_offers_unknown().into(),
        RecoverySelectionRequired => recovery_selection_required().into(),
        RecoveryKeyNotOffered => recovery_key_not_offered().into(),
        RecoveryTransferDeclined => recovery_transfer_declined().into(),
        RecoveryTransferExpired => recovery_transfer_expired(),
        RecoveryTransferCancelled => recovery_transfer_cancelled().into(),
        RecoveryTransferUnconfirmed => recovery_transfer_unconfirmed().into(),
        RecoveryTransferInterrupted => recovery_transfer_interrupted(),
    }
}

fn giver_refusal(code: RefusalCode, computer: &str, retry: Option<&str>) -> String {
    use RefusalCode::*;
    match code {
        InvalidParams => invalid_params().into(),
        NotFound => not_found(computer),
        TransferVersion => vault_update_needed(computer),
        TransferProcessChanged => transfer_process_changed(computer),
        TransferBindingChanged => transfer_binding_changed(computer),
        TransferRequestConflict => transfer_request_conflict(computer),
        TransferExpired => recovery_transfer_expired(),
        TransferClock => transfer_clock(computer),
        TransferKeyUnavailable => transfer_key_unavailable(computer),
        TransferNoReader => recovery_no_approver(computer),
        TransferApprovalInvalid => transfer_approval_invalid(computer),
        StoreError => store_error().into(),
        TransferApprovalsUnavailable => transfer_approvals_unavailable(computer),
        TransferCapacity => transfer_capacity(computer),
        TransferRequestUnknown => transfer_request_unknown(computer),
        TransferReceiverBusy => transfer_receiver_busy(computer, retry),
    }
}

macro_rules! sentences {
    ($($name:ident => $text:literal),+ $(,)?) => {
        $(fn $name() -> &'static str { $text })+
    };
}

sentences! {
    invalid_params => "The request wasn't understood. If you used `--expect-id`, check that it has all 32 characters of the Key ID.",
    store_error => "The vault couldn't read or save the data it needed. Run `ck doctor` before trying again.",
    approval_declined => "You declined the question on this computer. Nothing changed here.",
    approval_unavailable => "Nobody could be asked to approve this on this computer. Open Alfonso here and try again.",
    account_password_missing => "Your account on this computer has no password, so the vault can't verify it's you. Set an account password and try again.",
    vault_locked => "The vault on this computer is locked. Unlock it in Alfonso and try again.",
    vault_not_running => "The vault isn't running on this computer. Run `ck module start claustrum` and try again.",
    admin_refused => "The vault wouldn't accept the request. Run `ck auth status` before trying again.",
    recovery_busy => "The vault is busy with recovery on this computer. Check `ck auth status` and wait before trying again.",
    recovery_key_exists => "This computer already keeps a different recovery key. Run the command again with `--replace` only if you mean to replace it; your cloud backups may still need the old key.",
    recovery_key_unreadable => "This computer can't read its saved recovery key. Run the command again with `--replace` only if you mean to replace it; your cloud backups may still need the old key.",
    recovery_key_changed => "The recovery key on this computer changed while the request was open. Run `ck auth status` to see which key is kept.",
    recovery_change_unfinished => "A change to the recovery key didn't finish. Run `ck auth status` before you try again.",
    recovery_no_offer => "No connected computer has a recovery key this computer can get. Check Connected Devices in Alfonso.",
    recovery_offer_unusable => "None of your connected computers can share its recovery key right now. Check Connected Devices in Alfonso.",
    recovery_offers_unknown => "The vault couldn't check which recovery keys are available. Run `ck auth status` to check the connection and try again.",
    recovery_selection_required => "Your computers keep different recovery keys. Run `ck auth status` to check the Key IDs, then run `ck auth recovery-key import --from-other-computer --expect-id <key-id>` with the one you want.",
    recovery_key_not_offered => "No connected computer can share the recovery key you chose. Run `ck auth status` to check the Key ID before trying again.",
    recovery_transfer_declined => "The request was declined. Nothing changed on this computer.",
    recovery_transfer_cancelled => "The request was cancelled. Nothing changed on this computer.",
    recovery_transfer_unconfirmed => "The vault didn't confirm what happened. Run `ck auth status` before you try again.",
}

fn recovery_transfer_expired() -> String {
    format!("The time to approve the request ran out. {ASK_AGAIN}")
}

fn recovery_transfer_interrupted() -> String {
    format!("The vault restarted before the request finished. {ASK_AGAIN}")
}

fn recovery_no_approver(computer: &str) -> String {
    format!("Nobody can allow this on {computer} right now. Open Alfonso there and sign in to it if it asks, or use a phone that is paired with {computer}. Alfonso may need an update.")
}

fn recovery_peer_unreachable(computer: &str) -> String {
    format!("The vault on {computer} didn't answer. Make sure that computer is online and its vault is open, then try again.")
}

fn transfer_name_unusable(computer: &str) -> String {
    format!("The vault couldn't use the computer names supplied by {computer}. Check the names in Connected Devices and try again.")
}

fn transfer_computer_removed() -> String {
    "This computer was removed from your CortexKit account. Sign it in to the account again and then try again.".to_owned()
}

fn transfer_reply_invalid(computer: &str) -> String {
    format!("The vault couldn't verify the reply from {computer}. Check that Alfonso is up to date on both computers and try again.")
}

fn transfer_sender_changed(computer: &str) -> String {
    format!("The connection to {computer} changed during the request, for example because it restarted. Once it's connected again, try again. If this happens again, check Connected Devices in Alfonso.")
}

fn vault_update_needed(computer: &str) -> String {
    format!("The vault software on {computer} doesn't support this request. Update it there and try again.")
}

fn not_found(computer: &str) -> String {
    format!("The vault on {computer} wouldn't share its recovery key with this computer. Check Connected Devices in Alfonso before trying again.")
}

fn transfer_process_changed(computer: &str) -> String {
    format!("The vault on {computer} restarted during the request. Once it's running, try again.")
}

fn transfer_binding_changed(computer: &str) -> String {
    format!("The vault could no longer verify the connection to {computer}. Check Connected Devices in Alfonso before trying again.")
}

fn transfer_request_conflict(computer: &str) -> String {
    format!("The vault on {computer} already has different details for this request. Run `ck auth status` before trying again.")
}

fn transfer_clock(computer: &str) -> String {
    format!("The clocks on this computer and {computer} may disagree. Check the date and time on both computers and try again.")
}

fn transfer_key_unavailable(computer: &str) -> String {
    format!("The requested recovery key isn't available to share from {computer}. Check the recovery key on that computer before trying again.")
}

fn transfer_approval_invalid(computer: &str) -> String {
    format!("The vault on {computer} couldn't verify the approval. Check that the device you're using to approve is still connected there and try again.")
}

fn transfer_approvals_unavailable(computer: &str) -> String {
    format!("The vault on {computer} couldn't check whether it could ask for approval. Check Alfonso on that computer and try again.")
}

fn transfer_capacity(computer: &str) -> String {
    format!("The vault on {computer} is too busy to take another request. Try again after its open requests have finished.")
}

fn transfer_request_unknown(computer: &str) -> String {
    format!("The vault on {computer} couldn't find the request. Run `ck auth status` before trying again.")
}

fn transfer_receiver_busy(computer: &str, retry: Option<&str>) -> String {
    let when = retry.map_or_else(|| "when it closes".into(), |time| format!("after {time}"));
    format!("A request from this computer is already open on {computer}. Try again {when}, or decline the open request there.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    #[test]
    fn recovery_words_cover_every_giver_and_local_code() {
        use RefusalCode::*;
        let giver = [
            InvalidParams,
            NotFound,
            TransferVersion,
            TransferProcessChanged,
            TransferBindingChanged,
            TransferRequestConflict,
            TransferExpired,
            TransferClock,
            TransferKeyUnavailable,
            TransferNoReader,
            TransferApprovalInvalid,
            StoreError,
            TransferApprovalsUnavailable,
            TransferCapacity,
            TransferRequestUnknown,
            TransferReceiverBusy,
        ];
        let unknown = refusal("future_code", None, None);
        assert_eq!(unknown, "The vault gave a reason this command doesn't recognize; run `ck auth status` before trying again. (future_code)");
        let giver = giver.map(|code| {
            serde_json::to_value(code)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        });
        for code in LocalCode::ALL
            .iter()
            .map(|code| code.as_str())
            .chain(giver.iter().map(String::as_str))
        {
            let line = refusal(code, Some("Studio (aaaaaaaa)"), None);
            let sentence = line.strip_suffix(&format!(". ({code})")).unwrap();
            assert_ne!(sentence, unknown.split_once(". (").unwrap().0, "{code}");
            for jargon in [
                "offer", "sender", "receiver", "peer", "attempt", "binding", "handoff",
            ] {
                assert!(!sentence.contains(jargon), "{code}: {sentence}");
            }
        }
    }

    #[test]
    fn recovery_words_only_suggest_another_import_when_it_helps() {
        for code in [
            "transfer_no_reader",
            "recovery_no_approver",
            "recovery_no_offer",
        ] {
            assert!(offers_other_import(code), "{code}");
        }
        for code in [
            "approval_declined",
            "recovery_transfer_declined",
            "recovery_busy",
            "transfer_receiver_busy",
            "recovery_transfer_unconfirmed",
            "recovery_change_unfinished",
            "vault_not_running",
            "future_code",
        ] {
            assert!(!offers_other_import(code), "{code}");
        }
    }

    #[test]
    fn recovery_words_show_all_answer_locations_with_a_usable_deadline() {
        let computer = display_computer("Studio\n\x1b[2J", "aaaaaaaa");
        assert_eq!(computer, r"Studio\n\u{1b}[2J (aaaaaaaa)");
        let time = "30 December, 14:05 UTC+01:00";
        for (local_desktop, phone, place) in [
            (true, false, format!("on {computer}")),
            (false, true, format!("on a phone connected to {computer}")),
            (
                true,
                true,
                format!("on {computer} or on a phone connected to it"),
            ),
        ] {
            let at = AnswerAt {
                local_desktop,
                phone,
            };
            assert_eq!(
                answer_at(at, &computer, Some(time)),
                Some(format!("Answer {place} by {time}."))
            );
            assert_eq!(
                answer_at(at, &computer, None),
                Some(format!("Answer {place}."))
            );
        }
        assert_eq!(
            answer_at(
                AnswerAt {
                    local_desktop: false,
                    phone: false
                },
                &computer,
                Some(time)
            ),
            None
        );
    }

    #[test]
    fn recovery_words_use_the_local_zone_and_omit_implausible_times() {
        let zone = FixedOffset::east_opt(3600).unwrap();
        let now = Utc
            .with_ymd_and_hms(2026, 12, 30, 12, 5, 0)
            .unwrap()
            .timestamp_millis();
        let at = u64::try_from(now + 3_600_000).unwrap();
        let display = deadline_at(at, now, &zone).unwrap();
        assert_eq!(display, "30 December, 14:05 UTC+01:00");
        assert_eq!(deadline_at(at + 1, now, &zone), None);
        assert_eq!(
            deadline_at(u64::try_from(now - 1).unwrap(), now, &zone),
            None
        );
        assert_eq!(deadline_at(u64::MAX, now, &zone), None);
        assert_eq!(
            refusal("transfer_receiver_busy", Some("Studio (aaaaaaaa)"), Some(&display)),
            "A request from this computer is already open on Studio (aaaaaaaa). Try again after 30 December, 14:05 UTC+01:00, or decline the open request there. (transfer_receiver_busy)"
        );
        assert_eq!(
            refusal("transfer_receiver_busy", None, None),
            "A request from this computer is already open on the other computer. Try again when it closes, or decline the open request there. (transfer_receiver_busy)"
        );
    }
}
