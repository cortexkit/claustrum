use claustrum_outbound::admin_refusal::RecoveryReason;
use credentials_core::recovery_transfer::{
    distinct_computers, AnswerAt, Endpoint, RefusalClass, RefusalCode,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

pub(super) fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
pub(super) struct Summary {
    pub boot_id: String,
    pub offers: Vec<Offer>,
    #[serde(deserialize_with = "nullable")]
    pub offers_reason: Option<OffersReason>,
    pub conflict: bool,
    #[serde(deserialize_with = "nullable")]
    pub transfer: Option<Attempt>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum OffersReason {
    NoComputer,
    NoKey,
    Unusable,
    ComputerRemoved,
    Unknown,
}

#[derive(Deserialize)]
pub(super) struct Offer {
    pub sender: Endpoint,
    pub receiver: Endpoint,
    pub recovery_key_id: String,
}

impl Offer {
    pub fn valid(&self) -> bool {
        endpoints_valid(&self.sender, &self.receiver) && valid_id(&self.recovery_key_id)
    }
}

fn endpoints_valid(sender: &Endpoint, receiver: &Endpoint) -> bool {
    sender.is_valid() && receiver.is_valid() && distinct_computers(sender, receiver)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Timing {
    pub boot_id: String,
    pub question: bool,
    #[serde(deserialize_with = "nullable")]
    pub handoff_age_ms: Option<u64>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Requesting,
    Waiting,
    Approved,
    Committing,
    Imported,
    Declined,
    Expired,
    Cancelled,
    Failed,
    Unfinished,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    pub request_id: String,
    pub recovery_key_id: String,
    pub sender: Endpoint,
    pub receiver: Endpoint,
    pub expires_at_ms: u64,
    pub state: Phase,
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub answer_at: Option<AnswerAt>,
    #[serde(deserialize_with = "nullable")]
    pub retry_at_ms: Option<u64>,
}

impl Attempt {
    pub fn valid(&self) -> bool {
        use Phase::*;
        valid_id(&self.request_id)
            && valid_id(&self.recovery_key_id)
            && endpoints_valid(&self.sender, &self.receiver)
            && (self.retry_at_ms.is_some()
                == (self.reason.as_deref() == Some("transfer_receiver_busy")))
            && match (self.state, self.reason.as_deref()) {
                (_, Some("cancel_unconfirmed")) => true,
                (Failed, Some(code)) => failed_class(code).is_some(),
                (Unfinished, Some("store_error" | "recovery_change_unfinished")) => true,
                (Failed | Unfinished, _) | (_, Some(_)) => false,
                (Waiting | Approved | Committing | Imported, None) => self.answer_at.is_some(),
                _ => true,
            }
    }

    pub fn live(&self) -> bool {
        matches!(
            self.state,
            Phase::Requesting | Phase::Waiting | Phase::Approved | Phase::Committing
        ) && self.reason.is_none()
    }

    pub fn matches_offer(&self, offer: &Offer) -> bool {
        fn same(a: &Endpoint, b: &Endpoint) -> bool {
            a.computer == b.computer && a.machine_id == b.machine_id
        }
        self.recovery_key_id == offer.recovery_key_id
            && same(&self.sender, &offer.sender)
            && same(&self.receiver, &offer.receiver)
    }

    pub fn matches_start(&self, start: &Self) -> bool {
        self.request_id == start.request_id
            && self.recovery_key_id == start.recovery_key_id
            && self.sender == start.sender
            && self.receiver == start.receiver
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttemptStatus {
    pub boot_id: String,
    pub transfer: Attempt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorBody {
    code: String,
    class: RefusalClass,
    #[serde(default, deserialize_with = "present")]
    origin: Option<Origin>,
    #[serde(default, deserialize_with = "present")]
    prompt_shown: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    retry_at_ms: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    reason: Option<DeclineReason>,
    #[serde(default, deserialize_with = "present")]
    retry_after_ms: Option<u64>,
}

/// Why this computer's own question ended in a no without having been asked.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum DeclineReason {
    Backoff,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Origin {
    Local,
    Sender,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorReply {
    error: ErrorBody,
}

#[derive(Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
enum StartedReply {
    Started { transfer: Box<Attempt> },
    AlreadyKept { recovery_key_id: String },
}

pub(super) enum Start {
    Started(Box<Attempt>),
    AlreadyKept(String),
    Refused(Failure, bool),
}

impl Start {
    pub fn decode(value: Value, offer: &Offer) -> Option<Self> {
        if value.get("error").is_some() {
            let (failure, can_walk) = decode_refusal(value)?;
            return Some(Self::Refused(failure, can_walk));
        }
        match serde_json::from_value(value).ok()? {
            StartedReply::Started { transfer }
                if transfer.valid() && transfer.matches_offer(offer) =>
            {
                Some(Self::Started(transfer))
            }
            StartedReply::AlreadyKept { recovery_key_id }
                if recovery_key_id == offer.recovery_key_id =>
            {
                Some(Self::AlreadyKept(recovery_key_id))
            }
            _ => None,
        }
    }
}

pub(super) fn decode_refusal(value: Value) -> Option<(Failure, bool)> {
    let ErrorReply { error } = serde_json::from_value(value).ok()?;
    if refusal_class(&error.code)? != error.class
        || error.retry_at_ms.is_some() != (error.code == "transfer_receiver_busy")
        || error.reason.is_some() && error.code != "approval_declined"
        || error.retry_after_ms.is_some() && error.reason.is_none()
    {
        return None;
    }
    let can_walk =
        matches!(error.origin, Some(Origin::Sender)) && error.prompt_shown == Some(false);
    let mut failure = Failure::refusal(&error.code, error.class, error.retry_at_ms);
    failure.asked_too_soon = error.reason.map(|_| error.retry_after_ms);
    Some((failure, can_walk))
}

pub(super) fn giver_code(code: &str) -> Option<RefusalCode> {
    RefusalCode::deserialize(
        serde::de::value::StrDeserializer::<serde::de::value::Error>::new(code),
    )
    .ok()
}

macro_rules! local_codes {
    ($($name:ident => $code:literal),+ $(,)?) => {
        #[derive(Clone, Copy)]
        pub(super) enum LocalCode { $($name),+ }

        impl LocalCode {
            #[cfg(test)]
            pub const ALL: &'static [Self] = &[$(Self::$name),+];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$name => $code),+ }
            }

            pub fn parse(code: &str) -> Option<Self> {
                match code { $($code => Some(Self::$name),)+ _ => None }
            }
        }
    };
}

local_codes! {
    InvalidParams => "invalid_params",
    StoreError => "store_error",
    ApprovalDeclined => "approval_declined",
    ApprovalUnavailable => "approval_unavailable",
    AccountPasswordMissing => "account_password_missing",
    TransferNameUnusable => "transfer_name_unusable",
    TransferComputerRemoved => "transfer_computer_removed",
    TransferReplyInvalid => "transfer_reply_invalid",
    TransferSenderChanged => "transfer_sender_changed",
    TransferSenderUnavailable => "transfer_sender_unavailable",
    VaultUpdateNeeded => "vault_update_needed",
    VaultLocked => "vault_locked",
    VaultNotRunning => "vault_not_running",
    AdminRefused => "admin_refused",
    RecoveryBusy => "recovery_busy",
    RecoveryKeyExists => "recovery_key_exists",
    RecoveryKeyUnreadable => "recovery_key_unreadable",
    RecoveryKeyChanged => "recovery_key_changed",
    RecoveryChangeUnfinished => "recovery_change_unfinished",
    RecoveryNoApprover => "recovery_no_approver",
    RecoveryPeerUnreachable => "recovery_peer_unreachable",
    RecoveryNoOffer => "recovery_no_offer",
    RecoveryOfferUnusable => "recovery_offer_unusable",
    RecoveryOffersUnknown => "recovery_offers_unknown",
    RecoverySelectionRequired => "recovery_selection_required",
    RecoveryKeyNotOffered => "recovery_key_not_offered",
    RecoveryTransferDeclined => "recovery_transfer_declined",
    RecoveryTransferExpired => "recovery_transfer_expired",
    RecoveryTransferCancelled => "recovery_transfer_cancelled",
    RecoveryTransferUnconfirmed => "recovery_transfer_unconfirmed",
    RecoveryTransferInterrupted => "recovery_transfer_interrupted",
}

fn failed_class(code: &str) -> Option<RefusalClass> {
    use LocalCode::*;
    use RefusalClass::*;
    if let Some(peer) = giver_code(code) {
        return Some(peer.class());
    }
    Some(match LocalCode::parse(code)? {
        TransferSenderUnavailable => Transient,
        VaultUpdateNeeded
        | TransferComputerRemoved
        | TransferReplyInvalid
        | TransferSenderChanged
        | RecoveryKeyChanged => Permanent,
        _ => return None,
    })
}

fn refusal_class(code: &str) -> Option<RefusalClass> {
    use LocalCode::*;
    use RefusalClass::*;
    if let Some(class) = failed_class(code) {
        return Some(class);
    }
    Some(match LocalCode::parse(code)? {
        ApprovalUnavailable | VaultLocked => Transient,
        ApprovalDeclined | AccountPasswordMissing | TransferNameUnusable => Permanent,
        _ => {
            let (_, class) = [
                RecoveryReason::ChangeUnfinished,
                RecoveryReason::Busy,
                RecoveryReason::KeyExists,
                RecoveryReason::KeyUnreadable,
            ]
            .into_iter()
            .map(RecoveryReason::parts)
            .find(|(name, _)| *name == code)?;
            if class == "transient" {
                Transient
            } else {
                Permanent
            }
        }
    })
}

#[derive(Serialize)]
pub(super) struct Failure {
    code: Box<str>,
    cause: Option<Box<str>>,
    class: RefusalClass,
    #[serde(skip)]
    pub other_computer: Option<String>,
    #[serde(skip)]
    pub retry_at_ms: Option<u64>,
    /// Nobody was asked, because the last question was a moment ago. Holds the wait in
    /// milliseconds, if the vault named one.
    #[serde(skip)]
    pub asked_too_soon: Option<Option<u64>>,
}

impl Failure {
    pub fn new(code: LocalCode, class: RefusalClass) -> Self {
        Self::with_code(code.as_str(), class)
    }

    fn with_code(code: &str, class: RefusalClass) -> Self {
        Self {
            code: code.into(),
            cause: None,
            class,
            other_computer: None,
            retry_at_ms: None,
            asked_too_soon: None,
        }
    }

    fn mapped(code: &str, cause: &str, class: RefusalClass) -> Self {
        let mut failure = Self::with_code(code, class);
        if cause != code {
            failure.cause = Some(cause.into());
        }
        failure
    }

    pub fn refusal(cause: &str, class: RefusalClass, retry_at_ms: Option<u64>) -> Self {
        let code = match cause {
            "transfer_no_reader" => LocalCode::RecoveryNoApprover.as_str(),
            "transfer_sender_unavailable" => LocalCode::RecoveryPeerUnreachable.as_str(),
            _ => cause,
        };
        let mut failure = Self::mapped(code, cause, class);
        failure.retry_at_ms = retry_at_ms;
        failure
    }

    pub fn unconfirmed() -> Self {
        Self::new(
            LocalCode::RecoveryTransferUnconfirmed,
            RefusalClass::Transient,
        )
    }

    pub fn not_running() -> Self {
        Self::new(LocalCode::VaultNotRunning, RefusalClass::Transient)
    }

    pub fn admin_frame(text: String) -> Self {
        if text == "vault_locked/transient" {
            Self::new(LocalCode::VaultLocked, RefusalClass::Transient)
        } else {
            Self::new(LocalCode::AdminRefused, RefusalClass::Permanent)
        }
    }

    pub fn from_attempt(attempt: &Attempt) -> Option<Self> {
        use LocalCode::*;
        use RefusalClass::*;
        let reason = attempt.reason.as_deref();
        if reason == Some("cancel_unconfirmed") {
            return Some(Self::mapped(
                RecoveryTransferCancelled.as_str(),
                "cancel_unconfirmed",
                Permanent,
            ));
        }
        Some(match attempt.state {
            Phase::Declined => Self::new(RecoveryTransferDeclined, Permanent),
            Phase::Expired => Self::new(RecoveryTransferExpired, Permanent),
            Phase::Cancelled => Self::new(RecoveryTransferCancelled, Permanent),
            Phase::Unfinished => {
                let (code, _) = RecoveryReason::ChangeUnfinished.parts();
                Self::mapped(code, reason?, Transient)
            }
            Phase::Failed => Self::refusal(reason?, failed_class(reason?)?, attempt.retry_at_ms),
            _ => return None,
        })
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn exit(&self) -> u8 {
        match self.code() {
            "recovery_no_approver" => 2,
            "recovery_peer_unreachable" => 3,
            _ => 1,
        }
    }

    pub fn walk_priority(&self) -> u8 {
        match self.code() {
            "recovery_no_approver" => 0,
            "recovery_peer_unreachable" => 2,
            _ => 1,
        }
    }
}
