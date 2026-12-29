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
    {
        return None;
    }
    let can_walk =
        matches!(error.origin, Some(Origin::Sender)) && error.prompt_shown == Some(false);
    Some((
        Failure::refusal(&error.code, error.class, error.retry_at_ms),
        can_walk,
    ))
}

fn failed_class(code: &str) -> Option<RefusalClass> {
    use RefusalClass::*;
    if let Ok(peer) = RefusalCode::deserialize(serde::de::value::StrDeserializer::<
        serde::de::value::Error,
    >::new(code))
    {
        return Some(peer.class());
    }
    Some(match code {
        "transfer_sender_unavailable" => Transient,
        "vault_update_needed"
        | "transfer_computer_removed"
        | "transfer_reply_invalid"
        | "transfer_sender_changed"
        | "recovery_key_changed" => Permanent,
        _ => return None,
    })
}

fn refusal_class(code: &str) -> Option<RefusalClass> {
    use RefusalClass::*;
    if let Some(class) = failed_class(code) {
        return Some(class);
    }
    Some(match code {
        "approval_unavailable" | "vault_locked" => Transient,
        "approval_declined" | "account_password_missing" | "transfer_name_unusable" => Permanent,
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
    code: String,
    cause: Option<String>,
    class: RefusalClass,
    #[serde(skip)]
    pub detail: Option<String>,
    #[serde(skip)]
    pub retry_at_ms: Option<u64>,
}

impl Failure {
    pub fn new(code: &str, class: RefusalClass) -> Self {
        Self {
            code: code.into(),
            cause: None,
            class,
            detail: None,
            retry_at_ms: None,
        }
    }

    fn mapped(code: &str, cause: &str, class: RefusalClass) -> Self {
        let mut failure = Self::new(code, class);
        if cause != code {
            failure.cause = Some(cause.into());
        }
        failure
    }

    pub fn refusal(cause: &str, class: RefusalClass, retry_at_ms: Option<u64>) -> Self {
        let code = match cause {
            "transfer_no_reader" => "recovery_no_approver",
            "transfer_sender_unavailable" => "recovery_peer_unreachable",
            _ => cause,
        };
        let mut failure = Self::mapped(code, cause, class);
        failure.retry_at_ms = retry_at_ms;
        failure
    }

    pub fn unconfirmed() -> Self {
        Self::new("recovery_transfer_unconfirmed", RefusalClass::Transient)
    }

    pub fn not_running() -> Self {
        Self::new("vault_not_running", RefusalClass::Transient)
    }

    pub fn admin_frame(text: String) -> Self {
        if text == "vault_locked/transient" {
            Self::new("vault_locked", RefusalClass::Transient)
        } else {
            let mut failure = Self::new("admin_refused", RefusalClass::Permanent);
            failure.detail = Some(text);
            failure
        }
    }

    pub fn from_attempt(attempt: &Attempt) -> Option<Self> {
        use RefusalClass::*;
        let reason = attempt.reason.as_deref();
        if reason == Some("cancel_unconfirmed") {
            return Some(Self::mapped(
                "recovery_transfer_cancelled",
                "cancel_unconfirmed",
                Permanent,
            ));
        }
        Some(match attempt.state {
            Phase::Declined => Self::new("recovery_transfer_declined", Permanent),
            Phase::Expired => Self::new("recovery_transfer_expired", Permanent),
            Phase::Cancelled => Self::new("recovery_transfer_cancelled", Permanent),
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
