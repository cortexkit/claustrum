use super::*;

const DELIVERY_VERSION: &str = "ck-vault-recovery-delivery/v1";
const REPLY_VERSION: &str = "ck-vault-recovery-reply/v1";
const RECOVERY_CIPHERTEXT_BYTES: usize = 32 + 24 + 16;
// THRESHOLD: Approvals card IDs are opaque and bounded in bytes.
pub const MAX_TRANSFER_CARD_ID_BYTES: usize = 128;
// THRESHOLD: A seal can never offer more than this nonce window.
pub const TRANSFER_SEAL_WINDOW_LIMIT_MS: u64 = 10_000;

#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PeerReply {
    Kind(Box<ReplyKind>),
    Error(Refusal),
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReplyKind {
    Offer(Offer),
    Receipt(Receipt),
    Sealed(SealedReply),
}

impl PeerReply {
    pub fn decode(wire: &[u8]) -> Result<Self, ContractError> {
        let reply = serde_json::from_slice(wire).map_err(|_| ContractError::Invalid)?;
        match &reply {
            Self::Kind(kind) => match kind.as_ref() {
                ReplyKind::Offer(offer) => offer.validate()?,
                ReplyKind::Receipt(receipt) => receipt.validate()?,
                ReplyKind::Sealed(sealed) => {
                    sealed.signing_input()?;
                    decode_fixed::<64>(&sealed.signature_b64url)?;
                }
            },
            Self::Error(refusal) => refusal.error.validate()?,
        }
        Ok(reply)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub process_id: String,
    pub sender: Endpoint,
    pub receiver: Endpoint,
    pub fleet_id: String,
    pub recovery_key_id: String,
    pub sender_binding_sha256: String,
    pub issued_at_ms: u64,
}

impl Offer {
    fn validate(&self) -> Result<(), ContractError> {
        require(
            [&self.process_id, &self.fleet_id, &self.recovery_key_id]
                .into_iter()
                .all(|id| lower_hex(id, 32))
                && lower_hex(&self.sender_binding_sha256, 64)
                && self.sender.is_valid()
                && self.receiver.is_valid()
                && distinct_computers(&self.sender, &self.receiver)
                && self.sender.name != self.receiver.name
                && wire_time(self.issued_at_ms),
        )
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    Requesting,
    Waiting,
    Approved,
    Failed,
    Declined,
    Expired,
    Cancelled,
    Delivered,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerAt {
    pub phone: bool,
    pub local_desktop: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub process_id: String,
    pub request_id: String,
    pub request_sha256: String,
    pub state: ReceiptState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub nonce: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub card_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub statement_b64url: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub answer_at: Option<AnswerAt>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<RefusalCode>,
}

impl Receipt {
    fn validate(&self) -> Result<(), ContractError> {
        require(
            lower_hex(&self.process_id, 32)
                && lower_hex(&self.request_id, 32)
                && lower_hex(&self.request_sha256, 64)
                && self
                    .nonce
                    .as_deref()
                    .is_none_or(|nonce| lower_hex(nonce, 32)),
        )?;
        match (
            self.state,
            self.card_id.as_deref(),
            self.statement_b64url.as_deref(),
            self.answer_at,
            self.reason,
        ) {
            (
                ReceiptState::Waiting | ReceiptState::Approved,
                Some(card),
                Some(statement),
                Some(_),
                None,
            ) => {
                require(valid_card_id(card))?;
                let statement =
                    decode_card_statement(statement).map_err(|_| ContractError::Invalid)?;
                let body = transfer_card(&statement).ok_or(ContractError::Invalid)?;
                require(
                    body.request_id == self.request_id
                        && body.request_sha256 == self.request_sha256,
                )
            }
            (ReceiptState::Failed, None, None, None, Some(_))
            | (
                ReceiptState::Requesting
                | ReceiptState::Declined
                | ReceiptState::Expired
                | ReceiptState::Cancelled
                | ReceiptState::Delivered,
                None,
                None,
                None,
                None,
            ) => Ok(()),
            _ => Err(ContractError::Invalid),
        }
    }
}

pub(super) fn valid_card_id(card: &str) -> bool {
    !card.is_empty() && card.len() <= MAX_TRANSFER_CARD_ID_BYTES
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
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
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalClass {
    Permanent,
    Transient,
}

impl RefusalCode {
    pub fn class(self) -> RefusalClass {
        match self {
            Self::InvalidParams
            | Self::NotFound
            | Self::TransferVersion
            | Self::TransferProcessChanged
            | Self::TransferBindingChanged
            | Self::TransferRequestConflict
            | Self::TransferExpired
            | Self::TransferClock
            | Self::TransferKeyUnavailable
            | Self::TransferNoReader
            | Self::TransferApprovalInvalid => RefusalClass::Permanent,
            Self::StoreError
            | Self::TransferApprovalsUnavailable
            | Self::TransferCapacity
            | Self::TransferRequestUnknown
            | Self::TransferReceiverBusy => RefusalClass::Transient,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub error: RefusalBody,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalBody {
    pub code: RefusalCode,
    pub class: RefusalClass,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retry_at_ms: Option<u64>,
}

impl RefusalBody {
    fn validate(&self) -> Result<(), ContractError> {
        require(
            self.class == self.code.class()
                && (self.retry_at_ms.is_some() == (self.code == RefusalCode::TransferReceiverBusy))
                && self.retry_at_ms.is_none_or(wire_time),
        )
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryContext {
    pub v: String,
    pub process_id: String,
    pub request_id: String,
    pub request_sha256: String,
    pub statement_sha256: String,
    pub card_id: String,
    pub sender: Endpoint,
    pub receiver: Endpoint,
    pub fleet_id: String,
    pub recovery_key_id: String,
    pub nonce: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl DeliveryContext {
    pub const VERSION: &str = DELIVERY_VERSION;

    /// Validate the context before using its canonical bytes as associated data.
    pub fn aad(&self) -> Result<Vec<u8>, ContractError> {
        if self.v != DELIVERY_VERSION {
            return Err(ContractError::Version);
        }
        require(
            [
                &self.process_id,
                &self.request_id,
                &self.fleet_id,
                &self.recovery_key_id,
                &self.nonce,
            ]
            .into_iter()
            .all(|id| lower_hex(id, 32))
                && lower_hex(&self.request_sha256, 64)
                && lower_hex(&self.statement_sha256, 64)
                && self.sender.is_valid()
                && self.receiver.is_valid()
                && distinct_computers(&self.sender, &self.receiver)
                && valid_card_id(&self.card_id)
                && span(
                    self.issued_at_ms,
                    self.expires_at_ms,
                    TRANSFER_SEAL_WINDOW_LIMIT_MS,
                )
                .is_some(),
        )?;
        serde_jcs::to_vec(self).map_err(|_| ContractError::Invalid)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedReply {
    pub context: DeliveryContext,
    pub encapsulation_b64url: String,
    pub ciphertext_b64url: String,
    pub signature_b64url: String,
}

#[derive(Serialize)]
struct SignedDelivery<'a> {
    v: &'static str,
    context: &'a DeliveryContext,
    sealed_sha256: String,
}

impl SealedReply {
    /// Serialize only the signed payload. Poll freshness and equality to a
    /// particular start and accepted statement are separate caller checks.
    pub fn signing_input(&self) -> Result<Vec<u8>, ContractError> {
        self.context.aad()?;
        let encapsulation =
            decode_fixed::<{ crate::sync_seal::ENCAPSULATION_LEN }>(&self.encapsulation_b64url)?;
        let ciphertext = decode_fixed::<RECOVERY_CIPHERTEXT_BYTES>(&self.ciphertext_b64url)?;
        let mut digest = Sha256::new();
        digest.update(encapsulation);
        digest.update(ciphertext);
        serde_jcs::to_vec(&SignedDelivery {
            v: REPLY_VERSION,
            context: &self.context,
            sealed_sha256: format!("{:x}", digest.finalize()),
        })
        .map_err(|_| ContractError::Invalid)
    }

    pub fn sign(&mut self, current_sender_key_pem: &str) -> Result<(), ContractError> {
        self.signature_b64url =
            request::sign_fleet(current_sender_key_pem, &self.signing_input()?, None)?;
        Ok(())
    }

    pub fn verify(&self, current_sender_key: &[u8; 32]) -> Result<(), ContractError> {
        let signature = decode_fixed(&self.signature_b64url)?;
        request::verify_fleet(current_sender_key, &self.signing_input()?, &signature)
    }
}
