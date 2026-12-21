use async_trait::async_trait;
use cortexkit_role_agent_data::errors::{ErrorBody, ParticipantFailedDetail, RefusalCode};
use credentials_core::store::agent_moves::{session_ref, ItemBytes};
use serde_json::{json, Value};
use std::time::Duration;
use subc_protocol::RouteTarget;

use crate::federation::{outbound::RouteCall, OutboundClient, OutboundError};

// session.admit and session.read both cap their raw payload at 1 MiB.
const DOOR_RECORD_BYTES: usize = 1 << 20;

#[async_trait]
pub(super) trait Door: Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, ErrorBody>;
}

pub(super) struct Engram<'a>(pub Option<&'a OutboundClient>);

#[async_trait]
impl Door for Engram<'_> {
    async fn call(&self, method: &str, params: Value) -> Result<Value, ErrorBody> {
        let client = self.0.ok_or_else(unavailable)?;
        let cut_bound_read = method == "session.read" && params.get("cutId").is_some();
        let call = RouteCall {
            target: RouteTarget::InternalService {
                module_id: "engram".into(),
                service_id: "session-door".into(),
            },
            prelude: None,
            request: json!({"method":method,"params":params}),
        };
        client
            .call(
                "claustrum-agent-session-door",
                call,
                Duration::from_secs(30),
            )
            .await
            .map_err(|error| decode_door_error(error, cut_bound_read))
    }
}

pub(super) fn decode_door_error(error: OutboundError, cut_bound_read: bool) -> ErrorBody {
    match error {
        OutboundError::ModuleRefused {
            refusal: Some(value),
            ..
        } if !cut_bound_read || value.is_object() => {
            serde_json::from_value(value).unwrap_or_else(|_| unavailable())
        }
        _ => unavailable(),
    }
}

pub(super) fn unavailable() -> ErrorBody {
    ErrorBody::new(
        RefusalCode::Unavailable,
        "The Backup and Restore session door did not confirm the GitHub App cut",
    )
}

pub(super) fn cut_not_ready() -> ErrorBody {
    ErrorBody::new(
        RefusalCode::CutNotReady,
        "The Backup and Restore session door cannot serve the GitHub App cut yet",
    )
}

pub(super) enum ReadFailure {
    Retryable,
    Integrity,
    Rejected(String),
}

impl ReadFailure {
    pub(super) fn import_refusal(self) -> ErrorBody {
        match self {
            Self::Retryable => cut_not_ready(),
            Self::Integrity => ErrorBody::new(
                RefusalCode::DigestMismatch,
                "The GitHub App cut bytes could not be verified",
            ),
            Self::Rejected(reason) => ErrorBody::with_participant_failed_detail(
                ParticipantFailedDetail::new(reason),
                "The Backup and Restore session door refused the GitHub App cut read",
            ),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    text.len().is_multiple_of(2).then_some(())?;
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| Some(nibble(p[0])? * 16 + nibble(p[1])?))
        .collect()
}

pub(super) async fn upload(door: &dyn Door, cut: &str, item: &ItemBytes) -> Result<(), ErrorBody> {
    let session = session_ref(&item.agent, cut);
    let len = item.bytes.len();
    if len > DOOR_RECORD_BYTES {
        return Err(ErrorBody::new(
            RefusalCode::NotExportable,
            "The sealed GitHub App exceeds the session door's record size",
        ));
    }
    let bytes = hex(&item.bytes);
    let end = Some(len as u64);
    match door
        .call(
            "session.admit",
            json!({"sessionRef":session,"fromOffset":0,"bytes":bytes}),
        )
        .await
    {
        Ok(reply) if reply["durableOffset"].as_u64() == end => (),
        Err(error)
            if error.code.as_str() == "offset_mismatch"
                && error
                    .detail
                    .as_ref()
                    .and_then(|d| d["expectedOffset"].as_u64())
                    == end =>
        {
            let reply = door
                .call(
                    "session.read",
                    json!({"sessionRef":session,"fromOffset":0,"limit":len}),
                )
                .await
                .map_err(|_| unavailable())?;
            if reply["streamEnd"].as_u64() != end || reply["bytes"].as_str() != Some(&bytes) {
                return Err(ErrorBody::new(
                    RefusalCode::ParticipantFailed,
                    "The previously admitted GitHub App ciphertext differs",
                ));
            }
        }
        _ => return Err(unavailable()),
    }
    cover(door, cut, item).await
}

pub(super) async fn cover(door: &dyn Door, cut: &str, item: &ItemBytes) -> Result<(), ErrorBody> {
    let reply = door
        .call(
            "session.cover",
            json!({"sessionRef":session_ref(&item.agent, cut)}),
        )
        .await
        .map_err(|_| unavailable())?;
    let end = item.bytes.len() as u64;
    if reply["durableOffset"].as_u64() != Some(end)
        || match reply["cloudBackup"].as_bool() {
            Some(false) => false,
            Some(true) => reply["cloudOffset"].as_u64().unwrap_or(0) < end,
            None => true,
        }
    {
        return Err(unavailable());
    }
    Ok(())
}

pub(super) async fn download(
    door: &dyn Door,
    cut: &str,
    stream_cut: &str,
    agent: &str,
) -> Result<Option<ItemBytes>, ReadFailure> {
    let session = session_ref(agent, stream_cut);
    let reply = match door
        .call(
            "session.read",
            json!({"sessionRef":session,"fromOffset":0,"limit":DOOR_RECORD_BYTES,"cutId":cut}),
        )
        .await
    {
        Ok(reply) => reply,
        Err(error) => match error.code.as_str() {
            // Only the absence of this computed App stream is authoritative.
            "cut_item_missing" => return Ok(None),
            "unavailable" | "cut_import_pending" | "lease_unavailable" => {
                return Err(ReadFailure::Retryable);
            }
            "cut_digest_mismatch" | "verify_failed" => return Err(ReadFailure::Integrity),
            // Keep the diagnostic useful without relaying text supplied by the door.
            code @ ("cut_takeover_closed"
            | "cut_not_published"
            | "cut_range_not_local"
            | "below_floor"
            | "offset_out_of_range"
            | "record_too_large"
            | "invalid_request"
            | "caller_forbidden"
            | "stream_label_too_long"
            | "response_too_large") => {
                return Err(ReadFailure::Rejected(format!("session_door:{code}")));
            }
            _ => return Err(ReadFailure::Rejected("session_door:unknown_refusal".into())),
        },
    };
    let end = reply["streamEnd"]
        .as_u64()
        .filter(|n| *n > 0 && *n <= DOOR_RECORD_BYTES as u64)
        .ok_or(ReadFailure::Integrity)?;
    if reply["floor"].as_u64() != Some(0)
        || reply["fromOffset"].as_u64() != Some(0)
        || reply["endOffset"].as_u64() != Some(end)
    {
        return Err(ReadFailure::Integrity);
    }
    let text = reply["bytes"]
        .as_str()
        .filter(|text| text.len() as u64 == 2 * end)
        .ok_or(ReadFailure::Integrity)?;
    let bytes = unhex(text).ok_or(ReadFailure::Integrity)?;
    let digest = hex(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
    if reply["digest"].as_str() != Some(digest.as_str()) {
        return Err(ReadFailure::Integrity);
    }
    Ok(Some(ItemBytes {
        agent: agent.into(),
        bytes,
    }))
}
