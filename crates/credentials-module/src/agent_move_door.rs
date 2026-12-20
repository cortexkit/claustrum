use async_trait::async_trait;
use cortexkit_role_agent_data::{
    errors::{ErrorBody, RefusalCode},
    Op,
};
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
        let call = RouteCall {
            target: RouteTarget::InternalService {
                module_id: "engram".into(),
                service_id: "session-door".into(),
            },
            prelude: None,
            request: json!({"method":method,"params":params}),
        };
        match client
            .call(
                "claustrum-agent-session-door",
                call,
                Duration::from_secs(30),
            )
            .await
        {
            Ok(value) => Ok(value),
            Err(OutboundError::ModuleRefused {
                refusal: Some(value),
                ..
            }) => Err(serde_json::from_value(value).unwrap_or_else(|_| unavailable())),
            Err(_) => Err(unavailable()),
        }
    }
}

pub(super) fn unavailable() -> ErrorBody {
    ErrorBody::new(
        RefusalCode::Unavailable,
        "The Backup and Restore session door did not confirm the GitHub App cut",
    )
}

fn read_failure(op: Op, mismatch: bool) -> ErrorBody {
    let code = if op == Op::Import && mismatch {
        RefusalCode::DigestMismatch
    } else {
        RefusalCode::CutNotReady
    };
    ErrorBody::new(code, "The GitHub App cut bytes could not be verified")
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
    op: Op,
    cut: &str,
    stream_cut: &str,
    agent: &str,
) -> Result<Option<ItemBytes>, ErrorBody> {
    let session = session_ref(agent, stream_cut);
    let reply = match door
        .call(
            "session.read",
            json!({"sessionRef":session,"fromOffset":0,"limit":DOOR_RECORD_BYTES,"cutId":cut}),
        )
        .await
    {
        Ok(reply) => reply,
        Err(error) if error.code.as_str() == "cut_item_missing" => return Ok(None),
        Err(error) => {
            return Err(read_failure(
                op,
                matches!(error.code.as_str(), "verify_failed" | "below_floor"),
            ))
        }
    };
    let mismatch = || read_failure(op, true);
    let end = reply["streamEnd"]
        .as_u64()
        .filter(|n| *n > 0 && *n <= DOOR_RECORD_BYTES as u64)
        .ok_or_else(mismatch)?;
    if reply["floor"].as_u64() != Some(0)
        || reply["fromOffset"].as_u64() != Some(0)
        || reply["endOffset"].as_u64() != Some(end)
    {
        return Err(mismatch());
    }
    let text = reply["bytes"]
        .as_str()
        .filter(|text| text.len() as u64 == 2 * end)
        .ok_or_else(mismatch)?;
    let bytes = unhex(text).ok_or_else(mismatch)?;
    let digest = hex(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref());
    if reply["digest"].as_str() != Some(digest.as_str()) {
        return Err(mismatch());
    }
    Ok(Some(ItemBytes {
        agent: agent.into(),
        bytes,
    }))
}
