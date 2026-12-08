use std::{path::Path, time::Duration};

use credentials_core::MODULE_ID;
use serde_json::{json, Value};
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::net::TcpStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const RPC_TIMEOUT: Duration = Duration::from_secs(15);

pub struct OpenRoute {
    pub stream: TcpStream,
    pub channel: u16,
    pub epoch: u32,
}

pub async fn connect(connection_file_path: &Path) -> Result<TcpStream, String> {
    let conn = connection_file::read_for_client(connection_file_path)
        .map_err(|e| format!("no subc connection file: {e}"))?;
    let endpoint = conn
        .endpoints
        .first()
        .ok_or_else(|| "connection file has no endpoint".to_string())?;
    let mut stream = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(format!("connect: {e}")),
        Err(_) => return Err("connect timed out".into()),
    };
    authenticate_client(&mut stream, &conn, CONNECT_TIMEOUT)
        .await
        .map_err(|e| format!("client handshake: {e}"))?;
    Ok(stream)
}

pub async fn catalog_has_module(stream: &mut TcpStream) -> Result<bool, String> {
    let frame = control_request(1, json!({ "op": "catalog.list" }));
    write_frame(stream, &frame)
        .await
        .map_err(|e| format!("write catalog.list: {e}"))?;
    let response = read_control_response(stream, 1).await?;
    let value: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    Ok(catalog_lists_running_module(&value))
}

/// Whether the parsed `catalog.list` reply shows the vault as able to serve
/// the admin route. The daemon also lists modules that are not serving —
/// stopped, restarting, failed — with a `state` member, while older daemons
/// list modules with no `state` at all. A vault entry with no `state` (older
/// daemon) or `state == "running"` counts as present; any other state counts
/// as absent, so the caller sees no live module and falls back to the offline
/// single-writer lease instead of opening a route the stopped module cannot
/// serve.
fn catalog_lists_running_module(catalog: &Value) -> bool {
    catalog["modules"]
        .as_array()
        .map(|modules| {
            modules.iter().any(|module| {
                if module.get("module_id").and_then(Value::as_str) != Some(MODULE_ID) {
                    return false;
                }
                match module.get("state") {
                    None => true,
                    Some(state) => state.as_str() == Some("running"),
                }
            })
        })
        .unwrap_or(false)
}

pub async fn open_route(
    stream: TcpStream,
    harness: &str,
    session: &str,
) -> Result<OpenRoute, String> {
    let mut stream = stream;
    let target = RouteTarget::ManagementSurface {
        module_id: MODULE_ID.to_string(),
    };
    // `BindIdentity::new` rather than a struct literal: the type is `#[non_exhaustive]`,
    // so an additive identity field cannot force a construction-site migration across the
    // fleet. Since subc-protocol 0.34 it carries no project: a route's project comes only
    // from a session scope, and the CLI opens no scope.
    //
    // Worth stating once at the only place this crate builds one: every field here is
    // client-supplied and unattested, per the normative comment on the type. Nothing
    // downstream may grant authority on them, and claustrum does not. The vault reads one
    // field, `harness`, and only to withdraw authority: on a route whose principal the
    // daemon attested as `reserved:callosum`, a harness starting `fed-` marks a call
    // forwarded from another computer, and the vault serves it with no principal. This
    // CLI binds as `Direct`, so its harness is never read.
    let identity = BindIdentity::new(harness, session);
    // Deliberately no `consumer_identity`. The CLI is never a supervised module, and a
    // shell spawned by one inherits that module's SUBC_MODULE_ID and launch nonce;
    // copying them here (as subc's client libraries do by default) would open this
    // route as that module. Nothing on this path reads those variables.
    let frame = control_request(
        2,
        json!({ "op": "route.open", "target": target, "identity": identity }),
    );
    write_frame(&mut stream, &frame)
        .await
        .map_err(|e| format!("write route.open: {e}"))?;
    let response = read_control_response(&mut stream, 2).await?;
    if response.header.ty == FrameType::Error {
        return Err(error_reason(&response.body));
    }
    let value: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    let channel = value["route_channel"]
        .as_u64()
        .and_then(|channel| u16::try_from(channel).ok())
        .ok_or_else(|| "route.open returned no route_channel".to_string())?;
    let epoch = value["route_epoch"]
        .as_u64()
        .and_then(|epoch| u32::try_from(epoch).ok())
        .ok_or_else(|| "route.open returned no route_epoch".to_string())?;
    Ok(OpenRoute {
        stream,
        channel,
        epoch,
    })
}

pub fn control_request(corr: u64, body: Value) -> Frame {
    Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).expect("JSON control request"),
    )
    .expect("valid control frame")
}

pub fn route_request(channel: u16, epoch: u32, corr: u64, body: Value) -> Frame {
    Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        serde_json::to_vec(&body).expect("JSON route request"),
    )
    .expect("valid route frame")
}

pub async fn read_control_response(stream: &mut TcpStream, corr: u64) -> Result<Frame, String> {
    read_route_response(stream, 0, 0, corr).await
}

pub async fn read_route_response(
    stream: &mut TcpStream,
    channel: u16,
    epoch: u32,
    corr: u64,
) -> Result<Frame, String> {
    read_route_response_with_timeout(stream, channel, epoch, corr, RPC_TIMEOUT).await
}

pub async fn read_route_response_with_timeout(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    channel: u16,
    epoch: u32,
    corr: u64,
    timeout: Duration,
) -> Result<Frame, String> {
    tokio::time::timeout(timeout, async {
        loop {
            let frame = read_frame(stream)
                .await
                .map_err(|e| format!("read: {e}"))?
                .ok_or_else(|| "connection closed".to_string())?;
            if frame.header.channel == channel
                && frame.header.epoch == epoch
                && frame.header.corr == corr
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            {
                return Ok(frame);
            }
        }
    })
    .await
    .map_err(|_| "response timed out".to_string())?
}

pub fn error_reason(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("message")
                .or_else(|| value.get("detail"))
                .and_then(Value::as_str)
                .map(String::from)
        })
        .unwrap_or_else(|| "module refused the operation".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn route_reply_must_match_channel_epoch_and_correlation() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut client = client.unwrap();
        let (mut server, _) = accepted.unwrap();
        for (channel, epoch, corr) in [(1, 3, 4), (2, 2, 4), (2, 3, 5), (2, 3, 4)] {
            let frame = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                channel,
                epoch,
                corr,
                b"{}".to_vec(),
            )
            .unwrap();
            write_frame(&mut server, &frame).await.unwrap();
        }
        let reply = read_route_response(&mut client, 2, 3, 4).await.unwrap();
        assert_eq!(
            (reply.header.channel, reply.header.epoch, reply.header.corr),
            (2, 3, 4)
        );
    }

    fn catalog_with_entries(entries: Vec<Value>) -> Value {
        json!({ "modules": entries })
    }

    fn vault_entry(state: Option<&str>) -> Value {
        match state {
            None => json!({ "module_id": MODULE_ID }),
            Some(state) => json!({ "module_id": MODULE_ID, "state": state }),
        }
    }

    #[test]
    fn vault_without_state_counts_as_present_for_older_daemons() {
        let catalog = catalog_with_entries(vec![vault_entry(None)]);
        assert!(catalog_lists_running_module(&catalog));
    }

    #[test]
    fn vault_running_counts_as_present() {
        let catalog = catalog_with_entries(vec![vault_entry(Some("running"))]);
        assert!(catalog_lists_running_module(&catalog));
    }

    #[test]
    fn vault_stopped_counts_as_absent() {
        let catalog = catalog_with_entries(vec![vault_entry(Some("stopped"))]);
        assert!(!catalog_lists_running_module(&catalog));
    }

    #[test]
    fn vault_restarting_counts_as_absent() {
        let catalog = catalog_with_entries(vec![vault_entry(Some("restarting"))]);
        assert!(!catalog_lists_running_module(&catalog));
    }

    #[test]
    fn vault_unknown_state_counts_as_absent() {
        let catalog = catalog_with_entries(vec![vault_entry(Some("draining"))]);
        assert!(!catalog_lists_running_module(&catalog));
    }

    #[test]
    fn vault_not_listed_counts_as_absent() {
        let catalog = catalog_with_entries(vec![
            json!({ "module_id": "other-module", "state": "running" }),
        ]);
        assert!(!catalog_lists_running_module(&catalog));
    }
}
