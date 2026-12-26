use std::{io, path::Path, time::Duration};

use credentials_core::MODULE_ID;
use serde::Serialize;
use serde_json::{json, Value};
use subc_client_rs::ConsumerError;
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};

use claustrum_outbound::supervisor_catalog;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const RPC_TIMEOUT: Duration = Duration::from_secs(15);

pub trait RouteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RouteStream for T {}

/// A stream carrying subc frames after client authentication over either the
/// daemon's local endpoint or its loopback TCP endpoint.
pub type BoxedRouteStream = Box<dyn RouteStream>;

pub struct OpenRoute<S = TcpStream> {
    pub stream: S,
    pub channel: u16,
    pub epoch: u32,
}

async fn connect(connection_file_path: &Path) -> Result<TcpStream, String> {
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

/// Open only the connection file's local endpoint under our own subc framing.
///
/// Follows `subc-client-rs`'s local open: one owner-checked read yields both
/// `ConnectionInfo` and `local_endpoint` from the same file, the schema and wire
/// version are validated, the local stream is dialed with no fallback, and
/// `authenticate_client` proves the service with the file's transport key.
/// Errors use `subc-client-rs`'s `ConsumerError` so `NoEndpoint` (the file has
/// no `local_endpoint` key) is distinct from every real local failure.
pub async fn connect_local(connection_file_path: &Path) -> Result<BoxedRouteStream, ConsumerError> {
    let read = connection_file::read_for_client_with_local_endpoint(connection_file_path).map_err(
        |source| ConsumerError::ConnectionFile {
            path: connection_file_path.to_path_buf(),
            source,
        },
    )?;
    let endpoint = read
        .local_endpoint
        .ok_or_else(|| ConsumerError::NoEndpoint {
            path: connection_file_path.to_path_buf(),
        })?;
    let label = match &endpoint {
        connection_file::LocalEndpoint::Unix { path } => path.display().to_string(),
        connection_file::LocalEndpoint::Pipe { name } => name.clone(),
        _ => "unsupported local endpoint".to_owned(),
    };
    let connect_error = |source: io::Error| ConsumerError::Connect {
        path: connection_file_path.to_path_buf(),
        endpoint: label.clone(),
        source,
    };
    let mut stream = match tokio::time::timeout(CONNECT_TIMEOUT, open_local_stream(&endpoint)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(connect_error(error)),
        Err(_) => {
            return Err(connect_error(io::Error::new(
                io::ErrorKind::TimedOut,
                "connect timed out",
            )))
        }
    };
    authenticate_client(&mut stream, &read.info, CONNECT_TIMEOUT)
        .await
        .map_err(|source| ConsumerError::Auth {
            path: connection_file_path.to_path_buf(),
            endpoint: label,
            source,
        })?;
    Ok(stream)
}

async fn open_local_stream(
    endpoint: &connection_file::LocalEndpoint,
) -> io::Result<BoxedRouteStream> {
    match endpoint {
        #[cfg(unix)]
        connection_file::LocalEndpoint::Unix { path } => {
            Ok(Box::new(tokio::net::UnixStream::connect(path).await?))
        }
        #[cfg(windows)]
        connection_file::LocalEndpoint::Pipe { name } => Ok(Box::new(
            tokio::net::windows::named_pipe::ClientOptions::new().open(name)?,
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported local endpoint kind",
        )),
    }
}

/// Connect over the connection file's local endpoint when it names one, and over
/// loopback TCP only when the file has no local endpoint at all.
///
/// A local endpoint that refuses a connection, fails authentication or fails
/// the owner or version checks never falls back to TCP: only `NoEndpoint` does.
/// A local connection lets the service name this process to polkit from kernel
/// socket peer credentials even when this process is non-dumpable, whereas on
/// loopback TCP a non-dumpable client's `/proc` entries cannot be read.
pub async fn connect_local_or_tcp(connection_file_path: &Path) -> Result<BoxedRouteStream, String> {
    match connect_local(connection_file_path).await {
        Ok(stream) => Ok(stream),
        Err(ConsumerError::NoEndpoint { .. }) => connect(connection_file_path)
            .await
            .map(|stream| Box::new(stream) as BoxedRouteStream),
        Err(error) => Err(error.to_string()),
    }
}

/// The strict presence of one module: the reply must be a `Response` with a
/// `modules` array.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub async fn catalog_module_presence<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    module_id: &str,
) -> Result<ModulePresence, String> {
    let response = read_catalog_response(stream).await?;
    if response.header.ty != FrameType::Response {
        return Err("catalog.list was refused".into());
    }
    let value: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    let modules = supervisor_catalog::modules(&value)
        .ok_or_else(|| "catalog.list returned no modules array".to_string())?;
    Ok(module_presence(modules, module_id))
}

/// The vault's presence from one permissive `catalog.list` read: an `Error`
/// frame with a decodable body still counts, and a missing `modules` array
/// reads as absent.
pub async fn catalog_vault_presence<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<ModulePresence, String> {
    let response = read_catalog_response(stream).await?;
    let value: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    Ok(supervisor_catalog::modules(&value)
        .map(|modules| module_presence(modules, MODULE_ID))
        .unwrap_or(ModulePresence::Absent))
}

async fn read_catalog_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<Frame, String> {
    let frame = control_request(1, json!({ "op": "catalog.list" }));
    write_frame(stream, &frame)
        .await
        .map_err(|e| format!("write catalog.list: {e}"))?;
    read_control_response(stream, 1).await
}

/// What a `catalog.list` entry says about one module. `Restarting` covers both
/// `restarting` and `starting`: the daemon still holds the module's
/// single-writer lease, but the module is not serving routes yet. Callers must
/// refuse with a try-again message instead of falling back to the offline
/// lease path, which the draining module still holds and would refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModulePresence {
    /// No entry, a state that never serves (stopped, failed, disabled), an
    /// unknown state, or a state member that is not a string.
    Absent,
    /// `running`, or no `state` on an older daemon.
    Present,
    /// `restarting` or `starting`.
    Restarting,
}

fn module_presence(modules: &[Value], module_id: &str) -> ModulePresence {
    for module in modules {
        if supervisor_catalog::module_id(module) != Some(module_id) {
            continue;
        }
        // Match the member first: a present-but-undecodable `state` (for
        // example a number) is not an older daemon omitting the member, and
        // counts as absent just like an unknown string.
        return match module.get("state") {
            None => ModulePresence::Present,
            Some(state) => match state.as_str() {
                Some("running") => ModulePresence::Present,
                Some("restarting") | Some("starting") => ModulePresence::Restarting,
                _ => ModulePresence::Absent,
            },
        };
    }
    ModulePresence::Absent
}

pub async fn open_route<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    module_id: &str,
    harness: &str,
    session: &str,
) -> Result<OpenRoute<S>, String> {
    let mut stream = stream;
    let target = RouteTarget::ManagementSurface {
        module_id: module_id.to_string(),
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

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub enum ManagementCallError {
    /// The request reached the daemon or module, which explicitly refused it.
    Refused {
        code: String,
        /// `detail.reason`, when the refusal names one.
        reason: Option<String>,
    },
    /// The request may have reached the module, but no decodable reply confirmed its outcome.
    Indeterminate,
    /// The module could not have received this request: no complete request was sent.
    Unavailable,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub struct ManagementRoute<S = TcpStream> {
    route: Option<OpenRoute<S>>,
    next_corr: u64,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
impl<S: AsyncRead + AsyncWrite + Unpin> ManagementRoute<S> {
    pub async fn open(stream: S, module_id: &str) -> Result<Self, ManagementCallError> {
        let route = open_route(stream, module_id, "ck-auth", "recover")
            .await
            .map_err(|_| ManagementCallError::Unavailable)?;
        if route.channel == 0 || route.epoch == 0 {
            return Err(ManagementCallError::Unavailable);
        }
        Ok(Self {
            route: Some(route),
            next_corr: 3,
        })
    }

    pub fn into_stream(self) -> Option<S> {
        self.route.map(|route| route.stream)
    }

    pub async fn call(
        &mut self,
        method: &str,
        params: impl Serialize,
        timeout: Duration,
    ) -> Result<Value, ManagementCallError> {
        let route = self
            .route
            .as_mut()
            .ok_or(ManagementCallError::Unavailable)?;
        let corr = self.next_corr;
        self.next_corr = corr
            .checked_add(1)
            .ok_or(ManagementCallError::Unavailable)?;
        #[derive(Serialize)]
        struct Call<'a, P> {
            method: &'a str,
            params: P,
        }
        let frame = route_request(route.channel, route.epoch, corr, Call { method, params });
        let written = write_frame(&mut route.stream, &frame).await;
        drop(frame);
        if written.is_err() {
            self.route = None;
            return Err(ManagementCallError::Unavailable);
        }
        let response = match read_route_response_with_timeout(
            &mut route.stream,
            route.channel,
            route.epoch,
            corr,
            timeout,
        )
        .await
        {
            Ok(response) => response,
            Err(_) => {
                // A failed read can leave the stream partway through a frame.
                self.route = None;
                return Err(ManagementCallError::Indeterminate);
            }
        };
        if response.header.ty == FrameType::Error {
            let body = serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null);
            let code = body["code"].as_str().map_or_else(
                || {
                    let mut reason = error_reason(&response.body);
                    if let Some(end) = reason.find(['/', ':']) {
                        reason.truncate(end);
                    }
                    reason
                },
                str::to_owned,
            );
            let reason = body["detail"]["reason"].as_str().map(str::to_owned);
            return Err(ManagementCallError::Refused { code, reason });
        }
        serde_json::from_slice(&response.body).map_err(|_| ManagementCallError::Indeterminate)
    }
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

pub fn route_request(channel: u16, epoch: u32, corr: u64, body: impl Serialize) -> Frame {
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

pub async fn read_control_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    corr: u64,
) -> Result<Frame, String> {
    read_route_response(stream, 0, 0, corr).await
}

pub async fn read_route_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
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
pub(crate) mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    pub(crate) async fn loopback_streams() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (client.unwrap(), accepted.unwrap().0)
    }

    pub(crate) async fn read_request(stream: &mut TcpStream, channel: u16, epoch: u32) -> Frame {
        let frame = tokio::time::timeout(RPC_TIMEOUT, read_frame(stream))
            .await
            .expect("request timed out")
            .unwrap()
            .expect("connection closed before request");
        assert_eq!(frame.header.ty, FrameType::Request);
        assert_eq!((frame.header.channel, frame.header.epoch), (channel, epoch));
        frame
    }

    pub(crate) async fn reply(stream: &mut TcpStream, request: &Frame, ty: FrameType, body: &[u8]) {
        let frame = Frame::build(
            ty,
            Flags::new(false, Priority::Interactive, false),
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            body.to_vec(),
        )
        .unwrap();
        write_frame(stream, &frame).await.unwrap();
    }

    pub(crate) async fn assert_closed_without_frame(stream: &mut TcpStream) {
        assert!(tokio::time::timeout(RPC_TIMEOUT, read_frame(stream))
            .await
            .expect("connection did not close")
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn route_reply_must_match_channel_epoch_and_correlation() {
        let (mut client, mut server) = loopback_streams().await;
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

    async fn read_catalog_request(server: &mut TcpStream) -> Frame {
        let request = read_request(server, 0, 0).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({ "op": "catalog.list" })
        );
        request
    }

    async fn strict_catalog_presence(
        module_id: &str,
        ty: FrameType,
        body: &[u8],
    ) -> Result<ModulePresence, String> {
        let (mut client, mut server) = loopback_streams().await;
        let (result, ()) = tokio::join!(catalog_module_presence(&mut client, module_id), async {
            let request = read_catalog_request(&mut server).await;
            reply(&mut server, &request, ty, body).await;
        });
        result
    }

    #[tokio::test]
    async fn strict_catalog_checks_the_requested_module_and_state() {
        let body = br#"{"modules":[{"module_id":"engram","state":"running"},
            {"module_id":"claustrum","state":"stopped"},{"module_id":"legacy"}]}"#;
        for (module_id, expected) in [
            ("engram", ModulePresence::Present),
            (MODULE_ID, ModulePresence::Absent),
            ("legacy", ModulePresence::Present),
            ("missing", ModulePresence::Absent),
        ] {
            assert_eq!(
                strict_catalog_presence(module_id, FrameType::Response, body).await,
                Ok(expected)
            );
        }
    }

    #[tokio::test]
    async fn strict_catalog_rejects_error_frames_and_malformed_bodies() {
        for (ty, body) in [
            (
                FrameType::Error,
                br#"{"modules":[{"module_id":"engram"}]}"#.as_slice(),
            ),
            (FrameType::Response, b"not JSON".as_slice()),
            (FrameType::Response, b"[]".as_slice()),
            (FrameType::Response, b"{}".as_slice()),
            (FrameType::Response, br#"{"modules":{}}"#.as_slice()),
        ] {
            assert!(
                strict_catalog_presence("engram", ty, body).await.is_err(),
                "accepted {ty:?} with body {body:?}"
            );
        }
    }

    #[tokio::test]
    async fn legacy_catalog_keeps_its_permissive_reply_handling() {
        for (ty, body, expected) in [
            (
                FrameType::Error,
                br#"{"modules":[{"module_id":"claustrum"}]}"#.as_slice(),
                ModulePresence::Present,
            ),
            (
                FrameType::Response,
                b"{}".as_slice(),
                ModulePresence::Absent,
            ),
        ] {
            let (mut client, mut server) = loopback_streams().await;
            let (result, ()) = tokio::join!(catalog_vault_presence(&mut client), async {
                let request = read_catalog_request(&mut server).await;
                reply(&mut server, &request, ty, body).await;
            });
            assert_eq!(result, Ok(expected));
        }
    }

    #[tokio::test]
    async fn strict_catalog_without_a_reply_is_unavailable() {
        let (mut client, mut server) = loopback_streams().await;
        let (result, ()) = tokio::join!(catalog_module_presence(&mut client, "engram"), async {
            read_catalog_request(&mut server).await;
            tokio::time::pause();
        });
        assert_eq!(result, Err("response timed out".into()));
    }

    async fn management_open(
        ty: FrameType,
        body: &[u8],
    ) -> (Result<ManagementRoute, ManagementCallError>, TcpStream) {
        let (client, mut server) = loopback_streams().await;
        let (route, ()) = tokio::join!(ManagementRoute::open(client, "engram"), async {
            let request = read_request(&mut server, 0, 0).await;
            let value: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(value["op"], "route.open");
            assert_eq!(
                value["target"],
                json!({ "kind": "management_surface", "module_id": "engram" })
            );
            assert_eq!(value["identity"]["harness"], "ck-auth");
            assert_eq!(value["identity"]["session"], "recover");
            assert!(value.get("consumer_identity").is_none());
            reply(&mut server, &request, ty, body).await;
        });
        (route, server)
    }

    pub(crate) async fn opened_management_route() -> (ManagementRoute<BoxedRouteStream>, TcpStream)
    {
        let (client, mut server) = loopback_streams().await;
        let (route, ()) = tokio::join!(
            ManagementRoute::open(Box::new(client) as BoxedRouteStream, "engram"),
            async {
                let request = read_request(&mut server, 0, 0).await;
                let value: Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(value["op"], "route.open");
                assert_eq!(
                    value["target"],
                    json!({ "kind": "management_surface", "module_id": "engram" })
                );
                assert_eq!(value["identity"]["harness"], "ck-auth");
                assert_eq!(value["identity"]["session"], "recover");
                assert!(value.get("consumer_identity").is_none());
                reply(
                    &mut server,
                    &request,
                    FrameType::Response,
                    br#"{"route_channel":7,"route_epoch":3}"#,
                )
                .await;
            }
        );
        (route.unwrap(), server)
    }

    #[tokio::test]
    async fn management_calls_use_the_opened_channel_and_fresh_correlations() {
        let (mut route, mut server) = opened_management_route().await;
        let (result, first) = tokio::join!(
            route.call("backup.computers", json!({}), RPC_TIMEOUT),
            async {
                let request = read_request(&mut server, 7, 3).await;
                assert_eq!(
                    serde_json::from_slice::<Value>(&request.body).unwrap(),
                    json!({ "method": "backup.computers", "params": {} })
                );
                reply(
                    &mut server,
                    &request,
                    FrameType::Response,
                    br#"{"items":[]}"#,
                )
                .await;
                request
            }
        );
        assert_eq!(result, Ok(json!({ "items": [] })));

        let params = json!({ "computer": "test-computer" });
        let (result, ()) = tokio::join!(
            route.call("backup.list", params.clone(), RPC_TIMEOUT),
            async {
                let request = read_request(&mut server, 7, 3).await;
                assert_ne!(request.header.corr, first.header.corr);
                assert_eq!(
                    serde_json::from_slice::<Value>(&request.body).unwrap(),
                    json!({ "method": "backup.list", "params": params })
                );
                reply(
                    &mut server,
                    &first,
                    FrameType::Response,
                    br#"{"stale":true}"#,
                )
                .await;
                reply(
                    &mut server,
                    &request,
                    FrameType::Response,
                    br#"{"items":[],"nextCursor":"next"}"#,
                )
                .await;
            }
        );
        assert_eq!(result, Ok(json!({ "items": [], "nextCursor": "next" })));
    }

    #[tokio::test]
    async fn management_error_frames_return_only_the_refusal_code() {
        let (mut route, mut server) = opened_management_route().await;
        for (body, code) in [
            (
                br#"{"message":"approval_declined/permanent: ignored"}"#.as_slice(),
                "approval_declined",
            ),
            (
                br#"{"detail":"account_jwt_required: ignored/ignored"}"#.as_slice(),
                "account_jwt_required",
            ),
            (
                br#"{"message":"recovery_key_wrong"}"#.as_slice(),
                "recovery_key_wrong",
            ),
            (
                br#"{"code":"recovery:refused/explicit","message":"not the code"}"#.as_slice(),
                "recovery:refused/explicit",
            ),
            (b"not JSON".as_slice(), "module refused the operation"),
        ] {
            let (result, ()) = tokio::join!(
                route.call("engram.recover", json!({}), RPC_TIMEOUT),
                async {
                    let request = read_request(&mut server, 7, 3).await;
                    reply(&mut server, &request, FrameType::Error, body).await;
                }
            );
            assert_eq!(
                result,
                Err(ManagementCallError::Refused {
                    code: code.into(),
                    reason: None,
                })
            );
        }
    }

    #[tokio::test]
    async fn management_refusals_use_recorded_engram_codes() {
        let fixtures = [
            (
                "samples.json",
                include_str!("../../../credentials-module/tests/fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/samples.json"),
            ),
            (
                "restore-run.json",
                include_str!("../../../credentials-module/tests/fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/restore-run.json"),
            ),
        ];
        let (mut route, mut server) = opened_management_route().await;
        for (file, fixture) in fixtures {
            let fixture: Value = serde_json::from_str(fixture).unwrap();
            let samples = fixture["samples"].as_object().unwrap();
            let mut errors = samples
                .iter()
                .filter(|(_, sample)| sample["frame"] == "error")
                .peekable();
            assert!(errors.peek().is_some(), "{file} must contain error replies");
            for (name, sample) in errors {
                let expected_code = sample["reply"]["code"].as_str().unwrap();
                let method = sample["method"]
                    .as_str()
                    .or_else(|| sample["request"]["method"].as_str())
                    .unwrap();
                let body = serde_json::to_vec(&sample["reply"]).unwrap();
                let (result, ()) =
                    tokio::join!(route.call(method, json!({}), RPC_TIMEOUT), async {
                        let request = read_request(&mut server, 7, 3).await;
                        reply(&mut server, &request, FrameType::Error, &body).await;
                    });
                assert_eq!(
                    result,
                    Err(ManagementCallError::Refused {
                        code: expected_code.into(),
                        reason: sample["reply"]["detail"]["reason"]
                            .as_str()
                            .map(str::to_owned),
                    }),
                    "{file}: {name}"
                );
            }
        }
    }

    #[tokio::test]
    async fn management_undecodable_reply_is_indeterminate() {
        let (mut route, mut server) = opened_management_route().await;
        let (result, ()) = tokio::join!(
            route.call("engram.recover", json!({}), RPC_TIMEOUT),
            async {
                let request = read_request(&mut server, 7, 3).await;
                reply(&mut server, &request, FrameType::Response, b"not JSON").await;
            }
        );
        assert_eq!(result, Err(ManagementCallError::Indeterminate));
    }

    #[tokio::test]
    async fn management_disconnect_after_dispatch_is_indeterminate() {
        let (mut route, mut server) = opened_management_route().await;
        let (result, ()) = tokio::join!(
            route.call("engram.recover", json!({}), RPC_TIMEOUT),
            async {
                read_request(&mut server, 7, 3).await;
                drop(server);
            }
        );
        assert_eq!(result, Err(ManagementCallError::Indeterminate));
    }

    #[tokio::test]
    async fn management_reply_deadline_is_indeterminate_and_closes_the_route() {
        let (mut route, mut server) = opened_management_route().await;
        let (result, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(2),
                route.call("engram.recover", json!({}), Duration::from_secs(1))
            ),
            async {
                read_request(&mut server, 7, 3).await;
                tokio::time::pause();
            },
        );
        assert_eq!(result.unwrap(), Err(ManagementCallError::Indeterminate));
        // Socket EOF arrives in real time, so a paused clock can fire the watchdog first.
        tokio::time::resume();
        assert_closed_without_frame(&mut server).await;
        assert_eq!(
            route.call("engram.recover", json!({}), RPC_TIMEOUT).await,
            Err(ManagementCallError::Unavailable)
        );
    }

    #[tokio::test]
    async fn management_route_open_failure_is_unavailable() {
        for (ty, body) in [
            (FrameType::Error, br#"{"message":"not serving"}"#.as_slice()),
            (
                FrameType::Response,
                br#"{"route_channel":0,"route_epoch":0}"#.as_slice(),
            ),
        ] {
            let (route, _) = management_open(ty, body).await;
            assert!(matches!(route, Err(ManagementCallError::Unavailable)));
        }
    }

    #[tokio::test]
    async fn management_write_failure_is_unavailable() {
        let (mut route, mut server) = opened_management_route().await;
        route
            .route
            .as_mut()
            .unwrap()
            .stream
            .shutdown()
            .await
            .unwrap();
        assert_eq!(
            route.call("engram.recover", json!({}), RPC_TIMEOUT).await,
            Err(ManagementCallError::Unavailable)
        );
        assert_closed_without_frame(&mut server).await;
    }

    fn vault_entry(state: Option<&str>) -> Value {
        match state {
            None => json!({ "module_id": MODULE_ID }),
            Some(state) => json!({ "module_id": MODULE_ID, "state": state }),
        }
    }

    fn presence_of(entries: Vec<Value>) -> ModulePresence {
        module_presence(&entries, MODULE_ID)
    }

    #[test]
    fn vault_without_state_counts_as_present_for_older_daemons() {
        assert_eq!(
            presence_of(vec![vault_entry(None)]),
            ModulePresence::Present
        );
    }

    #[test]
    fn vault_running_counts_as_present() {
        assert_eq!(
            presence_of(vec![vault_entry(Some("running"))]),
            ModulePresence::Present
        );
    }

    #[test]
    fn vault_stopped_counts_as_absent() {
        assert_eq!(
            presence_of(vec![vault_entry(Some("stopped"))]),
            ModulePresence::Absent
        );
    }

    #[test]
    fn vault_restarting_reads_as_restarting() {
        assert_eq!(
            presence_of(vec![vault_entry(Some("restarting"))]),
            ModulePresence::Restarting
        );
    }

    #[test]
    fn vault_starting_reads_as_restarting() {
        assert_eq!(
            presence_of(vec![vault_entry(Some("starting"))]),
            ModulePresence::Restarting
        );
    }

    #[test]
    fn vault_stopped_failed_and_disabled_count_as_absent() {
        for state in ["stopped", "failed", "disabled"] {
            assert_eq!(
                presence_of(vec![vault_entry(Some(state))]),
                ModulePresence::Absent,
                "state {state}"
            );
        }
    }

    #[test]
    fn vault_restarting_or_starting_is_detected_for_the_try_again_refusal() {
        for (state, expected) in [
            (None, ModulePresence::Present),
            (Some("running"), ModulePresence::Present),
            (Some("restarting"), ModulePresence::Restarting),
            (Some("starting"), ModulePresence::Restarting),
            (Some("stopped"), ModulePresence::Absent),
            (Some("failed"), ModulePresence::Absent),
            (Some("disabled"), ModulePresence::Absent),
            (Some("draining"), ModulePresence::Absent),
        ] {
            let modules = vec![vault_entry(state)];
            assert_eq!(
                module_presence(&modules, MODULE_ID),
                expected,
                "state {state:?}"
            );
        }
        assert_eq!(
            module_presence(
                &[json!({ "module_id": "other-module", "state": "running" })],
                MODULE_ID
            ),
            ModulePresence::Absent
        );
    }

    /// The `catalog-state-v1` drain recording replays through the same helpers
    /// the CLI decides on: running, restarting (accepting drain and after
    /// cutoff) and running again. Both `restarting` replies read as
    /// present-but-restarting — a list reader cannot tell from the entry
    /// whether the old registration still accepts routes.
    #[test]
    fn vendored_restart_drain_reads_as_present_but_restarting() {
        for (name, body, expected) in [
            (
                "running",
                include_str!(
                    "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.running.reply.json"
                ),
                ModulePresence::Present,
            ),
            (
                "accepting",
                include_str!(
                    "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.accepting.reply.json"
                ),
                ModulePresence::Restarting,
            ),
            (
                "warming",
                include_str!(
                    "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.warming.reply.json"
                ),
                ModulePresence::Restarting,
            ),
            (
                "replaced",
                include_str!(
                    "../../../credentials-module/tests/fixtures/catalog-state-v1/catalog-list.replaced.reply.json"
                ),
                ModulePresence::Present,
            ),
        ] {
            let catalog: Value = serde_json::from_str(body).unwrap();
            let modules = catalog["modules"].as_array().unwrap();
            assert_eq!(
                module_presence(modules, "sample-reader"),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn vault_unknown_state_counts_as_absent() {
        assert_eq!(
            presence_of(vec![vault_entry(Some("draining"))]),
            ModulePresence::Absent
        );
    }

    #[test]
    fn vault_non_string_state_counts_as_absent() {
        for modules in [
            vec![json!({ "module_id": MODULE_ID, "state": 5 })],
            vec![json!({ "module_id": MODULE_ID, "state": true })],
            vec![json!({ "module_id": MODULE_ID, "state": null })],
        ] {
            assert_eq!(module_presence(&modules, MODULE_ID), ModulePresence::Absent);
        }
    }

    #[test]
    fn vault_not_listed_counts_as_absent() {
        assert_eq!(
            presence_of(vec![
                json!({ "module_id": "other-module", "state": "running" }),
            ]),
            ModulePresence::Absent
        );
    }

    use std::path::PathBuf;
    use subc_transport::{authenticate_server, ConnectionInfo};
    use tokio::net::TcpListener;

    static SOCKET_DIR_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    /// Short temp dir so socket paths fit macOS's and Linux's `sun_path` limits.
    pub(crate) struct SocketTestDir(PathBuf);

    impl SocketTestDir {
        pub(crate) fn new(tag: &str) -> Self {
            let seq = SOCKET_DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("ckrt-{tag}-{}-{seq}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for SocketTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn test_connection_info(port: u16) -> ConnectionInfo {
        ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![connection_file::Endpoint {
                host: "127.0.0.1".into(),
                port,
            }],
            key: vec![7; 32],
            daemon_id: [3; 16],
            pid: std::process::id(),
            daemon_ver: "test-daemon".into(),
        }
    }

    /// Real subc server handshake plus `catalog.list` replies naming only Engram
    /// as running (so `claustrum` reads absent and `engram` reads present).
    pub(crate) async fn serve_catalog_requests<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        info: &ConnectionInfo,
        requests: usize,
    ) {
        authenticate_server(
            stream,
            &info.key,
            &info.daemon_id,
            &info.daemon_ver,
            RPC_TIMEOUT,
        )
        .await
        .expect("stand-in server handshake");
        for _ in 0..requests {
            let frame = read_frame(stream)
                .await
                .expect("read catalog.list frame")
                .expect("client keeps connection open until reply");
            assert_eq!(
                serde_json::from_slice::<Value>(&frame.body).unwrap(),
                json!({ "op": "catalog.list" })
            );
            let reply = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Passive, false),
                0,
                0,
                frame.header.corr,
                serde_json::to_vec(&json!({
                    "modules": [{ "module_id": "engram", "state": "running" }]
                }))
                .unwrap(),
            )
            .unwrap();
            write_frame(stream, &reply).await.unwrap();
        }
    }

    pub(crate) fn assert_tcp_not_dialed(listener: &TcpListener) {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(listener.poll_accept(&mut cx), std::task::Poll::Pending),
            "TCP endpoint must not have been dialed"
        );
    }

    #[cfg(unix)]
    fn assert_unix_not_accepted(listener: &tokio::net::UnixListener) {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(listener.poll_accept(&mut cx), std::task::Poll::Pending),
            "Unix endpoint must not have been dialed"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_local_or_tcp_uses_local_when_present() {
        let dir = SocketTestDir::new("prefers-local");
        let sock_path = dir.path().join("l.sock");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unix = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let info = test_connection_info(tcp.local_addr().unwrap().port());
        let conn_file = dir.path().join("conn.json");
        connection_file::write_atomic_with_local_endpoint(
            &conn_file,
            &info,
            Some(&connection_file::LocalEndpoint::Unix {
                path: sock_path.clone(),
            }),
        )
        .unwrap();

        let server_info = info.clone();
        let unix_server = tokio::spawn(async move {
            let (mut stream, _) = unix.accept().await.unwrap();
            serve_catalog_requests(&mut stream, &server_info, 1).await;
        });

        let mut stream = connect_local_or_tcp(&conn_file).await.unwrap();
        assert_eq!(
            catalog_module_presence(&mut stream, "engram").await,
            Ok(ModulePresence::Present)
        );
        drop(stream);
        unix_server.await.unwrap();
        assert_tcp_not_dialed(&tcp);

        // Control: the TCP endpoint in the same file works, so leaving it alone was a choice.
        let tcp_server = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            serve_catalog_requests(&mut stream, &info, 1).await;
        });
        let mut tcp_stream = connect(&conn_file).await.unwrap();
        assert_eq!(
            catalog_module_presence(&mut tcp_stream, "engram").await,
            Ok(ModulePresence::Present)
        );
        drop(tcp_stream);
        tcp_server.await.unwrap();
    }

    #[tokio::test]
    async fn connect_local_or_tcp_falls_back_to_tcp_only_on_no_endpoint() {
        let dir = SocketTestDir::new("no-endpoint");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let info = test_connection_info(tcp.local_addr().unwrap().port());
        let conn_file = dir.path().join("conn.json");
        connection_file::write_atomic(&conn_file, &info).unwrap();

        // Only a file without `local_endpoint` produces ConsumerError::NoEndpoint.
        match connect_local(&conn_file).await {
            Err(ConsumerError::NoEndpoint { path }) => assert_eq!(path, conn_file),
            _ => panic!("expected ConsumerError::NoEndpoint for file without local_endpoint"),
        }
        assert_tcp_not_dialed(&tcp);

        let server_info = info.clone();
        let tcp_server = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            serve_catalog_requests(&mut stream, &server_info, 1).await;
        });
        let mut stream = connect_local_or_tcp(&conn_file).await.unwrap();
        assert_eq!(
            catalog_module_presence(&mut stream, "engram").await,
            Ok(ModulePresence::Present)
        );
        drop(stream);
        tcp_server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_local_or_tcp_never_falls_back_on_refused_local_endpoint() {
        let dir = SocketTestDir::new("local-refused");
        let sock_path = dir.path().join("closed.sock");
        let unix = tokio::net::UnixListener::bind(&sock_path).unwrap();
        // Close the listener but leave the socket file so connect fails with ECONNREFUSED.
        drop(unix);

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let info = test_connection_info(tcp.local_addr().unwrap().port());
        let conn_file = dir.path().join("conn.json");
        connection_file::write_atomic_with_local_endpoint(
            &conn_file,
            &info,
            Some(&connection_file::LocalEndpoint::Unix { path: sock_path }),
        )
        .unwrap();

        assert!(matches!(
            connect_local(&conn_file).await,
            Err(ConsumerError::Connect { .. })
        ));
        assert!(
            connect_local_or_tcp(&conn_file).await.is_err(),
            "refused local endpoint must surface an error, not TCP fallback"
        );
        assert_tcp_not_dialed(&tcp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_local_or_tcp_never_falls_back_on_untrusted_connection_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use subc_transport::ConnectionFileError;

        let dir = SocketTestDir::new("untrusted-file");
        let sock_path = dir.path().join("l.sock");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unix = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let info = test_connection_info(tcp.local_addr().unwrap().port());

        // Group-readable connection file fails the owner-only permission check.
        let perms_file = dir.path().join("group-readable.json");
        connection_file::write_atomic_with_local_endpoint(
            &perms_file,
            &info,
            Some(&connection_file::LocalEndpoint::Unix { path: sock_path }),
        )
        .unwrap();
        std::fs::set_permissions(&perms_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            connect_local(&perms_file).await,
            Err(ConsumerError::ConnectionFile {
                source: ConnectionFileError::InsecurePermissions { .. },
                ..
            })
        ));
        assert!(connect_local_or_tcp(&perms_file).await.is_err());
        assert_tcp_not_dialed(&tcp);
        assert_unix_not_accepted(&unix);

        // Foreign-owned connection file fails the owner uid check.
        let current_uid = subc_os::effective_uid();
        let foreign_file = if current_uid == 0 {
            let path = dir.path().join("foreign-owned.json");
            connection_file::write_atomic(&path, &info).unwrap();
            std::os::unix::fs::chown(&path, Some(65_534), None).unwrap();
            assert_ne!(std::fs::metadata(&path).unwrap().uid(), current_uid);
            path
        } else {
            ["/etc/passwd", "/etc/hostname"]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.uid() != current_uid))
                .expect("host has a root-owned regular file for the foreign-owner case")
        };
        assert!(matches!(
            connect_local(&foreign_file).await,
            Err(ConsumerError::ConnectionFile {
                source: ConnectionFileError::Invalid { ref reason },
                ..
            }) if reason.contains("owned by uid")
        ));
        assert!(connect_local_or_tcp(&foreign_file).await.is_err());
        assert_tcp_not_dialed(&tcp);
        assert_unix_not_accepted(&unix);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_dumpable_process_is_observed_as_unix_socket_peer() {
        const CHILD_ENV: &str = "CK_ROUTE_LOCAL_PEER_TEST_CHILD";
        // Exact libtest filter name (no crate-name prefix in binary unit tests).
        const TEST_NAME: &str =
            "route_client::tests::non_dumpable_process_is_observed_as_unix_socket_peer";
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};

        if let Ok(sock) = std::env::var(CHILD_ENV) {
            // Same hardening `ck-auth`'s main applies before connecting.
            credentials_core::harden_process().expect("child harden_process");
            let mut stream = UnixStream::connect(&sock).expect("child unix connect");
            stream.write_all(b"r").unwrap();
            let mut done = [0u8; 1];
            stream.read_exact(&mut done).unwrap();
            assert_eq!(done, [b'd']);
            return;
        }

        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                }
                let _ = self.0.wait();
            }
        }

        let dir = SocketTestDir::new("nd-peer");
        let sock_path = dir.path().join("p.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let mut child = ChildGuard(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env(CHILD_ENV, &sock_path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn hardening child"),
        );

        // Bound the accept wait with an accept thread so a child that failed to
        // start (for example a test-name mismatch) fails fast instead of hanging.
        let listener2 = listener.try_clone().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(listener2.accept());
        });
        let mut accepted = match rx.recv_timeout(std::time::Duration::from_secs(20)) {
            Ok(Ok((stream, _))) => stream,
            Ok(Err(error)) => panic!("accept failed: {error}"),
            Err(_) => {
                let _ = child.0.kill();
                let _ = child.0.wait();
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut out) = child.0.stdout.take() {
                    let _ = out.read_to_string(&mut stdout);
                }
                if let Some(mut err) = child.0.stderr.take() {
                    let _ = err.read_to_string(&mut stderr);
                }
                panic!("child never connected; child stdout: {stdout} stderr: {stderr}");
            }
        };
        let mut ready = [0u8; 1];
        accepted
            .read_exact(&mut ready)
            .expect("read child ready byte");
        assert_eq!(ready, [b'r']);

        let observation = subc_os::local_peer::observe_unix_peer(&accepted);
        match observation {
            subc_os::local_peer::ObservedPeer::Observed(o) => {
                assert_eq!(
                    o.pid,
                    child.0.id(),
                    "local peer must name the non-dumpable child"
                );
                assert_eq!(
                    o.user,
                    subc_os::local_peer::PeerUser::Uid(subc_os::effective_uid())
                );
            }
            other => panic!("expected Observed peer for non-dumpable child, got {other:?}"),
        }
        let captured = subc_os::local_peer::capture_unix_peer(&accepted);
        let socket_peer = captured
            .linux_socket_peer()
            .expect("Linux Unix socket peer has kernel credentials");
        assert_eq!(socket_peer.pid(), child.0.id());
        assert_eq!(socket_peer.uid(), subc_os::effective_uid());
        assert!(
            socket_peer.pidfd().is_some(),
            "SO_PEERPIDFD handle must be held"
        );

        // Positive control while child is still alive (pid not reaped yet): its
        // executable link must already be unreadable to this non-root same-uid parent,
        // proving `harden_process` really made the child non-dumpable.
        assert!(child.0.try_wait().unwrap().is_none(), "child exited early");
        if subc_os::effective_uid() != 0 {
            assert!(std::fs::read_link(format!("/proc/{}/exe", child.0.id())).is_err());
        }

        accepted.write_all(b"d").unwrap();
        drop(accepted);
        let status = child.0.wait().expect("wait for child");
        assert!(status.success(), "child failed: {status}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn connect_local_or_tcp_uses_named_pipe_and_never_falls_back_on_pipe_failure() {
        use tokio::net::windows::named_pipe::ServerOptions;
        let dir = SocketTestDir::new("pipe");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let info = test_connection_info(tcp.local_addr().unwrap().port());
        let pipe_name = format!(r"\\.\pipe\ckrt-{}-pipe", std::process::id());

        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)
            .unwrap();
        let conn_file = dir.path().join("conn.json");
        connection_file::write_atomic_with_local_endpoint(
            &conn_file,
            &info,
            Some(&connection_file::LocalEndpoint::Pipe {
                name: pipe_name.clone(),
            }),
        )
        .unwrap();
        let server_info = info.clone();
        let pipe_server = tokio::spawn(async move {
            let mut server = server;
            server.connect().await.unwrap();
            serve_catalog_requests(&mut server, &server_info, 1).await;
        });

        let mut stream = connect_local_or_tcp(&conn_file).await.unwrap();
        assert_eq!(
            catalog_module_presence(&mut stream, "engram").await,
            Ok(ModulePresence::Present)
        );
        drop(stream);
        pipe_server.await.unwrap();
        assert_tcp_not_dialed(&tcp);

        // A pipe named in the file that cannot be opened is a Connect error, not NoEndpoint.
        let missing_pipe = format!(r"\\.\pipe\ckrt-{}-missing", std::process::id());
        connection_file::write_atomic_with_local_endpoint(
            &conn_file,
            &info,
            Some(&connection_file::LocalEndpoint::Pipe { name: missing_pipe }),
        )
        .unwrap();
        assert!(matches!(
            connect_local(&conn_file).await,
            Err(ConsumerError::Connect { .. })
        ));
        assert!(connect_local_or_tcp(&conn_file).await.is_err());
        assert_tcp_not_dialed(&tcp);
    }
}
