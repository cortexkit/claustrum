use std::{path::Path, time::Duration};

use credentials_core::MODULE_ID;
use serde::Serialize;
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

/// Test-only: the permissive vault check the online path used before the
/// restarting distinction. Production now reads [`catalog_vault_presence`].
#[cfg(test)]
async fn catalog_has_module(stream: &mut TcpStream) -> Result<bool, String> {
    let response = read_catalog_response(stream).await?;
    let value: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    Ok(catalog_lists_running_module(&value))
}

/// A failed or malformed catalog read is not evidence that a module is absent.
/// Test-only: the strict bool check recover used before the restarting
/// distinction. Production now reads [`catalog_module_presence`].
#[cfg(test)]
async fn catalog_has_running_module(
    stream: &mut TcpStream,
    module_id: &str,
) -> Result<bool, String> {
    let response = read_catalog_response(stream).await?;
    if response.header.ty != FrameType::Response {
        return Err("catalog.list was refused".into());
    }
    let value: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    let modules = value
        .get("modules")
        .and_then(Value::as_array)
        .ok_or_else(|| "catalog.list returned no modules array".to_string())?;
    Ok(modules_list_running_module(modules, module_id))
}

/// The strict presence of one module: the reply must be a `Response` with a
/// `modules` array, like [`catalog_has_running_module`].
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub async fn catalog_module_presence(
    stream: &mut TcpStream,
    module_id: &str,
) -> Result<ModulePresence, String> {
    let response = read_catalog_response(stream).await?;
    if response.header.ty != FrameType::Response {
        return Err("catalog.list was refused".into());
    }
    let value: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    let modules = value
        .get("modules")
        .and_then(Value::as_array)
        .ok_or_else(|| "catalog.list returned no modules array".to_string())?;
    Ok(module_presence(modules, module_id))
}

/// The vault's presence from one permissive `catalog.list` read: an `Error`
/// frame with a decodable body still counts, and a missing `modules` array
/// reads as absent, like [`catalog_has_module`].
pub async fn catalog_vault_presence(stream: &mut TcpStream) -> Result<ModulePresence, String> {
    let response = read_catalog_response(stream).await?;
    let value: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    Ok(value
        .get("modules")
        .and_then(Value::as_array)
        .map(|modules| module_presence(modules, MODULE_ID))
        .unwrap_or(ModulePresence::Absent))
}

async fn read_catalog_response(stream: &mut TcpStream) -> Result<Frame, String> {
    let frame = control_request(1, json!({ "op": "catalog.list" }));
    write_frame(stream, &frame)
        .await
        .map_err(|e| format!("write catalog.list: {e}"))?;
    read_control_response(stream, 1).await
}

/// Whether the parsed `catalog.list` reply lists the vault at all — `running`
/// (or no `state` on an older daemon), `restarting` or `starting`. The daemon
/// also lists modules that are not serving — stopped, failed, disabled — with
/// a `state` member. A `restarting` or `starting` vault counts as present so
/// the caller refuses with a try-again message instead of falling back to the
/// offline single-writer lease, which the draining vault still holds.
#[cfg(test)]
fn catalog_lists_running_module(catalog: &Value) -> bool {
    catalog["modules"]
        .as_array()
        .is_some_and(|modules| modules_list_running_module(modules, MODULE_ID))
}

/// What a `catalog.list` entry says about one module. `Restarting` covers both
/// `restarting` and `starting`: the daemon still holds the module's
/// single-writer lease, but the module is not serving routes yet. Callers must
/// refuse with a try-again message instead of falling back to the offline
/// lease path, which the draining module still holds and would refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModulePresence {
    /// No entry, or a state that never serves: stopped, failed, disabled, or
    /// an unknown state.
    Absent,
    /// `running`, or no `state` on an older daemon.
    Present,
    /// `restarting` or `starting`.
    Restarting,
}

fn module_presence(modules: &[Value], module_id: &str) -> ModulePresence {
    for module in modules {
        if module.get("module_id").and_then(Value::as_str) != Some(module_id) {
            continue;
        }
        return match module.get("state").and_then(Value::as_str) {
            None | Some("running") => ModulePresence::Present,
            Some("restarting") | Some("starting") => ModulePresence::Restarting,
            _ => ModulePresence::Absent,
        };
    }
    ModulePresence::Absent
}

#[cfg(test)]
fn modules_list_running_module(modules: &[Value], module_id: &str) -> bool {
    module_presence(modules, module_id) != ModulePresence::Absent
}

pub async fn open_route(
    stream: TcpStream,
    module_id: &str,
    harness: &str,
    session: &str,
) -> Result<OpenRoute, String> {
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
    Refused { code: String },
    /// The request may have reached the module, but no decodable reply confirmed its outcome.
    Indeterminate,
    /// The module could not have received this request: no complete request was sent.
    Unavailable,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub struct ManagementRoute {
    route: Option<OpenRoute>,
    next_corr: u64,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
impl ManagementRoute {
    pub async fn open(stream: TcpStream, module_id: &str) -> Result<Self, ManagementCallError> {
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

    pub fn into_stream(self) -> Option<TcpStream> {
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
            let code = serde_json::from_slice::<Value>(&response.body)
                .ok()
                .and_then(|body| body.get("code")?.as_str().map(str::to_owned))
                .unwrap_or_else(|| {
                    let mut reason = error_reason(&response.body);
                    if let Some(end) = reason.find(['/', ':']) {
                        reason.truncate(end);
                    }
                    reason
                });
            return Err(ManagementCallError::Refused { code });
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

    async fn strict_catalog_result(
        module_id: &str,
        ty: FrameType,
        body: &[u8],
    ) -> Result<bool, String> {
        let (mut client, mut server) = loopback_streams().await;
        let (result, ()) =
            tokio::join!(catalog_has_running_module(&mut client, module_id), async {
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
            ("engram", true),
            (MODULE_ID, false),
            ("legacy", true),
            ("missing", false),
        ] {
            assert_eq!(
                strict_catalog_result(module_id, FrameType::Response, body).await,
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
                strict_catalog_result("engram", ty, body).await.is_err(),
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
                true,
            ),
            (FrameType::Response, b"{}".as_slice(), false),
        ] {
            let (mut client, mut server) = loopback_streams().await;
            let (result, ()) = tokio::join!(catalog_has_module(&mut client), async {
                let request = read_catalog_request(&mut server).await;
                reply(&mut server, &request, ty, body).await;
            });
            assert_eq!(result, Ok(expected));
        }
    }

    #[tokio::test]
    async fn strict_catalog_without_a_reply_is_unavailable() {
        let (mut client, mut server) = loopback_streams().await;
        let (result, ()) = tokio::join!(catalog_has_running_module(&mut client, "engram"), async {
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

    pub(crate) async fn opened_management_route() -> (ManagementRoute, TcpStream) {
        let (route, server) = management_open(
            FrameType::Response,
            br#"{"route_channel":7,"route_epoch":3}"#,
        )
        .await;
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
                Err(ManagementCallError::Refused { code: code.into() })
            );
        }
    }

    #[tokio::test]
    async fn management_refusals_use_recorded_engram_codes() {
        let fixtures = [
            (
                "samples.json",
                include_str!("../../../tests/fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/samples.json"),
            ),
            (
                "restore-run.json",
                include_str!("../../../tests/fixtures/engram-recover-vault-key-v1/engram-recover-vault-key-v1/restore-run.json"),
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
                        code: expected_code.into()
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
    fn vault_restarting_counts_as_present() {
        let catalog = catalog_with_entries(vec![vault_entry(Some("restarting"))]);
        assert!(catalog_lists_running_module(&catalog));
    }

    #[test]
    fn vault_starting_counts_as_present() {
        let catalog = catalog_with_entries(vec![vault_entry(Some("starting"))]);
        assert!(catalog_lists_running_module(&catalog));
    }

    #[test]
    fn vault_stopped_failed_and_disabled_count_as_absent() {
        for state in ["stopped", "failed", "disabled"] {
            let catalog = catalog_with_entries(vec![vault_entry(Some(state))]);
            assert!(!catalog_lists_running_module(&catalog), "state {state}");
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
        for (name, body, present, restarting) in [
            (
                "running",
                include_str!(
                    "../../../tests/fixtures/catalog-state-v1/catalog-list.running.reply.json"
                ),
                true,
                false,
            ),
            (
                "accepting",
                include_str!(
                    "../../../tests/fixtures/catalog-state-v1/catalog-list.accepting.reply.json"
                ),
                true,
                true,
            ),
            (
                "warming",
                include_str!(
                    "../../../tests/fixtures/catalog-state-v1/catalog-list.warming.reply.json"
                ),
                true,
                true,
            ),
            (
                "replaced",
                include_str!(
                    "../../../tests/fixtures/catalog-state-v1/catalog-list.replaced.reply.json"
                ),
                true,
                false,
            ),
        ] {
            let catalog: Value = serde_json::from_str(body).unwrap();
            let modules = catalog["modules"].as_array().unwrap();
            assert_eq!(
                modules_list_running_module(modules, "sample-reader"),
                present,
                "{name}"
            );
            assert_eq!(
                module_presence(modules, "sample-reader"),
                if restarting {
                    ModulePresence::Restarting
                } else {
                    ModulePresence::Present
                },
                "{name}"
            );
        }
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
