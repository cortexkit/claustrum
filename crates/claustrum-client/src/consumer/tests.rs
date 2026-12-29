use super::*;
use subc_transport::{authenticate_server, ConnectionInfo, Endpoint};
use tokio::net::TcpListener;

struct Rig {
    root: PathBuf,
    stream: TcpStream,
    consumer: Arc<SubcConsumer>,
    route_opens: Vec<Value>,
    request_window: Option<usize>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Rig {
    async fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/consumer-tests")
            .join(format!(
                "{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
        std::fs::create_dir_all(&root).unwrap();
        // The SDK refuses a connection file whose folder other users can reach. On
        // Windows a folder under target/ inherits broad grants, so narrow it to the owner.
        #[cfg(windows)]
        subc_os::windows_acl::create_private_dir(&root).unwrap();
        let path = root.join("connection.json");
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let info = ConnectionInfo {
            schema: connection_file::SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![Endpoint {
                host: std::net::Ipv4Addr::LOCALHOST.to_string(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: vec![9; 32],
            daemon_id: [4; 16],
            pid: std::process::id(),
            daemon_ver: "0.41.0".into(),
        };
        connection_file::write_atomic(&path, &info).unwrap();
        let (consumer, stream) = tokio::join!(
            SubcConsumer::connect(&path, subc_client_rs::ConsumerOptions::default()),
            async {
                let (mut stream, _) = listener.accept().await.unwrap();
                authenticate_server(
                    &mut stream,
                    &info.key,
                    &info.daemon_id,
                    &info.daemon_ver,
                    Duration::from_secs(3),
                )
                .await
                .unwrap();
                stream
            }
        );
        Self {
            root,
            stream,
            consumer: Arc::new(consumer.unwrap()),
            route_opens: Vec::new(),
            request_window: Some(8),
        }
    }

    async fn next(&mut self) -> (Frame, Value) {
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut self.stream))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if matches!(frame.header.ty, FrameType::Cancel | FrameType::Goodbye) {
                continue;
            }
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            if body["op"] == "server.describe" {
                self.reply(&frame, FrameType::Response, json!({"op":"server.describe", "protocol_ver":2, "subc_ops":[], "capabilities":[], "connected_clients":1}))
                    .await;
            } else if body["op"] == "route.open" {
                self.route_opens.push(body.clone());
                assert_eq!(
                    body["target"],
                    json!({"kind":"management_surface", "module_id":"claustrum"})
                );
                assert!(
                    body.get("consumer_identity").is_none(),
                    "SDK routes must not override the connection binding: {body}"
                );
                assert!(!String::from_utf8(frame.body.clone())
                    .unwrap()
                    .contains("launch_nonce"));
                let mut response = json!({"op":"route.open", "route_channel":6 + self.route_opens.len(),"route_epoch":3});
                if let Some(window) = self.request_window {
                    response["request_window"] = json!(window);
                    response["watch_window"] = json!(window);
                }
                self.reply(&frame, FrameType::Response, response).await;
            } else {
                return (frame, body);
            }
        }
    }

    async fn end_route(&mut self, channel: u16) {
        let frame = Frame::build(
            FrameType::Goodbye,
            Flags::new(false, Priority::Interactive, false),
            channel,
            3,
            0,
            Vec::new(),
        )
        .unwrap();
        write_frame(&mut self.stream, &frame).await.unwrap();
    }

    async fn reply(&mut self, request: &Frame, ty: FrameType, body: Value) {
        self.reply_with_flags(
            request,
            ty,
            body,
            Flags::new(false, Priority::Interactive, false).with_daemon_origin(),
        )
        .await;
    }

    async fn reply_with_flags(
        &mut self,
        request: &Frame,
        ty: FrameType,
        body: Value,
        flags: Flags,
    ) {
        let frame = Frame::build(
            ty,
            flags,
            request.header.channel,
            request.header.epoch,
            request.header.corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        write_frame(&mut self.stream, &frame).await.unwrap();
    }
}

#[tokio::test]
async fn module_secret_consumer_uses_a_second_route_and_never_replays_busy_operations() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        assert!(resolver.get_scoped("barrier").await.is_err());
        for operation in 0..4 {
            let error = match operation {
                0 => resolver
                    .module_secret_put("key", Secret::new(vec![42]), None, None)
                    .await
                    .unwrap_err(),
                1 => resolver.module_secret_get("key").await.unwrap_err(),
                2 => resolver
                    .module_secret_delete("key", None)
                    .await
                    .unwrap_err(),
                _ => resolver.module_secret_list().await.unwrap_err(),
            };
            assert!(matches!(
                error,
                ModuleSecretError::Other(CredentialResolverError {
                    class: CredentialErrorClass::Transient,
                    ..
                })
            ));
        }
        assert!(resolver.get_scoped("barrier").await.is_err());
    };
    let server = async {
        for method in [
            "credential.get_scoped",
            "module_secret.put",
            "module_secret.get",
            "module_secret.delete",
            "module_secret.list",
            "credential.get_scoped",
        ] {
            let (frame, body) = rig.next().await;
            assert_eq!(
                body["method"], method,
                "no module-secret operation may replay before the next caller operation"
            );
            assert_eq!(
                frame.header.channel,
                if method == "credential.get_scoped" {
                    7
                } else {
                    8
                }
            );
            rig.reply(
                &frame,
                FrameType::Response,
                if method == "credential.get_scoped" {
                    json!({"result":{"error":{"code":"not_found","class":"permanent"}}})
                } else {
                    json!({"result":{"error":{"code":"route_busy","class":"transient"}}})
                },
            )
            .await;
        }
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 2);
    assert_eq!(
        rig.route_opens[0]["identity"]["harness"],
        "claustrum-client"
    );
    assert_eq!(rig.route_opens[1]["identity"]["harness"], "callosum-self");
    let mut original = rig.route_opens[0].clone();
    original["identity"]["harness"] = json!("callosum-self");
    assert_eq!(
        original, rig.route_opens[1],
        "only the bind harness changes"
    );
    rig.consumer.close().await;
}

/// The first call after a restart of the vault is sent once, on a new route. A write proves
/// the most: it must neither fail for the ended route nor be sent twice.
#[tokio::test]
async fn module_secret_first_call_after_a_vault_restart_uses_a_new_route_and_is_sent_once() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let written = json!({"result":{"name":"key","version":1,"created":true}});
    let calls = async {
        assert!(resolver.get_scoped("barrier").await.is_err());
        resolver.module_secret_list().await.unwrap();
        // Its reply follows the notice that ended the other route, so the SDK knows of it.
        assert!(resolver.get_scoped("barrier").await.is_err());
        resolver
            .module_secret_put("key", Secret::new(vec![42]), None, None)
            .await
            .unwrap();
        resolver.module_secret_list().await.unwrap();
    };
    let server = async {
        let mut channels = Vec::new();
        for method in [
            "credential.get_scoped",
            "module_secret.list",
            "credential.get_scoped",
            "module_secret.put",
            "module_secret.list",
        ] {
            let (frame, body) = rig.next().await;
            assert_eq!(body["method"], method);
            if channels.len() == 2 {
                rig.end_route(channels[1]).await;
            }
            channels.push(frame.header.channel);
            let reply = match method {
                "module_secret.put" => written.clone(),
                "module_secret.list" => json!({"result":{"items":[]}}),
                _ => json!({"result":{"error":{"code":"not_found","class":"permanent"}}}),
            };
            rig.reply(&frame, FrameType::Response, reply).await;
        }
        channels
    };
    let ((), channels) = tokio::join!(calls, server);
    assert_eq!(channels, [7, 8, 7, 9, 9]);
    assert_eq!(rig.route_opens.len(), 3, "exactly one replacement route");
    assert_eq!(
        rig.route_opens[2], rig.route_opens[1],
        "the replacement route has the same identity"
    );
    rig.consumer.close().await;
}

/// The scoped reads don't repeat by themselves either, so they rely on the new route, too.
#[tokio::test]
async fn first_call_after_a_vault_restart_of_each_scoped_read_is_answered() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        for operation in 0..3 {
            resolver.get_scoped("opens the route").await.unwrap();
            // Its reply follows the notice that ends the route, so the SDK knows of it.
            resolver.module_secret_list().await.unwrap();
            match operation {
                0 => drop(resolver.get_scoped("id").await.unwrap()),
                1 => drop(resolver.list_scoped().await.unwrap()),
                _ => drop(resolver.status_scoped("id").await.unwrap()),
            }
        }
    };
    let server = async {
        for operation in 0..3 {
            let (first, _) = rig.next().await;
            rig.reply(&first, FrameType::Response, served(b"first"))
                .await;
            let (barrier, _) = rig.next().await;
            rig.end_route(first.header.channel).await;
            rig.reply(
                &barrier,
                FrameType::Response,
                json!({"result":{"items":[]}}),
            )
            .await;
            let (after, _) = rig.next().await;
            assert_ne!(after.header.channel, first.header.channel);
            let reply = match operation {
                0 => served(b"after"),
                1 => json!({"result":{"view":"view","credentials":[]}}),
                _ => json!({"result":{"ready":true,"record_version":1}}),
            };
            rig.reply(&after, FrameType::Response, reply).await;
        }
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}

#[tokio::test]
async fn module_secret_consumer_returns_transport_route_busy_as_transient_without_replaying() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let error = resolver
            .module_secret_put("key", Secret::new(vec![42]), None, None)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ModuleSecretError::Other(CredentialResolverError {
                class: CredentialErrorClass::Transient,
                ..
            })
        ));
        assert!(resolver.get_scoped("barrier").await.is_err());
    };
    let server = async {
        let (frame, body) = rig.next().await;
        assert_eq!(body["method"], "module_secret.put");
        rig.reply(
            &frame,
            FrameType::Error,
            json!({"code":"route_busy","message":"busy"}),
        )
        .await;
        let (frame, body) = rig.next().await;
        assert_eq!(
            body["method"], "credential.get_scoped",
            "the put must not replay"
        );
        rig.reply(
            &frame,
            FrameType::Response,
            json!({"result":{"error":{"code":"not_found","class":"permanent"}}}),
        )
        .await;
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}

#[tokio::test]
async fn consumer_routes_every_operation_without_identity_override() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let caller = Arc::clone(&rig.consumer);
    let calls = async {
        assert_eq!(resolver.get_scoped("id").await.unwrap().expose(), b"sdk");
        assert!(resolver.resolve("handle", Some(12), true).await.is_err());
        assert!(resolver.get_scoped_with_min_ttl("id", 12).await.is_err());
        assert!(resolver.report_auth_failure("id", 4, 401).await.is_err());
        assert!(resolver.status_scoped("id").await.is_err());
        assert!(resolver.sign("id", b"payload").await.is_err());
        assert!(resolver.public_key("id").await.is_err());
        assert!(resolver.list_scoped().await.is_err());
        drop(resolver);
        let handle = caller
            .open_route(target(), identity(), options())
            .await
            .unwrap();
        let reply = caller
            .request(
                &handle,
                br#"{"method":"caller.barrier"}"#.to_vec(),
                options(),
            )
            .await
            .unwrap();
        assert_eq!(reply, br#"{"alive":true}"#);
    };
    let server = async {
        for (index, expected) in [
            credential_get_scoped_request("id", None),
            credential_get_request("handle", Some(12), true),
            credential_get_scoped_request("id", Some(12)),
            credential_report_auth_failure_request("id", 4, 401),
            credential_status_request("id"),
            credential_sign_request("id", b"payload"),
            credential_public_key_request("id"),
            credential_list_scoped_request(),
        ]
        .into_iter()
        .enumerate()
        {
            let (frame, body) = rig.next().await;
            assert_eq!(body, expected);
            let reply = if index == 0 {
                json!({"result":{"payload":[115,100,107],"record_version":4}})
            } else {
                json!({"result":{"error":{"code":"not_found", "message":"not found"}}})
            };
            rig.reply(&frame, FrameType::Response, reply).await;
        }
        let (frame, body) = rig.next().await;
        assert_eq!(body, json!({"method":"caller.barrier"}));
        rig.reply(&frame, FrameType::Response, json!({"alive":true}))
            .await;
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}

#[tokio::test]
async fn established_route_unknown_channel_reopens_and_resends() {
    established_route_reopens_and_resends(
        "unknown_channel",
        Flags::new(false, Priority::Interactive, false).with_daemon_origin(),
    )
    .await;
}

#[tokio::test]
async fn established_route_stale_route_epoch_reopens_and_resends() {
    established_route_reopens_and_resends(
        "stale_route_epoch",
        Flags::new(false, Priority::Interactive, false).with_daemon_origin(),
    )
    .await;
}

#[tokio::test]
async fn established_route_error_without_daemon_origin_still_reopens_and_resends() {
    established_route_reopens_and_resends(
        "unknown_channel",
        Flags::new(false, Priority::Interactive, false),
    )
    .await;
}

async fn established_route_reopens_and_resends(code: &str, flags: Flags) {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let credential = resolver
            .resolve("handle", Some(12), true)
            .await
            .expect("a dead route must reopen and resend");
        assert_eq!(credential.expose(), b"sdk");
    };
    let server = async {
        let (initial, request) = rig.next().await;
        assert_eq!(request, credential_get_request("handle", Some(12), true));
        rig.reply_with_flags(
            &initial,
            FrameType::Error,
            json!({"code":code,"message":"route no longer exists"}),
            flags,
        )
        .await;
        let (retry, resent) = rig.next().await;
        assert_eq!(resent, request);
        assert_ne!(retry.header.channel, initial.header.channel);
        rig.reply(
            &retry,
            FrameType::Response,
            json!({"result":{"payload":[115,100,107],"record_version":4}}),
        )
        .await;
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 2, "exactly one replacement route");
    rig.consumer.close().await;
}

#[tokio::test]
async fn established_route_ordinary_refusal_and_transport_error_do_not_reopen() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let refusal = resolver.resolve("handle", None, false).await.unwrap_err();
        assert_eq!(refusal.code(), "invalid_params");
        assert_eq!(refusal.class, CredentialErrorClass::Unclassified);
        let timeout = resolver.status_scoped("timeout").await.unwrap_err();
        assert_eq!(timeout.code(), "module_timeout");
        assert_eq!(timeout.class, CredentialErrorClass::Transport);
        // The next caller operation lets the server distinguish a replay or
        // replacement route from normal reuse of the SDK's cached route.
        let barrier = resolver.status_scoped("barrier").await.unwrap_err();
        assert_eq!(barrier.code(), "invalid_params");
    };
    let server = async {
        for (request, code) in [
            (
                credential_get_request("handle", None, false),
                "invalid_params",
            ),
            (credential_status_request("timeout"), "module_timeout"),
            (credential_status_request("barrier"), "invalid_params"),
        ] {
            let (frame, body) = rig.next().await;
            assert_eq!(body, request);
            assert_eq!(frame.header.channel, 7, "the SDK route should be reused");
            rig.reply(
                &frame,
                FrameType::Error,
                json!({"code":code,"message":"request refused"}),
            )
            .await;
        }
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 1);
    rig.consumer.close().await;
}

#[test]
fn established_route_adapter_uses_sdk_verdict_not_the_code() {
    let body = ErrorBody {
        code: "unknown_channel".to_owned(),
        message: "request refused".to_owned(),
        detail: None,
    };
    for (route_dead, call, watch) in [
        (
            false,
            CallError::Module(body.clone()),
            SubscriptionEnd::Error(body.clone()),
        ),
        (
            true,
            CallError::RouteDead(Box::new(body.clone())),
            SubscriptionEnd::RouteDead(body.clone()),
        ),
    ] {
        let WatchFrame::Error(watch_error) = decode_subscription_end(watch).unwrap() else {
            panic!("expected a watch error");
        };
        for error in [decode_established_call_error(call), watch_error] {
            assert_eq!(error.code(), body.code);
            assert_eq!(error.established_route_dead, route_dead);
            assert_eq!(
                error.class,
                if route_dead {
                    CredentialErrorClass::Transport
                } else {
                    CredentialErrorClass::Unclassified
                }
            );
        }
    }
}

#[tokio::test]
async fn established_route_death_on_resend_surfaces_without_a_third_attempt() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let error = resolver.resolve("handle", None, false).await.unwrap_err();
        assert_eq!(error.class, CredentialErrorClass::Transport);
        assert_eq!(error.code(), "stale_route_epoch");
        assert!(resolver.status_scoped("barrier").await.is_err());
    };
    let server = async {
        for code in ["unknown_channel", "stale_route_epoch"] {
            let (frame, body) = rig.next().await;
            assert_eq!(body, credential_get_request("handle", None, false));
            rig.reply(
                &frame,
                FrameType::Error,
                json!({"code":code,"message":"route no longer exists"}),
            )
            .await;
        }
        let (frame, body) = rig.next().await;
        assert_eq!(body, credential_status_request("barrier"));
        rig.reply(
            &frame,
            FrameType::Error,
            json!({"code":"invalid_params","message":"barrier"}),
        )
        .await;
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}

#[tokio::test]
async fn consumer_closed_by_caller_refuses_scoped_read_as_transport() {
    let rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    rig.consumer.close().await;
    let refusal = resolver
        .get_scoped("id")
        .await
        .expect_err("closed consumer refusal");
    assert_eq!(refusal.class, CredentialErrorClass::Transport);
    assert_eq!(refusal.code(), "credential_transport");
}

#[tokio::test]
async fn consumer_read_returns_daemon_route_busy_as_transient_without_replaying() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let error = resolver.resolve("handle", None, false).await.unwrap_err();
        assert_eq!(error.code(), "route_busy");
        assert_eq!(error.class, CredentialErrorClass::Transient);
        assert!(resolver.status_scoped("barrier").await.is_err());
    };
    let server = async {
        for (request, code) in [
            (credential_get_request("handle", None, false), "route_busy"),
            (credential_status_request("barrier"), "invalid_params"),
        ] {
            let (frame, body) = rig.next().await;
            assert_eq!(body, request, "the read must not replay");
            assert_eq!(frame.header.channel, 7, "the route should stay open");
            rig.reply(
                &frame,
                FrameType::Error,
                json!({"code":code, "message":"request refused"}),
            )
            .await;
        }
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 1);
    rig.consumer.close().await;
}

#[tokio::test]
async fn consumer_read_leaves_unproven_route_busy_unclassified() {
    for opted_in in [true, false] {
        let mut rig = Rig::new().await;
        rig.request_window = opted_in.then_some(8);
        let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
        let client = resolver.resolve("handle", None, false);
        let server = async {
            let (frame, body) = rig.next().await;
            assert_eq!(body, credential_get_request("handle", None, false));
            let flags = Flags::new(false, Priority::Interactive, false);
            rig.reply_with_flags(
                &frame,
                FrameType::Error,
                json!({"code":"route_busy", "message":"request refused"}),
                if opted_in {
                    flags
                } else {
                    flags.with_daemon_origin()
                },
            )
            .await;
        };
        let (reply, ()) = tokio::join!(client, server);
        let error = reply.unwrap_err();
        assert_eq!(error.code(), "route_busy");
        assert_eq!(error.class, CredentialErrorClass::Unclassified);
        rig.consumer.close().await;
    }
}

fn served(payload: &[u8]) -> Value {
    json!({"result":{"payload":payload,"record_version":4}})
}

#[tokio::test]
async fn a_second_call_is_answered_while_the_first_one_still_waits() {
    let mut rig = Rig::new().await;
    rig.request_window = Some(2);
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let (fast_done, fast_answered) = tokio::sync::oneshot::channel();
    let slow = resolver.get_scoped("slow");
    let fast = async {
        let served = resolver.get_scoped("fast").await.unwrap();
        fast_done.send(()).unwrap();
        served
    };
    let server = async {
        let (slow, body) = rig.next().await;
        assert_eq!(body, credential_get_scoped_request("slow", None));
        let (fast, body) = rig.next().await;
        assert_eq!(body, credential_get_scoped_request("fast", None));
        rig.reply(&fast, FrameType::Response, served(b"fast")).await;
        fast_answered.await.unwrap();
        rig.reply(&slow, FrameType::Response, served(b"slow")).await;
    };
    let (slow, fast, ()) = tokio::join!(slow, fast, server);
    assert_eq!(slow.unwrap().expose(), b"slow");
    assert_eq!(fast.expose(), b"fast");
    assert_eq!(rig.route_opens.len(), 1);
    rig.consumer.close().await;
}

#[tokio::test]
async fn with_one_credit_the_second_call_waits_for_the_first_answer() {
    let mut rig = Rig::new().await;
    rig.request_window = Some(1);
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let server = async {
        let (first, body) = rig.next().await;
        assert_eq!(body, credential_get_scoped_request("first", None));
        // Every task gets many turns, so a second request would have been written by now.
        for _ in 0..1_000 {
            tokio::task::yield_now().await;
        }
        let mut byte = [0];
        let arrived = std::future::poll_fn(|cx| {
            let mut read = tokio::io::ReadBuf::new(&mut byte);
            std::task::Poll::Ready(rig.stream.poll_peek(cx, &mut read).is_ready())
        })
        .await;
        assert!(!arrived, "the route has no credit for a second request");
        rig.reply(&first, FrameType::Response, served(b"first"))
            .await;
        let (second, body) = rig.next().await;
        assert_eq!(body, credential_get_scoped_request("second", None));
        rig.reply(&second, FrameType::Response, served(b"second"))
            .await;
    };
    let (first, second, ()) = tokio::join!(
        resolver.get_scoped("first"),
        resolver.get_scoped("second"),
        server
    );
    assert_eq!(first.unwrap().expose(), b"first");
    assert_eq!(second.unwrap().expose(), b"second");
    assert_eq!(rig.route_opens.len(), 1);
    rig.consumer.close().await;
}

/// Both calls end when their route dies. Only the handle read, which always retries, is sent
/// again, and one new route serves everything that follows.
#[tokio::test]
async fn a_dead_route_with_two_calls_is_replaced_once_and_nothing_else_is_sent_again() {
    let mut rig = Rig::new().await;
    rig.request_window = Some(2);
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let read = resolver.resolve("handle", None, false);
    let seal = async {
        let error = resolver
            .seal(SealRequest {
                credential_id: "key",
                recipient_public_key: &[1; 32],
                info: b"info",
                aad: b"aad",
                plaintext: b"test-only",
                phone: None,
            })
            .await
            .unwrap_err();
        assert_eq!(error.class, CredentialErrorClass::Transport);
    };
    let server = async {
        let (read, body) = rig.next().await;
        assert_eq!(body, credential_get_request("handle", None, false));
        let (seal, body) = rig.next().await;
        assert_eq!(body["method"], "credential.seal");
        assert_eq!(seal.header.channel, read.header.channel);
        rig.reply(
            &read,
            FrameType::Error,
            json!({"code":"unknown_channel","message":"route no longer exists"}),
        )
        .await;
        let (again, body) = rig.next().await;
        assert_eq!(body, credential_get_request("handle", None, false));
        assert_ne!(again.header.channel, read.header.channel);
        rig.reply(&again, FrameType::Response, served(b"read"))
            .await;
        again.header.channel
    };
    let (read, (), channel) = tokio::join!(read, seal, server);
    assert_eq!(read.unwrap().expose(), b"read");
    let (barrier, ()) = tokio::join!(resolver.get_scoped("barrier"), async {
        let (frame, body) = rig.next().await;
        assert_eq!(
            body,
            credential_get_scoped_request("barrier", None),
            "the seal must not be sent again"
        );
        assert_eq!(frame.header.channel, channel);
        rig.reply(&frame, FrameType::Response, served(b"barrier"))
            .await;
    });
    assert_eq!(barrier.unwrap().expose(), b"barrier");
    assert_eq!(rig.route_opens.len(), 2, "exactly one replacement route");
    rig.consumer.close().await;
}

#[tokio::test]
async fn a_cancelled_call_leaves_the_other_call_and_the_route_alone() {
    let mut rig = Rig::new().await;
    rig.request_window = Some(3);
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
    let dropped = async {
        tokio::select! {
            _ = resolver.get_scoped("dropped") => panic!("nobody answers this call"),
            result = cancelled => result.unwrap(),
        }
    };
    let kept = resolver.get_scoped("kept");
    let server = async {
        let (_, body) = rig.next().await;
        assert_eq!(body, credential_get_scoped_request("dropped", None));
        let (kept, body) = rig.next().await;
        assert_eq!(body, credential_get_scoped_request("kept", None));
        cancel.send(()).unwrap();
        rig.reply(&kept, FrameType::Response, served(b"kept")).await;
    };
    let ((), kept, ()) = tokio::join!(dropped, kept, server);
    assert_eq!(kept.unwrap().expose(), b"kept");
    let (next, ()) = tokio::join!(resolver.get_scoped("next"), async {
        let (frame, body) = rig.next().await;
        assert_eq!(body, credential_get_scoped_request("next", None));
        rig.reply(&frame, FrameType::Response, served(b"next"))
            .await;
    });
    assert_eq!(next.unwrap().expose(), b"next");
    assert_eq!(rig.route_opens.len(), 1);
    rig.consumer.close().await;
}

#[tokio::test]
async fn consumer_seal_returns_route_busy_without_replaying() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let error = resolver
            .seal(SealRequest {
                credential_id: "key",
                recipient_public_key: &[1; 32],
                info: b"info",
                aad: b"aad",
                plaintext: b"test-only",
                phone: None,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "route_busy");
        assert_eq!(error.class, CredentialErrorClass::Transient);
        assert!(resolver.status_scoped("barrier").await.is_err());
    };
    let server = async {
        let (frame, body) = rig.next().await;
        assert_eq!(body["method"], "credential.seal");
        rig.reply(
            &frame,
            FrameType::Error,
            json!({"code":"route_busy", "message":"busy"}),
        )
        .await;
        let (frame, body) = rig.next().await;
        assert_eq!(
            body["method"], "credential.status",
            "seal must not be replayed before the next caller operation"
        );
        rig.reply(
            &frame,
            FrameType::Error,
            json!({"code":"invalid_params", "message":"barrier"}),
        )
        .await;
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}

#[tokio::test]
async fn consumer_sign_and_public_key_do_not_replay_proven_route_busy() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let sign = resolver.sign("key", b"payload").await.unwrap_err();
        let public_key = resolver.public_key("key").await.unwrap_err();
        assert!(resolver.status_scoped("barrier").await.is_err());
        for error in [sign, public_key] {
            assert_eq!(error.code(), "route_busy");
            assert_eq!(error.class, CredentialErrorClass::Transient);
        }
    };
    let server = async {
        for (method, code) in [
            ("credential.sign", "route_busy"),
            ("credential.public_key", "route_busy"),
            ("credential.status", "invalid_params"),
        ] {
            let (frame, body) = rig.next().await;
            assert_eq!(body["method"], method, "no busy request may replay");
            assert_eq!(frame.header.channel, 7);
            rig.reply(
                &frame,
                FrameType::Error,
                json!({"code":code, "message":"request refused"}),
            )
            .await;
        }
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 1);
    rig.consumer.close().await;
}

#[tokio::test]
async fn consumer_route_credit_timeout_is_transient_without_sending() {
    let mut rig = Rig::new().await;
    rig.request_window = Some(1);
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let (warmup, ()) = tokio::join!(resolver.status_scoped("warmup"), async {
        let (frame, body) = rig.next().await;
        assert_eq!(body, credential_status_request("warmup"));
        rig.reply(
            &frame,
            FrameType::Error,
            json!({"code":"invalid_params", "message":"warmup"}),
        )
        .await;
    });
    assert_eq!(warmup.unwrap_err().code(), "invalid_params");
    let handle = rig
        .consumer
        .open_route(target(), identity(), options())
        .await
        .unwrap();
    // Hold the cached route's only credit without queuing a request.
    let held = rig
        .consumer
        .reserve(
            &handle,
            tokio::time::Instant::now() + CREDENTIAL_CALL_DEADLINE,
        )
        .await
        .unwrap();
    let mut connection = ConsumerConnection {
        consumer: Arc::clone(&rig.consumer),
        identity: identity(),
        handle,
        subscription: None,
    };

    // Exercise the SDK deadlines directly; the resolver's own deadline can expire first.
    tokio::time::pause();
    let read_error = connection
        .credential_request(
            credential_get_request("blocked", None, false),
            CREDENTIAL_GET_OP,
        )
        .await
        .unwrap_err();
    let watch_error = connection
        .subscribe(
            transport::encode_request(&json!({"method":"auth.watch_scoped","params":{}})).unwrap(),
        )
        .await
        .unwrap_err();
    tokio::time::resume();
    drop(held);

    let (barrier, ()) = tokio::join!(resolver.status_scoped("barrier"), async {
        let (frame, body) = rig.next().await;
        assert_eq!(
            body,
            credential_status_request("barrier"),
            "neither blocked request may be sent"
        );
        assert_eq!(frame.header.channel, 7);
        rig.reply(
            &frame,
            FrameType::Error,
            json!({"code":"invalid_params", "message":"barrier"}),
        )
        .await;
    });
    assert_eq!(barrier.unwrap_err().code(), "invalid_params");
    assert_eq!(rig.route_opens.len(), 1);
    for error in [read_error, watch_error] {
        assert_eq!(error.class, CredentialErrorClass::Transient);
    }
    rig.consumer.close().await;
}

#[tokio::test]
async fn consumer_watch_classifies_only_proven_route_busy_as_transient() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        for class in [
            CredentialErrorClass::Unclassified,
            CredentialErrorClass::Transient,
        ] {
            let mut watch = resolver.watch_scoped(None).await.unwrap();
            let ScopedWatchOutcome::TransportLost(error) = watch.closed().await else {
                panic!("expected a watch transport refusal");
            };
            assert_eq!(error.code(), "route_busy");
            assert_eq!(error.class, class);
        }
    };
    let server = async {
        for daemon_origin in [false, true] {
            let (frame, body) = rig.next().await;
            assert_eq!(body["method"], "auth.watch_scoped");
            assert!(frame.header.flags.is_subscription());
            let flags = Flags::new(false, Priority::Interactive, false);
            if daemon_origin {
                // Expire the SDK's start deadline before the wire refusal. The watch
                // itself has no response timeout, but its SDK busy backoff cannot resend.
                tokio::time::pause();
                tokio::time::advance(SubscribeOptions::default().route_open_timeout).await;
                tokio::time::resume();
            }
            rig.reply_with_flags(
                &frame,
                FrameType::Error,
                json!({"code":"route_busy", "message":"busy"}),
                if daemon_origin {
                    flags.with_daemon_origin()
                } else {
                    flags
                },
            )
            .await;
        }
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 1);
    rig.consumer.close().await;
}

#[tokio::test]
async fn consumer_watch_drains_notices_and_confirms_empty_streams() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let mut watch = resolver.watch_scoped(None).await.unwrap();
        assert_eq!(watch.next().await.unwrap().seq, 1);
        assert!(watch.next().await.is_none());
        assert!(matches!(watch.closed().await, ScopedWatchOutcome::Ended));
        let mut watch = resolver.watch_scoped(Some("enrolled")).await.unwrap();
        assert!(watch.next().await.is_none());
        assert!(matches!(
            watch.closed().await,
            ScopedWatchOutcome::NotAccepting
        ));
    };
    let server = async {
        let (frame, body) = rig.next().await;
        assert_eq!(body, json!({"method":"auth.watch_scoped","params":{}}));
        assert!(frame.header.flags.is_subscription());
        rig.reply(
            &frame,
            FrameType::StreamData,
            json!({"kind":"changed","epoch":"launch","seq":1,"view":"v1","keys":"k1"}),
        )
        .await;
        rig.reply(&frame, FrameType::StreamEnd, Value::Null).await;
        let (frame, body) = rig.next().await;
        assert_eq!(
            body,
            json!({"method":"auth.watch_scoped","params":{"enrollment_token":"enrolled"}})
        );
        rig.reply(&frame, FrameType::StreamEnd, Value::Null).await;
        let (frame, body) = rig.next().await;
        assert_eq!(
            body,
            json!({"method":"credential.list_scoped","params":{"enrollment_token":"enrolled"}})
        );
        rig.reply(
            &frame,
            FrameType::Response,
            json!({"result":{"credentials":[],"view":"view"}}),
        )
        .await;
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}

#[tokio::test]
async fn established_route_death_releases_sdk_watch_handles() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let codes = ["unknown_channel", "stale_route_epoch"];
    let calls = async {
        for code in codes {
            let mut watch = resolver.watch_scoped(None).await.unwrap();
            assert_eq!(watch.next().await.unwrap().seq, 1);
            assert_dead_watch(watch.closed().await, code);
        }
    };
    let server = async {
        for (index, code) in codes.into_iter().enumerate() {
            let (frame, body) = rig.next().await;
            assert_eq!(body["method"], "auth.watch_scoped");
            assert_eq!(usize::from(frame.header.channel), 7 + index);
            rig.reply(
                &frame,
                FrameType::StreamData,
                json!({"kind":"changed","epoch":"launch","seq":1,"view":"v1","keys":"k1"}),
            )
            .await;
            rig.reply(
                &frame,
                FrameType::Error,
                json!({"code":code,"message":"route no longer exists"}),
            )
            .await;
        }
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 2);
    rig.consumer.close().await;
}

fn assert_dead_watch(outcome: ScopedWatchOutcome, code: &str) {
    let ScopedWatchOutcome::TransportLost(error) = outcome else {
        panic!("{code} must use the reconnect path: {outcome:?}");
    };
    assert_eq!(error.code(), code);
    assert_eq!(error.class, CredentialErrorClass::Transport);
}

#[tokio::test]
async fn policy_token_uses_the_attested_route_and_preserves_refusals() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let request = PolicyTokenRequest {
        identity: "github_app:agent",
        service: "github",
        kind: "add_issue_comment",
        resource: "org/r",
        policy_version: 1,
        action: None,
        action_digest: None,
    };
    let calls = async {
        let token = resolver.policy_token(request).await.unwrap();
        assert_eq!(token.token.expose(), "fixture-token-1");
        assert_eq!(token.expires_at_ms, 4_102_444_800_000);
        assert_eq!(token.repositories, ["org/r"]);
        assert_eq!(
            token.permissions,
            BTreeMap::from([
                ("issues".into(), "write".into()),
                ("pull_requests".into(), "write".into()),
            ])
        );
        assert!(!format!("{token:?}").contains("fixture-token-1"));
        let error = resolver.policy_token(request).await.unwrap_err();
        assert_eq!(error.code(), "policy_version_not_active");
        assert_eq!(error.class, CredentialErrorClass::Permanent);
    };
    let server = async {
        let token_request = json!({"method":"credential.policy_token","params":{
            "identity":"github_app:agent","service":"github","kind":"add_issue_comment","resource":"org/r","policy_version":1,
        }});
        let (frame, body) = rig.next().await;
        assert_eq!(body, token_request);
        rig.reply(&frame, FrameType::Response, json!({"result":{
            "token":"fixture-token-1","expires_at_ms":4_102_444_800_000i64,"repositories":["org/r"],
            "permissions":{"issues":"write","pull_requests":"write"},
        }})).await;
        let (frame, body) = rig.next().await;
        assert_eq!(body, token_request);
        rig.reply(
            &frame,
            FrameType::Response,
            json!({"result":{"error":{
                "code":"policy_version_not_active","class":"permanent",
            }}}),
        )
        .await;
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}

#[tokio::test]
async fn phone_alert_keys_use_the_existing_sdk_route() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        assert!(resolver.push_sender_keys().await.unwrap().is_empty());
        assert_eq!(resolver.get_scoped("id").await.unwrap().expose(), b"sdk");
    };
    let server = async {
        let (first, body) = rig.next().await;
        assert_eq!(body, json!({"method":"push.sender_keys_read","params":{}}));
        rig.reply(&first, FrameType::Response, json!({"result":{"keys":[]}}))
            .await;
        let (second, body) = rig.next().await;
        assert_eq!(body, credential_get_scoped_request("id", None));
        assert_eq!(first.header.channel, second.header.channel);
        rig.reply(&second, FrameType::Response, served(b"sdk"))
            .await;
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 1);
    rig.consumer.close().await;
}

#[tokio::test]
async fn fleet_epoch_consumer_uses_the_normal_attested_route() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        assert!(resolver.get_scoped("barrier").await.is_err());
        let plaintext = Secret::new(vec![255]);
        let seal = FleetEpochSealRequest {
            aad: &[251],
            plaintext: &plaintext,
        };
        let sealed = resolver.fleet_epoch_seal(seal).await.unwrap();
        let open = FleetEpochOpenRequest {
            epoch: sealed.epoch,
            nonce: &sealed.nonce,
            ciphertext: &sealed.ciphertext,
            aad: seal.aad,
        };
        let opened = resolver.fleet_epoch_open(open).await.unwrap();
        assert_eq!(opened.expose(), plaintext.expose());
        let error = resolver
            .fleet_epoch_seal_batch(&[seal, seal])
            .await
            .unwrap_err();
        assert_eq!(error.class, CredentialErrorClass::InvalidResponse);
        let opened = resolver
            .fleet_epoch_open_batch(&[open, open])
            .await
            .unwrap();
        assert_eq!(opened.len(), 2);
        assert_eq!(opened[0].as_ref().unwrap().expose(), plaintext.expose());
        assert_eq!(
            opened[1].as_ref().unwrap_err().code(),
            "fleet_epoch_open_failed"
        );
    };
    let server = async {
        let seal = json!({"aad":"-w","plaintext":"_w"});
        let sealed =
            json!({"epoch":7,"nonce":"_".repeat(32),"ciphertext":"AAAAAAAAAAAAAAAAAAAAAA"});
        let mut open = sealed.clone();
        open["aad"] = json!("-w");
        for (method, params, result) in [
            (
                "credential.get_scoped",
                json!({"credential_id":"barrier"}),
                json!({"error":{"code":"not_found","class":"permanent"}}),
            ),
            ("fleet.epoch_seal", seal.clone(), sealed.clone()),
            ("fleet.epoch_open", open.clone(), json!({"plaintext":"_w"})),
            // A valid slot count in the protocol is still an incomplete reply for this request.
            (
                "fleet.epoch_seal_batch",
                json!({"items":[seal.clone(), seal]}),
                json!({"items":[sealed]}),
            ),
            (
                "fleet.epoch_open_batch",
                json!({"items":[open.clone(), open]}),
                json!({"items":[{"plaintext":"_w"},{"error":{"code":"fleet_epoch_open_failed","class":"permanent"}}]}),
            ),
        ] {
            let (frame, body) = rig.next().await;
            assert_eq!(frame.header.channel, 7);
            assert_eq!(body, json!({"method":method,"params":params}));
            rig.reply(&frame, FrameType::Response, json!({"result":result}))
                .await;
        }
    };
    tokio::join!(calls, server);
    assert_eq!(rig.route_opens.len(), 1);
    assert_eq!(
        rig.route_opens[0]["identity"]["harness"],
        "claustrum-client"
    );
    rig.consumer.close().await;
}

#[tokio::test]
async fn fleet_epoch_consumer_does_not_replay_a_refusal() {
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let plaintext = Secret::new(vec![]);
        let seal = FleetEpochSealRequest {
            aad: &[],
            plaintext: &plaintext,
        };
        let open = FleetEpochOpenRequest {
            epoch: 1,
            nonce: &[0; 24],
            ciphertext: &[0; 16],
            aad: &[],
        };
        let error = resolver.fleet_epoch_seal(seal).await.unwrap_err();
        assert_eq!(error.code(), "route_busy");
        for error in [
            resolver.fleet_epoch_open(open).await.unwrap_err(),
            resolver.fleet_epoch_seal_batch(&[seal]).await.unwrap_err(),
            resolver.fleet_epoch_open_batch(&[open]).await.unwrap_err(),
        ] {
            assert_eq!(error.code(), "fleet_epoch_unavailable");
            assert_eq!(error.class, CredentialErrorClass::Transient);
        }
    };
    let server = async {
        let (frame, body) = rig.next().await;
        assert_eq!(body["method"], "fleet.epoch_seal");
        rig.reply(
            &frame,
            FrameType::Error,
            json!({"code":"route_busy","message":"busy"}),
        )
        .await;
        for method in [
            "fleet.epoch_open",
            "fleet.epoch_seal_batch",
            "fleet.epoch_open_batch",
        ] {
            let (frame, body) = rig.next().await;
            assert_eq!(body["method"], method);
            rig.reply(
                &frame,
                FrameType::Response,
                json!({"result":{"error":{"code":"fleet_epoch_unavailable","class":"transient"}}}),
            )
            .await;
        }
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}

#[tokio::test]
async fn installation_token_uses_the_attested_route_and_recorded_wire_shape() {
    let samples: Value = serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../credentials-module/tests/vectors/installation-token-v1.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let cases = samples["cases"].as_array().unwrap();
    let success = cases.iter().find(|case| case["case"] == "mint").unwrap();
    let refusal = cases
        .iter()
        .find(|case| case["case"] == "scope-mismatch")
        .unwrap();
    let mut rig = Rig::new().await;
    let resolver = ClaustrumCredentialResolver::with_consumer(Arc::clone(&rig.consumer));
    let calls = async {
        let token = resolver
            .installation_token(73_101, "fixture-org/example")
            .await
            .unwrap();
        assert_eq!(token.token.expose(), "fake-github-repository-token");
        assert_eq!(token.repositories, ["fixture-org/example"]);
        let error = resolver
            .installation_token(42, "Owner/Repo")
            .await
            .unwrap_err();
        assert_eq!(error.code(), "scope_mismatch");
        assert_eq!(error.class, CredentialErrorClass::Permanent);
    };
    let server = async {
        for sample in [success, refusal] {
            let (frame, body) = rig.next().await;
            assert_eq!(
                body,
                json!({
                    "method":"credential.installation_token",
                    "params":sample["params"],
                })
            );
            rig.reply(&frame, FrameType::Response, sample["reply"].clone())
                .await;
        }
    };
    tokio::join!(calls, server);
    rig.consumer.close().await;
}
