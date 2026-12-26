use super::*;
#[cfg(feature = "transport")]
use tokio::net::TcpListener;

fn samples() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/enrollment_wire_contract.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    // `op` labels fixture sections, not route requests, whose operation key is `method`.
    fixture["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["op"] == "auth.watch_scoped")
        .unwrap()["success"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

fn notice(seq: u64, epoch: &str) -> Value {
    json!({"kind":"changed", "epoch":epoch, "seq":seq, "view":"view", "keys":"keys"})
}

#[cfg(feature = "transport")]
fn refusal() -> Value {
    json!({"result":{"error":{"class":"permanent", "code":"not_found"}}})
}

#[cfg(feature = "transport")]
fn pending() -> Value {
    json!({"result":{"error":{"class":"transient", "code":"grant_revocations_pending"}}})
}

#[cfg(feature = "transport")]
fn good_list() -> Value {
    json!({"result":{"credentials":[], "view":"view"}})
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StandInReadRequest {
    method: String,
    #[serde(default, rename = "params")]
    _params: Value,
}

#[cfg(feature = "transport")]
async fn accept_request(server: &mut TcpStream, frame: &Frame, method: &str) -> bool {
    let code = match serde_json::from_slice::<StandInReadRequest>(&frame.body) {
        Ok(request) if request.method == method => return true,
        Ok(_) => "unknown_method",
        Err(_) => "invalid_request",
    };
    let reply = Frame::build(
        FrameType::Error,
        Flags::new(false, Priority::Interactive, false),
        frame.header.channel,
        frame.header.epoch,
        frame.header.corr,
        serde_json::to_vec(&json!({"code":code, "message":"request body not decodable"})).unwrap(),
    )
    .unwrap();
    write_frame(server, &reply).await.unwrap();
    false
}

#[cfg(feature = "transport")]
async fn stand_in(
    frames: Vec<(FrameType, Value)>,
    list_reply: Value,
) -> (ScopedWatch, tokio::task::JoinHandle<Vec<Value>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(address), listener.accept());
    let (mut server, _) = server.unwrap();
    let task = tokio::spawn(async move {
        let request = read_frame(&mut server).await.unwrap().unwrap();
        let mut requests = vec![serde_json::from_slice::<Value>(&request.body).unwrap()];
        if accept_request(&mut server, &request, "auth.watch_scoped").await {
            for (ty, body) in frames {
                let bytes = if ty == FrameType::StreamEnd {
                    vec![]
                } else {
                    serde_json::to_vec(&body).unwrap()
                };
                let frame = Frame::build(
                    ty,
                    Flags::new(false, Priority::Interactive, false),
                    7,
                    9,
                    request.header.corr,
                    bytes,
                )
                .unwrap();
                write_frame(&mut server, &frame).await.unwrap();
            }
        }
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut server))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if frame.header.ty == FrameType::Cancel {
                break;
            }
            assert_eq!(frame.header.ty, FrameType::Request);
            requests.push(serde_json::from_slice(&frame.body).unwrap());
            if !accept_request(&mut server, &frame, CREDENTIAL_LIST_SCOPED_OP).await {
                continue;
            }
            let reply = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                7,
                9,
                frame.header.corr,
                serde_json::to_vec(&list_reply).unwrap(),
            )
            .unwrap();
            write_frame(&mut server, &reply).await.unwrap();
        }
        requests
    });
    let consumer = ClaustrumConsumer {
        stream: client.unwrap(),
        route_channel: 7,
        route_epoch: 9,
        next_corr: 1,
    };
    let watch = Box::new(consumer)
        .into_scoped_watch(Some("token".into()))
        .await
        .unwrap();
    (watch, task)
}

#[cfg(feature = "transport")]
async fn closed(watch: &mut ScopedWatch) -> ScopedWatchOutcome {
    tokio::time::timeout(Duration::from_secs(3), watch.closed())
        .await
        .expect("watch must terminate")
}

#[test]
fn producer_notices_decode_exactly() {
    let notices: Vec<ScopedWatchNotice> = samples()
        .iter()
        .map(|s| WatchNotice::decode(s.as_bytes()).unwrap())
        .collect();
    assert_eq!(
        notices,
        vec![
            ScopedWatchNotice {
                kind: ScopedWatchKind::Changed,
                epoch: "00000000000000000000000000000000".into(),
                seq: 1,
                view: "pf/Fal9AN1rorkT9C4smf/u0/IwNjZ1zzSA2eUrf6Mk=".into(),
                keys: "gWYprQh+NPmmtg2ZrKBrOv9X/F9BYAiK+6rtaHR2xxA=".into()
            },
            ScopedWatchNotice {
                kind: ScopedWatchKind::Changed,
                epoch: "00000000000000000000000000000000".into(),
                seq: 2,
                view: "lHmJJxQNmWVksjL1q6FNwnDPNRHhl6De1FVMU5y3i2s=".into(),
                keys: "gWYprQh+NPmmtg2ZrKBrOv9X/F9BYAiK+6rtaHR2xxA=".into()
            },
        ]
    );
}

#[test]
fn notice_schema_is_strict() {
    for (key, value) in [
        ("kind", json!("other")),
        ("epoch", json!("")),
        ("epoch", json!(1)),
        ("seq", json!(0)),
        ("seq", json!(-1)),
        ("seq", json!(1.5)),
        ("seq", json!(9_007_199_254_740_992u64)),
        ("view", Value::Null),
        ("keys", json!(1)),
        ("extra", json!(true)),
    ] {
        let mut invalid = notice(1, "epoch");
        invalid[key] = value;
        assert!(
            serde_json::from_value::<ScopedWatchNotice>(invalid).is_err(),
            "{key}"
        );
    }
    for key in ["kind", "epoch", "seq", "view", "keys"] {
        let mut invalid = notice(1, "epoch");
        invalid.as_object_mut().unwrap().remove(key);
        assert!(
            serde_json::from_value::<ScopedWatchNotice>(invalid).is_err(),
            "{key}"
        );
    }
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn stream_end_preserves_sequence_epoch_and_params() {
    let (mut watch, server) = stand_in(
        vec![
            (FrameType::StreamData, notice(1, "a")),
            (FrameType::StreamData, notice(3, "a")),
            (FrameType::StreamData, notice(1, "b")),
            (FrameType::StreamEnd, Value::Null),
        ],
        Value::Null,
    )
    .await;
    let mut received = vec![];
    while let Some(notice) = watch.next().await {
        received.push((notice.seq, notice.epoch));
    }
    assert_eq!(
        received,
        vec![(1, "a".into()), (3, "a".into()), (1, "b".into())]
    );
    assert!(matches!(
        closed(&mut watch).await,
        ScopedWatchOutcome::Ended
    ));
    assert_eq!(
        server.await.unwrap(),
        vec![json!({"method":"auth.watch_scoped", "params":{"enrollment_token":"token"}})]
    );
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn response_refusal_is_terminal_even_after_notices() {
    // Before the first notice `not_found` can also mean a full vault, so the list confirms it.
    for (sent_notice, requests) in [(false, 2), (true, 1)] {
        let mut frames = vec![];
        if sent_notice {
            frames.push((FrameType::StreamData, notice(1, "a")));
        }
        frames.push((FrameType::Response, refusal()));
        let (mut watch, server) = stand_in(frames, refusal()).await;
        let outcome = closed(&mut watch).await;
        let ScopedWatchOutcome::Refused(error) = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(error.class, CredentialErrorClass::CredentialAbsent);
        assert_eq!(server.await.unwrap().len(), requests);
    }
}

#[cfg(feature = "transport")]
#[derive(Debug, PartialEq, Eq)]
struct Followed {
    opened: usize,
    pauses: usize,
    notices: usize,
    list_reads: usize,
    stopped: bool,
}

/// The frames of one watch, and the answer to its confirming list.
#[cfg(feature = "transport")]
type Script = (Vec<(FrameType, Value)>, Value);

/// A caller's loop: opens one watch per script for as long as `next_action` says so.
#[cfg(feature = "transport")]
async fn follow(scripts: Vec<Script>) -> Followed {
    let mut followed = Followed {
        opened: 0,
        pauses: 0,
        notices: 0,
        list_reads: 0,
        stopped: false,
    };
    for (frames, list_reply) in scripts {
        let (mut watch, server) = stand_in(frames, list_reply).await;
        followed.opened += 1;
        while watch.next().await.is_some() {
            followed.notices += 1;
        }
        let action = closed(&mut watch).await.next_action();
        followed.list_reads += server.await.unwrap().len() - 1;
        match action {
            WatchAction::ResubscribeAndReread | WatchAction::ReconnectAndReread => {}
            WatchAction::RetryLater => followed.pauses += 1,
            _ => {
                followed.stopped = true;
                break;
            }
        }
    }
    followed
}

#[cfg(feature = "transport")]
fn healthy() -> Script {
    (
        vec![
            (FrameType::StreamData, notice(1, "a")),
            (FrameType::StreamEnd, Value::Null),
        ],
        good_list(),
    )
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn a_passing_refusal_is_followed_by_a_new_watch() {
    let followed = follow(vec![
        // The vault's own final reply says it, or only the confirming list does.
        (vec![(FrameType::Response, pending())], Value::Null),
        (vec![(FrameType::StreamEnd, Value::Null)], pending()),
        healthy(),
    ])
    .await;
    assert_eq!(
        followed,
        Followed {
            opened: 3,
            pauses: 2,
            notices: 1,
            list_reads: 1,
            stopped: false
        }
    );
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn a_final_refusal_after_a_notice_opens_nothing_again() {
    let revoked = vec![
        (FrameType::StreamData, notice(1, "a")),
        (FrameType::Response, refusal()),
    ];
    let followed = follow(vec![(revoked, refusal()), healthy()]).await;
    assert_eq!(
        followed,
        Followed {
            opened: 1,
            pauses: 0,
            notices: 1,
            list_reads: 0,
            stopped: true
        }
    );
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn a_full_vault_is_asked_again_after_a_pause() {
    let full = (vec![(FrameType::Response, refusal())], good_list());
    let followed = follow(vec![full, healthy()]).await;
    assert_eq!(
        followed,
        Followed {
            opened: 2,
            pauses: 1,
            notices: 1,
            list_reads: 1,
            stopped: false
        }
    );
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn a_passing_refusal_keeps_its_error_readable() {
    let (mut watch, server) = stand_in(vec![(FrameType::Response, pending())], Value::Null).await;
    let ScopedWatchOutcome::Refused(error) = closed(&mut watch).await else {
        panic!("the vault refused the watch");
    };
    assert_eq!(error.class, CredentialErrorClass::Transient);
    assert!(error.to_string().contains("grant_revocations_pending"));
    assert_eq!(server.await.unwrap().len(), 1);
}

/// Answers without a socket, so that a test can send bytes that are no JSON and can wait on
/// a clock that jumps.
#[cfg(feature = "transport")]
struct ScriptedTransport {
    frames: VecDeque<transport::WatchFrame>,
    /// The bytes that answer the confirming list. `None` never answers it.
    list: Option<Vec<u8>>,
    list_reads: Arc<AtomicU64>,
}

#[cfg(feature = "transport")]
impl transport::CredentialTransport for ScriptedTransport {
    fn request(
        &mut self,
        body: Vec<u8>,
    ) -> CredentialResolverFuture<'_, Result<Vec<u8>, CredentialResolverError>> {
        let request: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(request["method"], CREDENTIAL_LIST_SCOPED_OP);
        self.list_reads.fetch_add(1, Ordering::SeqCst);
        let list = self.list.clone();
        Box::pin(async move {
            match list {
                Some(bytes) => Ok(bytes),
                None => std::future::pending().await,
            }
        })
    }

    fn subscribe(
        &mut self,
        _body: Vec<u8>,
    ) -> CredentialResolverFuture<'_, Result<u64, CredentialResolverError>> {
        Box::pin(async { Ok(1) })
    }

    fn next_watch(
        &mut self,
        _corr: u64,
    ) -> CredentialResolverFuture<'_, Result<transport::WatchFrame, CredentialResolverError>> {
        let frame = self.frames.pop_front().expect("the watch read too far");
        Box::pin(async move { Ok(frame) })
    }

    fn cancel_watch(&mut self, _corr: u64) -> CredentialResolverFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// The ending of a watch, and how often it read the list.
#[cfg(feature = "transport")]
async fn scripted_ending(
    frames: Vec<transport::WatchFrame>,
    list: Option<&[u8]>,
) -> (ScopedWatchOutcome, u64) {
    let list_reads = Arc::new(AtomicU64::new(0));
    let transport = ScriptedTransport {
        frames: frames.into(),
        list: list.map(<[u8]>::to_vec),
        list_reads: Arc::clone(&list_reads),
    };
    let mut watch = start_scoped_watch(transport, None).await.unwrap();
    // On the paused clock: far later than any limit of the client itself.
    let outcome = tokio::time::timeout(CREDENTIAL_CALL_DEADLINE * 6, watch.closed())
        .await
        .expect("a watch must always say how it ended");
    (outcome, list_reads.load(Ordering::SeqCst))
}

#[cfg(feature = "transport")]
#[tokio::test(start_paused = true)]
async fn a_confirming_list_without_an_answer_is_a_lost_connection() {
    for ending in [
        transport::WatchFrame::Response(serde_json::to_vec(&refusal()).unwrap()),
        transport::WatchFrame::End,
    ] {
        let started = Instant::now();
        let (outcome, list_reads) = scripted_ending(vec![ending], None).await;
        assert!(
            matches!(&outcome, ScopedWatchOutcome::TransportLost(error)
                if error.class == CredentialErrorClass::Transport),
            "{outcome:?}"
        );
        assert_eq!(outcome.next_action(), WatchAction::ReconnectAndReread);
        let waited = started.elapsed();
        assert!(waited >= CREDENTIAL_CALL_DEADLINE, "{waited:?}");
        assert!(waited < CREDENTIAL_CALL_DEADLINE * 2, "{waited:?}");
        assert_eq!(list_reads, 1, "the list is never read again");
    }
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn a_route_closed_under_the_confirming_list_is_a_lost_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(address), listener.accept());
    let (mut server, _) = server.unwrap();
    let consumer = ClaustrumConsumer {
        stream: client.unwrap(),
        route_channel: 7,
        route_epoch: 9,
        next_corr: 1,
    };
    let mut watch = start_scoped_watch(consumer, None).await.unwrap();
    let send = |ty, epoch, corr| {
        Frame::build(
            ty,
            Flags::new(false, Priority::Interactive, false),
            7,
            epoch,
            corr,
            vec![],
        )
        .unwrap()
    };
    let request = read_frame(&mut server).await.unwrap().unwrap();
    let end = send(FrameType::StreamEnd, 9, request.header.corr);
    write_frame(&mut server, &end).await.unwrap();
    let list = read_frame(&mut server).await.unwrap().unwrap();
    assert!(accept_request(&mut server, &list, CREDENTIAL_LIST_SCOPED_OP).await);
    // The end of an earlier route on the same channel says nothing about this one.
    for epoch in [8, 9] {
        let goodbye = send(FrameType::Goodbye, epoch, 0);
        write_frame(&mut server, &goodbye).await.unwrap();
    }
    // The socket stays open, so only the route's end can settle the watch this early.
    let ScopedWatchOutcome::TransportLost(error) = closed(&mut watch).await else {
        panic!("a closed route must use the reconnect path");
    };
    assert_eq!(error.class, CredentialErrorClass::Transport);
    assert!(error.to_string().contains("closed"), "{error}");
    drop(server);
}

#[cfg(feature = "transport")]
#[tokio::test(start_paused = true)]
async fn an_answer_that_cannot_be_read_stops_the_watch() {
    let first = || transport::WatchFrame::Data(serde_json::to_vec(&notice(1, "a")).unwrap());
    for unreadable in UNREADABLE_ENDINGS {
        let answer = || transport::WatchFrame::Response(unreadable.as_bytes().to_vec());
        for (frames, list, list_reads) in [
            (vec![answer()], None, 0),
            (vec![first(), answer()], None, 0),
            (
                vec![transport::WatchFrame::End],
                Some(unreadable.as_bytes()),
                1,
            ),
        ] {
            let (outcome, read) = scripted_ending(frames, list).await;
            assert!(
                matches!(outcome, ScopedWatchOutcome::InvalidResponse(_)),
                "{unreadable}: {outcome:?}"
            );
            assert_eq!(outcome.next_action(), WatchAction::Stop, "{unreadable}");
            assert_eq!(read, list_reads, "{unreadable}");
        }
    }
}

/// Neither a refusal that can be judged nor a listing. `packages/client/src/tests/watch.test.ts`
/// has the same list: both clients must give the same advice for the same bytes.
const UNREADABLE_ENDINGS: [&str; 8] = [
    "not json",
    "",
    "null",
    r#"{"result":{"ok":true}}"#,
    r#"{"result":{"error":null}}"#,
    r#"{"result":{"error":{"class":"transient"}}}"#,
    r#"{"result":{"error":{"code":"not_found"}}}"#,
    r#"{"result":{"error":{"code":"grant_revocations_pending","class":"future"}}}"#,
];

/// Readable refusals with the code and class that the vault could send, and what follows:
/// whether it is confirmed with a list before the first notice, and what the caller does.
/// `packages/client/src/tests/watch.test.ts` has the same list. The class alone decides, also
/// where the code sounds final.
const JUDGED_REFUSALS: [(&str, &str, bool, WatchAction); 8] = [
    ("not_found", "permanent", true, WatchAction::Stop),
    ("not_found", "transient", true, WatchAction::RetryLater),
    ("auth_required", "auth_required", false, WatchAction::Stop),
    ("auth_required", "permanent", false, WatchAction::Stop),
    ("auth_required", "transient", false, WatchAction::RetryLater),
    (
        "grant_revocations_pending",
        "transient",
        false,
        WatchAction::RetryLater,
    ),
    (
        "grant_revocations_pending",
        "permanent",
        false,
        WatchAction::Stop,
    ),
    ("any_code", "context_overflow", false, WatchAction::Stop),
];

fn refusal_bytes(code: &str, class: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"result":{"error":{"code":code, "class":class}}})).unwrap()
}

#[cfg(feature = "transport")]
#[tokio::test(start_paused = true)]
async fn the_class_that_the_vault_sent_decides_what_follows_a_refusal() {
    let first = || transport::WatchFrame::Data(serde_json::to_vec(&notice(1, "a")).unwrap());
    for (code, class, confirmed, action) in JUDGED_REFUSALS {
        let body = refusal_bytes(code, class);
        let answer = || transport::WatchFrame::Response(body.clone());
        for (frames, list, list_reads) in [
            (
                vec![answer()],
                confirmed.then_some(&body[..]),
                u64::from(confirmed),
            ),
            (vec![first(), answer()], None, 0),
            (vec![transport::WatchFrame::End], Some(&body[..]), 1),
        ] {
            let (outcome, read) = scripted_ending(frames, list).await;
            assert!(
                matches!(outcome, ScopedWatchOutcome::Refused(_)),
                "{code} {class}: {outcome:?}"
            );
            assert_eq!(outcome.next_action(), action, "{code} {class}");
            assert_eq!(read, list_reads, "{code} {class}");
        }
    }
}

/// The same with the parts that a caller uses over its own connection.
#[test]
fn tracker_judges_a_decoded_refusal_by_the_class_that_the_vault_sent() {
    for (code, class, confirmed, action) in JUDGED_REFUSALS {
        let error = decode_watch_refusal(&refusal_bytes(code, class)).unwrap();
        assert_eq!(tracked().refusal(&error), action, "{code} {class}");
        let mut unexplained = WatchTracker::default();
        if confirmed {
            assert_eq!(unexplained.refusal(&error), WatchAction::ReadListOnce);
        } else {
            unexplained.closed();
        }
        assert_eq!(unexplained.refusal(&error), action, "{code} {class}");
    }
    for unreadable in UNREADABLE_ENDINGS {
        assert!(
            decode_watch_refusal(unreadable.as_bytes()).is_err(),
            "{unreadable}"
        );
    }
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn route_closed_is_transport_loss() {
    let (mut watch, server) = stand_in(
        vec![(
            FrameType::Error,
            json!({"code":"route_closed", "message":"closed"}),
        )],
        Value::Null,
    )
    .await;
    let outcome = closed(&mut watch).await;
    let ScopedWatchOutcome::TransportLost(error) = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(error.code(), "route_closed");
    assert_eq!(server.await.unwrap().len(), 1);
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn established_route_death_is_transport_loss_for_held_watch() {
    for code in ["unknown_channel", "stale_route_epoch"] {
        let (mut watch, server) =
            stand_in(vec![(FrameType::Error, json!({"code":code}))], Value::Null).await;
        let ScopedWatchOutcome::TransportLost(error) = closed(&mut watch).await else {
            panic!("{code} must use the reconnect path");
        };
        assert_eq!(error.code(), code);
        assert_eq!(error.class, CredentialErrorClass::Transport, "{code}");
        assert_eq!(server.await.unwrap().len(), 1);
    }
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn authority_changed_is_transport_loss_for_reopen() {
    let (mut watch, server) = stand_in(
        vec![(
            FrameType::Error,
            json!({"code":"route_closed", "message":"closed",
            "detail":{"reason":subc_protocol::RouteCloseReason::AuthorityChanged}}),
        )],
        Value::Null,
    )
    .await;
    let ScopedWatchOutcome::TransportLost(error) = closed(&mut watch).await else {
        panic!("authority changes must use the reconnect path");
    };
    assert_eq!(error.code(), "route_closed");
    assert_eq!(server.await.unwrap().len(), 1);
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn unknown_method_is_polling_fallback() {
    let (mut watch, server) = stand_in(
        vec![(
            FrameType::Error,
            json!({"code":"unknown_method", "message":"old vault"}),
        )],
        Value::Null,
    )
    .await;
    assert!(matches!(
        closed(&mut watch).await,
        ScopedWatchOutcome::Unsupported
    ));
    assert_eq!(server.await.unwrap().len(), 1);
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn zero_notice_close_confirms_list_once() {
    for (reply, refused) in [
        (refusal(), true),
        (json!({"result":{"credentials":[], "view":"view"}}), false),
    ] {
        let (mut watch, server) = stand_in(vec![(FrameType::StreamEnd, Value::Null)], reply).await;
        let outcome = closed(&mut watch).await;
        if refused {
            assert!(matches!(outcome, ScopedWatchOutcome::Refused(_)));
        } else {
            assert!(matches!(outcome, ScopedWatchOutcome::NotAccepting));
        }
        assert_eq!(
            server.await.unwrap(),
            vec![
                json!({"method":"auth.watch_scoped", "params":{"enrollment_token":"token"}}),
                json!({"method":"credential.list_scoped", "params":{"enrollment_token":"token"}})
            ]
        );
    }
}

#[test]
fn stand_in_rejects_op_and_extra_read_envelope_keys() {
    for body in [
        json!({"op":"auth.watch_scoped", "params":{}}),
        json!({"method":"auth.watch_scoped", "op":"auth.watch_scoped", "params":{}}),
        json!({"method":"credential.list_scoped", "params":{}, "extra":true}),
        json!({"method":1, "params":{}}),
    ] {
        assert!(serde_json::from_value::<StandInReadRequest>(body).is_err());
    }
    let request =
        serde_json::from_value::<StandInReadRequest>(json!({"method":"credential.list_scoped"}))
            .unwrap();
    assert_eq!(request.method, "credential.list_scoped");
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn malformed_stream_cancels_with_typed_outcome() {
    let (mut watch, server) = stand_in(
        vec![(FrameType::StreamData, json!({"kind":"wrong"}))],
        Value::Null,
    )
    .await;
    assert!(matches!(
        closed(&mut watch).await,
        ScopedWatchOutcome::InvalidNotice
    ));
    assert!(watch.next().await.is_none());
    assert_eq!(server.await.unwrap().len(), 1);
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn stop_sends_cancel_and_settles() {
    let (mut watch, server) = stand_in(vec![], Value::Null).await;
    watch.stop();
    watch.stop();
    assert!(matches!(
        closed(&mut watch).await,
        ScopedWatchOutcome::Stopped
    ));
    assert_eq!(server.await.unwrap().len(), 1);
}

fn tracked() -> WatchTracker {
    let mut tracker = WatchTracker::default();
    tracker.notice(&decoded_notice(1, "epoch", "view", "keys"));
    tracker.inventory_read("view");
    tracker.keys_read("keys");
    tracker
}

fn decoded_notice(seq: u64, epoch: &str, view: &str, keys: &str) -> WatchNotice {
    WatchNotice {
        kind: ScopedWatchKind::Changed,
        seq,
        epoch: epoch.into(),
        view: view.into(),
        keys: keys.into(),
    }
}

#[test]
fn tracker_first_notice_rereads_inventory_and_keys() {
    assert_eq!(
        WatchTracker::default().notice(&decoded_notice(1, "epoch", "view", "keys")),
        WatchAction::Reread {
            inventory: true,
            keys: true
        }
    );
    let mut tracker = WatchTracker::default();
    tracker.inventory_read("view");
    tracker.keys_read("keys");
    assert_eq!(
        tracker.notice(&decoded_notice(1, "epoch", "view", "keys")),
        WatchAction::Reread {
            inventory: true,
            keys: false
        }
    );
}

#[test]
fn tracker_contiguous_unchanged_notice_needs_no_read() {
    assert_eq!(
        tracked().notice(&decoded_notice(2, "epoch", "view", "keys")),
        WatchAction::Reread {
            inventory: false,
            keys: false
        }
    );
}

#[test]
fn tracker_view_change_rereads_inventory_only() {
    assert_eq!(
        tracked().notice(&decoded_notice(2, "epoch", "new-view", "keys")),
        WatchAction::Reread {
            inventory: true,
            keys: false
        }
    );
}

#[test]
fn tracker_epoch_change_rereads_inventory() {
    assert_eq!(
        tracked().notice(&decoded_notice(2, "new-epoch", "view", "keys")),
        WatchAction::Reread {
            inventory: true,
            keys: false
        }
    );
}

#[test]
fn tracker_sequence_gap_rereads_inventory() {
    assert_eq!(
        tracked().notice(&decoded_notice(3, "epoch", "view", "keys")),
        WatchAction::Reread {
            inventory: true,
            keys: false
        }
    );
}

#[test]
fn tracker_keys_only_change_rereads_keys_only() {
    assert_eq!(
        tracked().notice(&decoded_notice(2, "epoch", "view", "new-keys")),
        WatchAction::Reread {
            inventory: false,
            keys: true
        }
    );
}

#[test]
fn tracker_unacknowledged_view_keeps_requesting_a_read() {
    let mut tracker = tracked();
    tracker.notice(&decoded_notice(2, "epoch", "new-view", "keys"));
    assert_eq!(
        tracker.notice(&decoded_notice(3, "epoch", "new-view", "keys")),
        WatchAction::Reread {
            inventory: true,
            keys: false
        }
    );
}

#[test]
fn tracker_close_after_notices_resubscribes_once() {
    assert_eq!(tracked().closed(), WatchAction::ResubscribeAndReread);
}

#[test]
fn tracker_duplicate_close_stops() {
    let mut tracker = tracked();
    tracker.closed();
    assert_eq!(tracker.closed(), WatchAction::Stop);
}

#[test]
fn tracker_zero_notice_close_reads_list_once_never_resubscribes() {
    let mut tracker = WatchTracker::default();
    assert_eq!(tracker.closed(), WatchAction::ReadListOnce);
    assert_eq!(tracker.closed(), WatchAction::Stop);
}

#[test]
fn tracker_zero_notice_list_success_waits_for_caller() {
    let mut tracker = WatchTracker::default();
    tracker.closed();
    assert_eq!(tracker.list_result(true), WatchAction::RetryLater);
}

#[test]
fn tracker_zero_notice_list_refusal_stops() {
    let mut tracker = WatchTracker::default();
    tracker.closed();
    assert_eq!(tracker.list_result(false), WatchAction::Stop);
}

#[test]
fn tracker_route_loss_reconnects_and_rereads() {
    assert_eq!(tracked().route_lost(), WatchAction::ReconnectAndReread);
}

#[test]
fn tracker_confirming_read_transport_loss_reconnects() {
    let mut tracker = WatchTracker::default();
    tracker.closed();
    assert_eq!(tracker.route_lost(), WatchAction::ReconnectAndReread);
}

#[test]
fn tracker_duplicate_route_loss_stops() {
    let mut tracker = tracked();
    tracker.route_lost();
    assert_eq!(tracker.route_lost(), WatchAction::Stop);
}

#[test]
fn tracker_unsolicited_list_result_stops() {
    assert_eq!(tracked().list_result(true), WatchAction::Stop);
}

#[test]
fn tracker_unknown_method_is_named_fallback() {
    assert_eq!(tracked().unknown_method(), WatchAction::Fallback);
}

#[test]
fn tracker_refusal_stops() {
    assert_eq!(tracked().refused(), WatchAction::Stop);
}

fn refused_with(class: CredentialErrorClass) -> CredentialResolverError {
    CredentialResolverError::new(class, "refused")
}

#[test]
fn tracker_judges_a_refusal_by_its_class() {
    for (class, action) in [
        (CredentialErrorClass::Transient, WatchAction::RetryLater),
        (CredentialErrorClass::Permanent, WatchAction::Stop),
        (CredentialErrorClass::AuthRequired, WatchAction::Stop),
        (CredentialErrorClass::CredentialAbsent, WatchAction::Stop),
        (CredentialErrorClass::ContextOverflow, WatchAction::Stop),
    ] {
        let error = refused_with(class);
        assert_eq!(WatchAction::after_refusal(&error), action, "{class:?}");
        // The watch's own final reply after a notice, and the refused confirming list.
        assert_eq!(tracked().refusal(&error), action, "{class:?}");
        let mut unexplained = WatchTracker::default();
        assert_eq!(unexplained.closed(), WatchAction::ReadListOnce);
        assert_eq!(unexplained.refusal(&error), action, "{class:?}");
        assert_eq!(unexplained.refusal(&error), WatchAction::Stop);
    }
}

#[test]
fn tracker_not_found_without_a_notice_reads_the_list_once() {
    let not_found = refused_with(CredentialErrorClass::CredentialAbsent);
    let mut full = WatchTracker::default();
    assert_eq!(full.refusal(&not_found), WatchAction::ReadListOnce);
    assert_eq!(full.list_result(true), WatchAction::RetryLater);
    let mut unauthorized = WatchTracker::default();
    assert_eq!(unauthorized.refusal(&not_found), WatchAction::ReadListOnce);
    assert_eq!(unauthorized.refusal(&not_found), WatchAction::Stop);
}

#[test]
fn tracker_notice_after_close_stops() {
    let mut tracker = tracked();
    tracker.closed();
    assert_eq!(
        tracker.notice(&decoded_notice(2, "epoch", "new-view", "keys")),
        WatchAction::Stop
    );
}

#[test]
fn tracker_reopen_forgets_old_sequence_and_notices() {
    let mut tracker = tracked();
    tracker.closed();
    tracker.opened();
    assert_eq!(tracker.closed(), WatchAction::ReadListOnce);
    tracker.opened();
    assert_eq!(
        tracker.notice(&decoded_notice(2, "epoch", "view", "keys")),
        WatchAction::Reread {
            inventory: true,
            keys: false
        }
    );
}
