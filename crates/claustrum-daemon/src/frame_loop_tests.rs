use super::*;
use crate::{
    admin_surface::AdminSurface,
    control_flags,
    federation::outbound::RegistrationClaims,
    limiter::{Caps, FetchLimiter},
    read_surface::ReadSurface,
    tests::{
        bind_reserved_route,
        federation_fixture_support::{wait_for_signal, wait_until},
        scoped_rig_with_db,
    },
    Egress, RouteEpochs, EGRESS_BUFFER,
};
use credentials_core::{
    engine::RefreshEngine,
    oauth::OAuthCredential,
    record::VaultRecord,
    refresh_adapters::{HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens},
};
use std::{
    collections::VecDeque,
    future::Future as _,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use subc_protocol::{
    session::{ModuleControlRequest, ModuleControlResponse},
    ErrorBody, Frame, FrameType, Principal, PROTOCOL_VERSION,
};
use tokio::{
    sync::{mpsc, Notify},
    task::JoinHandle,
};

const ID: &str = "oauth:example";

/// A service that has received the refresh token and holds its answer back.
#[derive(Clone, Default)]
struct SlowService {
    asked: Arc<Notify>,
    answer: Arc<Notify>,
}

#[async_trait::async_trait]
impl RefreshAdapter for SlowService {
    fn name(&self) -> &str {
        "slow"
    }

    async fn refresh(
        &self,
        _: &OAuthCredential,
        _: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        self.asked.notify_one();
        self.answer.notified().await;
        Ok(RefreshedTokens {
            access_token: "new-access".to_string().into(),
            refresh_token: "new-refresh".to_string().into(),
            expires_at_ms: None,
            github_app_permissions: None,
            scope: Default::default(),
        })
    }
}

#[tokio::test]
async fn the_vault_saves_a_running_renewal_before_it_stops() {
    let (_, admin, store, _, _root) = scoped_rig_with_db(231);
    let service = SlowService::default();
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&store),
        vec![Arc::new(service.clone())],
        Arc::new(crate::test_support::NoHttp),
    ));
    let surface = Arc::new(ReadSurface::new(
        Arc::clone(&engine),
        FetchLimiter::new(Caps::default()),
    ));
    let oauth = OAuthCredential {
        access_token: "old-access".to_string().into(),
        refresh_token: "old-refresh".to_string().into(),
        expires_at_ms: Some(0),
        token_url: "https://api.example.com/token".into(),
        client_id: None,
        client_secret: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    store
        .create(
            ID,
            &VaultRecord::new_oauth("fixture", "slow", oauth, b"old-access".to_vec()),
        )
        .unwrap();

    // The reader goes away while the service works on the renewal.
    let reader = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { engine.get(ID, None, false).await }
    });
    service.asked.notified().await;
    reader.abort();
    let _ = reader.await;

    let (connection, mut ingress) = mpsc::channel(1);
    let (control, _control_replies) = mpsc::channel(8);
    let (route, _route_replies) = mpsc::channel(8);
    let egress = Egress { control, route };
    let control = RegistrationClaims::new(egress.control.clone());
    let routes = Arc::new(RouteEpochs::default());
    let mut deferred = VecDeque::new();
    let mut stopping = std::pin::pin!(serve_until_closed(StartupFrames {
        ingress: &mut ingress,
        deferred: &mut deferred,
        control: &control,
        gate: None,
        egress: &egress,
        surface: &surface,
        admin: &admin,
        routes: &routes,
    }));
    drop(connection);
    let mut idle = Context::from_waker(Waker::noop());
    assert!(
        matches!(stopping.as_mut().poll(&mut idle), Poll::Pending),
        "the vault must wait for the service's answer"
    );
    service.answer.notify_one();
    stopping.await.unwrap();

    let saved = store.get(ID).unwrap();
    assert_eq!(saved.record_version, 2);
    assert!(saved.oauth.unwrap().refresh_token.expose() == "new-refresh");
    assert!(store.list_intents().unwrap().is_empty());
}

#[test]
fn the_wait_for_renewals_ends_before_the_service_ends_the_vault() {
    // Ending the watches comes before the wait for renewals, and sending the last
    // replies comes after it. Each may take this grace period.
    let others = crate::SHUTDOWN_EGRESS_GRACE * 2;
    assert!(RENEWAL_WAIT_LIMIT + others <= Duration::from_secs(25));
    // A provider often takes seconds to answer. A shorter wait would lose the login's only
    // token whenever the vault stops at the wrong moment.
    assert!(RENEWAL_WAIT_LIMIT >= Duration::from_secs(15));
}

const CHANNEL: u16 = 7;

/// The frame loop on its own task, so a loop that blocks its thread can't block the test.
struct Serving {
    connection: mpsc::Sender<Result<Frame, ModuleError>>,
    replies: mpsc::Receiver<Frame>,
    ended: JoinHandle<Result<(), ModuleError>>,
}

impl Serving {
    fn start(
        surface: &Arc<ReadSurface>,
        admin: &Arc<AdminSurface>,
        routes: &Arc<RouteEpochs>,
    ) -> Self {
        let (connection, mut ingress) = mpsc::channel(8);
        let (control, replies) = mpsc::channel(8);
        let (surface, admin, routes) = (
            Arc::clone(surface),
            Arc::clone(admin),
            Arc::clone(routes),
        );
        let ended = tokio::spawn(async move {
            let (route, _route_replies) = mpsc::channel(8);
            let egress = Egress { control, route };
            let control = RegistrationClaims::new(egress.control.clone());
            let mut deferred = VecDeque::new();
            serve_until_closed(StartupFrames {
                ingress: &mut ingress,
                deferred: &mut deferred,
                control: &control,
                gate: None,
                egress: &egress,
                surface: &surface,
                admin: &admin,
                routes: &routes,
            })
            .await
        });
        Self {
            connection,
            replies,
            ended,
        }
    }

    async fn send(&self, ty: FrameType, route: (u16, u32), corr: u64, body: Vec<u8>) {
        let (channel, epoch) = route;
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            ty,
            control_flags(),
            channel,
            epoch,
            corr,
            body,
        )
        .unwrap();
        wait_for_signal(self.connection.send(Ok(frame)))
            .await
            .unwrap();
    }

    async fn reply(&mut self) -> Frame {
        wait_for_signal(self.replies.recv()).await.unwrap()
    }
}

fn reserved(module: &str) -> Principal {
    Principal::Reserved {
        module_id: module.into(),
    }
}

/// A bind of [`CHANNEL`] by `module`. An unreadable one says something about its caller that
/// no version of the vault can decode, which shows only after the old bind was given up.
fn bind(epoch: u32, module: &str, readable: bool) -> Vec<u8> {
    let mut bind = serde_json::to_value(ModuleControlRequest::RouteBind {
        route_channel: CHANNEL,
        epoch,
        target: subc_protocol::RouteTarget::ToolProvider {
            module_id: credentials_core::contract::MODULE_ID.into(),
        },
        identity: subc_protocol::BindIdentity::new("local", "s"),
        principal: Some(reserved(module)),
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: None,
        call_mode: None,
    })
    .unwrap();
    if !readable {
        bind["caller"] = serde_json::json!({ "spawn": 9_007_199_254_740_992_u64 });
    }
    serde_json::to_vec(&bind).unwrap()
}

/// Holds an approved write until `finish`. Dropping this ends the write, too, so a check that
/// fails can't hang the test.
struct SlowWrite {
    release: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl SlowWrite {
    async fn start(admin: &Arc<AdminSurface>) -> Self {
        let (started, writing) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let admin = Arc::clone(admin);
        let thread = std::thread::spawn(move || {
            admin.approved_write_for_test(|| {
                started.send(()).unwrap();
                let _ = released.recv();
            });
        });
        writing.await.unwrap();
        Self { release, thread }
    }

    fn finish(self) {
        drop(self.release);
        self.thread.join().unwrap();
    }
}

/// A route closes, or its channel gets a bind that the vault can't read, while another
/// caller's write waits for the disk. The vault still shows that it is alive, and it takes
/// the frames after that in their order: the channel's next user keeps its bind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pings_and_health_checks_pass_the_end_of_a_bind_that_waits_for_a_write() {
    for closed_by_goodbye in [true, false] {
        let (surface, admin, _store, _, _root) = scoped_rig_with_db(232);
        let routes = Arc::new(RouteEpochs::default());
        bind_reserved_route(&surface, &admin, &routes, CHANNEL, 1, "first", "local").await;
        let write = SlowWrite::start(&admin).await;
        let mut serving = Serving::start(&surface, &admin, &routes);

        if closed_by_goodbye {
            serving
                .send(FrameType::Goodbye, (CHANNEL, 1), 0, Vec::new())
                .await;
        } else {
            serving
                .send(FrameType::Request, (0, 0), 1, bind(2, "unread", false))
                .await;
        }
        serving
            .send(FrameType::Request, (0, 0), 2, bind(3, "second", true))
            .await;
        serving.send(FrameType::Ping, (0, 0), 3, Vec::new()).await;
        let health = serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap();
        serving.send(FrameType::Request, (0, 0), 4, health).await;
        serving
            .send(FrameType::Goodbye, (0, 0), 5, Vec::new())
            .await;

        let pong = serving.reply().await;
        assert_eq!((pong.header.ty, pong.header.corr), (FrameType::Pong, 3));
        let health = serving.reply().await;
        assert_eq!(
            (health.header.ty, health.header.corr),
            (FrameType::Response, 4)
        );
        assert!(matches!(
            serde_json::from_slice(&health.body).unwrap(),
            ModuleControlResponse::HealthCheck { .. }
        ));
        assert_eq!(
            admin.principal(CHANNEL),
            Some(reserved("first")),
            "the write must still see the old bind"
        );
        assert_eq!(routes.expected(CHANNEL), None);
        assert!(serving.replies.try_recv().is_err());
        assert!(!serving.ended.is_finished());

        write.finish();
        if !closed_by_goodbye {
            let refusal = serving.reply().await;
            assert_eq!(
                (refusal.header.ty, refusal.header.corr),
                (FrameType::Error, 1)
            );
            let error: ErrorBody = serde_json::from_slice(&refusal.body).unwrap();
            assert_eq!(error.code, "invalid_control_body");
        }
        let bound = serving.reply().await;
        assert_eq!(
            (bound.header.ty, bound.header.corr),
            (FrameType::Response, 2)
        );
        wait_for_signal(serving.ended).await.unwrap().unwrap();
        assert_eq!(admin.principal(CHANNEL), Some(reserved("second")));
        assert_eq!(routes.expected(CHANNEL), Some(3));
    }
}

/// The vault keeps only so many frames back for a closing route. Up to that number a ping is
/// still answered, and from then on nothing more is read until the route is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ping_passes_63_waiting_frames_and_waits_behind_64() {
    assert_eq!(EGRESS_BUFFER, 64);
    let (surface, admin, _store, _, _root) = scoped_rig_with_db(233);
    let routes = Arc::new(RouteEpochs::default());
    bind_reserved_route(&surface, &admin, &routes, CHANNEL, 1, "first", "local").await;
    let write = SlowWrite::start(&admin).await;
    let mut serving = Serving::start(&surface, &admin, &routes);
    serving
        .send(FrameType::Goodbye, (CHANNEL, 1), 0, Vec::new())
        .await;
    // A cancellation of nothing: the vault has only to keep it back.
    for corr in 100..163 {
        serving
            .send(FrameType::Cancel, (0, 0), corr, Vec::new())
            .await;
    }
    serving.send(FrameType::Ping, (0, 0), 1, Vec::new()).await;
    let pong = serving.reply().await;
    assert_eq!((pong.header.ty, pong.header.corr), (FrameType::Pong, 1));

    serving
        .send(FrameType::Cancel, (0, 0), 163, Vec::new())
        .await;
    serving.send(FrameType::Ping, (0, 0), 2, Vec::new()).await;
    // The 64th frame is taken, and the ping after it stays in the connection.
    let connection = serving.connection.clone();
    wait_until(|| connection.capacity() + 1 == connection.max_capacity()).await;
    assert!(serving.replies.try_recv().is_err());
    assert!(admin.principal(CHANNEL).is_some());

    write.finish();
    let pong = serving.reply().await;
    assert_eq!((pong.header.ty, pong.header.corr), (FrameType::Pong, 2));
    assert!(admin.principal(CHANNEL).is_none(), "the route closed first");
    serving
        .send(FrameType::Goodbye, (0, 0), 3, Vec::new())
        .await;
    wait_for_signal(serving.ended).await.unwrap().unwrap();
}

/// The end of a bind can come late. The channel's next user keeps its bind.
#[test]
fn the_end_of_an_old_bind_leaves_the_next_one_alone() {
    let (_, admin, _store, _, _root) = scoped_rig_with_db(234);
    admin.record_bind_at(CHANNEL, 1, reserved("first"), "");
    let ending = admin.bound_epoch(CHANNEL).unwrap();
    admin.record_bind_at(CHANNEL, 2, reserved("second"), "");
    admin.drop_bind_at(CHANNEL, ending);
    assert_eq!(admin.principal(CHANNEL), Some(reserved("second")));
    admin.drop_bind_at(CHANNEL, 2);
    assert_eq!(admin.principal(CHANNEL), None);
}
