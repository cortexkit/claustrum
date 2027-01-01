use super::*;
use credentials_core::{
    agent_secret::SecretScope,
    audit::{AuditCtx, AuditOp},
    test_support::secret_page,
};
use std::{
    future::Future,
    pin::pin,
    task::{Context, Wake, Waker},
    time::Duration,
};
use tokio::sync::{oneshot, Notify};

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const COMPUTER: &str = "22222222222222222222222222222222";

#[tokio::test]
async fn local_login_omits_sign_in_when_the_browser_has_not_declared_it() {
    let (surface, admin, store, db, _root) = crate::tests::scoped_rig_with_db(243);
    let admin = Arc::new(
        Arc::try_unwrap(admin)
            .ok()
            .unwrap()
            .with_fleet_machine(Some(COMPUTER)),
    );
    put_login(&store, "login");
    secret_page::switched(&store, FLEET, true);
    let incarnation: String = rusqlite::Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT incarnation FROM agent_secrets WHERE name = 'login'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let request = login_params();
    let scope = SecretScope::SiteLogin {
        origin: request["target"]["origin"].as_str().unwrap().into(),
    };
    let mut grant = secret_page::agent_grant_input(
        &format!("{:032x}", 1),
        COMPUTER,
        "login",
        &scope,
        "agent-A",
        false,
        None,
    );
    grant.rows[0].actions = vec![
        credentials_core::agent_policy::secret_vocabulary::load()
            .unwrap()
            .sign_in,
    ];
    secret_page::accept_secret_grant(&store, FLEET, grant, 1, &incarnation);

    let browser = principal("cerebellum");
    let local = body(serve_agent_use_attempt(
        &store,
        Some(COMPUTER),
        Some(&browser),
        &request,
        false,
        || 10,
    ));
    assert_eq!(local["sign_in"], true);
    let reply = body(
        crate::secret_call_route::serve_secret_call(
            &surface,
            &admin,
            Some(&browser),
            "secret.use",
            &request,
        )
        .await
        .unwrap(),
    );
    assert_eq!(reply["status"], "released");
    assert!(!reply.as_object().unwrap().contains_key("sign_in"));
}

struct RouteWake(Notify);

impl Wake for RouteWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

#[test]
fn paused_website_keys_wait_only_until_the_shared_ten_second_deadline() {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let (surface, admin, store, db, _root) = crate::tests::scoped_rig_with_db(246);
            let admin = Arc::new(
                Arc::try_unwrap(admin)
                    .ok()
                    .unwrap()
                    .with_fleet_machine(Some(COMPUTER)),
            );
            put_basic(&store, "key");
            store
                .set_federation_self_member_audited(
                    &format!("fed-computer:{COMPUTER}"),
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .unwrap();
            secret_page::switched(&store, FLEET, false);
            let aft = principal("aft");
            let request = params();
            observe_head_stamp(&store, &stamp(ScopeKind::Head)).unwrap();
            let call = || {
                crate::secret_call_route::serve_secret_call(
                    &surface,
                    &admin,
                    Some(&aft),
                    "secret.use",
                    &request,
                )
            };
            let mut first = Box::pin(call());
            let wake = Arc::new(RouteWake(Notify::new()));
            let waker = Waker::from(Arc::clone(&wake));
            assert!(first
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());
            wake.0.notified().await;
            assert!(first
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());

            tokio::time::advance(Duration::from_millis(9_999)).await;
            let cards = || {
                rusqlite::Connection::open(&db)
                    .unwrap()
                    .query_row("SELECT count(*) FROM secret_agent_cards", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .unwrap()
            };
            assert!(first
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());
            assert_eq!(cards(), 0);

            let mut late = Box::pin(call());
            assert!(late
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());
            wake.0.notified().await;
            assert!(late
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());
            assert_eq!(cards(), 0);

            tokio::time::advance(Duration::from_millis(1)).await;
            let deadline = tokio::time::Instant::now();
            let first = body(first.await.unwrap());
            let late = body(late.await.unwrap());
            assert_eq!(first["status"], "approval_required");
            assert!(first["request_id"].is_string());
            assert_eq!(late, first);
            assert_eq!(body(call().await.unwrap()), first);
            assert_eq!(
                tokio::time::Instant::now(),
                deadline,
                "a later call does not start a new wait"
            );
            assert_eq!(cards(), 1);
        });
}

#[test]
fn cancelling_a_waiting_website_key_leaves_the_store_and_blocking_thread_free() {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let (surface, admin, store, db, _root) = crate::tests::scoped_rig_with_db(247);
            let admin = Arc::new(
                Arc::try_unwrap(admin)
                    .ok()
                    .unwrap()
                    .with_fleet_machine(Some(COMPUTER)),
            );
            put_basic(&store, "key");
            store
                .set_federation_self_member_audited(
                    &format!("fed-computer:{COMPUTER}"),
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .unwrap();
            secret_page::switched(&store, FLEET, false);
            let aft = principal("aft");
            let request = params();
            observe_head_stamp(&store, &stamp(ScopeKind::Head)).unwrap();
            let mut route = Box::pin(crate::secret_call_route::serve_secret_call(
                &surface,
                &admin,
                Some(&aft),
                "secret.use",
                &request,
            ));
            let wake = Arc::new(RouteWake(Notify::new()));
            let waker = Waker::from(Arc::clone(&wake));
            assert!(route
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());
            wake.0.notified().await;
            assert!(route
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());

            // This needs both the only blocking thread and the store writer while the call waits.
            let writer = Arc::clone(&store);
            tokio::task::spawn_blocking(move || writer.record_secrets_sync(false))
                .await
                .unwrap()
                .unwrap();
            drop(route);
            tokio::time::advance(Duration::from_secs(10)).await;
            tokio::task::yield_now().await;
            tokio::task::spawn_blocking(|| {}).await.unwrap();
            let count = rusqlite::Connection::open(db)
                .unwrap()
                .query_row("SELECT count(*) FROM secret_agent_cards", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap();
            assert_eq!(
                count, 0,
                "cancelling the call cancels its eventual card filing"
            );
        });
}

#[tokio::test]
async fn saved_website_sign_in_does_not_get_a_new_card_during_a_fleet_pause() {
    let (surface, admin, store, db, _root) = crate::tests::scoped_rig_with_db(248);
    let admin = Arc::new(
        Arc::try_unwrap(admin)
            .ok()
            .unwrap()
            .with_fleet_machine(Some(COMPUTER)),
    );
    put_login(&store, "login");
    store
        .set_federation_self_member_audited(
            &format!("fed-computer:{COMPUTER}"),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    secret_page::switched(&store, FLEET, false);
    let browser = principal("cerebellum");
    let request = login_params();
    let reply = body(
        crate::secret_call_route::serve_secret_call(
            &surface,
            &admin,
            Some(&browser),
            "secret.use",
            &request,
        )
        .await
        .unwrap(),
    );
    assert_eq!(reply, SecretError::GrantRevocationsPending.body());
    let cards = rusqlite::Connection::open(db)
        .unwrap()
        .query_row("SELECT count(*) FROM secret_agent_cards", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap();
    assert_eq!(cards, 0);
}

#[test]
fn secret_use_retries_a_paused_fleet_release_after_the_first_book() {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let (surface, admin, store, db, _root) = crate::tests::scoped_rig_with_db(244);
            let admin = Arc::new(
                Arc::try_unwrap(admin)
                    .ok()
                    .unwrap()
                    .with_fleet_machine(Some(COMPUTER)),
            );
            put_basic(&store, "key");
            secret_page::switched(&store, FLEET, false);
            let incarnation: String = rusqlite::Connection::open(&db)
                .unwrap()
                .query_row(
                    "SELECT incarnation FROM agent_secrets WHERE name = 'key'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let request = params();
            observe_head_stamp(&store, &stamp(ScopeKind::Head)).unwrap();
            let scope = SecretScope::ApiKey {
                host: request["target"]["host"].as_str().unwrap().into(),
                path_prefix: Some("/repos/a".into()),
                location: "authorization_basic:git".into(),
            };
            let grant = secret_page::agent_grant_input(
                &format!("{:032x}", 1),
                COMPUTER,
                "key",
                &scope,
                "agent-A",
                false,
                None,
            );
            secret_page::accept_secret_grant(&store, FLEET, grant, 1, &incarnation);
            store.start_fleet_guard().unwrap();
            assert!(store.fleet_guard_waiting_for_first_book());

            // Occupy the blocking thread so the first poll must register a wake for the
            // initial store attempt. Once it wakes, poll again with startup still closed.
            let (unblock, blocked) = std::sync::mpsc::channel::<()>();
            let (started, ready) = oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = blocked.recv();
            });
            ready.await.unwrap();
            let principal = principal("aft");
            let mut route = pin!(crate::secret_call_route::serve_secret_call(
                &surface,
                &admin,
                Some(&principal),
                "secret.use",
                &request,
            ));
            let wake = Arc::new(RouteWake(Notify::new()));
            let waker = Waker::from(Arc::clone(&wake));
            assert!(route
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending());
            drop(unblock);
            blocker.await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), wake.0.notified())
                .await
                .unwrap();
            assert!(
                route
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending(),
                "the first attempt must wait rather than return the paused reply"
            );

            tokio::time::advance(Duration::from_secs(7)).await;
            assert!(
                route
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending(),
                "the startup wait for a website key does not stop at five seconds"
            );
            assert!(store.test_answer_fleet_catch_up(FLEET, 10).unwrap());
            assert!(!store.fleet_guard_waiting_for_first_book());
            let caught_up = tokio::time::Instant::now();
            let reply = body(route.await.unwrap());
            // The clock is paused: it moves only if nothing but a timer could wake the call.
            assert_eq!(
                caught_up.elapsed(),
                Duration::ZERO,
                "the end of the pause wakes the call, not the end of its ten seconds"
            );
            assert_eq!(
                reply["status"], "released",
                "expected the retried use, got {reply}"
            );
            assert_eq!(reply["location"], "authorization_basic:git");
            let cards = rusqlite::Connection::open(db)
                .unwrap()
                .query_row("SELECT count(*) FROM secret_agent_cards", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap();
            assert_eq!(cards, 0, "catch-up within the wait did not ask a question");
        });
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_program_request_after_first_book(watch_refused: bool) {
    use credentials_core::audit::{AuditCtx, AuditOp};
    use std::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::Poll,
    };

    async fn finish_store_attempt<F: Future>(mut route: Pin<&mut F>, wake: &Arc<RouteWake>) {
        let (unblock, blocked) = std::sync::mpsc::channel::<()>();
        let (started, ready) = oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = blocked.recv();
        });
        ready.await.unwrap();
        let waker = Waker::from(Arc::clone(wake));
        let polled = route.as_mut().poll(&mut Context::from_waker(&waker));
        drop(unblock);
        blocker.await.unwrap();
        assert!(polled.is_pending());
        wake.0.notified().await;
    }

    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let (_root, store) = rig(&format!("program-first-book-{watch_refused}"));
            put_basic(&store, "key");
            programs_on(&store);
            store
                .set_federation_self_member_audited(
                    MACHINE,
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .unwrap();
            secret_page::switched(&store, FLEET, false);
            store.start_fleet_guard().unwrap();
            assert!(store.fleet_guard_waiting_for_first_book());

            let request = program_input_params();
            let aft = principal("aft");
            let clock_store = Arc::clone(&store);
            let attempts = AtomicUsize::new(0);
            let mut route = pin!(serve_program_input(
                &store,
                Some(COMPUTER),
                Some(&aft),
                &request,
                move || {
                    if watch_refused && attempts.fetch_add(1, Ordering::Relaxed) == 1 {
                        clock_store.fleet_guard_watch_ended(true);
                    }
                    1000
                },
                std::future::ready(ProgramInputReadiness::Unavailable),
            ));
            let wake = Arc::new(RouteWake(Notify::new()));
            let waker = Waker::from(Arc::clone(&wake));
            finish_store_attempt(route.as_mut(), &wake).await;
            assert!(
                route
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending(),
                "the request must wait for the startup book instead of reporting a pause"
            );

            if !watch_refused {
                store
                    .secret_operator_delete_audited("key", "fixture")
                    .unwrap();
            }
            assert!(store.test_answer_fleet_catch_up(FLEET, 10).unwrap());
            assert!(!store.fleet_guard_waiting_for_first_book());
            wake.0.notified().await;
            finish_store_attempt(route.as_mut(), &wake).await;

            let Poll::Ready(reply) = route.as_mut().poll(&mut Context::from_waker(&waker)) else {
                panic!("a program request must not wait a second time for the startup book");
            };
            assert_eq!(
                body(reply.unwrap()),
                if watch_refused {
                    body(AgentUseAnswer::SharedPaused.into_reply())
                } else {
                    not_found_because("unknown_name")
                }
            );
        });
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_program_request_waits_for_the_first_book_and_checks_the_key_again() {
    check_program_request_after_first_book(false);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_program_request_does_not_wait_again_if_the_book_watch_is_refused() {
    check_program_request_after_first_book(true);
}
