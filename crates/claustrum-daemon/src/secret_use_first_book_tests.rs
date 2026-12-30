use super::*;
use credentials_core::{agent_secret::SecretScope, test_support::secret_page};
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
            let incarnation: String = rusqlite::Connection::open(db)
                .unwrap()
                .query_row(
                    "SELECT incarnation FROM agent_secrets WHERE name = 'key'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let request = params();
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

            assert!(store.test_answer_fleet_catch_up(FLEET, 10).unwrap());
            assert!(!store.fleet_guard_waiting_for_first_book());
            let reply = body(route.await.unwrap());
            assert_eq!(
                reply["status"], "released",
                "expected the retried use, got {reply}"
            );
            assert_eq!(reply["location"], "authorization_basic:git");
        });
}
