use std::{
    future::ready,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

use super::{lifecycle::REPORT, *};
use crate::{
    federation::{outbound::encode_request_body, RouteCall},
    tests::{routed_reply, scoped_rig_with_db},
    FrameType,
};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    fleet_record_guard::{FleetReport, ReportSink, ResultState},
    store::fleet_records::{DeviceSnapshot, RecordKey},
    test_support::fleet_records as fixtures,
    CredentialKind, EncryptedStore, MasterKey, RefreshEngine, VaultRecord,
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use ring::signature::{Ed25519KeyPair, KeyPair};

#[path = "../../../credentials-module/tests/fixtures/fleet_deny_sign_producer.rs"]
mod deny_producer;
#[path = "inventory_tests.rs"]
mod inventory_tests;
#[path = "../../../credentials-module/tests/fixtures/fleet_revoke_producer.rs"]
mod producer;
#[path = "../../../credentials-module/tests/fixtures/permissions_secret_fleet_producer.rs"]
mod secret_producer;
#[path = "shown_tests.rs"]
mod shown_tests;
#[path = "watch_key_book_tests.rs"]
mod watch_key_book_tests;

const MACHINE: &str = "0000000000000000000000000000000a";
const PEER: &str = "0000000000000000000000000000000b";
pub(super) const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

pub(super) fn callosum_unavailable() -> crate::federation::OutboundError {
    crate::federation::OutboundError::Unavailable("no reply".into())
}

fn revoke_refusal(code: &str) -> crate::federation::OutboundError {
    crate::federation::OutboundError::ModuleRefused {
        code: code.into(),
        message: String::new(),
        refusal: Some(json!({"code":code})),
    }
}

struct RevokeRig {
    surface: Arc<ReadSurface>,
    admin: Arc<crate::admin_surface::AdminSurface>,
    db: std::path::PathBuf,
    _root: credentials_core::test_support::TestTempDir,
    grant: RecordKey,
    calls: mpsc::UnboundedReceiver<RouteCall>,
}

impl RevokeRig {
    async fn new(
        grant_id: &str,
        respond: impl Fn(usize, &Value) -> Result<Value, crate::federation::OutboundError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        let (surface, admin, store, db, _root) = scoped_rig_with_db(237);
        let surface = ready_surface(surface);
        let admin = Arc::new(
            Arc::try_unwrap(admin)
                .ok()
                .unwrap()
                .with_fleet_machine(Some(MACHINE)),
        );
        admin.record_bind_at(
            82,
            1,
            Principal::Reserved {
                module_id: "cingulate".into(),
            },
            "",
        );
        store.fleet_name_current(FLEET).unwrap();
        install_bot(&store, &db);
        let phone = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
        let devices = json!({"devices":[phone_row(&db, 1, &phone)]});
        surface.fleet_carrier.set_test_book(
            &surface,
            &fixture_watch_book(&surface, &devices, &json!({"peers":[]})),
        );
        let (out, calls) = mpsc::unbounded_channel();
        let attempts = AtomicUsize::new(0);
        assert!(surface
            .fleet_carrier
            .stub
            .set(Arc::new(move |call| {
                let reply = match call.request["method"].as_str().unwrap() {
                    keybook::DEVICES => Ok(devices.clone()),
                    keybook::PEERS => Ok(json!({"peers":[]})),
                    REPORT => Ok(json!({"queued":true})),
                    lifecycle::REVOKE_SIGN => {
                        let reply = respond(
                            attempts.fetch_add(1, Ordering::SeqCst),
                            &call.request["params"]["record"],
                        );
                        out.send(call).unwrap();
                        reply
                    }
                    _ => panic!("unexpected method"),
                };
                Box::pin(std::future::ready(reply))
            }))
            .is_ok());
        let now = now_ms();
        let (grant, bytes) = fixtures::device_grant(
            fixtures::grant_input(grant_id.into(), MACHINE),
            FLEET,
            now,
            now + 60_000,
            &phone,
        );
        deliver(&surface, &params(&bytes)).await;
        assert_eq!(
            store
                .fleet_held_record(&grant)
                .unwrap()
                .unwrap()
                .answer
                .state,
            ResultState::Applied
        );
        Self {
            surface,
            admin,
            db,
            _root,
            grant,
            calls,
        }
    }

    async fn permissions(&self, method: &str, params: Value) -> Value {
        let (ty, body) = routed_reply(&self.surface, &self.admin, 82, method, params).await;
        assert_eq!(ty, FrameType::Response);
        serde_json::from_slice::<Value>(&body).unwrap()["result"].clone()
    }

    async fn bind_callosum(&self, harness: &str) {
        let bind = crate::ModuleControlRequest::RouteBind {
            route_channel: 83,
            epoch: 1,
            target: crate::federation::management_surface("claustrum"),
            identity: subc_protocol::BindIdentity::new(harness, "s"),
            principal: Some(Principal::Reserved {
                module_id: "callosum".into(),
            }),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        let frame = Frame::build_with_version(
            subc_protocol::PROTOCOL_VERSION,
            FrameType::Request,
            crate::control_flags(),
            0,
            0,
            83,
            serde_json::to_vec(&bind).unwrap(),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        // The bind can wait for work on another thread. A paused clock would jump to the
        // sender's next retry meanwhile, so let the clock run until the bind is done.
        tokio::time::resume();
        crate::handle_control_request(frame, &tx, &self.surface, &self.admin, &Arc::default())
            .await
            .unwrap();
        let reply = rx.recv().await.unwrap();
        tokio::time::pause();
        assert_eq!(reply.header.ty, FrameType::Response);
    }

    fn intent(&self) -> (String, Vec<u8>) {
        rusqlite::Connection::open(&self.db)
            .unwrap()
            .query_row(
                "SELECT state, record FROM fleet_local_revoke_intents",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }
}

async fn poll_revoke_sender(mut run: std::pin::Pin<&mut impl std::future::Future<Output = ()>>) {
    std::future::poll_fn(|cx| {
        assert!(run.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
}

async fn completed_revoke_pass(
    run: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    surface: &ReadSurface,
) {
    tokio::select! {
        biased;
        _ = run => panic!("revoke sender exited"),
        _ = surface.fleet_carrier.revoke_pass_completed.notified() => {},
        _ = tokio::time::sleep(Duration::from_secs(120)) => panic!("revoke pass did not finish"),
    }
}

#[tokio::test(start_paused = true)]
async fn this_computer_revoke_replays_served_fixture_and_retries_identically() {
    // Cingulate serves a cross-module envelope. Its this-computer path
    // calls the provider with just {id}; the provider returns just the outcome.
    let served: Value = serde_json::from_str(include_str!(
        "../../../credentials-module/tests/fixtures/cingulate/served-revoke-this-computer.json"
    ))
    .unwrap();
    assert_eq!(served["request"]["scope"], "this_computer");
    let target = &served["request"]["targets"][0];
    let method = served["method"].as_str().unwrap();
    let mut rig = RevokeRig::new(target["grant_id"].as_str().unwrap(), |attempt, record| {
        match attempt {
            0 => Err(revoke_refusal("fed_not_ready")),
            1 => Ok(json!({"queued":true,"record_id":"wrong-record"})),
            2 => Err(revoke_refusal("fed_not_authorized")),
            3 => Ok(
                json!({"queued":true,"record_id":record["id"],"error":{"code":"fed_bad_request"}}),
            ),
            4 => Err(callosum_unavailable()),
            5 => Ok(json!({"queued":true,"record_id":record["id"]})),
            _ => panic!("the accepted intent must not be sent again"),
        }
    })
    .await;
    let retry = Duration::from_secs(60);
    let mut run = std::pin::pin!(Carrier::run_revokes(Arc::clone(&rig.surface), None, retry));
    completed_revoke_pass(run.as_mut(), &rig.surface).await;
    assert!(rig.calls.try_recv().is_err());

    let listed = rig.permissions("permissions.list", json!({})).await;
    let row = &listed["grants"][0];
    let id = row["id"].as_str().unwrap();
    let row_key = &row["fleet"]["row_key"];
    let provider_params = json!({"id":id});
    let provider_reply = rig.permissions(method, provider_params.clone()).await;
    assert_eq!(provider_reply, json!({"outcome":"revoked"}));
    assert_eq!(
        json!({"results":[{"id":target["id"],"module":target["module"],"row_key":target["row_key"],"outcome":provider_reply["outcome"]}]}),
        served["reply"]
    );
    assert_eq!(
        rig.permissions(method, provider_params).await,
        json!({"outcome":"not_found"})
    );
    assert_eq!(
        rig.permissions("permissions.list", json!({})).await,
        json!({"grants":[]})
    );

    completed_revoke_pass(run.as_mut(), &rig.surface).await;
    let first = rig.calls.try_recv().unwrap();
    assert_eq!(
        first.target,
        crate::federation::management_surface("callosum")
    );
    let record = &first.request["params"]["record"];
    assert_eq!(record["fleet_id"], FLEET);
    assert_eq!(record["issuer"], "claustrum");
    assert_eq!(record["kind"], "fleet-revoke/v1");
    assert_eq!(record["computers"], json!([MACHINE]));
    assert_eq!(
        record["cancels"],
        json!([{"grant_id":rig.grant.id,"row_key":row_key}])
    );
    let (state, canonical) = rig.intent();
    assert_eq!(state, "unsent");
    assert_eq!(
        serde_json::from_slice::<Value>(&canonical).unwrap(),
        *record
    );

    rig.bind_callosum("fed-remote").await;
    poll_revoke_sender(run.as_mut()).await;
    assert!(rig.calls.try_recv().is_err());
    rig.bind_callosum("callosum-self").await;
    completed_revoke_pass(run.as_mut(), &rig.surface).await;
    let exact = serde_json::to_vec(&first.request).unwrap();
    assert_eq!(
        serde_json::to_vec(&rig.calls.try_recv().unwrap().request).unwrap(),
        exact
    );
    assert_eq!(rig.intent(), ("unsent".into(), canonical.clone()));

    for (i, state) in ["unsent", "unsent", "unsent", "accepted"]
        .into_iter()
        .enumerate()
    {
        tokio::time::advance(retry - Duration::from_secs(1)).await;
        poll_revoke_sender(run.as_mut()).await;
        assert!(
            rig.calls.try_recv().is_err(),
            "attempt {i} did not back off"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        completed_revoke_pass(run.as_mut(), &rig.surface).await;
        assert_eq!(
            serde_json::to_vec(&rig.calls.try_recv().unwrap().request).unwrap(),
            exact
        );
        assert_eq!(rig.intent(), (state.into(), canonical.clone()));
        assert_eq!(
            rig.surface
                .store()
                .secret_permissions_list(None, now_ms() as i64)
                .unwrap(),
            json!({"grants":[]})
        );
    }
    rig.bind_callosum("callosum-self").await;
    completed_revoke_pass(run.as_mut(), &rig.surface).await;
    assert!(rig.calls.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn this_computer_revoke_startup_marks_bad_request_refused_without_restoring_row() {
    let mut rig = RevokeRig::new("00000000000000000000000000000001", |_, _| {
        Err(revoke_refusal("fed_bad_request"))
    })
    .await;
    let listed = rig.permissions("permissions.list", json!({})).await;
    let id = listed["grants"][0]["id"].as_str().unwrap();
    let store = rig.surface.store();
    assert_eq!(
        store
            .secret_permissions_revoke_on_machine(
                id,
                "reserved:cingulate",
                now_ms() as i64,
                Some(MACHINE)
            )
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    let mut run = std::pin::pin!(Carrier::run_revokes(
        Arc::clone(&rig.surface),
        None,
        Duration::from_secs(60)
    ));
    completed_revoke_pass(run.as_mut(), &rig.surface).await;
    assert_eq!(
        rig.calls.try_recv().unwrap().request["method"],
        lifecycle::REVOKE_SIGN
    );
    assert_eq!(rig.intent().0, "refused");
    rig.bind_callosum("callosum-self").await;
    completed_revoke_pass(run.as_mut(), &rig.surface).await;
    assert!(rig.calls.try_recv().is_err());
    assert_eq!(
        rig.permissions("permissions.list", json!({})).await,
        json!({"grants":[]})
    );
}

#[tokio::test(start_paused = true)]
async fn this_computer_revoke_restart_retries_lost_reply_but_needs_startup_outbound() {
    let mut rig = RevokeRig::new("00000000000000000000000000000001", |_, _| {
        Err(callosum_unavailable())
    })
    .await;
    let listed = rig.permissions("permissions.list", json!({})).await;
    rig.surface
        .store()
        .secret_permissions_revoke_on_machine(
            listed["grants"][0]["id"].as_str().unwrap(),
            "reserved:cingulate",
            now_ms() as i64,
            Some(MACHINE),
        )
        .unwrap();
    // Startup scans the queue unconditionally. Consume the wake from the write above
    // first, or the same poll starts another blocking job that can hold the lease
    // past the simulated shutdown, even after we drop the sender future.
    tokio::select! {
        biased;
        _ = rig.surface.store().local_fleet_revoke_ready() => {},
        _ = ready(()) => panic!("the removal did not wake the sender"),
    }
    let retry = Duration::from_secs(60);
    {
        let mut run = std::pin::pin!(Carrier::run_revokes(rig.surface.clone(), None, retry));
        completed_revoke_pass(run.as_mut(), &rig.surface).await;
    }
    let original = rig.calls.try_recv().unwrap().request;
    assert!(rig.calls.try_recv().is_err());
    let saved = rig.intent();
    assert_eq!(saved.0, "unsent");
    let RevokeRig {
        surface,
        admin,
        db,
        _root,
        ..
    } = rig;
    drop(admin);
    drop(surface);

    let surface = open_carrier(237, &db);
    let (sent, mut calls) = mpsc::unbounded_channel();
    let stub: lifecycle::Stub = Arc::new(move |call: RouteCall| {
        let reply = json!({"queued":true,"record_id":call.request["params"]["record"]["id"]});
        sent.send(call.request).unwrap();
        Box::pin(ready(Ok(reply)))
    });
    {
        let mut run = std::pin::pin!(Carrier::run_revokes(surface.clone(), None, retry));
        completed_revoke_pass(run.as_mut(), &surface).await;
        // The loop captured no outbound client. A later wake cannot supply one.
        assert!(surface.fleet_carrier.stub.set(stub.clone()).is_ok());
        surface.fleet_carrier.revoke_wake.notify_one();
        completed_revoke_pass(run.as_mut(), &surface).await;
        assert!(calls.try_recv().is_err());
    }
    drop(surface);

    let surface = open_carrier(237, &db);
    assert!(surface.fleet_carrier.stub.set(stub).is_ok());
    let mut run = std::pin::pin!(Carrier::run_revokes(surface.clone(), None, retry));
    completed_revoke_pass(run.as_mut(), &surface).await;
    assert_eq!(calls.try_recv().unwrap(), original);
    let state: String = rusqlite::Connection::open(&db)
        .unwrap()
        .query_row("SELECT state FROM fleet_local_revoke_intents", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(state, "accepted");
}

/// One way to remove a fleet secret grant, given its id.
type Remove = fn(&EncryptedStore, &str) -> Value;

#[tokio::test(start_paused = true)]
async fn every_way_to_remove_a_secret_grant_reaches_connected_devices_without_a_restart() {
    use credentials_core::{
        agent_secret::{FlowIdentity, SecretScope},
        store::PhoneOperation,
        test_support::secret_page as seed,
    };

    const INCARNATION: &str = "00000000000000000000000000000001";
    let (surface, _, store, db, _root) = scoped_rig_with_db(237);
    let surface = ready_surface(surface);
    seed::switched(&store, FLEET, true);
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos/a".into()),
        location: "header:X-Api-Key".into(),
    };
    seed::agent_secret(&store, "sample", INCARNATION, &scope);
    phone_row(&db, 1, &SigningKey::from_bytes((&[5; 32]).into()).unwrap());
    let (sent, mut calls) = mpsc::unbounded_channel();
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new(move |call: RouteCall| {
            assert_eq!(call.request["method"], lifecycle::REVOKE_SIGN);
            let record = call.request["params"]["record"].clone();
            let reply = json!({"queued":true,"record_id":record["id"]});
            sent.send(record).unwrap();
            Box::pin(ready(Ok(reply)))
        }))
        .is_ok());
    let mut run = std::pin::pin!(Carrier::run_revokes(
        Arc::clone(&surface),
        None,
        Duration::from_secs(60)
    ));
    completed_revoke_pass(run.as_mut(), &surface).await;

    let removed = json!({"outcome":"revoked"});
    let operator: Remove = |store, id| {
        store
            .secret_operator_revoke_audited(id, "operator")
            .unwrap()
    };
    let ways: [(&str, &str, Remove); 5] = [
        ("the phone", MACHINE, |store, id| {
            let op = PhoneOperation::Revoke {
                grant_id: id.into(),
            };
            let now = now_ms() as i64;
            let device = format!("{:032x}", 1);
            store
                .secret_phone_operation(&device, Some("fixture-pairing"), now, &op, || true, || now)
                .unwrap()
        }),
        ("the desktop and the terminal", MACHINE, operator),
        ("Approvals", MACHINE, |store, id| {
            store
                .secret_permissions_revoke(id, "reserved:cingulate", now_ms() as i64)
                .unwrap()
        }),
        ("an uninstalled automation", MACHINE, |store, _| {
            assert_eq!(store.revoke_flow_grants("install-one", None), Ok(1));
            json!({"outcome":"revoked"})
        }),
        ("another computer's grant", PEER, operator),
    ];
    for (n, (way, computer, remove)) in ways.into_iter().enumerate() {
        let id = format!("{:032x}", 0x100 + n);
        let flow = FlowIdentity {
            flow_id: "daily-fetch".into(),
            version: 1,
            code_hash: "ab".repeat(32),
            install_id: "install-one".into(),
        };
        let input = if way == "an uninstalled automation" {
            seed::flow_grant_input(
                &id,
                computer,
                "sample",
                &scope,
                &flow,
                Some(vec!["GET".into()]),
            )
        } else {
            seed::agent_grant_input(&id, computer, "sample", &scope, "agent_a", false, None)
        };
        if computer == MACHINE {
            seed::accept_secret_grant(&store, FLEET, input, 1, INCARNATION);
        } else {
            seed::keep_inert_copy(&store, FLEET, input, 1);
        }
        poll_revoke_sender(run.as_mut()).await;
        assert!(calls.try_recv().is_err(), "{way}: nothing is queued yet");

        assert_eq!(remove(&store, &id), removed, "{way}");
        completed_revoke_pass(run.as_mut(), &surface).await;
        let record = calls.try_recv().expect(way);
        assert_eq!(record["cancels"], json!([{"grant_id":id}]), "{way}");
        let computers = if computer == MACHINE {
            json!([MACHINE])
        } else {
            json!("fleet")
        };
        assert_eq!(record["computers"], computers, "{way}");
        assert!(calls.try_recv().is_err(), "{way}: sent once");
    }
}

pub(super) fn fingerprint(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) fn revoke(index: u64, issuer: &str) -> (RecordKey, Value) {
    let id = format!("{index:032x}");
    let record = json!({"cancels":[{"grant_id":"11".repeat(16)}], "computers":"fleet",
        "fleet_id":FLEET, "id":id, "issued_at_ms":100, "issuer":issuer, "kind":"fleet-revoke/v1"});
    let digest = fingerprint(&serde_json::to_vec(&record).unwrap());
    let bytes = serde_json::to_vec(
        &json!({"record":record, "signer":{"box_id":PEER,"key":"computer"},
        "signature":URL_SAFE_NO_PAD.encode([0; 64])}),
    )
    .unwrap();
    (
        RecordKey { id, digest },
        json!({"container_b64url":URL_SAFE_NO_PAD.encode(bytes)}),
    )
}

fn params(bytes: &[u8]) -> Value {
    json!({"container_b64url": URL_SAFE_NO_PAD.encode(bytes)})
}

async fn deliver(surface: &Arc<ReadSurface>, params: &Value) {
    assert_eq!(
        GuardOp::Deliver.run(surface, None, params).await.unwrap(),
        Some(json!({}))
    );
}

#[tokio::test]
async fn signed_returns_only_give_a_transient_wire_refusal_while_unverified() {
    let (surface, _, store, db, _root) = scoped_rig_with_db(236);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    let conn = rusqlite::Connection::open(db).unwrap();
    let id = "1c".repeat(16);
    let grant_id = "2e".repeat(16);
    let phone = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let (raw, bytes) =
        fixtures::device_revoke_for_computer(id.clone(), FLEET, grant_id.clone(), 2, PEER, &phone);
    conn.execute(
        "INSERT INTO fleet_local_revoke_intents
            (fleet_id, machine_id, record_id, record_digest, record, grant_id, issued_at_ms,
             state, computers, refused) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 2, 'refused', json_array(?2), 1)",
        rusqlite::params![FLEET, PEER, id, fingerprint(&raw), raw, grant_id],
    ).unwrap();
    let device = phone.verifying_key().to_encoded_point(false);
    let fingerprint = fingerprint(device.as_bytes());
    let mut bad: Value = serde_json::from_slice(&bytes).unwrap();
    bad["signature"] = json!(URL_SAFE_NO_PAD.encode([0; 64]));
    let bad = serde_json::to_vec(&bad).unwrap();
    let mut book = json!({"box_id": MACHINE, "fleet_id": FLEET, "hold": "hold",
                          "membership": "members", "devices": [], "computers": []});
    surface.fleet_carrier.set_test_book(&surface, &book);
    assert_eq!(
        GuardOp::Deliver
            .run(&surface, None, &params(&bytes))
            .await
            .unwrap(),
        Some(json!({"error":{"code":"record_unsettled","class":"transient"}}))
    );

    book["devices"] = json!([{"fingerprint": fingerprint, "registered_at_ms": 1,
                              "public_key_b64url": URL_SAFE_NO_PAD.encode(device.as_bytes())}]);
    surface.fleet_carrier.set_test_book(&surface, &book);
    deliver(&surface, &params(&bad)).await;
    assert!(store
        .with_fleet_record_transaction(|tx| Ok(tx.unresolved_own_removal_count(FLEET)? == 1))
        .unwrap());
    deliver(&surface, &params(&bytes)).await;
    assert_eq!(
        store
            .with_fleet_record_transaction(|tx| tx.unresolved_own_removal_count(FLEET))
            .unwrap(),
        0
    );
    book["hold"] = Value::Null;
    surface.fleet_carrier.set_test_book(&surface, &book);
    deliver(&surface, &params(&bytes)).await;
    assert_eq!(
        GuardOp::Held.run(&surface, None, &json!({})).await.unwrap(),
        Some(json!({"containers_b64url":[]}))
    );
}

fn open_carrier(seed: u8, path: &Path) -> Arc<ReadSurface> {
    use crate::limiter::{Caps, FetchLimiter};
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};

    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };
    let db = open_sqlite(&descriptor).unwrap();
    let store = Arc::new(EncryptedStore::open(db, MasterKey::from_bytes([seed; 32])).unwrap());
    let engine = Arc::new(RefreshEngine::new(
        store,
        vec![],
        Arc::new(crate::test_support::NoHttp),
    ));
    ready_surface(Arc::new(ReadSurface::new(
        engine,
        FetchLimiter::new(Caps::default()),
    )))
}

const BOT_CREDENTIAL: &str = "github_app:demo";

fn install_bot(store: &EncryptedStore, path: &Path) {
    store
        .create(
            BOT_CREDENTIAL,
            &VaultRecord::new_static(CredentialKind::SigningKey, "test", vec![8; 32], None),
        )
        .unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE credentials SET github_app_id = '20418', github_app_agent = 'agent_example_a',
            github_app_slug = 'demo', github_app_created_at_ms = 0 WHERE credential_id = ?1",
            [BOT_CREDENTIAL],
        )
        .unwrap(),
        1
    );
}

fn phone_observation(device: &str, bytes: &[u8]) -> Value {
    json!({"fingerprint":device,"pairing_id":"fixture-pairing","class":"phone","approval_key_source":"self",
        "approval_key_fingerprint":fingerprint(bytes),"fleet_records":true,"fleet_since_ms":1})
}

fn phone_row(path: &Path, fingerprint_id: u8, key: &SigningKey) -> Value {
    let device = format!("{fingerprint_id:032x}");
    let public = key.verifying_key().to_encoded_point(false);
    let bytes = public.as_bytes();
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute(
        "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
         VALUES (?1, 'fixture-pairing', zeroblob(32), ?2, 1)",
        rusqlite::params![device, bytes],
    ).unwrap();
    let mut row = phone_observation(&device, bytes);
    row["approval_public_key_b64url"] = json!(URL_SAFE_NO_PAD.encode(bytes));
    row
}

fn peer_snapshot(pair: &Ed25519KeyPair) -> Value {
    let hex: String = pair
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    json!({"peers":[{"fingerprint":PEER,"class":"computer","machine_id":PEER,
        "key_record":{"keys":{"fleet_record_ed25519":{"version":"1","pub":hex}}}}]})
}

pub(crate) fn fixture_watch_book(surface: &ReadSurface, devices: &Value, peers: &Value) -> Value {
    let devices = devices["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            Some(json!({"fingerprint": row.get("approval_key_fingerprint")?,
            "public_key_b64url": row.get("approval_public_key_b64url")?,
            "registered_at_ms": row.get("fleet_since_ms")?}))
        })
        .collect::<Vec<_>>();
    let computers = peers["peers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let encoded = row
                .pointer("/key_record/keys/fleet_record_ed25519/pub")?
                .as_str()?;
            let public = (0..encoded.len())
                .step_by(2)
                .map(|pos| u8::from_str_radix(&encoded[pos..pos + 2], 16))
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            Some(json!({"box_id": row.get("machine_id")?, "paired": true,
            "public_keys_b64url": [URL_SAFE_NO_PAD.encode(public)]}))
        })
        .collect::<Vec<_>>();
    json!({"box_id": surface.fleet_record_guard().unwrap().machine_id(),
        "fleet_id": surface.store().fleet_current_id().unwrap(), "membership": "test",
        "devices": devices, "computers": computers})
}

struct CarrierStub {
    devices: Arc<Mutex<Value>>,
    peers: Arc<Mutex<Value>>,
    reports: mpsc::UnboundedReceiver<Value>,
    device_reads: mpsc::UnboundedReceiver<()>,
}

impl CarrierStub {
    fn attach(surface: &Arc<ReadSurface>, devices: Value, peers: Value, fail_first: bool) -> Self {
        if !surface.store().fleet_current_id().unwrap().is_empty() {
            surface
                .fleet_carrier
                .set_test_book(surface, &fixture_watch_book(surface, &devices, &peers));
        }
        let (send, reports) = mpsc::unbounded_channel();
        let (device_read, device_reads) = mpsc::unbounded_channel();
        let devices = Arc::new(Mutex::new(devices));
        let peers = Arc::new(Mutex::new(peers));
        let reply_devices = Arc::clone(&devices);
        let reply_peers = Arc::clone(&peers);
        let fail = std::sync::atomic::AtomicBool::new(fail_first);
        assert!(surface
            .fleet_carrier
            .stub
            .set(Arc::new(move |call| {
                let reply = match call.request["method"].as_str().unwrap() {
                    keybook::DEVICES => {
                        let reply = reply_devices.lock().unwrap().clone();
                        let _ = device_read.send(());
                        reply
                    }
                    keybook::PEERS => reply_peers.lock().unwrap().clone(),
                    lifecycle::RESYNC => json!({}),
                    REPORT => {
                        // Report tasks can still finish as the test closes its receiver.
                        let _ = send.send(call.request["params"].clone());
                        if fail.swap(false, Ordering::SeqCst) {
                            json!({"queued":false})
                        } else {
                            json!({"queued":true})
                        }
                    }
                    _ => panic!("unexpected method"),
                };
                Box::pin(std::future::ready(Ok(reply)))
            }))
            .is_ok());
        Self {
            devices,
            peers,
            reports,
            device_reads,
        }
    }

    fn install_book(&self, surface: &ReadSurface) {
        surface.fleet_carrier.set_test_book(
            surface,
            &fixture_watch_book(
                surface,
                &self.devices.lock().unwrap(),
                &self.peers.lock().unwrap(),
            ),
        );
    }

    async fn report(&mut self, key: &RecordKey, seq: u64, state: &str, reason: Option<&str>) {
        let actual = tokio::time::timeout(Duration::from_secs(8), self.reports.recv())
            .await
            .expect("carrier did not send the expected report")
            .unwrap();
        let mut expected =
            json!({"record_id":key.id,"record_digest":key.digest,"state":state,"seq":seq});
        if let Some(reason) = reason {
            expected["reason"] = json!(reason);
        }
        assert_eq!(actual, expected);
    }
}

fn carrier_timer(
    surface: &Arc<ReadSurface>,
    retry: Duration,
) -> (tokio::sync::watch::Sender<()>, crate::AbortOnDrop) {
    let (quiescent, writes) = tokio::sync::watch::channel(());
    let started = now_ms();
    let run = Carrier::run(Arc::clone(surface), None, retry, writes, started);
    let task = if let Ok(clock) = TEST_NOW_MS.try_with(Arc::clone) {
        tokio::spawn(TEST_NOW_MS.scope(clock, run))
    } else {
        tokio::spawn(run)
    };
    (quiescent, crate::AbortOnDrop(task))
}

pub(super) fn ready_surface(surface: Arc<ReadSurface>) -> Arc<ReadSurface> {
    Arc::new(
        Arc::try_unwrap(surface)
            .ok()
            .unwrap()
            .with_fleet_record_machine(Some(MACHINE)),
    )
}

fn fixture(path: &str) -> Value {
    let bytes = match path {
        "paired" => include_str!(
            "../../../credentials-module/tests/fixtures/callosum/paired-devices-v4/cases.json"
        ),
        "local" => include_str!(
            "../../../credentials-module/tests/fixtures/callosum/local-approval-key-v1/cases.json"
        ),
        _ => unreachable!(),
    };
    serde_json::from_str(bytes).unwrap()
}

fn named<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap()
}

fn removals(store: &EncryptedStore) -> usize {
    store
        .with_fleet_record_transaction(|tx| Ok(tx.removed_keys()?.len()))
        .unwrap()
}

const DESKTOP_REGISTER: &str = "fleet.desktop_key_register";
const DESKTOP_STATUS: &str = "fleet.desktop_key_status";
const DESKTOP_REMOVE: &str = "fleet.desktop_key_remove";

fn bind_desktop(admin: &crate::admin_surface::AdminSurface) {
    admin.record_connector_bind(
        90,
        1,
        Principal::Direct,
        "",
        Some(crate::operator_admission::DESKTOP_APP.into()),
        None,
        None,
        None,
    );
}

async fn desktop_reply(
    surface: &Arc<ReadSurface>,
    admin: &Arc<crate::admin_surface::AdminSurface>,
    op: &str,
    params: Value,
) -> Value {
    let (kind, body) = routed_reply(surface, admin, 90, op, params).await;
    assert_eq!(kind, FrameType::Response);
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn fleet_desktop_key_admits_only_the_stamped_local_desktop_before_decoding() {
    let (surface, admin, store, _, _root) = scoped_rig_with_db(237);
    bind_desktop(&admin);
    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    store
        .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
        .unwrap();
    admin.record_bind_at(91, 1, Principal::Direct, "alfonso-desktop");
    admin.record_connector_bind(
        92,
        1,
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        &format!("fed-app:{}", "ab".repeat(16)),
        Some(crate::operator_admission::DESKTOP_APP.into()),
        None,
        None,
        None,
    );
    assert!(matches!(admin.route_caller(92), RouteCaller::Phone(phone)
        if phone.class == credentials_core::federation::ApproverClass::App));
    admin.record_bind_at(
        93,
        1,
        Principal::Reserved {
            module_id: "entorhinal".into(),
        },
        "",
    );
    for op in [DESKTOP_REGISTER, DESKTOP_STATUS, DESKTOP_REMOVE] {
        let invalid = json!({"extra":true});
        for channel in [91, 92, 93] {
            let (kind, body) = routed_reply(&surface, &admin, channel, op, invalid.clone()).await;
            assert_eq!(kind, FrameType::Response, "{channel} {op}");
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                uniform_not_found()
            );
        }
        let (kind, body) = routed_reply(&surface, &admin, 90, op, invalid).await;
        assert_eq!(kind, FrameType::Error, "{op}");
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["code"],
            "invalid_params"
        );
    }
    assert_eq!(
        desktop_reply(&surface, &admin, DESKTOP_STATUS, json!({})).await,
        wrap_result(json!({"state":"none"}))
    );
}

fn desktop_snapshot(fingerprint: &Value, since: u64) -> Value {
    json!({"devices":[], "self_app": {
        "approval_key_fingerprint":fingerprint, "approval_key_source":"self",
        "fleet_records":true, "fleet_since_ms":since,
    }})
}

fn desktop_audits(db: &rusqlite::Connection) -> Vec<String> {
    db.prepare(
        "SELECT op FROM audit_log WHERE op GLOB 'fleet_desktop_key_*' \
        AND actor = 'operator_app:alfonso-desktop' ORDER BY seq",
    )
    .unwrap()
    .query_map([], |row| row.get::<_, String>(0))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

#[tokio::test]
async fn fleet_desktop_key_unproven_keeps_the_held_key_but_reconciles_successful_reads() {
    for (seed, absent) in [(238, false), (239, true)] {
        let (surface, admin, store, db, _root) = scoped_rig_with_db(seed);
        let surface = ready_surface(surface);
        bind_desktop(&admin);
        let local = fixture("local");
        let first = named(&local, "register");
        let second = named(&local, "replace");
        let first_params = first["request"]["params"].clone();
        let second_params = second["request"]["params"].clone();
        let first_fingerprint = first["reply"]["fingerprint"].as_str().unwrap();
        let devices = Arc::new(std::sync::Mutex::new(Some(desktop_snapshot(
            &first["reply"]["fingerprint"],
            10,
        ))));
        let peers = Arc::new(std::sync::Mutex::new(Some(json!({"peers":[]}))));
        assert!(surface
            .fleet_carrier
            .stub
            .set(Arc::new({
                let (devices, peers) = (devices.clone(), peers.clone());
                move |call| {
                    let response = match call.request["method"].as_str().unwrap() {
                        keybook::DEVICES => devices.lock().unwrap().clone(),
                        keybook::PEERS => peers.lock().unwrap().clone(),
                        _ => panic!("registration must not prompt"),
                    };
                    Box::pin(std::future::ready(
                        response.ok_or_else(callosum_unavailable),
                    ))
                }
            }))
            .is_ok());
        let ask = |method, params| desktop_reply(&surface, &admin, method, params);
        let state = |state| wrap_result(json!({"state": state}));
        assert_eq!(
            ask(DESKTOP_REGISTER, first_params.clone()).await,
            state("registered")
        );
        assert_eq!(
            ask(DESKTOP_REGISTER, first_params.clone()).await,
            state("registered")
        );
        let previous = store.fleet_desktop_key().unwrap().unwrap();
        assert_eq!(fingerprint(&previous), first_fingerprint);
        let history = || {
            store
                .with_fleet_record_transaction(|tx| tx.removed_keys())
                .unwrap()
        };

        let observing_change = if absent {
            json!({"devices":[]})
        } else {
            named(&fixture("paired"), "local_approval_key_read")["reply"].clone()
        };
        for (device_reply, peer_reply) in [
            (None, Some(json!({"peers":[]}))),
            (
                Some(json!({"devices":[], "self_app":42})),
                Some(json!({"peers":[]})),
            ),
            (
                Some(observing_change.clone()),
                Some(json!({"code":"fed_not_ready"})),
            ),
        ] {
            *devices.lock().unwrap() = device_reply;
            *peers.lock().unwrap() = peer_reply;
            let writes = store.subscribe_writes();
            for (method, params) in [
                (DESKTOP_REGISTER, second_params.clone()),
                (DESKTOP_REMOVE, json!({})),
            ] {
                assert_eq!(
                    ask(method, params).await,
                    wrap_result(lifecycle::transient("keybook_unavailable"))
                );
            }
            assert!(!writes.has_changed().unwrap());
            assert!(history().is_empty());
        }

        *devices.lock().unwrap() = Some(observing_change);
        *peers.lock().unwrap() = Some(json!({"peers":[]}));
        let mut recorded = None;
        for _ in 0..2 {
            assert_eq!(
                ask(DESKTOP_REGISTER, first_params.clone()).await,
                wrap_result(json!({"error":{"code":"key_not_proven","class":"permanent"}}))
            );
            assert_eq!(ask(DESKTOP_STATUS, json!({})).await, state("registered"));
            assert_eq!(
                store.fleet_desktop_key().unwrap().as_deref(),
                Some(previous.as_slice())
            );
            let removals = history();
            assert_eq!(removals.len(), 1);
            assert_eq!(removals[first_fingerprint].fleet_since_ms, 10);
            if let Some(recorded) = &recorded {
                assert_eq!(&removals, recorded);
            }
            recorded = Some(removals);
        }
        let conn = rusqlite::Connection::open(db).unwrap();
        assert_eq!(desktop_audits(&conn), ["fleet_desktop_key_register"]);
    }
}

#[tokio::test]
async fn fleet_desktop_key_changes_reevaluate_held_records_and_commit_with_audit() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    let (surface, admin, store, db, _root) = scoped_rig_with_db(240);
    let surface = ready_surface(surface);
    let conn = rusqlite::Connection::open(db).unwrap();
    bind_desktop(&admin);
    store.fleet_name_current(FLEET).unwrap();
    let first = SigningKey::from_bytes((&[4; 32]).into()).unwrap();
    let second = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let key_bytes = |key: &SigningKey| {
        key.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    };
    let first_public = key_bytes(&first);
    let second_public = key_bytes(&second);
    let first_fp = fingerprint(&first_public);
    let second_fp = fingerprint(&second_public);
    let devices = Arc::new(std::sync::Mutex::new(desktop_snapshot(
        &json!(first_fp),
        10,
    )));
    let peers_available = Arc::new(std::sync::atomic::AtomicBool::new(true));
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new({
            let (devices, peers) = (devices.clone(), peers_available.clone());
            move |call| {
                let response = match call.request["method"].as_str().unwrap() {
                    keybook::DEVICES => Some(devices.lock().unwrap().clone()),
                    keybook::PEERS => peers.load(Ordering::Relaxed).then(|| json!({"peers":[]})),
                    REPORT => Some(json!({"queued":true})),
                    _ => panic!("unexpected method"),
                };
                Box::pin(std::future::ready(
                    response.ok_or_else(callosum_unavailable),
                ))
            }
        }))
        .is_ok());

    let hold = |index, signer: &SigningKey, fingerprint: &str| {
        let (key, params) = revoke(index, "claustrum");
        let mut container: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(params["container_b64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        container["signer"] = json!({"fingerprint":fingerprint, "key":"device"});
        let signature: Signature = signer.sign(&serde_json::to_vec(&json!({"kind":"fleet-signature/v1", "record_digest": key.digest, "signer":container["signer"]})).unwrap());
        container["signature"] = json!(URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()));
        (
            key,
            json!({"container_b64url": URL_SAFE_NO_PAD.encode(serde_json::to_vec(&container).unwrap())}),
        )
    };
    let answer = |key: &RecordKey| store.fleet_held_record(key).unwrap().unwrap().answer;
    let ask = |method, params| desktop_reply(&surface, &admin, method, params);
    let register = |public: &[u8]| json!({"public_key_b64url":URL_SAFE_NO_PAD.encode(public)});
    let registered = wrap_result(json!({"state":"registered"}));
    let none = wrap_result(json!({"state":"none"}));
    let watch = |devices: Value| {
        surface.fleet_carrier.set_test_book(&surface,
        &json!({"box_id": MACHINE, "fleet_id": FLEET, "membership": "fixture", "devices": devices, "computers": []}))
    };
    watch(json!([]));

    let (one, params) = hold(1, &first, &first_fp);
    GuardOp::Deliver.run(&surface, None, &params).await.unwrap();
    assert_eq!(answer(&one).reason.as_deref(), Some("signer_unknown"));
    assert_eq!(
        ask(DESKTOP_REGISTER, register(&first_public)).await,
        registered
    );
    assert_eq!(answer(&one).reason.as_deref(), Some("signer_unknown"));
    watch(json!([{"fingerprint": first_fp, "registered_at_ms": 10,
        "public_key_b64url": URL_SAFE_NO_PAD.encode(&first_public)}]));
    assert!(
        surface
            .fleet_carrier
            .recheck(
                &surface,
                None,
                credentials_core::fleet_record_guard::Recheck::Retry
            )
            .await
    );
    assert_eq!(answer(&one).state, ResultState::Applied);

    let (two, params) = hold(2, &second, &second_fp);
    GuardOp::Deliver.run(&surface, None, &params).await.unwrap();
    assert_eq!(answer(&two).reason.as_deref(), Some("signer_unknown"));
    *devices.lock().unwrap() = desktop_snapshot(&json!(second_fp), 20);
    conn.execute_batch(
        "CREATE TRIGGER reject_desktop_audit BEFORE INSERT ON audit_log \
        WHEN NEW.op = 'fleet_desktop_key_replace' BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    assert_eq!(
        ask(DESKTOP_REGISTER, register(&second_public)).await,
        wrap_result(lifecycle::transient("store_error"))
    );
    assert_eq!(
        store.fleet_desktop_key().unwrap().as_deref(),
        Some(first_public.as_slice())
    );
    assert_eq!(removals(&store), 0);
    assert_eq!(answer(&two).reason.as_deref(), Some("signer_unknown"));
    assert_eq!(desktop_audits(&conn), ["fleet_desktop_key_register"]);
    conn.execute_batch("DROP TRIGGER reject_desktop_audit")
        .unwrap();
    assert_eq!(
        ask(DESKTOP_REGISTER, register(&second_public)).await,
        registered
    );
    assert_eq!(answer(&two).reason.as_deref(), Some("signer_unknown"));
    watch(json!([{"fingerprint": second_fp, "registered_at_ms": 20,
        "public_key_b64url": URL_SAFE_NO_PAD.encode(&second_public)}]));

    peers_available.store(false, Ordering::Relaxed);
    let (three, params) = hold(3, &second, &second_fp);
    GuardOp::Deliver.run(&surface, None, &params).await.unwrap();
    assert_eq!(answer(&three).state, ResultState::Applied);
    peers_available.store(true, Ordering::Relaxed);
    assert_eq!(ask(DESKTOP_REMOVE, json!({})).await, none);
    assert_eq!(answer(&three).state, ResultState::Applied);
    peers_available.store(false, Ordering::Relaxed);
    assert_eq!(ask(DESKTOP_REMOVE, json!({})).await, none);
    assert_eq!(ask(DESKTOP_STATUS, json!({})).await, none);
    let history = store
        .with_fleet_record_transaction(|tx| tx.removed_keys())
        .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[&first_fp].fleet_since_ms, 10);
    assert_eq!(history[&second_fp].fleet_since_ms, 20);
    assert_eq!(
        desktop_audits(&conn),
        [
            "fleet_desktop_key_register",
            "fleet_desktop_key_replace",
            "fleet_desktop_key_remove"
        ]
    );
    assert_eq!(
        conn.query_row("SELECT count(*) FROM secret_phone_keys", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn fleet_guard_container_length_matches_the_carrier_bound() {
    let at_cap = "A".repeat(146_547);
    assert!(decode_container(&at_cap).is_some());
    assert_eq!(URL_SAFE_NO_PAD.decode(&at_cap).unwrap().len(), 109_910);
    // One or three more characters still make valid base64url, so only the cap refuses them.
    for more in ["A", "AAA"] {
        let longer = format!("{at_cap}{more}");
        assert!(URL_SAFE_NO_PAD.decode(&longer).is_ok());
        assert!(decode_container(&longer).is_none());
    }
}

#[test]
fn fleet_guard_keybook_intersects_connected_devices_samples_and_vault_keys() {
    // paired-devices-v4 supplies the read replies; local-approval-key-v1 supplies
    // the matching public key. Neither contains a signed fleet record.
    let (surface, _, store, db, _root) = scoped_rig_with_db(233);
    let surface = ready_surface(surface);
    let guard = surface.fleet_record_guard().unwrap();
    let (paired, local) = (fixture("paired"), fixture("local"));
    let desktop = named(&paired, "paired_desktop_approval_key");
    let row = &desktop["device_after"];
    let listed = json!({"devices":[row]});
    let key = URL_SAFE_NO_PAD
        .decode(
            named(&local, "replace")["request"]["params"]["public_key_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(fingerprint(&key), row["approval_key_fingerprint"]);
    let peers = json!({"peers":[]});
    let read =
        |devices: &Value, peers: &Value, at| keybook::reconcile(guard, &store, devices, peers, at);
    let connection = rusqlite::Connection::open(db).unwrap();
    let counted = || {
        connection
            .query_row(
                "SELECT count(*) FROM fleet_counted_device_keys WHERE state = 'counting'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };

    for name in ["empty", "all_classes", "tombstones"] {
        assert!(
            read(&named(&paired, name)["reply"], &peers, 109).is_some(),
            "{name}"
        );
    }
    let approval_fingerprint = row["approval_key_fingerprint"].as_str().unwrap();
    let unknown = read(&listed, &peers, 110).unwrap();
    assert_eq!(
        fixtures::device_history(&unknown, approval_fingerprint),
        None
    );
    assert_eq!(
        counted(),
        0,
        "a Callosum row alone is not a vault registration"
    );
    connection.execute(
        "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
         VALUES (?1, ?2, zeroblob(32), ?3, 1)",
        rusqlite::params![row["fingerprint"].as_str().unwrap(), "replaced-pairing", key],
    ).unwrap();
    assert!(read(&listed, &peers, 111).is_some());
    assert_eq!(
        counted(),
        0,
        "an older pairing's registration cannot qualify the key"
    );
    connection
        .execute(
            "UPDATE secret_phone_keys SET pairing_id = ?1",
            [row["pairing_id"].as_str().unwrap()],
        )
        .unwrap();
    let not_listed = json!({"devices":[desktop["device_after_permission_removed"]]});
    assert!(read(&not_listed, &peers, 111).is_some());
    assert_eq!(counted(), 0, "a registered key still needs the fleet flag");
    let counted_book = read(&listed, &peers, 112).unwrap();
    assert_eq!(
        fixtures::device_history(&counted_book, approval_fingerprint),
        Some((100, None))
    );
    assert_eq!(counted(), 1);

    let mut malformed = listed.clone();
    malformed["devices"][0]["fleet_since_ms"] = json!("100");
    let refused = named(&paired, "wrong_caller")["reply"].clone();
    assert!(read(&refused, &peers, 115).is_none());
    assert!(read(&malformed, &peers, 116).is_none());
    assert!(read(&not_listed, &json!({"error":{"code":"fed_not_ready"}}), 117).is_none());
    assert_eq!(removals(&store), 0);
    assert_eq!(counted(), 1);
    assert!(read(&not_listed, &peers, 118).is_some());
    let removed_book = read(&not_listed, &peers, 119).unwrap();
    assert_eq!(
        fixtures::device_history(&removed_book, approval_fingerprint),
        Some((100, Some(118)))
    );
    let removed = store
        .with_fleet_record_transaction(|tx| tx.removed_keys())
        .unwrap();
    let removed = &removed[row["approval_key_fingerprint"].as_str().unwrap()];
    assert_eq!((removed.fleet_since_ms, removed.removed_at_ms), (100, 118));

    let local_snapshot = &named(&paired, "local_approval_key_read")["reply"];
    let snapshot = paired_devices("local_approval_key_read", local_snapshot);
    let local_row = snapshot.self_app.unwrap();
    assert_eq!(
        local_row.approval_key_fingerprint,
        row["approval_key_fingerprint"]
    );
    assert_eq!(local_row.fleet_since_ms, 10);
    assert!(snapshot.devices.is_empty());
    assert!(read(local_snapshot, &peers, 120).is_some());
    assert_eq!(
        counted(),
        0,
        "a paired registration cannot stand in for the local one"
    );
}

#[test]
fn fleet_guard_replays_callosum_paired_devices_v5() {
    let bytes = include_bytes!(
        "../../../credentials-module/tests/fixtures/callosum/paired-devices-v5/cases.json"
    );
    assert_eq!(
        fingerprint(bytes),
        "e8a3935682e1931db20c1206ff282c9e2b95bdc26e5d03594a5d8cceff3de374"
    );
    let paired: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(paired["version"], 5);
    let local = fixture("local");
    let first_local = named(&local, "replace")["reply"]["fingerprint"]
        .as_str()
        .unwrap();
    let second_local = named(&local, "register")["reply"]["fingerprint"]
        .as_str()
        .unwrap();
    let (_, _, store, _, _root) = scoped_rig_with_db(233);
    let no_key = |name: &str, body: &Value, local: Option<(&str, u64)>| {
        let snapshot = paired_devices(name, body);
        assert!(snapshot.devices.is_empty(), "{name}");
        let self_app = snapshot
            .self_app
            .as_ref()
            .map(|app| (app.approval_key_fingerprint.as_str(), app.fleet_since_ms));
        assert_eq!(self_app, local, "{name}");
        let keys = store.reconcile_fleet_devices(Some(&snapshot), 300).unwrap();
        assert!(keys.unwrap().is_empty(), "{name}: no vault registration");
    };

    let cases = paired["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 24);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let body = &case["reply"];
        match name {
            "empty" | "all_classes" | "tombstones" => no_key(name, body, None),
            "occipital_caller" | "wrong_caller" => {
                v5_refusal(case, "fed_not_authorized");
            }
            "nonempty_params" | "missing_params" => v5_refusal(case, "fed_bad_request"),
            "watch_wrong_caller" | "watch_occipital" | "watch_missing_caller" => {
                v5_refusal(case, "fed_not_authorized");
            }
            "watch_nonempty_params" | "watch_missing_params" | "watch_bad_params_before_caller" => {
                v5_refusal(case, "fed_bad_request");
            }
            "watch_not_ready" => v5_refusal(case, "fed_not_ready"),
            "watch_initial" | "watch_tombstones" => {
                let [notice] = v5_notices(case) else {
                    panic!("{name}: expected one notice");
                };
                let (devices, tombstones) = if name == "watch_initial" {
                    (4, 0)
                } else {
                    (2, 3)
                };
                v5_sharing_notice(name, notice, devices, tombstones);
                no_key(name, notice, None);
            }
            // These projections are served only to the reserved `ckbus` caller, not to the vault.
            "ckbus_read" | "ckbus_watch" => assert_eq!(case["caller"], "reserved:ckbus"),
            "local_approval_key_read" => no_key(name, body, Some((first_local, 10))),
            "local_approval_key_ckbus_watch" => {
                let [notice] = v5_notices(case) else {
                    panic!("{name}: expected one notice");
                };
                v5_sharing_notice(name, notice, 0, 0);
                no_key(name, notice, Some((first_local, 10)));
            }
            "local_approval_key_watch" => {
                let notices = v5_notices(case);
                let expected = [
                    None,
                    Some((first_local, 10)),
                    Some((second_local, 20)),
                    None,
                ];
                assert_eq!(notices.len(), expected.len(), "{name}");
                for (notice, self_app) in notices.iter().zip(expected) {
                    v5_sharing_notice(name, notice, 0, 0);
                    no_key(name, notice, self_app);
                }
            }
            "paired_desktop_approval_key" => {
                for stage in ["device_before", "device_after_permission_removed"] {
                    no_key(name, &json!({"devices":[case[stage]]}), None);
                }
                let row = &case["device_after"];
                let snapshot = paired_devices(name, &json!({"devices":[row]}));
                let [app] = snapshot.devices.as_slice() else {
                    panic!("{name}: expected one app observation");
                };
                assert_eq!(app.device_fingerprint, row["fingerprint"]);
                assert_eq!(app.pairing_id, row["pairing_id"]);
                assert_eq!(app.approval_key_fingerprint, first_local);
                assert!(app.approval_public_key.is_none() && app.fleet_records);
                assert_eq!(app.fleet_since_ms, 100);
                assert!(snapshot.self_app.is_none());
            }
            "phone_approval_key_read" => v5_phone_read(name, body),
            "phone_approval_key_watch" => v5_phone_watch(name, v5_notices(case)),
            _ => panic!("no replay expectations for {name}"),
        }
    }
}

fn paired_devices(name: &str, body: &Value) -> DeviceSnapshot {
    keybook::decode_devices(body).unwrap_or_else(|| panic!("{name}: fleet snapshot rejected"))
}

fn v5_notices(case: &Value) -> &[Value] {
    case.get("notices")
        .unwrap_or(&case["reply"]["notices"])
        .as_array()
        .unwrap()
}

fn v5_sharing_notice(name: &str, body: &Value, devices: usize, tombstones: usize) {
    let snapshot = crate::federation::sharing::decode_snapshot(body)
        .unwrap_or_else(|| panic!("{name}: sharing notice rejected"));
    assert_eq!(snapshot.devices.len(), devices, "{name}");
    assert_eq!(snapshot.tombstones.len(), tombstones, "{name}");
}

fn returned(name: &str, body: &Value) -> usize {
    let snapshot = crate::federation::sharing::decode_snapshot(body);
    snapshot.unwrap_or_else(|| panic!("{name}")).returned.len()
}

fn v5_refusal(case: &Value, code: &str) {
    let name = case["name"].as_str().unwrap();
    let refusal = &case["reply"];
    assert_eq!(refusal["code"], code, "{name}");
    assert!(keybook::decode_devices(refusal).is_none(), "{name}");
    if case["request"]["method"] == "callosum.paired_devices_watch" {
        assert!(
            crate::federation::sharing::decode_snapshot(refusal).is_none(),
            "{name}"
        );
    }
}

fn v5_phone_observation<'a>(
    name: &str,
    body: &'a Value,
    snapshot: &DeviceSnapshot,
    since: u64,
) -> (&'a str, Vec<u8>) {
    let [keyed, keyless] = body["devices"].as_array().unwrap().as_slice() else {
        panic!("{name}: expected two wire rows");
    };
    assert!(keyless.get("approval_key_fingerprint").is_none(), "{name}");
    let [phone] = snapshot.devices.as_slice() else {
        panic!("{name}: only the keyed phone should yield an observation");
    };
    let advertised = keyed["approval_key_fingerprint"].as_str().unwrap();
    let public = URL_SAFE_NO_PAD
        .decode(keyed["approval_public_key_b64url"].as_str().unwrap())
        .unwrap();
    assert_eq!(phone.device_fingerprint, keyed["fingerprint"], "{name}");
    assert_eq!(phone.pairing_id, keyed["pairing_id"], "{name}");
    assert_eq!(phone.approval_key_fingerprint, advertised, "{name}");
    assert_eq!(
        phone.approval_public_key.as_deref(),
        Some(public.as_slice()),
        "{name}"
    );
    assert!(phone.fleet_records && snapshot.self_app.is_none(), "{name}");
    assert_eq!(phone.fleet_since_ms, since, "{name}");
    (advertised, public)
}

fn v5_phone_read(name: &str, body: &Value) {
    let snapshot = paired_devices(name, body);
    let (advertised, public) = v5_phone_observation(name, body, &snapshot, 100);
    let (_, _, store, _, _root) = scoped_rig_with_db(233);
    let book = store
        .reconcile_fleet_devices(Some(&snapshot), 110)
        .unwrap()
        .unwrap();
    assert_eq!(book.len(), 1, "{name}");
    assert_eq!(book[advertised].public_key, public, "{name}");
    assert_eq!(book[advertised].registered_at_ms, 100, "{name}");

    // The recorded keyless phone has no approval metadata to match a registration.
    // Strip only the bytes from the keyed row to exercise the older fallback format.
    let mut legacy = body.clone();
    legacy["devices"][0]
        .as_object_mut()
        .unwrap()
        .remove("approval_public_key_b64url")
        .unwrap();
    let legacy = paired_devices("derived keyless phone", &legacy);
    let [phone] = legacy.devices.as_slice() else {
        panic!("derived keyless phone: expected one observation");
    };
    assert!(phone.approval_public_key.is_none());

    let (_, _, store, db, _root) = scoped_rig_with_db(234);
    let reconcile = || {
        store
            .reconcile_fleet_devices(Some(&legacy), 110)
            .unwrap()
            .unwrap()
    };
    assert!(
        reconcile().is_empty(),
        "keyless row without a vault registration"
    );
    rusqlite::Connection::open(db).unwrap().execute(
        "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
         VALUES (?1, ?2, zeroblob(32), ?3, 1)",
        rusqlite::params![phone.device_fingerprint, phone.pairing_id, public],
    ).unwrap();
    let book = reconcile();
    assert_eq!(book.len(), 1);
    assert_eq!(book[advertised].public_key, public);
    assert_eq!(book[advertised].registered_at_ms, 100);
}

fn v5_phone_watch(name: &str, notices: &[Value]) {
    let [initial, register, replace, remove] = notices else {
        panic!("{name}: expected four notices");
    };
    for notice in notices {
        v5_sharing_notice(name, notice, 2, 0);
    }

    // The sharing watch decodes the roster, not the approval metadata. Replay
    // each full snapshot as a fleet read to check its effect on counted keys.
    let (_, _, store, _, _root) = scoped_rig_with_db(235);
    let reconcile = |snapshot: &DeviceSnapshot, at| {
        store
            .reconcile_fleet_devices(Some(snapshot), at)
            .unwrap()
            .unwrap()
    };
    let initial = paired_devices(name, initial);
    assert!(
        initial.devices.is_empty() && initial.self_app.is_none(),
        "{name}: initial"
    );
    assert!(reconcile(&initial, 90).is_empty(), "{name}: initial");

    let registered = paired_devices(name, register);
    let (first, public) = v5_phone_observation(name, register, &registered, 100);
    let book = reconcile(&registered, 110);
    assert_eq!(book.len(), 1, "{name}: register");
    assert_eq!(book[first].public_key, public, "{name}: register");
    assert_eq!(book[first].registered_at_ms, 100, "{name}: register");
    assert_eq!(book[first].removed_after, None, "{name}: register");

    let replaced = paired_devices(name, replace);
    let (second, public) = v5_phone_observation(name, replace, &replaced, 200);
    assert_ne!(first, second, "{name}: replace");
    let book = reconcile(&replaced, 210);
    assert_eq!(book.len(), 2, "{name}: replace");
    assert_eq!(book[first].removed_after, Some(210), "{name}: replace");
    assert_eq!(book[second].public_key, public, "{name}: replace");
    assert_eq!(book[second].registered_at_ms, 200, "{name}: replace");
    assert_eq!(book[second].removed_after, None, "{name}: replace");

    let removed = paired_devices(name, remove);
    assert!(
        removed.devices.is_empty() && removed.self_app.is_none(),
        "{name}: remove"
    );
    let book = reconcile(&removed, 220);
    assert_eq!(book.len(), 2, "{name}: remove");
    assert_eq!(book[first].removed_after, Some(210), "{name}: remove");
    assert_eq!(book[second].removed_after, Some(220), "{name}: remove");
}

fn paired_devices_v9() -> Value {
    let bytes = include_bytes!(
        "../../../credentials-module/tests/fixtures/callosum/paired-devices-v9/cases.json"
    );
    assert_eq!(
        fingerprint(bytes),
        "c5fa55def32d8396d3bbec83110cc3e867d5ddb7f62aa69c85755ce6df0a3adf"
    );
    let paired: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(paired["version"], 9);
    paired
}

#[test]
fn fleet_guard_replays_callosum_paired_devices_v9() {
    let paired = paired_devices_v9();
    let cases = paired["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 33);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let body = &case["reply"];
        match name {
            "empty" | "all_classes" | "tombstones" => v7_no_remote_key(name, body, None),
            "occipital_caller"
            | "wrong_caller"
            | "watch_wrong_caller"
            | "watch_occipital"
            | "watch_missing_caller" => v5_refusal(case, "fed_not_authorized"),
            "nonempty_params"
            | "missing_params"
            | "watch_nonempty_params"
            | "watch_missing_params"
            | "watch_bad_params_before_caller" => {
                v5_refusal(case, "fed_bad_request");
            }
            "watch_not_ready" => v5_refusal(case, "fed_not_ready"),
            "watch_initial" | "watch_tombstones" => {
                let [notice] = v5_notices(case) else {
                    panic!("{name}: expected one notice");
                };
                let (devices, tombstones) = if name == "watch_initial" {
                    (4, 0)
                } else {
                    (2, 3)
                };
                v5_sharing_notice(name, notice, devices, tombstones);
                v7_no_remote_key(name, notice, None);
            }
            "ckbus_read" | "ckbus_watch" => {
                assert_eq!(case["caller"], "reserved:ckbus");
                let projection = if name == "ckbus_read" {
                    body
                } else {
                    let [notice] = v5_notices(case) else {
                        panic!("{name}: expected one notice");
                    };
                    notice
                };
                // The bus projection omits pairing ids; it is not a vault snapshot.
                assert!(keybook::decode_devices(projection).is_none(), "{name}");
            }
            "local_approval_key_read" => v7_no_remote_key(name, body, Some(10)),
            "local_approval_key_ckbus_watch" => {
                let [notice] = v5_notices(case) else {
                    panic!("{name}: expected one notice");
                };
                v5_sharing_notice(name, notice, 0, 0);
                v7_no_remote_key(name, notice, Some(10));
            }
            "local_approval_key_watch" => {
                let notices = v5_notices(case);
                let expected = [None, Some(10), Some(20), None];
                assert_eq!(notices.len(), expected.len(), "{name}");
                for (notice, since) in notices.iter().zip(expected) {
                    v5_sharing_notice(name, notice, 0, 0);
                    v7_no_remote_key(name, notice, since);
                }
            }
            "paired_desktop_approval_key" => {
                v7_no_remote_key(name, &json!({"devices":[case["device_before"]]}), None);
                for (stage, since) in [
                    ("device_after", Some(100)),
                    ("device_after_permission_removed", None),
                ] {
                    let reply = json!({"devices":[case[stage]]});
                    v7_desktop_observation(stage, &reply, since);
                }
            }
            "phone_approval_key_read" => {
                let snapshot = paired_devices(name, body);
                v5_phone_observation(name, body, &snapshot, 100);
            }
            "phone_approval_key_watch" | "paired_desktop_approval_key_watch" => {
                let [initial, register, replace, remove] = v5_notices(case) else {
                    panic!("{name}: expected four notices");
                };
                for notice in [initial, register, replace, remove] {
                    v5_sharing_notice(name, notice, 2, 0);
                }
                v7_no_remote_key(name, initial, None);
                v7_no_remote_key(name, remove, None);
                if name == "phone_approval_key_watch" {
                    for (notice, since) in [(register, 100), (replace, 200)] {
                        let snapshot = paired_devices(name, notice);
                        v5_phone_observation(name, notice, &snapshot, since);
                    }
                } else {
                    v7_desktop_observation("P-256 desktop watch", register, Some(100));
                    v7_desktop_observation("RSA desktop watch", replace, Some(200));
                }
            }
            "phone_proofs_read" => v7_phone_proofs(name, body),
            "phone_proofs_watch" => {
                let notices = v5_notices(case);
                assert_eq!(notices.len(), 2, "{name}");
                for notice in notices {
                    v5_sharing_notice(name, notice, 4, 0);
                    v7_phone_proofs(name, notice);
                }
            }
            "removed_from_account_read" => {
                v7_no_remote_key(name, body, None);
                assert!(paired_devices(name, body).removed_from_account, "{name}");
            }
            "removed_from_account_ckbus_read" => {
                assert_eq!(case["caller"], "reserved:ckbus");
                assert!(keybook::decode_devices(body).is_none(), "{name}");
            }
            "removed_from_account_watch" => {
                // Before the removal, after it, and back in the same account.
                let notices = v5_notices(case);
                let read = |notice: &Value| {
                    v5_sharing_notice(name, notice, 1, 0);
                    v7_no_remote_key(name, notice, None);
                    let removed = paired_devices(name, notice).removed_from_account;
                    assert_eq!(
                        crate::federation::decode_removed_from_account(notice),
                        Some(removed),
                        "{name}"
                    );
                    removed
                };
                let removed: Vec<_> = notices.iter().map(read).collect();
                assert_eq!(removed, [false, true, false], "{name}");
            }
            "returned_read" => {
                v5_sharing_notice(name, body, 2, 0);
                v7_no_remote_key(name, body, None);
                assert_eq!(returned(name, body), 1, "{name}");
            }
            "returned_ckbus_read" => {
                assert_eq!(case["caller"], "reserved:ckbus");
                assert!(keybook::decode_devices(body).is_none(), "{name}");
            }
            "returned_watch" => {
                // Paired, removed, in the account again but not paired, paired, removed again.
                // What each notice does to a recorded removal is tested beside the decoder.
                let expected = [(2, 0, 0), (1, 1, 0), (1, 0, 0), (2, 0, 1), (1, 1, 0)];
                let notices = v5_notices(case);
                assert_eq!(notices.len(), expected.len(), "{name}");
                for (notice, (devices, tombstones, back)) in notices.iter().zip(expected) {
                    v5_sharing_notice(name, notice, devices, tombstones);
                    v7_no_remote_key(name, notice, None);
                    assert_eq!(returned(name, notice), back, "{name}");
                }
            }
            _ => panic!("no replay expectations for {name}"),
        }
    }
}

/// The proof of the genuine app doesn't affect the fleet key book: a phone counts when
/// its row carries the key and the fleet flag, on an iPhone and an Android phone alike.
fn v7_phone_proofs(name: &str, body: &Value) {
    let snapshot = paired_devices(name, body);
    let keyed: Vec<_> = body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row.get("approval_key_fingerprint").is_some())
        .collect();
    let proofs: Vec<_> = keyed.iter().map(|row| &row["attested_by"]).collect();
    assert_eq!(proofs, ["app_attest", "android_key"], "{name}");
    let (_, _, store, _, _root) = scoped_rig_with_db(233);
    let book = store
        .reconcile_fleet_devices(Some(&snapshot), 110)
        .unwrap()
        .unwrap();
    assert_eq!(book.len(), keyed.len(), "{name}");
    for row in keyed {
        let public = URL_SAFE_NO_PAD
            .decode(row["approval_public_key_b64url"].as_str().unwrap())
            .unwrap();
        let advertised = row["approval_key_fingerprint"].as_str().unwrap();
        assert_eq!(book[advertised].public_key, public, "{name}");
    }
}

fn v7_no_remote_key(name: &str, body: &Value, since: Option<u64>) {
    let snapshot = paired_devices(name, body);
    assert!(snapshot.devices.is_empty(), "{name}");
    assert_eq!(
        snapshot.self_app.as_ref().map(|app| app.fleet_since_ms),
        since,
        "{name}"
    );
    if let Some(app) = snapshot.self_app {
        assert_eq!(
            app.approval_key_fingerprint, body["self_app"]["approval_key_fingerprint"],
            "{name}"
        );
    }
}

fn v7_desktop_observation(name: &str, body: &Value, since: Option<u64>) {
    let snapshot = paired_devices(name, body);
    assert!(snapshot.self_app.is_none(), "{name}");
    let (_, _, store, db, _root) = scoped_rig_with_db(235);
    let book = store
        .reconcile_fleet_devices(Some(&snapshot), 220)
        .unwrap()
        .unwrap();
    let Some(since) = since else {
        assert!(snapshot.devices.is_empty() && book.is_empty(), "{name}");
        return;
    };
    let row = &body["devices"][0];
    let advertised = row["approval_key_fingerprint"].as_str().unwrap();
    let public = URL_SAFE_NO_PAD
        .decode(row["approval_public_key_b64url"].as_str().unwrap())
        .unwrap();
    let conn = rusqlite::Connection::open(db).unwrap();
    let counted: (String, Vec<u8>, i64, bool) = conn
        .query_row(
            "SELECT state, public_key, fleet_since_ms, is_local
             FROM fleet_counted_device_keys WHERE fingerprint = ?1",
            [advertised],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap_or_else(|error| panic!("{name}: no counted key for {advertised}: {error}"));
    assert_eq!(
        counted,
        (
            "counting".into(),
            public.clone(),
            i64::try_from(since).unwrap(),
            false
        ),
        "{name}"
    );

    let [app] = snapshot.devices.as_slice() else {
        panic!("{name}: expected one fleet observation");
    };
    assert_eq!(app.device_fingerprint, row["fingerprint"], "{name}");
    assert_eq!(app.pairing_id, row["pairing_id"], "{name}");
    assert_eq!(app.approval_key_fingerprint, advertised, "{name}");
    assert_eq!(
        app.approval_public_key.as_deref(),
        Some(public.as_slice()),
        "{name}"
    );
    assert!(app.fleet_records, "{name}");
    assert_eq!(app.fleet_since_ms, since, "{name}");
}

#[test]
fn fleet_guard_keybook_rejects_mismatched_v7_desktop_fingerprint() {
    let paired = paired_devices_v9();
    let app = &named(&paired, "paired_desktop_approval_key")["device_after"];
    let local = &named(&paired, "local_approval_key_read")["reply"];
    for (name, mut body) in [
        ("app", json!({"devices":[app]})),
        ("self_app", local.clone()),
    ] {
        paired_devices(name, &body);
        let row = if name == "app" {
            &mut body["devices"][0]
        } else {
            &mut body["self_app"]
        };
        let mut fingerprint = row["approval_key_fingerprint"].as_str().unwrap().to_owned();
        fingerprint.replace_range(
            ..1,
            if fingerprint.starts_with('0') {
                "1"
            } else {
                "0"
            },
        );
        row["approval_key_fingerprint"] = json!(fingerprint);
        assert!(
            keybook::decode_devices(&body).is_none(),
            "{name}: fingerprint differing by one hex digit was accepted"
        );
    }
}

#[test]
fn fleet_guard_keybook_rejects_one_byte_short_v7_desktop_key() {
    let paired = paired_devices_v9();
    let case = named(&paired, "paired_desktop_approval_key");
    for stage in ["device_after", "device_after_permission_removed"] {
        let mut row = case[stage].clone();
        paired_devices(stage, &json!({"devices":[row]}));
        let mut key = URL_SAFE_NO_PAD
            .decode(row["approval_public_key_b64url"].as_str().unwrap())
            .unwrap();
        key.pop().unwrap();
        row["approval_public_key_b64url"] = json!(URL_SAFE_NO_PAD.encode(key));
        assert!(
            keybook::decode_devices(&json!({"devices":[row]})).is_none(),
            "{stage}: one-byte-short desktop key was accepted"
        );
    }
}

#[test]
fn fleet_guard_keybook_rejects_non_p256_v7_phone_form() {
    let paired = paired_devices_v9();
    let body = &named(&paired, "phone_approval_key_read")["reply"];
    paired_devices("valid v7 phone", body);
    let mut wrong_form = body.clone();
    wrong_form["devices"][0]["approval_key_form"] = json!("rsa2048_spki");
    assert!(
        keybook::decode_devices(&wrong_form).is_none(),
        "phone with valid P-256 bytes but RSA form was accepted"
    );
    let mut missing_bytes = body.clone();
    missing_bytes["devices"][0]
        .as_object_mut()
        .unwrap()
        .remove("approval_public_key_b64url")
        .unwrap();
    assert!(keybook::decode_devices(&missing_bytes).is_none());
}

#[test]
fn fleet_guard_keybook_rejects_invalid_v7_desktop_projections() {
    let paired = paired_devices_v9();
    let read = named(&paired, "paired_desktop_approval_key");
    let watch = named(&paired, "paired_desktop_approval_key_watch");
    let local = named(&paired, "local_approval_key_read");
    for (row, wrong_form, local) in [
        (&read["device_after"], "p256_sec1", false),
        (&v5_notices(watch)[1]["devices"][0], "rsa2048_spki", false),
        (&local["reply"]["self_app"], "p256_sec1", true),
    ] {
        let wrap = |row: &Value| {
            if local {
                json!({"devices":[], "self_app":row})
            } else {
                json!({"devices":[row]})
            }
        };
        paired_devices("valid v7 desktop", &wrap(row));
        for field in ["approval_key_form", "approval_public_key_b64url"] {
            let mut absent = row.clone();
            absent.as_object_mut().unwrap().remove(field).unwrap();
            assert!(
                keybook::decode_devices(&wrap(&absent)).is_none(),
                "missing {field}"
            );
        }
        for form in [json!(wrong_form), json!("unknown_form"), Value::Null] {
            let mut invalid = row.clone();
            invalid["approval_key_form"] = form.clone();
            assert!(
                keybook::decode_devices(&wrap(&invalid)).is_none(),
                "wrong form {form}"
            );
        }
        let encoded = row["approval_public_key_b64url"].as_str().unwrap();
        let mut invalid = row.clone();
        invalid["approval_public_key_b64url"] = json!(format!("{encoded}="));
        assert!(
            keybook::decode_devices(&wrap(&invalid)).is_none(),
            "padded base64"
        );
        let mut corrupt = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        corrupt[0] = 0;
        invalid["approval_public_key_b64url"] = json!(URL_SAFE_NO_PAD.encode(corrupt));
        assert!(
            keybook::decode_devices(&wrap(&invalid)).is_none(),
            "invalid key at the right length"
        );
    }
}

#[test]
fn fleet_guard_keybook_rejects_malformed_phone_consent_keys() {
    let consent = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let public = consent.verifying_key().to_encoded_point(false);
    let bytes = public.as_bytes();
    let phone = phone_observation(&"1".repeat(32), bytes);
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    let mut bad_tail = encoded.as_bytes().to_vec();
    let last = bad_tail.last_mut().unwrap();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    *last = alphabet[alphabet.iter().position(|byte| *byte == *last).unwrap() + 1];
    let mut off_curve = vec![0; bytes.len()];
    off_curve[0] = 4;
    let mut bad_tag = bytes.to_vec();
    bad_tag[0] = 6;
    let mut too_long = bytes.to_vec();
    too_long.push(0);
    for (case, value) in [
        ("invalid base64url", json!("not base64url!")),
        ("padding", json!(format!("{encoded}="))),
        (
            "nonzero trailing bits",
            json!(String::from_utf8(bad_tail).unwrap()),
        ),
        ("64 bytes", json!(URL_SAFE_NO_PAD.encode(&bytes[..64]))),
        ("66 bytes", json!(URL_SAFE_NO_PAD.encode(too_long))),
        ("off curve", json!(URL_SAFE_NO_PAD.encode(off_curve))),
        (
            "not uncompressed SEC1",
            json!(URL_SAFE_NO_PAD.encode(bad_tag)),
        ),
        ("present but null", Value::Null),
    ] {
        let mut malformed = phone.clone();
        malformed["approval_public_key_b64url"] = value;
        assert!(
            keybook::decode_devices(&json!({"devices":[malformed]})).is_none(),
            "{case}"
        );
    }
}

#[test]
fn fleet_guard_keybook_rejects_consent_key_outside_phone_approval_rows() {
    let consent = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let public = consent.verifying_key().to_encoded_point(false);
    let key = json!(URL_SAFE_NO_PAD.encode(public.as_bytes()));
    let mut app = phone_observation(&"1".repeat(32), public.as_bytes());
    app["class"] = json!("app");
    app["approval_key_source"] = json!("vouched");
    assert!(keybook::decode_devices(&json!({"devices":[app]})).is_some());
    app["approval_public_key_b64url"] = key.clone();
    assert!(keybook::decode_devices(&json!({"devices":[app]})).is_none());

    let mut local = desktop_snapshot(&json!(fingerprint(public.as_bytes())), 1);
    assert!(keybook::decode_devices(&local).is_some());
    local["self_app"]["approval_public_key_b64url"] = key.clone();
    assert!(keybook::decode_devices(&local).is_none());

    // Only a phone that registered its own key, or an app a phone vouched for, may approve.
    for (class, source, approves) in [
        ("phone", "self", true),
        ("app", "vouched", true),
        ("phone", "vouched", false),
        ("app", "self", false),
        ("computer", "self", false),
        ("computer", "vouched", false),
        ("sim", "self", false),
        ("unknown", "self", false),
    ] {
        let mut row = phone_observation(&"1".repeat(32), public.as_bytes());
        row["class"] = json!(class);
        row["approval_key_source"] = json!(source);
        assert_eq!(
            keybook::decode_devices(&json!({"devices":[row]})).is_some(),
            approves,
            "{class} {source}"
        );
    }

    let mut bare_phone =
        json!({"fingerprint":"1".repeat(32),"pairing_id":"fixture-pairing","class":"phone"});
    assert!(keybook::decode_devices(&json!({"devices":[bare_phone]})).is_some());
    bare_phone["approval_public_key_b64url"] = key;
    assert!(keybook::decode_devices(&json!({"devices":[bare_phone]})).is_none());
}

struct IgnoreReports;

impl ReportSink for IgnoreReports {
    fn enqueue(&self, _: FleetReport) {}
}

fn paired_desktop_row(form: &str, public: &[u8]) -> Value {
    let vectors = paired_devices_v9();
    let watch = named(&vectors, "paired_desktop_approval_key_watch");
    let mut row = v5_notices(watch)[1..=2]
        .iter()
        .map(|notice| &notice["devices"][0])
        .find(|row| row["approval_key_form"] == form)
        .unwrap()
        .clone();
    assert_eq!(row["class"], "app");
    row["approval_public_key_b64url"] = json!(URL_SAFE_NO_PAD.encode(public));
    row["approval_key_fingerprint"] = json!(fingerprint(public));
    row
}

fn p256_signature(key: &SigningKey, input: &[u8]) -> Vec<u8> {
    let signature: Signature = key.sign(input);
    signature.to_der().as_bytes().to_vec()
}

async fn verify_paired_desktop_grant(
    form: &str,
    public: &[u8],
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) {
    let (surface, _, store, db, _root) = scoped_rig_with_db(233);
    let surface = ready_surface(surface);
    let guard = surface.fleet_record_guard().unwrap();
    store.fleet_name_current(FLEET).unwrap();
    install_bot(&store, &db);
    let devices = json!({"devices":[paired_desktop_row(form, public)]});
    let peers = json!({"peers":[]});

    let (record, payload) = fixtures::grant(
        fixtures::grant_input("1".repeat(32), MACHINE),
        FLEET,
        210,
        300,
    );
    let canonical = record.canonical_bytes().unwrap();
    let digest = fingerprint(&canonical);
    let signer = json!({"fingerprint":fingerprint(public), "key":"device"});
    let input = serde_json::to_vec(
        &json!({"kind":"fleet-signature/v1", "record_digest":digest, "signer":signer}),
    )
    .unwrap();
    let record: Value = serde_json::from_slice(&canonical).unwrap();
    let pack = |signature| {
        serde_json::to_vec(&json!({
            "record":record, "signer":signer, "signature":URL_SAFE_NO_PAD.encode(signature),
            "payload":URL_SAFE_NO_PAD.encode(&payload),
        }))
        .unwrap()
    };
    let wrong_key = SigningKey::from_bytes((&[6; 32]).into()).unwrap();
    let wrong = pack(p256_signature(&wrong_key, &input));
    let valid = pack(sign(&input));
    let verify = |bytes| {
        guard.deliver(
            &store,
            bytes,
            || 220,
            async { keybook::reconcile(guard, &store, &devices, &peers, 220) },
            &IgnoreReports,
        )
    };

    // Deliver the wrong signature first so replay cannot return the stored answer.
    let wrong = verify(&wrong).await.unwrap();
    let valid = verify(&valid).await.unwrap();
    assert_eq!(valid.state, ResultState::Applied, "{valid:?}");
    assert_eq!(wrong.state, ResultState::Refused);
    assert_eq!(wrong.reason.as_deref(), Some("signature_invalid"));
}

#[tokio::test]
async fn fleet_guard_paired_desktop_p256_verifies_grants() {
    let key = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let public = key.verifying_key().to_encoded_point(false);
    verify_paired_desktop_grant("p256_sec1", public.as_bytes(), |input| {
        p256_signature(&key, input)
    })
    .await;
}

#[tokio::test]
async fn fleet_guard_paired_desktop_rsa_verifies_grants() {
    use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};

    let public = include_bytes!(
        "../../../credentials-module/tests/fixtures/app-approval-rsa/public-key.spki"
    );
    let key = RsaKeyPair::from_pkcs8(include_bytes!(
        "../../../credentials-module/tests/fixtures/app-approval-rsa/synthetic-signing-key.pkcs8"
    ))
    .unwrap();
    verify_paired_desktop_grant("rsa2048_spki", public, |input| {
        let mut signature = vec![0; key.public().modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            input,
            &mut signature,
        )
        .unwrap();
        signature
    })
    .await;
}

#[tokio::test]
async fn fleet_guard_paired_desktop_removal_holds_grants_until_reregistered() {
    use credentials_core::fleet_record_guard::Recheck;

    let (surface, _, store, db, _root) = scoped_rig_with_db(233);
    let surface = ready_surface(surface);
    let guard = surface.fleet_record_guard().unwrap();
    store.fleet_name_current(FLEET).unwrap();
    install_bot(&store, &db);
    let key = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let public = key.verifying_key().to_encoded_point(false);
    let row = paired_desktop_row("p256_sec1", public.as_bytes());
    let advertised = row["approval_key_fingerprint"].as_str().unwrap();
    let peers = json!({"peers":[]});
    let read = |devices, at| keybook::reconcile(guard, &store, devices, &peers, at);
    let listed = json!({"devices":[row]});
    read(&listed, 110).unwrap();
    let absent = json!({"devices":[]});
    let cutoff = 120;
    read(&absent, cutoff).unwrap();
    let removals = store
        .with_fleet_record_transaction(|tx| tx.removed_keys())
        .unwrap();
    let removed = removals
        .get(advertised)
        .expect("missing paired Desktop removal");
    assert_eq!(removed.removed_at_ms, cutoff);
    assert_eq!(removed.fleet_since_ms, 100);
    assert_eq!(removed.public_key, public.as_bytes());

    let (older, old_bytes) = fixtures::device_grant(
        fixtures::grant_input("1".repeat(32), MACHINE),
        FLEET,
        cutoff - 1,
        200,
        &key,
    );
    let (later, late_bytes) = fixtures::device_grant(
        fixtures::grant_input("2".repeat(32), MACHINE),
        FLEET,
        cutoff + 1,
        200,
        &key,
    );
    let verify = |bytes| {
        guard.deliver(
            &store,
            bytes,
            || 130,
            async { read(&absent, 130) },
            &IgnoreReports,
        )
    };
    let refused = verify(&old_bytes).await.unwrap();
    assert_eq!(refused.state, ResultState::Refused);
    assert_eq!(refused.reason.as_deref(), Some("signer_removed"));
    let held = verify(&late_bytes).await.unwrap();
    assert_eq!(held.state, ResultState::Waiting);
    assert_eq!(held.reason.as_deref(), Some("signer_unknown"));

    // A snapshot with the previous fleet_since_ms value cannot revive the key.
    let recheck = |devices, at| {
        guard.recheck(
            &store,
            move || at,
            Recheck::LocalChange,
            ready(read(devices, at)),
            &IgnoreReports,
        )
    };
    let answer = |key| store.fleet_held_record(key).unwrap().unwrap().answer;
    recheck(&listed, 140).await.unwrap();
    assert_eq!(answer(&later), held);

    let mut relisted = listed.clone();
    relisted["devices"][0]["fleet_since_ms"] = json!(150);
    recheck(&relisted, 160).await.unwrap();
    assert_eq!(answer(&later).state, ResultState::Applied);
    assert_eq!(answer(&older), refused);
}

#[tokio::test]
async fn fleet_guard_verifies_phone_consent_grant_without_vault_registration() {
    TEST_NOW_MS
        .scope(Arc::new(100.into()), async {
            let (surface, _, store, db, _root) = scoped_rig_with_db(233);
            let surface = ready_surface(surface);
            store.fleet_name_current(FLEET).unwrap();
            install_bot(&store, &db);
            let consent = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
            let public = consent.verifying_key().to_encoded_point(false);
            let mut phone = phone_observation(&"1".repeat(32), public.as_bytes());
            phone["approval_public_key_b64url"] = json!(URL_SAFE_NO_PAD.encode(public.as_bytes()));
            let mut carrier = CarrierStub::attach(
                &surface,
                json!({"devices":[phone]}),
                json!({"peers":[]}),
                false,
            );
            let (grant, bytes) = fixtures::device_grant(
                fixtures::grant_input("1".repeat(32), MACHINE),
                FLEET,
                90,
                150,
                &consent,
            );
            deliver(&surface, &params(&bytes)).await;
            carrier.report(&grant, 1, "applied", None).await;
            let registrations: i64 = rusqlite::Connection::open(db)
                .unwrap()
                .query_row("SELECT count(*) FROM secret_phone_keys", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(registrations, 0);
        })
        .await;
}

#[tokio::test]
async fn fleet_guard_mismatched_phone_consent_key_does_not_count_or_fall_back() {
    TEST_NOW_MS
        .scope(Arc::new(100.into()), async {
            let (surface, _, store, db, _root) = scoped_rig_with_db(233);
            let surface = ready_surface(surface);
            store.fleet_name_current(FLEET).unwrap();
            install_bot(&store, &db);
            let vault_key = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
            let consent = SigningKey::from_bytes((&[6; 32]).into()).unwrap();
            let legacy = phone_row(&db, 1, &vault_key);
            let public = consent.verifying_key().to_encoded_point(false);
            let advertised = legacy["approval_key_fingerprint"].as_str().unwrap();
            let actual = fingerprint(public.as_bytes());
            assert_ne!(advertised, actual);
            let mut phone = legacy.clone();
            phone["approval_public_key_b64url"] = json!(URL_SAFE_NO_PAD.encode(public.as_bytes()));
            let devices = json!({"devices":[phone]});
            let peers = json!({"peers":[]});
            let guard = surface.fleet_record_guard().unwrap();
            let book = keybook::reconcile(guard, &store, &devices, &peers, now_ms()).unwrap();
            assert_eq!(
                fixtures::device_history(&book, advertised),
                None,
                "no vault fallback"
            );
            assert_eq!(
                fixtures::device_history(&book, &actual),
                None,
                "no key under its actual fingerprint"
            );

            let mut carrier = CarrierStub::attach(&surface, devices, peers.clone(), false);
            let (grant, bytes) = fixtures::device_grant(
                fixtures::grant_input("1".repeat(32), MACHINE),
                FLEET,
                90,
                150,
                &consent,
            );
            deliver(&surface, &params(&bytes)).await;
            carrier
                .report(&grant, 1, "waiting", Some("signer_unknown"))
                .await;

            let book = keybook::reconcile(
                guard,
                &store,
                &json!({"devices":[legacy]}),
                &peers,
                now_ms(),
            )
            .unwrap();
            assert_eq!(fixtures::device_history(&book, advertised), Some((1, None)));
        })
        .await;
}

#[test]
fn fleet_guard_pages_fit_delivery_before_the_record_count_limit() {
    // Thirty maximum-size containers fit in the parser but not in one delivered reply.
    let rows = (1..=30)
        .map(|id| (id, vec![id as u8; MAX_CONTAINER_B64URL * 3 / 4]))
        .collect::<Vec<_>>();
    let first = held_page(rows.clone());
    let body = serde_json::to_vec(&wrap_result(&first)).unwrap();
    assert!(body.len() + subc_protocol::HEADER_LEN <= subc_protocol::MAX_DELIVERED_FRAME_LEN);
    let cursor = first["next_cursor"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let rest = held_page(
        rows.iter()
            .filter(|(id, _)| *id > cursor)
            .cloned()
            .collect(),
    );
    assert!(rest.get("next_cursor").is_none());
    let mut received = [&first, &rest]
        .into_iter()
        .flat_map(|page| page["containers_b64url"].as_array().unwrap());
    for (_, bytes) in rows {
        assert_eq!(received.next().unwrap(), &URL_SAFE_NO_PAD.encode(bytes));
    }
    assert!(received.next().is_none());
}

#[tokio::test]
async fn fleet_guard_pages_containers_without_skips_or_duplicates() {
    let (surface, _, _, _, _root) = scoped_rig_with_db(234);
    let surface = ready_surface(surface);
    let mut delivered = Vec::new();
    for id in 1..=65 {
        let (_, params) = revoke(id, "claustrum");
        assert_eq!(
            GuardOp::Deliver.run(&surface, None, &params).await.unwrap(),
            Some(json!({}))
        );
        delivered.push(params["container_b64url"].clone());
    }
    let first = GuardOp::Held
        .run(&surface, None, &json!({}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first["containers_b64url"], json!(delivered[..64]));
    let final_page = GuardOp::Held
        .run(&surface, None, &json!({"cursor":first["next_cursor"]}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(final_page, json!({"containers_b64url": delivered[64..]}));
}

#[tokio::test]
async fn fleet_guard_caught_up_keeps_the_pause_until_an_earlier_delivery_commits() {
    use std::{
        future::{poll_fn, Future},
        task::Poll,
    };

    let (surface, _, store, db, _root) = scoped_rig_with_db(236);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute(
        "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)
         ON CONFLICT(fleet_id) DO UPDATE SET paused = 1",
        [FLEET],
    )
    .unwrap();
    let paused = || {
        conn.query_row(
            "SELECT paused FROM fleet_paused_fleets WHERE fleet_id = ?1",
            [FLEET],
            |row| row.get::<_, bool>(0),
        )
        .unwrap()
    };
    let writes = store.subscribe_writes();
    assert_eq!(
        GuardOp::CaughtUp
            .run(&surface, None, &json!({"through": 41}))
            .await
            .unwrap(),
        Some(json!({}))
    );
    assert!(paused());
    assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), None);
    assert!(!writes.has_changed().unwrap());
    let question = store.test_fleet_catch_up_question(FLEET).unwrap();
    surface.fleet_carrier.set_test_book(
        &surface,
        &json!({"box_id": MACHINE,
        "fleet_id":FLEET,"membership":"test","devices":[],"computers":[]}),
    );
    store
        .fleet_guard_rechecked(store.fleet_guard_book_epoch().unwrap())
        .unwrap();
    let serial = surface.fleet_carrier.serial.lock().await;

    let (key, params) = revoke(1, "claustrum");
    let delivery_ticket = surface.fleet_carrier.ticket();
    let caught_up_ticket = surface.fleet_carrier.ticket();
    let header = Frame::build_with_version(
        crate::PROTOCOL_VERSION,
        crate::FrameType::Request,
        crate::Flags::new(false, crate::Priority::Interactive, false),
        120,
        1,
        1,
        Vec::new(),
    )
    .unwrap()
    .header;
    let (writer, mut replies) = mpsc::channel(2);
    let deliver = {
        let surface = Arc::clone(&surface);
        let writer = writer.clone();
        tokio::spawn(async move {
            Admission::Guard(GuardOp::Deliver)
                .serve(
                    &writer,
                    header,
                    &surface,
                    &params,
                    None,
                    Some(delivery_ticket),
                )
                .await
                .unwrap();
        })
    };
    let through = json!({"through":u64::MAX,"fleet_id":FLEET,"request":question});
    let caught_up = Admission::Guard(GuardOp::CaughtUp).serve(
        &writer,
        header,
        &surface,
        &through,
        None,
        Some(caught_up_ticket),
    );
    tokio::pin!(caught_up);
    assert!(poll_fn(|cx| Poll::Ready(caught_up.as_mut().poll(cx).is_pending())).await);
    assert!(replies.try_recv().is_err());
    assert!(store.fleet_held_record(&key).unwrap().is_none());
    assert!(paused());
    assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), None);
    drop(serial);
    deliver.await.unwrap();
    let held = store.fleet_held_record(&key).unwrap().unwrap();
    caught_up.await.unwrap();
    for _ in 0..2 {
        let reply: Value = serde_json::from_slice(&replies.recv().await.unwrap().body).unwrap();
        assert_eq!(reply, wrap_result(json!({})));
    }
    assert_eq!(store.fleet_held_record(&key).unwrap(), Some(held));
    assert!(!paused());
    assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), Some(u64::MAX));
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_retries_failed_callosum_reports_with_fresh_reads_and_new_seq() {
    let (surface, _, store, _, _root) = scoped_rig_with_db(235);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    let (calls, mut received) = mpsc::unbounded_channel::<RouteCall>();
    let attempts = AtomicUsize::new(0);
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new(move |call| {
            let reply = match call.request["method"].as_str().unwrap() {
                keybook::DEVICES => Some(json!({"devices":[]})),
                keybook::PEERS => Some(json!({"peers":[]})),
                REPORT => {
                    let accepted = attempts.fetch_add(1, Ordering::SeqCst) != 0;
                    Some(if accepted {
                        json!({"queued":true})
                    } else {
                        json!({"error":{"code":"fed_not_ready"}})
                    })
                }
                _ => panic!("unexpected method"),
            };
            calls.send(call).unwrap();
            Box::pin(std::future::ready(reply.ok_or_else(callosum_unavailable)))
        }))
        .is_ok());
    surface.fleet_carrier.set_test_book(
        &surface,
        &fixture_watch_book(&surface, &json!({"devices":[]}), &json!({"peers":[]})),
    );
    let (key, params) = revoke(1, "claustrum");
    assert_eq!(
        GuardOp::Deliver.run(&surface, None, &params).await.unwrap(),
        Some(json!({}))
    );
    let first_report = received.recv().await.unwrap().request;
    let expected = |seq| {
        json!({"method":REPORT,"params":{
        "record_id":key.id,"record_digest":key.digest,"state":"waiting","reason":"signer_unknown","seq":seq}})
    };
    assert_eq!(first_report, expected(1));
    let (_writes, read_writes) = tokio::sync::watch::channel(());
    let timer = crate::AbortOnDrop(tokio::spawn(Carrier::run(
        Arc::clone(&surface),
        None,
        Duration::from_secs(5),
        read_writes,
        now_ms(),
    )));
    let second_report = tokio::time::timeout(Duration::from_secs(6), async {
        assert_eq!(
            received.recv().await.unwrap().request["method"],
            keybook::DEVICES
        );
        assert_eq!(
            received.recv().await.unwrap().request["method"],
            keybook::PEERS
        );
        received.recv().await.unwrap().request
    })
    .await
    .unwrap();
    assert_eq!(second_report, expected(2));
    drop(timer);
}

/// Commit the secrets switch directly in the store file, with no caught-up notice after it.
fn commit_secret_switch(path: &Path) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(
            "INSERT INTO secret_switch_runs
                 (run_id, role, inventory_baseline, committed_at_ms, catch_up_after_receipt_id)
             VALUES ('switch', 'home', x'00', 1,
                 (SELECT COALESCE(MAX(receipt_id), 0) FROM fleet_records_caught_up_receipts));
             UPDATE secret_permission_state SET mode = 'fleet' WHERE singleton = 1;",
        )
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_switched_vault_does_not_send_uncorrelated_resync_without_a_watch_book() {
    let (surface, _, store, db, _root) = scoped_rig_with_db(236);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    let (calls, mut received) = mpsc::unbounded_channel::<Value>();
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new(move |call| {
            let reply = match call.request["method"].as_str().unwrap() {
                keybook::DEVICES => json!({"devices":[]}),
                keybook::PEERS => json!({"peers":[]}),
                _ => {
                    calls.send(call.request).unwrap();
                    json!({})
                }
            };
            Box::pin(std::future::ready(Ok(reply)))
        }))
        .is_ok());
    let (writes, _timer) = carrier_timer(&surface, Duration::from_secs(5));
    let quiet = Duration::from_secs(3600);
    commit_secret_switch(&db);
    writes.send(()).unwrap();
    assert!(
        tokio::time::timeout(quiet, received.recv()).await.is_err(),
        "no catch-up can be asked before a watch book names the fleet"
    );
    assert_eq!(store.secret_catch_up_status().unwrap().as_str(), "pending");
}

/// An earlier version deleted a saved key and left its permission. After the update that ends,
/// but not while this computer waits for the fleet's records, and only once.
#[tokio::test(start_paused = true)]
async fn the_permission_of_a_key_deleted_earlier_ends_once_the_records_are_here() {
    use credentials_core::{agent_secret::SecretScope, test_support::secret_page};

    let (surface, _, store, db, _root) = scoped_rig_with_db(239);
    let surface = ready_surface(surface);
    let _stub = CarrierStub::attach(&surface, json!({"devices":[]}), json!({"peers":[]}), false);
    secret_page::switched(&store, FLEET, true);
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    let grant = secret_page::agent_grant_input(
        &format!("{:032x}", 1),
        MACHINE,
        "deleted-key",
        &scope,
        "agent-a",
        false,
        None,
    );
    secret_page::accept_secret_grant(&store, FLEET, grant, 1, &format!("{:032x}", 2));
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute(
        "INSERT INTO fleet_paused_fleets (fleet_id, paused) VALUES (?1, 1)
         ON CONFLICT(fleet_id) DO UPDATE SET paused = 1",
        [FLEET],
    )
    .unwrap();
    let listed = || {
        let list = store.secret_permissions_list(None, now_ms() as i64);
        list.unwrap()["grants"].as_array().unwrap().len()
    };
    let queued = || {
        conn.query_row(
            "SELECT count(*) FROM fleet_local_revoke_intents WHERE state = 'unsent'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
    };
    let quiet = Duration::from_secs(3600);

    let (writes, timer) = carrier_timer(&surface, Duration::from_secs(5));
    assert!(
        tokio::time::timeout(quiet, store.local_fleet_revoke_ready())
            .await
            .is_err(),
        "nothing ends while the records are on their way"
    );
    assert_eq!((listed(), queued()), (1, 0));

    store.test_answer_fleet_catch_up(FLEET, 7).unwrap();
    writes.send(()).unwrap();
    tokio::time::timeout(quiet, store.local_fleet_revoke_ready())
        .await
        .expect("the sender of revokes is woken");
    assert_eq!((listed(), queued()), (0, 1));

    // The next start finds nothing more to end.
    drop(timer);
    let (_writes, _timer) = carrier_timer(&surface, Duration::from_secs(5));
    assert!(
        tokio::time::timeout(quiet, store.local_fleet_revoke_ready())
            .await
            .is_err(),
        "a permission ends only once"
    );
    assert_eq!((listed(), queued()), (0, 1));
}

struct RecordedHour {
    answer: Value,
    machine: String,
    start: u64,
    key: RecordKey,
    record: Vec<u8>,
    payload: Vec<u8>,
}

impl RecordedHour {
    fn setup(store: &EncryptedStore, path: &Path) -> Self {
        use credentials_core::{agent_secret::SecretScope, test_support::secret_page};
        use rusqlite::params;

        let recording: Value = serde_json::from_slice(include_bytes!(
            "../../../credentials-module/tests/fixtures/cingulate/grant-hour-v1/key-card.json"
        ))
        .unwrap();
        let case = &recording["paired-phone"];
        let body = &case["file"]["params"];
        let answer = case["requester_get"]["reply"]["result"].clone();
        let decode = |value: &Value| URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap();
        let statement = decode(&body["grant"]["local_statement_b64url"]);
        let question: Value = serde_json::from_slice(&statement).unwrap();
        let request = question["request_id"].as_str().unwrap();
        let expires = question["request_expires_at_ms"].as_i64().unwrap();
        let (agent, secret) = (&question["agent_id"], &question["secret"]);
        let agent = agent.as_str().unwrap();
        let name = secret["name"].as_str().unwrap();
        let incarnation = secret["incarnation"].as_str().unwrap();
        let scope = &question["scope"];
        let (kind, dest) = (secret["kind"].as_str().unwrap(), &question["use"]);
        let destination = json!({"kind":kind,"use":dest}).to_string();
        let source = &body["grant"]["alternatives"][0];
        let source_record = decode(&source["record_b64url"]);
        let source_payload = decode(&source["payload_b64url"]);
        let source: Value = serde_json::from_slice(&source_record).unwrap();
        let fleet = source["fleet_id"].as_str().unwrap();
        let machine = source["computers"][0].as_str().unwrap().to_owned();
        secret_page::switched(store, fleet, true);
        secret_page::agent_secret(
            store,
            name,
            incarnation,
            &SecretScope::ApiKey {
                host: dest["host"].as_str().unwrap().into(),
                path_prefix: None,
                location: dest["location"].as_str().unwrap().into(),
            },
        );

        // The producer's statement and source predate the timer. Rebuild only the local
        // filing rows; applying the recorded answer performs the real settlement.
        let mut db = rusqlite::Connection::open(path).unwrap();
        let tx = db.transaction().unwrap();
        let reviewed = SecretScope::from_use(kind, dest).unwrap();
        let covered = credentials_core::test_support::secret_fixtures::website_review(
            &tx,
            name,
            incarnation,
            Some(&reviewed),
        )
        .unwrap();
        tx.execute("INSERT INTO secret_filed_requests
            (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode,filing_destination)
            VALUES (?1,?2,?3,?4,'fleet',?5)", params![request, statement, fingerprint(&statement), expires, destination]).unwrap();
        tx.execute(
            "INSERT INTO secret_agent_card_generations
            (computer_id,agent_id,secret_name,incarnation,generation) VALUES (?1,?2,?3,?4,1)",
            params![machine, agent, name, incarnation],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,head_agent_id,
            secret_name,incarnation,asking_owner,asking_kind,asking_ref,asking_epoch,coverage,
             request_body,expires_at_ms,local_program,attempts,card_id,covered)
             VALUES (?1,?2,?3,?4,?5,?6,?7,'head',?8,?9,?10,?11,?12,0,1,?13,?14)",
            params![
                request,
                fleet,
                machine,
                agent,
                name,
                incarnation,
                scope["owner"].as_str().unwrap(),
                scope["ref"].as_str().unwrap(),
                scope["epoch"].as_i64().unwrap(),
                question["coverage"].as_str().unwrap(),
                serde_json::to_vec(body).unwrap(),
                expires,
                answer["elicitation_id"].as_str().unwrap(),
                covered,
            ],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO secret_prepared_records (record_id,record_digest,payload_digest,record,
             payload,deliver_until_ms,request_id,generation,incarnation,binding_name,destination,covered)
             VALUES (?1,?2,?3,?4,?5,?6,?7,1,?8,?9,?10,?11)",
            params![
                source["id"].as_str().unwrap(),
                fingerprint(&source_record),
                source["payload_digest"].as_str().unwrap(),
                source_record,
                source_payload,
                source["deliver_until_ms"].as_i64().unwrap(),
                request,
                incarnation,
                name,
                destination,
                covered,
            ],
        )
        .unwrap();
        tx.commit().unwrap();

        // The test can independently change which signing devices the carrier knows,
        // while keeping the record and payload exactly as the producer wrote them.
        #[derive(serde::Deserialize)]
        struct Container {
            record: Box<serde_json::value::RawValue>,
            payload: String,
        }
        let signed: Container =
            serde_json::from_slice(&decode(&answer["grant_container_b64url"])).unwrap();
        let record = signed.record.get().as_bytes().to_vec();
        let grant: Value = serde_json::from_slice(&record).unwrap();
        Self {
            answer,
            machine,
            record,
            start: grant["issued_at_ms"].as_u64().unwrap(),
            key: RecordKey {
                id: grant["id"].as_str().unwrap().into(),
                digest: fingerprint(signed.record.get().as_bytes()),
            },
            payload: URL_SAFE_NO_PAD.decode(signed.payload).unwrap(),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_carrier_timer_applies_the_pinned_hour_at_start_or_key_retry() {
    use std::sync::atomic::AtomicU64;

    for unknown_signer in [false, true] {
        let (surface, _, store, db, _root) = scoped_rig_with_db(246);
        let mut recorded = RecordedHour::setup(&store, &db);
        let surface = Arc::new(
            Arc::try_unwrap(surface)
                .ok()
                .unwrap()
                .with_fleet_record_machine(Some(&recorded.machine)),
        );
        let first = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
        let second = SigningKey::from_bytes((&[6; 32]).into()).unwrap();
        let exact_signer = if unknown_signer { &second } else { &first };
        let exact = fixtures::sign_filed_grant(&recorded.record, &recorded.payload, exact_signer);
        recorded.answer["grant_container_b64url"] = json!(URL_SAFE_NO_PAD.encode(&exact));
        let first_phone = phone_row(&db, 1, &first);
        let second_phone = phone_row(&db, 2, &second);
        let mut stub = CarrierStub::attach(
            &surface,
            json!({"devices":[first_phone]}),
            json!({"peers":[]}),
            false,
        );
        let start = recorded.start;
        let before = start - 10;
        let clock = Arc::new(AtomicU64::new(before));
        TEST_NOW_MS
            .scope(Arc::clone(&clock), async {
                store
                    .apply_agent_card_record(&recorded.answer, before as i64)
                    .unwrap();
                let mut seq = 1;
                if unknown_signer {
                    let other =
                        fixtures::sign_filed_grant(&recorded.record, &recorded.payload, &first);
                    deliver(&surface, &params(&other)).await;
                    stub.report(&recorded.key, seq, "waiting", Some("guard_unavailable"))
                        .await;
                    seq += 1;
                }
                deliver(&surface, &params(&exact)).await;
                stub.report(
                    &recorded.key,
                    seq,
                    "waiting",
                    Some(if unknown_signer {
                        "signer_unknown"
                    } else {
                        "guard_unavailable"
                    }),
                )
                .await;
                while stub.device_reads.try_recv().is_ok() {}

                // The test sends no store notifications. Only the scheduled start or the key
                // retry can drive the loop after the last delivery above.
                let retry = Duration::from_secs(if unknown_signer { 2 } else { 60 });
                let (_quiescent, _timer) = carrier_timer(&surface, retry);
                clock.store(start - 1, Ordering::SeqCst);
                tokio::time::advance(Duration::from_millis(9)).await;
                assert_eq!(
                    store
                        .fleet_held_record(&recorded.key)
                        .unwrap()
                        .unwrap()
                        .answer
                        .state,
                    ResultState::Waiting
                );
                clock.store(start, Ordering::SeqCst);
                tokio::time::advance(Duration::from_millis(1)).await;
                if unknown_signer {
                    tokio::time::timeout(Duration::from_secs(1), stub.device_reads.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        store
                            .fleet_held_record(&recorded.key)
                            .unwrap()
                            .unwrap()
                            .answer
                            .reason
                            .as_deref(),
                        Some("signer_unknown")
                    );
                    clock.store(start + 1, Ordering::SeqCst);
                    stub.devices.lock().unwrap()["devices"]
                        .as_array_mut()
                        .unwrap()
                        .push(second_phone);
                    stub.install_book(&surface);
                    tokio::time::advance(Duration::from_secs(2)).await;
                }
                stub.report(&recorded.key, seq + 1, "applied", None).await;
                let db = rusqlite::Connection::open(&db).unwrap();
                let retained: Vec<u8> = db
                    .query_row(
                        "SELECT container FROM fleet_record_containers WHERE record_id=?1",
                        [&recorded.key.id],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(retained, exact);
            })
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_carrier_timer_reports_expiry_and_judges_the_window_by_the_arrival() {
    use std::sync::atomic::AtomicU64;

    let clock = Arc::new(AtomicU64::new(100));
    TEST_NOW_MS
        .scope(Arc::clone(&clock), async {
            let (surface, _, store, db, _root) = scoped_rig_with_db(237);
            let surface = ready_surface(surface);
            store.fleet_name_current(FLEET).unwrap();
            install_bot(&store, &db);
            let first = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
            let second = SigningKey::from_bytes((&[6; 32]).into()).unwrap();
            let first_phone = phone_row(&db, 1, &first);
            let second_phone = phone_row(&db, 2, &second);
            let mut stub = CarrierStub::attach(
                &surface,
                json!({"devices":[first_phone]}),
                json!({"peers":[]}),
                false,
            );
            let mut expiring = fixtures::grant_input(format!("{:032x}", 1), MACHINE);
            expiring.expires_at_ms = Some(110);
            let (expiring, bytes) = fixtures::device_grant(expiring, FLEET, 90, 150, &first);
            deliver(&surface, &params(&bytes)).await;
            stub.report(&expiring, 1, "applied", None).await;
            // One comes in its window and one after it, both signed by a phone that isn't
            // listed yet.
            let mut held = Vec::new();
            for (n, until) in [(2, 120), (3, 99)] {
                let (key, bytes) = fixtures::device_grant(
                    fixtures::grant_input(format!("{n:032x}"), MACHINE),
                    FLEET,
                    91,
                    until,
                    &second,
                );
                deliver(&surface, &params(&bytes)).await;
                stub.report(&key, n, "waiting", Some("signer_unknown"))
                    .await;
                held.push(key);
            }

            let (_writes, _timer) = carrier_timer(&surface, Duration::from_secs(60));
            clock.store(110, Ordering::SeqCst);
            tokio::time::advance(Duration::from_millis(10)).await;
            stub.report(&expiring, 4, "expired", None).await;
            let reason = |key| store.fleet_held_record(key).unwrap().unwrap().answer.reason;
            assert_eq!(reason(&held[0]).as_deref(), Some("signer_unknown"));
            assert_eq!(reason(&held[1]).as_deref(), Some("signer_unknown"));

            stub.devices.lock().unwrap()["devices"]
                .as_array_mut()
                .unwrap()
                .push(second_phone);
            stub.install_book(&surface);
            clock.store(121, Ordering::SeqCst);
            tokio::time::advance(Duration::from_millis(11)).await;
            stub.report(&held[0], 5, "applied", None).await;
            stub.report(&held[1], 6, "refused", Some("window_ended"))
                .await;
        })
        .await;
}

/// Without an id of its own the vault refuses a delivery for now, but notes the arrival. After a
/// restart with an id, Connected Devices brings the grant again, maybe after its window.
#[tokio::test]
async fn a_grant_refused_for_a_missing_computer_id_counts_from_its_first_arrival() {
    use std::sync::atomic::AtomicU64;

    for (seen_early, state) in [(true, "applied"), (false, "refused")] {
        let clock = Arc::new(AtomicU64::new(100));
        TEST_NOW_MS
            .scope(Arc::clone(&clock), async {
                let (surface, _, store, db, _root) = scoped_rig_with_db(236);
                store.fleet_name_current(FLEET).unwrap();
                install_bot(&store, &db);
                let phone = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
                let row = phone_row(&db, 1, &phone);
                let (key, bytes) = fixtures::device_grant(
                    fixtures::grant_input(format!("{:032x}", 1), MACHINE),
                    FLEET,
                    90,
                    100,
                    &phone,
                );
                if seen_early {
                    assert_eq!(
                        GuardOp::Deliver
                            .run(&surface, None, &params(&bytes))
                            .await
                            .unwrap(),
                        Some(lifecycle::transient("machine_id_unavailable"))
                    );
                }
                clock.store(5_000, Ordering::SeqCst);
                let surface = ready_surface(surface);
                let mut stub = CarrierStub::attach(
                    &surface,
                    json!({"devices":[row]}),
                    json!({"peers":[]}),
                    false,
                );
                deliver(&surface, &params(&bytes)).await;
                let reason = (!seen_early).then_some("window_ended");
                stub.report(&key, 1, state, reason).await;
            })
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_carrier_retry_reports_the_new_answer_not_the_failed_one() {
    let (surface, _, store, db, _root) = scoped_rig_with_db(238);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    install_bot(&store, &db);
    let signer = SigningKey::from_bytes((&[7; 32]).into()).unwrap();
    let phone = phone_row(&db, 1, &signer);
    let mut stub = CarrierStub::attach(
        &surface,
        json!({"devices":[phone]}),
        json!({"peers":[]}),
        true,
    );
    let now = now_ms();
    let (key, bytes) = fixtures::device_grant(
        fixtures::grant_input(format!("{:032x}", 1), MACHINE),
        FLEET,
        now,
        now + 60_000,
        &signer,
    );
    deliver(&surface, &params(&bytes)).await;
    stub.report(&key, 1, "applied", None).await;
    store.invalidate(BOT_CREDENTIAL).unwrap();

    let (_writes, _timer) = carrier_timer(&surface, Duration::from_secs(5));
    stub.report(&key, 2, "refused", Some("subject_unknown"))
        .await;
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_waiting_revoke_uses_new_watch_book_on_retry_and_on_restart() {
    use credentials_core::fleet_record_guard::Recheck;

    for restart in [false, true] {
        let seed = 239;
        let (surface, _, store, db, _root) = scoped_rig_with_db(seed);
        let surface = ready_surface(surface);
        store.fleet_name_current(FLEET).unwrap();
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut stub =
            CarrierStub::attach(&surface, json!({"devices":[]}), json!({"peers":[]}), false);
        let (key, bytes) = fixtures::signed_peer_revoke(
            format!("{:032x}", 1),
            FLEET,
            PEER,
            format!("{:032x}", 2),
            now_ms(),
            &pair,
        );
        deliver(&surface, &params(&bytes)).await;
        stub.report(&key, 1, "waiting", Some("signer_unknown"))
            .await;

        if restart {
            drop(surface);
            drop(store);
            let surface = open_carrier(seed, &db);
            let mut stub =
                CarrierStub::attach(&surface, json!({"devices":[]}), peer_snapshot(&pair), false);
            assert!(
                surface
                    .fleet_carrier
                    .recheck(&surface, None, Recheck::Startup)
                    .await
            );
            stub.report(&key, 1, "applied", None).await;
            assert_eq!(
                surface
                    .store()
                    .fleet_held_record(&key)
                    .unwrap()
                    .unwrap()
                    .answer
                    .state,
                ResultState::Applied
            );
        } else {
            *stub.peers.lock().unwrap() = peer_snapshot(&pair);
            stub.install_book(&surface);
            let (_writes, _timer) = carrier_timer(&surface, Duration::from_secs(5));
            stub.report(&key, 2, "applied", None).await;
            assert_eq!(
                store.fleet_held_record(&key).unwrap().unwrap().answer.state,
                ResultState::Applied
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_pages_mixed_records_and_continues_the_cursor_after_restart() {
    let now = now_ms();
    let deliver_until = now + 86_400_000;
    let seed = 240;
    let (surface, _, store, db, _root) = scoped_rig_with_db(seed);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    install_bot(&store, &db);
    let signer = SigningKey::from_bytes((&[8; 32]).into()).unwrap();
    let unlisted = SigningKey::from_bytes((&[9; 32]).into()).unwrap();
    let peer = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    let phone = phone_row(&db, 1, &signer);
    let mut stub = CarrierStub::attach(
        &surface,
        json!({"devices":[phone]}),
        peer_snapshot(&peer),
        false,
    );
    let mut expected = Vec::new();
    let grant = |n, end, signer| {
        fixtures::device_grant(
            fixtures::grant_input(format!("{n:032x}"), MACHINE),
            FLEET,
            now - 2,
            end,
            signer,
        )
    };
    for n in 10..72 {
        let (_, bytes) = fixtures::signed_peer_revoke(
            format!("{n:032x}"),
            FLEET,
            PEER,
            format!("{:032x}", 9),
            now,
            &peer,
        );
        let params = params(&bytes);
        deliver(&surface, &params).await;
        expected.push(params["container_b64url"].clone());
    }
    for (n, end, signer, included, state) in [
        (1, deliver_until, &signer, true, ResultState::Applied),
        (2, now - 1, &signer, false, ResultState::Refused),
        (3, deliver_until, &unlisted, true, ResultState::Waiting),
        (4, deliver_until, &signer, true, ResultState::Applied),
    ] {
        let (key, bytes) = grant(n, end, signer);
        let params = params(&bytes);
        deliver(&surface, &params).await;
        assert_eq!(
            store.fleet_held_record(&key).unwrap().unwrap().answer.state,
            state
        );
        if included {
            expected.push(params["container_b64url"].clone());
        }
    }
    let (revoke_key, bytes) = fixtures::signed_peer_revoke(
        format!("{:032x}", 5),
        FLEET,
        PEER,
        format!("{:032x}", 4),
        now,
        &peer,
    );
    let revoke_params = params(&bytes);
    deliver(&surface, &revoke_params).await;
    expected.push(revoke_params["container_b64url"].clone());
    let (removed_key, _) = grant(4, deliver_until, &signer);
    assert_eq!(
        store
            .fleet_held_record(&removed_key)
            .unwrap()
            .unwrap()
            .answer
            .state,
        ResultState::Removed
    );
    assert_eq!(
        store
            .fleet_held_record(&revoke_key)
            .unwrap()
            .unwrap()
            .answer
            .state,
        ResultState::Applied
    );

    let first = GuardOp::Held
        .run(&surface, None, &json!({}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first["containers_b64url"], json!(expected[..64]));
    // Let every outbound report finish so it releases its reference to the store.
    // The final revoke reports both itself and the grant it removed.
    for _ in 0..expected.len() + 2 {
        tokio::time::timeout(Duration::from_secs(8), stub.reports.recv())
            .await
            .expect("carrier did not finish its reports")
            .unwrap();
    }
    drop(surface);
    drop(store);
    let reopened = open_carrier(seed, &db);
    let last = GuardOp::Held
        .run(&reopened, None, &json!({"cursor":first["next_cursor"]}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(last, json!({"containers_b64url":expected[64..]}));
}

/// Connected Devices refuses `fed_bad_request`/`record_not_canonical` unless
/// the `record` member of `callosum.fleet_revoke_sign` is the canonical
/// record byte for byte. The queue reads the stored canonical bytes into a
/// `Value` that `submit_revoke` serializes inside the request. This stays
/// byte-identical only while the frame encoder writes compact JSON with
/// sorted keys. This pins the wire bytes: a real local revoke intent goes
/// through `submit_revoke`, the captured request is encoded exactly as the
/// outbound client encodes it, and the `record` member's raw bytes must equal
/// the stored canonical bytes byte for byte.
#[tokio::test(start_paused = true)]
async fn fleet_revoke_sign_sends_the_stored_canonical_record_bytes() {
    let mut rig = RevokeRig::new("00000000000000000000000000000001", |_, record| {
        Ok(json!({"queued":true,"record_id":record["id"]}))
    })
    .await;
    let listed = rig.permissions("permissions.list", json!({})).await;
    let id = listed["grants"][0]["id"].as_str().unwrap();
    assert_eq!(
        rig.surface
            .store()
            .secret_permissions_revoke_on_machine(
                id,
                "reserved:cingulate",
                now_ms() as i64,
                Some(MACHINE)
            )
            .unwrap(),
        json!({"outcome":"revoked"})
    );
    let (_, canonical) = rig.intent();
    let mut run = std::pin::pin!(Carrier::run_revokes(
        Arc::clone(&rig.surface),
        None,
        Duration::from_secs(60)
    ));
    completed_revoke_pass(run.as_mut(), &rig.surface).await;
    let call = rig.calls.try_recv().unwrap();
    assert_eq!(call.request["method"], lifecycle::REVOKE_SIGN);
    // Encode the captured request with the same encoder OutboundClient::route_request
    // uses (federation/outbound.rs): the whole request Value serialized into
    // a Request frame body. Calling the encoder instead of re-implementing it
    // keeps this pin on the wire bytes: an encoder change breaks the test
    // instead of silently diverging from what the client sends. The record
    // bytes asserted below are the bytes inside that frame, not a
    // re-serialization of the parsed record.
    let frame = Frame::build(
        FrameType::Request,
        subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
        0,
        0,
        7,
        encode_request_body(&call.request).unwrap(),
    )
    .unwrap();
    #[derive(serde::Deserialize)]
    struct WireParams {
        record: Box<serde_json::value::RawValue>,
    }
    #[derive(serde::Deserialize)]
    struct WireRequest {
        params: WireParams,
    }
    // RawValue keeps the member's bytes verbatim instead of re-serializing
    // the parsed record, so this compares what Connected Devices receives.
    let wire: WireRequest = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        wire.params.record.get().as_bytes(),
        canonical.as_slice(),
        "outbound fleet_revoke_sign must carry the stored canonical record bytes verbatim"
    );
}

/// Connected Devices with every device list held until the test answers it. `None` fails
/// that read. Peers are always readable and every report is queued.
struct HeldKeybook {
    reads: mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<Option<Value>>>,
    reports: mpsc::UnboundedReceiver<Value>,
}

impl HeldKeybook {
    fn attach(surface: &Arc<ReadSurface>) -> Self {
        let (read, reads) = mpsc::unbounded_channel();
        let (report, reports) = mpsc::unbounded_channel();
        let stub: lifecycle::Stub =
            Arc::new(
                move |call: RouteCall| match call.request["method"].as_str().unwrap() {
                    keybook::DEVICES => {
                        let (reply, answered) = tokio::sync::oneshot::channel();
                        let _ = read.send(reply);
                        Box::pin(async move {
                            answered
                                .await
                                .ok()
                                .flatten()
                                .ok_or_else(callosum_unavailable)
                        })
                    }
                    keybook::PEERS => Box::pin(ready(Ok(json!({"peers":[]})))),
                    REPORT => {
                        let _ = report.send(call.request["params"].clone());
                        Box::pin(ready(Ok(json!({"queued":true}))))
                    }
                    lifecycle::RESYNC => Box::pin(ready(Ok(json!({})))),
                    _ => panic!("unexpected method"),
                },
            );
        assert!(surface.fleet_carrier.stub.set(stub).is_ok());
        Self { reads, reports }
    }

    async fn read(&mut self) -> tokio::sync::oneshot::Sender<Option<Value>> {
        // Virtual time: a carrier that never asks again fails here instead of hanging.
        tokio::time::timeout(Duration::from_secs(3600), self.reads.recv())
            .await
            .expect("the carrier did not ask for the KeyBook")
            .expect("carrier stopped")
    }
}

pub(super) async fn poll_pending<F: std::future::Future>(mut future: std::pin::Pin<&mut F>) {
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
}

type ResyncReply = tokio::sync::oneshot::Sender<Result<Value, crate::federation::OutboundError>>;

struct ResyncRig {
    surface: Arc<ReadSurface>,
    admin: Arc<crate::admin_surface::AdminSurface>,
    db: std::path::PathBuf,
    watch: mpsc::Sender<crate::federation::outbound::SubscriptionEvent>,
    calls: mpsc::UnboundedReceiver<(Value, ResyncReply)>,
    _carrier: crate::AbortOnDrop,
    _root: credentials_core::test_support::TestTempDir,
}

impl ResyncRig {
    const RETRY: Duration = Duration::from_secs(60);

    async fn new(fleet: Option<&str>) -> Self {
        let (surface, admin, store, db, root) = scoped_rig_with_db(246);
        let surface = ready_surface(surface);
        if let Some(fleet) = fleet {
            store.fleet_name_current(fleet).unwrap();
        }
        Self::start(surface, admin, db, root).await
    }

    async fn start(
        surface: Arc<ReadSurface>,
        admin: Arc<crate::admin_surface::AdminSurface>,
        db: std::path::PathBuf,
        root: credentials_core::test_support::TestTempDir,
    ) -> Self {
        Self::start_with_device_reads(surface, admin, db, root, true).await
    }

    async fn start_with_device_reads(
        surface: Arc<ReadSurface>,
        admin: Arc<crate::admin_surface::AdminSurface>,
        db: std::path::PathBuf,
        root: credentials_core::test_support::TestTempDir,
        device_reads: bool,
    ) -> Self {
        surface.refresh_health();
        let (observed, calls) = mpsc::unbounded_channel();
        let stub: lifecycle::Stub =
            Arc::new(move |call| match call.request["method"].as_str().unwrap() {
                keybook::DEVICES if device_reads => Box::pin(ready(Ok(json!({"devices":[]})))),
                keybook::DEVICES => Box::pin(ready(Err(callosum_unavailable()))),
                keybook::PEERS => Box::pin(ready(Ok(json!({"peers":[]})))),
                REPORT => Box::pin(ready(Ok(json!({"queued":true})))),
                lifecycle::REVOKE_SIGN => {
                    let (reply, result) = tokio::sync::oneshot::channel();
                    observed.send((call.request, reply)).unwrap();
                    Box::pin(
                        async move { result.await.unwrap_or_else(|_| Err(callosum_unavailable())) },
                    )
                }
                lifecycle::RESYNC => {
                    let (reply, result) = tokio::sync::oneshot::channel();
                    observed.send((call.request, reply)).unwrap();
                    Box::pin(
                        async move { result.await.unwrap_or_else(|_| Err(callosum_unavailable())) },
                    )
                }
                method => panic!("unexpected carrier method: {method}"),
            });
        assert!(surface.fleet_carrier.stub.set(stub).is_ok());
        let watch = surface.fleet_carrier.test_watch();
        let run = Carrier::start(&surface, None, Self::RETRY).await.unwrap();
        let carrier = crate::AbortOnDrop(tokio::spawn(run));
        assert!(surface.fleet_carrier.first_attempt_ended().await);
        Self {
            surface,
            admin,
            db,
            watch,
            calls,
            _carrier: carrier,
            _root: root,
        }
    }

    fn raw(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.db).unwrap()
    }

    fn allowed(&self) -> bool {
        let mut conn = self.raw();
        let tx = conn.transaction().unwrap();
        self.surface
            .store()
            .shared_fleet_allowed_in(&tx, FLEET)
            .unwrap()
    }

    async fn event(&self, event: crate::federation::outbound::SubscriptionEvent) {
        self.watch.send(event).await.unwrap();
    }

    async fn end_watch(&self, event: crate::federation::outbound::SubscriptionEvent) {
        self.event(event).await;
        self.surface.fleet_carrier.watch_ended.notified().await;
    }

    async fn resync_reply(
        &self,
        reply: ResyncReply,
        value: Result<Value, crate::federation::OutboundError>,
    ) {
        reply.send(value).unwrap();
        self.surface
            .fleet_carrier
            .resync_reply_processed
            .notified()
            .await;
    }

    async fn check_update_notice(&self, expected: bool) {
        use crate::admin_surface::{AdminAdmission, AdminDispatch};
        use credentials_core::admin_ops::{AdminOpBody, ADMIN_OP_SCHEMA_V1};

        let advice = "Permissions shared between your computers are paused, because Connected \
            Devices on this computer is too old. Update it with `ck upgrade`.";
        let health =
            serde_json::to_value(crate::health_check::probe_report(&self.surface)).unwrap();
        let detail = health["detail"].as_str().unwrap_or_default();
        assert_eq!(detail.matches(advice).count(), usize::from(expected));
        let causes = health["causes"].as_array().into_iter().flatten();
        assert_eq!(
            causes
                .filter(|cause| cause["code"] == "connected_devices_update_needed")
                .count(),
            usize::from(expected)
        );
        if expected {
            assert_eq!(health["status"], "degraded");
        }

        let result = self
            .admin
            .dispatch(
                AdminOpBody::Status {
                    v: ADMIN_OP_SCHEMA_V1,
                },
                "test",
                AdminAdmission::Exempt(None),
            )
            .await;
        let AdminDispatch::Local(Ok(result)) = result else {
            panic!("admin.status did not succeed");
        };
        assert_eq!(
            result.get("connected_devices").and_then(Value::as_str),
            expected.then_some("update_needed")
        );
    }

    async fn send_book(&self, book: Value) {
        self.event(crate::federation::outbound::SubscriptionEvent::Data(book))
            .await;
    }

    async fn book(&self, book: Value) {
        self.send_book(book).await;
        tokio::time::timeout(
            Self::RETRY * 2,
            self.surface.fleet_carrier.book_processed.notified(),
        )
        .await
        .expect("watch did not process book");
    }

    async fn retrying_book(&self) {
        tokio::time::timeout(
            Self::RETRY,
            self.surface.fleet_carrier.book_retrying.notified(),
        )
        .await
        .expect("watch did not retry its failed book");
    }

    async fn call(&mut self, hold: Option<&str>) -> (String, ResyncReply) {
        let (wire, reply) = tokio::time::timeout(Self::RETRY * 2, self.calls.recv())
            .await
            .expect("carrier did not send fleet_resync")
            .unwrap();
        let id = wire["params"]["request"].as_str().unwrap().to_owned();
        assert!(is_lower_hex_16_bytes(&id));
        let params = match hold {
            Some(hold) => json!({"request": id, "hold": hold}),
            None => json!({"request": id}),
        };
        assert_eq!(
            wire,
            json!({"method": "callosum.fleet_resync", "params": params})
        );
        (id, reply)
    }

    async fn quiet(&mut self) {
        tokio::task::yield_now().await;
        assert!(self.calls.try_recv().is_err(), "unexpected fleet_resync");
    }

    async fn cut(&self, request: Option<&str>, through: u64) {
        let mut cut = json!({"fleet_id": FLEET, "through": through});
        if let Some(id) = request {
            cut["request"] = json!(id);
        }
        assert_eq!(
            GuardOp::CaughtUp
                .run(&self.surface, None, &cut)
                .await
                .unwrap(),
            Some(json!({}))
        );
    }
}

pub(super) fn resync_book(fleet: Option<Value>, token: &str, hold: Option<&str>) -> Value {
    let mut book = json!({"box_id": MACHINE, "membership": token, "hold": hold,
        "devices": [], "computers": []});
    if let Some(fleet) = fleet {
        book["fleet_id"] = fleet;
    }
    book
}

fn account_move_books() -> Vec<(String, Value)> {
    let vectors: Value = serde_json::from_slice(include_bytes!(
        "../../../credentials-module/tests/fixtures/callosum/key-book-removed-v3/cases.json"
    ))
    .unwrap();
    vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            let mut book = case["reply"].clone();
            if book["fleet_id"].is_string() {
                // The recording uses a label that cannot name a real fleet in this vault.
                // Substitute a valid id in memory so catch-up can target the same fleet.
                assert_eq!(book["fleet_id"], "fixture-fleet");
                book["fleet_id"] = json!(FLEET);
            }
            (case["name"].as_str().unwrap().into(), book)
        })
        .collect()
}

fn account_move_book(name: &str) -> Value {
    account_move_books()
        .into_iter()
        .find(|(case, _)| case == name)
        .unwrap()
        .1
}

async fn account_move_rig() -> ResyncRig {
    let (surface, admin, store, db, root) = scoped_rig_with_db(246);
    store.fleet_name_current(FLEET).unwrap();
    // Only the paired-device watch supplies roster observations in these replays.
    ResyncRig::start_with_device_reads(ready_surface(surface), admin, db, root, false).await
}

async fn account_move_catch_up(rig: &mut ResyncRig, through: u64) -> String {
    assert!(!rig.allowed());
    let (request, reply) = rig.call(None).await;
    rig.resync_reply(reply, Ok(json!({}))).await;
    assert!(!rig.allowed(), "an RPC reply is not a catch-up notice");
    rig.cut(Some(&request), through).await;
    assert!(rig.allowed(), "one matching catch-up reopens shared use");
    rig.quiet().await;
    request
}

async fn account_move_roster(
    rig: &ResyncRig,
) -> (crate::federation::sharing::tests::RosterReplay, [Value; 3]) {
    use crate::federation::sharing::tests::{account_move_case, RosterReplay};

    let initial = named(&fixture("paired"), "empty")["reply"].clone();
    let notices = account_move_case("confirmed_account_move_watch")["notices"]
        .as_array()
        .unwrap()
        .clone()
        .try_into()
        .unwrap();
    let roster =
        RosterReplay::start(rig._root.path(), Arc::clone(rig.surface.store()), initial).await;
    assert_eq!(
        rig.surface.store().fleet_list_for_callosum().unwrap().1,
        None
    );
    (roster, notices)
}

#[tokio::test(start_paused = true)]
async fn account_move_watch_replays_removal_and_return_with_both_streams() {
    use crate::federation::sharing::tests::{ACCOUNT_AFTER, ACCOUNT_BEFORE};

    let mut rig = account_move_rig().await;
    let (mut roster, [before, removed, returned]) = account_move_roster(&rig).await;
    let store = Arc::clone(rig.surface.store());
    let assert_account = |expected| {
        let (listed, account) = store.fleet_list_for_callosum().unwrap();
        assert_eq!(listed.current.as_deref(), Some(FLEET));
        assert_eq!(account.as_deref(), Some(expected));
    };

    roster.notice(before).await;
    assert_account(ACCOUNT_BEFORE);
    assert!(!store.removed_from_account().unwrap());
    rig.book(account_move_book("back_in_the_account")).await;
    let old = account_move_catch_up(&mut rig, 1).await;

    roster.notice(removed).await;
    assert!(store.removed_from_account().unwrap());
    assert_account(ACCOUNT_BEFORE);
    let members = [store.federation_self_member().unwrap().unwrap()];
    assert!(matches!(
        store.fleet_epoch_mint(&members, &[]),
        Err(credentials_core::fleet::FleetError::EpochUnavailable)
    ));
    assert!(!rig.allowed());
    rig.book(account_move_book("account_move_before_yes")).await;
    assert!(!rig.allowed());
    rig.quiet().await;

    rig.book(account_move_book("account_move_after_yes")).await;
    roster.notice(returned).await;
    assert!(!store.removed_from_account().unwrap());
    assert_account(ACCOUNT_AFTER);
    assert!(!rig.allowed());
    assert_ne!(account_move_catch_up(&mut rig, 2).await, old);
}

#[tokio::test(start_paused = true)]
async fn account_move_watch_return_cannot_reuse_old_catch_up_if_the_key_book_watch_was_down() {
    use crate::federation::outbound::SubscriptionEvent;
    use crate::federation::sharing::tests::{ACCOUNT_AFTER, ACCOUNT_BEFORE};

    let mut rig = account_move_rig().await;
    let (mut roster, [before, removed, returned]) = account_move_roster(&rig).await;
    let store = Arc::clone(rig.surface.store());
    roster.notice(before).await;
    assert_eq!(
        store.fleet_list_for_callosum().unwrap().1.as_deref(),
        Some(ACCOUNT_BEFORE)
    );
    let old_book = account_move_book("back_in_the_account");
    rig.book(old_book.clone()).await;
    let old = account_move_catch_up(&mut rig, 1).await;

    rig.end_watch(SubscriptionEvent::End).await;
    assert!(rig.allowed(), "watch loss alone does not end a catch-up");
    roster.notice(removed).await;
    assert!(store.removed_from_account().unwrap());
    roster.notice(returned).await;
    assert!(!store.removed_from_account().unwrap());
    assert_eq!(
        store.fleet_list_for_callosum().unwrap().1.as_deref(),
        Some(ACCOUNT_AFTER)
    );
    assert!(
        !rig.allowed(),
        "the catch-up from before removal must not authorize use after return"
    );
    assert_eq!(store.fleet_guard_catch_up_request().unwrap(), None);

    // A readable book can return unchanged; it still needs a fresh matching receipt.
    rig.book(old_book).await;
    rig.cut(Some(&old), 2).await;
    assert!(!rig.allowed());
    assert_ne!(account_move_catch_up(&mut rig, 3).await, old);
}

#[tokio::test(start_paused = true)]
async fn account_move_watch_return_requests_catch_up_from_an_unchanged_live_book() {
    let mut rig = account_move_rig().await;
    let (mut roster, [before, removed, returned]) = account_move_roster(&rig).await;
    let store = Arc::clone(rig.surface.store());
    roster.notice(before).await;
    rig.book(account_move_book("back_in_the_account")).await;
    let old = account_move_catch_up(&mut rig, 1).await;

    roster.notice(removed).await;
    assert!(store.removed_from_account().unwrap());
    assert!(!rig.allowed());
    assert_eq!(store.fleet_guard_catch_up_request().unwrap(), None);
    rig.quiet().await;

    // Older Connected Devices can report the return only on the roster watch.
    // Do not feed another book: the roster write must wake the catch-up process.
    roster.notice(returned).await;
    assert!(!store.removed_from_account().unwrap());
    assert_ne!(account_move_catch_up(&mut rig, 2).await, old);
}

#[tokio::test(start_paused = true)]
async fn account_move_key_books_pause_shared_use_without_ending_saved_permissions() {
    use credentials_core::store::{
        GrantOperation, PolicyTokenError, PolicyTokenRequest, SelectorKind,
    };

    let mut rig = account_move_rig().await;
    let store = Arc::clone(rig.surface.store());
    install_bot(&store, &rig.db);
    store.set_authorization_mode_for_test("grants").unwrap();
    let local_id = "apikey:computer-only";
    store
        .create(
            local_id,
            &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"local".to_vec(), None),
        )
        .unwrap();
    for (principal, id, operation) in [
        ("prefrontal-core", local_id, GrantOperation::Read),
        ("aft", BOT_CREDENTIAL, GrantOperation::PolicyToken),
    ] {
        store
            .create_read_grant_audited(
                "reserved",
                principal,
                SelectorKind::Exact,
                id,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
    rig.admin.record_bind(
        41,
        Principal::Reserved {
            module_id: "prefrontal-core".into(),
        },
    );

    // Install a permission with the rig's own signer before replaying another producer's books.
    // The later books need not carry the signer of a record that was already accepted.
    let phone = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let devices = json!({"devices":[phone_row(&rig.db, 1, &phone)]});
    rig.book(fixture_watch_book(
        &rig.surface,
        &devices,
        &json!({"peers":[]}),
    ))
    .await;
    let mut prior = account_move_catch_up(&mut rig, 1).await;
    let issued = now_ms();
    let input = fixtures::grant_input("09".repeat(16), MACHINE);
    let action = &input.rows[0].actions[0];
    let request = PolicyTokenRequest {
        identity: BOT_CREDENTIAL.into(),
        service: "github".into(),
        kind: action.id.clone(),
        resource: "example-org/demo".into(),
        policy_version: None,
        action: Some(json!(action.id)),
        action_digest: Some(json!(action.definition_digest)),
    };
    let (key, bytes) = fixtures::device_grant(input, FLEET, issued, issued + 60_000, &phone);
    deliver(&rig.surface, &params(&bytes)).await;
    let expect_shared = |expected| {
        let decision = store.prepare_policy_token("aft", Some(&request), || now_ms() as i64);
        assert_eq!(decision.err().map(|failure| failure.error), expected);
    };
    let saved = || {
        store
            .with_fleet_record_transaction(|tx| {
                Ok((tx.accepted_grants(FLEET)?, tx.removals(FLEET)?))
            })
            .unwrap()
    };
    let before = saved();
    assert_eq!(before.0.len(), 1);
    assert!(before.1.is_empty());
    let held = store.fleet_held_record(&key).unwrap().unwrap();
    assert_eq!(held.answer.state, ResultState::Applied);
    expect_shared(None);

    let books = account_move_books();
    assert_eq!(books.len(), 5);
    for ((name, book), (expected_name, through)) in books.into_iter().zip([
        ("before_the_removal", Some(2)),
        ("removed", None),
        ("back_in_the_account", Some(3)),
        ("account_move_before_yes", None),
        ("account_move_after_yes", Some(4)),
    ]) {
        assert_eq!(name, expected_name);
        rig.book(book).await;
        expect_shared(Some(PolicyTokenError::GrantPaused));
        if let Some(through) = through {
            let request = account_move_catch_up(&mut rig, through).await;
            assert_ne!(request, prior);
            prior = request;
            expect_shared(None);
        } else {
            assert_eq!(store.fleet_guard_catch_up_request().unwrap(), None);
            rig.quiet().await;
        }
        let (frame, body) = routed_reply(
            &rig.surface,
            &rig.admin,
            41,
            "credential.get_scoped",
            json!({"credential_id":local_id}),
        )
        .await;
        assert_eq!(frame, FrameType::Response);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["result"]["payload"],
            json!(b"local"),
            "{name}"
        );
        assert_eq!(saved(), before, "{name} must not delete or revoke rows");
        assert_eq!(
            store.fleet_held_record(&key).unwrap().unwrap().answer,
            held.answer,
            "{name}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_replays_the_six_frozen_hold_books() {
    // The fleet-guard 0.3.12 fixture includes read RPCs from other guards. Feed their
    // book bodies into the watch in the same order as the fixture.
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../credentials-module/tests/fixtures/callosum_recovery_hold_book_v1.json"
    ))
    .unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let mut rig = ResyncRig::new(None).await;
    for (index, case) in cases.iter().enumerate() {
        rig.book(case["reply"].clone()).await;
        if index == 1 {
            let (_, reply) = rig.call(case["reply"]["hold"].as_str()).await;
            reply.send(Ok(json!({}))).unwrap();
        }
        rig.quiet().await;
    }
    assert!(rig
        .surface
        .store()
        .fleet_guard_hold_ack()
        .unwrap()
        .is_none());
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_waits_for_a_named_hold_and_tracks_fleet_changes() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let current = Some(json!(FLEET));
    rig.book(resync_book(None, "M", Some("hold"))).await;
    assert!(!rig.allowed());
    assert!(rig
        .surface
        .store()
        .fleet_guard_hold_ack()
        .unwrap()
        .is_none());
    rig.quiet().await;

    let held = resync_book(current.clone(), "N", Some("hold"));
    rig.book(held.clone()).await;
    let (ack, reply) = rig.call(Some("hold")).await;
    rig.cut(None, 1).await;
    assert!(!rig.allowed());
    rig.resync_reply(reply, Err(callosum_unavailable())).await;
    let mut key_update = held.clone();
    key_update["computers"] = json!([{"box_id": PEER}]);
    rig.book(key_update).await;
    let (retried, reply) = rig.call(Some("hold")).await;
    assert_eq!(retried, ack);
    rig.resync_reply(reply, Err(revoke_refusal("fed_not_ready")))
        .await;
    let (retried, reply) = rig.call(Some("hold")).await;
    assert_eq!(retried, ack);
    rig.resync_reply(reply, Err(revoke_refusal("fed_bad_request")))
        .await;
    rig.check_update_notice(true).await;
    let (retried, reply) = rig.call(Some("hold")).await;
    assert_eq!(retried, ack);
    rig.resync_reply(reply, Ok(json!({}))).await;
    rig.check_update_notice(false).await;
    tokio::time::advance(ResyncRig::RETRY).await;
    rig.quiet().await;
    rig.event(crate::federation::outbound::SubscriptionEvent::End)
        .await;
    rig.book(held).await;
    let (reopened, reply) = rig.call(Some("hold")).await;
    assert_ne!(reopened, ack);
    reply.send(Ok(json!({}))).unwrap();

    // Neither a null nor a foreign book authorizes a catch-up for this vault.
    rig.book(resync_book(Some(Value::Null), "N", None)).await;
    rig.quiet().await;
    rig.book(resync_book(
        Some(json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")),
        "N",
        None,
    ))
    .await;
    rig.quiet().await;
    rig.book(resync_book(current, "N", None)).await;
    let (question, _reply) = rig.call(None).await;
    assert_ne!(question, ack);
    assert!(!rig.allowed());
    rig.cut(Some(&question), 3).await;
    assert!(rig.allowed());
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_retires_questions_without_chasing_late_answers() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let book = resync_book(Some(json!(FLEET)), "M", None);
    rig.book(book.clone()).await;
    let (first, _reply) = rig.call(None).await;
    rig.cut(None, 1).await;
    let (second, _reply) = rig.call(None).await;
    assert_ne!(second, first);
    rig.cut(Some(&first), 2).await;
    rig.quiet().await;
    assert!(!rig.allowed());

    rig.event(crate::federation::outbound::SubscriptionEvent::End)
        .await;
    rig.book(book.clone()).await;
    let (third, _reply) = rig.call(None).await;
    assert_ne!(third, second);
    rig.cut(Some(&second), 3).await;
    rig.quiet().await;
    assert!(!rig.allowed());
    rig.book(resync_book(
        Some(json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")),
        "N",
        None,
    ))
    .await;
    rig.quiet().await;
    rig.book(book).await;
    let (fourth, _reply) = rig.call(None).await;
    assert_ne!(fourth, third);
    rig.cut(Some(&third), 4).await;
    rig.quiet().await;
    assert!(!rig.allowed());
    rig.cut(Some(&fourth), 5).await;
    assert!(rig.allowed());
    assert_eq!(
        rig.surface.store().fleet_last_caught_up(FLEET).unwrap(),
        Some(5)
    );
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_does_not_fall_back_when_the_named_request_is_refused() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let book = resync_book(Some(json!(FLEET)), "M", None);
    rig.book(book.clone()).await;
    let (first, reply) = rig.call(None).await;
    rig.resync_reply(reply, Err(revoke_refusal("fed_not_ready")))
        .await;
    rig.check_update_notice(false).await;
    let (retry, reply) = rig.call(None).await;
    assert_eq!(retry, first);
    rig.resync_reply(reply, Err(revoke_refusal("fed_bad_request")))
        .await;
    rig.check_update_notice(true).await;
    rig.cut(Some(&first), 1).await;
    rig.cut(None, 2).await;
    rig.quiet().await;
    assert!(!rig.allowed());
    assert_eq!(
        rig.surface.store().fleet_last_caught_up(FLEET).unwrap(),
        None
    );

    let (replacement, reply) = rig.call(None).await;
    assert_ne!(replacement, first);
    rig.resync_reply(reply, Err(revoke_refusal("fed_bad_request")))
        .await;
    // Neither a new book by itself nor ordinary loss proves support for request.
    rig.end_watch(crate::federation::outbound::SubscriptionEvent::End)
        .await;
    rig.book(book).await;
    let (second, reply) = rig.call(None).await;
    assert_ne!(second, replacement);
    rig.check_update_notice(true).await;
    rig.resync_reply(reply, Ok(json!({}))).await;
    rig.check_update_notice(false).await;
    assert!(!rig.allowed());
    rig.cut(Some(&second), 3).await;
    assert!(rig.allowed());
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_watch_refusal_pauses_shared_use_but_loss_and_tokenless_books_are_not_update_notices(
) {
    use crate::federation::outbound::SubscriptionEvent;
    let refused = |code: &str| SubscriptionEvent::Error {
        code: code.into(),
        message: String::new(),
        detail: None,
    };
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let account = "fixture-account-before-downgrade";
    rig.surface
        .store()
        .record_confirmed_account(account)
        .unwrap();
    rig.end_watch(refused("unknown_method")).await;
    assert!(!rig.allowed());
    rig.check_update_notice(true).await;
    let health = serde_json::to_value(crate::health_check::probe_report(&rig.surface)).unwrap();
    assert!(!health.to_string().contains(account));
    assert_eq!(
        rig.surface
            .store()
            .fleet_list_for_callosum()
            .unwrap()
            .1
            .as_deref(),
        Some(account)
    );
    rig.quiet().await;

    let book = json!({"box_id": MACHINE, "fleet_id": FLEET, "devices": [], "computers": []});
    rig.book(book.clone()).await;
    let (request, reply) = rig.call(None).await;
    rig.resync_reply(reply, Ok(json!({}))).await;
    rig.check_update_notice(false).await;
    assert!(!rig.allowed(), "first tokenless book requires a catch-up");
    rig.cut(Some(&request), 1).await;
    assert!(rig.allowed());

    rig.end_watch(SubscriptionEvent::End).await;
    assert!(rig.allowed(), "ordinary loss preserves the startup gate");
    rig.end_watch(refused("fed_not_ready")).await;
    assert!(
        !rig.allowed(),
        "an explicit refusal closes the gate even after catch-up"
    );
    rig.check_update_notice(false).await;
    rig.book(book.clone()).await;
    assert!(rig.allowed());

    rig.end_watch(refused("fed_bad_request")).await;
    assert!(!rig.allowed());
    rig.check_update_notice(true).await;
    rig.cut(None, 2).await;
    assert_eq!(rig.surface.store().fleet_current_id().unwrap(), FLEET);
    assert!(
        rig.surface
            .fleet_carrier
            .recheck(
                &rig.surface,
                None,
                credentials_core::fleet_record_guard::Recheck::Retry
            )
            .await
    );
    rig.book(json!({"box_id": MACHINE, "devices": [], "computers": []}))
        .await;
    assert!(
        !rig.allowed(),
        "a book without fleet_id cannot reopen the startup gate"
    );
    rig.quiet().await;

    use credentials_core::store::{GrantOperation, SelectorKind};
    let store = rig.surface.store();
    let id = "apikey:computer-only";
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "test", b"local".to_vec(), None);
    store.create(id, &record).unwrap();
    store
        .create_read_grant_audited(
            "reserved",
            "prefrontal-core",
            SelectorKind::Exact,
            id,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    rig.admin.record_bind(
        41,
        Principal::Reserved {
            module_id: "prefrontal-core".into(),
        },
    );
    let get = || {
        routed_reply(
            &rig.surface,
            &rig.admin,
            41,
            "credential.get_scoped",
            json!({"credential_id": id}),
        )
    };
    let (frame, body) = get().await;
    assert_eq!(frame, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["result"]["payload"],
        json!(b"local")
    );
    store
        .revoke_read_grant_audited(
            "reserved",
            "prefrontal-core",
            SelectorKind::Exact,
            id,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantRevoke),
        )
        .unwrap();
    let (_, body) = get().await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["result"]["error"]["code"],
        "not_found"
    );

    rig.book(book).await;
    assert!(rig.allowed());
    rig.check_update_notice(false).await;
    rig.quiet().await;
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_retries_the_same_question_after_delivery_goes_quiet() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    rig.book(resync_book(Some(json!(FLEET)), "M", None)).await;
    let (first, reply) = rig.call(None).await;
    reply.send(Ok(json!({}))).unwrap();
    let since_ask = Duration::from_secs(40);
    tokio::time::advance(since_ask).await;
    let (_, removal) = revoke(1, "claustrum");
    deliver(&rig.surface, &removal).await;
    tokio::time::advance(since_ask).await;
    rig.quiet().await;
    let (retry, _reply) = rig.call(None).await;
    assert_eq!(retry, first);
    rig.cut(Some(&first), 7).await;
    assert!(rig.allowed());
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_counts_the_deferred_answer_after_the_removal_recheck() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let book = resync_book(Some(json!(FLEET)), "N", None);
    let store = rig.surface.store().clone();
    store
        .record_confirmed_account("fixture-account-beta")
        .unwrap();
    rig.book(book.clone()).await;
    let (prior_request, reply) = rig.call(None).await;
    reply.send(Ok(json!({}))).unwrap();
    rig.cut(Some(&prior_request), 5).await;
    assert!(rig.allowed());

    store.record_removal_from_account(true).unwrap();
    rig.book(resync_book(Some(Value::Null), "N", None)).await;
    assert!(!rig.allowed());
    rig.quiet().await;
    store
        .record_confirmed_account("fixture-account-alpha")
        .unwrap();
    store.record_removal_from_account(false).unwrap();
    rig.book(book.clone()).await;
    let (request, reply) = rig.call(None).await;
    assert_ne!(
        request, prior_request,
        "the returning book must catch up again"
    );
    rig.cut(Some(&prior_request), 7).await;
    assert!(!rig.allowed());
    reply.send(Ok(json!({}))).unwrap();
    rig.book(json!({"box_id": MACHINE})).await;
    let signer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let (key, bytes) = fixtures::signed_peer_revoke(
        format!("{:032x}", 1),
        FLEET,
        PEER,
        format!("{:032x}", 2),
        now_ms(),
        &signer,
    );
    deliver(&rig.surface, &params(&bytes)).await;
    rig.cut(Some(&request), 8).await;
    let store = rig.surface.store();
    assert!(!rig.allowed());
    assert_eq!(
        store.fleet_held_record(&key).unwrap().unwrap().answer.state,
        ResultState::Waiting
    );
    let mut key_update = fixture_watch_book(
        &rig.surface,
        &json!({"devices":[]}),
        &peer_snapshot(&signer),
    );
    key_update["membership"] = book["membership"].clone();
    rig.book(key_update).await;
    assert_eq!(
        store.fleet_held_record(&key).unwrap().unwrap().answer.state,
        ResultState::Applied
    );
    assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), Some(8));
    assert!(rig.allowed());
    rig.quiet().await;
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_fences_a_failed_hold_write_and_orders_the_queued_release() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let current = Some(json!(FLEET));
    rig.book(resync_book(current.clone(), "M", None)).await;
    let (old, _reply) = rig.call(None).await;
    rig.cut(Some(&old), 1).await;
    assert!(rig.allowed());

    let conn = rig.raw();
    conn.execute_batch(
        "CREATE TRIGGER fail_hold_write BEFORE UPDATE OF hold ON fleet_guard_state
         BEGIN SELECT RAISE(FAIL, 'test hold write failure'); END;",
    )
    .unwrap();
    rig.send_book(resync_book(current.clone(), "N", Some("unwritten")))
        .await;
    rig.retrying_book().await;
    rig.send_book(resync_book(current, "P", None)).await;
    assert!(!rig.allowed());
    rig.cut(Some(&old), 2).await;
    rig.quiet().await;
    let has_hold: bool = conn
        .query_row("SELECT hold IS NOT NULL FROM fleet_guard_state", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(!has_hold, "an uncommitted hold is fenced in memory");
    conn.execute_batch("DROP TRIGGER fail_hold_write").unwrap();
    let (release, _reply) = rig.call(None).await;
    assert_ne!(release, old);
    assert!(!rig.allowed());
    rig.cut(Some(&release), 3).await;
    assert!(rig.allowed());
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_fences_a_failed_membership_write_before_a_delayed_answer() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let current = Some(json!(FLEET));
    rig.book(resync_book(current.clone(), "M", None)).await;
    let (old, _reply) = rig.call(None).await;
    let conn = rig.raw();
    conn.execute_batch(
        "CREATE TRIGGER fail_mark_number BEFORE UPDATE OF mark_number ON fleet_guard_state
         BEGIN SELECT RAISE(FAIL, 'test membership write failure'); END;",
    )
    .unwrap();
    rig.send_book(resync_book(current, "N", None)).await;
    rig.retrying_book().await;
    rig.cut(Some(&old), 1).await;
    assert!(!rig.allowed());
    assert_eq!(
        rig.surface.store().fleet_last_caught_up(FLEET).unwrap(),
        None
    );
    rig.quiet().await;
    conn.execute_batch("DROP TRIGGER fail_mark_number").unwrap();
    let (new, _reply) = rig.call(None).await;
    assert_ne!(new, old);
    rig.cut(Some(&old), 2).await;
    assert!(!rig.allowed());
    rig.cut(Some(&new), 3).await;
    assert!(rig.allowed());
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_resync_does_not_ack_a_hold_until_its_mark_is_visible() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let current = Some(json!(FLEET));
    rig.book(resync_book(current.clone(), "M", None)).await;
    let (old, _reply) = rig.call(None).await;
    rig.cut(Some(&old), 1).await;
    assert!(rig.allowed());

    let file = rig.db.with_file_name("fleet-guard.mark");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    rig.send_book(resync_book(current, "N", Some("unpublished")))
        .await;
    rig.retrying_book().await;
    rig.quiet().await;
    assert!(!rig.allowed());
    let (hold, number): (String, Vec<u8>) = rig
        .raw()
        .query_row("SELECT hold, mark_number FROM fleet_guard_state", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(hold, "unpublished");
    // Publishing the mark must be retried, not turning the writer's successful commit
    // into an acknowledgment. A local write can still complete while publication fails.
    let local = VaultRecord::new_static(CredentialKind::ApiKey, "local", b"fixture".to_vec(), None);
    rig.surface.store().create("apikey:local", &local).unwrap();
    std::fs::remove_dir(&file).unwrap();
    let (_, reply) = rig.call(Some("unpublished")).await;
    let mark = std::fs::read(&file).unwrap();
    assert_eq!(&mark[..number.len()], &number);
    assert!(!file.with_file_name(".fleet-guard.mark.pending").exists());
    assert!(!rig.allowed());
    reply.send(Ok(json!({}))).unwrap();
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_startup_refuses_to_run_when_it_cannot_read_held_records() {
    let (surface, _, store, db, _root) = scoped_rig_with_db(243);
    let surface = ready_surface(surface);
    store.start_fleet_guard().unwrap();
    rusqlite::Connection::open(db)
        .unwrap()
        .execute("DROP TABLE fleet_held_records", [])
        .unwrap();

    let result = Carrier::start(&surface, None, Duration::from_secs(60)).await;
    let Err(error) = result else {
        panic!("the daemon must refuse startup rather than run without checking held records");
    };
    assert!(matches!(
        error,
        credentials_core::StoreOpError::Store(message) if message.contains("fleet_held_records")
    ));
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_startup_wait_accepts_before_five_seconds_and_refuses_at_the_bound() {
    for finish_early in [true, false] {
        let (surface, _, _, _, _root) = scoped_rig_with_db(243);
        let surface = ready_surface(surface);
        let run = Carrier::start(&surface, None, Duration::from_secs(60))
            .await
            .unwrap();
        let mut wait = std::pin::pin!(surface.fleet_carrier.first_attempt_ended());
        poll_pending(wait.as_mut()).await;
        tokio::time::advance(Duration::from_millis(4_999)).await;
        poll_pending(wait.as_mut()).await;
        if finish_early {
            drop(run);
            assert!(wait.await);
        } else {
            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(!wait.await);
            drop(run);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_open_watch_without_a_book_does_not_hold_serial() {
    use crate::federation::outbound::SubscriptionEvent;
    let (surface, _, store, _, _root) = scoped_rig_with_db(241);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    let watch = surface.fleet_carrier.test_watch();
    let mut keybook = HeldKeybook::attach(&surface);
    let retry = Duration::from_secs(60);
    let run = Carrier::start(&surface, None, retry).await.unwrap();
    assert!(
        keybook.reads.try_recv().is_err(),
        "the main loop is not running yet, so nothing may ask for the KeyBook"
    );
    let _task = crate::AbortOnDrop(tokio::spawn(run));
    keybook.read().await.send(None).unwrap();
    assert!(surface.fleet_carrier.first_attempt_ended().await);
    let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let (key, bytes) = fixtures::signed_peer_revoke(
        format!("{:032x}", 1),
        FLEET,
        PEER,
        format!("{:032x}", 2),
        now_ms(),
        &pair,
    );
    tokio::time::timeout(Duration::from_secs(1), deliver(&surface, &params(&bytes)))
        .await
        .unwrap();
    assert_eq!(
        store
            .fleet_held_record(&key)
            .unwrap()
            .unwrap()
            .answer
            .reason
            .as_deref(),
        Some("keybook_unavailable")
    );
    let book = fixture_watch_book(&surface, &json!({"devices":[]}), &peer_snapshot(&pair));
    watch.send(SubscriptionEvent::Data(book)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(report) = keybook.reports.recv().await {
            if report["state"] == "applied" {
                return;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        store.fleet_held_record(&key).unwrap().unwrap().answer.state,
        ResultState::Applied
    );
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_start_resolves_restored_keys_only_from_a_successful_read() {
    let (surface, _, store, db, _root) = scoped_rig_with_db(242);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    install_bot(&store, &db);
    let kept = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let gone = SigningKey::from_bytes((&[6; 32]).into()).unwrap();
    let (kept_row, gone_row) = (phone_row(&db, 1, &kept), phone_row(&db, 2, &gone));
    let fingerprints = [&kept_row, &gone_row]
        .map(|row| row["approval_key_fingerprint"].as_str().unwrap().to_owned());
    let guard = surface.fleet_record_guard().unwrap();
    let both = json!({"devices":[kept_row.clone(), gone_row]});
    assert!(keybook::reconcile(guard, &store, &both, &json!({"peers":[]}), 10).is_some());
    let conn = rusqlite::Connection::open(&db).unwrap();
    // A recovery restore leaves the counted keys in exactly this state.
    assert_eq!(
        conn.execute(
            "UPDATE fleet_counted_device_keys SET state = 'unreconciled', restored_at_ms = 70",
            [],
        )
        .unwrap(),
        2
    );
    let states = || {
        fingerprints.each_ref().map(|fingerprint| {
            conn.query_row(
                "SELECT state FROM fleet_counted_device_keys WHERE fingerprint = ?1",
                [fingerprint],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
        })
    };
    let restored = ["unreconciled", "unreconciled"].map(str::to_owned);

    let mut keybook = HeldKeybook::attach(&surface);
    let watch = surface.fleet_carrier.test_watch();
    let run = Carrier::start(&surface, None, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(states(), restored);
    let _task = crate::AbortOnDrop(tokio::spawn(run));
    let first = keybook.read().await;
    let now = now_ms();
    let (grant, bytes) = fixtures::device_grant(
        fixtures::grant_input(format!("{:032x}", 1), MACHINE),
        FLEET,
        now,
        now + 60_000,
        &kept,
    );
    let delivery_params = params(&bytes);
    let mut delivery = std::pin::pin!(deliver(&surface, &delivery_params));
    poll_pending(delivery.as_mut()).await;
    assert!(
        keybook.reads.try_recv().is_err(),
        "a delivery waits for the first attempt instead of overtaking it"
    );
    first.send(None).unwrap();
    delivery.await;
    let answer = || store.fleet_held_record(&grant).unwrap().unwrap().answer;
    assert_eq!(answer().reason.as_deref(), Some("keybook_unavailable"));
    assert_eq!(states(), restored);

    // Storing the delivery wakes the carrier, which still owes a successful read.
    let devices = json!({"devices":[kept_row]});
    let reply = Some(devices.clone());
    keybook.read().await.send(reply.clone()).unwrap();
    // The changed keys wake it once more, so the result above is committed by now.
    keybook.read().await.send(reply).unwrap();
    assert_eq!(states(), ["counting", "not_counting"].map(str::to_owned));
    let history = store
        .with_fleet_record_transaction(|tx| tx.removed_keys())
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[&fingerprints[1]].removed_at_ms, 70);
    assert_eq!(answer().reason.as_deref(), Some("keybook_unavailable"));
    watch
        .send(crate::federation::outbound::SubscriptionEvent::Data(
            fixture_watch_book(&surface, &devices, &json!({"peers":[]})),
        ))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(report) = keybook.reports.recv().await {
            if report["state"] == "applied" {
                return;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(answer().state, ResultState::Applied);
}

#[tokio::test(start_paused = true)]
async fn fleet_guard_start_hands_reports_over_before_the_read_and_refreshes_them_after_it() {
    let seed = 243;
    let (surface, _, store, db, _root) = scoped_rig_with_db(seed);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    install_bot(&store, &db);
    let signer = SigningKey::from_bytes((&[7; 32]).into()).unwrap();
    let devices = json!({"devices":[phone_row(&db, 1, &signer)]});
    let mut stub = CarrierStub::attach(&surface, devices.clone(), json!({"peers":[]}), false);
    let now = now_ms();
    let (key, bytes) = fixtures::device_grant(
        fixtures::grant_input(format!("{:032x}", 1), MACHINE),
        FLEET,
        now,
        now + 60_000,
        &signer,
    );
    deliver(&surface, &params(&bytes)).await;
    stub.report(&key, 1, "applied", None).await;
    drop(surface);
    drop(store);

    let surface = open_carrier(seed, &db);
    let mut keybook = HeldKeybook::attach(&surface);
    let watch = surface.fleet_carrier.test_watch();
    let applied = |seq: u64| json!({"record_id":key.id,"record_digest":key.digest,"state":"applied","seq":seq});
    let run = Carrier::start(&surface, None, Duration::from_secs(60))
        .await
        .unwrap();
    // An adoption interrupted by the restart relies on this handoff: signing may follow it.
    assert_eq!(keybook.reports.recv().await.unwrap(), applied(1));
    assert!(keybook.reads.try_recv().is_err());
    let _task = crate::AbortOnDrop(tokio::spawn(run));
    keybook.read().await.send(None).unwrap();
    assert!(
        keybook.reports.try_recv().is_err(),
        "a failed read must not send the unchanged results again"
    );
    watch
        .send(crate::federation::outbound::SubscriptionEvent::Data(
            fixture_watch_book(&surface, &devices, &json!({"peers":[]})),
        ))
        .await
        .unwrap();
    assert_eq!(keybook.reports.recv().await.unwrap(), applied(2));
}

#[tokio::test(start_paused = true)]
async fn a_lost_key_watch_reopens_after_a_second_and_backs_off_while_it_keeps_ending() {
    use crate::federation::outbound::SubscriptionEvent;
    let (surface, _, store, _db, _root) = scoped_rig_with_db(247);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    let devices = json!({"devices":[]});
    let _stub = CarrierStub::attach(&surface, devices.clone(), json!({"peers":[]}), false);
    let watch = surface.fleet_carrier.test_watch();
    let book =
        || SubscriptionEvent::Data(fixture_watch_book(&surface, &devices, &json!({"peers":[]})));
    let until = |readable: bool| {
        let store = &store;
        async move {
            while store.fleet_guard_book_epoch().is_some() != readable {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            tokio::time::Instant::now()
        }
    };
    let run = Carrier::start(&surface, None, Duration::from_secs(60))
        .await
        .unwrap();
    let _task = crate::AbortOnDrop(tokio::spawn(run));
    watch.send(book()).await.unwrap();
    until(true).await;

    for (ends, least, most) in [(1, 0, 2), (8, 120, 200), (1, 0, 2)] {
        for _ in 0..ends {
            watch.send(SubscriptionEvent::End).await.unwrap();
        }
        let lost = until(false).await;
        watch.send(book()).await.unwrap();
        let waited = until(true).await - lost;
        assert!(
            (Duration::from_secs(least)..=Duration::from_secs(most)).contains(&waited),
            "{ends} ends: {waited:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_phone_secret_approval_waits_for_the_first_keybook_attempt_after_a_start() {
    let (surface, admin, store, _, _root) = scoped_rig_with_db(244);
    let surface = ready_surface(surface);
    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    store
        .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
        .unwrap();
    admin.record_bind_at(
        95,
        1,
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        &format!("fed-phone:{}", "ab".repeat(16)),
    );
    assert!(matches!(admin.route_caller(95), RouteCaller::Phone(_)));
    let mut keybook = HeldKeybook::attach(&surface);
    let run = Carrier::start(&surface, None, Duration::from_secs(60))
        .await
        .unwrap();

    // Without the wait, one poll carries either request to its refusal.
    let mut approve = std::pin::pin!(routed_reply(
        &surface,
        &admin,
        95,
        "secret.approve",
        json!({})
    ));
    poll_pending(approve.as_mut()).await;
    let list = routed_reply(&surface, &admin, 95, "secret.list", json!({})).await;
    assert_eq!(list.0, FrameType::Response);
    let _task = crate::AbortOnDrop(tokio::spawn(run));
    let first = keybook.read().await;
    poll_pending(approve.as_mut()).await;
    // A failed attempt releases it too: the wait must not become an outage.
    first.send(None).unwrap();
    assert_eq!(approve.await.0, FrameType::Response);
    let again = routed_reply(&surface, &admin, 95, "secret.approve", json!({})).await;
    assert_eq!(again.0, FrameType::Response);
}

fn own_devices(removed: bool) -> Value {
    let mut body = json!({"devices":[],"self":{"static_public_key_hex":"ab".repeat(32)}});
    if removed {
        body["self"]["removed_from_account"] = json!(true);
    }
    body
}

#[test]
fn a_devices_reply_says_whether_this_computer_was_removed_from_the_account() {
    let read = |body: Value| {
        let read = keybook::decode_devices(&body).map(|devices| devices.removed_from_account);
        if body.get("devices").is_some() {
            assert_eq!(crate::federation::decode_removed_from_account(&body), read);
        }
        read
    };
    assert_eq!(read(json!({"devices":[]})), Some(false));
    assert_eq!(read(own_devices(false)), Some(false));
    assert_eq!(read(own_devices(true)), Some(true));
    for other in [
        json!(false),
        json!("true"),
        json!(1),
        json!({}),
        Value::Null,
    ] {
        let mut body = own_devices(true);
        body["self"]["removed_from_account"] = other;
        assert_eq!(read(body.clone()), None, "{body}");
    }
    for own in [json!("self"), json!([]), json!(true), Value::Null] {
        assert_eq!(read(json!({"devices":[],"self":own})), None);
    }
    for refusal in [json!({"code":"busy"}), json!({"error":{"code":"busy"}})] {
        assert_eq!(read(refusal), None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_notice_of_the_removal_counts_at_once_and_a_failed_read_keeps_it() {
    let (surface, _, store, _, _root) = scoped_rig_with_db(242);
    let surface = ready_surface(surface);
    let mut keybook = HeldKeybook::attach(&surface);
    let retry = Duration::from_secs(60);
    store.start_fleet_guard().unwrap();
    let writes = surface.subscribe_writes();
    let _task = crate::AbortOnDrop(tokio::spawn(Carrier::run(
        Arc::clone(&surface),
        None,
        retry,
        writes,
        now_ms(),
    )));
    let quiet = retry * 5;
    assert!(tokio::time::timeout(quiet, keybook.reads.recv())
        .await
        .is_err());

    // What the task that holds Connected Devices' watch does with a notice.
    let noticed = tokio::time::Instant::now();
    store.record_removal_from_account(true).unwrap();
    let read = keybook.read().await;
    assert_eq!(noticed.elapsed(), Duration::ZERO, "no timer is waited for");
    assert!(store.removed_from_account().unwrap());
    read.send(None).unwrap();
    assert!(tokio::time::timeout(quiet, keybook.reads.recv())
        .await
        .is_err());
    assert!(store.removed_from_account().unwrap());

    // Any other read that gets an answer brings the state up to date too.
    store.fleet_name_current(FLEET).unwrap();
    keybook.read().await.send(Some(own_devices(false))).unwrap();
    while let Ok(Some(again)) = tokio::time::timeout(quiet, keybook.reads.recv()).await {
        again.send(Some(own_devices(false))).unwrap();
    }
    assert!(!store.removed_from_account().unwrap());
}

#[tokio::test(start_paused = true)]
async fn a_removed_computer_lists_and_removes_a_shared_permission_but_signs_nothing() {
    let rig = RevokeRig::new(&"09".repeat(16), |_, _| Ok(json!({"queued":true}))).await;
    let store = rig.surface.store();
    store.ensure_fleet_keys(1).unwrap();
    store.record_removal_from_account(true).unwrap();
    let listed = rig.permissions("permissions.list", json!({})).await;
    let row = &listed["grants"][0];
    assert_eq!(
        row["problem"],
        json!({"reason":"computer_removed",
            "text":"Doesn't count: it was given for a CortexKit account that this computer isn't in any more."})
    );
    assert_eq!(
        rig.permissions("permissions.revoke", json!({"id":row["id"]}))
            .await,
        json!({"outcome":"revoked"})
    );

    store.prepare_local_fleet_revokes(MACHINE).unwrap();
    let (state, record) = rig.intent();
    assert_eq!(state, "unsent");
    rig.admin.record_bind_at(
        84,
        1,
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "",
    );
    let sign = || async {
        let params = json!({"record_b64url":URL_SAFE_NO_PAD.encode(&record)});
        let (ty, body) = routed_reply(&rig.surface, &rig.admin, 84, RECORD_SIGN, params).await;
        assert_eq!(ty, FrameType::Response);
        serde_json::from_slice::<Value>(&body).unwrap()["result"].clone()
    };
    assert_eq!(
        sign().await,
        json!({"error":{"code":"computer_removed","class":"permanent"}})
    );

    store.record_removal_from_account(false).unwrap();
    assert!(sign().await["signature_b64url"].is_string());
    assert_eq!(
        rig.permissions("permissions.list", json!({})).await,
        json!({"grants":[]})
    );
}
