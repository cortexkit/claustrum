use super::*;
use crate::{admin_surface::AdminSurface, dispatch_request, handle_frame, Egress, RouteRequest};
use credentials_core::store::fleet_recovery_inventory::RecoveryInventoryPage;

const CHANNEL: u16 = 83;
const SELF: &str = "callosum-self";
const HOLD: &str = "recovery-one";

struct Routes {
    state: Arc<RouteEpochs>,
    egress: Egress,
    control_rx: mpsc::Receiver<Frame>,
    route_rx: mpsc::Receiver<Frame>,
}

impl Routes {
    fn new() -> Self {
        let (control, control_rx) = mpsc::channel(1);
        let (route, route_rx) = mpsc::channel(1);
        Self {
            state: Arc::default(),
            egress: Egress { control, route },
            control_rx,
            route_rx,
        }
    }

    async fn frame(&self, rig: &ResyncRig, frame: Frame) {
        assert!(
            handle_frame(frame, &self.egress, &rig.surface, &rig.admin, &self.state)
                .await
                .unwrap()
        );
    }

    async fn bind(&mut self, rig: &ResyncRig, epoch: u32, harness: &str, module: &str) {
        let bind = crate::ModuleControlRequest::RouteBind {
            route_channel: CHANNEL,
            epoch,
            target: crate::federation::management_surface("claustrum"),
            identity: subc_protocol::BindIdentity::new(harness, "fixture"),
            principal: Some(Principal::Reserved {
                module_id: module.into(),
            }),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope: None,
            call_mode: None,
        };
        self.frame(
            rig,
            Frame::build_with_version(
                subc_protocol::PROTOCOL_VERSION,
                FrameType::Request,
                crate::control_flags(),
                0,
                0,
                1,
                serde_json::to_vec(&bind).unwrap(),
            )
            .unwrap(),
        )
        .await;
        assert_eq!(
            self.control_rx.try_recv().unwrap().header.ty,
            FrameType::Response
        );
    }

    async fn call(&mut self, rig: &ResyncRig, epoch: u32, method: &str, params: Value) -> Frame {
        self.frame(rig, request(epoch, method, params)).await;
        tokio::time::timeout(Duration::from_secs(10), self.route_rx.recv())
            .await
            .expect("dispatcher did not reply")
            .unwrap()
    }

    async fn close(&self, rig: &ResyncRig, epoch: u32) {
        self.frame(
            rig,
            Frame::build_with_version(
                subc_protocol::PROTOCOL_VERSION,
                FrameType::Goodbye,
                crate::control_flags(),
                CHANNEL,
                epoch,
                0,
                Vec::new(),
            )
            .unwrap(),
        )
        .await;
    }

    async fn inventory(&mut self, rig: &ResyncRig, epoch: u32, params: Value) -> Value {
        result(&self.call(rig, epoch, RECOVERY_INVENTORY, params).await)
    }
}

fn request(epoch: u32, method: &str, params: Value) -> Frame {
    Frame::build_with_version(
        subc_protocol::PROTOCOL_VERSION,
        FrameType::Request,
        subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
        CHANNEL,
        epoch,
        2,
        serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    )
    .unwrap()
}

fn result(frame: &Frame) -> Value {
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

fn first_params() -> Value {
    json!({"fleet_id": FLEET, "hold": HOLD})
}

fn next_params(page: &Value) -> Value {
    assert!(
        page["next_cursor"].is_string(),
        "no continuation on page: {page}"
    );
    json!({"fleet_id":FLEET,"hold":HOLD,"snapshot":page["snapshot"],"cursor":page["next_cursor"]})
}

fn assert_error(reply: Value, code: &str, class: &str) {
    assert_eq!(reply, json!({"error":{"code":code,"class":class}}));
}

async fn hold(rig: &mut ResyncRig, book: Value, id: &str) -> String {
    rig.book(book).await;
    let (request, reply) = rig.call(Some(id)).await;
    rig.resync_reply(reply, Ok(json!({}))).await;
    assert!(!rig.allowed());
    request
}

#[tokio::test]
async fn recovery_inventory_requires_a_live_exact_self_bind_with_mapping_off_and_on() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    hold(
        &mut rig,
        resync_book(Some(json!(FLEET)), "M", Some(HOLD)),
        HOLD,
    )
    .await;
    for on in [false, true] {
        let store = rig.surface.store();
        store
            .set_federation_member_mapping_audited(on, AuditCtx::admin(AuditOp::FederationGateSet))
            .unwrap();
        store
            .set_secret_phone_mapping_audited(on, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        let mut routes = Routes::new();
        routes.bind(&rig, 1, SELF, "callosum").await;
        let first = routes.inventory(&rig, 1, first_params()).await;
        assert_eq!(first["containers_b64url"], json!([]));
        assert_eq!(first["to_sign"], 0);
        assert_eq!(
            result(&routes.call(&rig, 1, HELD, json!({})).await),
            json!({"containers_b64url":[]})
        );

        let mut stale = RouteRequest::decode(request(1, RECOVERY_INVENTORY, first_params()));
        stale.inventory_registration = routes.state.inventory_registration(stale.header);
        assert!(stale.inventory_registration.is_some());
        let old_caller = rig.admin.route_caller(CHANNEL);
        for (i, (harness, module)) in [
            ("other-local", "callosum"),
            (&format!("fed-computer:{}", "a".repeat(64)), "callosum"),
            (&format!("fed-phone:{}", "b".repeat(64)), "callosum"),
            (SELF, "cingulate"),
        ]
        .into_iter()
        .enumerate()
        {
            let epoch = 2 + i as u32;
            routes.bind(&rig, epoch, harness, module).await;
            let refused = routes
                .call(&rig, epoch, RECOVERY_INVENTORY, json!({"unexpected":true}))
                .await;
            assert_eq!(result(&refused), crate::uniform_not_found()["result"]);
            let held = routes.call(&rig, epoch, HELD, json!({})).await;
            if epoch == 2 && !on {
                assert_eq!(result(&held), json!({"containers_b64url":[]}));
            } else {
                assert_eq!(result(&held), crate::uniform_not_found()["result"]);
            }
        }

        // A task dispatched with the old caller must not borrow a new self bind.
        routes.bind(&rig, 1, SELF, "callosum").await;
        dispatch_request(
            stale,
            &routes.egress.route,
            &rig.surface,
            &rig.admin,
            old_caller,
            crate::SecretCarrier::NotRequired,
            &routes.state,
        )
        .await
        .unwrap();
        assert_eq!(
            result(&routes.route_rx.try_recv().unwrap()),
            crate::uniform_not_found()["result"]
        );
        // The transport still drops traffic from a stale wire epoch before dispatch.
        routes
            .frame(&rig, request(2, RECOVERY_INVENTORY, first_params()))
            .await;
        assert!(routes.route_rx.try_recv().is_err());
    }
}

#[tokio::test]
async fn recovery_inventory_is_served_only_to_connected_devices_itself() {
    use crate::federation::ingress::ScopedCaller;

    let mut rig = ResyncRig::new(Some(FLEET)).await;
    hold(
        &mut rig,
        resync_book(Some(json!(FLEET)), "M", Some(HOLD)),
        HOLD,
    )
    .await;
    let mut routes = Routes::new();
    routes.bind(&rig, 1, SELF, "callosum").await;
    let reserved = |module: &str| Principal::Reserved {
        module_id: module.into(),
    };
    for (principal, served) in [
        (reserved("cingulate"), false),
        (Principal::Direct, false),
        (reserved("callosum"), true),
    ] {
        // The channel's registration is valid in every case, so only the caller differs.
        let mut call = RouteRequest::decode(request(1, RECOVERY_INVENTORY, first_params()));
        call.inventory_registration = routes.state.inventory_registration(call.header);
        assert!(call.inventory_registration.is_some());
        dispatch_request(
            call,
            &routes.egress.route,
            &rig.surface,
            &rig.admin,
            RouteCaller::Principal(ScopedCaller::hand_only(Some(principal.clone()))),
            crate::SecretCarrier::NotRequired,
            &routes.state,
        )
        .await
        .unwrap();
        let reply = result(&routes.route_rx.try_recv().unwrap());
        if served {
            assert_eq!(reply["containers_b64url"], json!([]));
        } else {
            assert_eq!(
                reply,
                crate::uniform_not_found()["result"],
                "{principal:?} must not read the recovery inventory"
            );
        }
    }
}

#[tokio::test]
async fn recovery_inventory_drops_queued_pages_after_close_or_rebind() {
    let rig = ResyncRig::new(Some(FLEET)).await;
    for rebind in [false, true] {
        let mut routes = Routes::new();
        routes.bind(&rig, 1, SELF, "callosum").await;
        let header = request(1, RECOVERY_INVENTORY, first_params()).header;
        let old_nonce = routes.state.inventory_registration(header).unwrap();
        let page =
            route_result_frame(header, wrap_result(json!({"containers_b64url":[]}))).unwrap();
        let writer = routes.egress.route.clone();
        let permit = writer.reserve().await.unwrap();
        let state = Arc::clone(&routes.state);
        let mut handoff = std::pin::pin!(send_inventory_frame(
            &writer, header, &state, old_nonce, page
        ));
        poll_pending(handoff.as_mut()).await;
        if rebind {
            routes.bind(&rig, 1, SELF, "callosum").await;
        } else {
            routes.close(&rig, 1).await;
        }
        drop(permit);
        handoff.await.unwrap();
        assert!(
            matches!(routes.route_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "the old caller's page went out after its channel was closed or rebound (rebind: {rebind})"
        );
    }
}

#[tokio::test]
async fn recovery_inventory_rejects_null_snapshot_instead_of_starting_a_first_page() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    hold(
        &mut rig,
        resync_book(Some(json!(FLEET)), "M", Some(HOLD)),
        HOLD,
    )
    .await;
    let mut routes = Routes::new();
    routes.bind(&rig, 1, SELF, "callosum").await;
    let mut params = first_params();
    assert!(routes.inventory(&rig, 1, params.clone()).await["snapshot"].is_string());
    params["snapshot"] = Value::Null;
    let refused = routes.call(&rig, 1, RECOVERY_INVENTORY, params).await;
    assert_eq!(
        refused.header.ty,
        FrameType::Error,
        "an explicit null snapshot must not silently start a first page"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.body).unwrap()["code"],
        "invalid_params"
    );
}

async fn restart(mut rig: ResyncRig) -> ResyncRig {
    rig._carrier.0.abort();
    assert!((&mut rig._carrier.0).await.unwrap_err().is_cancelled());
    let ResyncRig {
        surface,
        admin,
        db,
        _root,
        ..
    } = rig;
    drop(admin);
    drop(surface);
    reopen(db, _root).await
}

async fn reopen(
    db: std::path::PathBuf,
    root: credentials_core::test_support::TestTempDir,
) -> ResyncRig {
    let reopened = open_carrier(246, &db);
    let key = MasterKey::from_bytes([246; 32]);
    let admin = Arc::new(AdminSurface::new(
        Arc::new(RefreshEngine::new(
            reopened.store().clone(),
            vec![],
            Arc::new(crate::test_support::NoHttp),
        )),
        credentials_core::admin_auth::AdminMacKey::derive(&key),
        credentials_core::vault_id_for(db.parent().unwrap()).unwrap(),
        key.key_id(),
    ));
    ResyncRig::start(reopened, admin, db, root).await
}

fn tokenless(rig: &ResyncRig, phone: &SigningKey, peer: &Ed25519KeyPair) -> Value {
    let mut book = fixture_watch_book(
        &rig.surface,
        &json!({"devices":[phone_row(&rig.db, 1, phone)]}),
        &peer_snapshot(peer),
    );
    book.as_object_mut().unwrap().remove("membership");
    book
}

fn grant(id: u64, phone: &SigningKey) -> (RecordKey, Vec<u8>) {
    let now = now_ms();
    fixtures::device_grant(
        fixtures::grant_input(format!("{id:032x}"), MACHINE),
        FLEET,
        now,
        now + 86_400_000,
        phone,
    )
}

async fn caught_up(rig: &ResyncRig, routes: &mut Routes, through: u64, request: &str) {
    assert_eq!(
        result(
            &routes
                .call(
                    rig,
                    1,
                    CAUGHT_UP,
                    json!({"through":through,"fleet_id":FLEET,"request":request})
                )
                .await
        ),
        json!({})
    );
}

async fn question(rig: &mut ResyncRig) -> String {
    let (request, reply) = rig.call(None).await;
    rig.resync_reply(reply, Ok(json!({}))).await;
    request
}

async fn delivery(rig: &ResyncRig, routes: &mut Routes, bytes: &[u8]) {
    assert_eq!(
        result(&routes.call(rig, 1, DELIVER, params(bytes)).await),
        json!({})
    );
}

#[tokio::test]
async fn fleet_guard_upgrade_without_a_mark_waits_for_the_first_correlated_cut() {
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::store::migrate_through_for_test;

    let root = credentials_core::test_support::TestTempDir::new("guard-upgrade");
    let db = root.join("store.db");
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_str().unwrap().into(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    // Schema 97 predates the guard and accepts a catch-up without a request.
    migrate_through_for_test(&sqlite, 97).unwrap();
    sqlite
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)",
                [FLEET],
            )?;
            conn.execute(
                "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through) VALUES (?1, 0, '5')",
                [FLEET],
            )?;
            Ok(())
        })
        .unwrap();
    EncryptedStore::migrate_with_key(&sqlite, &MasterKey::from_bytes([246; 32])).unwrap();
    drop(sqlite);
    assert!(!root.join("fleet-guard.mark").exists());

    let mut rig = reopen(db, root).await;
    let mut routes = Routes::new();
    routes.bind(&rig, 1, SELF, "callosum").await;
    assert!(!rig.allowed());
    let book = resync_book(Some(json!(FLEET)), "upgrade-membership", None);
    rig.book(book.clone()).await;
    let old = question(&mut rig).await;
    rig.cut(None, 6).await;
    assert!(!rig.allowed());
    let current = question(&mut rig).await;
    assert_ne!(old, current);
    caught_up(&rig, &mut routes, 7, &old).await;
    assert!(!rig.allowed());
    caught_up(&rig, &mut routes, 8, &current).await;
    assert!(rig.allowed());
    assert!(rig._root.join("fleet-guard.mark").is_file());

    rig.book(book).await;
    rig.quiet().await;
    assert!(rig.allowed());
}

// Replay the hold and restart sequences with the vault's issuer and test keys.
#[tokio::test]
async fn recovery_inventory_pinned_cases_first_book_and_held_restart() {
    for pinned_hold_on_restart in [false, true] {
        let mut rig = ResyncRig::new(Some(FLEET)).await;
        let mut routes = Routes::new();
        routes.bind(&rig, 1, SELF, "callosum").await;
        install_bot(rig.surface.store(), &rig.db);
        let phone = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
        let peer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let book = tokenless(&rig, &phone, &peer);
        assert!(!rig.allowed());
        rig.book(book.clone()).await;
        let start = question(&mut rig).await;
        assert!(!rig.allowed());
        caught_up(&rig, &mut routes, 1, &start).await;
        assert!(rig.allowed());
        let (key, bytes) = grant(1, &phone);
        delivery(&rig, &mut routes, &bytes).await;
        assert_eq!(
            rig.surface
                .store()
                .fleet_held_record(&key)
                .unwrap()
                .unwrap()
                .answer
                .state,
            ResultState::Applied
        );
        assert!(rig.allowed());
        // The vault does not accept denies, so continue after the applied grant.
        rig = restart(rig).await;
        routes = Routes::new();
        routes.bind(&rig, 1, SELF, "callosum").await;
        assert!(!rig.allowed());
        assert_eq!(
            rig.surface
                .store()
                .fleet_held_record(&key)
                .unwrap()
                .unwrap()
                .answer
                .state,
            ResultState::Applied
        );

        if pinned_hold_on_restart {
            let mut held = book.clone();
            held["hold"] = json!(HOLD);
            let ack = hold(&mut rig, held, HOLD).await;
            let page = routes.inventory(&rig, 1, first_params()).await;
            assert_eq!(
                page["containers_b64url"],
                json!([URL_SAFE_NO_PAD.encode(&bytes)])
            );
            assert_eq!(page["to_sign"], 0);
            assert!(page.get("next_cursor").is_none());
            caught_up(&rig, &mut routes, 2, &start).await;
            assert!(!rig.allowed());
            rig.quiet().await;
            rig.book(book.clone()).await;
            let after_release = question(&mut rig).await;
            assert_ne!(after_release, ack);
            assert_ne!(after_release, start);
            assert!(!rig.allowed());
            assert_error(
                routes.inventory(&rig, 1, first_params()).await,
                "hold_unknown",
                "transient",
            );
            caught_up(&rig, &mut routes, 3, &after_release).await;
        } else {
            let mut incomplete = book.clone();
            incomplete.as_object_mut().unwrap().remove("fleet_id");
            rig.book(incomplete).await;
            assert!(!rig.allowed());
            rig.quiet().await;
            assert_error(
                routes.inventory(&rig, 1, first_params()).await,
                "hold_unknown",
                "transient",
            );
            rig.book(book.clone()).await;
            // A named but tokenless first book still requires a new answer after restart.
            let after_restart = question(&mut rig).await;
            assert_ne!(after_restart, start);
            assert!(!rig.allowed());
            caught_up(&rig, &mut routes, 2, &after_restart).await;
        }
        assert!(rig.allowed());
    }
}

fn one_entry_page(rig: &ResyncRig, routes: &Routes) -> RecoveryInventoryPage {
    let header = request(1, RECOVERY_INVENTORY, first_params()).header;
    let nonce = routes.state.inventory_registration(header).unwrap();
    rig.surface
        .store()
        .fleet_recovery_inventory_one_entry_for_test(MACHINE, FLEET, HOLD, None, nonce, now_ms())
        .unwrap()
}

#[tokio::test]
async fn recovery_inventory_pinned_case_pages_in_order_then_changes_snapshot() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let mut routes = Routes::new();
    routes.bind(&rig, 1, SELF, "callosum").await;
    install_bot(rig.surface.store(), &rig.db);
    let phone = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
    let peer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let mut book = tokenless(&rig, &phone, &peer);
    book["hold"] = json!(HOLD);
    assert!(!rig.allowed());
    let ack = hold(&mut rig, book.clone(), HOLD).await;
    let (_, first_grant) = grant(1, &phone);
    delivery(&rig, &mut routes, &first_grant).await;
    // A vault removal replaces the deny so the first page carries evidence ahead
    // of the grant and has a continuation.
    let (_, removal) = fixtures::signed_peer_revoke(
        format!("{:032x}", 9),
        FLEET,
        PEER,
        format!("{:032x}", 99),
        now_ms(),
        &peer,
    );
    delivery(&rig, &mut routes, &removal).await;

    let first = serde_json::to_value(one_entry_page(&rig, &routes)).unwrap();
    assert_eq!(
        first["containers_b64url"],
        json!([URL_SAFE_NO_PAD.encode(&removal)])
    );
    assert_eq!(first["to_sign"], 0);
    let page_two = next_params(&first);
    let second = routes.inventory(&rig, 1, page_two.clone()).await;
    assert_eq!(first["snapshot"], second["snapshot"]);
    assert_eq!(
        second["containers_b64url"],
        json!([URL_SAFE_NO_PAD.encode(&first_grant)])
    );
    assert_eq!(second["to_sign"], 0);
    assert!(second.get("next_cursor").is_none());
    assert_eq!(
        serde_json::to_value(one_entry_page(&rig, &routes)).unwrap(),
        first
    );

    let (_, later_grant) = grant(2, &phone);
    delivery(&rig, &mut routes, &later_grant).await;
    assert_error(
        routes.inventory(&rig, 1, page_two.clone()).await,
        "snapshot_changed",
        "transient",
    );
    let mut swapped = page_two.clone();
    swapped["snapshot"] = json!(one_entry_page(&rig, &routes).snapshot);
    assert_error(
        routes.inventory(&rig, 1, swapped).await,
        "cursor_invalid",
        "final",
    );
    assert!(!rig.allowed());
    book["hold"] = json!("recovery-two");
    assert_ne!(hold(&mut rig, book, "recovery-two").await, ack);
    assert_error(
        routes.inventory(&rig, 1, page_two).await,
        "hold_unknown",
        "transient",
    );
    let all = routes
        .inventory(&rig, 1, json!({"hold":"recovery-two","fleet_id":FLEET}))
        .await;
    assert_eq!(
        all["containers_b64url"],
        json!([removal, first_grant, later_grant].map(|bytes| URL_SAFE_NO_PAD.encode(bytes)))
    );
    assert_ne!(all["snapshot"], first["snapshot"]);
}

#[tokio::test]
async fn recovery_inventory_wire_pages_fit_wrapped_bytes_and_bind_to_registration() {
    let mut rig = ResyncRig::new(Some(FLEET)).await;
    let mut routes = Routes::new();
    routes.bind(&rig, 1, SELF, "callosum").await;
    let signer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let mut book = fixture_watch_book(
        &rig.surface,
        &json!({"devices":[]}),
        &peer_snapshot(&signer),
    );
    book["hold"] = json!(HOLD);
    hold(&mut rig, book, HOLD).await;

    let mut expected = Vec::new();
    for i in 1..=31 {
        let (_, mut bytes) = fixtures::signed_peer_revoke(
            format!("{i:032x}"),
            FLEET,
            PEER,
            format!("{:032x}", 99),
            now_ms(),
            &signer,
        );
        bytes.resize(MAX_CONTAINER_B64URL * 3 / 4, b' ');
        delivery(&rig, &mut routes, &bytes).await;
        expected.push(URL_SAFE_NO_PAD.encode(bytes));
    }
    let frame = routes
        .call(&rig, 1, RECOVERY_INVENTORY, first_params())
        .await;
    let first = result(&frame);
    let count = first["containers_b64url"].as_array().unwrap().len();
    assert!(count > 0 && count < expected.len());
    let body_limit = subc_protocol::MAX_DELIVERED_FRAME_LEN - subc_protocol::HEADER_LEN;
    assert!(frame.body.len() <= body_limit);
    assert!(frame.body.len() + expected[count].len() + 3 > body_limit);
    assert!(first["containers_b64url"] == json!(expected[..count]));
    let next = next_params(&first);
    let second = routes.inventory(&rig, 1, next.clone()).await;
    assert!(second["containers_b64url"] == json!(expected[count..]));
    assert_eq!(first["snapshot"], second["snapshot"]);
    assert!(second.get("next_cursor").is_none());

    let legacy = result(&routes.call(&rig, 1, HELD, json!({})).await);
    assert!(legacy["next_cursor"].is_string());
    for (hold, code, class) in [
        ("wrong", "hold_unknown", "transient"),
        (HOLD, "cursor_invalid", "final"),
    ] {
        assert_error(
            routes
                .inventory(
                    &rig,
                    1,
                    json!({"hold":hold,"fleet_id":FLEET,
                        "cursor":legacy["next_cursor"],"snapshot":first["snapshot"]}),
                )
                .await,
            code,
            class,
        );
    }
    let held = routes
        .call(&rig, 1, HELD, json!({"cursor":first["next_cursor"]}))
        .await;
    assert_eq!(held.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&held.body).unwrap()["code"],
        "invalid_params"
    );
    for malformed in [
        json!({"fleet_id":FLEET}),
        json!({"hold":HOLD,"fleet_id":FLEET,"snapshot":first["snapshot"]}),
        json!({"hold":HOLD,"fleet_id":FLEET,"cursor":null,"snapshot":null}),
    ] {
        let refused = routes.call(&rig, 1, RECOVERY_INVENTORY, malformed).await;
        assert_eq!(refused.header.ty, FrameType::Error);
        assert_eq!(
            serde_json::from_slice::<Value>(&refused.body).unwrap()["code"],
            "invalid_params"
        );
    }

    routes.close(&rig, 1).await;
    assert!(!routes.state.matches(CHANNEL, 1));
    routes.bind(&rig, 2, SELF, "callosum").await;
    assert_error(
        routes.inventory(&rig, 2, next).await,
        "snapshot_changed",
        "transient",
    );
    let rebound = routes.inventory(&rig, 2, first_params()).await;
    assert_eq!(rebound["snapshot"], first["snapshot"]);
    let rebound_next = next_params(&rebound);
    rig = restart(rig).await;
    routes = Routes::new();
    routes.bind(&rig, 2, SELF, "callosum").await;
    assert_error(
        routes.inventory(&rig, 2, rebound_next).await,
        "snapshot_changed",
        "transient",
    );
    assert_eq!(
        routes.inventory(&rig, 2, first_params()).await["snapshot"],
        first["snapshot"]
    );

    rig.raw()
        .execute(
            "UPDATE fleet_record_containers SET container = X'00' WHERE record_id = ?1",
            [format!("{:032x}", expected.len())],
        )
        .unwrap();
    assert_error(
        routes.inventory(&rig, 2, first_params()).await,
        "store_error",
        "transient",
    );
}

fn revoke_worker(rig: &ResyncRig) -> crate::AbortOnDrop {
    crate::AbortOnDrop(tokio::spawn(Carrier::run_revokes(
        rig.surface.clone(),
        None,
        ResyncRig::RETRY,
    )))
}

async fn accept_revoke_offer(rig: &mut ResyncRig) -> Value {
    let (wire, reply) = tokio::time::timeout(Duration::from_secs(10), rig.calls.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wire["method"], lifecycle::REVOKE_SIGN);
    let record = wire["params"]["record"].clone();
    reply
        .send(Ok(json!({"queued":true,"record_id":record["id"]})))
        .unwrap();
    record
}

#[test]
fn recovery_inventory_stays_incomplete_after_carrier_takeover_loss_and_restart() {
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    // Dropping the first runtime joins blocking store work as well as ending the
    // carrier tasks, so no task from the old vault can still hold its write lease.
    let (db, root, book, bytes, original, unsigned) = runtime().block_on(async {
        let mut rig = ResyncRig::new(Some(FLEET)).await;
        let mut routes = Routes::new();
        routes.bind(&rig, 1, SELF, "callosum").await;
        install_bot(rig.surface.store(), &rig.db);
        let phone = SigningKey::from_bytes((&[5; 32]).into()).unwrap();
        let peer = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut book = tokenless(&rig, &phone, &peer);
        let store = rig.surface.store();
        store.ensure_fleet_keys(now_ms() as i64).unwrap();
        let key = store.get(credentials_core::fleet::RECORD_KEY_ID).unwrap();
        let public = credentials_core::signing::public_key_ed25519(
            std::str::from_utf8(key.payload.expose()).unwrap(),
        )
        .unwrap();
        let own_key = (0..64)
            .step_by(2)
            .map(|pos| u8::from_str_radix(&public.public_key_hex[pos..pos + 2], 16).unwrap())
            .collect::<Vec<_>>();
        book["computers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"box_id":MACHINE,"public_keys_b64url":[URL_SAFE_NO_PAD.encode(own_key)]}));
        book["hold"] = json!(HOLD);
        hold(&mut rig, book.clone(), HOLD).await;
        let (_, bytes) = grant(1, &phone);
        delivery(&rig, &mut routes, &bytes).await;
        let before = routes.inventory(&rig, 1, first_params()).await;
        assert_eq!(before["to_sign"], 0);
        let list = rig
            .surface
            .store()
            .secret_permissions_list(None, now_ms() as i64)
            .unwrap();
        let id = list["grants"][0]["id"].as_str().unwrap();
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
        let _worker = revoke_worker(&rig);
        let original = accept_revoke_offer(&mut rig).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while rig
                .raw()
                .query_row("SELECT state FROM fleet_local_revoke_intents", [], |row| {
                    row.get::<_, String>(0)
                })
                .unwrap()
                != "accepted"
            {
                rig.surface.store().grant_revoke_finalization_ready().await;
            }
        })
        .await
        .expect("carrier acceptance was not committed");
        let unsigned = routes.inventory(&rig, 1, first_params()).await;
        assert_eq!(unsigned["to_sign"], 1);
        assert_ne!(unsigned["snapshot"], before["snapshot"]);
        assert_eq!(unsigned["containers_b64url"], before["containers_b64url"]);

        rig.end_watch(crate::federation::outbound::SubscriptionEvent::End)
            .await;
        assert_eq!(routes.inventory(&rig, 1, first_params()).await, unsigned);
        hold(&mut rig, book.clone(), HOLD).await;
        assert_eq!(accept_revoke_offer(&mut rig).await, original);
        assert_eq!(routes.inventory(&rig, 1, first_params()).await, unsigned);
        (rig.db, rig._root, book, bytes, original, unsigned)
    });

    runtime().block_on(async {
    let mut rig = reopen(db, root).await;
    let mut routes = Routes::new();
    routes.bind(&rig, 1, SELF, "callosum").await;
    assert_eq!(routes.inventory(&rig, 1, first_params()).await, unsigned);
    hold(&mut rig, book, HOLD).await;

    let _worker = revoke_worker(&rig);
    assert_eq!(accept_revoke_offer(&mut rig).await, original);
    assert_eq!(routes.inventory(&rig, 1, first_params()).await, unsigned);
    let canonical: Vec<u8> = rig
        .raw()
        .query_row("SELECT record FROM fleet_local_revoke_intents", [], |row| {
            row.get(0)
        })
        .unwrap();
    let signed = result(
        &routes
            .call(
                &rig,
                1,
                RECORD_SIGN,
                json!({"record_b64url":URL_SAFE_NO_PAD.encode(canonical)}),
            )
            .await,
    );
    assert_eq!(signed["signer"], json!({"key":"computer","box_id":MACHINE}));
    let signed_return = serde_json::to_vec(&json!({"record":original,"signer":signed["signer"],"signature":signed["signature_b64url"]})).unwrap();
    delivery(&rig, &mut routes, &signed_return).await;
    let complete = routes.inventory(&rig, 1, first_params()).await;
    assert_eq!(complete["to_sign"], 0);
    assert!(complete.get("next_cursor").is_none());
    assert_eq!(
        complete["containers_b64url"],
        json!([
            URL_SAFE_NO_PAD.encode(signed_return),
            URL_SAFE_NO_PAD.encode(bytes)
        ])
    );
    assert_ne!(unsigned["snapshot"], complete["snapshot"]);
    assert!(!rig.allowed());
    });
}
