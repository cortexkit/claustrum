use super::*;
use crate::{tests::bind_reserved_route, RouteEpochs};
use credentials_core::{agent_secret::SecretScope, test_support::secret_page};

const FOREIGN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GRANT_ID: &str = "000000000000000000000000000000aa";

fn callosum() -> Principal {
    Principal::Reserved {
        module_id: "callosum".into(),
    }
}

fn offer_signer() -> SigningKey {
    SigningKey::from_bytes((&[52; 32]).into()).unwrap()
}

fn secret_offer(fleet: &str, target: &str, id: &str) -> (RecordKey, Vec<u8>) {
    let signer = offer_signer();
    let scope = SecretScope::ApiKey {
        host: "api.test".into(),
        location: "header:X-Api-Key".into(),
        path_prefix: None,
    };
    let input = secret_page::agent_grant_input(
        id,
        target,
        "test-key",
        &scope,
        "agent_example_a",
        false,
        None,
    );
    let now = now_ms();
    fixtures::device_grant(input, fleet, now, now + 60_000, &signer)
}

async fn guard_reply(
    surface: &Arc<ReadSurface>,
    admin: &Arc<crate::admin_surface::AdminSurface>,
    channel: u16,
    method: &str,
    params: Value,
) -> Value {
    let (ty, body) = routed_reply(surface, admin, channel, method, params).await;
    assert_eq!(ty, FrameType::Response);
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn fleet_guard_shown_uses_only_the_local_callosum_route() {
    use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};

    let (surface, admin, store, _, _root) = scoped_rig_with_db(246);
    let surface = ready_surface(surface);
    let routes = Arc::new(RouteEpochs::default());
    secret_page::switched(&store, FLEET, true);
    let (_, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
    let offer = params(&bytes);
    let peer = format!("fed-computer:{PEER}");
    store
        .set_federation_member_mapping_audited(false, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    bind_reserved_route(&surface, &admin, &routes, 60, 1, "callosum", &peer).await;
    assert_eq!(
        guard_reply(&surface, &admin, 60, SHOWN, offer.clone()).await,
        uniform_not_found()
    );

    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    for (channel, module, harness) in [
        (61, "callosum", peer.as_str()),
        (62, "prefrontal", "callosum-self"),
        (63, "callosum", "callosum-fleet"),
    ] {
        bind_reserved_route(&surface, &admin, &routes, channel, 1, module, harness).await;
        assert_eq!(
            guard_reply(&surface, &admin, channel, SHOWN, offer.clone()).await,
            uniform_not_found()
        );
    }

    let flow_bind = crate::ModuleControlRequest::RouteBind {
        route_channel: 64,
        epoch: 1,
        target: crate::federation::management_surface("claustrum"),
        identity: subc_protocol::BindIdentity::new("callosum-self", "s"),
        principal: Some(callosum()),
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: Some(
            ScopeStamp::new(callosum(), "scope-1", 1, ScopeKind::Worker)
                .with_attributes(ScopeAttributes::new().with_flow_id(Some("flow-1".into()))),
        ),
        call_mode: None,
    };
    let frame = Frame::build_with_version(
        crate::PROTOCOL_VERSION,
        FrameType::Request,
        crate::control_flags(),
        0,
        0,
        64,
        serde_json::to_vec(&flow_bind).unwrap(),
    )
    .unwrap();
    let (writer, mut replies) = mpsc::channel(1);
    crate::handle_control_request(frame, &writer, &surface, &admin, &routes)
        .await
        .unwrap();
    let reply = replies.recv().await.unwrap();
    assert_eq!(reply.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap()["code"],
        "flow_scopes_unsupported"
    );
    assert_eq!(
        guard_reply(&surface, &admin, 64, SHOWN, offer.clone()).await,
        uniform_not_found()
    );
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());

    bind_reserved_route(
        &surface,
        &admin,
        &routes,
        65,
        1,
        "callosum",
        "callosum-self",
    )
    .await;
    assert!(ordered(&admin.route_caller(65), SHOWN));
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, offer).await,
        wrap_result(json!({}))
    );
    assert_eq!(
        store
            .fleet_shown_groups(Some(MACHINE), now_ms())
            .unwrap()
            .len(),
        1
    );
}

fn assert_no_arrival(db: &rusqlite::Connection) {
    let rows: u32 = db
        .query_row("SELECT count(*) FROM fleet_record_arrivals", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn fleet_guard_shown_retries_only_after_the_container_checks() {
    let (surface, admin, store, db, _root) = scoped_rig_with_db(246);
    admin.record_bind_at(65, 1, callosum(), "callosum-self");
    let db = rusqlite::Connection::open(db).unwrap();
    let (_, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
    let offer = params(&bytes);
    for rejected in [
        json!({"container_b64url": "!"}),
        json!({"container_b64url": "A".repeat(MAX_CONTAINER_B64URL + 1)}),
        params(b"not a container"),
    ] {
        assert_eq!(
            guard_reply(&surface, &admin, 65, SHOWN, rejected).await,
            wrap_result(json!({}))
        );
    }
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, offer.clone()).await,
        wrap_result(json!({"error":{"code":"machine_id_unavailable","class":"transient"}}))
    );
    assert_no_arrival(&db);

    let surface = ready_surface(surface);
    let store_error = wrap_result(json!({"error":{"code":"store_error","class":"transient"}}));
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, offer.clone()).await,
        store_error
    );
    secret_page::switched(&store, FLEET, true);
    let (_, foreign) = secret_offer(FOREIGN, PEER, GRANT_ID);
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, params(&foreign)).await,
        store_error
    );
    let (_, local) = secret_offer(FLEET, MACHINE, GRANT_ID);
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, params(&local)).await,
        wrap_result(json!({}))
    );

    db.execute(
        "ALTER TABLE fleet_counted_device_keys RENAME TO unavailable_keys",
        [],
    )
    .unwrap();
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, offer).await,
        store_error
    );
    db.execute(
        "ALTER TABLE unavailable_keys RENAME TO fleet_counted_device_keys",
        [],
    )
    .unwrap();
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    assert_no_arrival(&db);
}

#[tokio::test]
async fn fleet_guard_shown_keeps_volatile_candidates_without_other_work() {
    let seed = 246;
    let (surface, admin, store, db, _root) = scoped_rig_with_db(seed);
    let surface = ready_surface(surface);
    admin.record_bind_at(65, 1, callosum(), "callosum-self");
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new(|_| panic!(
            "a shown offer must not call Connected Devices"
        )))
        .is_ok());
    store.fleet_name_current(FLEET).unwrap();

    let offer = async |bytes: &[u8]| {
        let audit = store.audit_tip().unwrap();
        let writes = store.subscribe_writes();
        let catch_up = store.fleet_last_caught_up(FLEET).unwrap();
        assert_eq!(
            guard_reply(&surface, &admin, 65, SHOWN, params(bytes)).await,
            wrap_result(json!({}))
        );
        assert_eq!(
            guard_reply(&surface, &admin, 65, HELD, json!({})).await,
            wrap_result(json!({"containers_b64url":[]}))
        );
        assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), catch_up);
        assert_eq!(store.audit_tip().unwrap(), audit);
        assert!(!writes.has_changed().unwrap());
    };
    let (key, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
    offer(&bytes).await;
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    secret_page::switched(&store, FLEET, false);
    let (_, pending) = secret_offer(FLEET, PEER, "000000000000000000000000000000bb");
    offer(&pending).await;
    store.record_removal_from_account(true).unwrap();
    assert!(store.record_fleet_caught_up(Some(FLEET), 22).unwrap());
    let (_, removed) = secret_offer(FLEET, PEER, "000000000000000000000000000000cc");
    offer(&removed).await;
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    store.record_removal_from_account(false).unwrap();

    let before = store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap();
    assert_eq!(before.len(), 3);
    assert!(before
        .iter()
        .all(|group| group.members()[0].locally_eligible));
    offer(&bytes).await;
    let after = store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap();
    assert_eq!(after.len(), before.len());
    assert!(after
        .iter()
        .zip(&before)
        .all(|(after, before)| after.same_candidates(before)));
    assert!(store.fleet_held_record(&key).unwrap().is_none());
    assert!(store
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());
    assert_no_arrival(&rusqlite::Connection::open(&db).unwrap());

    drop((surface, admin, store));
    let restarted = open_carrier(seed, &db);
    let groups = || {
        restarted
            .store()
            .fleet_shown_groups(Some(MACHINE), now_ms())
            .unwrap()
    };
    assert!(groups().is_empty());
    assert_eq!(
        GuardOp::Shown
            .run(&restarted, None, &params(&bytes))
            .await
            .unwrap(),
        Some(json!({}))
    );
    assert_eq!(groups()[0].members()[0].grant.key, key);
}

#[tokio::test]
async fn fleet_guard_shown_and_delivery_follow_ticket_order_before_verification() {
    let (surface, _, store, db, _root) = scoped_rig_with_db(246);
    let surface = ready_surface(surface);
    secret_page::switched(&store, FLEET, true);
    let (key, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
    let offer = params(&bytes);
    let shown_ticket = surface.fleet_carrier.ticket();
    let deliver_ticket = surface.fleet_carrier.ticket();
    let header = Frame::build_with_version(
        crate::PROTOCOL_VERSION,
        FrameType::Request,
        crate::Flags::new(false, crate::Priority::Interactive, false),
        65,
        1,
        1,
        Vec::new(),
    )
    .unwrap()
    .header;
    let (writer, mut replies) = mpsc::channel(2);
    let delivery = Admission::Guard(GuardOp::Deliver).serve(
        &writer,
        header,
        &surface,
        &offer,
        None,
        Some(deliver_ticket),
    );
    tokio::pin!(delivery);
    poll_pending(delivery.as_mut()).await;
    assert!(replies.try_recv().is_err());

    Admission::Guard(GuardOp::Shown)
        .serve(&writer, header, &surface, &offer, None, Some(shown_ticket))
        .await
        .unwrap();
    assert_eq!(
        store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap()[0].members()[0]
            .grant
            .key,
        key
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&replies.try_recv().unwrap().body).unwrap(),
        wrap_result(json!({}))
    );

    let observed = Arc::clone(&store);
    let devices = json!({"devices":[phone_row(&db, 1, &offer_signer())]});
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new(move |call| {
            let reply = match call.request["method"].as_str().unwrap() {
                keybook::DEVICES => {
                    assert!(observed
                        .fleet_shown_groups(Some(MACHINE), now_ms())
                        .unwrap()
                        .is_empty());
                    devices.clone()
                }
                keybook::PEERS => json!({"peers":[]}),
                _ => panic!("an off-target delivery should only read the keybook"),
            };
            Box::pin(ready(Ok(reply)))
        }))
        .is_ok());
    delivery.await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&replies.try_recv().unwrap().body).unwrap(),
        wrap_result(json!({}))
    );
    let copies = store.fleet_secret_inert_listing().unwrap().copies;
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].key, key);
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
}

#[test]
fn cancelling_the_shown_waiter_keeps_the_next_delivery_behind_the_store_task() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (surface, _, store, _, _root) = scoped_rig_with_db(246);
        let surface = ready_surface(surface);
        secret_page::switched(&store, FLEET, true);
        let (key, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
        let offer = params(&bytes);

        // Occupy the only blocking thread so the store task cannot finish before cancellation.
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (started, ready) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            let _ = blocked.recv();
        });
        ready.await.unwrap();
        {
            let request = GuardOp::Shown.run(&surface, None, &offer);
            tokio::pin!(request);
            poll_pending(request.as_mut()).await;
        }
        let serial = &surface.fleet_carrier.serial;
        assert!(serial.try_lock().is_err());
        release.send(()).unwrap();
        blocker.await.unwrap();
        let _next_delivery = serial.lock().await;
        let groups = store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap();
        assert_eq!(groups[0].members()[0].grant.key, key);
    });
}

#[tokio::test]
async fn fleet_guard_shown_replays_the_foreign_carrier_samples_without_keeping_a_grant() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../credentials-core/tests/fixtures/callosum/fleet-record-shown-v1/cases.json"
    ))
    .unwrap();
    let shown = named(&fixture, "shown_to_guard");
    let status = named(&fixture, "status_of_shown_grant");
    let delivery = named(&fixture, "real_delivery_after_pairing");
    let revoke = named(&fixture, "take_back_from_this_computer");
    let (surface, admin, store, _, _root) = scoped_rig_with_db(246);
    let surface = ready_surface(surface);
    admin.record_bind_at(65, 1, callosum(), "callosum-self");
    secret_page::switched(&store, FLEET, true);
    for inbound in [shown, delivery] {
        let request = &inbound["request"];
        assert_eq!(
            guard_reply(
                &surface,
                &admin,
                65,
                request["method"].as_str().unwrap(),
                request["params"].clone()
            )
            .await,
            wrap_result(inbound["reply"].clone())
        );
    }
    let encoded = shown["request"]["params"]["container_b64url"]
        .as_str()
        .unwrap();
    assert_eq!(delivery["request"]["params"]["container_b64url"], encoded);
    let offered: Value = serde_json::from_slice(&decode_container(encoded).unwrap()).unwrap();
    let id = &offered["record"]["id"];
    let digest = fingerprint(&serde_json::to_vec(&offered["record"]).unwrap());
    // The carrier serves status and signing. Match those samples to the record offered to
    // the guard; only the two inbound requests are routed to the guard.
    assert_eq!(status["request"]["method"], "callosum.fleet_record_status");
    assert_eq!(
        status["request"]["params"],
        json!({"records":[{"id":id,"digest":digest}]})
    );
    assert_eq!(
        status["reply"]["records"][0]["targets"][1]["state"],
        "applied"
    );
    assert_eq!(revoke["request"]["method"], "callosum.fleet_revoke_sign");
    assert_eq!(
        revoke["request"]["params"]["record"]["cancels"],
        json!([{"grant_id":id}])
    );
    assert_eq!(revoke["reply"]["queued"], true);
    assert_eq!(
        guard_reply(
            &surface,
            &admin,
            65,
            SHOWN,
            json!({"container_b64url":revoke["published"]["container_b64url"]})
        )
        .await,
        wrap_result(json!({}))
    );
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    assert!(store
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());
}
