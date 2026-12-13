use std::sync::atomic::{AtomicUsize, Ordering};

use super::{lifecycle::REPORT, *};
use crate::{federation::RouteCall, tests::scoped_rig_with_db};
use credentials_core::{store::fleet_records::RecordKey, EncryptedStore};

const MACHINE: &str = "0000000000000000000000000000000a";
const PEER: &str = "0000000000000000000000000000000b";
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn fingerprint(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn revoke(index: u64, issuer: &str) -> (RecordKey, Value) {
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

fn ready_surface(surface: Arc<ReadSurface>) -> Arc<ReadSurface> {
    Arc::new(
        Arc::try_unwrap(surface)
            .ok()
            .unwrap()
            .with_fleet_record_machine(Some(MACHINE)),
    )
}

fn fixture(path: &str) -> Value {
    let bytes = match path {
        "paired" => include_str!("../../tests/fixtures/callosum/paired-devices-v4/cases.json"),
        "local" => include_str!("../../tests/fixtures/callosum/local-approval-key-v1/cases.json"),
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

#[test]
fn fleet_guard_container_length_matches_the_carrier_bound() {
    let at_cap = "A".repeat(139_720);
    assert!(decode_container(&at_cap).is_some());
    // Two more characters have a valid base64url tail, so only the cap refuses them.
    assert!(URL_SAFE_NO_PAD.decode(format!("{at_cap}AA")).is_ok());
    assert!(decode_container(&format!("{at_cap}AA")).is_none());
    assert!(decode_container(&format!("{at_cap}A")).is_none());
}

#[test]
fn fleet_guard_keybook_intersects_connected_devices_samples_and_vault_keys() {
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
    assert!(read(&listed, &peers, 110).is_some());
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
    assert!(read(&listed, &peers, 112).is_some());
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
    assert!(read(&not_listed, &peers, 119).is_some());
    let removed = store
        .with_fleet_record_transaction(|tx| tx.removed_keys())
        .unwrap();
    let removed = &removed[row["approval_key_fingerprint"].as_str().unwrap()];
    assert_eq!((removed.fleet_since_ms, removed.removed_at_ms), (100, 118));

    let local_snapshot = &named(&paired, "local_approval_key_read")["reply"];
    let local_row = keybook::decode_devices(local_snapshot)
        .unwrap()
        .self_app
        .unwrap();
    assert_eq!(
        local_row.approval_key_fingerprint,
        row["approval_key_fingerprint"]
    );
    assert_eq!(local_row.fleet_since_ms, 10);
    assert!(keybook::decode_devices(local_snapshot)
        .unwrap()
        .devices
        .is_empty());
    assert!(read(local_snapshot, &peers, 120).is_some());
    assert_eq!(
        counted(),
        0,
        "a paired registration cannot stand in for the local one"
    );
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
async fn fleet_guard_caught_up_waits_for_an_earlier_delivery_commit_without_writing() {
    use std::{
        future::{poll_fn, Future},
        task::Poll,
    };
    use tokio::sync::oneshot;

    let (surface, _, store, _, _root) = scoped_rig_with_db(236);
    let surface = ready_surface(surface);
    store.fleet_name_current(FLEET).unwrap();
    let (started, reading) = oneshot::channel();
    let (release, stalled) = oneshot::channel();
    let wait = std::sync::Mutex::new(Some((started, stalled)));
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new(move |call| {
            match call.request["method"].as_str().unwrap() {
                keybook::DEVICES => {
                    let (started, stalled) = wait.lock().unwrap().take().unwrap();
                    Box::pin(async move {
                        started.send(()).unwrap();
                        stalled.await.unwrap();
                        Some(json!({"devices":[]}))
                    })
                }
                keybook::PEERS => Box::pin(std::future::ready(Some(json!({"peers":[]})))),
                REPORT => Box::pin(std::future::ready(Some(json!({"queued":true})))),
                _ => panic!("unexpected method"),
            }
        }))
        .is_ok());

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
    reading.await.unwrap();
    let through = json!({"through":42});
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
    release.send(()).unwrap();
    deliver.await.unwrap();
    let held = store.fleet_held_record(&key).unwrap().unwrap();
    let writes = store.subscribe_writes();
    caught_up.await.unwrap();
    for _ in 0..2 {
        let reply: Value = serde_json::from_slice(&replies.recv().await.unwrap().body).unwrap();
        assert_eq!(reply, wrap_result(json!({})));
    }
    assert_eq!(store.fleet_held_record(&key).unwrap(), Some(held));
    assert!(!writes.has_changed().unwrap());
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
            Box::pin(std::future::ready(reply))
        }))
        .is_ok());
    let (key, params) = revoke(1, "claustrum");
    assert_eq!(
        GuardOp::Deliver.run(&surface, None, &params).await.unwrap(),
        Some(json!({}))
    );
    let first_report = async {
        let (one, two) = (
            received.recv().await.unwrap(),
            received.recv().await.unwrap(),
        );
        assert_eq!(one.request, json!({"method":keybook::DEVICES,"params":{}}));
        assert_eq!(two.request, json!({"method":keybook::PEERS,"params":{}}));
        received.recv().await.unwrap().request
    }
    .await;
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
