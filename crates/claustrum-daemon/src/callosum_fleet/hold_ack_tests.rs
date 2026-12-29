use std::{future::Future, path::PathBuf, pin::Pin};

use credentials_core::test_support::TestTempDir;
use tokio::{sync::mpsc, time::advance};

use super::{
    super::{is_lower_hex_16_bytes, GuardOp},
    *,
};
use crate::{
    callosum_fleet::tests::{
        callosum_unavailable, poll_pending, ready_surface, resync_book, revoke, FLEET,
    },
    tests::scoped_rig_with_db,
};

type Reply = oneshot::Sender<Result<Value, OutboundError>>;

struct Calls(mpsc::UnboundedReceiver<(Value, Reply)>);

impl Calls {
    fn ack(&mut self, hold: &str) -> (String, Reply) {
        let (wire, reply) = self
            .0
            .try_recv()
            .expect("expected a fleet_resync hold acknowledgment");
        let request = wire["params"]["request"].as_str().unwrap().to_owned();
        assert!(is_lower_hex_16_bytes(&request));
        assert_eq!(
            wire,
            json!({"method": RESYNC, "params": {"hold": hold, "request": request}})
        );
        (request, reply)
    }

    fn quiet(&mut self) {
        if let Ok((wire, _)) = self.0.try_recv() {
            panic!("unexpected fleet_resync: {wire}");
        }
    }
}

struct Rig {
    surface: Arc<ReadSurface>,
    db: PathBuf,
    frames: mpsc::Sender<SubscriptionEvent>,
    _root: TestTempDir,
}

impl Rig {
    fn new() -> (Self, Calls) {
        let (surface, _, _, db, root) = scoped_rig_with_db(246);
        let surface = ready_surface(surface);
        let frames = surface.fleet_carrier.test_watch();
        let (send, receive) = mpsc::unbounded_channel();
        let stub: Stub = Arc::new(move |call| match call.request["method"].as_str().unwrap() {
            REPORT => Box::pin(std::future::ready(Ok(json!({"queued": true})))),
            RESYNC => {
                let (reply, result) = oneshot::channel();
                send.send((call.request, reply)).unwrap();
                Box::pin(
                    async move { result.await.unwrap_or_else(|_| Err(callosum_unavailable())) },
                )
            }
            method => panic!("unexpected carrier method: {method}"),
        });
        assert!(surface.fleet_carrier.stub.set(stub).is_ok());
        (
            Self {
                surface,
                db,
                frames,
                _root: root,
            },
            Calls(receive),
        )
    }

    fn callosum(&self) -> Callosum {
        self.surface.fleet_carrier.callosum(None)
    }

    fn watch<'a>(&'a self, callosum: &'a Callosum) -> impl Future<Output = ()> + 'a {
        Carrier::run_watch(&self.surface, callosum, RETRY_INTERVAL)
    }

    fn resync<'a>(&'a self, callosum: &'a Callosum) -> impl Future<Output = ()> + 'a {
        carrier_resync(&self.surface, callosum, RETRY_INTERVAL)
    }

    async fn queue(&self, book: Value) {
        self.frames
            .send(SubscriptionEvent::Data(book))
            .await
            .unwrap();
    }

    async fn processed(&self, watch: Pin<&mut impl Future<Output = ()>>) {
        timeout(RETRY_INTERVAL * 2, async {
            tokio::select! {
                biased;
                () = watch => panic!("watch stopped"),
                () = self.surface.fleet_carrier.book_processed.notified() => {},
            }
        })
        .await
        .expect("watch did not process book");
    }

    async fn book(&self, watch: Pin<&mut impl Future<Output = ()>>, book: Value) {
        self.queue(book).await;
        self.processed(watch).await;
    }
}

fn book(hold: Option<&str>) -> Value {
    resync_book(Some(json!(FLEET)), "M", hold)
}

#[tokio::test(start_paused = true)]
async fn hold_ack_waits_for_a_removals_mark_and_reuses_the_request_name() {
    let (rig, mut calls) = Rig::new();
    let store = rig.surface.store();
    store.fleet_name_current(FLEET).unwrap();
    let callosum = rig.callosum();
    let mut watch = std::pin::pin!(rig.watch(&callosum));
    let mut resync = std::pin::pin!(rig.resync(&callosum));
    rig.book(watch.as_mut(), book(Some("held"))).await;
    poll_pending(resync.as_mut()).await;
    let (first, reply) = calls.ack("held");
    reply.send(Err(callosum_unavailable())).unwrap();
    poll_pending(resync.as_mut()).await;

    // The hold remains recorded, but writing the fleet guard mark for a later removal can fail.
    let mark = rig.db.with_file_name("fleet-guard.mark");
    let before = std::fs::read(&mark).unwrap();
    std::fs::remove_file(&mark).unwrap();
    std::fs::create_dir(&mark).unwrap();
    let (key, removal) = revoke(1, "claustrum");
    let delivered = GuardOp::Deliver
        .run(&rig.surface, None, &removal)
        .await
        .unwrap();
    assert_eq!(delivered, Some(transient("store_error")));
    assert!(store.fleet_held_record(&key).unwrap().is_some());
    assert!(store.fleet_guard_mark_pending());
    assert_eq!(store.fleet_guard_hold_ack().unwrap().unwrap().hold, "held");

    advance(RETRY_INTERVAL).await;
    poll_pending(resync.as_mut()).await;
    calls.quiet();

    std::fs::remove_dir(&mark).unwrap();
    advance(RETRY_INTERVAL).await;
    poll_pending(resync.as_mut()).await;
    assert!(!store.fleet_guard_mark_pending());
    assert_ne!(std::fs::read(mark).unwrap(), before);
    let (retried, _) = calls.ack("held");
    assert_eq!(retried, first);
}

#[tokio::test(start_paused = true)]
async fn hold_ack_with_an_error_reply_retries_the_same_request_on_schedule() {
    let (rig, mut calls) = Rig::new();
    let callosum = rig.callosum();
    let mut watch = std::pin::pin!(rig.watch(&callosum));
    let mut resync = std::pin::pin!(rig.resync(&callosum));
    rig.book(watch.as_mut(), book(Some("held"))).await;
    poll_pending(resync.as_mut()).await;
    let (first, reply) = calls.ack("held");
    reply
        .send(Ok(json!({"error": {"code": "not_ready"}})))
        .unwrap();
    poll_pending(resync.as_mut()).await;
    calls.quiet();

    let last_second = Duration::from_secs(1);
    advance(RETRY_INTERVAL - last_second).await;
    poll_pending(resync.as_mut()).await;
    calls.quiet();
    advance(last_second).await;
    poll_pending(resync.as_mut()).await;
    let (retried, _) = calls.ack("held");
    assert_eq!(retried, first);
}

#[tokio::test(start_paused = true)]
async fn hold_ack_does_not_retry_the_previous_hold_while_the_watch_is_taking_a_book() {
    let (rig, mut calls) = Rig::new();
    let callosum = rig.callosum();
    let mut watch = std::pin::pin!(rig.watch(&callosum));
    let mut resync = std::pin::pin!(rig.resync(&callosum));
    rig.book(watch.as_mut(), book(Some("previous"))).await;
    poll_pending(resync.as_mut()).await;
    let (first, reply) = calls.ack("previous");
    reply.send(Err(callosum_unavailable())).unwrap();
    poll_pending(resync.as_mut()).await;

    // The watch has received the replacement frame, but an operation holding serial
    // can keep the watch from entering the store and retiring the previous book.
    let serial = rig.surface.fleet_carrier.serial.lock().await;
    rig.queue(book(Some("replacement"))).await;
    poll_pending(watch.as_mut()).await;
    assert_eq!(
        rig.surface
            .store()
            .fleet_guard_hold_ack()
            .unwrap()
            .unwrap()
            .hold,
        "previous"
    );
    advance(RETRY_INTERVAL).await;
    poll_pending(resync.as_mut()).await;
    calls.quiet();

    drop(serial);
    rig.processed(watch.as_mut()).await;
    poll_pending(resync.as_mut()).await;
    let (replacement, _) = calls.ack("replacement");
    assert_ne!(replacement, first);
}

#[tokio::test(start_paused = true)]
async fn hold_ack_waits_for_a_readable_book_without_clearing_the_standing_hold() {
    let (rig, mut calls) = Rig::new();
    let callosum = rig.callosum();
    let mut watch = std::pin::pin!(rig.watch(&callosum));
    let mut resync = std::pin::pin!(rig.resync(&callosum));
    rig.book(watch.as_mut(), book(Some("held"))).await;
    rig.book(watch.as_mut(), json!({})).await;

    let hold: String = rusqlite::Connection::open(&rig.db)
        .unwrap()
        .query_row("SELECT hold FROM fleet_guard_state", [], |row| row.get(0))
        .unwrap();
    assert_eq!(hold, "held");
    poll_pending(resync.as_mut()).await;
    calls.quiet();

    rig.book(watch.as_mut(), book(Some("held"))).await;
    poll_pending(resync.as_mut()).await;
    calls.ack("held");
}

#[tokio::test(start_paused = true)]
async fn hold_ack_gets_a_new_request_when_the_same_hold_id_ends_and_returns_on_one_watch() {
    let (rig, mut calls) = Rig::new();
    let callosum = rig.callosum();
    let mut watch = std::pin::pin!(rig.watch(&callosum));
    let mut resync = std::pin::pin!(rig.resync(&callosum));
    let held = book(Some("held"));
    rig.book(watch.as_mut(), held.clone()).await;
    poll_pending(resync.as_mut()).await;
    let (first, reply) = calls.ack("held");
    reply.send(Ok(json!({}))).unwrap();
    poll_pending(resync.as_mut()).await;

    // Without a locally selected fleet, there is no request for missed records after the hold ends.
    rig.book(watch.as_mut(), book(None)).await;
    assert!(rig
        .surface
        .store()
        .fleet_guard_hold_ack()
        .unwrap()
        .is_none());
    poll_pending(resync.as_mut()).await;
    calls.quiet();

    rig.book(watch.as_mut(), held).await;
    poll_pending(resync.as_mut()).await;
    let (reopened, _) = calls.ack("held");
    assert_ne!(reopened, first);
}
