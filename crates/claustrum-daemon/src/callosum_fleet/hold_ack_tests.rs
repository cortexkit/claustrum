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
        Self::with_revoke_offers(None)
    }

    fn with_revoke_offers(offers: Option<mpsc::UnboundedSender<(Value, Reply)>>) -> (Self, Calls) {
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
            REVOKE_SIGN => {
                let (reply, result) = oneshot::channel();
                offers
                    .as_ref()
                    .unwrap()
                    .send((call.request["params"]["record"].clone(), reply))
                    .unwrap();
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

const OFFER_FLEET_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OFFER_OTHER_COMPUTER: &str = "0000000000000000000000000000000b";

struct OfferRig {
    rig: Rig,
    calls: mpsc::UnboundedReceiver<(Value, Reply)>,
    offers: RevokeOffers,
}

impl OfferRig {
    fn new() -> Self {
        let (send, calls) = mpsc::unbounded_channel();
        let (rig, _) = Rig::with_revoke_offers(Some(send));
        Self {
            rig,
            calls,
            offers: RevokeOffers::default(),
        }
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.rig.db).unwrap()
    }

    fn machine(&self) -> &str {
        self.rig.surface.fleet_record_guard().unwrap().machine_id()
    }

    fn queue(&self, fleet: &str, index: u8, state: &str, copied: bool) -> String {
        let id = format!("{index:032x}");
        let grant = format!("{index:02x}").repeat(16);
        let machine = if copied {
            OFFER_OTHER_COMPUTER
        } else {
            self.machine()
        };
        let computers = json!([machine]);
        let bytes = serde_json::to_vec(&json!({"cancels":[{"grant_id":grant}], "computers":computers,
            "fleet_id":fleet, "id":id, "issued_at_ms":100, "issuer":"claustrum", "kind":"fleet-revoke/v1"})).unwrap();
        self.db().execute(
            "INSERT INTO fleet_local_revoke_intents (fleet_id, record_id, grant_id, machine_id, issued_at_ms,
                computers, record, record_digest, state, refused)
             VALUES (?1, ?2, ?3, ?4, 100, ?5, ?6, ?7, ?8, ?8 = 'refused')",
            rusqlite::params![fleet, id, grant, machine, computers.to_string(), &bytes,
                super::super::tests::fingerprint(&bytes), state],
        ).unwrap();
        id
    }

    fn refused_off_target(&self, fleet: &str, index: u8) -> String {
        let id = format!("{index:032x}");
        let grant = format!("{index:02x}").repeat(16);
        let bytes = serde_json::to_vec(&json!({"cancels":[{"grant_id":grant}], "computers":"fleet",
            "fleet_id":fleet, "id":id, "issued_at_ms":100, "issuer":"claustrum", "kind":"fleet-revoke/v1"})).unwrap();
        self.db()
            .execute(
                "INSERT INTO fleet_secret_off_target_removal_intents
             (fleet_id, record_id, grant_id, target_computer_id, record, record_digest, refused)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                rusqlite::params![
                    fleet,
                    id,
                    grant,
                    OFFER_OTHER_COMPUTER,
                    &bytes,
                    super::super::tests::fingerprint(&bytes)
                ],
            )
            .unwrap();
        id
    }

    fn reopen_request(&self, id: &str) {
        self.db()
            .execute(
                "UPDATE fleet_secret_off_target_removal_intents
            SET open_request = 'operator-request' WHERE record_id = ?1",
                [id],
            )
            .unwrap();
    }

    fn request_result(&self, id: &str) -> (bool, Option<String>) {
        self.db()
            .query_row(
                "SELECT open_request IS NOT NULL, latest_offer_result
            FROM fleet_secret_off_target_removal_intents WHERE record_id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    }

    async fn pass(&mut self) -> Option<Instant> {
        let surface = &self.rig.surface;
        surface
            .fleet_carrier
            .send_revokes(
                surface.store(),
                surface.fleet_record_guard().unwrap().machine_id(),
                &self.rig.callosum(),
                &mut self.offers,
                RETRY_INTERVAL,
            )
            .await
            .unwrap()
    }

    fn next(&mut self, id: &str) -> (Value, Reply) {
        let (record, reply) = self.calls.try_recv().expect("expected a removal offer");
        assert_eq!(record["id"], id);
        (record, reply)
    }

    fn quiet(&mut self) {
        assert!(self.calls.try_recv().is_err(), "unexpected removal offer");
    }

    async fn finish(&mut self) {
        let (offer, result) = poll_fn(|cx| match self.offers.poll_reply(cx) {
            Poll::Ready(value) => Poll::Ready(value),
            Poll::Pending => panic!("the reply should be ready"),
        })
        .await;
        self.rig
            .surface
            .fleet_carrier
            .finish_revoke_offer(
                self.rig.surface.store(),
                &mut self.offers,
                offer,
                result,
                RETRY_INTERVAL,
            )
            .await;
    }

    async fn book(&self, fleet: Option<Value>, hold: Option<&str>) {
        let callosum = self.rig.callosum();
        self.rig
            .surface
            .fleet_carrier
            .observe_book(
                &self.rig.surface,
                &callosum,
                &resync_book(fleet, "M", hold),
                RETRY_INTERVAL,
            )
            .await;
    }

    fn result(&self, id: &str) -> (bool, Option<String>) {
        self.db().query_row("SELECT refused, latest_offer_result FROM fleet_local_revoke_intents WHERE record_id = ?1",
            [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    }
}

fn accepted_offer(id: &str) -> Result<Value, OutboundError> {
    Ok(json!({"queued": true, "record_id": id}))
}

fn refused_offer() -> Result<Value, OutboundError> {
    Err(OutboundError::ModuleRefused {
        code: "fed_bad_request".into(),
        message: "".into(),
        refusal: None,
    })
}

#[tokio::test(start_paused = true)]
async fn hold_offers_wait_for_the_watch_to_name_the_fleet_and_stop_when_it_closes() {
    let mut t = OfferRig::new();
    let store = t.rig.surface.store().clone();
    store.fleet_name_current(FLEET).unwrap();
    let carrier = &t.rig.surface.fleet_carrier;
    carrier.revoke_watch_opened().await;
    t.book(Some(json!(FLEET)), Some("held")).await;
    carrier.revoke_watch().end();
    store.fleet_guard_watch_ended(false);

    let id = t.queue(FLEET, 10, "accepted", false);
    t.pass().await;
    t.quiet();

    t.rig.surface.fleet_carrier.revoke_watch_opened().await;
    t.book(None, Some("held")).await;
    let (fleet, hold, _) = store.fleet_revoke_scope().unwrap();
    assert_eq!(fleet, FLEET);
    let hold = hold.unwrap();
    assert_eq!(hold.id, "held");
    assert_eq!(hold.fleet.as_deref(), Some(FLEET));
    t.pass().await;
    t.quiet();

    t.book(Some(json!(FLEET)), Some("held")).await;
    t.pass().await;
    let _ = t.next(&id);
    t.quiet();
}

#[tokio::test(start_paused = true)]
async fn a_request_answered_in_a_hold_is_not_offered_again_when_the_hold_ends() {
    let mut t = OfferRig::new();
    t.rig.surface.store().fleet_name_current(FLEET).unwrap();
    t.rig.surface.fleet_carrier.revoke_watch_opened().await;
    t.book(Some(json!(FLEET)), Some("held")).await;
    let id = t.refused_off_target(FLEET, 10);
    t.reopen_request(&id);

    t.pass().await;
    t.next(&id).1.send(accepted_offer(&id)).unwrap();
    t.finish().await;
    assert_eq!(t.request_result(&id), (true, Some("accepted".into())));

    t.book(Some(json!(FLEET)), None).await;
    assert!(t
        .rig
        .surface
        .store()
        .fleet_revoke_scope()
        .unwrap()
        .1
        .is_none());
    t.pass().await;
    t.quiet();
}

#[test]
fn a_new_watch_opening_drops_answers_from_the_previous_opening() {
    let mut watch = RevokeWatch::default();
    let mut ledger = RevokeLedger::default();
    let answer = |watch: &RevokeWatch| {
        let round = watch.view((FLEET.into(), None, 0)).round;
        OfferKey::new(&round, "removal", Some("operator-request"))
    };

    watch.open();
    let old = answer(&watch);
    ledger.answered(old.clone(), true);
    watch.end();
    watch.open();
    let current = answer(&watch);
    ledger.answered(current.clone(), true);
    ledger.keep_opening(watch.opening);

    // The opening already separates offers; pruning also keeps old answers from accumulating.
    assert!(!ledger.answered.contains(&old));
    assert!(ledger.answered.contains(&current));
}

#[tokio::test(start_paused = true)]
async fn revoke_offer_rounds_repeat_only_unanswered_removals_and_include_new_lower_ids() {
    let mut t = OfferRig::new();
    t.rig.surface.store().fleet_name_current(FLEET).unwrap();
    t.rig.surface.fleet_carrier.revoke_watch_opened().await;
    let accepted = t.queue(FLEET, 10, "accepted", false);
    let refused = t.queue(FLEET, 20, "refused", true);
    t.book(None, Some("held")).await;
    let reopen = t.refused_off_target(FLEET, 30);
    t.reopen_request(&reopen);
    t.pass().await;
    t.quiet();

    t.book(Some(json!(FLEET)), Some("held")).await;
    t.pass().await;
    let (_, first) = t.next(&accepted);
    let (copied, second) = t.next(&refused);
    let (_, reopen_reply) = t.next(&reopen);
    assert_eq!(copied["computers"], json!([OFFER_OTHER_COMPUTER]));
    first.send(accepted_offer(&accepted)).unwrap();
    t.finish().await;
    second.send(refused_offer()).unwrap();
    t.finish().await;
    reopen_reply.send(refused_offer()).unwrap();
    t.finish().await;
    assert_eq!(t.request_result(&reopen), (false, Some("refused".into())));

    let lower = t.queue(FLEET, 3, "unsent", false);
    t.pass().await;
    let (_, unanswered) = t.next(&lower);
    t.quiet();
    unanswered.send(Err(callosum_unavailable())).unwrap();
    t.finish().await;
    t.pass().await;
    t.quiet();
    advance(RETRY_INTERVAL).await;
    t.pass().await;
    let (_, lower_reply) = t.next(&lower);
    lower_reply.send(accepted_offer(&lower)).unwrap();
    t.finish().await;
    advance(RETRY_INTERVAL * 100).await;
    t.pass().await;
    t.quiet();

    t.rig.surface.fleet_carrier.revoke_watch_opened().await;
    t.pass().await;
    t.quiet();
    t.book(Some(json!(FLEET)), Some("held")).await;
    t.pass().await;
    let (_, low) = t.next(&lower);
    let (_, later_acceptance) = t.next(&accepted);
    let (_, later_refusal) = t.next(&refused);
    low.send(accepted_offer(&lower)).unwrap();
    t.finish().await;
    t.next(&reopen).1.send(refused_offer()).unwrap();
    t.finish().await;
    t.quiet();

    t.book(Some(json!(FLEET)), Some("next")).await;
    t.pass().await;
    t.next(&lower).1.send(accepted_offer(&lower)).unwrap();
    let (_, new_attempt) = t.next(&accepted);
    t.next(&refused).1.send(refused_offer()).unwrap();
    t.next(&reopen).1.send(refused_offer()).unwrap();
    later_refusal.send(refused_offer()).unwrap();
    later_acceptance.send(accepted_offer(&accepted)).unwrap();
    new_attempt.send(Err(callosum_unavailable())).unwrap();
    for _ in 0..6 {
        t.finish().await;
    }
    advance(RETRY_INTERVAL).await;
    t.pass().await;
    let _ = t.next(&accepted);
    t.quiet();
}

#[tokio::test(start_paused = true)]
async fn revoke_offer_rounds_suspend_on_null_resume_and_follow_adoption_on_the_same_opening() {
    let mut t = OfferRig::new();
    t.rig.surface.store().fleet_name_current(FLEET).unwrap();
    t.rig.surface.fleet_carrier.revoke_watch_opened().await;
    let a = t.queue(FLEET, 10, "accepted", false);
    let unanswered = t.queue(FLEET, 11, "refused", false);
    let b = t.queue(OFFER_FLEET_B, 20, "refused", false);
    t.book(Some(json!(FLEET)), Some("held")).await;
    t.pass().await;
    t.next(&a).1.send(accepted_offer(&a)).unwrap();
    t.next(&unanswered)
        .1
        .send(Err(callosum_unavailable()))
        .unwrap();
    t.finish().await;
    t.finish().await;

    t.book(Some(Value::Null), Some("held")).await;
    advance(RETRY_INTERVAL * 10).await;
    t.pass().await;
    t.quiet();
    t.book(Some(json!(FLEET)), Some("held")).await;
    let reopen = t.refused_off_target(FLEET, 13);
    t.reopen_request(&reopen);
    t.pass().await;
    let (_, old_a) = t.next(&unanswered);
    let (_, stale_refusal) = t.next(&reopen);
    t.quiet();

    t.book(Some(json!(OFFER_FLEET_B)), Some("held")).await;
    t.pass().await;
    t.quiet();
    let myself = format!("fed-computer:{}", t.machine());
    t.db().execute("INSERT INTO settings (name, value, updated_at_ms)
        VALUES ('federation.self_member', ?1, 0) ON CONFLICT(name) DO UPDATE SET value = excluded.value", [&myself]).unwrap();
    t.db().execute("INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
        VALUES (?1, 1, x'00', ?2, json_array(?2), 'current', 1)", [OFFER_FLEET_B, &myself]).unwrap();
    assert!(
        t.rig
            .surface
            .store()
            .fleet_adopt(OFFER_FLEET_B)
            .unwrap()
            .adopted
    );
    old_a.send(accepted_offer(&unanswered)).unwrap();
    stale_refusal.send(refused_offer()).unwrap();
    t.finish().await;
    t.finish().await;
    assert_eq!(t.result(&unanswered), (true, Some("accepted".into())));
    assert_eq!(t.request_result(&reopen), (true, None));
    t.pass().await;
    let (_, offer) = t.next(&b);
    t.quiet();
    t.book(Some(json!(OFFER_FLEET_B)), None).await;
    offer.send(Err(callosum_unavailable())).unwrap();
    t.finish().await;
    advance(RETRY_INTERVAL * 10).await;
    t.pass().await;
    t.quiet();
}

#[tokio::test(start_paused = true)]
async fn revoke_offer_rounds_keep_a_reopened_request_open_after_an_automatic_refusal() {
    for (held, old_first) in [(true, true), (true, false), (false, false)] {
        let mut t = OfferRig::new();
        t.rig.surface.store().fleet_name_current(FLEET).unwrap();
        t.rig.surface.fleet_carrier.revoke_watch_opened().await;
        let hold = held.then_some("held");
        t.book(Some(json!(FLEET)), hold).await;
        let id = t.refused_off_target(FLEET, 10);
        t.pass().await;
        let old = if held {
            Some(t.next(&id).1)
        } else {
            t.quiet();
            None
        };

        t.reopen_request(&id);
        t.pass().await;
        let (_, new) = t.next(&id);
        if old_first {
            old.unwrap().send(refused_offer()).unwrap();
            t.finish().await;
            assert!(t.request_result(&id).0);
            new.send(accepted_offer(&id)).unwrap();
            t.finish().await;
        } else {
            new.send(accepted_offer(&id)).unwrap();
            t.finish().await;
            if let Some(old) = old {
                old.send(refused_offer()).unwrap();
                t.finish().await;
            }
        }
        assert!(t.request_result(&id).0);
        advance(RETRY_INTERVAL * 2).await;
        t.pass().await;
        t.quiet();

        t.rig.surface.fleet_carrier.revoke_watch_opened().await;
        t.book(Some(json!(FLEET)), hold).await;
        t.pass().await;
        t.next(&id).1.send(refused_offer()).unwrap();
        t.finish().await;
        assert_eq!(t.request_result(&id), (false, Some("refused".into())));
        t.pass().await;
        t.quiet();
    }
}

#[tokio::test(start_paused = true)]
async fn revoke_offer_rounds_do_not_store_refusals_from_a_closed_opening_or_replaced_hold() {
    for replace_hold in [false, true] {
        let mut t = OfferRig::new();
        t.rig.surface.store().fleet_name_current(FLEET).unwrap();
        t.rig.surface.fleet_carrier.revoke_watch_opened().await;
        t.book(Some(json!(FLEET)), Some("held")).await;
        let id = t.refused_off_target(FLEET, 20);
        t.reopen_request(&id);
        t.pass().await;
        let (_, old) = t.next(&id);

        if replace_hold {
            t.book(Some(json!(FLEET)), Some("new-hold")).await;
        } else {
            t.rig.surface.fleet_carrier.revoke_watch().end();
            t.pass().await;
            t.quiet();
            t.rig.surface.fleet_carrier.revoke_watch_opened().await;
            t.book(Some(json!(FLEET)), Some("held")).await;
        }
        t.pass().await;
        let (_, new) = t.next(&id);
        old.send(refused_offer()).unwrap();
        t.finish().await;
        assert_eq!(t.request_result(&id), (true, None));
        new.send(refused_offer()).unwrap();
        t.finish().await;
        assert_eq!(t.request_result(&id), (false, Some("refused".into())));
        t.pass().await;
        t.quiet();
    }
}

#[tokio::test(start_paused = true)]
async fn revoke_offer_rounds_keep_stale_acceptances_as_history_without_overwriting_newer_results() {
    for old_first in [true, false] {
        let mut t = OfferRig::new();
        t.rig.surface.store().fleet_name_current(FLEET).unwrap();
        t.rig.surface.fleet_carrier.revoke_watch_opened().await;
        t.book(Some(json!(FLEET)), Some("held")).await;
        let id = t.queue(FLEET, 10, "unsent", false);
        t.pass().await;
        let (_, old) = t.next(&id);
        t.book(Some(json!(FLEET)), Some("new-hold")).await;
        t.pass().await;
        let (_, new) = t.next(&id);

        if old_first {
            old.send(accepted_offer(&id)).unwrap();
            t.finish().await;
            let state: String = t
                .db()
                .query_row(
                    "SELECT state FROM fleet_local_revoke_intents
                WHERE record_id = ?1",
                    [&id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(state, "unsent");
            assert_eq!(t.result(&id), (false, Some("accepted".into())));
            new.send(refused_offer()).unwrap();
            t.finish().await;
        } else {
            new.send(refused_offer()).unwrap();
            t.finish().await;
            old.send(accepted_offer(&id)).unwrap();
            t.finish().await;
        }
        assert_eq!(t.result(&id), (true, Some("refused".into())));
        t.pass().await;
        t.quiet();
    }
}

#[tokio::test(start_paused = true)]
async fn revoke_offer_rounds_free_a_slot_after_an_unanswered_call_times_out() {
    let mut t = OfferRig::new();
    t.rig.surface.store().fleet_name_current(FLEET).unwrap();
    t.rig.surface.fleet_carrier.revoke_watch_opened().await;
    t.book(Some(json!(FLEET)), Some("held")).await;
    let ids: Vec<_> = (1..=REVOKE_IN_FLIGHT + 1)
        .map(|i| t.queue(FLEET, i as u8, "accepted", false))
        .collect();
    t.pass().await;
    let mut outstanding = Vec::new();
    for id in &ids[..REVOKE_IN_FLIGHT] {
        outstanding.push(t.next(id).1);
    }
    t.quiet();
    advance(CALL_BUDGET).await;
    t.finish().await;
    t.pass().await;
    let ninth = t.next(&ids[REVOKE_IN_FLIGHT]);
    assert!(outstanding[0].is_closed());
    assert!(!ninth.1.is_closed());
    t.quiet();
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
