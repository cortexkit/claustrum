//! Callosum tombstones through the sharing watch, alongside the fleet routes.

use super::{
    adopt, audit_count, commit_epoch, conn, discard, drop_fleet, entry, epoch_rows, fingerprint,
    hex, import, listed, member, name, open_in, peers, refused, static_key, Pair, Vault, F_A, F_B,
    OTHER,
};
use crate::support::{wait_for_signal, wait_until, Reply, SharedCallosumStandIn, TARGET_MODULE};
use claustrum_daemon::test_access::federation::sharing::{
    run_with_retry_timing_for_test, RetryTimingForTest,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinHandle};

const READ: &str = "callosum.paired_devices_read";
const WATCH: &str = "callosum.paired_devices_watch";

pub(super) fn rows(db: &Connection) -> Vec<(String, String, String, i64)> {
    db.prepare("SELECT fleet, member_id, removal_id, observed_at_ms FROM fleet_removals ORDER BY fleet, member_id, removal_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

pub(super) fn receipts(db: &Connection) -> Vec<(String, String)> {
    db.prepare(
        "SELECT member_id, removal_id FROM fleet_removal_receipts ORDER BY member_id, removal_id",
    )
    .unwrap()
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

fn event(n: usize) -> (String, String) {
    (member(n), format!("account-removal-{n}"))
}

fn data_version(db: &Connection) -> i64 {
    db.query_row("PRAGMA data_version", [], |row| row.get(0))
        .unwrap()
}

fn snapshot(grant_marker: bool, removed: &[usize]) -> Value {
    let fixture: Value = serde_json::from_str(include_str!(
        "../fixtures/callosum/paired-devices/cases.json"
    ))
    .unwrap();
    let name = if grant_marker { "all_classes" } else { "empty" };
    let mut snapshot = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()["reply"]
        .clone();
    // The watching vault is computer 2.
    snapshot["self"]["static_public_key_hex"] = json!(hex::encode(static_key(2)));
    snapshot["tombstones"] = json!(removed
        .iter()
        .map(|n| json!({
            "fingerprint": fingerprint(*n), "removal_id": event(*n).1
        }))
        .collect::<Vec<_>>());
    snapshot
}

struct Observer<'a> {
    callosum: &'a SharedCallosumStandIn,
    vault: &'a Vault,
    db: Connection,
    task: JoinHandle<()>,
    rewatch: mpsc::UnboundedReceiver<RetryTimingForTest>,
}

impl<'a> Observer<'a> {
    async fn start(p: &'a Pair) -> Self {
        p.callosum
            .answer(TARGET_MODULE, READ, Reply::Ok(snapshot(false, &[])));
        p.callosum
            .answer(TARGET_MODULE, WATCH, Reply::Watch(snapshot(false, &[])));
        let (events, rewatch) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_with_retry_timing_for_test(
            Arc::clone(&p.b.store),
            p.b.fixture.outbound.clone(),
            events,
        ));
        wait_until(|| p.callosum.saw_method(WATCH)).await;
        // Set up the vaults and the watch on a running clock. Once paused,
        // wait on each signal separately so socket I/O cannot advance retries
        // and the whole scenario does not share one wall-clock hang guard.
        tokio::time::pause();
        Self {
            callosum: &p.callosum,
            vault: &p.b,
            db: conn(&p.b),
            task,
            rewatch,
        }
    }

    async fn deliver(&self, grant_marker: bool, removed: &[usize]) {
        assert_eq!(
            self.callosum
                .watch_snapshot(Some(snapshot(grant_marker, removed)))
                .await,
            1
        );
    }

    async fn deliver_and_mark(&self, grant_marker: bool, removed: &[usize]) {
        // The watch reconciles grants after trying removals, even on a removal
        // write failure. A grant change acknowledges the attempt on a live watch.
        let expected = if grant_marker { 4 } else { 0 };
        assert_ne!(
            self.vault.store.list_member_grants().unwrap().len(),
            expected
        );
        self.deliver(grant_marker, removed).await;
        wait_until(|| self.vault.store.list_member_grants().unwrap().len() == expected).await;
    }

    async fn replay_then_end(&mut self, removed: &[usize]) {
        let audit = audit_count(self.vault);
        let persisted = (rows(&self.db), receipts(&self.db));
        // The previous delivery's commit can be visible before its write notice
        // arrives. Use the same independent connection to detect new commits
        // from the store pool, regardless of when subscribers are notified.
        let version = data_version(&self.db);
        self.deliver(false, removed).await;
        assert_eq!(self.callosum.watch_snapshot(None).await, 1);
        // A terminal notice is processed after the replay on the same watch. It
        // acknowledges an unchanged snapshot without writing a grant as a marker.
        assert!(matches!(
            wait_for_signal(self.rewatch.recv()).await,
            Some(RetryTimingForTest::Sleeping(_))
        ));
        assert_eq!(
            data_version(&self.db),
            version,
            "replaying a removal snapshot wrote to the store"
        );
        assert_eq!(audit_count(self.vault), audit);
        assert_eq!((rows(&self.db), receipts(&self.db)), persisted);
    }

    async fn reopen(&mut self) {
        let previous = self.watch_count();
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(matches!(
            wait_for_signal(self.rewatch.recv()).await,
            Some(RetryTimingForTest::Woke(_))
        ));
        wait_until(|| self.watch_count() > previous).await;
    }

    fn watch_count(&self) -> usize {
        self.callosum
            .methods("callosum")
            .iter()
            .filter(|method| *method == WATCH)
            .count()
    }

    fn assert_events(&self, expected_rows: &[(&str, usize)], expected_receipts: &[usize]) {
        assert_eq!(
            rows(&self.db)
                .into_iter()
                .map(|(f, m, r, _)| (f, m, r))
                .collect::<Vec<_>>(),
            expected_rows
                .iter()
                .map(|(f, n)| {
                    let (m, r) = event(*n);
                    (f.to_string(), m, r)
                })
                .collect::<Vec<_>>()
        );
        assert_eq!(
            receipts(&self.db),
            expected_receipts
                .iter()
                .map(|n| event(*n))
                .collect::<Vec<_>>()
        );
        assert_eq!(self.audit_removals(), expected_receipts.len());
    }

    fn audit_removals(&self) -> usize {
        self.vault
            .store
            .read_audit(None)
            .unwrap()
            .iter()
            .filter(|row| row.op == "fleet_removal")
            .count()
    }

    fn fail_removal_after(&self, accepted: usize) {
        self.db
            .execute_batch(&format!(
                "CREATE TRIGGER fail_removal_audit BEFORE INSERT ON audit_log
             WHEN NEW.op = 'fleet_removal' AND
             (SELECT count(*) FROM audit_log WHERE op = 'fleet_removal') = {accepted}
             BEGIN SELECT RAISE(ABORT, 'fleet removal audit fault'); END;"
            ))
            .unwrap();
    }

    fn recover(&self) {
        self.db
            .execute_batch("DROP TRIGGER fail_removal_audit")
            .unwrap();
    }

    async fn capture_failed_c(&self) {
        self.fail_removal_after(0);
        self.deliver_and_mark(true, &[3]).await;
        self.assert_events(&[], &[]);
    }

    async fn retry_without_delivery(&self) {
        let watches = self.watch_count();
        // The clock is paused until this point so adoption and drop can precede
        // the retry. Drive the retry timer until the actual write, not a duration.
        wait_for_signal(async {
            while receipts(&self.db).is_empty() {
                tokio::time::advance(Duration::from_secs(60)).await;
            }
        })
        .await;
        assert_eq!(self.watch_count(), watches);
    }
}

impl Drop for Observer<'_> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn joined(label: &str) -> Pair {
    let p = Pair::new(label).await;
    p.start_b(true, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    p.join_a().await;
    p
}

async fn join_a_while_paused(p: &Pair) {
    let wrap = wait_for_signal(p.wrap(&p.a, &p.b)).await;
    wait_for_signal(p.b.ok("fleet.epoch_import", import(&wrap, F_A))).await;
}

#[tokio::test]
async fn removals_block_only_the_fleet_that_observed_them_even_after_drop_and_replay() {
    let p = Pair::new("fleet-route-removal-scope").await;
    let c = Vault::new(p.root.path(), 3, &p.callosum);
    let d = Vault::new(p.root.path(), 4, &p.callosum);
    p.start_b(true, &[&c]).await;
    commit_epoch(&p.a, &p.callosum, &[&c, &d]).await;
    p.join_a().await;
    let mut observer = Observer::start(&p).await;
    observer.deliver(false, &[3]).await;
    wait_until(|| observer.audit_removals() == 1).await;
    observer.assert_events(&[(F_B, 3)], &[3]);
    assert_eq!(
        wait_for_signal(p.b.ok("fleet.epoch_status", json!({}))).await["sealing_blocked_by"],
        json!([member(3)])
    );
    wait_for_signal(adopt(&p.b)).await;
    wait_for_signal(p.wrap(&p.b, &c)).await;
    peers(&p.callosum, &[&p.a, &c, &d]);
    let pending = wait_for_signal(p.b.mint(&[1, 2, 3, 4])).await;
    wait_for_signal(discard(&p.b, &pending)).await;

    wait_for_signal(drop_fleet(&p.b, F_B, true)).await;
    observer.replay_then_end(&[3]).await;
    observer.assert_events(&[], &[3]);
    let sealed = wait_for_signal(p.b.seal()).await;
    wait_for_signal(p.a.open(&sealed)).await;
    observer.reopen().await;
    let audit = audit_count(&p.b);
    observer.deliver(false, &[3, 4]).await;
    wait_until(|| observer.audit_removals() == 2).await;
    observer.assert_events(&[(F_A, 4)], &[3, 4]);
    assert_eq!(audit_count(&p.b), audit + 1);
    assert_eq!(
        wait_for_signal(p.b.ok("fleet.epoch_status", json!({}))).await["sealing_blocked_by"],
        json!([member(4)])
    );
    refused(
        wait_for_signal(p.b.call("fleet.epoch_seal", json!({"aad":"","plaintext":""}))).await,
        "fleet_epoch_unavailable",
        "transient",
    );
    observer.replay_then_end(&[3, 4]).await;
}

#[tokio::test]
async fn peer_view_after_adopt_requires_excluding_only_live_extra_members() {
    let p = Pair::new("fleet-route-adopt-exclusions").await;
    let c = Vault::new(p.root.path(), 3, &p.callosum);
    p.start_b(true, &[&c]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    p.join_a().await;
    adopt(&p.b).await;
    peers(&p.callosum, &[&p.a, &c]);
    let included = json!({"members":[member(1),member(2)]});
    let excluded = json!({"members":[member(1),member(2)],"excluded":[member(3)]});
    refused(
        p.b.call("fleet.epoch_mint", included.clone()).await,
        "fleet_members_mismatch",
        "permanent",
    );
    let pending = p.b.ok("fleet.epoch_mint", excluded.clone()).await;
    assert_eq!(pending["epoch"], 2);
    discard(&p.b, &pending).await;

    let observer = Observer::start(&p).await;
    observer.deliver(false, &[3]).await;
    wait_until(|| observer.audit_removals() == 1).await;
    observer.assert_events(&[(F_A, 3)], &[3]);
    refused(
        wait_for_signal(p.b.call("fleet.epoch_mint", excluded)).await,
        "fleet_members_mismatch",
        "permanent",
    );
    assert_eq!(
        wait_for_signal(p.b.ok("fleet.epoch_mint", included)).await["epoch"],
        2
    );
}

#[tokio::test]
async fn naming_removal_only_vault_is_replay_safe_and_adopt_keeps_the_old_scope() {
    let p = Pair::new("fleet-route-removal-only").await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    let wrap = p.wrap(&p.a, &p.b).await;
    let mut observer = Observer::start(&p).await;
    observer.deliver(false, &[3]).await;
    wait_until(|| observer.audit_removals() == 1).await;
    observer.assert_events(&[("", 3)], &[3]);
    let before = rows(&observer.db);
    let watches = observer.watch_count();
    wait_for_signal(name(&p.b, F_B)).await;
    // Naming the group makes the vault read the roster again and open a new watch.
    wait_until(|| observer.watch_count() > watches).await;
    observer.assert_events(&[(F_B, 3)], &[3]);
    assert_eq!(rows(&observer.db)[0].3, before[0].3);
    observer.replay_then_end(&[3]).await;

    wait_for_signal(p.b.ok("fleet.epoch_import", import(&wrap, F_A))).await;
    wait_for_signal(adopt(&p.b)).await;
    wait_for_signal(listed(
        &p.b,
        Some(F_A),
        &[entry(Some(F_A), Some(1), &[1]), entry(Some(F_B), None, &[])],
    ))
    .await;
    refused(
        wait_for_signal(p.b.call("fleet.epoch_import", import(&wrap, OTHER))).await,
        "fleet_epoch_capacity",
        "permanent",
    );
    wait_for_signal(drop_fleet(&p.b, F_B, true)).await;
    observer.assert_events(&[], &[3]);
    wait_for_signal(listed(&p.b, Some(F_A), &[entry(Some(F_A), Some(1), &[1])])).await;
}

#[tokio::test]
async fn declining_the_join_leaves_b_rows_removals_and_records_unchanged() {
    let p = Pair::new("fleet-route-decline").await;
    let original = p.start_b(true, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    let a_record = p.a.seal().await;
    let observer = Observer::start(&p).await;
    observer.deliver(false, &[3]).await;
    wait_until(|| observer.audit_removals() == 1).await;
    let before = epoch_rows(&observer.db, F_B);
    let removals = rows(&observer.db);
    join_a_while_paused(&p).await;
    wait_for_signal(open_in(&p.b, &a_record, F_A)).await;
    wait_for_signal(drop_fleet(&p.b, F_A, true)).await;
    assert!(epoch_rows(&observer.db, F_A).is_empty());
    assert!(
        epoch_rows(&observer.db, F_B) == before,
        "decline changed B's epochs"
    );
    assert_eq!(rows(&observer.db), removals);
    observer.assert_events(&[(F_B, 3)], &[3]);
    wait_for_signal(listed(&p.b, Some(F_B), &[entry(Some(F_B), Some(1), &[1])])).await;
    wait_for_signal(p.b.open(&original)).await;
    let sealed = wait_for_signal(p.b.seal()).await;
    assert_eq!(sealed["epoch"], original["epoch"]);
    wait_for_signal(open_in(&p.b, &sealed, F_B)).await;
}

async fn retry_after_adopt(drop_old: bool) {
    let p = joined(if drop_old {
        "retry-dropped-fleet"
    } else {
        "retry-held-fleet"
    })
    .await;
    let observer = Observer::start(&p).await;
    observer.capture_failed_c().await;
    wait_for_signal(adopt(&p.b)).await;
    if drop_old {
        wait_for_signal(drop_fleet(&p.b, F_B, true)).await;
    }
    observer.recover();
    observer.retry_without_delivery().await;
    if drop_old {
        observer.assert_events(&[], &[3]);
        wait_for_signal(listed(&p.b, Some(F_A), &[entry(Some(F_A), Some(1), &[1])])).await;
        assert!(epoch_rows(&observer.db, F_B).is_empty());
    } else {
        observer.assert_events(&[(F_B, 3)], &[3]);
    }
}

#[tokio::test]
async fn queued_retry_after_adopt_records_under_the_held_fleet() {
    retry_after_adopt(false).await;
}

#[tokio::test]
async fn queued_retry_after_drop_records_only_a_receipt() {
    retry_after_adopt(true).await;
}

#[tokio::test]
async fn a_fresh_delivery_before_the_timer_keeps_the_original_capture() {
    let p = joined("fleet-route-fresh-retry").await;
    let mut observer = Observer::start(&p).await;
    observer.capture_failed_c().await;
    wait_for_signal(adopt(&p.b)).await;
    observer.recover();
    observer.deliver_and_mark(false, &[3]).await;
    observer.assert_events(&[(F_B, 3)], &[3]);
    observer.replay_then_end(&[3]).await;
}

#[tokio::test]
async fn fresh_mixed_delivery_is_atomic_across_the_original_and_new_capture() {
    mixed_delivery(false).await;
}

#[tokio::test]
async fn failing_the_second_mixed_removal_audit_rolls_back_both_rows_and_receipts() {
    mixed_delivery(true).await;
}

async fn mixed_delivery(fail_d: bool) {
    let p = joined(if fail_d {
        "fleet-route-mixed-fault"
    } else {
        "fleet-route-mixed"
    })
    .await;
    let mut observer = Observer::start(&p).await;
    observer.capture_failed_c().await;
    wait_for_signal(adopt(&p.b)).await;
    observer.recover();
    if fail_d {
        // The watch sorts by member id, so member 3 is processed before member 4.
        // Fail the second audit to catch a partial commit of the first removal.
        observer.fail_removal_after(1);
        observer.deliver_and_mark(false, &[3, 4]).await;
        observer.assert_events(&[], &[]);
        observer.recover();
        let audit = audit_count(&p.b);
        observer.deliver(false, &[3, 4]).await;
        wait_until(|| observer.audit_removals() == 2).await;
        assert_eq!(audit_count(&p.b), audit + 2);
    } else {
        observer.deliver_and_mark(false, &[3, 4]).await;
    }
    observer.assert_events(&[(F_A, 4), (F_B, 3)], &[3, 4]);
    observer.replay_then_end(&[3, 4]).await;
}

async fn retry_after_naming(adopt_before_retry: bool) {
    let p = Pair::new(if adopt_before_retry {
        "retry-named-then-adopted"
    } else {
        "retry-named"
    })
    .await;
    p.start_b(false, &[]).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    let observer = Observer::start(&p).await;
    observer.capture_failed_c().await;
    let watches = observer.watch_count();
    wait_for_signal(name(&p.b, F_B)).await;
    // Once it has a group, the vault reads the roster again on a new watch. It has to be open
    // before the retry, which counts the watches to show that it needed none.
    wait_until(|| observer.watch_count() > watches).await;
    if adopt_before_retry {
        join_a_while_paused(&p).await;
        wait_for_signal(adopt(&p.b)).await;
    }
    observer.recover();
    observer.retry_without_delivery().await;
    observer.assert_events(&[(F_B, 3)], &[3]);
}

#[tokio::test]
async fn queued_unnamed_capture_follows_naming() {
    retry_after_naming(false).await;
}

#[tokio::test]
async fn queued_unnamed_capture_follows_naming_even_after_adopt() {
    retry_after_naming(true).await;
}

#[tokio::test]
async fn a_dropped_then_reimported_fleet_does_not_restore_removals_on_replay() {
    let p = Pair::new("fleet-route-reimport").await;
    let c = Vault::new(p.root.path(), 3, &p.callosum);
    let d = Vault::new(p.root.path(), 4, &p.callosum);
    let b_record = p.start_b(true, &[&c]).await;
    let wrap = p.wrap(&p.b, &d).await;
    d.ok("fleet.epoch_import", wrap).await;
    commit_epoch(&p.a, &p.callosum, &[]).await;
    p.join_a().await;
    let mut observer = Observer::start(&p).await;
    observer.deliver(false, &[3]).await;
    wait_until(|| observer.audit_removals() == 1).await;
    observer.assert_events(&[(F_B, 3)], &[3]);
    wait_for_signal(adopt(&p.b)).await;
    wait_for_signal(drop_fleet(&p.b, F_B, true)).await;
    let restore = wait_for_signal(p.wrap(&d, &p.b)).await;
    wait_for_signal(p.b.ok("fleet.epoch_import", import(&restore, F_B))).await;
    wait_for_signal(open_in(&p.b, &b_record, F_B)).await;
    observer.replay_then_end(&[3]).await;
    observer.assert_events(&[], &[3]);
}
