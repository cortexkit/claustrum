//! A login served to another computer is renewed before its token ends. These tests hold
//! who may start that renewal, what other reads get while it runs, and what a failure
//! leaves behind.
//!
//! Where a read must not wait, the clock is paused and the read has a second: a read that
//! waits after all fails at once instead of hanging.

use std::time::Duration;

use super::*;
use crate::engine::{GetWithRefreshStatus, EARLY_RENEWAL_MIN_AGE_MS};
use crate::store::RecordState;

const ID: &str = "oauth:stub";
const SIX_MINUTES_MS: i64 = 360_000;
const TEN_MINUTES_MS: i64 = 600_000;

fn six_minutes_left() -> VaultRecord {
    let mut record = stale_oauth_record();
    record.oauth.as_mut().unwrap().expires_at_ms = Some(now_ms() + SIX_MINUTES_MS);
    record
}

struct Rig {
    _root: TestTempDir,
    engine: RefreshEngine,
    calls: Arc<AtomicUsize>,
    written_at_ms: i64,
    clock: Arc<AtomicI64>,
}

impl Rig {
    /// A login with six minutes left whose token was stored ten minutes ago, so an early
    /// renewal is due.
    fn new(adapter: StubAdapter) -> Self {
        let (root, descriptor) = tmp_descriptor();
        let store = open_store(&descriptor, 155);
        store.create(ID, &six_minutes_left()).unwrap();
        let written_at_ms = written_at(&store, ID);
        let clock = Arc::new(AtomicI64::new(written_at_ms + TEN_MINUTES_MS));
        let (engine, calls) = engine(store, adapter);
        Self {
            _root: root,
            engine: engine.with_clock(pinned_clock(&clock)),
            calls,
            written_at_ms,
            clock,
        }
    }

    /// The same login with a provider that answers only when the gate is released.
    fn paused(fail: Option<&'static str>) -> (Self, ProviderGate) {
        let gate = ProviderGate::default();
        let mut adapter = StubAdapter::new("stub");
        adapter.fail = fail;
        adapter.paused = Some(gate.clone());
        (Self::new(adapter), gate)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    async fn renew_ahead(&self) {
        let incarnation = self.engine.store().credential_incarnation(ID).unwrap();
        self.engine.renew_ahead(ID, &incarnation).await;
    }

    /// Start an early renewal and wait until the provider has been asked.
    async fn renewing(&self, gate: &ProviderGate) -> tokio::task::JoinHandle<()> {
        let engine = self.engine.clone();
        let incarnation = engine.store().credential_incarnation(ID).unwrap();
        let mut renewal = tokio::spawn(async move {
            engine.renew_ahead(ID, &incarnation).await;
        });
        reached(gate.entered.notified(), &mut renewal).await;
        assert!(self.engine.store().read_intent(ID).unwrap().is_some());
        renewal
    }

    /// A read that must be answered without waiting for the provider.
    async fn read_at_once(&self, min_ttl_ms: Option<i64>) -> GetWithRefreshStatus {
        at_once(self.engine.get_with_refresh_status(ID, min_ttl_ms, false))
            .await
            .unwrap()
    }

    /// The stored login is exactly as it was: the old token, active, no open intent.
    fn assert_untouched(&self, why: &str) {
        let stored = self.engine.store().get(ID).unwrap();
        assert_eq!(stored.payload.expose(), b"old-access", "{why}");
        assert_eq!(stored.record_version, 1, "{why}");
        assert!(
            self.engine.store().read_intent(ID).unwrap().is_none(),
            "{why}"
        );
    }
}

async fn at_once<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(1), future)
        .await
        .expect("it waited for the provider")
}

/// The result of a background task. The limit is past every wait inside the engine, and the
/// paused clock reaches it at once when the task is stuck.
async fn finished<T>(task: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("the task is stuck")
        .expect("the task panicked")
}

/// A check of the fixture: it must not wait for a provider that is never asked.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "the task ended before it got there")]
async fn a_renewal_that_does_not_start_fails_its_test_at_once() {
    let (rig, gate) = Rig::paused(None);
    rig.clock.store(rig.written_at_ms, Ordering::SeqCst);
    rig.renewing(&gate).await.abort();
}

#[tokio::test]
async fn a_token_ending_in_six_minutes_is_renewed_before_a_read_needs_it() {
    let rig = Rig::new(StubAdapter::new("stub"));
    let served = rig.engine.get(ID, None, false).await.unwrap();
    assert_eq!(rig.calls(), 0, "a read alone does not renew it");
    assert!(rig.engine.ends_soon(&served));

    rig.renew_ahead().await;
    assert_eq!(rig.calls(), 1);
    let renewed = rig.engine.get(ID, None, false).await.unwrap();
    assert_eq!(renewed.payload.expose(), b"refreshed-access");
    assert_eq!(renewed.record_version, 2);
    assert!(!rig.engine.ends_soon(&renewed));
    assert_eq!(rig.calls(), 1);
}

#[tokio::test]
async fn a_token_stored_less_than_a_minute_ago_is_not_renewed_early() {
    let rig = Rig::new(StubAdapter::new("stub"));
    // A negative age is a clock that was set back after the token was stored.
    for age_ms in [-1, 0, EARLY_RENEWAL_MIN_AGE_MS - 1] {
        rig.clock
            .store(rig.written_at_ms + age_ms, Ordering::SeqCst);
        rig.renew_ahead().await;
        assert_eq!(rig.calls(), 0, "{age_ms}");
        rig.assert_untouched(&age_ms.to_string());
    }
    rig.clock.store(
        rig.written_at_ms + EARLY_RENEWAL_MIN_AGE_MS,
        Ordering::SeqCst,
    );
    rig.renew_ahead().await;
    assert_eq!(rig.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_second_early_renewal_does_not_start_while_one_runs() {
    for fail in [None, Some("transport")] {
        let (rig, gate) = Rig::paused(fail);
        let first = rig.renewing(&gate).await;
        at_once(rig.renew_ahead()).await;
        assert_eq!(rig.calls(), 1, "{fail:?}");
        gate.release.notify_one();
        finished(first).await;
        assert_eq!(rig.calls(), 1, "{fail:?}");
    }
}

/// The answer to the other computer is on its way before the background task runs. Whoever
/// looks in between must not take the renewal for ended.
#[tokio::test]
async fn an_early_renewal_counts_as_begun_before_its_task_has_run() {
    let rig = Rig::new(StubAdapter::new("stub"));
    let incarnation = rig.engine.store().credential_incarnation(ID).unwrap();
    let renewal = rig.engine.renew_ahead(ID, &incarnation);
    assert!(rig.engine.renews_ahead_for_test(ID));
    renewal.await;
    assert!(!rig.engine.renews_ahead_for_test(ID));
    assert_eq!(rig.calls(), 1);

    // A task that is thrown away before it ran doesn't block the next renewal.
    drop(rig.engine.renew_ahead(ID, &incarnation));
    assert!(!rig.engine.renews_ahead_for_test(ID));
}

#[tokio::test(start_paused = true)]
async fn a_read_during_an_early_renewal_gets_the_old_token_at_once() {
    for fail in [None, Some("transport")] {
        let (rig, gate) = Rig::paused(fail);
        let renewal = rig.renewing(&gate).await;
        for min_ttl_ms in [None, Some(60_000)] {
            let served = rig.read_at_once(min_ttl_ms).await;
            assert_eq!(served.record.payload.expose(), b"old-access", "{fail:?}");
            assert_eq!(served.record.record_version, 1, "{fail:?}");
            assert!(!served.refreshed_for_min_ttl, "{fail:?}");
        }
        assert_eq!(rig.calls(), 1, "{fail:?}");
        gate.release.notify_one();
        finished(renewal).await;

        let served = rig.read_at_once(None).await;
        let expected: &[u8] = if fail.is_none() {
            b"refreshed-access"
        } else {
            b"old-access"
        };
        assert_eq!(served.record.payload.expose(), expected, "{fail:?}");
        assert_eq!(rig.calls(), 1, "{fail:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_read_that_needs_a_new_token_joins_the_early_renewal_and_shares_its_result() {
    #[derive(Clone, Copy, Debug)]
    enum Need {
        Forced,
        LongerLife,
        Reported,
    }
    for need in [Need::Forced, Need::LongerLife, Need::Reported] {
        for fail in [None, Some("transport")] {
            let why = format!("{need:?}, {fail:?}");
            let (rig, gate) = Rig::paused(fail);
            let renewal = rig.renewing(&gate).await;
            if matches!(need, Need::Reported) {
                report_stale(rig.engine.store(), ID, 1);
            }
            let (min_ttl_ms, forced) = match need {
                Need::Forced => (None, true),
                Need::LongerLife => (Some(2 * SIX_MINUTES_MS), false),
                Need::Reported => (None, false),
            };
            let (queued, waiting) = tokio::sync::oneshot::channel();
            rig.engine
                .set_before_flight_wait_hook_for_test(move || queued.send(()).unwrap());
            let reader = rig.engine.clone();
            let mut read = tokio::spawn(async move { reader.get(ID, min_ttl_ms, forced).await });
            reached(async { waiting.await.unwrap() }, &mut read).await;
            gate.release.notify_one();
            finished(renewal).await;

            // A read that asked the provider itself would wait here for another release.
            let read = finished(read).await;
            if fail.is_some() {
                assert_transport_failure(read);
            } else {
                let read = read.unwrap();
                assert_eq!(read.payload.expose(), b"refreshed-access", "{why}");
                assert_eq!(read.record_version, 2, "{why}");
            }
            assert_eq!(rig.calls(), 1, "{why}");
        }
    }
}

/// Only an early renewal lets a read pass: it alone is known to have started while the
/// token had minutes left.
#[tokio::test(start_paused = true)]
async fn a_read_during_a_forced_renewal_still_waits_for_it() {
    let (rig, gate) = Rig::paused(None);
    let mut forced = {
        let engine = rig.engine.clone();
        tokio::spawn(async move { engine.get(ID, None, true).await })
    };
    reached(gate.entered.notified(), &mut forced).await;
    // Returns only once the read has queued.
    let read = queue_get_for_refresh(&rig.engine, ID).await;
    gate.release.notify_one();
    finished(forced).await.unwrap();
    assert_eq!(finished(read).await.unwrap().record_version, 2);
    assert_eq!(rig.calls(), 1);
}

#[tokio::test]
async fn a_failed_early_renewal_keeps_the_token_and_adds_no_pause() {
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("transport");
    let rig = Rig::new(adapter);
    for attempt in 1..=2 {
        rig.renew_ahead().await;
        assert_eq!(rig.calls(), attempt, "the next early renewal tries again");
        rig.assert_untouched("a failed early renewal");
        let served = rig.engine.get(ID, None, false).await.unwrap();
        assert_eq!(served.payload.expose(), b"old-access");
        assert_eq!(rig.calls(), attempt, "the read itself needs no provider");
    }
}

#[tokio::test]
async fn a_login_whose_grant_was_refused_is_not_renewed_early_again() {
    let mut adapter = StubAdapter::new("stub");
    adapter.fail = Some("invalid_grant");
    let rig = Rig::new(adapter);
    rig.renew_ahead().await;
    assert_eq!(rig.calls(), 1);
    assert_eq!(
        rig.engine.store().meta(ID).unwrap().state,
        RecordState::NeedsReauth
    );
    rig.renew_ahead().await;
    assert_eq!(rig.calls(), 1);
}

/// An MCP server answers with success but without usable tokens. It may have used up the old
/// refresh token, so the MCP adapter takes this for a refusal for good.
#[tokio::test]
async fn an_mcp_login_ends_at_an_early_renewal_with_an_unusable_success() {
    const MCP_ID: &str = "oauth:notion:work";
    let (_root, descriptor) = tmp_descriptor();
    let http = Arc::new(crate::refresh_adapters::fixture::FixtureTransport::ok(
        200,
        b"not JSON".to_vec(),
    ));
    let clock = Arc::new(AtomicI64::new(now_ms() + TEN_MINUTES_MS));
    let engine = hosted_mcp_engine(open_store(&descriptor, 157), http.clone())
        .with_clock(pinned_clock(&clock));
    let mut login = engine.store().get(MCP_ID).unwrap();
    login.oauth.as_mut().unwrap().expires_at_ms = Some(now_ms() + SIX_MINUTES_MS);
    engine
        .store()
        .overwrite_unconditional_audited(MCP_ID, &login, AuditCtx::admin(AuditOp::Overwrite))
        .unwrap();
    let served = engine.get(MCP_ID, None, false).await.unwrap();
    assert_eq!(served.payload.expose(), b"old-access");

    let incarnation = engine.store().credential_incarnation(MCP_ID).unwrap();
    engine.renew_ahead(MCP_ID, &incarnation).await;
    assert_eq!(
        engine.store().meta(MCP_ID).unwrap().state,
        RecordState::NeedsReauth
    );
    assert!(matches!(
        engine.get(MCP_ID, None, false).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(http.requests().len(), 1);
}

/// Neither a call to a provider nor any change, even when the token has already ended:
/// ending such a login is left to a read.
#[tokio::test]
async fn a_login_that_cannot_be_renewed_is_left_alone() {
    let (_root, descriptor) = tmp_descriptor();
    let store = open_store(&descriptor, 156);
    let mut logins = vec![(
        "apikey:static".to_owned(),
        VaultRecord::new_static(
            crate::record::CredentialKind::ApiKey,
            "test",
            b"key".to_vec(),
            None,
        ),
    )];
    for (age, expires_at_ms) in [("ending", now_ms() + SIX_MINUTES_MS), ("ended", 0)] {
        logins.push((
            format!("oauth:anthropic:{age}"),
            long_lived_anthropic_record(expires_at_ms),
        ));
        for adapter in ["mcp", "devin", "digitalocean"] {
            let mut record = stale_oauth_record();
            record.refresh_adapter = Some(adapter.into());
            record.expires_at_ms = Some(expires_at_ms);
            let oauth = record.oauth.as_mut().unwrap();
            oauth.expires_at_ms = Some(expires_at_ms);
            if adapter == "mcp" {
                record.resource = Some("https://mcp.example.test/mcp".into());
                oauth.refresh_token = String::new().into();
            }
            logins.push((format!("oauth:{adapter}:{age}"), record));
        }
    }
    for (id, record) in &logins {
        store.create(id, record).unwrap();
    }
    let clock = Arc::new(AtomicI64::new(now_ms() + TEN_MINUTES_MS));
    let engine = RefreshEngine::new(
        Arc::new(store),
        crate::refresh_adapters::registered_refresh_adapters(Default::default()),
        Arc::new(NoHttp),
    )
    .with_clock(pinned_clock(&clock));
    for (id, record) in &logins {
        let incarnation = engine.store().credential_incarnation(id).unwrap();
        engine.renew_ahead(id, &incarnation).await;
        assert_eq!(&engine.store().get(id).unwrap(), record, "{id}");
        assert!(engine.store().read_intent(id).unwrap().is_none(), "{id}");
    }
    // A try that reached an adapter would have failed for want of a network and been noted.
    assert!(engine.store().recent_auth_events(10).unwrap().is_empty());
}

/// Some providers end the old access token when they issue the new one. A program that got
/// the old token a moment before then reports it as refused.
#[tokio::test(start_paused = true)]
async fn a_late_report_of_the_old_token_leaves_the_renewed_one_alone() {
    let (rig, gate) = Rig::paused(None);
    let renewal = rig.renewing(&gate).await;
    let served = rig.read_at_once(None).await.record;
    assert_eq!(served.payload.expose(), b"old-access");
    gate.release.notify_one();
    finished(renewal).await;

    report_stale(rig.engine.store(), ID, served.record_version);
    // The clock stands past the report cooldown, so a marked token would be renewed here.
    let now = rig.read_at_once(None).await;
    assert_eq!(now.record.payload.expose(), b"refreshed-access");
    assert_eq!(now.record.record_version, 2);
    assert_eq!(now.refresh_deferred_until_ms, None);
    assert_eq!(rig.calls(), 1);
}

/// The provider may have taken the old refresh token for good, so once nobody holds the new
/// one the login must not go on being served from the old access token.
#[tokio::test(start_paused = true)]
async fn an_early_renewal_that_could_not_be_saved_ends_the_login() {
    let (rig, gate) = Rig::paused(None);
    refuse_saves(rig.engine.store());
    let renewal = rig.renewing(&gate).await;
    gate.release.notify_one();
    assert_eq!(
        rig.read_at_once(None).await.record.payload.expose(),
        b"old-access",
        "the renewal still holds the new token"
    );
    finished(renewal).await;
    assert!(rig.engine.renewal_lost(ID).unwrap());
    assert!(matches!(
        rig.engine.get(ID, None, false).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    rig.renew_ahead().await;
    assert_eq!(rig.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_stopping_vault_waits_until_an_early_renewal_is_saved() {
    let (rig, gate) = Rig::paused(None);
    let renewal = rig.renewing(&gate).await;
    let mut stopping = std::pin::pin!(rig.engine.finish_renewals(Duration::from_secs(20)));
    tokio::select! {
        biased;
        left = &mut stopping => panic!("it stopped with {left} renewals running"),
        () = std::future::ready(()) => {}
    }
    gate.release.notify_one();
    assert_eq!(stopping.await, 0);
    // Read before the renewal's own task is waited for: the vault would end here.
    let saved = rig.engine.store().get(ID).unwrap();
    assert_eq!(saved.payload.expose(), b"refreshed-access");
    assert_eq!(saved.record_version, 2);
    assert!(rig.engine.store().read_intent(ID).unwrap().is_none());
    finished(renewal).await;
}

#[tokio::test(start_paused = true)]
async fn a_stopping_vault_says_when_its_time_ends_before_an_early_renewal() {
    let (rig, gate) = Rig::paused(None);
    let renewal = rig.renewing(&gate).await;
    assert_eq!(rig.engine.finish_renewals(Duration::from_secs(1)).await, 1);
    // The renewal isn't cut off. If the vault still runs when it ends, it is saved.
    gate.release.notify_one();
    finished(renewal).await;
    assert_eq!(rig.engine.store().get(ID).unwrap().record_version, 2);
}

/// The same login would be renewed by a vault that isn't stopping, as the second engine shows.
#[tokio::test]
async fn a_stopping_vault_starts_no_early_renewal_that_is_due() {
    let rig = Rig::new(StubAdapter::new("stub"));
    assert_eq!(rig.engine.finish_renewals(Duration::from_secs(20)).await, 0);
    rig.renew_ahead().await;
    assert_eq!(rig.calls(), 0);
    rig.assert_untouched("the vault is stopping");

    let adapter = StubAdapter::new("stub");
    let calls = Arc::clone(&adapter.calls);
    let started_again = RefreshEngine::new(
        Arc::clone(rig.engine.store()),
        vec![Arc::new(adapter)],
        Arc::new(NoHttp),
    )
    .with_clock(pinned_clock(&rig.clock));
    let incarnation = started_again.store().credential_incarnation(ID).unwrap();
    started_again.renew_ahead(ID, &incarnation).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(started_again.store().get(ID).unwrap().record_version, 2);
}

/// An early renewal can wait for another change of the login. When the vault stops during
/// that wait, it doesn't wait for this renewal, and the renewal must not start afterwards.
#[tokio::test(start_paused = true)]
async fn an_early_renewal_that_waits_for_its_turn_does_not_start_once_the_vault_stops() {
    let rig = Rig::new(StubAdapter::new("stub"));
    let busy = rig.engine.acquire_admin_lock(ID).await;
    let (queued, waiting) = tokio::sync::oneshot::channel();
    rig.engine
        .set_before_flight_wait_hook_for_test(move || queued.send(()).unwrap());
    let mut renewal = {
        let engine = rig.engine.clone();
        let incarnation = engine.store().credential_incarnation(ID).unwrap();
        tokio::spawn(async move {
            engine.renew_ahead(ID, &incarnation).await;
        })
    };
    reached(async { waiting.await.unwrap() }, &mut renewal).await;
    assert_eq!(rig.engine.finish_renewals(Duration::from_secs(20)).await, 0);
    drop(busy);
    finished(renewal).await;
    assert_eq!(rig.calls(), 0);
    rig.assert_untouched("its turn came after the end");
}
