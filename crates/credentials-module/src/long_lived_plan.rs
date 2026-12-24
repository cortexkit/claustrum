//! Fill in Claude organization identity at startup and keep long-lived profiles current.

use std::sync::Arc;
use std::time::Duration;

use credentials_core::engine::{
    warn_claude_profile, EngineError, RefreshEngine, UnmappedPlanObservation,
};
use credentials_core::plan_detection::fetch_anthropic_profile;
use credentials_core::refresh_adapters::HttpTransport;
use credentials_core::store::{ClaudeProfileProbe, StoreOpError};
use tokio::time::{interval_at, Instant, MissedTickBehavior};

const FIRST_PLAN_READ_DELAY: Duration = Duration::from_millis(300_000);
const PLAN_READ_INTERVAL: Duration = Duration::from_millis(86_400_000);

pub(crate) struct PlanReader {
    engine: Arc<RefreshEngine>,
    http: Arc<dyn HttpTransport>,
}

impl PlanReader {
    pub(crate) fn new(engine: Arc<RefreshEngine>, http: Arc<dyn HttpTransport>) -> Self {
        Self { engine, http }
    }

    pub(crate) fn spawn(self, started_at: Instant) -> tokio::task::JoinHandle<()> {
        // The profile endpoint is not a startup dependency. Keep the whole scan
        // off the serving task, and make at most one profile request at a time.
        tokio::spawn(async move {
            self.pass(true).await;
            self.run(started_at).await;
        })
    }

    pub(crate) async fn run(self, started_at: Instant) {
        let mut schedule = interval_at(started_at + FIRST_PLAN_READ_DELAY, PLAN_READ_INTERVAL);
        schedule.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            schedule.tick().await;
            if self.engine.store().is_fenced_out() {
                return;
            }
            self.pass(false).await;
        }
    }

    async fn pass(&self, startup: bool) {
        let store = Arc::clone(self.engine.store());
        let Ok(Ok(ids)) =
            tokio::task::spawn_blocking(move || store.active_claude_profile_ids()).await
        else {
            return;
        };
        for id in ids {
            if self.engine.store().is_fenced_out() {
                return;
            }
            self.probe(id, startup).await;
        }
    }

    async fn prepare_probe(&self, id: &str, startup: bool) -> Option<ClaudeProfileProbe> {
        if startup {
            return match self.engine.prepare_claude_identity_probe(id).await {
                Ok(probe) => probe,
                Err(error) => {
                    // Provider/transport error text need not be safe to log.
                    let (reason, status) = match &error {
                        EngineError::Store(_) => ("credential store error", None),
                        EngineError::UnknownAdapter(_) => ("refresh adapter missing", None),
                        EngineError::RefreshFailed(error) => {
                            (error.variant_name(), error.provider_status())
                        }
                    };
                    warn_claude_profile(id, reason, status);
                    None
                }
            };
        }
        let store = Arc::clone(self.engine.store());
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || store.long_lived_plan_probe(&id))
            .await
            .ok()?
            .ok()?
    }

    async fn probe(&self, id: String, startup: bool) {
        let Some(probe) = self.prepare_probe(&id, startup).await else {
            return;
        };
        // No vault lock is held during the profile request. A profile refusal is
        // not a consumer auth report and does not change the credential's state.
        let profile = match fetch_anthropic_profile(self.http.as_ref(), probe.access_token()).await
        {
            Ok(profile) => profile,
            Err(error) => {
                warn_claude_profile(&id, error.reason(), error.status());
                return;
            }
        };
        let identity = match profile.identity_for(probe.identity()) {
            Ok(identity) => identity,
            Err(_) => {
                warn_claude_profile(&id, "identity mismatch", None);
                return;
            }
        };
        if startup {
            if let Some(identity) = identity {
                if let Err(error) = self
                    .engine
                    .commit_startup_claude_identity(probe, identity)
                    .await
                {
                    if !matches!(error, StoreOpError::CasMismatch) {
                        warn_claude_profile(&id, "identity write failed", None);
                    }
                }
            } else {
                warn_claude_profile(&id, "profile missing account or organization UUID", None);
            }
            return;
        }
        let plan = profile.plan;
        let unmapped = if plan.tier.is_none() {
            plan.raw.clone().map(|raw| UnmappedPlanObservation {
                credential_id: id,
                provider: "anthropic",
                raw,
            })
        } else {
            None
        };
        let store = Arc::clone(self.engine.store());
        if let Ok(Ok(true)) = tokio::task::spawn_blocking(move || {
            store.commit_claude_profile(probe, identity, Some(plan))
        })
        .await
        {
            crate::plan_warnings::report(unmapped.as_ref());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
    use credentials_core::oauth::OAuthCredential;
    use credentials_core::plan_detection::PROFILE_URL;
    use credentials_core::record::{RecordIdentity, VaultRecord};
    use credentials_core::refresh_adapters::fixture::FixtureTransport;
    use credentials_core::refresh_adapters::{HttpResponse, RefreshError};
    use credentials_core::store::EncryptedStore;
    use tokio::sync::{mpsc, oneshot};

    const ID: &str = "oauth:anthropic:plan-reader-test";
    const TOKEN_END: i64 = 4_102_444_800_000;
    const PERSON: &str = "11111111-2222-4333-8444-555555555555";
    const ORGANIZATION: &str = "66666666-7777-4888-9999-000000000000";
    const OTHER_PERSON: &str = "11111111-2222-4333-8444-555555555554";

    type ProfileResult = Result<HttpResponse, RefreshError>;
    type Call = (Instant, oneshot::Sender<ProfileResult>);

    struct Profile(mpsc::UnboundedSender<Call>);

    #[async_trait::async_trait]
    impl HttpTransport for Profile {
        async fn get(&self, url: &str, headers: &[(&str, &str)]) -> ProfileResult {
            assert_eq!(url, PROFILE_URL);
            assert_eq!(headers, &[("Authorization", "Bearer fixture-plan-at")]);
            let (send, receive) = oneshot::channel();
            self.0.send((Instant::now(), send)).unwrap();
            receive.await.unwrap()
        }

        async fn post(&self, _: &str, _: &[(&str, &str)], _: &str, _: Vec<u8>) -> ProfileResult {
            panic!("a plan read must not refresh the bearer token");
        }
    }

    fn reader(store: &Arc<EncryptedStore>) -> (PlanReader, mpsc::UnboundedReceiver<Call>) {
        let (send, receive) = mpsc::unbounded_channel();
        let http = Arc::new(Profile(send));
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(store),
            Vec::new(),
            http.clone(),
        ));
        (PlanReader::new(engine, http), receive)
    }

    fn long_lived_login() -> VaultRecord {
        VaultRecord::new_oauth(
            "plan-reader-test",
            "anthropic",
            OAuthCredential {
                access_token: "fixture-plan-at".to_owned().into(),
                refresh_token: String::new().into(),
                expires_at_ms: Some(TOKEN_END),
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                service_resource: None,
                scopes: Vec::new(),
            },
            b"fixture-plan-at".to_vec(),
        )
        .with_identity(RecordIdentity {
            account_id: Some("fixture-payer".into()),
            ..Default::default()
        })
    }

    fn profile(raw: &str) -> ProfileResult {
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(
                &serde_json::json!({"organization": {"rate_limit_tier": raw}}),
            )
            .unwrap(),
        })
    }

    fn identity_profile(person: &str, org: &str) -> ProfileResult {
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(&serde_json::json!({
                "account": {"uuid": person},
                "organization": {"uuid": org, "rate_limit_tier": "default_claude_pro"},
            }))
            .unwrap(),
        })
    }

    fn legacy_identity() -> VaultRecord {
        long_lived_login().with_identity(RecordIdentity {
            account_id: Some(PERSON.into()),
            ..Default::default()
        })
    }

    fn assert_stamped(identity: &RecordIdentity) {
        assert_eq!(
            identity.account_id.as_deref(),
            Some(format!("{PERSON}:{ORGANIZATION}").as_str())
        );
        assert_eq!(identity.person_id.as_deref(), Some(PERSON));
        assert_eq!(identity.org_id.as_deref(), Some(ORGANIZATION));
    }

    #[derive(Clone, Default)]
    struct Logs(Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

    impl tracing::Subscriber for Logs {
        fn register_callsite(
            &self,
            metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            if self.enabled(metadata) {
                tracing::subscriber::Interest::always()
            } else {
                tracing::subscriber::Interest::never()
            }
        }
        fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
            Some(tracing::metadata::LevelFilter::WARN)
        }
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.target() == "claustrum.profile"
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields(String);
            impl tracing::field::Visit for Fields {
                fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                    use std::fmt::Write as _;
                    write!(self.0, "{value:?} ").unwrap();
                }
            }
            let mut fields = Fields(String::new());
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), fields.0));
        }
    }

    #[tokio::test]
    async fn startup_claude_identity_converts_bare_skips_combined_and_warns_on_refusals() {
        use tracing::instrument::WithSubscriber;

        const ALREADY: &str = "oauth:anthropic:already";
        const BARE: &str = "oauth:anthropic:bare";
        const FORBIDDEN: &str = "oauth:anthropic:forbidden";
        const MISSING_PERSON: &str = "oauth:anthropic:missing-person";
        const MISMATCH: &str = "oauth:anthropic:mismatch";
        let (_surface, store, _, _root) = crate::tests::tmp_surface_with_store(55);
        let legacy = legacy_identity();
        let mut complete = legacy.clone();
        complete.identity.account_id = Some(format!("{PERSON}:{ORGANIZATION}"));
        complete.identity.person_id = Some(PERSON.into());
        complete.identity.org_id = Some(ORGANIZATION.into());
        store.create(ALREADY, &complete).unwrap();
        let mut incomplete = complete.clone();
        incomplete.identity.person_id = None;
        store.create(MISSING_PERSON, &incomplete).unwrap();
        for id in [BARE, FORBIDDEN, MISMATCH] {
            store.create(id, &legacy).unwrap();
        }
        let http = Arc::new(FixtureTransport::new(vec![
            identity_profile(PERSON, ORGANIZATION),
            Ok(HttpResponse {
                status: 403,
                body: b"fixture-plan-at".to_vec(),
            }),
            identity_profile(OTHER_PERSON, ORGANIZATION),
            identity_profile(PERSON, ORGANIZATION),
        ]));
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            Vec::new(),
            http.clone(),
        ));
        let reader = PlanReader::new(engine, http.clone());
        let logs = Logs::default();
        reader.pass(true).with_subscriber(logs.clone()).await;
        assert_eq!(http.requests().len(), 4);
        assert_eq!(store.get(ALREADY).unwrap(), complete);
        assert_eq!(store.get(FORBIDDEN).unwrap(), legacy);
        assert_eq!(
            store.get(MISMATCH).unwrap(),
            legacy,
            "a different person must not rewrite a login"
        );
        let converted = store.get(BARE).unwrap();
        assert_stamped(&converted.identity);
        assert_eq!(converted.record_version, 2);
        assert_stamped(&store.get(MISSING_PERSON).unwrap().identity);
        assert_eq!(
            store
                .read_audit(None)
                .unwrap()
                .iter()
                .filter(|entry| entry.op == "set_identity" && entry.actor == "vault")
                .map(|entry| entry.credential_id.as_deref())
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([Some(BARE), Some(MISSING_PERSON)])
        );
        let captured = logs.0.lock().unwrap();
        assert_eq!(captured.len(), 2, "{captured:?}");
        assert_eq!(captured[0].0, tracing::Level::WARN);
        assert!(captured[0].1.contains(FORBIDDEN) && captured[0].1.contains("403"));
        assert_eq!(captured[1].0, tracing::Level::WARN);
        assert!(captured[1].1.contains(MISMATCH) && captured[1].1.contains("identity mismatch"));
        assert!(captured
            .iter()
            .all(|(_, fields)| !fields.contains("fixture-plan-at")));
    }

    #[tokio::test]
    async fn startup_claude_identity_serves_while_profile_is_waiting() {
        use crate::read_surface::{GetOutcome, GetParams};
        use credentials_core::audit::{AuditCtx, AuditOp};
        use credentials_core::store::mint_handle;

        let (_surface, store, _, _root) = crate::tests::tmp_surface_with_store(56);
        store.create(ID, &legacy_identity()).unwrap();
        let handle = mint_handle().unwrap();
        store
            .put_handle_hash(&handle.hash, ID, AuditCtx::admin(AuditOp::MintHandle))
            .unwrap();
        let (reader, mut calls) = reader(&store);
        let surface = crate::read_surface::ReadSurface::new(
            reader.engine.clone(),
            crate::limiter::FetchLimiter::new(crate::limiter::Caps::default()),
        );
        let mut writes = store.subscribe_writes();
        let task = reader.spawn(Instant::now());
        let (_, reply) = next_call(&mut calls).await;
        let served = surface
            .get(
                1,
                &GetParams {
                    handle: handle.raw,
                    min_ttl_ms: None,
                    force_refresh: false,
                },
            )
            .await;
        let GetOutcome::Ok(served) = served else {
            panic!("expected a credential while the profile awaits a reply");
        };
        assert_eq!(served.account_id.as_deref(), Some(PERSON));
        assert_eq!(served.person_id, None);
        assert_eq!(served.org_id, None);
        reply
            .send(identity_profile(PERSON, ORGANIZATION))
            .expect("the request must still be waiting");
        writes.changed().await.unwrap();
        assert_stamped(&store.get(ID).unwrap().identity);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn startup_claude_identity_refreshes_expiring_token_before_its_only_profile_read() {
        use credentials_core::refresh_adapters::anthropic::{AnthropicAdapter, TOKEN_URL};

        let (_surface, store, _, _root) = crate::tests::tmp_surface_with_store(57);
        let mut login = legacy_identity();
        let oauth = login.oauth.as_mut().unwrap();
        oauth.expires_at_ms = Some(1);
        oauth.refresh_token = "fixture-refresh".to_owned().into();
        login.expires_at_ms = Some(1);
        store.create(ID, &login).unwrap();
        let http = Arc::new(FixtureTransport::new(vec![
            Ok(HttpResponse { status: 200, body: br#"{"access_token":"fixture-rotated-at","refresh_token":"fixture-rotated-rt","expires_in":3600}"#.to_vec() }),
            identity_profile(PERSON, ORGANIZATION),
        ]));
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            vec![Arc::new(AnthropicAdapter::new())],
            http.clone(),
        ));
        PlanReader::new(engine, http.clone()).pass(true).await;
        let calls = http.requests();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            (calls[0].method.as_str(), calls[0].url.as_str()),
            ("POST", TOKEN_URL)
        );
        assert_eq!(
            (calls[1].method.as_str(), calls[1].url.as_str()),
            ("GET", PROFILE_URL)
        );
        assert_eq!(
            calls[1].headers,
            [("Authorization".into(), "Bearer fixture-rotated-at".into())]
        );
        let updated = store.get(ID).unwrap();
        assert_stamped(&updated.identity);
        assert_eq!(updated.record_version, 3);
    }

    #[tokio::test]
    async fn long_lived_profile_refreshes_identity_even_when_plan_is_unchanged() {
        let (_surface, store, _, _root) = crate::tests::tmp_surface_with_store(58);
        let mut login = legacy_identity();
        login.detected_plan = Some(credentials_core::plan_detection::DetectedPlan {
            tier: Some("pro".into()),
            raw: Some("default_claude_pro".into()),
            observed_at_ms: 100,
        });
        store.create(ID, &login).unwrap();
        let before = store.get(ID).unwrap();
        let (reader, mut calls) = reader(&store);
        let pass = tokio::spawn(async move { reader.pass(false).await });
        let (_, reply) = next_call(&mut calls).await;
        reply.send(identity_profile(PERSON, ORGANIZATION)).unwrap();
        pass.await.unwrap();
        let after = store.get(ID).unwrap();
        assert_stamped(&after.identity);
        assert_eq!(after.detected_plan, before.detected_plan);
        assert_eq!(after.record_version, before.record_version + 1);
    }

    async fn next_call(calls: &mut mpsc::UnboundedReceiver<Call>) -> Call {
        tokio::time::timeout(Duration::from_secs(3), calls.recv())
            .await
            .expect("expected a profile request")
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn long_lived_plan_read_runs_after_five_minutes_then_daily() {
        let (surface, store, db, _root) = crate::tests::tmp_surface_with_store(51);
        store.create(ID, &long_lived_login()).unwrap();
        let mut refreshing = long_lived_login();
        refreshing.oauth.as_mut().unwrap().refresh_token = "fixture-refresh".to_owned().into();
        store
            .create("oauth:anthropic:refreshing", &refreshing)
            .unwrap();
        store
            .create("oauth:anthropic:retired", &long_lived_login())
            .unwrap();
        store.invalidate("oauth:anthropic:retired").unwrap();
        let started_at = Instant::now();
        let mut writes = store.subscribe_writes();
        let (reader, mut calls) = reader(&store);
        let task = tokio::spawn(reader.run(started_at));

        for (elapsed, version, raw, tier) in [
            (300_000, 2, "default_claude_pro", "pro"),
            (86_700_000, 3, "default_claude_max_5x", "max_5x"),
        ] {
            let before = started_at + Duration::from_millis(elapsed - 1);
            assert!(Instant::now() < before);
            tokio::time::advance(before - Instant::now()).await;
            tokio::task::yield_now().await;
            assert!(calls.try_recv().is_err(), "request before {elapsed} ms");
            tokio::time::advance(Duration::from_millis(1)).await;
            let (called_at, reply) = next_call(&mut calls).await;
            assert_eq!(called_at - started_at, Duration::from_millis(elapsed));
            reply.send(profile(raw)).unwrap();
            tokio::time::timeout(Duration::from_secs(3), writes.changed())
                .await
                .unwrap()
                .unwrap();
            let record = store.get(ID).unwrap();
            assert_eq!(record.detected_plan.unwrap().tier.as_deref(), Some(tier));
            assert_eq!(record.record_version, version);
            assert_eq!(admin_tier(&store), tier);
        }
        // Stop during the next profile call, after the previous commit's blocking
        // task has returned and is no longer holding the writer lease open.
        let next = started_at + Duration::from_millis(173_100_000);
        tokio::time::advance(next - Instant::now()).await;
        let (_, _unanswered) = next_call(&mut calls).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop((surface, store));

        let descriptor = StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db.to_str().unwrap().into(),
            },
        };
        let reopened = EncryptedStore::open(
            open_sqlite(&descriptor).unwrap(),
            MasterKey::from_bytes([51; MASTER_KEY_LEN]),
        )
        .unwrap();
        assert_eq!(admin_tier(&reopened), "max_5x");
    }

    fn admin_tier(store: &EncryptedStore) -> serde_json::Value {
        use credentials_core::admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V1};
        let status = apply(
            store,
            AdminOpBody::Status {
                v: ADMIN_OP_SCHEMA_V1,
            },
            "test",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap();
        status["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == ID)
            .unwrap()["plan_tier"]
            .clone()
    }

    #[tokio::test]
    async fn long_lived_plan_failed_or_unchanged_profiles_write_nothing() {
        let (_surface, store, _, _root) = crate::tests::tmp_surface_with_store(52);
        let mut record = long_lived_login();
        record.detected_plan = Some(credentials_core::plan_detection::DetectedPlan {
            tier: Some("pro".into()),
            raw: Some("default_claude_pro".into()),
            observed_at_ms: 100,
        });
        store.create(ID, &record).unwrap();
        let before = store.meta(ID).unwrap();
        let audit = store.read_audit(None).unwrap().len();
        let events = store.recent_auth_events(10).unwrap().len();
        let writes = store.subscribe_writes();
        for response in [
            Err(RefreshError::Transport("fixture network failure".into())),
            Ok(HttpResponse {
                status: 401,
                body: Vec::new(),
            }),
            profile("default_claude_pro"),
        ] {
            let (reader, mut calls) = reader(&store);
            let pass = tokio::spawn(async move { reader.pass(false).await });
            let (_, reply) = next_call(&mut calls).await;
            reply.send(response).unwrap();
            pass.await.unwrap();
            assert!(!writes.has_changed().unwrap());
            assert_eq!(store.meta(ID).unwrap(), before);
            assert_eq!(store.get(ID).unwrap().detected_plan, record.detected_plan);
            assert_eq!(store.read_audit(None).unwrap().len(), audit);
            assert_eq!(store.recent_auth_events(10).unwrap().len(), events);
        }
    }

    #[tokio::test]
    async fn long_lived_plan_response_cannot_rewrite_a_replaced_login() {
        use credentials_core::audit::{AuditCtx, AuditOp};

        let (_surface, store, _, _root) = crate::tests::tmp_surface_with_store(53);
        let mut login = long_lived_login();
        store.create(ID, &login).unwrap();
        let (reader, mut calls) = reader(&store);
        let pass = tokio::spawn(async move { reader.pass(false).await });
        let (_, reply) = next_call(&mut calls).await;
        login.identity.account_id = Some("replacement-payer".into());
        login.oauth.as_mut().unwrap().access_token = "replacement-at".to_owned().into();
        login.payload = b"replacement-at".to_vec().into();
        store
            .overwrite_unconditional_audited(ID, &login, AuditCtx::admin(AuditOp::Import))
            .unwrap();
        let writes = store.subscribe_writes();
        let audit = store.read_audit(None).unwrap();
        reply.send(profile("default_claude_pro")).unwrap();
        pass.await.unwrap();

        let current = store.get(ID).unwrap();
        assert_eq!(current.identity, login.identity);
        assert_eq!(current.record_version, 2);
        assert!(current.detected_plan.is_none());
        assert_eq!(store.read_audit(None).unwrap(), audit);
        assert!(!writes.has_changed().unwrap());
    }
}
