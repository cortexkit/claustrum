//! Periodically refresh the sealed plan observation, not the login token.

use std::sync::Arc;
use std::time::Duration;

use credentials_core::engine::UnmappedPlanObservation;
use credentials_core::plan_detection::fetch_anthropic_plan;
use credentials_core::refresh_adapters::HttpTransport;
use credentials_core::store::EncryptedStore;
use tokio::time::{interval_at, Instant, MissedTickBehavior};

const FIRST_PLAN_READ_DELAY: Duration = Duration::from_millis(300_000);
const PLAN_READ_INTERVAL: Duration = Duration::from_millis(86_400_000);

pub(crate) struct PlanReader {
    store: Arc<EncryptedStore>,
    http: Arc<dyn HttpTransport>,
}

impl PlanReader {
    pub(crate) fn new(store: Arc<EncryptedStore>, http: Arc<dyn HttpTransport>) -> Self {
        Self { store, http }
    }

    pub(crate) async fn run(self, started_at: Instant) {
        let mut schedule = interval_at(started_at + FIRST_PLAN_READ_DELAY, PLAN_READ_INTERVAL);
        schedule.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            schedule.tick().await;
            if self.store.is_fenced_out() {
                return;
            }
            self.pass().await;
        }
    }

    async fn pass(&self) {
        let store = Arc::clone(&self.store);
        let Ok(Ok(ids)) = tokio::task::spawn_blocking(move || store.active_plan_probe_ids()).await
        else {
            return;
        };
        for id in ids {
            if self.store.is_fenced_out() {
                return;
            }
            self.probe(id).await;
        }
    }

    async fn probe(&self, id: String) {
        let store = Arc::clone(&self.store);
        let candidate = id.clone();
        let Ok(Ok(Some(probe))) =
            tokio::task::spawn_blocking(move || store.long_lived_plan_probe(&candidate)).await
        else {
            return;
        };
        // No vault lock is held during the profile request. A profile refusal is
        // not a consumer auth report and does not change the credential's state.
        let Ok(plan) = fetch_anthropic_plan(self.http.as_ref(), probe.access_token()).await else {
            return;
        };
        let unmapped = if plan.tier.is_none() {
            plan.raw.clone().map(|raw| UnmappedPlanObservation {
                credential_id: id,
                provider: "anthropic",
                raw,
            })
        } else {
            None
        };
        let store = Arc::clone(&self.store);
        if let Ok(Ok(true)) =
            tokio::task::spawn_blocking(move || store.commit_long_lived_plan(probe, plan)).await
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
    use credentials_core::refresh_adapters::{HttpResponse, RefreshError};
    use tokio::sync::{mpsc, oneshot};

    const ID: &str = "oauth:anthropic:plan-reader-test";
    const TOKEN_END: i64 = 4_102_444_800_000;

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
        (
            PlanReader::new(Arc::clone(store), Arc::new(Profile(send))),
            receive,
        )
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
            let pass = tokio::spawn(async move { reader.pass().await });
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
        let pass = tokio::spawn(async move { reader.pass().await });
        let (_, reply) = next_call(&mut calls).await;
        login.identity.account_id = Some("replacement-payer".into());
        login.oauth.as_mut().unwrap().access_token = "replacement-at".to_owned().into();
        login.payload = b"replacement-at".to_vec().into();
        store
            .overwrite_unconditional_audited(ID, &login, AuditCtx::admin(AuditOp::Login))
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
