use super::*;
use crate::{
    federation::outbound::RegistrationClaims,
    limiter::{Caps, FetchLimiter},
    read_surface::ReadSurface,
    tests::scoped_rig_with_db,
    Egress, RouteEpochs,
};
use credentials_core::{
    engine::RefreshEngine,
    oauth::OAuthCredential,
    record::VaultRecord,
    refresh_adapters::{HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens},
};
use std::{
    collections::VecDeque,
    future::Future as _,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use tokio::sync::{mpsc, Notify};

const ID: &str = "oauth:example";

/// A service that has received the refresh token and holds its answer back.
#[derive(Clone, Default)]
struct SlowService {
    asked: Arc<Notify>,
    answer: Arc<Notify>,
}

#[async_trait::async_trait]
impl RefreshAdapter for SlowService {
    fn name(&self) -> &str {
        "slow"
    }

    async fn refresh(
        &self,
        _: &OAuthCredential,
        _: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        self.asked.notify_one();
        self.answer.notified().await;
        Ok(RefreshedTokens {
            access_token: "new-access".to_string().into(),
            refresh_token: "new-refresh".to_string().into(),
            expires_at_ms: None,
            github_app_permissions: None,
            scope: Default::default(),
        })
    }
}

#[tokio::test]
async fn the_vault_saves_a_running_renewal_before_it_stops() {
    let (_, admin, store, _, _root) = scoped_rig_with_db(231);
    let service = SlowService::default();
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&store),
        vec![Arc::new(service.clone())],
        Arc::new(crate::test_support::NoHttp),
    ));
    let surface = Arc::new(ReadSurface::new(
        Arc::clone(&engine),
        FetchLimiter::new(Caps::default()),
    ));
    let oauth = OAuthCredential {
        access_token: "old-access".to_string().into(),
        refresh_token: "old-refresh".to_string().into(),
        expires_at_ms: Some(0),
        token_url: "https://api.example.com/token".into(),
        client_id: None,
        client_secret: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    store
        .create(
            ID,
            &VaultRecord::new_oauth("fixture", "slow", oauth, b"old-access".to_vec()),
        )
        .unwrap();

    // The reader goes away while the service works on the renewal.
    let reader = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { engine.get(ID, None, false).await }
    });
    service.asked.notified().await;
    reader.abort();
    let _ = reader.await;

    let (connection, mut ingress) = mpsc::channel(1);
    let (control, _control_replies) = mpsc::channel(8);
    let (route, _route_replies) = mpsc::channel(8);
    let egress = Egress { control, route };
    let control = RegistrationClaims::new(egress.control.clone());
    let routes = Arc::new(RouteEpochs::default());
    let mut deferred = VecDeque::new();
    let mut stopping = std::pin::pin!(serve_until_closed(StartupFrames {
        ingress: &mut ingress,
        deferred: &mut deferred,
        control: &control,
        gate: None,
        egress: &egress,
        surface: &surface,
        admin: &admin,
        routes: &routes,
    }));
    drop(connection);
    let mut idle = Context::from_waker(Waker::noop());
    assert!(
        matches!(stopping.as_mut().poll(&mut idle), Poll::Pending),
        "the vault must wait for the service's answer"
    );
    service.answer.notify_one();
    stopping.await.unwrap();

    let saved = store.get(ID).unwrap();
    assert_eq!(saved.record_version, 2);
    assert!(saved.oauth.unwrap().refresh_token.expose() == "new-refresh");
    assert!(store.list_intents().unwrap().is_empty());
}

#[test]
fn the_wait_for_renewals_ends_before_the_service_ends_the_vault() {
    // Ending the watches comes before the wait for renewals, and sending the last
    // replies comes after it. Each may take this grace period.
    let others = crate::SHUTDOWN_EGRESS_GRACE * 2;
    assert!(RENEWAL_WAIT_LIMIT + others <= Duration::from_secs(25));
    // A provider often takes seconds to answer. A shorter wait would lose the login's only
    // token whenever the vault stops at the wrong moment.
    assert!(RENEWAL_WAIT_LIMIT >= Duration::from_secs(15));
}
