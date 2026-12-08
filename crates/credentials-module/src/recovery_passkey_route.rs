//! Prepare a short-lived passkey recovery request for a route the daemon attests as the desktop app.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    recovery::{recovery_key_id, RecoveryKey, RecoveryRowError, PASSKEY_RP_ID},
    store::EncryptedStore,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use subc_protocol::EnvelopeHeader;

use crate::{blocking_task, operator_admission, ModuleError, RouteEpochs};

pub(crate) const PREPARE: &str = "recovery.passkey_prepare";
const PASSKEY_REQUEST_LIFETIME_LIMIT_MS: u64 = 600_000;
const PASSKEY_REQUESTS_MAX: usize = 4;

enum Refusal {
    InvalidParams,
    Unfinished,
    NoRecoveryKey,
    Unreadable,
    Store,
}

impl Refusal {
    fn body(self) -> Value {
        let (code, class) = match self {
            Self::InvalidParams => ("invalid_params", "permanent"),
            Self::Unfinished => ("recovery_change_unfinished", "transient"),
            Self::NoRecoveryKey => ("no_recovery_key", "permanent"),
            Self::Unreadable => ("recovery_key_unreadable", "permanent"),
            Self::Store => ("store_error", "transient"),
        };
        json!({"error": {"code": code, "class": class}})
    }
}

struct PasskeyRequest {
    id: String,
    prf_input: [u8; 32],
    recovery_key_id: String,
    prepared_at: Instant,
}

type DrawRequest = dyn Fn() -> Result<([u8; 16], [u8; 32]), Refusal> + Send + Sync;

/// Entries are shared across desktop routes, in insertion order. Nothing here
/// survives daemon restart or holds the recovery key itself.
pub(crate) struct PasskeyRequests {
    entries: Mutex<VecDeque<PasskeyRequest>>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    draw: Box<DrawRequest>,
}

impl Default for PasskeyRequests {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
            clock: Box::new(Instant::now),
            draw: Box::new(draw_request),
        }
    }
}

impl PasskeyRequests {
    fn lock_open(&self) -> (Instant, MutexGuard<'_, VecDeque<PasskeyRequest>>) {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let now = (self.clock)();
        let lifetime = Duration::from_millis(PASSKEY_REQUEST_LIFETIME_LIMIT_MS);
        entries.retain(|entry| now.duration_since(entry.prepared_at) < lifetime);
        (now, entries)
    }

    fn insert(&self, recovery_key_id: String) -> Result<Value, Refusal> {
        let (id, prf_input) = (self.draw)()?;
        let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let (prepared_at, mut entries) = self.lock_open();
        // Never replace a live request on an ID collision.
        if entries.iter().any(|entry| entry.id == id) {
            return Err(Refusal::Store);
        }
        let expires_at_ms = display_expiry_ms()?;
        let entry = PasskeyRequest {
            id,
            prf_input,
            recovery_key_id,
            prepared_at,
        };
        let reply = json!({
            "request_id": entry.id,
            "rp_id": PASSKEY_RP_ID,
            "prf_input_b64url": URL_SAFE_NO_PAD.encode(entry.prf_input),
            "recovery_key_id": entry.recovery_key_id,
            "expires_at_ms": expires_at_ms,
        });
        if entries.len() == PASSKEY_REQUESTS_MAX {
            entries.pop_front();
        }
        entries.push_back(entry);
        Ok(reply)
    }
}

fn draw_request() -> Result<([u8; 16], [u8; 32]), Refusal> {
    let rng = SystemRandom::new();
    let (mut id, mut prf_input) = ([0; 16], [0; 32]);
    rng.fill(&mut id).map_err(|_| Refusal::Store)?;
    rng.fill(&mut prf_input).map_err(|_| Refusal::Store)?;
    Ok((id, prf_input))
}

fn display_expiry_ms() -> Result<u64, Refusal> {
    let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal::Store)?
        .as_millis();
    u64::try_from(wall_ms + u128::from(PASSKEY_REQUEST_LIFETIME_LIMIT_MS))
        .map_err(|_| Refusal::Store)
}

pub(crate) async fn prepare(
    store: &Arc<EncryptedStore>,
    routes: &Arc<RouteEpochs>,
    header: EnvelopeHeader,
    bind: Option<&operator_admission::OperatorBind>,
    params: &Value,
) -> Result<Option<Value>, ModuleError> {
    if operator_admission::admitted_bind(bind, &routes.0, header, params).is_none() {
        return Ok(None);
    }
    if !params.as_object().is_some_and(|object| object.is_empty()) {
        return Ok(Some(Refusal::InvalidParams.body()));
    }
    let store = Arc::clone(store);
    let routes = Arc::clone(routes);
    blocking_task(move || {
        let reply = read_key(&store)
            .map(|key| recovery_key_id(&key))
            .and_then(|id| routes.5.insert(id))
            .unwrap_or_else(Refusal::body);
        Some(reply)
    })
    .await
}

fn read_key(store: &EncryptedStore) -> Result<RecoveryKey, Refusal> {
    if store
        .has_pending_recovery_key()
        .map_err(|_| Refusal::Store)?
    {
        return Err(Refusal::Unfinished);
    }
    store
        .read_confirmed_recovery_key()
        .map_err(|error| match error {
            RecoveryRowError::Unreadable => Refusal::Unreadable,
            _ => Refusal::Store,
        })?
        .ok_or(Refusal::NoRecoveryKey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    use credentials_core::{
        admin_auth::AdminMacKey,
        audit::{AuditCtx, AuditOp},
        key::{MasterKey, MASTER_KEY_LEN},
        recovery::{
            overwrite_confirmed_recovery_envelope_for_test, RecoveryChange, RecoveryChangeActor,
        },
        test_support::TestTempDir,
        RefreshEngine,
    };
    use subc_protocol::{
        scope::{ScopeKind, ScopeStamp},
        Frame, FrameType, Principal, PROTOCOL_VERSION,
    };
    use tokio::sync::mpsc;

    use crate::{
        admin_surface::AdminSurface, assert_operator_carrier_required, control_flags, handle_frame,
        read_surface::ReadSurface, tests::tmp_surface_with_store, uniform_not_found, Egress,
    };

    const DESKTOP: u16 = 1;

    struct Rig {
        surface: Arc<ReadSurface>,
        admin: Arc<AdminSurface>,
        store: Arc<EncryptedStore>,
        routes: Arc<RouteEpochs>,
        db: PathBuf,
        _dir: TestTempDir,
    }

    impl Rig {
        fn new(requests: PasskeyRequests) -> Self {
            let seed = 73;
            let (surface, store, db, dir) = tmp_surface_with_store(seed);
            let engine = Arc::new(RefreshEngine::new(
                Arc::clone(&store),
                Vec::new(),
                Arc::new(crate::test_support::NoHttp),
            ));
            let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
            let admin = Arc::new(AdminSurface::new(
                engine,
                AdminMacKey::derive(&key),
                credentials_core::vault_id_for(db.parent().unwrap()).unwrap(),
                key.key_id(),
            ));
            let rig = Self {
                surface,
                admin,
                store,
                routes: Arc::new(RouteEpochs {
                    5: requests,
                    ..RouteEpochs::default()
                }),
                db,
                _dir: dir,
            };
            rig.bind(
                DESKTOP,
                Principal::Direct,
                "",
                Some("alfonso-desktop"),
                None,
            );
            rig
        }

        fn bind(
            &self,
            channel: u16,
            principal: Principal,
            harness: &str,
            app: Option<&str>,
            scope: Option<&ScopeStamp>,
        ) {
            self.routes.install(channel, 1);
            self.admin.record_connector_bind(
                channel,
                1,
                principal,
                harness,
                app.map(str::to_owned),
                scope,
                None,
                None,
            );
        }

        fn stage_key(&self) -> String {
            let key = RecoveryKey::new([42; 32]);
            self.store
                .stage_recovery_key(RecoveryChange::Created, &key)
                .unwrap();
            recovery_key_id(&key)
        }

        fn confirm_key(&self) {
            self.store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
        }

        async fn dispatch(&self, channel: u16, params: Value) -> mpsc::Receiver<Frame> {
            let (route, rx) = mpsc::channel(1);
            let (control, _control_rx) = mpsc::channel(1);
            let frame = Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                control_flags(),
                channel,
                1,
                7,
                serde_json::to_vec(&json!({"method": PREPARE, "params": params})).unwrap(),
            )
            .unwrap();
            handle_frame(
                frame,
                &Egress { route, control },
                &self.surface,
                &self.admin,
                &self.routes,
            )
            .await
            .unwrap();
            rx
        }

        async fn reply(&self, channel: u16, params: Value) -> Frame {
            let response = self.dispatch(channel, params).await.recv().await.unwrap();
            assert_eq!(response.header.channel, channel);
            assert_eq!(response.header.epoch, 1);
            assert_eq!(response.header.corr, 7);
            response
        }

        async fn result(&self, params: Value) -> Value {
            let frame = self.reply(DESKTOP, params).await;
            assert_eq!(frame.header.ty, FrameType::Response);
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            body["result"].clone()
        }

        fn open_ids(&self) -> Vec<String> {
            self.routes
                .5
                .lock_open()
                .1
                .iter()
                .map(|r| r.id.clone())
                .collect()
        }

        fn lookup(&self, id: &str) -> Result<(), &'static str> {
            // Use the table's expiry check without inserting another request.
            self.routes
                .5
                .lock_open()
                .1
                .iter()
                .any(|r| r.id == id)
                .then_some(())
                .ok_or("request_unknown")
        }
    }

    #[test]
    fn passkey_prepare_pins_the_rp_id() {
        assert_eq!(PASSKEY_RP_ID, "recovery.cortexkit.io");
    }

    #[tokio::test]
    async fn passkey_request_alive_below_600000_ms_and_fifth_prepare_evicts() {
        let start = Instant::now();
        let elapsed_ms = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&elapsed_ms);
        let rig = Rig::new(PasskeyRequests {
            clock: Box::new(move || start + Duration::from_millis(clock.load(Ordering::Relaxed))),
            ..PasskeyRequests::default()
        });
        rig.stage_key();
        rig.confirm_key();
        let mut ids = Vec::new();
        for _ in 0..4 {
            let reply = rig.result(json!({})).await;
            ids.push(reply["request_id"].as_str().unwrap().to_owned());
        }
        assert_eq!(rig.open_ids(), ids);
        // Even when all four entries have the same timestamp, the first is oldest.
        let reply = rig.result(json!({})).await;
        ids.push(reply["request_id"].as_str().unwrap().to_owned());
        assert_eq!(rig.open_ids(), ids[1..]);
        assert_eq!(rig.lookup(&ids[0]), Err("request_unknown"));

        let retained = &ids[1];
        rig.routes.install(DESKTOP, 2);
        elapsed_ms.store(599_999, Ordering::Relaxed);
        assert_eq!(rig.lookup(retained), Ok(()));
        elapsed_ms.store(600_000, Ordering::Relaxed);
        assert_eq!(rig.lookup(retained), Err("request_unknown"));
        assert!(rig.open_ids().is_empty());
    }

    #[tokio::test]
    async fn passkey_prepare_refuses_phone_scoped_and_enrollment_token_without_touching_requests() {
        let rig = Rig::new(PasskeyRequests::default());
        rig.stage_key();
        rig.confirm_key();
        let existing = rig.result(json!({})).await["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let callosum = Principal::Reserved {
            module_id: "callosum".into(),
        };
        rig.store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        rig.store
            .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        rig.bind(
            2,
            callosum,
            "fed-phone:11111111111111111111111111111111",
            None,
            None,
        );
        assert!(matches!(
            rig.admin.route_caller(2),
            crate::federation::RouteCaller::Phone(_)
        ));
        let stamp = ScopeStamp::new(Principal::Direct, "agent", 1, ScopeKind::Head);
        rig.bind(
            3,
            Principal::Direct,
            "",
            Some("alfonso-desktop"),
            Some(&stamp),
        );
        let before = rig.store.audit_tip().unwrap();
        for channel in [2, 3] {
            for params in [
                json!({}),
                json!({"enrollment_token": "fixture"}),
                json!(false),
            ] {
                let reply = rig.reply(channel, params).await;
                assert_operator_carrier_required(reply.header.ty, &reply.body, PREPARE);
                assert_eq!(rig.open_ids().as_slice(), std::slice::from_ref(&existing));
            }
        }
        let reply = rig.reply(DESKTOP, json!({"enrollment_token": null})).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap(),
            uniform_not_found()
        );
        assert_eq!(rig.open_ids(), [existing]);
        assert_eq!(rig.store.audit_tip().unwrap(), before);
    }

    #[tokio::test]
    async fn passkey_prepare_checks_params_and_recovery_rows_in_order() {
        let rig = Rig::new(PasskeyRequests::default());
        for params in [json!(null), json!([]), json!(false), json!({"extra": 1})] {
            assert_eq!(
                rig.result(params).await,
                json!({"error": {"code": "invalid_params", "class": "permanent"}})
            );
        }
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "no_recovery_key", "class": "permanent"}})
        );
        rig.stage_key();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "recovery_change_unfinished", "class": "transient"}})
        );
        rig.confirm_key();
        let db = rusqlite::Connection::open(&rig.db).unwrap();
        assert_eq!(
            overwrite_confirmed_recovery_envelope_for_test(&db, &[0]).unwrap(),
            1
        );
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "recovery_key_unreadable", "class": "permanent"}})
        );
        rig.stage_key();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "recovery_change_unfinished", "class": "transient"}})
        );
        rig.store.discard_pending_recovery_key().unwrap();
        // The pending-row lookup only needs the name column; opening the confirmed row needs the envelope column.
        db.execute(
            "ALTER TABLE vault_secrets RENAME COLUMN envelope TO unavailable_envelope",
            [],
        )
        .unwrap();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "store_error", "class": "transient"}})
        );
        db.execute(
            "ALTER TABLE vault_secrets RENAME TO unavailable_vault_secrets",
            [],
        )
        .unwrap();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "store_error", "class": "transient"}})
        );
        assert!(rig.open_ids().is_empty());
    }

    #[tokio::test]
    async fn passkey_prepare_random_failure_records_no_request() {
        let draws = AtomicU64::new(0);
        let rig = Rig::new(PasskeyRequests {
            draw: Box::new(move || {
                if draws.fetch_add(1, Ordering::Relaxed) < 4 {
                    draw_request()
                } else {
                    Err(Refusal::Store)
                }
            }),
            ..PasskeyRequests::default()
        });
        rig.stage_key();
        rig.confirm_key();
        for _ in 0..4 {
            assert!(rig.result(json!({})).await.get("request_id").is_some());
        }
        let open = rig.open_ids();
        assert_eq!(
            rig.result(json!({})).await,
            json!({"error": {"code": "store_error", "class": "transient"}})
        );
        assert_eq!(rig.open_ids(), open);
    }

    #[tokio::test]
    async fn passkey_prepare_drops_reply_after_epoch_retirement() {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let entered_tx = Mutex::new(Some(entered_tx));
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let finish_rx = Mutex::new(finish_rx);
        let rig = Rig::new(PasskeyRequests {
            draw: Box::new(move || {
                entered_tx.lock().unwrap().take().unwrap().send(()).unwrap();
                finish_rx.lock().unwrap().recv().unwrap();
                draw_request()
            }),
            ..PasskeyRequests::default()
        });
        rig.stage_key();
        rig.confirm_key();
        let mut replies = rig.dispatch(DESKTOP, json!({})).await;
        tokio::select! {
            entered = entered_rx => entered.unwrap(),
            _ = replies.recv() => panic!("the route finished before prepare drew randomness"),
        }
        rig.routes.install(DESKTOP, 2);
        finish_tx.send(()).unwrap();
        assert!(replies.recv().await.is_none());
    }

    #[tokio::test]
    async fn passkey_prepare_sends_only_public_fields_without_writes() {
        let rig = Rig::new(PasskeyRequests::default());
        let id = rig.stage_key();
        rig.confirm_key();
        let tip = rig.store.audit_tip().unwrap();
        let wall_start = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let reply = rig.result(json!({})).await;
        let wall_end = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        assert_eq!(reply.as_object().unwrap().len(), 5);
        assert_eq!(reply["rp_id"], PASSKEY_RP_ID);
        assert_eq!(reply["recovery_key_id"], id);
        let expires_at = u128::from(reply["expires_at_ms"].as_u64().unwrap()) - 600_000;
        assert!((wall_start..=wall_end).contains(&expires_at));
        let request_id = reply["request_id"].as_str().unwrap();
        assert_eq!(request_id.len(), 32);
        assert!(request_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        let prf_input = reply["prf_input_b64url"].as_str().unwrap();
        assert_eq!(prf_input.len(), 43);
        let decoded = URL_SAFE_NO_PAD.decode(prf_input).unwrap();
        let open = rig.routes.5.lock_open().1;
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].id, request_id);
        assert_eq!(open[0].prf_input.as_slice(), decoded);
        assert_eq!(open[0].recovery_key_id, id);
        assert_eq!(rig.store.audit_tip().unwrap(), tip);
        assert_eq!(
            recovery_key_id(&rig.store.read_confirmed_recovery_key().unwrap().unwrap()),
            id
        );
        assert!(!rig.store.has_pending_recovery_key().unwrap());
    }
}
