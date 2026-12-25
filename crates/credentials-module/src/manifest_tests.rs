use super::*;
use credentials_core::{
    admin_auth::AdminMacKey,
    audit::{AuditCtx, AuditOp},
    engine::RefreshEngine,
    key::{MasterKey, MASTER_KEY_LEN},
    store::EncryptedStore,
};
use rusqlite::Connection;
use std::{collections::BTreeMap, sync::Mutex};
use subc_protocol::{Flags, Priority, PROTOCOL_VERSION};

#[path = "github_app_present_tests.rs"]
mod github_app_present_tests;
#[path = "policy_reads_tests.rs"]
mod policy_reads;

const SELF: &str = "fed-computer:22222222222222222222222222222222";
const OTHER: &str = "fed-computer:33333333333333333333333333333333";

struct Rig {
    surface: Arc<ReadSurface>,
    store: Arc<EncryptedStore>,
    admin: Arc<crate::admin_surface::AdminSurface>,
    path: std::path::PathBuf,
    _root: credentials_core::test_support::TestTempDir,
    tx: mpsc::Sender<Frame>,
    rx: mpsc::Receiver<Frame>,
}

impl Rig {
    fn new() -> Self {
        let (surface, store, path, root) = crate::tests::tmp_surface_with_store(202);
        let key = MasterKey::from_bytes([202; MASTER_KEY_LEN]);
        let engine = Arc::new(RefreshEngine::new(
            Arc::clone(&store),
            vec![],
            Arc::new(crate::test_support::NoHttp),
        ));
        let admin = Arc::new(crate::admin_surface::AdminSurface::new(
            engine,
            AdminMacKey::derive(&key),
            [0; 32],
            key.key_id(),
        ));
        let (tx, rx) = mpsc::channel(256);
        Self {
            surface,
            store,
            admin,
            path,
            _root: root,
            tx,
            rx,
        }
    }

    fn self_member(&self) {
        self.store
            .set_federation_self_member_audited(SELF, AuditCtx::admin(AuditOp::FederationSelfSet))
            .unwrap();
    }

    fn sql(&self, sql: &str) {
        Connection::open(&self.path)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    async fn request(
        &self,
        caller: crate::federation::RouteCaller,
        method: &str,
        params: Value,
        channel: u16,
        corr: u64,
    ) {
        let frame = request(method, params, channel, corr);
        crate::dispatch_route_request(frame, &self.tx, &self.surface, &self.admin, caller)
            .await
            .unwrap();
    }

    async fn call(&mut self, module: &str, method: &str, params: Value) -> Value {
        self.request(caller(module), method, params, 1, 1).await;
        let frame = self.rx.recv().await.unwrap();
        assert_eq!(frame.header.ty, FrameType::Response);
        body(&frame)["result"].clone()
    }

    async fn notice(&mut self, channel: u16, corr: u64, seq: u64) -> Value {
        let frame = self.rx.recv().await.unwrap();
        assert_eq!(frame.header.ty, FrameType::StreamData);
        assert_eq!(
            (frame.header.channel, frame.header.epoch, frame.header.corr),
            (channel, 3, corr)
        );
        assert_eq!(
            frame.header.flags.admission_class(),
            Some(subc_protocol::AdmissionClass::Sheddable)
        );
        let value = body(&frame);
        assert_eq!(value["kind"], "changed");
        assert_eq!(value["seq"], seq);
        assert_eq!(value.as_object().unwrap().len(), 5);
        let epoch = value["epoch"].as_str().unwrap();
        assert_eq!(epoch.len(), 32);
        assert!(epoch
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        value
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.surface.watches.close_all();
    }
}

fn caller(module: &str) -> crate::federation::RouteCaller {
    crate::federation::RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(
        Some(Principal::Reserved {
            module_id: module.into(),
        }),
    ))
}

fn request(method: &str, params: Value, channel: u16, corr: u64) -> Frame {
    let mut flags = Flags::new(false, Priority::Interactive, false);
    if method == OP_BOT_GRANTS_WATCH {
        flags.0 |= subc_protocol::FLAG_SUBSCRIPTION;
    }
    Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        flags,
        channel,
        3,
        corr,
        serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    )
    .unwrap()
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}
