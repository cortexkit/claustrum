use std::{future::Future, time::Duration};

use base64::engine::general_purpose::STANDARD;
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    recovery_transfer::{
        decode_card_statement, transfer_card, RequestBody, TRANSFER_SKEW_LIMIT_MS,
        TRANSFER_VALIDITY_LIMIT_MS,
    },
    signing::key_id_for_public,
    sync_seal::{self, PrivateKey},
    test_support::{approver_texts::jcs, TestTempDir},
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use subc_protocol::{Flags, FrameType, Principal, Priority};

use crate::{
    federation::{
        ingress::{member_id_for_static_key, OP_REPORT_AUTH_FAILURE},
        outbound::{management_surface, RouteCall, Subscription},
        sharing::decode_snapshot,
    },
    tests::{
        federation_fixture_support::{
            poll_once, wait_for_signal, wait_until, Held, Reply, Responder, SharedCallosumStandIn,
            TARGET_MODULE,
        },
        scoped_rig_with_db,
    },
};

use super::super::{
    clock::TimeSample,
    receiving::{Failure, ReceivingPeer, VerifiedOffer},
};
use super::*;

#[path = "local_start_tests.rs"]
pub(in crate::recovery_transfer) mod local_start;

const OWN_STATIC: [u8; 32] = [1; 32];
const OWN_BOX: &str = "11111111111111111111111111111111";
const PEER_BOX: &str = "22222222222222222222222222222222";
const THIRD_BOX: &str = "33333333333333333333333333333333";
const PEER_FP: &str = "222222222222222222222222f1130b7d";
const THIRD_FP: &str = "33333333333333333333333333333333";
const PHONE_FP: &str = "44444444444444444444444444444444";
const PAIRING: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:1";
const CALLER: &str = "fed-computer:222222222222222222222222f1130b7d";
const OTHER: &str = "fed-computer:33333333333333333333333333333333";
const NONCE: &str = "abababababababababababababababab";
const TEST_WALL: u64 = 1_800_000_000_000;
const BOUND_CARD: &str = "transfer-card|opaque";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(in crate::recovery_transfer) struct Rig {
    surface: Arc<ReadSurface>,
    admin: Arc<AdminSurface>,
    store: Arc<EncryptedStore>,
    db: std::path::PathBuf,
    stand: SharedCallosumStandIn,
    computers: Value,
    paired: Value,
    key_id: String,
    pub(in crate::recovery_transfer) signer: String,
    peer_public: [u8; 32],
    _watch: Subscription,
    _root: TestTempDir,
}

impl Rig {
    pub(in crate::recovery_transfer) async fn new() -> Self {
        let (surface, admin, store, db, root) = scoped_rig_with_db(140);
        let surface = Arc::new(
            Arc::into_inner(surface)
                .unwrap()
                .with_fleet_record_machine(Some(OWN_BOX)),
        );
        let admin = Arc::new(
            Arc::into_inner(admin)
                .unwrap()
                .with_login_data_dir(root.path().to_owned()),
        );
        surface.recovery_transfer_peers.use_test_wall(TEST_WALL);
        let own = member_id_for_static_key(&OWN_STATIC);
        store.ensure_fleet_keys(1).unwrap();
        store.fleet_name_current(&"aa".repeat(16)).unwrap();
        store
            .set_federation_self_member_audited(&own, AuditCtx::vault(AuditOp::FederationSelfSet))
            .unwrap();
        let recovery = RecoveryKey::new([9; 32]);
        store
            .stage_recovery_key(RecoveryChange::Created, &recovery)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        let key_id = crate::federation::hub_binding::transfer_local_facts(&store)
            .unwrap()
            .recovery_key_id
            .unwrap();

        let rng = SystemRandom::new();
        let der = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
        let peer_public: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let signer = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der.as_ref())
        );
        let third = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let third = Ed25519KeyPair::from_pkcs8(third.as_ref()).unwrap();
        let keys = Arc::new(json!({"peers":[
            {"class":"computer","fingerprint":PEER_FP,"machine_id":PEER_BOX,"pairing_id":PAIRING,
             "key_record":{"keys":{"fleet_record_ed25519":{"pub":hex(&peer_public),"version":"1"}}}},
            {"class":"computer","fingerprint":THIRD_FP,"machine_id":THIRD_BOX,"pairing_id":PAIRING,
             "key_record":{"keys":{"fleet_record_ed25519":{"pub":hex(third.public_key().as_ref()),"version":"1"}}}},
        ]}));

        // Fixture provenance: written, not recorded. No captured Connected Devices
        // response has a qualifying phone row, so put all proofs on this synthetic row.
        let phone = p256::ecdsa::SigningKey::from_slice(&[11; 32]).unwrap();
        let phone = phone.verifying_key().to_encoded_point(false);
        let paired = json!({"self":{"static_public_key_hex":hex(&OWN_STATIC)},"devices":[
            {"class":"computer","fingerprint":PEER_FP,"pairing_id":PAIRING,"shares":[{"share":"vault","enabled":true}]},
            {"class":"computer","fingerprint":THIRD_FP,"pairing_id":PAIRING,"shares":[{"share":"vault","enabled":true}]},
            {"class":"phone","fingerprint":PHONE_FP,"pairing_id":PAIRING,"shares":[],
             "approval_key_source":"self","direct_pairing":true,"attested_by":"app_attest",
             "approval_public_key_b64url":URL_SAFE_NO_PAD.encode(phone.as_bytes()),
             "approval_key_fingerprint":super::super::approvals::sha256(phone.as_bytes())},
        ]});
        let computers = json!({
            "self":{"fingerprint":own.strip_prefix("fed-computer:").unwrap(),"machine_id":OWN_BOX,"name":"Home"},
            "computers":[
                {"fingerprint":PEER_FP,"machine_id":PEER_BOX,"name":"Studio","connected":true},
                {"fingerprint":THIRD_FP,"machine_id":THIRD_BOX,"name":"Loft","connected":true},
            ],
        });
        let stand = SharedCallosumStandIn::start(&root).await;
        stand.answer(
            TARGET_MODULE,
            "callosum.paired_devices_read",
            Reply::Ok(paired.clone()),
        );
        stand.answer(
            TARGET_MODULE,
            "callosum.computers_read",
            Reply::Ok(computers.clone()),
        );
        stand.answer(
            TARGET_MODULE,
            "callosum.peer_keys_read",
            Reply::Ok((*keys).clone()),
        );
        stand.answer(
            TARGET_MODULE,
            "callosum.peer_keys_watch",
            Reply::Watch((*keys).clone()),
        );
        stand.set_catalog_modules(vec![json!({"module_id":"cingulate","state":"running",
            "capabilities":{"provides":["vault-recovery-transfer/v1","served-time/v1"]}})]);
        stand.answer(
            TARGET_MODULE,
            "consent.app_features",
            Reply::Ok(json!({"apps":[{"kind":"phone","lacks":[]}]})),
        );
        let outbound = OutboundClient::for_daemon(
            stand.connection_file(),
            "claustrum",
            Some("transfer-ingress"),
        );
        let mut watch = wait_for_signal(outbound.subscribe(
            "callosum",
            RouteCall {
                target: management_surface("callosum"),
                prelude: None,
                request: json!({"method":"callosum.peer_keys_watch","params":{}}),
            },
            HOME_OP_DEADLINE,
        ))
        .await
        .unwrap();
        assert!(wait_for_signal(watch.next()).await.unwrap().is_some());
        outbound.set_watched_peer_keys(&watch, Some(keys.clone()));
        assert!(admin.home().attach_outbound(outbound));
        surface.recovery_transfer_peers.set_box(OWN_BOX);
        surface
            .recovery_transfer_peers
            .pairing_observed(decode_snapshot(&paired), Some(false));
        surface.recovery_transfer_peers.pairing_committed();
        surface.recovery_transfer_peers.peers_observed(Some(keys));
        Self {
            surface,
            admin,
            store,
            db,
            stand,
            computers,
            paired,
            key_id,
            signer,
            peer_public,
            _watch: watch,
            _root: root,
        }
    }

    fn offer_params(&self) -> Value {
        json!({"action":"offer","recovery_key_id":self.key_id})
    }

    fn receiving_peer(&self) -> ReceivingPeer {
        ReceivingPeer::new(
            &self.surface.recovery_transfer_peers,
            self.store.clone(),
            self.admin.home().outbound().unwrap().clone(),
        )
    }

    async fn answer_receiving_offer(&self, peer: &ReceivingPeer, key_id: &str, issued_at_ms: u64) {
        let candidate = wait_for_signal(peer.fresh(CALLER)).await.ok().unwrap();
        let offer = Offer {
            process_id: "b".repeat(32),
            sender_binding_sha256: "f".repeat(64),
            sender: candidate.peer().clone(),
            receiver: candidate.own().clone(),
            fleet_id: candidate.fleet().to_owned(),
            recovery_key_id: key_id.to_owned(),
            issued_at_ms,
        };
        self.stand.answer(
            TARGET_MODULE,
            OP_RECOVERY_KEY_COLLECT,
            Reply::Ok(json!(ReplyKind::Offer(offer))),
        );
    }

    pub(in crate::recovery_transfer) async fn receiving_offer(
        &self,
        key_id: &str,
    ) -> (ReceivingPeer, VerifiedOffer) {
        let peer = self.receiving_peer();
        self.answer_receiving_offer(&peer, key_id, TimeSample::now().unwrap().wall_ms)
            .await;
        let offer = wait_for_signal(peer.offer(CALLER, key_id))
            .await
            .ok()
            .unwrap();
        (peer, offer)
    }

    pub(in crate::recovery_transfer) fn import_target(
        &self,
        routes: crate::RouteEpochs,
        expected: &str,
    ) -> super::super::receiving::ImportTarget {
        use crate::recovery_import_route::{preflight, Preflight, StatusView};

        let view = StatusView {
            data_dir: self.db.parent().unwrap().to_owned(),
            fleet: self.admin.fleet_recovery(),
        };
        let Preflight::Confirm(baseline) =
            preflight(&self.store, &routes, &view, expected).unwrap()
        else {
            panic!("the receiver has a different baseline");
        };
        super::super::receiving::ImportTarget {
            surface: self.surface.clone(),
            routes: Arc::new(routes),
            view,
            baseline,
        }
    }

    async fn offer(&self) -> Offer {
        let reply = self
            .call(CALLER, OP_RECOVERY_KEY_COLLECT, self.offer_params())
            .await;
        let PeerReply::Kind(reply) =
            PeerReply::decode(&serde_json::to_vec(&reply).unwrap()).unwrap()
        else {
            panic!("expected offer: {reply}")
        };
        let ReplyKind::Offer(offer) = *reply else {
            panic!("expected offer")
        };
        offer
    }

    fn body(&self, offer: Offer, id: u64) -> RequestBody {
        RequestBody {
            v: RequestBody::VERSION.to_owned(),
            action: MutationAction::Start,
            request_id: format!("{id:032x}"),
            process_id: offer.process_id,
            sender_binding_sha256: offer.sender_binding_sha256,
            sender: offer.sender,
            receiver: offer.receiver,
            fleet_id: offer.fleet_id,
            sender_key_id: crate::federation::hub_binding::transfer_local_facts(&self.store)
                .unwrap()
                .public_key_id,
            receiver_key_id: key_id_for_public(&self.peer_public),
            recovery_key_id: offer.recovery_key_id,
            issued_at_ms: offer.issued_at_ms,
            expires_at_ms: offer.issued_at_ms + TRANSFER_VALIDITY_LIMIT_MS,
            receive_key_b64url: Some(URL_SAFE_NO_PAD.encode([0x21; 1216])),
            request_sha256: None,
        }
    }

    fn sign(&self, body: &RequestBody) -> Value {
        json!(body.sign(&self.signer).unwrap())
    }

    fn pass(&self) -> approval_pass::Pass {
        approval_pass::Pass::new(
            self.store.clone(),
            self.admin.home().outbound().unwrap().clone(),
            self.surface.recovery_transfer_peers.clone(),
        )
    }

    async fn file_card(&self, start: &RequestBody, desktop: bool) -> Value {
        assert_eq!(
            self.call(CALLER, OP_RECOVERY_KEY_REQUEST, self.sign(start))
                .await["state"],
            "requesting"
        );
        self.answer_devices("consent.request", json!({"elicitation_id": BOUND_CARD}));
        let pass = self.pass();
        wait_for_signal(pass.run(pass.feed())).await;
        let waiting = self
            .call(CALLER, OP_RECOVERY_KEY_COLLECT, poll_for(start, None))
            .await;
        assert_eq!(waiting["state"], "waiting", "{waiting}");
        let statement =
            decode_card_statement(waiting["statement_b64url"].as_str().unwrap()).unwrap();
        let card = transfer_card(&statement).unwrap();
        json!({"kind":"vault_recovery_transfer", "dedup_key":start.request_id,
        "elicitation_id":BOUND_CARD, "state":"pending", "created_at_ms":card.issued_at_ms,
        "expires_at_ms":card.expires_at_ms, "vault_recovery_transfer":{
            "statement_b64url":waiting["statement_b64url"],
            "eligible_devices": if desktop { vec![] } else { vec![PHONE_FP] },
            "local_desktop":desktop
        }})
    }

    fn wall(&self, wall_ms: u64) {
        self.surface
            .recovery_transfer_peers
            .giving()
            .unwrap()
            .set_test_wall(wall_ms);
    }

    fn giving_state(&self) -> Value {
        self.surface
            .recovery_transfer_peers
            .giving()
            .unwrap()
            .with_giving(|state, now| Ok(json!(state.reports(now)[0].state)))
            .map_err(|error| error.code)
            .unwrap()
    }

    fn transfer_rows(&self) -> Vec<credentials_core::audit::AuditEntry> {
        self.store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|row| row.op == "recovery_key_transfer_approved")
            .collect()
    }

    fn observe_pairing_notice(&self, body: &Value) {
        let peers = &self.surface.recovery_transfer_peers;
        peers.pairing_body_observed(decode_snapshot(body), Some(false), Some(body));
        peers.pairing_committed();
    }

    async fn call_during_pairing_change(
        &self,
        method: &str,
        params: Value,
        point: FencePoint,
        changed: Value,
    ) -> Value {
        self.at_fence(point, self.call(CALLER, method, params), || {
            self.observe_pairing_notice(&changed);
        })
        .await
    }

    async fn at_fence<T>(
        &self,
        point: FencePoint,
        work: impl Future<Output = T>,
        change: impl FnOnce(),
    ) -> T {
        let (reached, resume, continued) = self.arm_fence(point);
        let change_at_fence = async {
            wait_for_signal(reached).await.unwrap();
            change();
            resume.send(()).unwrap();
            wait_for_signal(continued).await.unwrap();
        };
        let (result, ()) = tokio::join!(work, change_at_fence);
        result
    }

    fn arm_fence(
        &self,
        point: FencePoint,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (queued, reached) = tokio::sync::oneshot::channel();
        let (resume, waiting) = tokio::sync::oneshot::channel();
        let (done, continued) = tokio::sync::oneshot::channel();
        let gate = crate::recovery_transfer::desktop_sign::TestGate {
            queued,
            resume: waiting,
            done,
        };
        assert!(self
            .surface
            .recovery_transfer_peers
            .peer_fence_gate
            .lock()
            .unwrap()
            .replace((point, gate))
            .is_none());
        (reached, resume, continued)
    }

    fn repaired_receiver(&self) -> Value {
        let mut changed = self.paired.clone();
        changed["devices"][0]["pairing_id"] = json!("9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:2");
        changed
    }

    fn rotate_observed_peer_key(&self) {
        let client = self.admin.home().outbound().unwrap();
        let mut keys = (*client.watched_peer_keys().unwrap()).clone();
        let registered = &mut keys["peers"][0]["key_record"]["keys"]["fleet_record_ed25519"];
        let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
        registered["pub"] = json!(hex(key.public_key().as_ref()));
        registered["version"] = json!("2");
        let keys = Arc::new(keys);
        client.set_watched_peer_keys(&self._watch, Some(keys.clone()));
        self.surface
            .recovery_transfer_peers
            .peers_observed(Some(keys));
    }

    fn change_fleet(&self) {
        let successor = "bb".repeat(16);
        let owner = member_id_for_static_key(&OWN_STATIC);
        // Adoption writes through the vault connection, where the transfer
        // generation observes the fleet change. Seed the successor's epoch row first.
        assert_eq!(
            rusqlite::Connection::open(&self.db)
                .unwrap()
                .execute(
                    "INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
                     VALUES (?1, 1, x'00', ?2, json_array(?2), 'current', 1)",
                    [&successor, &owner],
                )
                .unwrap(),
            1
        );
        let before = self.store.recovery_transfer_generation().unwrap();
        let (adoption, _) = self
            .store
            .fleet_adopt_on(&successor, None, TEST_WALL.try_into().unwrap())
            .unwrap();
        assert!(adoption.adopted);
        assert_ne!(self.store.recovery_transfer_generation().unwrap(), before);
    }

    fn replace_local_signing_key(&self) {
        use credentials_core::{fleet::RECORD_KEY_ID, CredentialKind, VaultRecord};

        self.store
            .overwrite_unconditional_audited(
                RECORD_KEY_ID,
                &VaultRecord::new_static(
                    CredentialKind::SigningKey,
                    "vault",
                    self.signer.as_bytes().to_vec(),
                    None,
                ),
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
    }

    async fn approved_phone_request(&self, issue: u64) -> RequestBody {
        let (start, _) = start_with_receiving_key(self, self.offer().await, 1);
        let pending = self.file_card(&start, false).await;
        observe_answer(self, phone_answer(pending, issue), true).await;
        assert_eq!(self.giving_state(), "approved");
        assert_eq!(self.transfer_rows().len(), 1);
        start
    }

    async fn collect(&self, start: &RequestBody) -> Value {
        self.call(
            CALLER,
            OP_RECOVERY_KEY_COLLECT,
            poll_for(start, Some(BOUND_CARD)),
        )
        .await
    }

    fn register_desktop_key(&self, last_byte: u8) -> String {
        use credentials_core::store::approver_key::NewApproverKey;

        let mut scalar = [0; 32];
        scalar[31] = last_byte;
        let held = self
            .store
            .keep_approver_key(OWN_BOX, NewApproverKey::from_scalar_for_test(&scalar))
            .unwrap();
        rusqlite::Connection::open(&self.db)
            .unwrap()
            .execute(
                "INSERT INTO fleet_desktop_key (singleton, public_key) VALUES (1, ?1)",
                [&held.public_key],
            )
            .unwrap();
        held.fingerprint
    }

    fn answer_devices(&self, method: &str, body: Value) {
        self.stand.answer(TARGET_MODULE, method, Reply::Ok(body));
    }

    async fn call(&self, member: &str, method: &str, params: Value) -> Value {
        self.route(
            Principal::Reserved {
                module_id: "callosum".into(),
            },
            member,
            method,
            params,
        )
        .await
    }

    async fn route(
        &self,
        principal: Principal,
        harness: &str,
        method: &str,
        params: Value,
    ) -> Value {
        self.route_raw(
            principal,
            harness,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .await
    }

    async fn route_raw(&self, principal: Principal, harness: &str, body: Vec<u8>) -> Value {
        let (writer, mut replies) = mpsc::channel(1);
        let request = Frame::build_with_version(
            crate::PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            20,
            1,
            1,
            body,
        )
        .unwrap();
        let caller = crate::federation::ingress::map_route_caller(
            &principal,
            harness,
            crate::federation::ingress::MappingGate::On,
        );
        crate::dispatch_route_request(request, &writer, &self.surface, &self.admin, caller)
            .await
            .unwrap();
        let reply = replies.recv().await.unwrap();
        assert_eq!(reply.header.ty, FrameType::Response);
        serde_json::from_slice::<Value>(&reply.body).unwrap()["result"].clone()
    }
}

#[tokio::test]
async fn recovery_transfer_local_start_keeps_admin_routes_independent_and_joins_once() {
    use crate::{
        desktop_confirm::{ConfirmFailure, OperatorConfirmation},
        federation::remote_read::fed_provider_module,
        recovery_transfer::clock::TimeSample,
        transfer_local::{START, STATUS},
        Egress, RouteEpochs, OP_ADMIN_CHALLENGE, OP_ADMIN_OP, PROTOCOL_VERSION,
    };
    use credentials_core::{
        admin_auth::{AdminMacKey, TranscriptParts},
        enrollment::decode_lower_hex_32,
        key::{MasterKey, MASTER_KEY_LEN},
    };
    use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};
    use tokio::sync::{mpsc, oneshot};

    struct Here(mpsc::UnboundedSender<(Value, oneshot::Sender<Value>)>);
    #[async_trait::async_trait]
    impl OperatorConfirmation for Here {
        async fn confirm(
            &self,
            _: OperatorConfirmRequest,
        ) -> Result<OperatorConfirmReply, ConfirmFailure> {
            panic!("a transfer question must not use a remotely answerable confirmation")
        }
        async fn confirm_here(&self, request: Value) -> Result<Value, ConfirmFailure> {
            let (send, receive) = oneshot::channel();
            self.0.send((request, send)).unwrap();
            Ok(receive.await.unwrap())
        }
    }

    async fn dispatch(
        rig: &Rig,
        routes: &Arc<RouteEpochs>,
        channel: u16,
        method: &str,
        params: Value,
    ) -> mpsc::Receiver<Frame> {
        let (route, receive) = mpsc::channel(1);
        let (control, _) = mpsc::channel(1);
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            crate::control_flags(),
            channel,
            1,
            1,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .unwrap();
        crate::handle_frame(
            frame,
            &Egress { route, control },
            &rig.surface,
            &rig.admin,
            routes,
        )
        .await
        .unwrap();
        receive
    }

    async fn result(mut frames: mpsc::Receiver<Frame>) -> Value {
        let frame = wait_for_signal(frames.recv()).await.unwrap();
        assert_eq!(frame.header.ty, FrameType::Response);
        serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
    }

    async fn admin(
        rig: &Rig,
        routes: &Arc<RouteEpochs>,
        channel: u16,
        body: Value,
    ) -> mpsc::Receiver<Frame> {
        let challenge =
            result(dispatch(rig, routes, channel, OP_ADMIN_CHALLENGE, json!({})).await).await;
        let decode = |key: &str| decode_lower_hex_32(challenge[key].as_str().unwrap()).unwrap();
        let key = MasterKey::from_bytes([140; MASTER_KEY_LEN]);
        let body = body.to_string();
        let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
            vault_id: &decode("vault_id_hex"),
            key_id: key.key_id(),
            nonce: &decode("nonce_hex"),
            op_body: body.as_bytes(),
        });
        dispatch(
            rig,
            routes,
            channel,
            OP_ADMIN_OP,
            json!({"op_body":body,"tag_hex":hex(&tag)}),
        )
        .await
    }

    let rig = Rig::new().await;
    let routes = Arc::new(RouteEpochs::default());
    for channel in [2, 3] {
        routes.install(channel, 1);
        rig.admin
            .record_connector_bind(channel, 1, Principal::Direct, "", None, None, None, None);
    }
    let (prompts, mut questions) = mpsc::unbounded_channel();
    rig.admin
        .attach_desktop_confirmation(Arc::new(Here(prompts)));
    let expected = recovery_key_id(&RecoveryKey::new([8; 32]));
    let evidence = &rig.surface.recovery_transfer_peers;
    let selected = wait_for_signal(evidence.refresh(
        rig.store.clone(),
        rig.admin.home().outbound().unwrap(),
        Side::Receiver,
        CALLER,
        Instant::now() + HOME_OP_DEADLINE,
    ))
    .await
    .unwrap();
    let offer = Offer {
        process_id: "b".repeat(32),
        sender_binding_sha256: "f".repeat(64),
        sender: credentials_core::recovery_transfer::Endpoint {
            name: "Studio".into(),
            ..selected.peer().clone()
        },
        receiver: selected.own().clone(),
        fleet_id: selected.fleet().to_owned(),
        recovery_key_id: expected.clone(),
        issued_at_ms: TimeSample::now().unwrap().wall_ms,
    };
    rig.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_COLLECT,
        Reply::Ok(json!(ReplyKind::Offer(offer))),
    );
    let (peer_seen, peer_start) = oneshot::channel();
    let peer_seen = Mutex::new(Some(peer_seen));
    rig.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_REQUEST,
        Reply::Handler(Responder(Arc::new(move |params| {
            peer_seen
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(params)
                .unwrap();
            Box::pin(std::future::pending())
        }))),
    );

    let start = |id: u128, replace| json!({"op":START,"v":2,"from":CALLER,"expect_id":expected,"replace":replace,"start_id":format!("{id:032x}")});
    let start_id = start(1, true)["start_id"].clone();
    let timing = || json!({"op":STATUS,"v":2,"start_id":start_id});
    let original = admin(&rig, &routes, 2, start(1, true)).await;
    let (question, yes) = wait_for_signal(questions.recv()).await.unwrap();
    let (own, sender) =
        credentials_core::recovery_transfer::offer_display_ids(&selected.own().computer, CALLER)
            .unwrap();
    assert_eq!(question["summary"], format!("Import key from Studio there ({sender}) to {own}? Your previous recovery key may stop opening your cloud backups. Keep the new key somewhere safe."));
    assert_eq!(question["answer_at"], "this_computer");
    let before = result(admin(&rig, &routes, 3, timing()).await).await;
    let boot = evidence.receiving().unwrap().boot_id().to_owned();
    assert_eq!(
        before,
        json!({"boot_id":boot,"question":true,"handoff_age_ms":null})
    );
    assert!(rig.store.recovery_transfer_progress().unwrap().is_none());
    let duplicate = result(admin(&rig, &routes, 3, start(1, true)).await).await;
    assert_eq!(
        duplicate,
        json!({"error":{"code":"invalid_params","class":"permanent","origin":"local","prompt_shown":false}})
    );
    let hidden = result(admin(&rig, &routes, 3, timing()).await).await;
    assert_eq!(hidden["error"]["code"], "request_unknown");
    yes.send(json!({"op":"operator.confirm","outcome":"confirmed","answered_at":"this_computer","interactive":true})).unwrap();

    let started = result(original).await;
    assert_eq!(started["result"], "started");
    let transfer = &started["transfer"];
    assert_eq!(transfer["state"], "requesting");
    assert_ne!(transfer["request_id"], start_id);
    let mutation = wait_for_signal(peer_start).await.unwrap();
    let decoded = SignedMutation::decode(&serde_json::to_vec(&mutation).unwrap()).unwrap();
    assert_eq!(transfer["request_id"], decoded.body().request_id);
    assert_eq!(
        rig.store
            .recovery_transfer_progress()
            .unwrap()
            .unwrap()
            .request_id,
        decoded.body().request_id
    );

    let joined = result(admin(&rig, &routes, 3, start(2, true)).await).await;
    assert_eq!(joined, started);
    let join_timing = result(
        admin(
            &rig,
            &routes,
            3,
            json!({"op":STATUS,"v":2,"start_id":start(2, true)["start_id"]}),
        )
        .await,
    )
    .await;
    assert!(join_timing["handoff_age_ms"].is_u64());
    assert_eq!(
        join_timing,
        json!({"boot_id":boot,"question":false,"handoff_age_ms":join_timing["handoff_age_ms"]})
    );
    let changed = result(admin(&rig, &routes, 3, start(3, false)).await).await;
    assert_eq!(
        changed,
        json!({"error":{"code":"recovery_busy","class":"transient","origin":"local","prompt_shown":false}})
    );
    assert!(questions.try_recv().is_err());
    let methods = rig.stand.methods(&fed_provider_module(CALLER));
    assert_eq!(
        methods
            .iter()
            .filter(|method| *method == OP_RECOVERY_KEY_COLLECT)
            .count(),
        1
    );
    assert_eq!(
        methods
            .iter()
            .filter(|method| *method == OP_RECOVERY_KEY_REQUEST)
            .count(),
        1
    );
}

fn code(reply: &Value) -> &str {
    reply["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("expected a refusal, got kind {:?}", reply["kind"].as_str()))
}

#[tokio::test]
async fn recovery_peer_ingress_refuses_wrong_carriers_and_shapes_before_reads() {
    let rig = Rig::new().await;
    let offer = rig.offer().await;
    let start = rig.body(offer, 1);
    let before = rig.stand.methods("callosum");
    for (principal, harness) in [
        (Principal::Direct, CALLER),
        (
            Principal::Reserved {
                module_id: "callosum".into(),
            },
            "callosum-self",
        ),
        (
            Principal::Reserved {
                module_id: "callosum".into(),
            },
            "fed-phone:44444444444444444444444444444444",
        ),
    ] {
        for (method, params) in [
            (OP_RECOVERY_KEY_COLLECT, rig.offer_params()),
            (OP_RECOVERY_KEY_REQUEST, rig.sign(&start)),
        ] {
            assert_eq!(
                code(&rig.route(principal.clone(), harness, method, params).await),
                "not_found"
            );
        }
    }
    for (method, mut params) in [
        (OP_RECOVERY_KEY_COLLECT, rig.offer_params()),
        (OP_RECOVERY_KEY_REQUEST, rig.sign(&start)),
    ] {
        for field in ["handle", "enrollment_token"] {
            params[field] = json!("refused-before-read");
            assert_eq!(
                code(&rig.call(CALLER, method, params.clone()).await),
                "invalid_params"
            );
            params.as_object_mut().unwrap().remove(field);
        }
    }
    for (method, params) in [
        (OP_RECOVERY_KEY_REQUEST, rig.offer_params()),
        (OP_RECOVERY_KEY_COLLECT, rig.sign(&start)),
    ] {
        assert_eq!(
            code(&rig.call(CALLER, method, params).await),
            "invalid_params"
        );
    }
    assert_eq!(
        code(
            &rig.call(OTHER, OP_RECOVERY_KEY_REQUEST, rig.sign(&start))
                .await
        ),
        "not_found"
    );
    assert_eq!(rig.stand.methods("callosum"), before);

    let params = rig.offer_params();
    let duplicate = format!(
        r#"{{"method":"{OP_RECOVERY_KEY_COLLECT}","params":{{"action":"poll","action":"offer","recovery_key_id":"{}"}}}}"#,
        rig.key_id
    );
    assert!(matches!(
        Request::decode(OP_RECOVERY_KEY_COLLECT, &params, duplicate.as_bytes()),
        Err(ContractError::Invalid)
    ));
}

#[tokio::test]
async fn recovery_peer_ingress_rejects_duplicate_members_in_signed_mutation_params() {
    let rig = Rig::new().await;
    let start = rig.body(rig.offer().await, 1);
    let params = rig.sign(&start);
    let raw = format!(
        r#"{{"method":"{OP_RECOVERY_KEY_REQUEST}","params":{{"body_b64url":{body},"body_b64url":{body},"signature_b64url":{signature}}}}}"#,
        body = params["body_b64url"],
        signature = params["signature_b64url"],
    );
    let before = rig.stand.methods("callosum");
    let refused = rig
        .route_raw(
            Principal::Reserved {
                module_id: "callosum".into(),
            },
            CALLER,
            raw.into_bytes(),
        )
        .await;
    assert_eq!(code(&refused), "invalid_params");
    assert_eq!(rig.stand.methods("callosum"), before);

    let valid = rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, params).await;
    assert_eq!(valid["state"], "requesting");
}

#[tokio::test]
async fn recovery_peer_ingress_repeat_cannot_recover_a_receipt_after_a_binding_change() {
    let rig = Rig::new().await;
    let start = rig.body(rig.offer().await, 1);
    rig.file_card(&start, false).await;
    let signed = rig.sign(&start);
    let original = rig
        .call(CALLER, OP_RECOVERY_KEY_REQUEST, signed.clone())
        .await;
    assert_eq!(original["state"], "waiting");
    assert_eq!(original["card_id"], BOUND_CARD);

    // The authenticated member and its key still match, but its original
    // raw roster name is gone. An exact signed repeat keeps the old binding.
    let mut renamed = rig.computers.clone();
    renamed["computers"][0]["name"] = json!("Studio West");
    rig.answer_devices("callosum.computers_read", renamed);
    let refused = rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, signed).await;
    assert_eq!(code(&refused), "transfer_binding_changed");
    assert!(refused.get("kind").is_none());
}

#[tokio::test]
async fn recovery_peer_ingress_checks_names_both_identities_fleet_and_binding() {
    let rig = Rig::new().await;
    let start = rig.body(rig.offer().await, 1);
    let mut reversed = rig.computers.clone();
    reversed["computers"].as_array_mut().unwrap().reverse();
    rig.answer_devices("callosum.computers_read", reversed);
    assert_eq!(
        rig.offer().await.sender_binding_sha256,
        start.sender_binding_sha256
    );

    let mut swapped = rig.computers.clone();
    swapped["computers"][0]["machine_id"] = json!(THIRD_BOX);
    swapped["computers"][1]["machine_id"] = json!(PEER_BOX);
    let mut shared_box = rig.computers.clone();
    shared_box["computers"][0]["machine_id"] = json!(OWN_BOX);
    let mut shared_fingerprint = rig.computers.clone();
    shared_fingerprint["computers"][0]["fingerprint"] =
        rig.computers["self"]["fingerprint"].clone();
    let mut absent_name = rig.computers.clone();
    absent_name["self"].as_object_mut().unwrap().remove("name");
    let mut empty_name = rig.computers.clone();
    empty_name["computers"][0]["name"] = json!("\u{00ad}");
    let mut ambiguous_cleaned = rig.computers.clone();
    ambiguous_cleaned["self"]["name"] = json!("Stu\u{00ad}dio");

    let recordings: Value = serde_json::from_str(include_str!(
        "../../../credentials-module/tests/fixtures/cingulate/vault-recovery-transfer-statements-v1/statements.json"
    )).unwrap();
    let sample = recordings["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "matching-short-ids")
        .unwrap();
    let statement = decode_card_statement(sample["statement_b64url"].as_str().unwrap()).unwrap();
    let card = transfer_card(&statement).unwrap();
    assert_eq!(card.sender.name, card.receiver.name);
    let mut recorded_names = rig.computers.clone();
    recorded_names["self"]["name"] = json!(card.sender.name);
    recorded_names["computers"][0]["name"] = json!(card.receiver.name);

    for bad in [
        swapped,
        shared_box,
        shared_fingerprint,
        absent_name,
        empty_name,
        ambiguous_cleaned,
        recorded_names,
    ] {
        rig.answer_devices("callosum.computers_read", rig.computers.clone());
        let control = rig.body(rig.offer().await, 1);
        rig.answer_devices("callosum.computers_read", bad);
        assert_eq!(
            code(
                &rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, rig.offer_params())
                    .await
            ),
            "not_found"
        );
        assert_eq!(
            code(
                &rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.sign(&control))
                    .await
            ),
            "not_found"
        );
    }

    rig.answer_devices("callosum.computers_read", rig.computers.clone());
    let mut start = rig.body(rig.offer().await, 1);
    let fleet = start.fleet_id.clone();
    start.fleet_id = if fleet == "00".repeat(16) {
        "aa".repeat(16)
    } else {
        "00".repeat(16)
    };
    assert_eq!(
        code(
            &rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.sign(&start))
                .await
        ),
        "not_found"
    );
    start.fleet_id = fleet;
    let mut equal_names = start.clone();
    equal_names.sender.name = card.sender.name.clone();
    equal_names.receiver.name = card.receiver.name.clone();
    assert_eq!(
        code(
            &rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.sign(&equal_names))
                .await
        ),
        "not_found"
    );
    let mut wrong_signature = rig.sign(&start);
    wrong_signature["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode([0; 64]));
    assert_eq!(
        code(
            &rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, wrong_signature)
                .await
        ),
        "not_found"
    );

    let mut disabled = rig.paired.clone();
    disabled["devices"][0]["shares"][0]["enabled"] = json!(false);
    for paired in [disabled, rig.paired.clone()] {
        let shared = paired["devices"][0]["shares"][0]["enabled"] == true;
        rig.surface
            .recovery_transfer_peers
            .pairing_observed(decode_snapshot(&paired), Some(false));
        rig.surface.recovery_transfer_peers.pairing_committed();
        rig.answer_devices("callosum.paired_devices_read", paired);
        let reply = rig
            .call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.sign(&start))
            .await;
        assert_eq!(
            code(&reply),
            if shared {
                "transfer_binding_changed"
            } else {
                "not_found"
            }
        );
    }
    let renewed_offer = rig.offer().await;
    assert_ne!(
        renewed_offer.sender_binding_sha256,
        start.sender_binding_sha256
    );
    let new = rig.body(renewed_offer, 1);
    assert_eq!(
        rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.sign(&new))
            .await["state"],
        "requesting"
    );
    let mut renamed = rig.computers.clone();
    renamed["self"]["name"] = json!("Home 2");
    rig.answer_devices("callosum.computers_read", renamed);
    assert_eq!(
        code(
            &rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, poll_for(&new, None))
                .await
        ),
        "transfer_binding_changed"
    );
}

fn start_digest(body: &RequestBody) -> String {
    super::super::approvals::sha256(&body.canonical_bytes().unwrap())
}

fn poll_for(start: &RequestBody, card_id: Option<&str>) -> Value {
    let mut params = json!({"action":"poll", "process_id":start.process_id,
        "request_id":start.request_id,"request_sha256":start_digest(start),"nonce":NONCE});
    if let Some(card_id) = card_id {
        params["card_id"] = json!(card_id);
    }
    params
}

fn control(start: &RequestBody, action: MutationAction) -> RequestBody {
    RequestBody {
        action,
        receive_key_b64url: None,
        request_sha256: Some(start_digest(start)),
        ..start.clone()
    }
}

fn allow_envelope(pending: &Value, device: &str, issued_at_ms: u64) -> String {
    let statement = decode_card_statement(
        pending["vault_recovery_transfer"]["statement_b64url"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    URL_SAFE_NO_PAD.encode(jcs(&json!({
        "v":"ck-vault-recovery-transfer-envelope/v1", "decision":"allow",
        "device_fingerprint":device, "issued_at_ms":issued_at_ms,
        "request_id": pending["dedup_key"], "statement_sha256":statement.sha256(),
    })))
}

fn settled(mut pending: Value, route: Value, envelope: &str, signature: &[u8]) -> Value {
    pending["state"] = json!("answered");
    pending["answered_choice_id"] = json!("allow");
    pending["answered_at_ms"] = pending["created_at_ms"].clone();
    pending["answered_route"] = route;
    pending["envelope_b64url"] = json!(envelope);
    pending["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(signature));
    pending
}

fn phone_sign(envelope: &str) -> p256::ecdsa::DerSignature {
    use p256::ecdsa::signature::Signer as _;
    p256::ecdsa::SigningKey::from_slice(&[11; 32])
        .unwrap()
        .sign(&URL_SAFE_NO_PAD.decode(envelope).unwrap())
}

fn phone_answer(pending: Value, issue: u64) -> Value {
    let envelope = allow_envelope(&pending, PHONE_FP, issue);
    settled(
        pending,
        json!({"kind":"phone","device":PHONE_FP,"build":"production"}),
        &envelope,
        phone_sign(&envelope).as_bytes(),
    )
}

async fn observe_answer(rig: &Rig, answer: Value, by_id: bool) {
    let pass = rig.pass();
    let mut feed = pass.feed();
    if by_id {
        rig.answer_devices("consent.get", answer);
    } else {
        // The by-ID lookup is not needed to retrieve an answer carried by the feed.
        rig.answer_devices(
            "consent.get",
            json!({"error":{"code":"elicitation_not_found"}}),
        );
        feed.extend(&[answer]);
    }
    wait_for_signal(pass.run(feed)).await;
}

fn start_with_receiving_key(rig: &Rig, offer: Offer, id: u64) -> (RequestBody, PrivateKey) {
    let private = PrivateKey::from_seed(&[21; 32], &[45; 64]).unwrap();
    let public = private.public_key().unwrap();
    let mut start = rig.body(offer, id);
    start.receive_key_b64url = Some(
        URL_SAFE_NO_PAD.encode([public.ml_kem_768.as_slice(), public.x25519.as_slice()].concat()),
    );
    (start, private)
}

#[tokio::test]
async fn recovery_peer_ingress_audits_the_answer_then_signs_a_nonce_bound_seal() {
    use credentials_core::{fleet::RECORD_KEY_ID, signing::public_key_ed25519};

    let rig = Rig::new().await;
    let (start, private) = start_with_receiving_key(&rig, rig.offer().await, 1);
    let pending = rig.file_card(&start, false).await;
    let answer = phone_answer(pending.clone(), TEST_WALL);
    rig.wall(TEST_WALL + 180_000);

    // Neither form of not-found proves a decision. A later successful by-ID
    // read recovers the answer even with no feed event and an older envelope.
    for refusal in [
        json!({"ok":false,"code":"not_found"}),
        json!({"error":{"code":"elicitation_not_found"}}),
    ] {
        observe_answer(&rig, refusal, true).await;
        assert_eq!(rig.giving_state(), "waiting");
        assert!(rig.transfer_rows().is_empty());
    }
    observe_answer(&rig, answer.clone(), true).await;
    observe_answer(&rig, answer, false).await;
    let rows = rig.transfer_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].actor, "vault");
    assert_eq!(rows[0].alarm_reason.as_deref(), Some("admin_write"));
    let statement_hash = decode_card_statement(
        pending["vault_recovery_transfer"]["statement_b64url"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .sha256()
    .to_string();
    assert_eq!(
        rows[0].payload_hash.as_deref(),
        Some(statement_hash.as_str())
    );
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);

    for card in [None, Some("wrong-card")] {
        let receipt = rig
            .call(CALLER, OP_RECOVERY_KEY_COLLECT, poll_for(&start, card))
            .await;
        assert_eq!(receipt["kind"], "receipt");
        assert_eq!(receipt["state"], "approved");
        assert_eq!(receipt["nonce"], NONCE);
    }
    let reply = rig
        .call(
            CALLER,
            OP_RECOVERY_KEY_COLLECT,
            poll_for(&start, Some(BOUND_CARD)),
        )
        .await;
    let PeerReply::Kind(reply) = PeerReply::decode(&serde_json::to_vec(&reply).unwrap()).unwrap()
    else {
        panic!("expected a sealed reply")
    };
    let ReplyKind::Sealed(sealed) = *reply else {
        panic!("expected a sealed reply")
    };
    assert_eq!(
        json!(sealed.context),
        json!({
            "v":"ck-vault-recovery-delivery/v1", "process_id":start.process_id,
            "request_id":start.request_id, "request_sha256":start_digest(&start),
            "statement_sha256":statement_hash, "card_id":BOUND_CARD,
            "sender":start.sender, "receiver":start.receiver, "fleet_id":start.fleet_id,
            "recovery_key_id":start.recovery_key_id, "nonce":NONCE,
            "issued_at_ms":TEST_WALL + 180_000, "expires_at_ms":TEST_WALL + 190_000,
        })
    );
    let meta = rig.store.meta(RECORD_KEY_ID).unwrap();
    let record = rig
        .store
        .get_snapshot(RECORD_KEY_ID, &meta.incarnation.unwrap())
        .unwrap();
    let public_hex =
        public_key_ed25519(std::str::from_utf8(record.record.payload.expose()).unwrap())
            .unwrap()
            .public_key_hex;
    let public =
        std::array::from_fn(|i| u8::from_str_radix(&public_hex[i * 2..i * 2 + 2], 16).unwrap());
    sealed.verify(&public).unwrap();
    let plaintext = sync_seal::open(
        &private,
        &URL_SAFE_NO_PAD
            .decode(&sealed.encapsulation_b64url)
            .unwrap(),
        &URL_SAFE_NO_PAD.decode(&sealed.ciphertext_b64url).unwrap(),
        &sealed.context.aad().unwrap(),
    )
    .unwrap();
    assert!(
        plaintext.as_ref() == [9; 32],
        "seal did not open to the selected fixture key"
    );

    rig.wall(start.expires_at_ms - 1);
    let mut last = poll_for(&start, Some(BOUND_CARD));
    let last_nonce = "bc".repeat(16);
    last["nonce"] = json!(last_nonce);
    let at_end = rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, last).await;
    assert_eq!(at_end["kind"], "sealed");
    assert_eq!(at_end["context"]["nonce"], last_nonce);
    assert_eq!(at_end["context"]["issued_at_ms"], start.expires_at_ms - 1);
    assert_eq!(at_end["context"]["expires_at_ms"], start.expires_at_ms);

    let mut paired = rig.paired.clone();
    paired["devices"][2]["attested_by"] = json!("none");
    rig.answer_devices("callosum.paired_devices_read", paired);
    let mut next = poll_for(&start, Some(BOUND_CARD));
    next["nonce"] = json!("cd".repeat(16));
    let refused = rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, next).await;
    assert_eq!(code(&refused), "transfer_approval_invalid");
    assert!(refused.get("context").is_none());
    assert_eq!(rig.giving_state(), "approved");
    assert_eq!(rig.transfer_rows(), rows);
}

#[tokio::test]
async fn recovery_peer_ingress_checks_envelope_issue_time_by_feed_and_by_id() {
    for by_id in [false, true] {
        for (ahead, state, rows) in [(120_000, "approved", 1), (120_001, "failed", 0)] {
            let rig = Rig::new().await;
            let start = rig.body(rig.offer().await, 1);
            let pending = rig.file_card(&start, false).await;
            observe_answer(&rig, phone_answer(pending, TEST_WALL + ahead), by_id).await;
            assert_eq!(rig.giving_state(), state);
            assert_eq!(rig.transfer_rows().len(), rows);
        }
    }
}

#[tokio::test]
async fn recovery_peer_ingress_pairing_change_at_offer_fence_suppresses_offer() {
    let rig = Rig::new().await;
    rig.offer().await;
    let refused = rig
        .call_during_pairing_change(
            OP_RECOVERY_KEY_COLLECT,
            rig.offer_params(),
            FencePoint::Offer,
            rig.repaired_receiver(),
        )
        .await;
    assert_eq!(code(&refused), "transfer_binding_changed");
    assert!(refused.get("kind").is_none());
}

#[tokio::test]
async fn recovery_peer_ingress_pairing_change_at_reservation_fence_leaves_no_reservation() {
    let rig = Rig::new().await;
    let start = rig.body(rig.offer().await, 1);
    let refused = rig
        .call_during_pairing_change(
            OP_RECOVERY_KEY_REQUEST,
            rig.sign(&start),
            FencePoint::Reserve,
            rig.repaired_receiver(),
        )
        .await;
    assert_eq!(code(&refused), "transfer_binding_changed");
    assert!(!rig
        .surface
        .recovery_transfer_peers
        .giving()
        .unwrap()
        .with_giving(|state, now| Ok(state.known_request(&start.request_id, now)))
        .map_err(|error| error.code)
        .unwrap());
    assert!(rig
        .store
        .recovery_transfer_withdrawals()
        .unwrap()
        .is_empty());
    assert!(!rig.stand.saw_method("consent.request"));
}

#[tokio::test]
async fn recovery_peer_ingress_pairing_change_at_receipt_fence_suppresses_receipt() {
    let rig = Rig::new().await;
    let start = rig.body(rig.offer().await, 1);
    rig.file_card(&start, false).await;
    let refused = rig
        .call_during_pairing_change(
            OP_RECOVERY_KEY_COLLECT,
            poll_for(&start, None),
            FencePoint::Receipt,
            rig.repaired_receiver(),
        )
        .await;
    assert_eq!(code(&refused), "transfer_binding_changed");
    assert!(refused.get("kind").is_none());
}

#[tokio::test]
async fn recovery_peer_ingress_pairing_change_at_release_discards_the_seal() {
    let rig = Rig::new().await;
    let start = rig.approved_phone_request(TEST_WALL).await;
    let refused = rig
        .call_during_pairing_change(
            OP_RECOVERY_KEY_COLLECT,
            poll_for(&start, Some(BOUND_CARD)),
            FencePoint::Release,
            rig.repaired_receiver(),
        )
        .await;
    assert_eq!(code(&refused), "transfer_binding_changed");
    assert!(refused.get("context").is_none());
    assert_eq!(rig.transfer_rows().len(), 1);
}

#[tokio::test]
async fn recovery_peer_ingress_rechecks_envelope_time_after_sealing() {
    let rig = Rig::new().await;
    let start = rig.approved_phone_request(TEST_WALL + 1).await;
    // At the permitted rollback limit for the request, the answer's later
    // timestamp lies one millisecond beyond the allowed skew.
    let refused = rig
        .at_fence(FencePoint::Release, rig.collect(&start), || {
            rig.wall(TEST_WALL - TRANSFER_SKEW_LIMIT_MS);
        })
        .await;
    assert_eq!(code(&refused), "transfer_approval_invalid");
    assert!(refused.get("context").is_none());
    assert_eq!(rig.transfer_rows().len(), 1);
}

#[tokio::test]
async fn recovery_peer_ingress_refuses_to_seal_a_different_recovery_key() {
    let rig = Rig::new().await;
    let start = rig.approved_phone_request(TEST_WALL).await;
    let refused = rig
        .at_fence(FencePoint::Seal, rig.collect(&start), || {
            rig.store
                .stage_recovery_key(RecoveryChange::Replaced, &RecoveryKey::new([10; 32]))
                .unwrap();
            rig.store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
        })
        .await;
    // The later generation check would report a binding change; the replacement
    // must be rejected before it is ever sealed against the original card.
    assert_eq!(code(&refused), "transfer_key_unavailable");
    assert!(refused.get("context").is_none());
    assert_eq!(rig.transfer_rows().len(), 1);
}

#[tokio::test]
async fn recovery_transfer_reply_signing_refuses_a_replaced_record_key() {
    use credentials_core::{fleet::RECORD_KEY_ID, CredentialKind, VaultRecord};

    let rig = Rig::new().await;
    let start = rig.approved_phone_request(TEST_WALL).await;
    let reply = rig.collect(&start).await;
    let PeerReply::Kind(reply) = PeerReply::decode(&serde_json::to_vec(&reply).unwrap()).unwrap()
    else {
        panic!("expected a successful collect");
    };
    let ReplyKind::Sealed(mut sealed) = *reply else {
        panic!("expected a sealed reply");
    };
    sealed.signature_b64url.clear();
    rig.store
        .overwrite_unconditional_audited(
            RECORD_KEY_ID,
            &VaultRecord::new_static(
                CredentialKind::SigningKey,
                "vault",
                rig.signer.as_bytes().to_vec(),
                None,
            ),
            AuditCtx::admin(AuditOp::Overwrite),
        )
        .unwrap();
    let replacement_id = key_id_for_public(&rig.peer_public);
    assert_ne!(replacement_id, start.sender_key_id);
    assert_eq!(
        sign_recovery_transfer_reply(&rig.store, &start.sender_key_id, &mut sealed),
        Err(RefusalCode::TransferBindingChanged)
    );
    assert!(sealed.signature_b64url.is_empty());
    sign_recovery_transfer_reply(&rig.store, &replacement_id, &mut sealed).unwrap();
    sealed.verify(&rig.peer_public).unwrap();
}

#[tokio::test]
async fn recovery_peer_ingress_rejects_a_restored_phone_proof_from_a_new_revision() {
    let rig = Rig::new().await;
    let start = rig.approved_phone_request(TEST_WALL).await;
    let mut changed = rig.paired.clone();
    changed["devices"][2]["direct_pairing"] = json!(false);
    let refused = rig
        .at_fence(FencePoint::Release, rig.collect(&start), || {
            rig.observe_pairing_notice(&changed);
            rig.observe_pairing_notice(&rig.paired);
        })
        .await;
    assert_eq!(code(&refused), "transfer_approvals_unavailable");
    assert!(refused.get("context").is_none());
    assert_eq!(rig.transfer_rows().len(), 1);
}

#[tokio::test]
async fn recovery_peer_ingress_observed_phone_loss_discards_a_prepared_first_seal() {
    let rig = Rig::new().await;
    let (start, _) = start_with_receiving_key(&rig, rig.offer().await, 1);
    let pending = rig.file_card(&start, false).await;
    observe_answer(&rig, phone_answer(pending, TEST_WALL), true).await;
    assert_eq!(rig.giving_state(), "approved");
    let mut changed = rig.paired.clone();
    changed["devices"][2]["direct_pairing"] = json!(false);
    let refused = rig
        .call_during_pairing_change(
            OP_RECOVERY_KEY_COLLECT,
            poll_for(&start, Some(BOUND_CARD)),
            FencePoint::Release,
            changed,
        )
        .await;
    assert_eq!(code(&refused), "transfer_approval_invalid");
    assert!(refused.get("context").is_none());
    assert_eq!(rig.giving_state(), "failed");
    assert_eq!(rig.transfer_rows().len(), 1);
}

#[tokio::test]
async fn recovery_peer_ingress_rejects_unsigned_and_ineligible_answers_before_audit() {
    for variant in [
        "no signature",
        "changed signature",
        "missing build",
        "simulator",
        "other device",
        "mixed route",
        "signer revoked",
    ] {
        let rig = Rig::new().await;
        let start = rig.body(rig.offer().await, 1);
        let pending = rig.file_card(&start, false).await;
        let mut answer = phone_answer(pending, TEST_WALL);
        match variant {
            "no signature" => {
                let digest = super::super::approvals::sha256(
                    &URL_SAFE_NO_PAD
                        .decode(answer["envelope_b64url"].as_str().unwrap())
                        .unwrap(),
                );
                answer["vaultRecoveryTransfer"] = json!({"envelope_sha256":digest});
                answer.as_object_mut().unwrap().remove("signature_b64url");
            }
            "changed signature" => {
                let mut bytes = URL_SAFE_NO_PAD
                    .decode(answer["signature_b64url"].as_str().unwrap())
                    .unwrap();
                *bytes.last_mut().unwrap() ^= 1;
                answer["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(bytes));
            }
            "missing build" => {
                answer["answered_route"]
                    .as_object_mut()
                    .unwrap()
                    .remove("build");
            }
            "simulator" => answer["answered_route"]["build"] = json!("simulator"),
            "other device" => answer["answered_route"]["device"] = json!("55".repeat(16)),
            "mixed route" => answer["answered_route"]["kind"] = json!("local_desktop"),
            "signer revoked" => {
                let mut roster = rig.paired.clone();
                roster["devices"][2]["direct_pairing"] = json!(false);
                rig.answer_devices("callosum.paired_devices_read", roster);
            }
            _ => unreachable!(),
        }
        observe_answer(&rig, answer, true).await;
        let reply = rig
            .call(
                CALLER,
                OP_RECOVERY_KEY_COLLECT,
                poll_for(&start, Some(BOUND_CARD)),
            )
            .await;
        assert_eq!(reply["state"], "failed", "{variant}");
        assert_eq!(reply["reason"], "transfer_approval_invalid", "{variant}");
        assert!(rig.transfer_rows().is_empty(), "{variant}");
    }
}

#[tokio::test]
async fn recovery_peer_ingress_losing_a_signer_before_first_release_keeps_only_the_audit() {
    let rig = Rig::new().await;
    let (start, _) = start_with_receiving_key(&rig, rig.offer().await, 1);
    let pending = rig.file_card(&start, false).await;
    observe_answer(&rig, phone_answer(pending, TEST_WALL), false).await;
    assert_eq!(rig.giving_state(), "approved");
    assert_eq!(rig.transfer_rows().len(), 1);

    let mut roster = rig.paired.clone();
    roster["devices"][2]["pairing_id"] = json!("9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:2");
    rig.answer_devices("callosum.paired_devices_read", roster);
    let reply = rig
        .call(
            CALLER,
            OP_RECOVERY_KEY_COLLECT,
            poll_for(&start, Some(BOUND_CARD)),
        )
        .await;
    assert_eq!(code(&reply), "transfer_approval_invalid");
    assert_eq!(rig.giving_state(), "failed");
    assert_eq!(rig.transfer_rows().len(), 1);
    let ack = rig
        .call(
            CALLER,
            OP_RECOVERY_KEY_REQUEST,
            rig.sign(&control(&start, MutationAction::Ack)),
        )
        .await;
    assert_eq!(code(&ack), "transfer_request_conflict");
}

#[tokio::test]
async fn recovery_peer_ingress_does_not_audit_a_claim_that_expires_before_append() {
    let rig = Rig::new().await;
    let (start, _) = start_with_receiving_key(&rig, rig.offer().await, 1);
    let pending = rig.file_card(&start, false).await;
    rig.answer_devices("consent.get", phone_answer(pending, TEST_WALL));
    let pass = rig.pass();
    rig.at_fence(FencePoint::BeforeAuditAppend, pass.run(pass.feed()), || {
        rig.wall(start.expires_at_ms);
    })
    .await;
    assert!(rig.transfer_rows().is_empty());
    assert_eq!(rig.giving_state(), "expired");
}

#[tokio::test]
async fn recovery_peer_ingress_rechecks_local_vault_state_after_the_audit_commit() {
    let rig = Rig::new().await;
    let (start, _) = start_with_receiving_key(&rig, rig.offer().await, 1);
    let pending = rig.file_card(&start, false).await;
    rig.answer_devices("consent.get", phone_answer(pending, TEST_WALL));
    let pass = rig.pass();
    rig.at_fence(FencePoint::AfterAuditAppend, pass.run(pass.feed()), || {
        assert_eq!(rig.transfer_rows().len(), 1);
        // Change only the vault's stored state, without sending a pairing notice.
        rig.store.record_removal_from_account(true).unwrap();
    })
    .await;
    assert_eq!(rig.giving_state(), "failed");
    assert_eq!(rig.transfer_rows().len(), 1);
}

#[tokio::test]
async fn recovery_peer_ingress_an_expired_seal_window_returns_an_approved_receipt() {
    let rig = Rig::new().await;
    let start = rig.approved_phone_request(TEST_WALL).await;
    let next_wall = TEST_WALL + TRANSFER_SEAL_WINDOW_LIMIT_MS;
    let receipt = rig
        .at_fence(FencePoint::Release, rig.collect(&start), || {
            rig.wall(next_wall);
        })
        .await;
    assert_eq!(receipt["kind"], "receipt");
    assert_eq!(receipt["state"], "approved");
    assert_eq!(receipt["nonce"], NONCE);
    assert!(receipt.get("context").is_none());
    let ack = rig
        .call(
            CALLER,
            OP_RECOVERY_KEY_REQUEST,
            rig.sign(&control(&start, MutationAction::Ack)),
        )
        .await;
    assert_eq!(code(&ack), "transfer_request_conflict");

    let fresh = rig.collect(&start).await;
    assert_eq!(fresh["context"]["issued_at_ms"], next_wall);
    assert_eq!(fresh["context"]["card_id"], BOUND_CARD);
    assert_eq!(rig.transfer_rows().len(), 1);
}

#[tokio::test]
async fn recovery_peer_ingress_an_expired_request_does_not_return_an_approved_receipt() {
    let rig = Rig::new().await;
    let start = rig.approved_phone_request(TEST_WALL).await;
    let refused = rig
        .at_fence(FencePoint::Release, rig.collect(&start), || {
            rig.wall(start.expires_at_ms);
        })
        .await;
    assert_eq!(code(&refused), "transfer_expired");
    assert!(refused.get("context").is_none());
    assert_eq!(rig.giving_state(), "expired");
}

#[tokio::test]
async fn recovery_peer_ingress_never_collects_or_retries_a_failed_or_uncertain_audit() {
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    use credentials_core::{contract, MasterKey};

    for lost_result in [false, true] {
        let rig = Rig::new().await;
        let (start, _) = start_with_receiving_key(&rig, rig.offer().await, 1);
        let pending = rig.file_card(&start, false).await;
        let answer = phone_answer(pending, TEST_WALL);
        let db = rig.db.clone();
        if !lost_result {
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER refuse_transfer_audit AFTER INSERT ON audit_log
                 WHEN NEW.op = 'recovery_key_transfer_approved'
                 BEGIN SELECT RAISE(ABORT, 'injected transfer audit rollback'); END;",
                )
                .unwrap();
        }
        rig.answer_devices("consent.get", answer.clone());
        let mut pass = rig.pass();
        pass.lose_committed_append_result = lost_result;
        wait_for_signal(pass.run(pass.feed())).await;
        drop(pass);
        if !lost_result {
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute_batch("DROP TRIGGER refuse_transfer_audit")
                .unwrap();
        }
        observe_answer(&rig, answer, false).await;
        let refused = rig
            .call(
                CALLER,
                OP_RECOVERY_KEY_COLLECT,
                poll_for(&start, Some(BOUND_CARD)),
            )
            .await;
        assert_eq!(refused["state"], "failed");
        assert_eq!(refused["reason"], "store_error");
        assert!(refused.get("context").is_none());
        assert_eq!(rig.giving_state(), "failed");
        let Rig {
            store,
            surface,
            admin,
            _root,
            ..
        } = rig;
        drop((store, surface, admin));
        let reopened = EncryptedStore::open(
            open_sqlite(&StorageDescriptor {
                module_id: contract::MODULE_ID.into(),
                storage_namespace: contract::STORAGE_NAMESPACE.into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: db.to_string_lossy().into_owned(),
                },
            })
            .unwrap(),
            MasterKey::from_bytes([140; 32]),
        )
        .unwrap();
        assert_eq!(reopened.verify_audit_chain().unwrap(), None);
        assert_eq!(
            reopened
                .read_audit(None)
                .unwrap()
                .iter()
                .filter(|row| row.op == "recovery_key_transfer_approved")
                .count(),
            usize::from(lost_result)
        );
    }
}

async fn file_desktop_card(rig: &Rig) -> (RequestBody, PrivateKey, Value) {
    let mut roster = rig.paired.clone();
    roster["devices"].as_array_mut().unwrap().pop();
    rig.answer_devices("callosum.paired_devices_read", roster);
    rig.answer_devices(
        "consent.app_features",
        json!({"apps":[{"kind":"desktop","lacks":[]}]}),
    );

    let (start, private) = start_with_receiving_key(rig, rig.offer().await, 1);
    let pending = rig.file_card(&start, true).await;
    let filed = rig
        .stand
        .ledger()
        .into_iter()
        .find_map(|row| match row {
            crate::tests::federation_fixture_support::Ledger::Request {
                method, params, ..
            } if method == "consent.request" => Some(params),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        filed["vault_recovery_transfer"],
        pending["vault_recovery_transfer"]
    );
    (start, private, pending)
}

#[tokio::test]
async fn recovery_peer_ingress_files_for_the_phone_when_the_desktop_cannot_show_a_question() {
    use crate::tests::federation_fixture_support::Ledger;

    let rig = Rig::new().await;
    rig.surface
        .recovery_transfer_peers
        .set_test_transfer_key(&[0x21; 32]);
    let mut computers = rig.computers.clone();
    // Long visible names can be shortened. Variation selectors can survive wire
    // name cleaning, but leave no displayable name for the desktop question.
    computers["computers"][0]["name"] = json!("\u{fe0f}".repeat(200));
    rig.answer_devices("callosum.computers_read", computers);
    rig.answer_devices(
        "consent.app_features",
        json!({"apps":[{"kind":"phone","lacks":[]},{"kind":"desktop","lacks":[]}]}),
    );

    let (start, _) = start_with_receiving_key(&rig, rig.offer().await, 1);
    let pending = rig.file_card(&start, false).await;
    let mut asked_phone = false;
    let mut filed = false;
    for row in rig.stand.ledger() {
        let Ledger::Request { method, params, .. } = row else {
            continue;
        };
        match method.as_str() {
            "consent.app_features" => {
                assert_eq!(params["local_desktop"], false);
                assert_eq!(params["devices"], json!([PHONE_FP]));
                asked_phone = true;
            }
            "consent.request" => {
                assert_eq!(
                    params["vault_recovery_transfer"],
                    pending["vault_recovery_transfer"]
                );
                filed = true;
            }
            _ => (),
        }
    }
    assert!(asked_phone && filed);
}

async fn allow_on_desktop(rig: &Rig, pending: &Value) -> Value {
    use crate::desktop_confirm::{ConfirmFailure, OperatorConfirmation};
    use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};

    struct Here;
    #[async_trait::async_trait]
    impl OperatorConfirmation for Here {
        async fn confirm(
            &self,
            _: OperatorConfirmRequest,
        ) -> Result<OperatorConfirmReply, ConfirmFailure> {
            panic!("the recovery transfer question must be asked at this computer")
        }

        async fn confirm_here(&self, request: Value) -> Result<Value, ConfirmFailure> {
            assert_eq!(request["answer_at"], "this_computer");
            assert_eq!(request["summary"], "Give the recovery key to Studio (222222222222222222222222f1130b7d) from 72cd6e8422c407fb6d098690f1130b7d?");
            Ok(
                json!({"op":"operator.confirm", "outcome":"confirmed", "answered_at":"this_computer", "interactive":true}),
            )
        }
    }

    const DESKTOP: u16 = 21;
    let routes = Arc::new(crate::RouteEpochs::default());
    routes.install(DESKTOP, 1);
    rig.admin.record_connector_bind(
        DESKTOP,
        1,
        Principal::Direct,
        "",
        Some("alfonso-desktop".into()),
        None,
        None,
        None,
    );
    rig.admin.attach_desktop_confirmation(Arc::new(Here));
    rig.answer_devices("consent.get", pending.clone());
    let (route, mut replies) = mpsc::channel(1);
    let (control, _) = mpsc::channel(1);
    let frame = Frame::build_with_version(
        crate::PROTOCOL_VERSION,
        FrameType::Request,
        crate::control_flags(),
        DESKTOP,
        1,
        1,
        serde_json::to_vec(&json!({
            "method":crate::approver_key::TRANSFER_ALLOW,
            "params":{"statement_b64url":pending["vault_recovery_transfer"]["statement_b64url"]},
        }))
        .unwrap(),
    )
    .unwrap();
    crate::handle_frame(
        frame,
        &crate::Egress { route, control },
        &rig.surface,
        &rig.admin,
        &routes,
    )
    .await
    .unwrap();
    let reply = wait_for_signal(replies.recv()).await.unwrap();
    assert_eq!(reply.header.ty, FrameType::Response);
    serde_json::from_slice::<Value>(&reply.body).unwrap()["result"].clone()
}

async fn submit_desktop_answer(rig: &Rig, pending: Value, signed: Value, features: &[&str]) {
    let record = Arc::new(std::sync::Mutex::new(pending));
    rig.stand.answer(
        TARGET_MODULE,
        "consent.answer",
        Reply::Handler(Responder(Arc::new(move |params| {
            let mut record = record.lock().unwrap();
            assert_eq!(params["elicitationId"], record["elicitation_id"]);
            assert_eq!(params["choiceId"], "allow");
            assert_eq!(record["state"], "pending");
            let statement = decode_card_statement(
                record["vault_recovery_transfer"]["statement_b64url"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            let envelope = params["envelope_b64url"].as_str().unwrap();
            credentials_core::recovery_transfer::decode_approval_envelope(envelope, &statement)
                .unwrap();
            let signature = URL_SAFE_NO_PAD
                .decode(params["signature_b64url"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                p256::ecdsa::Signature::from_der(&signature)
                    .unwrap()
                    .to_der()
                    .as_bytes(),
                signature
            );
            *record = settled(
                record.clone(),
                json!({"kind":"local_desktop"}),
                envelope,
                &signature,
            );
            Box::pin(std::future::ready(Reply::Ok(record.clone())))
        }))),
    );
    let app = OutboundClient::for_daemon(
        rig.stand.connection_file(),
        "alfonso-desktop",
        Some("desktop-answer"),
    );
    let answer = wait_for_signal(crate::access_cingulate::Cingulate::new(&app).transfer_call(
        "consent.answer", json!({"elicitationId": BOUND_CARD, "choiceId":"allow", "clientFeatures":features,
            "envelope_b64url": signed["envelope_b64url"], "signature_b64url": signed["signature_b64url"]}),
        Instant::now() + HOME_OP_DEADLINE,
    )).await.unwrap();
    assert_eq!(answer["envelope_b64url"], signed["envelope_b64url"]);
    assert_eq!(answer["signature_b64url"], signed["signature_b64url"]);
    observe_answer(rig, answer, true).await;
}

#[tokio::test]
async fn recovery_peer_ingress_desktop_transfer_allow_through_approvals_releases_once() {
    const FINGERPRINT: &str = "698bea63dc44a344663ff1429aea10842df27b6b991ef25866b2c6c02cdcc5be";
    let rig = Rig::new().await;
    let mut scalar = [0; 32];
    scalar[31] = 1;
    assert_eq!(
        rig.surface
            .recovery_transfer_peers
            .set_test_transfer_key(&scalar)
            .fingerprint,
        FINGERPRINT
    );
    assert!(rig.store.approver_key(OWN_BOX).unwrap().is_none());
    let (start, private, pending) = file_desktop_card(&rig).await;
    let signed = allow_on_desktop(&rig, &pending).await;
    submit_desktop_answer(
        &rig,
        pending,
        signed,
        &[
            "vault-recovery-transfer",
            "served-time",
            "vault-recovery-transfer-local",
        ],
    )
    .await;
    assert_eq!(rig.giving_state(), "approved");
    let reply = rig.collect(&start).await;
    let PeerReply::Kind(reply) = PeerReply::decode(&serde_json::to_vec(&reply).unwrap()).unwrap()
    else {
        panic!("expected a sealed reply");
    };
    let ReplyKind::Sealed(sealed) = *reply else {
        panic!("expected a sealed reply");
    };
    let plaintext = sync_seal::open(
        &private,
        &URL_SAFE_NO_PAD
            .decode(&sealed.encapsulation_b64url)
            .unwrap(),
        &URL_SAFE_NO_PAD.decode(&sealed.ciphertext_b64url).unwrap(),
        &sealed.context.aad().unwrap(),
    )
    .unwrap();
    assert!(
        plaintext.as_ref() == [9; 32],
        "did not release the requested fixture key"
    );
    let ack = rig
        .call(
            CALLER,
            OP_RECOVERY_KEY_REQUEST,
            rig.sign(&control(&start, MutationAction::Ack)),
        )
        .await;
    assert_eq!(ack["state"], "delivered");
    let repeated = rig.collect(&start).await;
    assert_ne!(repeated["kind"], "sealed");
    assert!(repeated.get("context").is_none());
    let rows = rig.transfer_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].credential_id.as_deref(), Some(format!(
        "recovery-transfer|{CALLER}|{PEER_BOX}|{}|{}|dHJhbnNmZXItY2FyZHxvcGFxdWU|local_desktop|{FINGERPRINT}",
        start.recovery_key_id, start.request_id,
    ).as_str()));
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);
}

#[tokio::test]
async fn recovery_peer_ingress_rejects_an_old_app_answer_as_invalid_not_declined() {
    use p256::ecdsa::signature::Signer as _;
    let rig = Rig::new().await;
    let original = rig.register_desktop_key(1);
    let (start, _, pending) = file_desktop_card(&rig).await;
    let envelope = allow_envelope(&pending, &original, TEST_WALL);
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let key = p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
    let signature: p256::ecdsa::DerSignature =
        key.sign(&URL_SAFE_NO_PAD.decode(&envelope).unwrap());
    submit_desktop_answer(
        &rig,
        pending,
        json!({"envelope_b64url":envelope,
        "signature_b64url":URL_SAFE_NO_PAD.encode(signature.as_bytes())}),
        &["vault-recovery-transfer", "served-time"],
    )
    .await;
    assert_eq!(rig.giving_state(), "failed");
    let refused = rig.collect(&start).await;
    assert_eq!(refused["state"], "failed");
    assert_eq!(refused["reason"], "transfer_approval_invalid");
    assert!(refused.get("context").is_none());
    assert!(rig.transfer_rows().is_empty());
}

#[tokio::test]
async fn recovery_peer_ingress_returns_only_receipts_and_keeps_release_accounting() {
    use super::super::giving::CardReceipt;
    use credentials_core::recovery_transfer::{AnswerAt, ReceiptState};

    let rig = Rig::new().await;
    let audit_before = rig.store.read_audit(None).unwrap();
    let start = rig.body(rig.offer().await, 1);
    assert_eq!(
        code(
            &rig.call(
                CALLER,
                OP_RECOVERY_KEY_REQUEST,
                rig.sign(&control(&start, MutationAction::Ack))
            )
            .await
        ),
        "transfer_request_unknown"
    );
    let cancelled = rig
        .call(
            CALLER,
            OP_RECOVERY_KEY_REQUEST,
            rig.sign(&control(&start, MutationAction::Cancel)),
        )
        .await;
    assert_eq!(
        cancelled,
        json!({"kind":"receipt","process_id":start.process_id,"request_id":start.request_id,
        "request_sha256":start_digest(&start),"state":"cancelled"})
    );
    assert_eq!(
        rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.sign(&start))
            .await,
        cancelled
    );
    let giving = rig.surface.recovery_transfer_peers.giving().unwrap();
    assert!(giving
        .with_giving(|state, now| Ok(state.approval_jobs(now).is_empty()))
        .map_err(|error| error.code)
        .unwrap());

    let start = rig.body(rig.offer().await, 2);
    assert_eq!(
        rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.sign(&start))
            .await["state"],
        "requesting"
    );
    let busy = rig
        .call(CALLER, OP_RECOVERY_KEY_COLLECT, rig.offer_params())
        .await;
    assert_eq!(code(&busy), "transfer_receiver_busy");
    assert!(busy["error"]["retry_at_ms"].as_u64().unwrap() > start.issued_at_ms);
    let poll = rig
        .call(CALLER, OP_RECOVERY_KEY_COLLECT, poll_for(&start, None))
        .await;
    assert_eq!(
        poll,
        json!({"kind":"receipt","process_id":start.process_id,"request_id":start.request_id,
        "request_sha256":start_digest(&start),"state":"requesting","nonce":NONCE})
    );
    assert_eq!(
        code(
            &rig.call(OTHER, OP_RECOVERY_KEY_COLLECT, poll_for(&start, None))
                .await
        ),
        "transfer_request_unknown"
    );

    // Install receipt and accounting state without an answer. Neither the card
    // ID nor a release marker can substitute for the verified answer bytes.
    let card_id = "test-approved-card";
    giving
        .with_giving(|state, now| {
            let job = state
                .approval_jobs(now)
                .pop()
                .expect("only the admitted start queued a card");
            assert_eq!(job.key.id, start.request_id);
            state.bind_card(
                &job.key,
                CardReceipt {
                    card_id: card_id.into(),
                    statement_b64url: URL_SAFE_NO_PAD.encode(job.prepared.statement.bytes()),
                    answer_at: AnswerAt {
                        phone: true,
                        local_desktop: false,
                    },
                },
                now,
            )?;
            state.mark_authorized(&job.key, now)?;
            state
                .mark_released(&job.key, card_id, now, u64::MAX, || Ok(now))
                .map(|_| ())
        })
        .map_err(|error| error.code)
        .unwrap();
    let reply = rig
        .call(
            CALLER,
            OP_RECOVERY_KEY_COLLECT,
            poll_for(&start, Some(card_id)),
        )
        .await;
    assert_eq!(code(&reply), "transfer_approval_invalid");
    assert!(reply.get("context").is_none());
    let cancel = rig
        .call(
            CALLER,
            OP_RECOVERY_KEY_REQUEST,
            rig.sign(&control(&start, MutationAction::Cancel)),
        )
        .await;
    assert_eq!(cancel["state"], "cancelled");
    assert!(cancel.get("statement_b64url").is_none());
    assert!(matches!(
        giving
            .with_giving(|state, now| Ok(state.reports(now)[0].state))
            .map_err(|error| error.code)
            .unwrap(),
        ReceiptState::Approved
    ));
    assert_eq!(rig.store.read_audit(None).unwrap(), audit_before);
    assert!(rig
        .store
        .recovery_transfer_withdrawals()
        .unwrap()
        .is_empty());
    assert!(!rig.stand.saw_method("consent.request"));
}

#[tokio::test]
async fn recovery_peer_ingress_checks_reader_and_selected_key_before_reservation() {
    let rig = Rig::new().await;
    let start = rig.body(rig.offer().await, 1);
    let mut wrong_key = rig.offer_params();
    wrong_key["recovery_key_id"] = json!("00".repeat(16));
    assert_eq!(
        code(&rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, wrong_key).await),
        "transfer_key_unavailable"
    );
    for (reply, expected) in [
        (Reply::Ok(json!({"apps":[]})), "transfer_no_reader"),
        (
            Reply::RouteRefusal("unavailable".into()),
            "transfer_approvals_unavailable",
        ),
    ] {
        rig.stand
            .answer(TARGET_MODULE, "consent.app_features", reply);
        assert_eq!(
            code(
                &rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, rig.offer_params())
                    .await
            ),
            expected
        );
        assert_eq!(
            code(
                &rig.call(CALLER, OP_RECOVERY_KEY_REQUEST, rig.sign(&start))
                    .await
            ),
            expected
        );
        assert_eq!(
            code(
                &rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, poll_for(&start, None))
                    .await
            ),
            "transfer_request_unknown"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn recovery_peer_ingress_stalled_roster_read_has_bounded_fair_waiters() {
    let rig = wait_for_signal(Rig::new()).await;
    assert_eq!(
        wait_for_signal(rig.offer()).await.recovery_key_id,
        rig.key_id
    );
    let held = Held::new();
    rig.stand.answer(
        TARGET_MODULE,
        "callosum.computers_read",
        Reply::Hold(held.clone()),
    );
    let mut first = std::pin::pin!(rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, rig.offer_params()));
    held.arrived_before(&mut first).await;
    for _ in 0..2 {
        assert_eq!(
            code(
                &wait_for_signal(rig.call(CALLER, OP_RECOVERY_KEY_COLLECT, rig.offer_params()))
                    .await
            ),
            "home_unavailable"
        );
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    let mut second = std::pin::pin!(rig.call(OTHER, OP_RECOVERY_KEY_COLLECT, rig.offer_params()));
    assert!(poll_once(&mut second).await.is_none());
    // The request is dispatched on its own task, not held up by the transfer's
    // Connected Devices reads or its queued waiter.
    let report =
        json!({"credential_id":"oauth:anthropic:work","record_version":1,"provider_status":401});
    let unrelated = wait_for_signal(rig.call(OTHER, OP_REPORT_AUTH_FAILURE, report)).await;
    assert_eq!(code(&unrelated), "not_found");
    tokio::time::advance(HOME_OP_DEADLINE).await;
    assert_eq!(
        code(&wait_for_signal(&mut second).await),
        "home_unavailable"
    );
    assert_eq!(code(&wait_for_signal(&mut first).await), "home_unavailable");
    rig.answer_devices("callosum.computers_read", rig.computers.clone());
    held.release(Reply::Ok(rig.computers.clone()));
    let next = wait_for_signal(rig.call(OTHER, OP_RECOVERY_KEY_COLLECT, rig.offer_params())).await;
    assert_eq!(next["kind"], "offer", "{next}");
}

#[tokio::test]
async fn recovery_receiver_refuses_a_sender_changed_before_installation_without_sending() {
    receiver_commit_case(CommitCase::InstallBindingChanged).await;
}

#[tokio::test(start_paused = true)]
async fn recovery_receiver_refuses_an_offer_outside_its_clock_skew_before_signing() {
    let rig = Rig::new().await;
    let mut peer = rig.receiving_peer();
    peer.offer_wall = Some(TEST_WALL);
    for (issue, accepted) in [
        (TEST_WALL - TRANSFER_SKEW_LIMIT_MS, true),
        (TEST_WALL + TRANSFER_SKEW_LIMIT_MS, true),
        (TEST_WALL - TRANSFER_SKEW_LIMIT_MS - 1, false),
        (TEST_WALL + TRANSFER_SKEW_LIMIT_MS + 1, false),
    ] {
        rig.answer_receiving_offer(&peer, &rig.key_id, issue).await;
        let offered = wait_for_signal(peer.offer(CALLER, &rig.key_id)).await;
        if accepted {
            assert_eq!(offered.ok().unwrap().offered().issued_at_ms, issue);
        } else {
            assert!(matches!(
                offered,
                Err(Failure::Peer(RefusalBody {
                    code: RefusalCode::TransferClock,
                    ..
                }))
            ));
        }
    }
    assert!(!rig
        .stand
        .methods(&crate::federation::remote_read::fed_provider_module(CALLER))
        .contains(&OP_RECOVERY_KEY_REQUEST.to_owned()));
}

#[tokio::test(start_paused = true)]
async fn recovery_receiver_discards_the_start_if_the_sender_changes_during_signing() {
    use super::super::receiving::Prepared;

    let rig = Rig::new().await;
    let (peer, offer) = rig.receiving_offer(&rig.key_id).await;
    let prepared = rig
        .at_fence(
            FencePoint::AfterReceiveSign,
            Prepared::after_confirmation(&peer, offer),
            || rig.observe_pairing_notice(&rig.repaired_receiver()),
        )
        .await;
    assert!(matches!(prepared, Err(Failure::SenderChanged)));
    assert!(rig.store.recovery_transfer_progress().unwrap().is_none());
    assert!(!rig
        .stand
        .methods(&crate::federation::remote_read::fed_provider_module(CALLER))
        .contains(&OP_RECOVERY_KEY_REQUEST.to_owned()));
}

async fn receiving_ack(rig: &Rig) -> (ReceivingPeer, RequestBody) {
    let (peer, offer) = rig.receiving_offer(&rig.key_id).await;
    let (_, mut ack) = offer.start_body(
        &[0x21; 1216],
        "9".repeat(32),
        TEST_WALL,
        TEST_WALL + TRANSFER_VALIDITY_LIMIT_MS,
    );
    ack.request_sha256 = Some(super::super::approvals::sha256(
        &ack.canonical_bytes().unwrap(),
    ));
    ack.action = MutationAction::Ack;
    ack.receive_key_b64url = None;
    (peer, ack)
}

#[tokio::test(start_paused = true)]
async fn recovery_receiver_does_not_enter_ack_signing_with_a_changed_local_identity() {
    for change in ["signing key", "fleet", "member"] {
        let rig = Rig::new().await;
        let (peer, ack) = receiving_ack(&rig).await;
        assert!(peer.sign_ack(&ack).is_ok());
        match change {
            "signing key" => rig.replace_local_signing_key(),
            "fleet" => rig.change_fleet(),
            "member" => assert!(rig
                .store
                .set_federation_self_member_audited(
                    OTHER,
                    AuditCtx::vault(AuditOp::FederationSelfSet),
                )
                .unwrap()),
            _ => unreachable!(),
        }
        // The signer also checks its key ID. Observe entry to distinguish
        // rejecting the changed key before signing from the signer's refusal.
        let (mut entered, resume, _) = rig.arm_fence(FencePoint::BeforeAckSign);
        drop(resume);
        let result = tokio::task::spawn_blocking(move || peer.sign_ack(&ack))
            .await
            .unwrap();
        assert!(matches!(result, Err(Failure::SenderChanged)), "{change}");
        assert_eq!(
            entered.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty),
            "{change}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn recovery_receiver_discards_an_ack_if_the_local_identity_changes_during_signing() {
    let rig = Rig::new().await;
    let (peer, ack) = receiving_ack(&rig).await;
    let result = rig
        .at_fence(
            FencePoint::AfterAckSign,
            async {
                tokio::task::spawn_blocking(move || peer.sign_ack(&ack))
                    .await
                    .unwrap()
            },
            || rig.change_fleet(),
        )
        .await;
    assert!(matches!(result, Err(Failure::SenderChanged)));
}

#[tokio::test]
async fn recovery_receiver_rechecks_the_frozen_peer_at_the_last_commit_fence() {
    receiver_commit_case(CommitCase::BindingChanged(BindingChange::Pairing)).await;
    receiver_commit_case(CommitCase::BindingChanged(BindingChange::PeerKey)).await;
    receiver_commit_case(CommitCase::BindingChanged(BindingChange::Fleet)).await;
}

#[tokio::test]
async fn recovery_receiver_confirms_audits_and_sends_one_ack_for_each_carrier() {
    receiver_commit_case(CommitCase::Confirmed(
        super::super::receiving::Carrier::Desktop,
    ))
    .await;
    receiver_commit_case(CommitCase::Confirmed(
        super::super::receiving::Carrier::Admin,
    ))
    .await;
}

#[tokio::test]
async fn recovery_receiver_progress_failures_stop_or_preserve_the_real_outcome() {
    receiver_commit_case(CommitCase::FailStartRecord).await;
    receiver_commit_case(CommitCase::FailCommitRecord).await;
    receiver_commit_case(CommitCase::FailStoredRecord).await;
    receiver_commit_case(CommitCase::FailStatusReread).await;
}

#[tokio::test]
async fn recovery_receiver_can_cancel_after_the_commit_record_but_not_after_staging() {
    receiver_commit_case(CommitCase::CancelBeforeCommit).await;
    receiver_commit_case(CommitCase::CancelAfterStage).await;
}

#[tokio::test]
async fn recovery_receiver_unfinished_writes_never_ack_and_reopen_uses_the_vault_actor() {
    use super::super::receiving::Carrier;
    receiver_commit_case(CommitCase::LoseWriter).await;
    receiver_commit_case(CommitCase::CrashAfterPublication(Carrier::Desktop)).await;
    receiver_commit_case(CommitCase::CrashAfterPublication(Carrier::Admin)).await;
}

#[tokio::test]
async fn recovery_receiver_refuses_a_changed_unreadable_baseline_without_writing() {
    receiver_commit_case(CommitCase::UnreadableChanged).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BindingChange {
    Pairing,
    PeerKey,
    Fleet,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitCase {
    InstallBindingChanged,
    BindingChanged(BindingChange),
    Confirmed(super::super::receiving::Carrier),
    FailStartRecord,
    FailCommitRecord,
    FailStoredRecord,
    FailStatusReread,
    CancelBeforeCommit,
    CancelAfterStage,
    UnreadableChanged,
    LoseWriter,
    CrashAfterPublication(super::super::receiving::Carrier),
}

async fn receiver_commit_case(case: CommitCase) {
    use super::super::{
        receiving::{CancelOutcome, Carrier, Phase, Prepared},
        Side,
    };
    use crate::{
        federation::remote_read::fed_provider_module, recovery_import_route::ImportHooks,
        RouteEpochs,
    };
    use credentials_core::{
        recovery::{
            inject_wrap_file_fault, overwrite_confirmed_recovery_envelope_for_test,
            recovery_key_id, WrapFileFault,
        },
        recovery_transfer::CardBinding,
    };

    let rig = Rig::new().await;
    let data_dir = rig.db.parent().unwrap().to_owned();
    let damage_confirmed = |bytes: &[u8]| {
        let conn = rusqlite::Connection::open(&rig.db).unwrap();
        assert_eq!(
            overwrite_confirmed_recovery_envelope_for_test(&conn, bytes).unwrap(),
            1
        );
    };
    if case == CommitCase::UnreadableChanged {
        damage_confirmed(b"unreadable baseline");
    }
    let expected = recovery_key_id(&RecoveryKey::new([8; 32]));
    let source = fed_provider_module(CALLER);
    let evidence = &rig.surface.recovery_transfer_peers;
    let outbound = rig.admin.home().outbound().unwrap();
    let peer = ReceivingPeer::new(evidence, rig.store.clone(), outbound.clone());
    let service = evidence.receiving().unwrap();
    assert_eq!(
        service.boot_id(),
        evidence.giving().unwrap().boot_id().unwrap()
    );

    rig.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_COLLECT,
        Reply::Permanent("fed_not_exposed".to_owned()),
    );
    assert!(matches!(
        wait_for_signal(peer.offer(CALLER, &rig.key_id)).await,
        Err(Failure::UpdateNeeded)
    ));
    rig.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_COLLECT,
        Reply::RetrySafe("fed_peer_offline".to_owned()),
    );
    assert!(matches!(
        wait_for_signal(peer.offer(CALLER, &rig.key_id)).await,
        Err(Failure::SenderUnavailable)
    ));
    rig.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_COLLECT,
        Reply::RouteRefusal("not_found".to_owned()),
    );
    assert!(matches!(
        wait_for_signal(peer.offer(CALLER, &rig.key_id)).await,
        Err(Failure::Peer(RefusalBody {
            code: RefusalCode::NotFound,
            ..
        }))
    ));

    let selected = wait_for_signal(evidence.refresh(
        rig.store.clone(),
        outbound,
        Side::Receiver,
        CALLER,
        Instant::now() + HOME_OP_DEADLINE,
    ))
    .await
    .unwrap();
    let other_boot = "b".repeat(32);
    let offer = Offer {
        process_id: other_boot.clone(),
        sender_binding_sha256: "f".repeat(64),
        sender: credentials_core::recovery_transfer::Endpoint {
            name: "Studio over there".into(),
            ..selected.peer().clone()
        },
        receiver: credentials_core::recovery_transfer::Endpoint {
            name: "Home over there".into(),
            ..selected.own().clone()
        },
        fleet_id: selected.fleet().to_owned(),
        recovery_key_id: expected.clone(),
        issued_at_ms: TimeSample::now().unwrap().wall_ms,
    };
    let approved_offer = json!(ReplyKind::Offer(offer));
    rig.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_COLLECT,
        Reply::Ok(approved_offer.clone()),
    );
    let row_fault = match case {
        CommitCase::FailStartRecord => Some(("INSERT", "requesting")),
        CommitCase::FailCommitRecord => Some(("UPDATE", "committing")),
        CommitCase::FailStoredRecord => Some(("UPDATE", "stored")),
        _ => None,
    };
    if let Some((event, phase)) = row_fault {
        rusqlite::Connection::open(&rig.db).unwrap().execute_batch(&format!(
            "CREATE TRIGGER refuse_progress BEFORE {event} ON settings
             WHEN NEW.name = 'recovery.transfer_progress' AND json_extract(NEW.value, '$.state') = '{phase}'
             BEGIN SELECT RAISE(ABORT, 'fixture refuses progress'); END;"
        )).unwrap();
    }

    // The test responder holds only public request material; its selected key is
    // an isolated fixture. It first returns a card, then seals for that exact poll.
    let request: Arc<Mutex<Option<(RequestBody, String, String)>>> = Arc::new(Mutex::new(None));
    let bound = request.clone();
    let acks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let acks_observed = acks.clone();
    let receiver = Arc::downgrade(&rig.store);
    rig.stand.answer(
        TARGET_MODULE,
        OP_RECOVERY_KEY_REQUEST,
        Reply::Handler(Responder(Arc::new(move |params| {
            let bound = bound.clone();
            let acks = acks_observed.clone();
            let receiver = receiver.clone();
            Box::pin(async move {
                let mutation =
                    SignedMutation::decode(&serde_json::to_vec(&params).unwrap()).unwrap();
                if mutation.body().action != MutationAction::Start {
                    let (start, digest, _) = bound.lock().unwrap().clone().unwrap();
                    let body = mutation.body();
                    assert_eq!(body.request_id, start.request_id);
                    assert_eq!(body.request_sha256.as_deref(), Some(digest.as_str()));
                    assert!(body.receive_key_b64url.is_none());
                    let state = match body.action {
                        MutationAction::Ack => {
                            let receiver = receiver.upgrade().unwrap();
                            assert!(!receiver.has_pending_recovery_key().unwrap());
                            assert_eq!(
                                recovery_key_id(
                                    &receiver.read_confirmed_recovery_key().unwrap().unwrap()
                                ),
                                start.recovery_key_id
                            );
                            assert_eq!(acks.fetch_add(1, std::sync::atomic::Ordering::SeqCst), 0);
                            // Losing the peer's reply must not cause another ack or another import.
                            return Reply::RetrySafe("fed_peer_offline".to_owned());
                        }
                        MutationAction::Cancel => ReceiptState::Cancelled,
                        MutationAction::Start => unreachable!(),
                    };
                    return Reply::Ok(json!(ReplyKind::Receipt(Receipt {
                        process_id: start.process_id,
                        request_id: start.request_id,
                        request_sha256: digest,
                        state,
                        nonce: None,
                        card_id: None,
                        statement_b64url: None,
                        answer_at: None,
                        reason: None,
                    })));
                }
                let start = mutation.body().clone();
                assert!(start.action == MutationAction::Start);
                let saved = receiver
                    .upgrade()
                    .unwrap()
                    .recovery_transfer_progress()
                    .unwrap()
                    .unwrap();
                assert_eq!(saved.request_id, start.request_id);
                assert_eq!(
                    saved.state,
                    credentials_core::store::RecoveryTransferProgressState::Requesting
                );
                assert_eq!(start.sender.name, "Studio over there");
                assert_eq!(start.receiver.name, "Home over there");
                let digest = mutation.start_sha256().unwrap();
                let public = start.receive_key().unwrap();
                let statement = CardBinding {
                    request_id: &start.request_id,
                    sender: &start.sender,
                    receiver: &start.receiver,
                    fleet_id: &start.fleet_id,
                    recovery_key_id: &start.recovery_key_id,
                    receive_key_sha256: &super::super::approvals::sha256(
                        &[public.ml_kem_768.as_slice(), public.x25519.as_slice()].concat(),
                    ),
                    request_sha256: &digest,
                }
                .build(start.issued_at_ms - 1, start.expires_at_ms - 1)
                .unwrap();
                let receipt = json!(ReplyKind::Receipt(Receipt {
                    process_id: start.process_id.clone(),
                    request_id: start.request_id.clone(),
                    request_sha256: digest.clone(),
                    state: ReceiptState::Approved,
                    nonce: None,
                    card_id: Some(BOUND_CARD.to_owned()),
                    statement_b64url: Some(URL_SAFE_NO_PAD.encode(statement.bytes())),
                    answer_at: Some(credentials_core::recovery_transfer::AnswerAt {
                        phone: false,
                        local_desktop: true
                    }),
                    reason: None,
                }));
                *bound.lock().unwrap() = Some((start, digest, statement.sha256().to_string()));
                Reply::Ok(receipt)
            })
        }))),
    );

    let signer = rig.signer.clone();
    let poller = Reply::Handler(Responder(Arc::new(move |params| {
        if params["action"] == "offer" {
            let offer = approved_offer.clone();
            return Box::pin(async move { Reply::Ok(offer) });
        }
        let (start, digest, statement_sha256) = request.lock().unwrap().clone().unwrap();
        let signer = signer.clone();
        Box::pin(async move {
            assert_eq!(params["process_id"], start.process_id);
            assert_eq!(params["request_sha256"], digest);
            assert_eq!(params["card_id"], BOUND_CARD);
            let issued_at_ms = TimeSample::now().unwrap().wall_ms;
            let context = DeliveryContext {
                v: DeliveryContext::VERSION.to_owned(),
                process_id: start.process_id.clone(),
                request_id: start.request_id.clone(),
                request_sha256: digest,
                statement_sha256,
                card_id: BOUND_CARD.to_owned(),
                sender: start.sender.clone(),
                receiver: start.receiver.clone(),
                fleet_id: start.fleet_id.clone(),
                recovery_key_id: start.recovery_key_id.clone(),
                nonce: params["nonce"].as_str().unwrap().to_owned(),
                issued_at_ms,
                expires_at_ms: issued_at_ms + 10_000,
            };
            let key = RecoveryKey::new([8; 32]);
            let sealed = sync_seal::seal(
                &start.receive_key().unwrap(),
                key.expose(),
                &context.aad().unwrap(),
            )
            .unwrap();
            let mut reply = SealedReply {
                context,
                encapsulation_b64url: URL_SAFE_NO_PAD.encode(sealed.encapsulation),
                ciphertext_b64url: URL_SAFE_NO_PAD.encode(sealed.ciphertext),
                signature_b64url: String::new(),
            };
            reply.sign(&signer).unwrap();
            Reply::Ok(json!(ReplyKind::Sealed(reply)))
        })
    })));
    rig.stand
        .answer(TARGET_MODULE, OP_RECOVERY_KEY_COLLECT, poller);
    let mut routes = RouteEpochs::default();
    let (signal, reached) = tokio::sync::oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let handoff = Mutex::new(Some((signal, resume)));
    let pause = Box::new(move || {
        let (signal, resume) = handoff.lock().unwrap().take().unwrap();
        signal.send(()).unwrap();
        resume.recv().unwrap();
    });
    let wrap_fault = Mutex::new(None);
    let wrap_fault = Arc::new(wrap_fault);
    routes.9 = match case {
        CommitCase::UnreadableChanged => ImportHooks {
            before_lock: Some(pause),
            ..Default::default()
        },
        CommitCase::BindingChanged(_) | CommitCase::CancelBeforeCommit => ImportHooks {
            after_transfer_committing_record: Some(pause),
            ..Default::default()
        },
        CommitCase::FailStatusReread => ImportHooks {
            fail_commit_status_read: Some(Box::new(|| true)),
            ..Default::default()
        },
        CommitCase::CancelAfterStage => {
            routes.8.after_stage = Some(Box::new(move |_| pause()));
            ImportHooks::default()
        }
        CommitCase::LoseWriter => {
            let db = rig.db.clone();
            routes.8.after_stage = Some(Box::new(move |store| {
                assert_eq!(
                    rusqlite::Connection::open(&db)
                        .unwrap()
                        .execute(
                            "UPDATE cortexkit_fence SET epoch = epoch + 1 WHERE id = 0",
                            [],
                        )
                        .unwrap(),
                    1
                );
                assert!(store.discard_pending_recovery_key().is_err());
                assert!(store.is_fenced_out());
            }));
            ImportHooks::default()
        }
        CommitCase::CrashAfterPublication(_) => {
            let fault = wrap_fault.clone();
            let data_dir = data_dir.clone();
            routes.8.after_stage = Some(Box::new(move |_| {
                *fault.lock().unwrap() = Some(inject_wrap_file_fault(
                    &data_dir,
                    WrapFileFault::ParentSyncAfterRename,
                ));
            }));
            ImportHooks::default()
        }
        _ => ImportHooks::default(),
    };
    let target = rig.import_target(routes, &expected);
    let verified = wait_for_signal(peer.offer(CALLER, &expected))
        .await
        .ok()
        .unwrap();
    assert_eq!(verified.offered().process_id, other_boot);
    assert!(!verified.names_match_here());
    let prepared = wait_for_signal(Prepared::after_confirmation(&peer, verified))
        .await
        .ok()
        .unwrap();
    let carrier = match case {
        CommitCase::Confirmed(carrier) | CommitCase::CrashAfterPublication(carrier) => carrier,
        _ => Carrier::Admin,
    };
    if case == CommitCase::InstallBindingChanged {
        rig.observe_pairing_notice(&rig.repaired_receiver());
    }
    let started = service.install_and_drive(peer, prepared, carrier, target, None, || true);
    if matches!(
        case,
        CommitCase::InstallBindingChanged | CommitCase::FailStartRecord
    ) {
        assert!(matches!(
            (case, started),
            (
                CommitCase::InstallBindingChanged,
                Err(Failure::SenderChanged)
            ) | (CommitCase::FailStartRecord, Err(Failure::Store))
        ));
        assert!(service.report(None).ok().flatten().is_none());
        assert!(!rig
            .stand
            .methods(&source)
            .contains(&OP_RECOVERY_KEY_REQUEST.to_owned()));
        assert!(rig.store.recovery_transfer_progress().unwrap().is_none());
        return;
    }
    let started = started.ok().unwrap();
    assert!(started.phase == Phase::Requesting);
    assert!(started.answer_at.is_none());

    if matches!(
        case,
        CommitCase::BindingChanged(_)
            | CommitCase::UnreadableChanged
            | CommitCase::CancelBeforeCommit
            | CommitCase::CancelAfterStage
    ) {
        wait_for_signal(reached).await.unwrap();
        let paused = service.report(None).ok().flatten().unwrap();
        assert_eq!(paused.expires_at_ms, started.expires_at_ms - 1);
        let saved = rig.store.recovery_transfer_progress().unwrap().unwrap();
        if case == CommitCase::UnreadableChanged {
            assert!(paused.phase == Phase::Approved);
            assert_eq!(saved.expires_at_ms, started.expires_at_ms);
            damage_confirmed(b"different unreadable row");
        } else if let CommitCase::BindingChanged(change) = case {
            assert!(paused.phase == Phase::Approved);
            assert_eq!(
                saved.state,
                credentials_core::store::RecoveryTransferProgressState::Committing
            );
            match change {
                BindingChange::Pairing => rig.observe_pairing_notice(&rig.repaired_receiver()),
                BindingChange::PeerKey => rig.rotate_observed_peer_key(),
                BindingChange::Fleet => rig.change_fleet(),
            }
        } else {
            assert_eq!(saved.expires_at_ms, paused.expires_at_ms);
            let other = if carrier == Carrier::Desktop {
                Carrier::Admin
            } else {
                Carrier::Desktop
            };
            assert!(matches!(
                service.cancel(&started.request_id, other).await,
                Err(Failure::Unknown)
            ));
            let result = wait_for_signal(service.cancel(&started.request_id, carrier)).await;
            if case == CommitCase::CancelBeforeCommit {
                assert!(paused.phase == Phase::Approved);
                assert_eq!(
                    saved.state,
                    credentials_core::store::RecoveryTransferProgressState::Committing
                );
                assert!(matches!(result, Ok(CancelOutcome::Cancelled(_))));
            } else {
                assert!(paused.phase == Phase::Committing);
                let Ok(outcome @ CancelOutcome::Committing(_)) = result else {
                    panic!("a staged import is already committing");
                };
                let body = crate::transfer_local::cancel_body(outcome);
                assert_eq!(body["result"], "committing");
                assert_eq!(body["transfer"]["state"], "committing");
                assert!(body["transfer"]["reason"].is_null());
            }
        }
        release.send(()).unwrap();
    }

    let (phase, progress, wrote_key, sent_ack) = match case {
        CommitCase::BindingChanged(_)
        | CommitCase::FailCommitRecord
        | CommitCase::UnreadableChanged => (Phase::Failed, "failed", false, false),
        CommitCase::CancelBeforeCommit => (Phase::Cancelled, "cancelled", false, false),
        CommitCase::FailStatusReread => (Phase::Unfinished, "unfinished", true, false),
        CommitCase::LoseWriter | CommitCase::CrashAfterPublication(_) => {
            (Phase::Unfinished, "unfinished", false, false)
        }
        _ => (Phase::Imported, "stored", true, true),
    };
    wait_until(|| {
        service
            .report(None)
            .ok()
            .flatten()
            .is_some_and(|report| report.phase == phase)
    })
    .await;
    assert_eq!(
        service.progress(&rig.store).ok().flatten().unwrap()["state"],
        progress
    );
    if matches!(case, CommitCase::BindingChanged(_)) {
        assert!(matches!(
            service.report(None).ok().flatten().unwrap().failure,
            Some(Failure::SenderChanged)
        ));
    }
    if case == CommitCase::UnreadableChanged {
        assert!(matches!(
            service.report(None).ok().flatten().unwrap().failure,
            Some(Failure::KeyChanged)
        ));
    }
    if sent_ack {
        wait_until(|| acks.load(std::sync::atomic::Ordering::SeqCst) == 1).await;
    } else {
        assert_eq!(acks.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
    let pending = matches!(
        case,
        CommitCase::LoseWriter | CommitCase::CrashAfterPublication(_)
    );
    let confirmed = rig.store.read_confirmed_recovery_key();
    if case == CommitCase::UnreadableChanged {
        assert!(matches!(
            confirmed,
            Err(credentials_core::recovery::RecoveryRowError::Unreadable)
        ));
    } else {
        assert_eq!(
            recovery_key_id(&confirmed.unwrap().unwrap()),
            if wrote_key { &expected } else { &rig.key_id }.as_str()
        );
    }
    assert_eq!(rig.store.has_pending_recovery_key().unwrap(), pending);
    let rows = rig.store.read_audit(None).unwrap();
    let rows: Vec<_> = rows
        .iter()
        .filter(|row| row.op == AuditOp::RecoveryKeyReplaced.as_str())
        .collect();
    assert_eq!(rows.len(), usize::from(wrote_key));
    if let Some(row) = rows.first() {
        assert_eq!(
            row.actor,
            match carrier {
                Carrier::Desktop => "operator_app:alfonso-desktop",
                Carrier::Admin => "route-admin",
            }
        );
        assert_eq!(row.payload_hash.as_deref(), Some(expected.as_str()));
    }
    let restarted = super::super::receiving::ReceivingService::new(service.boot_id().to_owned());
    let restarted_progress = restarted.progress(&rig.store).ok().flatten().unwrap();
    assert_eq!(
        restarted_progress["state"],
        if case == CommitCase::FailStoredRecord {
            "unfinished"
        } else {
            progress
        }
    );
    assert!(restarted.report(None).ok().flatten().is_none());
    assert_eq!(rig.store.verify_audit_chain().unwrap(), None);

    if matches!(case, CommitCase::CrashAfterPublication(_)) {
        use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
        use credentials_core::key::{MasterKey, MASTER_KEY_LEN};

        drop(wrap_fault.lock().unwrap().take());
        // Reopening acquires a new writer. The normal startup heal, not the progress
        // record, confirms the pending change and appends the single import audit.
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: rig.db.to_str().unwrap().into(),
            },
        };
        let old_writer = Arc::downgrade(&rig.store);
        drop((rig.surface, rig.admin, rig.store));
        wait_until(|| old_writer.upgrade().is_none()).await;
        let reopened = EncryptedStore::open(
            open_sqlite(&descriptor).unwrap(),
            MasterKey::from_bytes([140; MASTER_KEY_LEN]),
        )
        .unwrap();
        reopened
            .heal_recovery(&data_dir, RecoveryChangeActor::Vault)
            .unwrap();
        assert!(!reopened.has_pending_recovery_key().unwrap());
        assert_eq!(
            recovery_key_id(&reopened.read_confirmed_recovery_key().unwrap().unwrap()),
            expected
        );
        let rows = reopened.read_audit(None).unwrap();
        let rows: Vec<_> = rows
            .iter()
            .filter(|row| row.op == AuditOp::RecoveryKeyReplaced.as_str())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].actor, "vault");
        assert_eq!(reopened.verify_audit_chain().unwrap(), None);
        assert_eq!(
            restarted.progress(&reopened).ok().flatten().unwrap()["state"],
            "unfinished"
        );
        assert_eq!(acks.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
