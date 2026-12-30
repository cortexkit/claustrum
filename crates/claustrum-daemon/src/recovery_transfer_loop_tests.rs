// Complete module loops with private disk state. The supervisor, Connected Devices,
// hub and Approvals are stand-ins; the vault routes and stores are not.

use super::federation_fixture_support::{
    self as support, Reply, Responder, SharedCallosumStandIn, TARGET_MODULE,
};
use crate::{
    federation::{
        hub::{stand_in::StandIn, Hub},
        ingress::member_id_for_static_key,
        management_surface,
    },
    module_loop_with_config_path, Egress, ModuleConfig, Registration,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    audit::{AuditCtx, AuditEntry, AuditOp},
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    recovery_transfer::{decode_card_statement, transfer_card, MutationAction, SignedMutation},
    resolver::{self, KeySource, ResolverConfig},
    store::EncryptedStore,
    test_support::{approver_texts::jcs, open_ready_sqlite, TestTempDir},
    MODULE_ID, STORAGE_NAMESPACE,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{FederatedAttributes, FederatedPeerClass, ScopeAttributes, ScopeKind, ScopeStamp},
    session::{ModuleControlRequest, ModuleControlResponse},
    BindIdentity, Flags, Frame, FrameType, Principal, Priority, PROTOCOL_VERSION,
};
use subc_transport::{read_frame, write_frame};
use tokio::{
    io::{DuplexStream, WriteHalf},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

const GUARD: Duration = Duration::from_secs(40);
const DESKTOP: u16 = 7;
const PEER: u16 = 8;
const STATUS: &str = "recovery.transfer_status";
const START: &str = "recovery.transfer_start";
const COLLECT: &str = "federation.recovery_key_collect";
const MUTATE: &str = "federation.recovery_key_request";
const PHONE: &str = "feed0000000000000000000000000001";
const CARD: &str = "fixture-card|first";
const PAIRING: &str = "fixture-pair";
const ANSWER_CURSOR: i64 = 89;

async fn bounded<T>(label: &str, action: impl Future<Output = T>) -> T {
    timeout(GUARD, action)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {label}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fingerprint(member: &str) -> &str {
    member.strip_prefix("fed-computer:").unwrap()
}

struct Disk {
    root: TestTempDir,
    resolver: ResolverConfig,
    member: String,
    machine: String,
    static_key: [u8; 32],
    signing_public: String,
}

impl Disk {
    fn new(index: u8, kept: Option<&RecoveryKey>) -> Self {
        let root = support::temp_root("recovery-transfer-loop");
        let resolver = ResolverConfig {
            data_dir: root.join("vault"),
            source: KeySource::OperatorPath {
                path: root.join("master.key"),
            },
        };
        resolver::bootstrap(&resolver).unwrap();
        let static_key = [index; 32];
        let mut disk = Self {
            root,
            resolver,
            static_key,
            member: member_id_for_static_key(&static_key),
            machine: format!("{index:032x}"),
            signing_public: String::new(),
        };
        let store = disk.open();
        store.ensure_fleet_keys(1).unwrap();
        store.fleet_name_current(&"a5".repeat(16)).unwrap();
        store
            .set_federation_self_member_audited(
                &disk.member,
                AuditCtx::vault(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::vault(AuditOp::FederationGateSet),
            )
            .unwrap();
        if let Some(key) = kept {
            store
                .stage_recovery_key(RecoveryChange::Created, key)
                .unwrap();
            store
                .publish_recovery_wrap(&disk.resolver.data_dir, key)
                .unwrap();
            store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
        }
        let signer = store.get(credentials_core::fleet::RECORD_KEY_ID).unwrap();
        disk.signing_public = credentials_core::signing::public_key_ed25519(
            std::str::from_utf8(signer.payload.expose()).unwrap(),
        )
        .unwrap()
        .public_key_hex;
        disk
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self
                    .resolver
                    .data_dir
                    .join("store.db")
                    .to_str()
                    .unwrap()
                    .into(),
            },
        }
    }

    fn open(&self) -> EncryptedStore {
        let master = resolver::resolve(&self.resolver, None).unwrap();
        let sqlite = open_ready_sqlite(&self.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        EncryptedStore::open(sqlite, master).unwrap()
    }

    fn audit(&self, op: &str) -> Vec<AuditEntry> {
        let store = self.open();
        assert_eq!(store.verify_audit_chain().unwrap(), None);
        store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|row| row.op == op)
            .collect()
    }
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Frame>>>>;

struct Wire {
    write: tokio::sync::Mutex<WriteHalf<DuplexStream>>,
    pending: Pending,
    next: AtomicU64,
}

fn frame(ty: FrameType, channel: u16, corr: u64, body: Value) -> Frame {
    Frame::build(
        ty,
        Flags::new(false, Priority::Interactive, false),
        channel,
        u32::from(channel != 0),
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap()
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).expect("daemon returned malformed JSON")
}

impl Wire {
    async fn exchange(&self, channel: u16, request: Value) -> Frame {
        let corr = self.next.fetch_add(1, Relaxed);
        let (send, receive) = oneshot::channel();
        self.pending.lock().unwrap().insert(corr, send);
        write_frame(
            &mut *self.write.lock().await,
            &frame(FrameType::Request, channel, corr, request),
        )
        .await
        .unwrap();
        let reply = bounded("the module reply", receive)
            .await
            .expect("module wire closed");
        assert_eq!(
            (reply.header.channel, reply.header.epoch),
            (channel, u32::from(channel != 0))
        );
        reply
    }

    async fn call(&self, channel: u16, method: &str, params: Value) -> Frame {
        self.exchange(channel, json!({"method":method, "params":params}))
            .await
    }

    async fn local(&self, method: &str, params: Value) -> Value {
        let reply = self.call(DESKTOP, method, params).await;
        assert_eq!(reply.header.ty, FrameType::Response);
        body(&reply)["result"].clone()
    }
}

struct Loop {
    wire: Arc<Wire>,
    prompts: mpsc::UnboundedReceiver<(u64, Value)>,
    _stop_on_drop: oneshot::Sender<()>,
    module: JoinHandle<()>,
    reader: crate::AbortOnDrop,
}

fn scripted<F, R>(f: F) -> Reply
where
    F: Fn(Value) -> R + Send + Sync + 'static,
    R: Future<Output = Reply> + Send + 'static,
{
    Reply::Handler(Responder(Arc::new(move |params| Box::pin(f(params)))))
}

fn phone_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[11; 32]).unwrap()
}

fn phone_fingerprint() -> String {
    hex(ring::digest::digest(
        &ring::digest::SHA256,
        phone_key()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes(),
    )
    .as_ref())
}

fn pairings(stand: &SharedCallosumStandIn, own: &Disk, peer: &Disk, with_phone: bool) {
    let mut devices = vec![
        json!({"class":"computer", "fingerprint":fingerprint(&peer.member),
        "pairing_id":PAIRING, "shares":[{"share":"vault", "enabled":true}]}),
    ];
    if with_phone {
        // Written, not recorded. The checked-in Connected Devices roster samples
        // do not contain a phone row with all these proofs.
        let phone = phone_key();
        devices.push(json!({"class":"phone", "fingerprint":PHONE, "pairing_id":"fixture-phone",
            "shares":[], "approval_key_source":"self", "direct_pairing":true, "attested_by":"app_attest",
            "approval_public_key_b64url": URL_SAFE_NO_PAD.encode(phone.verifying_key().to_encoded_point(false).as_bytes()),
            "approval_key_fingerprint":phone_fingerprint(),
        }));
    }
    let paired = json!({"self":{"static_public_key_hex":hex(&own.static_key)}, "devices":devices});
    let keys = json!({"peers":[{"class":"computer", "fingerprint":fingerprint(&peer.member),
        "machine_id":peer.machine,"pairing_id":PAIRING,
        "key_record":{"keys":{"fleet_record_ed25519":{"pub":peer.signing_public,"version":"1"}}}
    }]});
    for (method, reply) in [
        ("callosum.paired_devices_read", Reply::Ok(paired.clone())),
        ("callosum.paired_devices_watch", Reply::Watch(paired)),
        ("callosum.peer_keys_read", Reply::Ok(keys.clone())),
        ("callosum.peer_keys_watch", Reply::Watch(keys)),
    ] {
        stand.answer(TARGET_MODULE, method, reply);
    }
}

fn computers(own: &Disk, peer: &Disk, own_name: &str, peer_name: &str) -> Value {
    json!({"self":{"fingerprint":fingerprint(&own.member),"machine_id":own.machine,"name":own_name},
        "computers":[{"fingerprint":fingerprint(&peer.member),"machine_id":peer.machine,
            "name":peer_name,"connected":true}]})
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cut {
    None,
    DropAck,
    BeforeSeal,
    AfterSeal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    SealRequested,
    Sealed,
    RosterBeforeCommit,
    Ack,
}

struct Relay {
    giver: watch::Sender<Option<Arc<Wire>>>,
    cut: Cut,
    resume_seals: watch::Receiver<bool>,
    resume_roster: Mutex<Option<oneshot::Receiver<()>>>,
    events: mpsc::UnboundedSender<Event>,
    seal_seen: std::sync::atomic::AtomicBool,
}

impl Relay {
    async fn route(&self, method: &'static str, params: Value) -> Reply {
        let ack = method == MUTATE
            && SignedMutation::decode(&serde_json::to_vec(&params).unwrap())
                .is_ok_and(|msg| msg.body().action == MutationAction::Ack);
        if ack {
            let _ = self.events.send(Event::Ack);
            if self.cut == Cut::DropAck {
                return Reply::Stall;
            }
        }
        if method == COLLECT
            && params["action"] == "poll"
            && params["card_id"].is_string()
            && self.cut == Cut::BeforeSeal
        {
            let mut resume = self.resume_seals.clone();
            if !*resume.borrow() {
                let _ = self.events.send(Event::SealRequested);
                if resume.wait_for(|ready| *ready).await.is_err() {
                    return Reply::Stall;
                }
            }
        }
        let wire = self.giver.borrow().clone();
        let Some(wire) = wire else {
            return Reply::RouteRefusal("fed_not_ready".into());
        };
        let reply = wire.call(PEER, method, params).await;
        let value = body(&reply);
        if reply.header.ty == FrameType::Error {
            return Reply::RouteRefusal(value["code"].as_str().unwrap().into());
        }
        assert_eq!(reply.header.ty, FrameType::Response);
        if value["result"]["kind"] == "sealed" {
            self.seal_seen.store(true, Relaxed);
            let _ = self.events.send(Event::Sealed);
        }
        // The stand-in supplies its own route result envelope, just as on its
        // scripted routes. Relay the peer body inside the vault's envelope.
        Reply::Ok(value["result"].clone())
    }

    fn attach(self: &Arc<Self>, stand: &SharedCallosumStandIn, roster: Value) {
        for method in [COLLECT, MUTATE] {
            let relay = self.clone();
            stand.answer(
                TARGET_MODULE,
                method,
                scripted(move |params| {
                    let relay = relay.clone();
                    async move { relay.route(method, params).await }
                }),
            );
        }
        let relay = self.clone();
        stand.answer(
            TARGET_MODULE,
            "callosum.computers_read",
            scripted(move |_| {
                let (relay, roster) = (relay.clone(), roster.clone());
                async move {
                    if relay.cut == Cut::AfterSeal && relay.seal_seen.load(Relaxed) {
                        let resume = relay.resume_roster.lock().unwrap().take();
                        if let Some(resume) = resume {
                            let _ = relay.events.send(Event::RosterBeforeCommit);
                            let _ = resume.await;
                        }
                    }
                    Reply::Ok(roster)
                }
            }),
        );
    }
}

struct Approvals {
    card: watch::Sender<Value>,
    reads: mpsc::UnboundedReceiver<bool>,
}

impl Approvals {
    fn attach(stand: &SharedCallosumStandIn) -> Self {
        stand.set_catalog_modules(vec![json!({"module_id":"cingulate", "state":"running",
            "capabilities":{"provides":["vault-recovery-transfer/v1", "served-time/v1", "consent-get-by-key/v1"]}})]);
        stand.answer(
            TARGET_MODULE,
            "consent.app_features",
            Reply::Ok(json!({"apps":[{"kind":"phone", "lacks":[]}]})),
        );
        stand.answer(
            TARGET_MODULE,
            "consent.answers",
            scripted(|params| async move {
                assert!(params["since"]
                    .as_i64()
                    .is_some_and(|since| since == 0 || since == ANSWER_CURSOR));
                Reply::Ok(json!({"cursor":ANSWER_CURSOR,"records":[]}))
            }),
        );
        stand.answer(TARGET_MODULE, "consent.ack", Reply::Ok(json!({"ok":true})));
        let (card, _) = watch::channel(Value::Null);
        let withdraw = card.clone();
        stand.answer(
            TARGET_MODULE,
            "consent.withdraw",
            scripted(move |params| {
                let withdraw = withdraw.clone();
                async move {
                    assert_eq!(params["elicitation_id"], CARD);
                    withdraw.send_if_modified(|card| {
                        if card["state"] != "pending" {
                            return false;
                        }
                        card["state"] = json!("withdrawn");
                        true
                    });
                    Reply::Ok(withdraw.borrow().clone())
                }
            }),
        );
        let file = card.clone();
        stand.answer(
            TARGET_MODULE,
            "consent.request",
            scripted(move |params| {
                let file = file.clone();
                async move {
                    assert!(file.borrow().is_null(), "the giver filed a second card");
                    let payload = &params["vault_recovery_transfer"];
                    let statement =
                        decode_card_statement(payload["statement_b64url"].as_str().unwrap())
                            .unwrap();
                    let decoded = transfer_card(&statement).unwrap();
                    assert_eq!(params["dedup_key"], decoded.request_id);
                    assert_eq!(payload["eligible_devices"], json!([PHONE]));
                    file.send_replace(
                        json!({"kind":"vault_recovery_transfer", "dedup_key":decoded.request_id,
                    "elicitation_id":CARD,"state":"pending", "created_at_ms":decoded.issued_at_ms,
                    "expires_at_ms":decoded.expires_at_ms,"vault_recovery_transfer":payload}),
                    );
                    Reply::Ok(json!({"elicitation_id":CARD}))
                }
            }),
        );
        let (read, reads) = mpsc::unbounded_channel();
        let get = card.clone();
        stand.answer(
            TARGET_MODULE,
            "consent.get",
            scripted(move |params| {
                let (get, read) = (get.clone(), read.clone());
                async move {
                    let record = get.borrow().clone();
                    if !record.is_null()
                        && (params["elicitation_id"] == CARD
                            || params["dedup_key"] == record["dedup_key"])
                    {
                        let _ = read.send(params["elicitation_id"] == CARD);
                        Reply::Ok(record)
                    } else {
                        Reply::RouteRefusal("elicitation_not_found".into())
                    }
                }
            }),
        );
        Self { card, reads }
    }

    fn decide(&self, choice: &str) {
        use p256::ecdsa::signature::Signer as _;
        self.card.send_modify(|card| {
            assert_eq!(card["state"], "pending");
            card["state"] = json!("answered");
            card["answered_choice_id"] = json!(choice);
            card["answered_at_ms"] = card["created_at_ms"].clone();
            card["answered_route"] = json!({"kind":"phone", "device":PHONE, "build":"production"});
            if choice == "allow" {
                let statement = decode_card_statement(
                    card["vault_recovery_transfer"]["statement_b64url"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
                let envelope = jcs(&json!({
                    "v":"ck-vault-recovery-transfer-envelope/v1", "decision":"allow",
                    "device_fingerprint":PHONE, "issued_at_ms":card["created_at_ms"],
                    "request_id": card["dedup_key"], "statement_sha256":statement.sha256(),
                }));
                let signature: p256::ecdsa::DerSignature = phone_key().sign(&envelope);
                card["envelope_b64url"] = json!(URL_SAFE_NO_PAD.encode(envelope));
                card["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode(signature.as_bytes()));
            }
        });
    }
}

impl Loop {
    async fn start(disk: &Disk, peer: &Disk, stand: &SharedCallosumStandIn, hub: &StandIn) -> Self {
        let (module, driver) = tokio::io::duplex(128 * 1024);
        let (read, write) = tokio::io::split(module);
        let (mut driver_read, driver_write) = tokio::io::split(driver);
        let config = ModuleConfig {
            connection_file_path: stand.connection_file().into(),
            module_id: MODULE_ID.into(),
            registration: Registration::Channel(Default::default()),
            launch_nonce: None,
            launch_nonce_source: None,
            account_finish: None,
        };
        let config_file = disk.root.join("claustrum.jsonc");
        std::fs::write(&config_file, "{}").unwrap();
        let hub: Arc<dyn Hub> = Arc::new(hub.client(&disk.machine));
        let (stop, stop_on_drop) = oneshot::channel::<()>();
        // Each runtime owns every task spawned by its module loop. Dropping it
        // drops background attempts as a process exit would, not just its route.
        let module = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (control, controls) = mpsc::channel(crate::CONTROL_EGRESS_BUFFER);
                let (route, routes) = mpsc::channel(crate::EGRESS_BUFFER);
                let writer = crate::AbortOnDrop(tokio::spawn(async move {
                    let _ = crate::drain_writer(write, controls, routes).await;
                }));
                tokio::select! {
                    result = module_loop_with_config_path(read, Egress { control, route }, &config,
                        config_file, |_| Ok(()), |_| std::future::ready(Some(hub)), |_, _| None) => {
                        assert!(result.is_ok(), "vault loop failed");
                    }
                    _ = stop_on_drop => {}
                }
                drop(writer);
            });
        });
        let hello = bounded("vault HELLO", read_frame(&mut driver_read))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hello.header.ty, FrameType::Hello);
        let wire = Arc::new(Wire {
            write: tokio::sync::Mutex::new(driver_write),
            pending: Arc::default(),
            next: AtomicU64::new(100),
        });
        write_frame(
            &mut *wire.write.lock().await,
            &frame(
                FrameType::HelloAck,
                0,
                hello.header.corr,
                json!({
                    "negotiated_ver":PROTOCOL_VERSION, "subc_ops":["operator.confirm"],
                    "subc_capabilities":[claustrum_outbound::desktop_confirm::ANSWER_AT_CAPABILITY],
                    "storage":disk.descriptor(), "machine_id":disk.machine,
                }),
            ),
        )
        .await
        .unwrap();

        let (prompts_out, prompts) = mpsc::unbounded_channel();
        let driver = Arc::clone(&wire);
        let reader = crate::AbortOnDrop(tokio::spawn(async move {
            while let Ok(Some(message)) = read_frame(&mut driver_read).await {
                let corr = message.header.corr;
                match message.header.ty {
                    FrameType::Request if message.header.channel == 0 => {
                        let params = body(&message);
                        match params["op"].as_str() {
                            Some("claim.mint") => {
                                let claim = subc_control::Claim::new("fixture-claim");
                                let reply = subc_control::ClaimMintReply::new(claim, 123);
                                if write_frame(
                                    &mut *driver.write.lock().await,
                                    &frame(FrameType::Response, 0, corr, json!(reply)),
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            Some("operator.confirm") => {
                                let _ = prompts_out.send((corr, params));
                            }
                            _ => {}
                        }
                    }
                    FrameType::Response | FrameType::Error => {
                        if let Some(send) = driver.pending.lock().unwrap().remove(&corr) {
                            let _ = send.send(message);
                        }
                    }
                    _ => {}
                }
            }
            driver.pending.lock().unwrap().clear();
        }));
        let rig = Self {
            wire,
            prompts,
            _stop_on_drop: stop,
            module,
            reader,
        };
        rig.bind(DESKTOP, None).await;
        rig.bind(PEER, Some(peer)).await;
        rig
    }

    async fn bind(&self, channel: u16, peer: Option<&Disk>) {
        let callosum = Principal::Reserved {
            module_id: "callosum".into(),
        };
        let scope = peer.map(|peer| {
            let mut facts = FederatedAttributes::new(
                FederatedPeerClass::Computer,
                fingerprint(&peer.member).into(),
                PAIRING.into(),
                "Fixture".into(),
            );
            facts.peer_box_id = Some(peer.machine.clone());
            ScopeStamp::new(
                callosum.clone(),
                "fixture-federated",
                1,
                ScopeKind::Federated,
            )
            .with_attributes(ScopeAttributes::new().with_federated(Some(facts)))
        });
        let mut request = json!(ModuleControlRequest::RouteBind {
            route_channel: channel,
            epoch: 1,
            target: management_surface(MODULE_ID),
            identity: BindIdentity::new(peer.map_or("fixture-desktop", |p| &p.member), "test"),
            principal: Some(if peer.is_some() {
                callosum
            } else {
                Principal::Direct
            }),
            consumer_capabilities: None,
            role_versions: None,
            admission_facts: None,
            scope,
            call_mode: None,
        });
        if peer.is_none() {
            let stamp = json!(RouteBindPeer::new()
                .with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1))));
            request
                .as_object_mut()
                .unwrap()
                .extend(stamp.as_object().unwrap().clone());
        }
        let reply = self.wire.exchange(0, request).await;
        assert_eq!(reply.header.ty, FrameType::Response, "fixture bind refused");
        assert!(matches!(
            serde_json::from_slice(&reply.body).unwrap(),
            ModuleControlResponse::RouteBindAck {}
        ));
    }

    async fn stop(self) {
        let goodbye = Frame::build(
            FrameType::Goodbye,
            crate::control_flags(),
            0,
            0,
            0,
            Vec::new(),
        )
        .unwrap();
        write_frame(&mut *self.wire.write.lock().await, &goodbye)
            .await
            .unwrap();
        bounded("vault runtime exit", self.module).await.unwrap();
        drop(self.reader);
    }
}

struct Pair {
    giver: Loop,
    receiver: Loop,
    giver_disk: Disk,
    receiver_disk: Disk,
    giver_stand: SharedCallosumStandIn,
    receiver_stand: SharedCallosumStandIn,
    hub: StandIn,
    relay: Arc<Relay>,
    events: mpsc::UnboundedReceiver<Event>,
    resume_seals: watch::Sender<bool>,
    resume_roster: Option<oneshot::Sender<()>>,
    approvals: Approvals,
    key: RecoveryKey,
    key_id: String,
}

impl Pair {
    async fn new(cut: Cut) -> Self {
        let key = RecoveryKey::new([39; 32]);
        let key_id = recovery::recovery_key_id(&key);
        let giver_disk = Disk::new(1, Some(&key));
        let receiver_disk = Disk::new(2, None);
        let giver_stand = SharedCallosumStandIn::start(&giver_disk.root).await;
        let receiver_stand = SharedCallosumStandIn::start(&receiver_disk.root).await;
        pairings(&giver_stand, &giver_disk, &receiver_disk, true);
        pairings(&receiver_stand, &receiver_disk, &giver_disk, false);
        // The giver keeps both cleaned names in the statement. The receiver's
        // local name for it differs, which the confirmation must make explicit.
        giver_stand.answer(
            TARGET_MODULE,
            "callosum.computers_read",
            Reply::Ok(computers(
                &giver_disk,
                &receiver_disk,
                "Lab\u{ad} One",
                "Bench\u{200d} Two",
            )),
        );
        let approvals = Approvals::attach(&giver_stand);
        let (resume_seals, seals) = watch::channel(false);
        let (resume_roster, roster) = oneshot::channel();
        let (send_event, events) = mpsc::unbounded_channel();
        let relay = Arc::new(Relay {
            giver: watch::channel(None).0,
            cut,
            resume_seals: seals,
            resume_roster: Mutex::new(Some(roster)),
            events: send_event,
            seal_seen: Default::default(),
        });
        relay.attach(
            &receiver_stand,
            computers(&receiver_disk, &giver_disk, "Bench Two", "Lab Local"),
        );
        let hub = StandIn::new();
        let (giver, receiver) = tokio::join!(
            Loop::start(&giver_disk, &receiver_disk, &giver_stand, &hub),
            Loop::start(&receiver_disk, &giver_disk, &receiver_stand, &hub),
        );
        relay.giver.send_replace(Some(giver.wire.clone()));
        let pair = Self {
            giver,
            receiver,
            giver_disk,
            receiver_disk,
            giver_stand,
            receiver_stand,
            hub,
            relay,
            events,
            resume_seals,
            resume_roster: Some(resume_roster),
            approvals,
            key,
            key_id,
        };
        pair.ready().await;
        pair
    }

    async fn ready(&self) {
        bounded("both watched fleet views", async {
            loop {
                let (giver, receiver) = tokio::join!(
                    self.giver.wire.local(STATUS, json!({})),
                    self.receiver.wire.local(STATUS, json!({})),
                );
                if giver["known"] == true && receiver["offers"][0]["recovery_key_id"] == self.key_id
                {
                    assert_eq!(receiver["offers"][0]["sender"]["name"], "Lab Local");
                    return;
                }
            }
        })
        .await;
    }

    fn selection(&self, id: u64) -> Value {
        json!({"from":self.giver_disk.member, "expect_id":self.key_id, "replace":false, "start_id":format!("{id:032x}")})
    }

    async fn start(&mut self) -> String {
        let mut ids = (1..).map(|n| 0x100 + n);
        let (corr, question, started) = bounded("the import question", async {
            loop {
                // An id belongs to one start, so every try has its own.
                let selection = self.selection(ids.next().unwrap());
                let client = self.receiver.wire.clone();
                let mut started = tokio::spawn(async move { client.local(START, selection).await });
                tokio::select! {
                    prompt = self.receiver.prompts.recv() => {
                        let (corr, question) = prompt.unwrap();
                        return (corr, question, started);
                    }
                    reply = &mut started => {
                        // The start gives the sender a few real seconds to answer. A busy
                        // test machine can miss them; nothing is saved yet, so a person
                        // would simply try again.
                        let reply = reply.unwrap();
                        assert_eq!(
                            reply["error"]["code"], "transfer_sender_unavailable",
                            "start completed without the import question"
                        );
                    }
                }
            }
        })
        .await;
        let giver = fingerprint(&self.giver_disk.member);
        let receiver = fingerprint(&self.receiver_disk.member);
        let summary = format!(
            "Import recovery key from Lab One, as named there ({}), to {}?",
            &giver[24..],
            &receiver[24..]
        );
        assert!(
            question
                == json!({"op":"operator.confirm", "summary":summary, "route_channel":DESKTOP,
            "route_epoch":1, "answer_at":"this_computer"}),
            "wrong local question"
        );
        write_frame(
            &mut *self.receiver.wire.write.lock().await,
            &frame(
                FrameType::Response,
                0,
                corr,
                json!({"op":"operator.confirm", "outcome":"confirmed",
                "answered_at":"this_computer", "interactive":true}),
            ),
        )
        .await
        .unwrap();
        let started = bounded("the start receipt", started).await.unwrap();
        assert_eq!(started["result"], "started");
        let id = started["transfer"]["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let waiting = self.receiver_state(&id, "waiting").await;
        assert_eq!(waiting["sender"]["name"], "Lab One");
        assert_eq!(waiting["receiver"]["name"], "Bench Two");
        assert_eq!(
            waiting["answer_at"],
            json!({"phone":true,"local_desktop":false})
        );
        id
    }

    async fn receiver_state(&self, id: &str, state: &str) -> Value {
        bounded(state, async {
            loop {
                let reply = self
                    .receiver
                    .wire
                    .local(STATUS, json!({"request_id":id}))
                    .await;
                let report = &reply["transfer"];
                if report["state"] == state {
                    return report.clone();
                }
                assert!(
                    matches!(
                        report["state"].as_str(),
                        Some("requesting" | "waiting" | "approved" | "committing")
                    ),
                    "receiver reached {:?} ({:?}) instead of {state}",
                    report["state"],
                    report["reason"]
                );
            }
        })
        .await
    }

    async fn giver_state(&self, state: &str) {
        bounded(state, async {
            loop {
                let report = self.giver.wire.local(STATUS, json!({})).await;
                let actual = &report["giving"][0]["state"];
                if actual == state {
                    return;
                }
                assert!(
                    matches!(actual.as_str(), Some("requesting" | "waiting" | "approved")),
                    "giver reached {actual:?} instead of {state}"
                );
            }
        })
        .await;
    }

    async fn event(&mut self, expect: Event) {
        bounded("the relay checkpoint", async {
            while self.events.recv().await.unwrap() != expect {}
        })
        .await;
    }

    async fn restart_giver(self) -> Self {
        let old = self.giver.wire.local(STATUS, json!({})).await["boot_id"].clone();
        self.relay.giver.send_replace(None);
        self.giver.stop().await;
        let giver = Loop::start(
            &self.giver_disk,
            &self.receiver_disk,
            &self.giver_stand,
            &self.hub,
        )
        .await;
        let new = giver.wire.local(STATUS, json!({})).await;
        assert!(new["boot_id"].is_string());
        assert_ne!(old, new["boot_id"]);
        assert_eq!(new["giving"], json!([]));
        let pair = Self { giver, ..self };
        bounded("reopened giver's binding evidence", async {
            while pair.giver.wire.local(STATUS, json!({})).await["known"] != true {}
        })
        .await;
        pair.relay.giver.send_replace(Some(pair.giver.wire.clone()));
        pair
    }

    async fn finish(self) -> (Disk, Disk, RecoveryKey, String) {
        self.relay.giver.send_replace(None);
        tokio::join!(self.giver.stop(), self.receiver.stop());
        (self.giver_disk, self.receiver_disk, self.key, self.key_id)
    }
}

fn assert_one_approval(giver: &Disk, receiver: &Disk, request: &str, key_id: &str, hash: &str) {
    let rows = giver.audit("recovery_key_transfer_approved");
    let [row] = rows.as_slice() else {
        panic!("expected one durable giver approval");
    };
    let expected = format!(
        "recovery-transfer|{}|{}|{}|{}|Zml4dHVyZS1jYXJkfGZpcnN0|phone|{}",
        receiver.member,
        receiver.machine,
        key_id,
        request,
        phone_fingerprint()
    );
    assert!(
        row.credential_id.as_deref() == Some(&expected),
        "giver audit target differs"
    );
    assert!(
        row.payload_hash.as_deref() == Some(hash),
        "giver audit digest differs"
    );
    assert_eq!(row.actor, "vault");
    assert!(row.alarm);
    assert_eq!(row.alarm_reason.as_deref(), Some("admin_write"));
}

fn assert_one_import(giver: &Disk, receiver: &Disk, recovery: &RecoveryKey, key_id: &str) {
    let rows = receiver.audit("recovery_key_imported");
    let [row] = rows.as_slice() else {
        panic!("expected one durable receiver import");
    };
    assert_eq!(row.actor, "operator_app:alfonso-desktop");
    assert!(row.credential_id.is_none());
    assert!(row.payload_hash.as_deref() == Some(key_id));
    assert!(row.alarm);
    assert_eq!(row.alarm_reason.as_deref(), Some("admin_write"));

    let expected = resolver::resolve(&receiver.resolver, None).unwrap();
    let original = resolver::resolve(&giver.resolver, None).unwrap();
    assert!(expected.key_id() != original.key_id());
    let recovery::WrapRead::Present(wrap) =
        recovery::read_wrap_file(&receiver.resolver.data_dir, expected.key_id()).unwrap()
    else {
        panic!("receiver wrap missing");
    };
    let master = wrap
        .open(recovery)
        .expect("imported key opens receiver wrap");
    assert!(
        master.as_bytes() == expected.as_bytes(),
        "receiver master key changed"
    );
    let store = EncryptedStore::open_for_recovery(
        open_ready_sqlite(&receiver.descriptor()).unwrap(),
        master,
    )
    .unwrap();
    assert_eq!(store.verify_audit_chain().unwrap(), None);
    assert!(matches!(store.confirmed_recovery_key_state().unwrap(),
        recovery::ConfirmedRecoveryKeyState::Readable(id) if id == key_id));
    assert!(!store.has_pending_recovery_key().unwrap());
}

fn statement_hash(approvals: &Approvals) -> String {
    let card = approvals.card.borrow();
    let statement = decode_card_statement(
        card["vault_recovery_transfer"]["statement_b64url"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    statement.sha256().to_string()
}

async fn reconnect(mut pair: Pair, decision: Option<&str>) {
    let request = pair.start().await;
    let hash = statement_hash(&pair.approvals);
    let original = pair.giver.wire.local(STATUS, json!({})).await["boot_id"].clone();
    let openings = pair.giver_stand.opens("cingulate").len();
    while pair.approvals.reads.try_recv().is_ok() {}
    assert!(pair.giver_stand.goodbye_routes("cingulate").await > 0);
    if let Some(choice) = decision {
        pair.approvals.decide(choice);
    }
    bounded("the bound card read after Approvals reopens", async {
        loop {
            let by_id = pair.approvals.reads.recv().await.unwrap();
            if by_id && pair.giver_stand.opens("cingulate").len() > openings {
                break;
            }
        }
    })
    .await;
    assert_eq!(
        pair.giver.wire.local(STATUS, json!({})).await["boot_id"],
        original
    );

    match decision {
        Some("allow") => {
            pair.receiver_state(&request, "imported").await;
            pair.giver_state("delivered").await;
        }
        Some("decline") => {
            pair.receiver_state(&request, "declined").await;
            pair.giver_state("declined").await;
        }
        None => {
            pair.giver_state("waiting").await;
        }
        _ => unreachable!(),
    }
    let reopened = pair.restart_giver().await;
    let keeps_key = reopened
        .giver
        .wire
        .local(
            START,
            json!({
                "from":reopened.receiver_disk.member, "expect_id":reopened.key_id, "replace":false,
                "start_id":"07070707070707070707070707070707",
            }),
        )
        .await;
    assert!(keeps_key == json!({"result":"already_kept", "recovery_key_id":reopened.key_id}));
    if decision.is_none() {
        let failed = reopened.receiver_state(&request, "failed").await;
        assert_eq!(failed["reason"], "transfer_process_changed");
        let mut card = reopened.approvals.card.subscribe();
        bounded(
            "withdrawal of the orphaned card",
            card.wait_for(|card| card["state"] == "withdrawn"),
        )
        .await
        .unwrap();
    }
    let (giver, receiver, key, key_id) = reopened.finish().await;
    if decision == Some("allow") {
        assert_one_approval(&giver, &receiver, &request, &key_id, &hash);
        assert_one_import(&giver, &receiver, &key, &key_id);
    } else {
        assert!(giver.audit("recovery_key_transfer_approved").is_empty());
        assert!(receiver.audit("recovery_key_imported").is_empty());
    }
}

#[tokio::test]
async fn recovery_transfer_loop_reconnect_preserves_an_open_card_until_vault_restart() {
    reconnect(Pair::new(Cut::None).await, None).await;
}

#[tokio::test]
async fn recovery_transfer_loop_reconnect_reads_an_allow_by_id_and_commits_once() {
    reconnect(Pair::new(Cut::None).await, Some("allow")).await;
}

#[tokio::test]
async fn recovery_transfer_loop_reconnect_reads_a_decline_by_id_without_a_release() {
    reconnect(Pair::new(Cut::None).await, Some("decline")).await;
}

#[tokio::test]
async fn recovery_transfer_loop_lost_ack_keeps_import_and_already_kept() {
    let mut pair = Pair::new(Cut::DropAck).await;
    let request = pair.start().await;
    let hash = statement_hash(&pair.approvals);
    pair.approvals.decide("allow");
    pair.event(Event::Ack).await;
    pair.receiver_state(&request, "imported").await;
    pair.giver_state("approved").await;
    assert!(
        pair.receiver.wire.local(START, pair.selection(2)).await
            == json!({"result":"already_kept", "recovery_key_id":pair.key_id})
    );
    assert!(pair.receiver.prompts.try_recv().is_err());
    let (giver, receiver, key, key_id) = pair.finish().await;
    assert_one_approval(&giver, &receiver, &request, &key_id, &hash);
    assert_one_import(&giver, &receiver, &key, &key_id);
}

#[tokio::test]
async fn recovery_transfer_loop_giver_restart_before_seal_refuses_the_old_attempt() {
    let mut pair = Pair::new(Cut::BeforeSeal).await;
    let request = pair.start().await;
    let hash = statement_hash(&pair.approvals);
    pair.approvals.decide("allow");
    pair.event(Event::SealRequested).await;
    pair.giver_state("approved").await;
    let pair = pair.restart_giver().await;
    pair.resume_seals.send_replace(true);
    assert_eq!(
        pair.receiver_state(&request, "failed").await["reason"],
        "transfer_process_changed"
    );
    assert!(!pair.relay.seal_seen.load(Relaxed));
    let (giver, receiver, _, key_id) = pair.finish().await;
    assert_one_approval(&giver, &receiver, &request, &key_id, &hash);
    assert!(receiver.audit("recovery_key_imported").is_empty());
}

#[tokio::test]
async fn recovery_transfer_loop_giver_restart_after_seal_does_not_undo_import() {
    let mut pair = Pair::new(Cut::AfterSeal).await;
    let request = pair.start().await;
    let hash = statement_hash(&pair.approvals);
    pair.approvals.decide("allow");
    pair.event(Event::RosterBeforeCommit).await;
    pair.receiver_state(&request, "approved").await;
    let mut pair = pair.restart_giver().await;
    pair.resume_roster.take().unwrap().send(()).unwrap();
    pair.receiver_state(&request, "imported").await;
    pair.event(Event::Ack).await;
    assert_eq!(
        pair.giver.wire.local(STATUS, json!({})).await["giving"],
        json!([])
    );
    let (giver, receiver, key, key_id) = pair.finish().await;
    assert_one_approval(&giver, &receiver, &request, &key_id, &hash);
    assert_one_import(&giver, &receiver, &key, &key_id);
}

#[tokio::test]
async fn recovery_transfer_loop_receiver_restart_before_commit_cannot_start_again_while_busy() {
    let mut pair = Pair::new(Cut::AfterSeal).await;
    let request = pair.start().await;
    pair.approvals.decide("allow");
    pair.event(Event::RosterBeforeCommit).await;
    pair.receiver_state(&request, "approved").await;
    let old = pair
        .receiver
        .wire
        .local(STATUS, json!({"request_id":request}))
        .await["boot_id"]
        .clone();
    pair.receiver.stop().await;
    let record = pair
        .receiver_disk
        .open()
        .recovery_transfer_progress()
        .unwrap()
        .unwrap();
    drop(pair.resume_roster.take());
    let receiver = Loop::start(
        &pair.receiver_disk,
        &pair.giver_disk,
        &pair.receiver_stand,
        &pair.hub,
    )
    .await;
    let mut pair = Pair { receiver, ..pair };
    pair.ready().await;
    let before = pair.receiver.wire.local(STATUS, json!({})).await;
    assert_ne!(before["boot_id"], old);
    assert_eq!(before["progress"]["state"], "interrupted");
    assert_eq!(before["progress"]["request_id"], request);
    assert!(before["transfer"].is_null());

    let reply = pair.receiver.wire.local(START, pair.selection(2)).await;
    assert_eq!(reply["error"]["code"], "transfer_receiver_busy");
    assert_eq!(reply["error"]["class"], "transient");
    assert_eq!(reply["error"]["prompt_shown"], false);
    assert_eq!(reply["error"]["origin"], "sender");
    assert!(reply["error"]["retry_at_ms"].as_u64().unwrap() >= support::wall_ms() as u64);
    assert!(pair.receiver.prompts.try_recv().is_err());
    assert!(pair.receiver.wire.local(STATUS, json!({})).await == before);
    let (giver, receiver, _, _) = pair.finish().await;
    assert!(
        receiver
            .open()
            .recovery_transfer_progress()
            .unwrap()
            .unwrap()
            == record
    );
    assert!(receiver.audit("recovery_key_imported").is_empty());
    assert_eq!(giver.audit("recovery_key_transfer_approved").len(), 1);
}
