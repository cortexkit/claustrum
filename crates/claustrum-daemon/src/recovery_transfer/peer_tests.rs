use std::time::Duration;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    recovery_transfer::{
        decode_card_statement, transfer_card, RequestBody, TRANSFER_VALIDITY_LIMIT_MS,
    },
    signing::key_id_for_public,
    test_support::TestTempDir,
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
            poll_once, wait_for_signal, Held, Reply, SharedCallosumStandIn, TARGET_MODULE,
        },
        scoped_rig_with_db,
    },
};

use super::*;

const OWN_STATIC: [u8; 32] = [1; 32];
const OWN_BOX: &str = "11111111111111111111111111111111";
const PEER_BOX: &str = "22222222222222222222222222222222";
const THIRD_BOX: &str = "33333333333333333333333333333333";
const PEER_FP: &str = "22222222222222222222222222222222";
const THIRD_FP: &str = "33333333333333333333333333333333";
const PHONE_FP: &str = "44444444444444444444444444444444";
const PAIRING: &str = "9d3a2f6e-9a1d-4b42-8c56-cf6c6d3d4a9e:1";
const CALLER: &str = "fed-computer:22222222222222222222222222222222";
const OTHER: &str = "fed-computer:33333333333333333333333333333333";
const NONCE: &str = "abababababababababababababababab";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Rig {
    surface: Arc<ReadSurface>,
    admin: Arc<AdminSurface>,
    store: Arc<EncryptedStore>,
    stand: SharedCallosumStandIn,
    computers: Value,
    paired: Value,
    key_id: String,
    signer: String,
    peer_public: [u8; 32],
    _watch: Subscription,
    _root: TestTempDir,
}

impl Rig {
    async fn new() -> Self {
        let (surface, admin, store, _, root) = scoped_rig_with_db(140);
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
        let (writer, mut replies) = mpsc::channel(1);
        let request = Frame::build_with_version(
            crate::PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            20,
            1,
            1,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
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

fn code(reply: &Value) -> &str {
    reply["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("expected a refusal: {reply}"))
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

    // Install a synthetic approved state to test the peer replies. No production
    // path in this build authorizes a request or marks a seal as released.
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
            state.mark_released(&job.key, card_id, now, || Ok(now))
        })
        .map_err(|error| error.code)
        .unwrap();
    for card in [None, Some(card_id)] {
        let reply = rig
            .call(CALLER, OP_RECOVERY_KEY_COLLECT, poll_for(&start, card))
            .await;
        assert_eq!(
            (reply["kind"].as_str(), reply["state"].as_str()),
            (Some("receipt"), Some("approved"))
        );
        assert!(reply.get("context").is_none());
    }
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
