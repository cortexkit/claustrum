use super::*;
use crate::{tests::bind_reserved_route, RouteEpochs};
use credentials_core::{agent_secret::SecretScope, test_support::secret_page};

use crate::{
    operator_op_tests::Rig as RouteRig,
    tests::{federation_fixture_support, phone_attestation_bind, SC_FP},
};
use federation_fixture_support::{Reply, Responder, SharedCallosumStandIn, TARGET_MODULE};
use std::{collections::BTreeMap, sync::atomic::AtomicU64};

const FOREIGN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GRANT_ID: &str = "000000000000000000000000000000aa";

const GUARD_CHANNEL: u16 = 21;
const PHONE_CHANNEL: u16 = 22;
const AGENT_CHANNEL: u16 = 23;
const STUDIO: &str = "3333cccc3333cccc3333cccc3333cccc";
const STATUS: &str = "callosum.fleet_record_status";
const LIST: &str = "secret.list";
const REVOKE: &str = "secret.revoke_grant";
const DEPLOY_KEY: &str = "deploy-key";
const FIXTURE_MATERIAL: &[u8] = b"synthetic-deploy-key";

fn api_scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "api.test".into(),
        location: "header:X-Api-Key".into(),
        path_prefix: None,
    }
}

fn studio_roster() -> Value {
    json!({"peers":[{"class":"computer", "fingerprint":STUDIO,
        "machine_id":PEER, "label":"Studio"}]})
}

fn local_secret_use() -> Value {
    use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};
    let stamp = ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "test-head",
        1,
        ScopeKind::Head,
    )
    .with_attributes(ScopeAttributes::new().with_agent_id(Some("build-agent".into())));
    json!({"name": DEPLOY_KEY,"stamp":stamp,"coverage":"scope",
        "target":{"scheme":"https","host":"api.test","path":"/build"}})
}

struct ShownJourney {
    vault: RouteRig,
    stand: SharedCallosumStandIn,
    client: crate::federation::OutboundClient,
    status: Arc<Mutex<BTreeMap<String, Value>>>,
    _root: credentials_core::test_support::TestTempDir,
}

impl ShownJourney {
    async fn new() -> Self {
        let vault = RouteRig::on_machine(MACHINE);
        secret_page::switched(&vault.store, FLEET, true);
        configure_approval_issuer(&vault, "2222bbbb2222bbbb2222bbbb2222bbbb");
        vault
            .store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        vault
            .store
            .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
            .unwrap();
        let root = federation_fixture_support::temp_root("shown-journey");
        let stand = SharedCallosumStandIn::start(&root).await;
        let client = crate::federation::OutboundClient::for_daemon(
            stand.connection_file(),
            "claustrum",
            Some("shown-journey"),
        );
        assert!(vault.admin.home().attach_outbound(client.clone()));
        stand.set_catalog_modules(vec![json!({"module_id":"callosum", "capabilities":{
            "provides":["fleet-record-status-guards/v1"]}})]);
        stand.answer(TARGET_MODULE, keybook::PEERS, Reply::Ok(studio_roster()));
        let public = offer_signer().verifying_key().to_encoded_point(false);
        let phone = phone_observation(SC_FP, public.as_bytes());
        vault.db().execute(
            "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
             VALUES (?1, 'fixture-pairing', zeroblob(32), ?2, 1)",
            rusqlite::params![SC_FP, public.as_bytes()],
        ).unwrap();
        // The caller is paired; the roster does not yet attest to the offer signer's key.
        stand.answer(
            TARGET_MODULE,
            keybook::DEVICES,
            Reply::Ok(json!({"devices":[{
            "class":"phone", "fingerprint":SC_FP,"pairing_id":phone["pairing_id"]}]})),
        );
        bind_reserved_route(
            &vault.surface,
            &vault.admin,
            &vault.routes,
            GUARD_CHANNEL,
            1,
            "callosum",
            "callosum-self",
        )
        .await;
        bind_reserved_route(
            &vault.surface,
            &vault.admin,
            &vault.routes,
            AGENT_CHANNEL,
            1,
            "aft",
            "local",
        )
        .await;
        phone_attestation_bind(
            &vault.surface,
            &vault.admin,
            &vault.routes,
            PHONE_CHANNEL,
            1,
            Some(json!("production")),
        )
        .await;
        vault.bind_desktop().await;
        let status = Arc::new(Mutex::new(BTreeMap::new()));
        let journey = Self {
            vault,
            stand,
            client,
            status,
            _root: root,
        };
        journey.restore_status();
        journey
    }

    fn restore_status(&self) {
        let status = Arc::clone(&self.status);
        self.stand.answer(
            TARGET_MODULE,
            STATUS,
            Reply::Handler(Responder(Arc::new(move |params| {
                let status = status.lock().unwrap();
                let rows: Vec<_> = params["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|key| {
                        if let Some(row) = status.get(key["id"].as_str().unwrap()) {
                            assert_eq!(key["digest"], row["digest"]);
                            row.clone()
                        } else {
                            json!({"id":key["id"],"digest":key["digest"],"known":false})
                        }
                    })
                    .collect();
                Box::pin(ready(Reply::Ok(json!({"records":rows}))))
            }))),
        );
    }

    fn answer_applied(&self, key: &RecordKey, state: &str) -> Value {
        let row = json!({"id":key.id,"digest":key.digest,"known":true,
            "kind":"fleet-grant/v1","targets_complete":true,
            "targets":[{"machine_id":PEER,"state":state,"revision":1,"result_at_ms":20}]});
        self.status
            .lock()
            .unwrap()
            .insert(key.id.clone(), row.clone());
        row
    }

    async fn phone(&self, method: &str, body: Value) -> Value {
        guard_reply(
            &self.vault.surface,
            &self.vault.admin,
            PHONE_CHANNEL,
            method,
            body,
        )
        .await
    }

    async fn guard(&self, method: &str, bytes: &[u8]) -> Value {
        guard_reply(
            &self.vault.surface,
            &self.vault.admin,
            GUARD_CHANNEL,
            method,
            params(bytes),
        )
        .await
    }

    async fn desktop(&self, method: &str, body: Value) -> (FrameType, Value) {
        let frame = self.vault.request(method, body).await;
        (
            frame.header.ty,
            serde_json::from_slice(&frame.body).unwrap(),
        )
    }

    async fn signed_admin(&self, op: &Value) -> (FrameType, Value) {
        let params = self.vault.signed_admin_params(op).await;
        self.desktop("admin.op", params).await
    }

    async fn use_local(&self) -> Value {
        guard_reply(
            &self.vault.surface,
            &self.vault.admin,
            AGENT_CHANNEL,
            "secret.use",
            local_secret_use(),
        )
        .await
    }

    fn status_reads(&self) -> usize {
        self.stand
            .methods("callosum")
            .iter()
            .filter(|method| *method == STATUS)
            .count()
    }
}

fn configure_approval_issuer(vault: &RouteRig, fingerprint: &str) {
    vault
        .store
        .set_federation_self_member_audited(
            &format!("fed-computer:{fingerprint}"),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
}

fn key_put() -> Value {
    use credentials_core::{
        agent_secret::{deposit_plaintext, SecretMaterial},
        secret::Secret,
    };
    let material = deposit_plaintext(&SecretMaterial::ApiKey(Secret::new(
        FIXTURE_MATERIAL.to_vec(),
    )));
    json!({"op":"admin.secret_put","v":2,"name":DEPLOY_KEY,"kind":"agent_api_key",
        "host":"api.test","location":"header:X-Api-Key","material_b64url":URL_SAFE_NO_PAD.encode(material.expose())})
}

async fn put_key(vault: &RouteRig) -> String {
    let params = vault.signed_admin_params(&key_put()).await;
    let frame = vault.request("admin.op", params).await;
    let reply: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "synthetic key setup: {reply}"
    );
    reply["result"]["incarnation"].as_str().unwrap().into()
}

fn agent_input(id: &str, machine: &str) -> credentials_core::test_support::approver_texts::Grant {
    secret_page::agent_grant_input(
        id,
        machine,
        DEPLOY_KEY,
        &api_scope(),
        "build-agent",
        false,
        None,
    )
}

fn id(n: usize) -> String {
    format!("{n:032x}")
}

fn review_offers(offset: usize) -> [(RecordKey, Vec<u8>); 3] {
    use credentials_core::agent_secret::FlowIdentity;
    let login_scope = SecretScope::SiteLogin {
        origin: ["https", "://", "login.test"].concat(),
    };
    let mut login = secret_page::agent_grant_input(
        &id(offset + 1),
        PEER,
        "studio-login",
        &login_scope,
        "build-agent",
        false,
        Some(3_000_000_000_000),
    );
    login.rows[0].actions = vec![
        credentials_core::agent_policy::secret_vocabulary::load()
            .unwrap()
            .sign_in,
    ];
    let flow = FlowIdentity {
        flow_id: "deploy".into(),
        version: 2,
        code_hash: "cd".repeat(32),
        install_id: "studio-install".into(),
    };
    [
        agent_input(&id(offset), PEER),
        login,
        secret_page::flow_grant_input(
            &id(offset + 2),
            PEER,
            DEPLOY_KEY,
            &api_scope(),
            &flow,
            Some(vec!["GET".into()]),
        ),
    ]
    .map(|input| fixtures::device_grant(input, FLEET, 10, 11, &offer_signer()))
}

fn shown_ref(key: &RecordKey) -> Value {
    json!({"grant_id":key.id,"record_digest":key.digest,"computer":format!("fed-computer:{STUDIO}")})
}

fn admin_revoke(request: Value) -> Value {
    let mut body = json!({"op":"admin.secret_revoke_grant","v":2});
    body.as_object_mut()
        .unwrap()
        .extend(request.as_object().unwrap().clone());
    body
}

fn expected_shown(key: &RecordKey, variant: usize) -> Value {
    let mut row = json!({"computer":format!("fed-computer:{STUDIO}"),"name":DEPLOY_KEY,"can_revoke":true,
        "grant":{"grant_id":key.id,"record_digest":key.digest,
            "holder":{"kind":"agent","agent_id":"build-agent","workers":false},
            "duration":"permanent","state":"live"}});
    if variant == 1 {
        row["name"] = json!("studio-login");
        row["grant"]["duration"] = json!("hour");
        row["grant"]["expires_at_ms"] = json!(3_000_000_000_000i64);
        row["grant"]["sign_in"] = json!(true);
    } else if variant == 2 {
        row["grant"]["holder"] =
            json!({"kind":"flow","flow_id":"deploy","version":2,"install_id":"studio-install"});
        row["grant"]["duration"] = json!("version");
        row["grant"]["methods"] = json!(["GET"]);
    }
    row
}

fn count(db: &rusqlite::Connection, table: &str) -> i64 {
    db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn authority_counts(db: &rusqlite::Connection) -> BTreeMap<&'static str, i64> {
    [
        "fleet_accepted_grants",
        "fleet_grant_rows",
        "fleet_secret_grant_use",
        "secret_prepared_records",
        "fleet_record_arrivals",
        "fleet_held_records",
        "fleet_record_containers",
        "fleet_secret_inert_copies",
        "first_verified_fleet",
    ]
    .into_iter()
    .map(|table| (table, count(db, table)))
    .collect()
}

#[tokio::test]
async fn fleet_guard_shown_full_routes_and_fresh_operator_page() {
    let journey = ShownJourney::new().await;
    let incarnation = put_key(&journey.vault).await;
    let (ok, absent, revoked) = (
        wrap_result(json!({})),
        wrap_result(json!({"outcome":"not_found"})),
        wrap_result(json!({"outcome":"revoked"})),
    );
    let ordinary = json!({"op":"permissions.list","v":1});
    let permissions = journey.signed_admin(&ordinary).await;
    assert_eq!(permissions.0, FrameType::Response);
    let mut baseline = authority_counts(&journey.vault.db());
    assert!(baseline.values().all(|count| *count == 0), "{baseline:?}");
    let use_before = journey.use_local().await;
    assert_eq!(
        use_before["result"]["status"], "approval_required",
        "{use_before}"
    );
    assert!(use_before["result"].get("key_b64url").is_none());
    // The local request prepares two unsigned choices, an hour and a lasting grant.
    // Neither choice is an accepted permission and neither comes from a remote offer.
    let request_id = use_before["result"]["request_id"].as_str().unwrap();
    let prepared: i64 = journey
        .vault
        .db()
        .query_row(
            "SELECT count(*) FROM secret_prepared_records WHERE request_id=?1 AND incarnation=?2",
            [request_id, &incarnation],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(prepared, 2);
    baseline.insert("secret_prepared_records", prepared);
    let no_offers = journey.phone(LIST, json!({})).await;
    assert!(no_offers["result"].get("shown_grants").is_none());
    assert_eq!(journey.status_reads(), 0);
    assert_eq!(authority_counts(&journey.vault.db()), baseline);

    let mut samples = BTreeMap::new();
    for (offset, route) in [(0x100, "phone"), (0x110, "desktop")] {
        let offers = review_offers(offset);
        let status_before = journey.status_reads();
        let before_offer = (
            authority_counts(&journey.vault.db()),
            journey.stand.ledger().len(),
        );
        let mut transport = Vec::new();
        for (index, (key, bytes)) in offers.iter().enumerate() {
            let reply = journey.guard(SHOWN, bytes).await;
            assert_eq!(reply, ok);
            let state = if index == 1 {
                "applied_overridden"
            } else {
                "applied"
            };
            let status = journey.answer_applied(key, state);
            transport.push(json!({"request":{"method":SHOWN,"params":params(bytes)},"reply":reply,"status":status}));
        }
        assert_eq!(
            (
                authority_counts(&journey.vault.db()),
                journey.stand.ledger().len()
            ),
            before_offer
        );
        assert_eq!(journey.signed_admin(&ordinary).await, permissions);
        // Check before any cancellation can conceal an unintended local grant.
        assert_eq!(journey.use_local().await, use_before);
        let plain_phone = json!({"grant_id":offers[0].0.id});
        let plain_admin = admin_revoke(plain_phone.clone());
        assert_eq!(journey.phone(REVOKE, plain_phone.clone()).await, absent);
        assert_eq!(
            journey.desktop("operator.op", plain_admin.clone()).await,
            (FrameType::Response, absent.clone())
        );
        assert_eq!(journey.status_reads(), status_before);
        let mut phone = journey.phone(LIST, json!({})).await;
        let (ty, mut desktop) = journey.desktop(LIST, json!({})).await;
        assert_eq!(ty, FrameType::Response);
        let list_op = json!({"op":LIST,"v":1});
        let (ty, mut operator) = journey.signed_admin(&list_op).await;
        assert_eq!(ty, FrameType::Response);
        let expected = json!([
            expected_shown(&offers[0].0, 0),
            expected_shown(&offers[2].0, 2),
            expected_shown(&offers[1].0, 1)
        ]);
        for page in [&phone, &desktop, &operator] {
            assert_eq!(page["result"]["shown_grants"], expected, "{page}");
            assert_eq!(page["result"]["secrets"][0]["name"], DEPLOY_KEY);
            assert_eq!(page["result"]["secrets"][0]["fleet_grants"], json!([]));
            assert!(page["result"].get("other_computers").is_none());
        }
        let before_invalid = (journey.stand.ledger().len(), journey.stand.catalog_reads());
        let invalid = journey
            .signed_admin(&json!({"op":LIST,"v":1,"machine":PEER}))
            .await;
        assert_eq!(invalid.0, FrameType::Error);
        assert_eq!(
            (journey.stand.ledger().len(), journey.stand.catalog_reads()),
            before_invalid
        );

        let shown = json!({"shown":shown_ref(&offers[0].0)});
        let shown_admin = admin_revoke(shown.clone());
        journey.stand.answer(
            TARGET_MODULE,
            STATUS,
            Reply::RouteRefusal("unavailable".into()),
        );
        let (ty, mut unavailable) = journey.signed_admin(&list_op).await;
        assert_eq!(ty, FrameType::Response);
        let mut operator_without_shown = operator.clone();
        operator_without_shown["result"]
            .as_object_mut()
            .unwrap()
            .remove("shown_grants");
        assert_eq!(unavailable, operator_without_shown);
        let phone_transient = journey.phone(REVOKE, shown.clone()).await;
        assert_eq!(
            phone_transient,
            wrap_result(json!({"error":{"code":"pairing_unavailable","class":"transient"}}))
        );
        let (ty, admin_transient) = journey.desktop("operator.op", shown_admin.clone()).await;
        assert_eq!(ty, FrameType::Response);
        assert_eq!(
            admin_transient,
            wrap_result(json!({"error":{"code":"callosum_unavailable",
            "class":"transient","message":"The vault refused the operation."}}))
        );
        let (ty, signed_transient) = journey.signed_admin(&shown_admin).await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(
            signed_transient,
            json!({"code":"admin_refused","message":"callosum_unavailable/transient"})
        );
        journey.restore_status();
        let mut stale = shown.clone();
        stale["shown"]["computer"] = json!(format!("fed-computer:{PEER}"));
        let phone_stale = journey.phone(REVOKE, stale.clone()).await;
        let admin_stale = journey
            .desktop("operator.op", admin_revoke(stale.clone()))
            .await;
        assert_eq!(phone_stale, absent);
        assert_eq!(admin_stale, (FrameType::Response, absent.clone()));
        assert_eq!(
            journey.signed_admin(&admin_revoke(stale.clone())).await,
            (FrameType::Response, absent.clone())
        );

        assert_eq!(journey.use_local().await, use_before);
        let mut removes = Vec::new();
        for (key, _) in &offers {
            let request = json!({"shown":shown_ref(key)});
            let (request, reply) = if route == "phone" {
                (request.clone(), journey.phone(REVOKE, request).await)
            } else {
                let request = admin_revoke(request);
                let (ty, reply) = journey.desktop("operator.op", request.clone()).await;
                assert_eq!(ty, FrameType::Response);
                (request, reply)
            };
            assert_eq!(reply, revoked);
            removes.push(json!({"request":request,"reply":reply}));
        }
        assert_eq!(
            journey.signed_admin(&shown_admin).await,
            (FrameType::Response, revoked.clone())
        );
        let mut removing = journey.phone(LIST, json!({})).await;
        let mut expected = expected;
        for row in expected.as_array_mut().unwrap() {
            row["can_revoke"] = json!(false);
            row["grant"]["removing"] = json!(true);
            let id = row["grant"]["grant_id"].as_str().unwrap();
            let since = journey
                .vault
                .db()
                .query_row(
                    "SELECT pressed_at_ms FROM fleet_pending_shown_revokes WHERE grant_id = ?1",
                    [id],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap();
            row["grant"]["removing_since_ms"] = json!(since);
        }
        assert_eq!(removing["result"]["shown_grants"], expected);

        for reply in [
            &mut phone,
            &mut desktop,
            &mut operator,
            &mut unavailable,
            &mut removing,
        ] {
            secret_page::project_legacy_secret_list(&mut reply["result"]);
        }
        samples.insert(route, json!({"offers":transport,"list":{"request":{"method":LIST,"params":{}},
            "phone":phone,"desktop":desktop,"authenticated_operator":{"op_body":list_op,"reply":operator,
                "unavailable_reply":unavailable}},"revokes":removes,"removing":removing,
            "plain":{"phone_request":plain_phone,"desktop_op_body":plain_admin,"reply":absent},
            "transient":{"phone_request":shown,"phone_reply":phone_transient,"desktop_op_body":shown_admin,
                "desktop_reply":admin_transient,"admin_error":signed_transient},"stale_target":{"phone_request":stale,"desktop_op_body":admin_revoke(stale),"reply":absent}}));

        let delivery = flush_shown_revokes(&journey, &offers).await;
        samples.insert(
            if route == "phone" {
                "phone_checked_revoke"
            } else {
                "desktop_checked_revoke"
            },
            delivery,
        );
    }
    assert_eq!(journey.use_local().await, use_before);
    let promotion = promotion_after_pairing(&journey).await;
    assert_eq!(journey.use_local().await, use_before);
    samples.insert("ordinary_delivery", promotion);
    samples.insert("studio_roster", studio_roster());
    secret_page::accept_secret_grant(
        &journey.vault.store,
        FLEET,
        agent_input(&id(0x99), MACHINE),
        10,
        &incarnation,
    );
    let (_, intact) = journey.desktop(LIST, json!({})).await;
    assert!(!intact["result"]["secrets"][0]["fleet_grants"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_key_released(&journey.use_local().await);
    let another_signer = SigningKey::from_bytes((&[67; 32]).into()).unwrap();
    let (fresh, bytes) = fixtures::device_grant(
        agent_input(&id(0x123), PEER),
        FLEET,
        1_800_000_000_000,
        1_800_000_060_000,
        &another_signer,
    );
    assert_eq!(journey.guard(SHOWN, &bytes).await, wrap_result(json!({})));
    journey.answer_applied(&fresh, "applied");
    let (_, intact) = journey.desktop(LIST, json!({})).await;
    assert_eq!(
        intact["result"]["shown_grants"][0]["grant"]["grant_id"],
        fresh.id
    );
    journey
        .vault
        .db()
        .execute("DROP TABLE fleet_pending_shown_revokes", [])
        .unwrap();
    let (_, mut incomplete) = journey.desktop(LIST, json!({})).await;
    let mut expected = intact;
    expected["result"]["shown_grants_incomplete"] = json!(true);
    assert_eq!(incomplete, expected);
    secret_page::project_legacy_secret_list(&mut incomplete["result"]);
    samples.insert(
        "incomplete_kept_revocations",
        json!({"request":{"method":LIST,"params":{}},"reply":incomplete}),
    );
    check_shown_samples("routes.json", &serde_json::to_value(samples).unwrap());
}

fn assert_key_released(reply: &Value) {
    assert_eq!(reply["result"]["status"], "released");
    assert!(reply["result"]["key_b64url"] == URL_SAFE_NO_PAD.encode(FIXTURE_MATERIAL));
}

async fn flush_shown_revokes(journey: &ShownJourney, offers: &[(RecordKey, Vec<u8>); 3]) -> Value {
    const SIGNER_BOX: &str = "0000000000000000000000000000000c";
    let signer = Ed25519KeyPair::from_seed_unchecked(&[46; 32]).unwrap();
    let mut roster = studio_roster();
    roster["peers"][0]["online"] = json!(false);
    let mut signing_peer = peer_snapshot(&signer)["peers"][0].clone();
    signing_peer["fingerprint"] = json!("4444dddd4444dddd4444dddd4444dddd");
    signing_peer["machine_id"] = json!(SIGNER_BOX);
    roster["peers"].as_array_mut().unwrap().push(signing_peer);
    journey
        .stand
        .answer(TARGET_MODULE, keybook::PEERS, Reply::Ok(roster.clone()));
    journey
        .stand
        .answer(TARGET_MODULE, REPORT, Reply::Ok(json!({"queued":true})));

    let studio = RouteRig::on_machine(PEER);
    secret_page::switched(&studio.store, FLEET, true);
    for surface in [&studio.surface, &journey.vault.surface] {
        surface.fleet_carrier.set_test_book(
            surface,
            &fixture_watch_book(surface, &json!({"devices":[]}), &roster),
        );
        if let Some(request) = surface.store().test_fleet_catch_up_question(FLEET) {
            surface
                .store()
                .record_fleet_caught_up(Some(FLEET), 1, Some(&request))
                .unwrap();
        }
    }
    configure_approval_issuer(&studio, STUDIO);
    assert!(studio.admin.home().attach_outbound(journey.client.clone()));
    studio.bind_desktop().await;
    bind_reserved_route(
        &studio.surface,
        &studio.admin,
        &studio.routes,
        GUARD_CHANNEL,
        1,
        "callosum",
        "callosum-self",
    )
    .await;
    bind_reserved_route(
        &studio.surface,
        &studio.admin,
        &studio.routes,
        AGENT_CHANNEL,
        1,
        "aft",
        "local",
    )
    .await;
    let incarnation = put_key(&studio).await;
    let use_key = || {
        guard_reply(
            &studio.surface,
            &studio.admin,
            AGENT_CHANNEL,
            "secret.use",
            local_secret_use(),
        )
    };
    let key = &offers[0].0;
    secret_page::accept_secret_grant(
        &studio.store,
        FLEET,
        agent_input(&key.id, PEER),
        10,
        &incarnation,
    );
    assert_key_released(&use_key().await);

    let (sent, mut requests) = mpsc::unbounded_channel();
    journey.stand.answer(
        TARGET_MODULE,
        lifecycle::REVOKE_SIGN,
        Reply::Handler(Responder(Arc::new(move |params| {
            let reply = json!({"queued":true,"record_id":params["record"]["id"]});
            sent.send(params).unwrap();
            Box::pin(ready(Reply::Ok(reply)))
        }))),
    );
    {
        let mut run = std::pin::pin!(Carrier::run_revokes(
            Arc::clone(&journey.vault.surface),
            Some(journey.client.clone()),
            Duration::from_secs(60)
        ));
        completed_revoke_pass(run.as_mut(), &journey.vault.surface).await;
        // A wake can already have started the next pass. Drop the polled worker
        // before delivering the signed records, which also need the carrier lock.
    }
    let mut submitted = BTreeMap::new();
    while let Ok(request) = requests.try_recv() {
        let record = request["record"].clone();
        let id = record["cancels"][0]["grant_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            submitted.insert(id, record).is_none(),
            "one offer per request"
        );
    }
    assert_eq!(submitted.len(), offers.len());
    assert_key_released(&use_key().await);

    let mut cancellations = Vec::new();
    let mut target_deliveries = Vec::new();
    for (key, _) in offers {
        let record = &submitted[&key.id];
        assert_eq!(
            *record,
            json!({"id":record["id"],"issued_at_ms":record["issued_at_ms"],
            "fleet_id":FLEET,"issuer":"claustrum","kind":"fleet-revoke/v1","computers":"fleet",
            "cancels":[{"grant_id":key.id}]})
        );
        let (_, signed) = fixtures::signed_peer_revoke(
            record["id"].as_str().unwrap().into(),
            FLEET,
            SIGNER_BOX,
            key.id.clone(),
            record["issued_at_ms"].as_u64().unwrap(),
            &signer,
        );
        let signed_record: Value = serde_json::from_slice(&signed).unwrap();
        assert_eq!(signed_record["record"], *record);
        let reply = journey.guard(DELIVER, &signed).await;
        assert_eq!(reply, wrap_result(json!({})));
        target_deliveries.push(signed);
        let mut shape = record.clone();
        shape.as_object_mut().unwrap().remove("id");
        shape.as_object_mut().unwrap().remove("issued_at_ms");
        cancellations.push(
            json!({"method":lifecycle::REVOKE_SIGN,"record_fields":shape,"delivery_reply":reply}),
        );
    }
    assert_key_released(&use_key().await);
    let mut offline_page = journey.phone(LIST, json!({})).await;
    assert_eq!(offline_page["result"]["mode"], "fleet");
    assert_eq!(
        offline_page["result"]["shown_grants"]
            .as_array()
            .unwrap()
            .len(),
        offers.len()
    );
    assert!(!journey.vault.store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap().is_empty(),
        "checked cancel hides the offer without needing to retire it or to change its applied status");

    // Take only the committed SQLite state into a fresh vault instance. The live
    // route rig still owns its store lease; none of its in-memory offers are copied.
    let restart_dir = federation_fixture_support::temp_root("shown-restart");
    let path = restart_dir.join("store.db");
    journey
        .vault
        .db()
        .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    let reopened = open_carrier(crate::operator_op_tests::SEED, &path);
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(reopened.store()),
        vec![],
        Arc::new(crate::test_support::NoHttp),
    ));
    let master = MasterKey::from_bytes([crate::operator_op_tests::SEED; 32]);
    let restarted = Arc::new(
        crate::admin_surface::AdminSurface::new(
            engine,
            credentials_core::admin_auth::AdminMacKey::derive(&master),
            [17; 32],
            master.key_id(),
        )
        .with_fleet_machine(Some(MACHINE)),
    );
    assert!(restarted.home().attach_outbound(journey.client.clone()));
    let routes = Arc::new(RouteEpochs::default());
    bind_reserved_route(
        &reopened,
        &restarted,
        &routes,
        GUARD_CHANNEL,
        1,
        "callosum",
        "callosum-self",
    )
    .await;
    phone_attestation_bind(
        &reopened,
        &restarted,
        &routes,
        PHONE_CHANNEL,
        1,
        Some(json!("production")),
    )
    .await;
    assert!(reopened
        .store()
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    reopened.fleet_carrier.set_test_book(
        &reopened,
        &fixture_watch_book(&reopened, &json!({"devices":[]}), &roster),
    );
    let request = reopened
        .store()
        .test_fleet_catch_up_question(FLEET)
        .unwrap();
    reopened
        .store()
        .record_fleet_caught_up(Some(FLEET), 1, Some(&request))
        .unwrap();
    journey.stand.answer(
        TARGET_MODULE,
        STATUS,
        Reply::RouteRefusal("unavailable".into()),
    );
    let mut restarted_page =
        guard_reply(&reopened, &restarted, PHONE_CHANNEL, LIST, json!({})).await;
    assert_eq!(
        restarted_page["result"]["shown_grants"],
        offline_page["result"]["shown_grants"]
    );
    assert!(restarted_page["result"]
        .get("shown_grants_incomplete")
        .is_none());
    assert_key_released(&use_key().await);
    for signed in target_deliveries {
        assert_eq!(
            guard_reply(
                &studio.surface,
                &studio.admin,
                GUARD_CHANNEL,
                DELIVER,
                params(&signed)
            )
            .await,
            wrap_result(json!({}))
        );
    }
    let denied = use_key().await;
    assert_eq!(denied["result"]["status"], "approval_required", "{denied}");
    assert!(denied["result"]["request_id"].is_string());
    assert!(denied["result"].get("key_b64url").is_none());
    for (_, bytes) in offers {
        assert_eq!(
            guard_reply(&reopened, &restarted, GUARD_CHANNEL, SHOWN, params(bytes)).await,
            wrap_result(json!({}))
        );
    }
    assert!(!reopened
        .store()
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    journey.restore_status();
    for probe in reopened.store().fleet_shown_revoke_probes().unwrap() {
        let revoke = probe.revoke.unwrap();
        let mut row = journey.answer_applied(&revoke, "applied");
        row["kind"] = json!("fleet-revoke/v1");
        journey.status.lock().unwrap().insert(revoke.id, row);
    }
    journey
        .stand
        .answer(TARGET_MODULE, keybook::PEERS, Reply::Ok(studio_roster()));
    let mut confirmed_page =
        guard_reply(&reopened, &restarted, PHONE_CHANNEL, LIST, json!({})).await;
    assert_eq!(confirmed_page["result"]["mode"], "fleet");
    assert!(
        confirmed_page["result"].get("shown_grants").is_none(),
        "{confirmed_page}"
    );
    // The test continues on the original vault, so settle its copy too.
    assert!(journey.phone(LIST, json!({})).await["result"]
        .get("shown_grants")
        .is_none());
    for page in [&mut offline_page, &mut restarted_page, &mut confirmed_page] {
        secret_page::project_legacy_secret_list(&mut page["result"]);
    }
    json!({"offline_roster":roster,"cancellations":cancellations,"offline_page":offline_page,"restarted_page":restarted_page,"confirmed_page":confirmed_page})
}

async fn promotion_after_pairing(journey: &ShownJourney) -> Value {
    // Both samples use the same bytes. This clock belongs only to the guard; the page
    // has no permission expiry to evaluate, and the delivery window is still open here.
    let at = 1_800_000_000_000;
    let (key, bytes) = fixtures::device_grant(
        agent_input(&id(0x121), PEER),
        FLEET,
        at,
        at + 60_000,
        &offer_signer(),
    );
    let offered = journey.guard(SHOWN, &bytes).await;
    assert_eq!(offered, wrap_result(json!({})));
    journey.answer_applied(&key, "applied");
    let mut shown = journey.phone(LIST, json!({})).await;
    assert_eq!(
        shown["result"]["shown_grants"],
        json!([expected_shown(&key, 0)])
    );

    let signer = offer_signer();
    let public = signer.verifying_key().to_encoded_point(false);
    let roster = json!({"devices":[phone_observation(SC_FP, public.as_bytes())]});
    journey
        .stand
        .answer(TARGET_MODULE, keybook::DEVICES, Reply::Ok(roster.clone()));
    let mut watch_devices = roster.clone();
    watch_devices["devices"][0]["approval_public_key_b64url"] =
        json!(URL_SAFE_NO_PAD.encode(public.as_bytes()));
    journey.vault.surface.fleet_carrier.set_test_book(
        &journey.vault.surface,
        &fixture_watch_book(&journey.vault.surface, &watch_devices, &studio_roster()),
    );
    assert_eq!(
        journey
            .vault
            .store
            .fleet_secret_inert_listing()
            .unwrap()
            .copies
            .len(),
        0
    );
    let clock = Arc::new(AtomicU64::new(at + 1));
    let reply = TEST_NOW_MS
        .scope(clock.clone(), journey.guard(DELIVER, &bytes))
        .await;
    assert_eq!(reply, wrap_result(json!({})));
    let listing = journey.vault.store.fleet_secret_inert_listing().unwrap();
    assert_eq!(listing.copies.len(), 1);
    assert_eq!(listing.copies[0].key, key);
    assert_eq!(
        TEST_NOW_MS
            .scope(clock, journey.guard(DELIVER, &bytes))
            .await,
        reply
    );
    assert_eq!(
        journey
            .vault
            .store
            .fleet_secret_inert_listing()
            .unwrap()
            .copies
            .len(),
        1
    );
    let mut checked = journey.phone(LIST, json!({})).await;
    assert!(checked["result"].get("shown_grants").is_none());
    assert!(checked["result"]["other_computers"]
        .to_string()
        .contains(&key.id));
    secret_page::project_legacy_secret_list(&mut shown["result"]);
    secret_page::project_legacy_secret_list(&mut checked["result"]);
    json!({"offer":{"method":SHOWN,"params":params(&bytes),"reply":offered},"shown_page":shown,
        "paired_signer":roster,"ordinary_delivery":{"method":DELIVER,"params":params(&bytes),"reply":reply},"checked_page":checked})
}

fn check_shown_samples(name: &str, cases: &Value) {
    // The local incarnation and wall clock times aren't part of the offer identity.
    fn normalize(value: &mut Value) {
        match value {
            Value::Object(object) => {
                if let Some(incarnation) = object.get_mut("incarnation") {
                    *incarnation = json!("00000000000000000000000000000001");
                }
                if let Some(pressed) = object.get_mut("removing_since_ms") {
                    *pressed = json!(1_700_000_000_000_i64);
                }
                if let Some(last_use) = object.get_mut("last_use_ms") {
                    *last_use = json!(1_700_000_000_000_i64);
                }
                for child in object.values_mut() {
                    normalize(child);
                }
            }
            Value::Array(values) => values.iter_mut().for_each(normalize),
            _ => {}
        }
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/shown-grants-v1");
    let path = dir.join(name);
    let mut cases = cases.clone();
    normalize(&mut cases);
    let rendered = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        std::fs::write(&path, &rendered).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), rendered);
}

fn seed_waiting_revoke(db: &rusqlite::Connection, n: u16) -> RecordKey {
    let key = RecordKey {
        id: format!("{n:032x}"),
        digest: format!("{n:064x}"),
    };
    let display = json!({"name":"synthetic-key","holder":{"kind":"agent","agent_id":"fixture","workers":false},
        "duration":"permanent","methods":null,"sign_in":false});
    db.execute(
        "INSERT INTO fleet_pending_shown_revokes (fleet_id, grant_id, target_computer_id,
          pairing_fingerprint, grant_digest, display_json, pressed_at_ms, revoke_id, revoke_digest)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 20, ?7, ?8)",
        rusqlite::params![
            FLEET,
            format!("{:032x}", n + 100),
            PEER,
            STUDIO,
            key.digest,
            display.to_string(),
            key.id,
            key.digest
        ],
    )
    .unwrap();
    key
}

#[tokio::test(start_paused = true)]
async fn shown_revoke_background_status_waits_five_minutes_or_for_a_reconnect() {
    let vault = RouteRig::on_machine(MACHINE);
    secret_page::switched(&vault.store, FLEET, true);
    let carrier = &vault.surface.fleet_carrier;
    let count = Arc::new(AtomicU64::new(0));
    let seen = count.clone();
    carrier.stub.set(Arc::new(move |call| {
        let reply = match call.request["method"].as_str().unwrap() {
            keybook::PEERS => studio_roster(),
            STATUS => {
                let key = &call.request["params"]["records"][0];
                let attempt = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if attempt == 0 {
                    json!({"records":[{"id":key["id"],"digest":key["digest"],"known":false}]})
                } else {
                    let mut row = json!({"id":key["id"],"digest":key["digest"],"known":true,
                        "kind":"fleet-revoke/v1","targets_complete":true,
                        "targets":[{"machine_id":PEER,"state":"applied","revision":1,"result_at_ms":20}]});
                    if attempt == 1 {
                        row["targets"][0]["fingerprint"] = json!(SC_FP);
                    }
                    json!({"records":[row]})
                }
            }
            method => panic!("unexpected callosum method {method}"),
        };
        Box::pin(ready(Ok(reply)))
    })).unwrap_or_else(|_| panic!("new stub"));
    let mut run = std::pin::pin!(Carrier::run_revokes(
        Arc::clone(&vault.surface),
        None,
        Duration::from_secs(60)
    ));
    let calls = || count.load(std::sync::atomic::Ordering::SeqCst);
    completed_revoke_pass(run.as_mut(), &vault.surface).await;
    assert_eq!(calls(), 0);

    seed_waiting_revoke(&vault.db(), 1);
    carrier.revoke_wake.notify_one();
    completed_revoke_pass(run.as_mut(), &vault.surface).await;
    assert_eq!(calls(), 1);
    assert!(vault.store.fleet_shown_revoke_probes().unwrap()[0]
        .revoke
        .is_some());

    tokio::time::advance(Duration::from_secs(5 * 60 - 1)).await;
    tokio::select! { biased;
        _ = run.as_mut() => panic!("sender ended"),
        _ = tokio::task::yield_now() => {},
    }
    assert_eq!(calls(), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    completed_revoke_pass(run.as_mut(), &vault.surface).await;
    assert_eq!(calls(), 2);
    assert!(vault.store.fleet_shown_revoke_probes().unwrap()[0]
        .revoke
        .is_some());

    carrier.revoke_wake.notify_one();
    completed_revoke_pass(run.as_mut(), &vault.surface).await;
    assert_eq!(calls(), 3);
    assert!(vault.store.fleet_shown_revoke_probes().unwrap()[0]
        .revoke
        .is_none());
    tokio::time::advance(Duration::from_secs(5 * 60)).await;
    completed_revoke_pass(run.as_mut(), &vault.surface).await;
    assert_eq!(calls(), 3);
}

#[test]
fn shown_removal_status_does_not_miss_a_new_removal_when_the_watch_changes_mid_pass() {
    use tokio::sync::oneshot;

    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let vault = RouteRig::on_machine(MACHINE);
            secret_page::switched(&vault.store, FLEET, true);
            let carrier = &vault.surface.fleet_carrier;
            seed_waiting_revoke(&vault.db(), 1);
            vault
                .db()
                .execute(
                    "UPDATE fleet_pending_shown_revokes SET expires_at_ms = 1",
                    [],
                )
                .unwrap();

            let (reading, roster_requested) = oneshot::channel();
            let (release_roster, held_roster) = oneshot::channel();
            let (replying, roster_returned) = oneshot::channel();
            let (unblock, blocked) = std::sync::mpsc::channel::<()>();
            let roster = Mutex::new(Some((reading, held_roster, replying, blocked)));
            let (status, mut status_requests) = tokio::sync::mpsc::unbounded_channel();
            carrier
                .stub
                .set(Arc::new(move |call| {
                    match call.request["method"].as_str().unwrap() {
                        keybook::PEERS => {
                            let first = roster.lock().unwrap().take();
                            Box::pin(async move {
                                if let Some((reading, held, replying, blocked)) = first {
                                    reading.send(()).unwrap();
                                    held.await.unwrap();
                                    // Queue settlement behind a blocker so the test can put the
                                    // new removal immediately after the final empty-store check.
                                    tokio::task::spawn_blocking(move || {
                                        let _ = blocked.recv();
                                    });
                                    replying.send(()).unwrap();
                                }
                                Ok(studio_roster())
                            })
                        }
                        STATUS => {
                            status
                                .send(call.request["params"]["records"].clone())
                                .unwrap();
                            Box::pin(ready(Ok(json!({"records":[]}))))
                        }
                        method => panic!("unexpected callosum method {method}"),
                    }
                }))
                .unwrap_or_else(|_| panic!("new stub"));

            let mut run = std::pin::pin!(Carrier::run_revokes(
                vault.surface.clone(),
                None,
                Duration::from_secs(60)
            ));
            tokio::select! { biased;
                signal = roster_requested => signal.unwrap(),
                _ = run.as_mut() => panic!("revoke sender exited"),
                _ = tokio::time::sleep(Duration::from_secs(120)) => panic!("status pass did not read the roster"),
            }
            assert!(
                status_requests.try_recv().is_err(),
                "the old removal has expired"
            );
            carrier.set_test_book(
                &vault.surface,
                &fixture_watch_book(&vault.surface, &json!({"devices":[]}), &studio_roster()),
            );
            poll_revoke_sender(run.as_mut()).await;
            release_roster.send(()).unwrap();
            tokio::select! { biased;
                signal = roster_returned => signal.unwrap(),
                _ = run.as_mut() => panic!("revoke sender exited"),
                _ = tokio::time::sleep(Duration::from_secs(120)) => panic!("status pass did not resume after the roster reply"),
            }
            let store = vault.store.clone();
            let db = vault.db();
            let new = tokio::task::spawn_blocking(move || {
                assert!(store.fleet_shown_revoke_probes().unwrap().is_empty());
                seed_waiting_revoke(&db, 2)
            });
            unblock.send(()).unwrap();
            let new = new.await.unwrap();

            completed_revoke_pass(run.as_mut(), &vault.surface).await;
            assert_eq!(
                status_requests.try_recv().ok(),
                Some(json!([{"id":new.id,"digest":new.digest}])),
                "the watch event must trigger another pass so the new removal is not left waiting"
            );
        });
}

#[tokio::test]
async fn kept_shown_revokes_take_status_batch_space_before_unpressed_grants() {
    let journey = ShownJourney::new().await;
    let (key, bytes) = &review_offers(0x100)[0];
    assert_eq!(journey.guard(SHOWN, bytes).await, wrap_result(json!({})));
    journey.answer_applied(key, "applied");
    for n in 1..64 {
        seed_waiting_revoke(&journey.vault.db(), n);
    }
    let fits = journey.phone(LIST, json!({})).await;
    assert_eq!(fits["result"]["shown_grants"].as_array().unwrap().len(), 64);
    assert!(fits["result"]["shown_grants"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["can_revoke"] == true));
    seed_waiting_revoke(&journey.vault.db(), 64);
    let before = journey.status_reads();
    let full = journey.phone(LIST, json!({})).await;
    assert_eq!(journey.status_reads(), before + 1);
    let rows = full["result"]["shown_grants"].as_array().unwrap();
    assert_eq!(rows.len(), 64);
    assert!(rows.iter().all(|row| row["can_revoke"] == false));
}

fn callosum() -> Principal {
    Principal::Reserved {
        module_id: "callosum".into(),
    }
}

fn offer_signer() -> SigningKey {
    SigningKey::from_bytes((&[52; 32]).into()).unwrap()
}

fn secret_offer(fleet: &str, target: &str, id: &str) -> (RecordKey, Vec<u8>) {
    let signer = offer_signer();
    let scope = SecretScope::ApiKey {
        host: "api.test".into(),
        location: "header:X-Api-Key".into(),
        path_prefix: None,
    };
    let input = secret_page::agent_grant_input(
        id,
        target,
        "test-key",
        &scope,
        "agent_example_a",
        false,
        None,
    );
    let now = now_ms();
    fixtures::device_grant(input, fleet, now, now + 60_000, &signer)
}

async fn guard_reply(
    surface: &Arc<ReadSurface>,
    admin: &Arc<crate::admin_surface::AdminSurface>,
    channel: u16,
    method: &str,
    params: Value,
) -> Value {
    let (ty, body) = routed_reply(surface, admin, channel, method, params).await;
    assert_eq!(ty, FrameType::Response);
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn fleet_guard_shown_uses_only_the_local_callosum_route() {
    use subc_protocol::scope::{ScopeAttributes, ScopeKind, ScopeStamp};

    let (surface, admin, store, _, _root) = scoped_rig_with_db(246);
    let surface = ready_surface(surface);
    let routes = Arc::new(RouteEpochs::default());
    secret_page::switched(&store, FLEET, true);
    let (_, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
    let offer = params(&bytes);
    let peer = format!("fed-computer:{PEER}");
    store
        .set_federation_member_mapping_audited(false, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    bind_reserved_route(&surface, &admin, &routes, 60, 1, "callosum", &peer).await;
    assert_eq!(
        guard_reply(&surface, &admin, 60, SHOWN, offer.clone()).await,
        uniform_not_found()
    );

    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    for (channel, module, harness) in [
        (61, "callosum", peer.as_str()),
        (62, "prefrontal", "callosum-self"),
        (63, "callosum", "callosum-fleet"),
    ] {
        bind_reserved_route(&surface, &admin, &routes, channel, 1, module, harness).await;
        assert_eq!(
            guard_reply(&surface, &admin, channel, SHOWN, offer.clone()).await,
            uniform_not_found()
        );
    }

    let flow_bind = crate::ModuleControlRequest::RouteBind {
        route_channel: 64,
        epoch: 1,
        target: crate::federation::management_surface("claustrum"),
        identity: subc_protocol::BindIdentity::new("callosum-self", "s"),
        principal: Some(callosum()),
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: Some(
            ScopeStamp::new(callosum(), "scope-1", 1, ScopeKind::Worker)
                .with_attributes(ScopeAttributes::new().with_flow_id(Some("flow-1".into()))),
        ),
        call_mode: None,
    };
    let frame = Frame::build_with_version(
        crate::PROTOCOL_VERSION,
        FrameType::Request,
        crate::control_flags(),
        0,
        0,
        64,
        serde_json::to_vec(&flow_bind).unwrap(),
    )
    .unwrap();
    let (writer, mut replies) = mpsc::channel(1);
    crate::handle_control_request(frame, &writer, &surface, &admin, &routes)
        .await
        .unwrap();
    let reply = replies.recv().await.unwrap();
    assert_eq!(reply.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap()["code"],
        "flow_scopes_unsupported"
    );
    assert_eq!(
        guard_reply(&surface, &admin, 64, SHOWN, offer.clone()).await,
        uniform_not_found()
    );
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());

    bind_reserved_route(
        &surface,
        &admin,
        &routes,
        65,
        1,
        "callosum",
        "callosum-self",
    )
    .await;
    assert!(ordered(&admin.route_caller(65), SHOWN));
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, offer).await,
        wrap_result(json!({}))
    );
    assert_eq!(
        store
            .fleet_shown_groups(Some(MACHINE), now_ms())
            .unwrap()
            .len(),
        1
    );
}

fn assert_no_arrival(db: &rusqlite::Connection) {
    let rows: u32 = db
        .query_row("SELECT count(*) FROM fleet_record_arrivals", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn fleet_guard_shown_retries_only_after_the_container_checks() {
    let (surface, admin, store, db, _root) = scoped_rig_with_db(246);
    admin.record_bind_at(65, 1, callosum(), "callosum-self");
    let db = rusqlite::Connection::open(db).unwrap();
    let (_, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
    let offer = params(&bytes);
    for rejected in [
        json!({"container_b64url": "!"}),
        json!({"container_b64url": "A".repeat(MAX_CONTAINER_B64URL + 1)}),
        params(b"not a container"),
    ] {
        assert_eq!(
            guard_reply(&surface, &admin, 65, SHOWN, rejected).await,
            wrap_result(json!({}))
        );
    }
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, offer.clone()).await,
        wrap_result(json!({"error":{"code":"machine_id_unavailable","class":"transient"}}))
    );
    assert_no_arrival(&db);

    let surface = ready_surface(surface);
    let store_error = wrap_result(json!({"error":{"code":"store_error","class":"transient"}}));
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, offer.clone()).await,
        store_error
    );
    secret_page::switched(&store, FLEET, true);
    let (_, foreign) = secret_offer(FOREIGN, PEER, GRANT_ID);
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, params(&foreign)).await,
        store_error
    );
    let (_, local) = secret_offer(FLEET, MACHINE, GRANT_ID);
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, params(&local)).await,
        wrap_result(json!({}))
    );

    db.execute(
        "ALTER TABLE fleet_counted_device_keys RENAME TO unavailable_keys",
        [],
    )
    .unwrap();
    assert_eq!(
        guard_reply(&surface, &admin, 65, SHOWN, offer).await,
        store_error
    );
    db.execute(
        "ALTER TABLE unavailable_keys RENAME TO fleet_counted_device_keys",
        [],
    )
    .unwrap();
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    assert_no_arrival(&db);
}

#[tokio::test]
async fn fleet_guard_shown_keeps_volatile_candidates_without_other_work() {
    let seed = 246;
    let (surface, admin, store, db, _root) = scoped_rig_with_db(seed);
    let surface = ready_surface(surface);
    admin.record_bind_at(65, 1, callosum(), "callosum-self");
    assert!(surface
        .fleet_carrier
        .stub
        .set(Arc::new(|_| panic!(
            "a shown offer must not call Connected Devices"
        )))
        .is_ok());
    store.fleet_name_current(FLEET).unwrap();

    let offer = async |bytes: &[u8]| {
        let audit = store.audit_tip().unwrap();
        let writes = store.subscribe_writes();
        let catch_up = store.fleet_last_caught_up(FLEET).unwrap();
        assert_eq!(
            guard_reply(&surface, &admin, 65, SHOWN, params(bytes)).await,
            wrap_result(json!({}))
        );
        assert_eq!(
            guard_reply(&surface, &admin, 65, HELD, json!({})).await,
            wrap_result(json!({"containers_b64url":[]}))
        );
        assert_eq!(store.fleet_last_caught_up(FLEET).unwrap(), catch_up);
        assert_eq!(store.audit_tip().unwrap(), audit);
        assert!(!writes.has_changed().unwrap());
    };
    let (key, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
    offer(&bytes).await;
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    secret_page::switched(&store, FLEET, false);
    let (_, pending) = secret_offer(FLEET, PEER, "000000000000000000000000000000bb");
    offer(&pending).await;
    store.record_removal_from_account(true).unwrap();
    // While the computer is out of the account, no catch-up is asked for or counted.
    assert!(!store.test_answer_fleet_catch_up(FLEET, 22).unwrap());
    let (_, removed) = secret_offer(FLEET, PEER, "000000000000000000000000000000cc");
    offer(&removed).await;
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    store.record_removal_from_account(false).unwrap();
    assert!(store.test_answer_fleet_catch_up(FLEET, 22).unwrap());

    let before = store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap();
    assert_eq!(before.len(), 3);
    assert!(before
        .iter()
        .all(|group| group.members()[0].locally_eligible));
    offer(&bytes).await;
    let after = store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap();
    assert_eq!(after.len(), before.len());
    assert!(after
        .iter()
        .zip(&before)
        .all(|(after, before)| after.same_candidates(before)));
    assert!(store.fleet_held_record(&key).unwrap().is_none());
    assert!(store
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());
    assert_no_arrival(&rusqlite::Connection::open(&db).unwrap());

    drop((surface, admin, store));
    let restarted = open_carrier(seed, &db);
    assert!(restarted
        .store()
        .test_fleet_catch_up_question(FLEET)
        .is_none());
    let groups = || {
        restarted
            .store()
            .fleet_shown_groups(Some(MACHINE), now_ms())
            .unwrap()
    };
    assert!(groups().is_empty());
    assert_eq!(
        GuardOp::Shown
            .run(&restarted, None, &params(&bytes))
            .await
            .unwrap(),
        Some(json!({}))
    );
    assert_eq!(groups()[0].members()[0].grant.key, key);
}

#[tokio::test]
async fn fleet_guard_shown_and_delivery_follow_ticket_order_before_verification() {
    let (surface, _, store, db, _root) = scoped_rig_with_db(246);
    let surface = ready_surface(surface);
    secret_page::switched(&store, FLEET, true);
    let (key, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
    let offer = params(&bytes);
    let shown_ticket = surface.fleet_carrier.ticket();
    let deliver_ticket = surface.fleet_carrier.ticket();
    let header = Frame::build_with_version(
        crate::PROTOCOL_VERSION,
        FrameType::Request,
        crate::Flags::new(false, crate::Priority::Interactive, false),
        65,
        1,
        1,
        Vec::new(),
    )
    .unwrap()
    .header;
    let (writer, mut replies) = mpsc::channel(2);
    let delivery = Admission::Guard(GuardOp::Deliver).serve(
        &writer,
        header,
        &surface,
        &offer,
        None,
        Some(deliver_ticket),
    );
    tokio::pin!(delivery);
    poll_pending(delivery.as_mut()).await;
    assert!(replies.try_recv().is_err());

    Admission::Guard(GuardOp::Shown)
        .serve(&writer, header, &surface, &offer, None, Some(shown_ticket))
        .await
        .unwrap();
    assert_eq!(
        store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap()[0].members()[0]
            .grant
            .key,
        key
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&replies.try_recv().unwrap().body).unwrap(),
        wrap_result(json!({}))
    );

    delivery.await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&replies.try_recv().unwrap().body).unwrap(),
        wrap_result(json!({}))
    );
    assert!(store
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    let devices = json!({"devices":[phone_row(&db, 1, &offer_signer())]});
    surface.fleet_carrier.set_test_book(
        &surface,
        &fixture_watch_book(&surface, &devices, &json!({"peers":[]})),
    );
    assert!(
        surface
            .fleet_carrier
            .recheck(
                &surface,
                None,
                credentials_core::fleet_record_guard::Recheck::Retry
            )
            .await
    );
    let copies = store.fleet_secret_inert_listing().unwrap().copies;
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].key, key);
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
}

#[test]
fn cancelling_the_shown_waiter_keeps_the_next_delivery_behind_the_store_task() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (surface, _, store, _, _root) = scoped_rig_with_db(246);
        let surface = ready_surface(surface);
        secret_page::switched(&store, FLEET, true);
        let (key, bytes) = secret_offer(FLEET, PEER, GRANT_ID);
        let offer = params(&bytes);

        // Occupy the only blocking thread so the store task cannot finish before cancellation.
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (started, ready) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            let _ = blocked.recv();
        });
        ready.await.unwrap();
        {
            let request = GuardOp::Shown.run(&surface, None, &offer);
            tokio::pin!(request);
            poll_pending(request.as_mut()).await;
        }
        let serial = &surface.fleet_carrier.serial;
        assert!(serial.try_lock().is_err());
        release.send(()).unwrap();
        blocker.await.unwrap();
        let _next_delivery = serial.lock().await;
        let groups = store.fleet_shown_groups(Some(MACHINE), now_ms()).unwrap();
        assert_eq!(groups[0].members()[0].grant.key, key);
    });
}

#[tokio::test]
async fn fleet_guard_shown_replays_the_foreign_carrier_samples_without_keeping_a_grant() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../credentials-core/tests/fixtures/callosum/fleet-record-shown-v1/cases.json"
    ))
    .unwrap();
    let shown = named(&fixture, "shown_to_guard");
    let status = named(&fixture, "status_of_shown_grant");
    let delivery = named(&fixture, "real_delivery_after_pairing");
    let revoke = named(&fixture, "take_back_from_this_computer");
    let (surface, admin, store, _, _root) = scoped_rig_with_db(246);
    let surface = ready_surface(surface);
    admin.record_bind_at(65, 1, callosum(), "callosum-self");
    secret_page::switched(&store, FLEET, true);
    for inbound in [shown, delivery] {
        let request = &inbound["request"];
        assert_eq!(
            guard_reply(
                &surface,
                &admin,
                65,
                request["method"].as_str().unwrap(),
                request["params"].clone()
            )
            .await,
            wrap_result(inbound["reply"].clone())
        );
    }
    let encoded = shown["request"]["params"]["container_b64url"]
        .as_str()
        .unwrap();
    assert_eq!(delivery["request"]["params"]["container_b64url"], encoded);
    let offered: Value = serde_json::from_slice(&decode_container(encoded).unwrap()).unwrap();
    let id = &offered["record"]["id"];
    let digest = fingerprint(&serde_json::to_vec(&offered["record"]).unwrap());
    // The carrier serves status and signing. Match those samples to the record offered to
    // the guard; only the two inbound requests are routed to the guard.
    assert_eq!(status["request"]["method"], "callosum.fleet_record_status");
    assert_eq!(
        status["request"]["params"],
        json!({"records":[{"id":id,"digest":digest}]})
    );
    assert_eq!(
        status["reply"]["records"][0]["targets"][1]["state"],
        "applied"
    );
    assert_eq!(revoke["request"]["method"], "callosum.fleet_revoke_sign");
    assert_eq!(
        revoke["request"]["params"]["record"]["cancels"],
        json!([{"grant_id":id}])
    );
    assert_eq!(revoke["reply"]["queued"], true);
    assert_eq!(
        guard_reply(
            &surface,
            &admin,
            65,
            SHOWN,
            json!({"container_b64url":revoke["published"]["container_b64url"]})
        )
        .await,
        wrap_result(json!({}))
    );
    assert!(store
        .fleet_shown_groups(Some(MACHINE), now_ms())
        .unwrap()
        .is_empty());
    assert!(store
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());
}
