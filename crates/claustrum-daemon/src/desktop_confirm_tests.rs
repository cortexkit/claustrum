use crate::desktop_confirm::OperatorConfirmation;
use crate::operator_confirmation::{confirmed, refused, StandIn};
use credentials_core::{
    agent_secret::{
        self, AskingScope, FlowIdentity, SecretFlowApproval, SecretMaterial, SecretScope,
        SecretSender, SecretUse, UseTarget,
    },
    store::{AccessRequestOutcome, PhoneOperation},
    AdminOpBody,
};
use serde_json::Value;
use subc_protocol::session::OperatorConfirmRequest;

mod phone_connect {
    use super::*;
    include!("phone_connect_tests.rs");

    mod flow_refusals {
        use super::*;
        include!("flow_refusal_samples_tests.rs");
    }
}

const FIXTURE_SEED: u8 = 239;
const CONFIRM_EPOCH: u32 = 17;
const NOW: i64 = 1_700_000_000_000;
const COMPUTER_FP: &str = "00000000000000000000000000000011";
/// The fingerprint that older vaults took from a desktop approving without a device key.
const DEV_FP: &str = "00000000000000000000000000000000";
const NAME: &str = "operations-key";
const AGENT: &str = "agent_4444444444444444";

mod delete_elsewhere_routes {
    use super::*;
    use crate::secret_phone::{APPROVAL_TEST_CLOCK_MS, DELETE_OP, LIST_OP};
    use crate::tests::federation_fixture_support::{self as support, Reply, SharedCallosumStandIn};
    use credentials_core::{
        agent_secret::SecretError,
        federation::ApproverClass,
        store::{SyncApplyOutcome, SyncReadContext},
        test_support::secret_page as seed,
    };
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    const OWN_BOX: &str = "00000000000000000000000000000040";
    const TARGET_BOX: &str = "00000000000000000000000000000041";
    const STORED_FP: &str = "00000000000000000000000000000042";
    const ROSTER_FP: &str = "00000000000000000000000000000043";
    const APP_FP: &str = "00000000000000000000000000000044";
    const FLEET: &str = "00000000000000000000000000000045";
    const ROSTER: &str = "callosum.peer_keys_read";
    const PAIRING: &str = "callosum.paired_devices_read";
    const V3: &str = "ck-secret-delete-statement/v3";

    fn computer(fp: &str) -> String {
        format!("fed-computer:{fp}")
    }

    fn publish(rig: &Rig) {
        publish_named(rig, "sudo");
    }

    fn publish_named(rig: &Rig, name: &str) {
        publish_generation(rig, name, 1, 2);
    }

    fn publish_generation(rig: &Rig, name: &str, generation: u64, last_version: u64) {
        use base64::engine::general_purpose::STANDARD;
        let password = SecretMaterial::LocalProgram("fixture-password".to_owned().into());
        let api = SecretMaterial::ApiKey(b"fixture-key".to_vec().into());
        let sudo = |id: u8, version| {
            json!({
                "item_id": format!("{id:032x}"), "owner":TARGET_BOX, "created_at_ms":NOW,
                "name":{"domain":"secret","id":format!("{name}@{TARGET_BOX}")}, "version":version,
                "value":{"kind":"local_program","scope":{"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]},
                    "material":STANDARD.encode(agent_secret::deposit_plaintext(&password).expose())},
            })
        };
        let list = json!({"kind":"list","generation":generation.to_string(),"items":[sudo(1,1), sudo(2,last_version), {
            "item_id":format!("{:032x}",3), "owner":TARGET_BOX, "created_at_ms":NOW,
            "name":{"domain":"secret","id":"synced-key"}, "version":1,
            "value":{"kind":"agent_api_key","scope":{"host":api_host(),"path_prefix":"/demo","location":"authorization_bearer"},
                "material":STANDARD.encode(agent_secret::deposit_plaintext(&api).expose())},
        }],"notes":[],"for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
        if generation == 1 {
            rig.store.settle_local_programs(Some(OWN_BOX)).unwrap();
        }
        let outcome = rig
            .store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: STORED_FP,
                    stream_key: "fixture",
                    writer_box: TARGET_BOX,
                    own_box: OWN_BOX,
                    generation,
                },
                &serde_json::to_vec(&list).unwrap(),
            )
            .unwrap();
        assert_eq!(outcome, SyncApplyOutcome::Applied);
    }

    fn add_fresh_copy(rig: &Rig) {
        use credentials_core::store::fleet_records::{
            CopyKey, GrantStateReport, ReportedGrantState,
        };
        let scope = SecretScope::ApiKey {
            host: api_host(),
            path_prefix: None,
            location: "authorization_bearer".into(),
        };
        let input = seed::agent_grant_input(
            &format!("{:032x}", 1),
            TARGET_BOX,
            "other-key",
            &scope,
            "agent_a",
            false,
            None,
        );
        let key = seed::keep_inert_copy(&rig.store, FLEET, input, 1);
        rig.admin.grant_states().insert_for_test(
            CopyKey {
                computer: TARGET_BOX.into(),
                key,
            },
            GrantStateReport {
                state: ReportedGrantState::Live,
                local: false,
                sync: None,
                received_at_ms: NOW,
            },
        );
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_slice(&[21; 32]).unwrap()
    }

    fn device_roster() -> Value {
        let proof = sc_sha256_hex(
            signing_key()
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes(),
        );
        json!({"devices":[
            {"class":"phone", "fingerprint":PHONE_FP, "pairing_id":"pair-home", "attested_by":"android_key", "approval_key_fingerprint":proof},
            {"class":"app", "fingerprint":APP_FP, "pairing_id":"pair-app", "approval_key_fingerprint":proof},
        ]})
    }

    fn answer(outbound: &SharedCallosumStandIn, method: &str, reply: Reply) {
        outbound.answer(support::TARGET_MODULE, method, reply);
    }

    async fn callosum(
        rig: &Rig,
    ) -> (
        SharedCallosumStandIn,
        credentials_core::test_support::TestTempDir,
    ) {
        let root = support::temp_root("delete-elsewhere-routes");
        let outbound = SharedCallosumStandIn::start(&root).await;
        assert!(rig
            .admin
            .home()
            .attach_outbound(federation::OutboundClient::for_daemon(
                outbound.connection_file(),
                "claustrum",
                Some("delete-elsewhere-routes"),
            )));
        answer(&outbound, PAIRING, Reply::Ok(device_roster()));
        answer(
            &outbound,
            ROSTER,
            Reply::Ok(json!({"peers":[{
                "class":"computer", "fingerprint":ROSTER_FP, "machine_id":TARGET_BOX,
            }]})),
        );
        let key = signing_key();
        for (fingerprint, pairing_id) in [(PHONE_FP, "pair-home"), (APP_FP, "pair-app")] {
            db(rig).execute(
                "INSERT INTO secret_phone_keys (fingerprint,pairing_id,deposit_pub,approval_pub,created_at_ms)
                 VALUES (?1,?2,zeroblob(32),?3,0)",
                rusqlite::params![fingerprint, pairing_id, key.verifying_key().to_encoded_point(false).as_bytes()],
            ).unwrap();
        }
        (outbound, root)
    }

    #[derive(Clone, Copy, Debug)]
    enum Route {
        Phone,
        App,
        Trusted,
    }

    impl Route {
        fn fingerprint(self) -> &'static str {
            match self {
                Self::Phone => PHONE_FP,
                Self::App => APP_FP,
                Self::Trusted => COMPUTER_FP,
            }
        }

        fn caller(self, production: bool) -> federation::RouteCaller {
            federation::RouteCaller::Phone(federation::ingress::PhoneCaller {
                class: match self {
                    Self::Phone => ApproverClass::Phone,
                    Self::App => ApproverClass::App,
                    Self::Trusted => unreachable!("trusted desktop uses its bound route"),
                },
                fingerprint: self.fingerprint().into(),
                peer_build: production.then(|| "production".into()),
            })
        }

        async fn frame(self, rig: &Rig, method: &str, params: Value) -> (FrameType, Value) {
            let (kind, body) = if matches!(self, Self::Trusted) {
                let reply = route_frame(rig, method, params).await;
                (reply.header.ty, reply.body)
            } else {
                let old = APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
                let reply = sc_dispatch(
                    &rig.surface,
                    &rig.admin,
                    self.caller(matches!(self, Self::Phone)),
                    method,
                    params,
                )
                .await;
                APPROVAL_TEST_CLOCK_MS.set(old);
                reply
            };
            (kind, serde_json::from_slice(&body).unwrap())
        }

        async fn ask(self, rig: &Rig, method: &str, params: Value) -> Value {
            let (kind, body) = self.frame(rig, method, params).await;
            assert_eq!(kind, FrameType::Response, "{self:?}: {body}");
            body["result"].clone()
        }

        fn commit(self, requests: &[&Value]) -> Value {
            let mut items: Vec<_> = requests.iter().map(|request| {
                let statement = sc_unb64(request["statement_b64url"].as_str().unwrap());
                json!({"request_id":request["request_id"],"statement_sha256":sc_sha256_hex(&statement)})
            }).collect();
            items.sort_by_cached_key(|item| item["request_id"].as_str().unwrap().to_owned());
            let mut call = params(json!({"v":"ck-secret-use-envelope/v1","decision":"delete",
                "duration":"none", "device_fingerprint":self.fingerprint(),"issued_at_ms":NOW,
                "grant_expires_at_ms":requests[0]["expires_at_ms"],"items":items}));
            if !matches!(self, Self::Trusted) {
                let bytes = sc_unb64(call["envelope_b64url"].as_str().unwrap());
                let signature: Signature = signing_key().sign(&bytes);
                call["signature_b64url"] = json!(sc_b64(signature.to_der().as_bytes()));
            }
            call
        }
    }

    fn reviewed(list: &Value, expected_fp: &str) -> Value {
        reviewed_name(list, expected_fp, "sudo")
    }

    fn reviewed_name(list: &Value, expected_fp: &str, name: &str) -> Value {
        let group = &list["programs_elsewhere"][0];
        assert_eq!(group["computer"], computer(expected_fp), "{list}");
        let listed = &group["secrets"][0];
        assert_eq!(listed["name"], name);
        let items: Vec<_> = listed["sync"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .map(|item| json!({"item_id":item["item_id"],"version":item["version"]}))
            .collect();
        assert_eq!(items.len(), 2);
        json!({"name":listed["name"],"computer":group["computer"],"items":items})
    }

    #[track_caller]
    fn statement(request: &Value, tag: &str) -> Value {
        assert_eq!(request["status"], "approval_required", "{tag}: {request}");
        let statement: Value =
            serde_json::from_slice(&sc_unb64(request["statement_b64url"].as_str().unwrap()))
                .unwrap();
        assert_eq!(statement["v"], tag);
        assert_eq!(statement["member_id"], SELF_MEMBER);
        statement
    }

    fn assert_granted(reply: &Value, request: &Value) {
        assert_eq!(
            reply,
            &json!({"results":[{"request_id":request["request_id"],"outcome":"granted"}]})
        );
    }

    mod names {
        use super::*;
        include!("secret_delete_elsewhere_tests.rs");
    }

    fn roster_reads(outbound: &SharedCallosumStandIn) -> usize {
        outbound
            .methods("callosum")
            .iter()
            .filter(|method| *method == ROSTER)
            .count()
    }

    #[tokio::test]
    async fn both_steps_and_local_controls_use_each_app_route_in_both_list_modes() {
        for fleet in [false, true] {
            for app in [Route::Phone, Route::App, Route::Trusted] {
                let (rig, confirmation) = setup(true, true, confirmed()).await;
                let (outbound, _root) = callosum(&rig).await;
                publish(&rig);
                seed_api(&rig, "sudo", 7);
                if fleet {
                    seed::switched(&rig.store, FLEET, true);
                    add_fresh_copy(&rig);
                }
                let list = app.ask(&rig, LIST_OP, json!({})).await;
                assert_eq!(list["mode"] == "fleet", fleet);
                for name in ["sudo", "synced-key"] {
                    assert!(
                        list["secrets"].as_array().unwrap().iter().any(|entry| entry["name"] == name),
                        "{app:?}/{fleet}: missing {name} in {list}"
                    );
                }
                let fp = if fleet { ROSTER_FP } else { STORED_FP };
                let reviewed = reviewed(&list, fp);
                let request = app.ask(&rig, DELETE_OP, reviewed.clone()).await;
                let signed = statement(&request, V3);
                assert_eq!(
                    signed["secret"],
                    json!({"computer":computer(fp),"kind":"local_program","name":"sudo"})
                );
                assert_eq!(
                    signed["items"],
                    json!([reviewed["items"][1], reviewed["items"][0]])
                );
                let local = app.ask(&rig, DELETE_OP, json!({"name":"sudo"})).await;
                statement(&local, "ck-secret-delete-statement/v1");
                let synced = app.ask(&rig, DELETE_OP, json!({"name":"synced-key"})).await;
                statement(&synced, agent_secret::SYNC_DELETE_STATEMENT_TAG);
                assert_eq!(roster_reads(&outbound), if fleet { 2 } else { 0 });
                no_prompt(&confirmation);
                let commit = app.commit(&[&request]);
                let reply = app.ask(&rig, DELETE_OP, commit.clone()).await;
                assert_granted(&reply, &request);
                assert_eq!(app.ask(&rig, DELETE_OP, commit).await, reply);
                assert_eq!(roster_reads(&outbound), if fleet { 2 } else { 0 });
                if matches!(app, Route::Trusted) {
                    assert_eq!(
                        one_summary(&confirmation),
                        format!(
                            "Delete all synced copies of the saved password sudo for {}?",
                            computer(fp)
                        )
                    );
                    confirmation.requests.lock().unwrap().clear();
                } else {
                    no_prompt(&confirmation);
                }
                let after = app.ask(&rig, LIST_OP, json!({})).await;
                assert!(after.get("programs_elsewhere").is_none(), "{after}");
                assert!(after["secrets"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["name"] == "sudo"));
                let target = federation::remote_read::fed_provider_module(&computer(fp));
                assert!(outbound.methods(&target).is_empty());
                for local in [&local, &synced] {
                    let reply = app.ask(&rig, DELETE_OP, app.commit(&[local])).await;
                    assert_granted(&reply, local);
                }
                assert_eq!(
                    confirmation.requests.lock().unwrap().len(),
                    if matches!(app, Route::Trusted) { 2 } else { 0 }
                );
            }
        }
    }

    #[tokio::test]
    async fn malformed_prepares_never_start_local_delete_and_admission_precedes_grammar() {
        let (rig, confirmation) = setup(true, true, confirmed()).await;
        seed_api(&rig, "sudo", 7);
        let fp = computer(STORED_FP);
        let id = format!("{:032x}", 1);
        let item = json!({"item_id":id,"version":1});
        let valid = json!({"name":"sudo","computer":fp,"items":[item]});
        let before = snapshot(&rig);
        let changed = |key: &str, value: Value| {
            let mut params = valid.clone();
            params[key] = value;
            params
        };
        let mut malformed = vec![
            json!({"name":"sudo","computer":fp}),
            json!({"name":"sudo","items":[item]}),
            changed("name", Value::Null),
            changed("name", json!("bad name")),
            changed("extra", json!(false)),
            changed("computer", Value::Null),
            changed("computer", json!(STORED_FP)),
            changed("computer", json!(computer(&"A".repeat(32)))),
            changed("items", Value::Null),
            changed("items", json!({"item_id":id,"version":1})),
            changed("items", json!([])),
            changed("items", json!([item, item])),
            changed("items", json!([[id, 1]])),
            changed(
                "items",
                json!([{"item_id":id,"version":1,"owner":TARGET_BOX}]),
            ),
            changed("items", json!([{"item_id":id}])),
            changed("items", json!([{"item_id":"bad","version":1}])),
        ];
        for version in [
            json!(0),
            json!(-1),
            json!(1.0),
            json!("1"),
            json!(null),
            json!(9_007_199_254_740_992u64),
        ] {
            malformed.push(changed("items", json!([{"item_id":id,"version":version}])));
        }
        let items: Vec<_> = (0..=256)
            .map(|id| json!({"item_id":format!("{id:032x}"),"version":9_007_199_254_740_991u64}))
            .collect();
        malformed.push(changed("items", json!(items)));
        for app in [Route::Phone, Route::App, Route::Trusted] {
            for params in &malformed {
                let (kind, body) = app.frame(&rig, DELETE_OP, params.clone()).await;
                assert_eq!(kind, FrameType::Error, "{app:?}: {params}");
                assert_eq!(body["code"], "invalid_params", "{app:?}: {params}");
            }
            let long = changed(
                "name",
                json!("x".repeat(agent_secret::MAX_SECRET_NAME_BYTES + 1)),
            );
            assert_eq!(
                app.ask(&rig, DELETE_OP, long).await,
                SecretError::LimitExceeded.body()
            );
        }
        let admitted = changed("items", json!(items[..256]));
        assert!(matches!(
            crate::secret_phone::parse(DELETE_OP, &admitted, false),
            Ok(PhoneOperation::DeleteElsewhereRequest { .. })
        ));
        let (kind, body) = sc_dispatch(
            &rig.surface,
            &rig.admin,
            Route::Phone.caller(false),
            DELETE_OP,
            malformed[0].clone(),
        )
        .await;
        assert_eq!(kind, FrameType::Response);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["result"],
            SecretError::PhoneNotAttested.body()
        );
        let direct = rig
            .route(PRINCIPAL_CHANNEL, DELETE_OP, malformed[0].clone())
            .await;
        assert_operator_carrier_required(direct.header.ty, &direct.body, DELETE_OP);
        rig.bind_direct_at(None, CONFIRM_EPOCH + 1).await;
        for request in [malformed[0].clone(), valid] {
            let direct = rig
                .route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH + 1, DELETE_OP, request)
                .await;
            assert_operator_carrier_required(direct.header.ty, &direct.body, DELETE_OP);
        }
        assert_eq!(snapshot(&rig), before);
        no_prompt(&confirmation);
    }

    #[tokio::test]
    async fn sealed_copies_alone_use_stored_pairings_even_in_fleet_mode() {
        let rig = unasked_rig(true, true).await;
        let (outbound, _root) = callosum(&rig).await;
        publish(&rig);
        seed::switched(&rig.store, FLEET, true);
        let app = Route::App;
        let list = app.ask(&rig, LIST_OP, json!({})).await;
        assert_eq!(list["mode"], "fleet");
        let request = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;
        assert_eq!(
            statement(&request, V3)["secret"]["computer"],
            computer(STORED_FP)
        );
        assert_eq!(roster_reads(&outbound), 0);
    }

    #[tokio::test]
    async fn target_roster_failure_falls_back_but_calling_device_pairing_is_required_twice() {
        let rig = unasked_rig(true, true).await;
        let (outbound, _root) = callosum(&rig).await;
        publish(&rig);
        seed::switched(&rig.store, FLEET, true);
        add_fresh_copy(&rig);
        answer(&outbound, ROSTER, Reply::RouteRefusal("unavailable".into()));
        let list = Route::Trusted.ask(&rig, LIST_OP, json!({})).await;
        let reviewed = reviewed(&list, STORED_FP);
        for app in [Route::Phone, Route::App] {
            answer(
                &outbound,
                PAIRING,
                Reply::RouteRefusal("unavailable".into()),
            );
            let n = roster_reads(&outbound);
            assert_eq!(
                app.ask(&rig, DELETE_OP, reviewed.clone()).await,
                SecretError::PairingUnavailable.body()
            );
            assert_eq!(roster_reads(&outbound), n);
            let mut unproven = device_roster();
            for row in unproven["devices"].as_array_mut().unwrap() {
                row["approval_key_fingerprint"] = json!("0".repeat(64));
            }
            answer(&outbound, PAIRING, Reply::Ok(unproven));
            assert_eq!(
                app.ask(&rig, DELETE_OP, reviewed.clone()).await,
                SecretError::ApprovalKeyUnproven.body()
            );
            let n = roster_reads(&outbound);
            answer(&outbound, PAIRING, Reply::Ok(device_roster()));
            let request = app.ask(&rig, DELETE_OP, reviewed.clone()).await;
            assert_eq!(
                statement(&request, V3)["secret"]["computer"],
                computer(STORED_FP)
            );
            assert_eq!(roster_reads(&outbound), n + 1);
            answer(
                &outbound,
                PAIRING,
                Reply::RouteRefusal("unavailable".into()),
            );
            let before = snapshot(&rig);
            assert_eq!(
                app.ask(&rig, DELETE_OP, app.commit(&[&request])).await,
                SecretError::PairingUnavailable.body()
            );
            assert_eq!(snapshot(&rig), before);
            assert_eq!(roster_reads(&outbound), n + 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn target_roster_timeout_does_not_spend_paired_admission_or_hold_the_store() {
        let rig = unasked_rig(true, true).await;
        let (outbound, _root) = support::wait_for_signal(callosum(&rig)).await;
        publish(&rig);
        seed::switched(&rig.store, FLEET, true);
        add_fresh_copy(&rig);
        let list = rig.store.secret_desktop_list(|| NOW).unwrap();
        let held = support::Held::new();
        answer(&outbound, ROSTER, Reply::Hold(held.clone()));
        let mut call = std::pin::pin!(Route::App.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)));
        held.arrived_before(&mut call).await;
        let store = Arc::clone(&rig.store);
        // The list opens a write transaction and must finish while the roster read waits.
        let during = support::wait_for_signal(tokio::task::spawn_blocking(move || {
            store.secret_desktop_list(|| NOW)
        }))
        .await
        .unwrap()
        .unwrap();
        assert_eq!(during, list);
        let wait = crate::federation::secret_grant_states::GRANT_STATE_WAIT_LIMIT_MS;
        tokio::time::advance(std::time::Duration::from_millis(wait + 1)).await;
        let request = support::wait_for_signal(call).await;
        assert_eq!(
            statement(&request, V3)["secret"]["computer"],
            computer(STORED_FP)
        );
        held.release(Reply::Ok(json!({"peers":[]})));
        assert_eq!(roster_reads(&outbound), 1);
    }

    #[tokio::test]
    async fn trusted_confirmation_decline_timeout_off_and_mixed_envelopes_do_not_delete() {
        let (rig, confirmation) = setup(true, false, confirmed()).await;
        seed_api(&rig, "sudo", 7);
        publish(&rig);
        let app = Route::Trusted;
        let list = app.ask(&rig, LIST_OP, json!({})).await;
        let request = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;
        let local = app.ask(&rig, DELETE_OP, json!({"name":"sudo"})).await;
        let single = app.commit(&[&request]);
        let before = snapshot(&rig);
        assert_eq!(
            app.ask(&rig, DELETE_OP, single.clone()).await,
            SecretError::NotFound.body()
        );
        assert_eq!(snapshot(&rig), before);
        no_prompt(&confirmation);

        rig.set_desktop_confirm(true);
        let before = snapshot(&rig);
        let reply = app
            .ask(&rig, DELETE_OP, app.commit(&[&request, &local]))
            .await;
        let mut ids = [
            request["request_id"].as_str().unwrap(),
            local["request_id"].as_str().unwrap(),
        ];
        ids.sort_unstable();
        assert_eq!(
            reply,
            json!({"results":ids.map(|id| json!({"request_id":id,"outcome":"refused","code":"approval_invalid"}))})
        );
        assert_eq!(snapshot(&rig), before);
        no_prompt(&confirmation);

        for (answer, expected) in [
            (
                Ok(refused("operator_declined", json!({"reason":"person"}))),
                json!({"code":"approval_declined","class":"permanent","reason":"person",
                    "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}),
            ),
            (
                Err("timeout"),
                json!({"code":"approval_unavailable","class":"transient","reason":"timeout",
                    "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}),
            ),
        ] {
            confirmation.set_reply(answer);
            assert_eq!(
                app.ask(&rig, DELETE_OP, single.clone()).await["error"],
                expected
            );
            one_summary(&confirmation);
            confirmation.requests.lock().unwrap().clear();
            assert_eq!(snapshot(&rig), before);
            assert_eq!(app.ask(&rig, LIST_OP, json!({})).await, list);
        }

        // The same reviewed address can have another outstanding request if its listed id changes.
        let (_outbound, _root) = callosum(&rig).await;
        seed::switched(&rig.store, FLEET, true);
        add_fresh_copy(&rig);
        let now_listed = app.ask(&rig, LIST_OP, json!({})).await;
        let second = app
            .ask(&rig, DELETE_OP, reviewed(&now_listed, ROSTER_FP))
            .await;
        statement(&second, V3);
        assert_ne!(second["request_id"], request["request_id"]);
        let before = snapshot(&rig);
        let reply = app
            .ask(&rig, DELETE_OP, app.commit(&[&request, &second]))
            .await;
        let mut ids = [
            request["request_id"].as_str().unwrap(),
            second["request_id"].as_str().unwrap(),
        ];
        ids.sort_unstable();
        assert_eq!(
            reply,
            json!({"results":ids.map(|id| json!({"request_id":id,"outcome":"refused","code":"approval_invalid"}))})
        );
        assert_eq!(snapshot(&rig), before);
        no_prompt(&confirmation);
    }
}

async fn setup(stamped: bool, enabled: bool, reply: Value) -> (Rig, Arc<StandIn>) {
    setup_with_hook(stamped, enabled, reply, None).await
}

async fn setup_with_hook(
    stamped: bool,
    enabled: bool,
    reply: Value,
    hook: Option<Box<dyn Fn() + Send + Sync>>,
) -> (Rig, Arc<StandIn>) {
    let rig = unasked_rig(stamped, enabled).await;
    let stand = StandIn::attach(&rig.admin, Ok(reply), hook);
    (rig, stand)
}

/// A desktop route without anybody to ask yet.
async fn unasked_rig(stamped: bool, enabled: bool) -> Rig {
    let rig = Rig::new(FIXTURE_SEED).await;
    rig.set_self(SELF_MEMBER);
    rig.bind_direct_at(stamped.then_some(DESKTOP_APP), CONFIRM_EPOCH)
        .await;
    rig.store
        .set_secret_desktop_confirm_audited(
            enabled,
            AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
        )
        .unwrap();
    rig
}

fn db(rig: &Rig) -> rusqlite::Connection {
    rusqlite::Connection::open(&rig.db_path).unwrap()
}

type Snapshot = Vec<Vec<Vec<rusqlite::types::Value>>>;

fn snapshot(rig: &Rig) -> Snapshot {
    snapshot_conn(&db(rig))
}

fn snapshot_conn(conn: &rusqlite::Connection) -> Snapshot {
    [
        "agent_secrets",
        "secret_pending_requests",
        "secret_grants",
        "secret_flow_grants",
        "flow_entry_requests",
        "flow_entry_grants",
        "flow_connect_bindings",
        "secret_approval_replies",
        "secret_phone_observations",
        "gh_manifest_proposals",
        "gh_manifests",
        "access_requests",
        "pending_enrollments",
        "enrolled_consumers",
        "read_grants",
        "auth_events",
        "settings",
        "audit_log",
    ]
    .into_iter()
    .map(|table| {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY 1"))
            .unwrap();
        let columns = stmt.column_count();
        stmt.query_map([], |r| (0..columns).map(|i| r.get(i)).collect())
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    })
    .collect()
}

fn seed_api(rig: &Rig, name: &str, n: u8) {
    // The pinned envelope commits to the statement, including the incarnation.
    // Seed a sealed test record with a fixed incarnation so the bytes are reproducible.
    let key = MasterKey::from_bytes([FIXTURE_SEED; MASTER_KEY_LEN]);
    let incarnation = format!("{n:032x}");
    let scope = SecretScope::ApiKey {
        host: api_host(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    let material =
        SecretMaterial::ApiKey(credentials_core::secret::Secret::new(b"fixture".to_vec()));
    let sealed = agent_secret::seal(&key, &incarnation, name, &scope, &material).unwrap();
    let conn = db(rig);
    conn.execute(
        "INSERT INTO agent_secrets (name,kind,incarnation,state,host,location,record_version,key_id,envelope,created_at_ms) \
         VALUES (?1,'agent_api_key',?2,'active',?3,'authorization_bearer',1,?4,?5,?6)",
        rusqlite::params![name, incarnation, api_host(), key.key_id().to_hex(), sealed, NOW],
    ).unwrap();
    credentials_core::test_support::secret_fixtures::seed_website_rules(&conn, name).unwrap();
}

fn api_host() -> String {
    secret_golden("deposit.request.api_key")["host"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn api_target() -> UseTarget {
    UseTarget::ApiKey {
        scheme: "https".into(),
        query: None,
        host: api_host(),
        port: 443,
        path: "/".into(),
    }
}

fn pin_request_id(rig: &Rig, request: Value, n: u8) -> Value {
    assert_eq!(request["status"], "approval_required");
    let id = format!("01HF7YAT00{n:016}");
    let mut statement: Value =
        serde_json::from_slice(&sc_unb64(request["statement_b64url"].as_str().unwrap())).unwrap();
    statement["request_id"] = json!(id);
    statement.sort_all_objects();
    let bytes = serde_json::to_vec(&statement).unwrap();
    let digest = sc_sha256_hex(&bytes);
    assert_eq!(db(rig).execute(
        "UPDATE secret_pending_requests SET request_id=?1, statement_bytes=?2, statement_sha256=?3 WHERE request_id=?4",
        rusqlite::params![id, bytes, digest, request["request_id"].as_str().unwrap()],
    ).unwrap(), 1);
    json!({"request_id": id, "statement_sha256":digest})
}

fn secret_item(rig: &Rig, name: &str, agent: Option<&str>, n: u8, now: i64) -> Value {
    covered_item(rig, name, agent, "scope", n, now)
}

fn covered_item(rig: &Rig, name: &str, agent: Option<&str>, coverage: &str, n: u8, now: i64) -> Value {
    let call = SecretUse {
        name: name.into(),
        sender: SecretSender::Aft,
        scope: AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: format!("scope-{n}"),
            epoch: 1,
        },
        worker_parent: None,
        coverage: coverage.into(),
        agent_id: agent.map(str::to_owned),
        target: api_target(),
    };
    let request = rig.store.secret_use_from(&call, "", || now).unwrap().reply;
    pin_request_id(rig, request, n)
}

fn flow_item(rig: &Rig, name: &str, flow_id: &str, n: u8) -> Value {
    let call = batch_flow_call(name, flow_id, "install-1", api_target());
    let request = rig
        .store
        .secret_request_flow_approval(&call, || NOW)
        .unwrap()
        .reply;
    pin_request_id(rig, request, n)
}

fn batch_flow_call(name: &str, flow_id: &str, install_id: &str, target: UseTarget) -> SecretFlowApproval {
    SecretFlowApproval {
        name: name.into(),
        flow: FlowIdentity {
            flow_id: flow_id.into(),
            version: 1,
            code_hash: "a".repeat(64),
            install_id: install_id.into(),
        },
        target,
        methods: Some(vec!["GET".into()]),
    }
}

fn seed_phone(rig: &Rig) {
    let key = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    let op = PhoneOperation::Register {
        deposit_pub: credentials_core::kem::public_half(
            &credentials_core::kem::generate_key().unwrap(),
        )
        .unwrap()
        .0,
        approval_pub: key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
    };
    rig.store
        .secret_phone_operation(PHONE_FP, Some("pair-home"), NOW, &op, || true, || NOW)
        .unwrap();
}

fn delete_item(rig: &Rig, name: &str, n: u8) -> (Value, i64) {
    let op = PhoneOperation::DeleteRequest { name: name.into() };
    let request = rig
        .store
        .secret_phone_operation(PHONE_FP, Some("pair-home"), NOW, &op, || true, || NOW)
        .unwrap();
    let expiry = request["expires_at_ms"].as_i64().unwrap();
    (pin_request_id(rig, request, n), expiry)
}

fn params(envelope: Value) -> Value {
    let mut envelope = envelope;
    envelope.sort_all_objects();
    json!({"envelope_b64url":sc_b64(&serde_json::to_vec(&envelope).unwrap())})
}

fn use_params(items: &[Value], fp: &str, now: i64, duration: &str) -> Value {
    let grant_expires_at = match duration {
        "once" => now + 600_000,
        "hour" => now + 3_600_000,
        "session" => now + 86_400_000,
        "permanent" | "version" => 0,
        _ => unreachable!(),
    };
    params(
        json!({"v":"ck-secret-use-envelope/v1","items":items,"decision":"allow",
        "duration":duration,"grant_expires_at_ms":grant_expires_at,"device_fingerprint":fp,"issued_at_ms":now}),
    )
}

fn delete_params(items: &[Value], grant_expires_at: i64) -> Value {
    params(
        json!({"v":"ck-secret-use-envelope/v1","items":items,"decision":"delete",
        "duration":"none","grant_expires_at_ms":grant_expires_at,"device_fingerprint":COMPUTER_FP,"issued_at_ms":NOW}),
    )
}

async fn route(rig: &Rig, method: &str, params: Value) -> Frame {
    let reply = route_frame(rig, method, params).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    reply
}

async fn route_frame(rig: &Rig, method: &str, params: Value) -> Frame {
    route_frame_at(rig, method, params, NOW).await
}

async fn route_frame_at(rig: &Rig, method: &str, params: Value, now: i64) -> Frame {
    use crate::secret_phone::APPROVAL_TEST_CLOCK_MS;
    let old = APPROVAL_TEST_CLOCK_MS.replace(Some(now));
    let reply = rig
        .route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, method, params)
        .await;
    APPROVAL_TEST_CLOCK_MS.set(old);
    reply
}

fn result(frame: &Frame) -> Value {
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

fn one_summary(stand: &StandIn) -> String {
    let requests = stand.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    crate::operator_admission::assert_portable_summary(&requests[0].summary);
    requests[0].summary.clone()
}

fn no_prompt(stand: &StandIn) {
    assert!(stand.requests.lock().unwrap().is_empty());
}

mod secret_edits {
    use super::*;
    use credentials_core::admin_ops::SecretEditArgs;
    use credentials_core::test_support::secret_page::record_secret_edit_sample;

    const ID: &str = "01HF7YAT000000000000000001";
    const NEXT_ID: &str = "01HF7YAT000000000000000002";

    fn material(text: &[u8]) -> String {
        let value = SecretMaterial::ApiKey(text.to_vec().into());
        sc_b64(agent_secret::deposit_plaintext(&value).expose())
    }

    async fn operator(rig: &Rig, params: Value) -> Value {
        result(&route(rig, "operator.op", params).await)
    }

    async fn saved_row(rig: &Rig) -> Value {
        result(&route(rig, "secret.list", json!({})).await)["secrets"][0].clone()
    }

    async fn save(rig: &Rig, location: &str) -> Value {
        assert_eq!(operator(rig, json!({
            "op":"admin.secret_put", "v":2, "kind":"agent_api_key", "name":NAME,
            "host":api_host(), "location":location, "material_b64url":material(b"initial-fixture-key"),
        })).await["status"], "stored");
        saved_row(rig).await
    }

    fn request(row: &Value, id: &str) -> Value {
        json!({"op":"admin.secret_edit", "v":1, "edit_id":id, "name":NAME,
            "incarnation":row["incarnation"], "revision":row["revision"]})
    }

    fn edit_header() -> subc_protocol::EnvelopeHeader {
        Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            DESKTOP_CHANNEL,
            CONFIRM_EPOCH,
            1,
            Vec::new(),
        )
        .unwrap()
        .header
    }

    fn edit_args(row: &Value, scope: Option<Value>, replacement: Option<String>) -> SecretEditArgs {
        SecretEditArgs {
            v: 1,
            edit_id: ID.into(),
            name: NAME.into(),
            incarnation: row["incarnation"].as_str().unwrap().into(),
            revision: row["revision"].as_u64().unwrap(),
            scope,
            material_b64url: replacement,
            items: None,
        }
    }

    fn multi(rig: &Rig, enabled: bool) {
        rig.store.set_secret_multi_host_audited(enabled, AuditCtx::admin(AuditOp::SecretMultiHostSet)).unwrap();
    }

    fn basic(rig: &Rig, enabled: bool) {
        rig.store.set_secret_basic_auth_audited(enabled, AuditCtx::admin(AuditOp::SecretBasicAuthSet)).unwrap();
    }

    fn remove(rig: &Rig) {
        credentials_core::admin_ops::apply(
            &rig.store,
            AdminOpBody::SecretDelete { v: 2, name: NAME.into(), computer: None, items: None },
            "test",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        ).unwrap();
    }

    #[tokio::test]
    async fn desktop_secret_edit_requires_presence_and_replays_without_the_row() {
        let (rig, stand) = setup(true, false, confirmed()).await;
        let row = save(&rig, "authorization_bearer").await;
        assert_eq!(row["revision"], 1);
        let mut edit = request(&row, ID);
        edit["material_b64url"] = json!(material(b"replacement-fixture-key"));
        let edited = operator(&rig, edit.clone()).await;
        assert_eq!(edited, json!({"status":"edited","incarnation":row["incarnation"],"revision":2}));
        let prompt = one_summary(&stand);
        assert_eq!(prompt, format!("Edit {NAME}: replace the value."));
        assert_eq!(serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap(), json!({
            "op":"operator.confirm", "summary":prompt, "route_channel":DESKTOP_CHANNEL, "route_epoch":CONFIRM_EPOCH,
        }));
        let changed = {
            let mut request = edit.clone();
            request["edit_id"] = json!(NEXT_ID);
            request
        };
        let stale = operator(&rig, changed.clone()).await;
        assert_eq!(stale["error"]["code"], "row_changed");
        assert_eq!(stale["error"]["class"], "permanent");
        assert_eq!(stale["error"]["row"], saved_row(&rig).await);
        assert_eq!(one_summary(&stand), prompt);

        let (actor, count): (String, u32) = db(&rig).query_row(
            "SELECT actor, COUNT(*) FROM audit_log WHERE op='secret_edit'", [], |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!((actor.as_str(), count), ("operator_app:alfonso-desktop", 1));
        remove(&rig);
        let before = snapshot(&rig);
        let repeat = operator(&rig, edit.clone()).await;
        assert_eq!(repeat, json!({"status":"already_edited","incarnation":row["incarnation"],"revision":2}));
        let confirmation = serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap();
        record_secret_edit_sample("desktop-value.json", json!({
            "method":"operator.op", "params":edit, "confirmation":confirmation, "result":edited,
            "stale":{"params":changed, "result":stale}, "repeat":{"result":repeat},
        }));
        let mut null_scope = edit.clone();
        null_scope["scope"] = Value::Null;
        assert_eq!(operator(&rig, null_scope).await["error"]["code"], "invalid_params");
        edit["material_b64url"] = json!(material(b"different-fixture-key"));
        assert_eq!(operator(&rig, edit).await["error"]["code"], "invalid_params");
        assert_eq!(one_summary(&stand), prompt);
        assert_eq!(snapshot(&rig), before);
    }

    #[tokio::test]
    async fn desktop_secret_edit_noop_and_preflight_refusals_do_not_ask() {
        let (rig, stand) = setup(true, true, confirmed()).await;
        let host = api_host();
        multi(&rig, true);
        assert_eq!(operator(&rig, json!({
            "op":"admin.secret_put", "v":2, "kind":"agent_api_key", "name":NAME,
            "rules":[{"host":host,"path_prefix":"/one"},{"host":host,"path_prefix":"/two"}],
            "location":"authorization_bearer", "material_b64url":material(b"initial-fixture-key"),
        })).await["status"], "stored");
        let row = saved_row(&rig).await;
        let mut edit = request(&row, ID);
        edit["scope"] = json!({"rules":[{"host":host,"path_prefix":"/two"},{"host":host,"path_prefix":"/one"}]});
        let before = snapshot(&rig);
        let unchanged = operator(&rig, edit.clone()).await;
        assert_eq!(unchanged, json!({"status":"edited","incarnation":row["incarnation"],"revision":1}));
        let repeat = operator(&rig, edit.clone()).await;
        assert_eq!(repeat["status"], "already_edited");
        record_secret_edit_sample("no-change.json", json!({
            "method":"operator.op", "params":edit, "result":unchanged, "repeat":{"result":repeat},
        }));
        assert_eq!(snapshot(&rig), before);
        edit["edit_id"] = json!(NEXT_ID);
        for field in ["kind", "location", "unknown"] {
            edit["scope"] = json!({"host":api_host()});
            edit["scope"][field] = json!("fixture");
            assert_eq!(operator(&rig, edit.clone()).await["error"]["code"], "invalid_params");
        }
        edit["scope"] = json!({"rules":[{"host":host,"path_prefix":"/one"},{"host":host,"path_prefix":"/three"}]});
        multi(&rig, false);
        assert_eq!(operator(&rig, edit.clone()).await["error"]["code"], "secret_multi_host_disabled");
        multi(&rig, true);
        let rules = ["a", "b", "c", "d", "e", "f"].map(|part| {
            json!({"host":host, "path_prefix":format!("/{}", part.repeat(32))})
        });
        edit["scope"] = json!({"rules":rules});
        let before = snapshot(&rig);
        assert_eq!(operator(&rig, edit).await["error"]["code"], "limit_exceeded");
        assert_eq!(snapshot(&rig), before);
        no_prompt(&stand);
        let mut edit = request(&row, NEXT_ID);
        edit["scope"] = json!({"rules":[{"host":host,"path_prefix":"/one"},{"host":host,"path_prefix":"/three"}]});
        let edited = operator(&rig, edit.clone()).await;
        assert_eq!(edited["status"], "edited");
        let confirmation = serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap();
        let after = saved_row(&rig).await;
        record_secret_edit_sample("desktop-scope.json", json!({
            "method":"operator.op", "params":edit, "confirmation":confirmation, "result":edited,
            "before":{"method":"secret.list","params":{},"row":row},
            "after":{"method":"secret.list","params":{},"row":after},
        }));
    }

    #[tokio::test]
    async fn desktop_secret_edit_asks_for_the_first_website_and_keeps_the_last_login_origin() {
        let (rig, stand) = setup(true, false, confirmed()).await;
        rig.store.set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet)).unwrap();
        assert_eq!(operator(&rig, json!({
            "op":"admin.secret_put", "v":4, "kind":"agent_api_key", "name":NAME,
            "programs_only":true, "material_b64url":material(b"initial-fixture-key"),
        })).await["status"], "stored");
        let list = result(&route(&rig, "secret.list", json!({})).await);
        let mut first = request(&list["program_secrets"][0], ID);
        first["scope"] = json!({"host":api_host(),"path_prefix":"/reports/full","location":"authorization_bearer"});

        let login = SecretMaterial::SiteLogin {
            username: "fixture-user".to_owned().into(),
            password: "fixture-password".to_owned().into(),
            otpauth: None,
        };
        let saved = operator(&rig, json!({
            "op":"admin.secret_put", "v":2, "kind":"site_login", "name":"fixture-login",
            "origin":format!("https://{}", api_host()),
            "material_b64url":sc_b64(agent_secret::deposit_plaintext(&login).expose()),
        })).await;
        assert_eq!(saved["status"], "stored");
        let before = snapshot(&rig);
        let refused = operator(&rig, json!({
            "op":"admin.secret_edit", "v":1, "edit_id":NEXT_ID, "name":"fixture-login",
            "incarnation":saved["incarnation"], "revision":1, "scope":{"origins":[]},
        })).await;
        assert_eq!(refused["error"]["code"], "last_website");
        assert_eq!(refused["error"]["class"], "permanent");
        assert_eq!(snapshot(&rig), before);
        no_prompt(&stand);

        assert_eq!(operator(&rig, first).await["status"], "edited");
        assert_eq!(one_summary(&stand), format!("Edit {NAME}: add {}/reports/full.", api_host()));
    }

    /// An app can't read a login back, so it sends the fields that the person left alone empty.
    #[tokio::test]
    async fn desktop_secret_edit_of_a_login_sends_only_the_new_password() {
        let (rig, stand) = setup(true, false, confirmed()).await;
        let login = |username: &str, password: &str| {
            let value = SecretMaterial::SiteLogin {
                username: username.to_owned().into(),
                password: password.to_owned().into(),
                otpauth: None,
            };
            sc_b64(agent_secret::deposit_plaintext(&value).expose())
        };
        assert_eq!(operator(&rig, json!({
            "op":"admin.secret_put", "v":2, "kind":"site_login", "name":NAME,
            "origin":format!("https://{}", api_host()),
            "material_b64url":login("fixture-user", "first-fixture-password"),
        })).await["status"], "stored");
        let row = saved_row(&rig).await;
        let mut empty = request(&row, NEXT_ID);
        empty["material_b64url"] = json!(login("", ""));
        let refused = operator(&rig, empty.clone()).await;
        assert_eq!(refused["error"]["code"], "invalid_params");
        no_prompt(&stand);

        let mut edit = request(&row, ID);
        edit["material_b64url"] = json!(login("", "second-fixture-password"));
        let edited = operator(&rig, edit.clone()).await;
        assert_eq!(edited["status"], "edited");
        let confirmation = serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap();
        record_secret_edit_sample("desktop-login-value.json", json!({
            "method":"operator.op", "params":edit, "confirmation":confirmation, "result":edited,
            "every_field_empty":{"params":empty, "result":refused},
        }));
    }

    #[tokio::test]
    async fn desktop_secret_edit_rechecks_features_after_the_question() {
        let rig = unasked_rig(true, false).await;
        let (stand, mut prompts) = StandIn::hold(&rig.admin);
        let row = save(&rig, "authorization_bearer").await;
        let mut edit = request(&row, ID);
        edit["scope"] = json!({"rules":[{"host":api_host(),"path_prefix":"/one"},{"host":api_host(),"path_prefix":"/two"}]});
        multi(&rig, true);
        let call = operator(&rig, edit.clone());
        tokio::pin!(call);
        let answer = tokio::select! {
            answer = prompts.recv() => answer.unwrap(),
            reply = &mut call => panic!("edit ended before the question: {reply}"),
        };
        assert_eq!(one_summary(&stand), format!("Edit {NAME}: add {}/one and {}/two; remove 1 website rule.", api_host(), api_host()));
        // This takes the store's writer lock while the question is open.
        multi(&rig, false);
        let before = snapshot(&rig);
        answer.send(()).unwrap();
        let reply = call.await;
        assert_eq!(reply["error"]["code"], "secret_multi_host_disabled");
        let confirmation = serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap();
        record_secret_edit_sample("desktop-scope-gate-changed.json", json!({
            "method":"operator.op", "params":edit, "confirmation":confirmation, "result":reply,
        }));
        assert_eq!(snapshot(&rig), before);
    }

    #[tokio::test]
    async fn desktop_secret_edit_refuses_a_lost_row_after_the_question() {
        let rig = unasked_rig(true, true).await;
        let (stand, mut prompts) = StandIn::hold(&rig.admin);
        let row = save(&rig, "authorization_bearer").await;
        let mut edit = request(&row, ID);
        edit["material_b64url"] = json!(material(b"replacement-fixture-key"));
        let call = operator(&rig, edit.clone());
        tokio::pin!(call);
        let answer = tokio::select! {
            answer = prompts.recv() => answer.unwrap(),
            reply = &mut call => panic!("edit ended before the question: {reply}"),
        };
        remove(&rig);
        let before = snapshot(&rig);
        answer.send(()).unwrap();
        let reply = call.await;
        assert_eq!(reply["error"]["code"], "row_changed");
        assert_eq!(reply["error"]["class"], "permanent");
        assert!(reply["error"].get("row").is_none());
        let confirmation = serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap();
        record_secret_edit_sample("desktop-row-lost.json", json!({
            "method":"operator.op", "params":edit, "confirmation":confirmation, "result":reply,
        }));
        assert_eq!(snapshot(&rig), before);
    }

    #[tokio::test]
    async fn desktop_secret_edit_refuses_a_changed_mark_after_the_question() {
        let rig = unasked_rig(true, false).await;
        let (stand, mut prompts) = StandIn::hold(&rig.admin);
        let row = save(&rig, "authorization_bearer").await;
        let mut edit = request(&row, ID);
        edit["material_b64url"] = json!(material(b"replacement-fixture-key"));
        let call = operator(&rig, edit.clone());
        tokio::pin!(call);
        let answer = tokio::select! {
            answer = prompts.recv() => answer.unwrap(),
            reply = &mut call => panic!("edit ended before the question: {reply}"),
        };
        credentials_core::admin_ops::apply(
            &rig.store,
            AdminOpBody::SecretSetThisComputerOnly {
                v: 1, name: NAME.into(), this_computer_only: true, incarnation: None, items: None,
            },
            "test",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        ).unwrap();
        let before = snapshot(&rig);
        answer.send(()).unwrap();
        let reply = call.await;
        assert_eq!(reply["error"]["code"], "row_changed");
        assert_eq!(reply["error"]["row"]["this_computer_only"], true);
        assert_eq!(reply["error"]["row"]["revision"], 1);
        assert_eq!(reply["error"]["row"], saved_row(&rig).await);
        let confirmation = serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap();
        record_secret_edit_sample("desktop-mark-changed.json", json!({
            "method":"operator.op", "params":edit, "confirmation":confirmation, "result":reply,
        }));
        assert_eq!(snapshot(&rig), before);
    }

    #[tokio::test]
    async fn desktop_secret_edit_allows_value_change_and_removal_with_the_creation_switches_off() {
        let (rig, stand) = setup(true, false, confirmed()).await;
        let host = api_host();
        multi(&rig, true);
        basic(&rig, true);
        assert_eq!(operator(&rig, json!({
            "op":"admin.secret_put", "v":2, "kind":"agent_api_key", "name":NAME,
            "rules":[{"host":host,"path_prefix":"/one"},{"host":host,"path_prefix":"/two"}],
            "location":"authorization_basic:fixture", "material_b64url":material(b"initial-fixture-key"),
        })).await["status"], "stored");
        multi(&rig, false);
        basic(&rig, false);
        let mut edit = request(&saved_row(&rig).await, ID);
        edit["scope"] = json!({"host":host,"path_prefix":"/one"});
        edit["material_b64url"] = json!(material(b"replacement-fixture-key"));
        assert_eq!(operator(&rig, edit).await["status"], "edited");
        assert_eq!(one_summary(&stand), format!("Edit {NAME}: replace the value; remove 1 website rule."));
        let row = saved_row(&rig).await;
        assert_eq!(row["location"], "authorization_basic:fixture");
        assert_eq!(row["path_prefix"], "/one");
        let mut edit = request(&row, NEXT_ID);
        edit["scope"] = json!({"host":host,"path_prefix":"/other"});
        assert_eq!(operator(&rig, edit).await["error"]["code"], "secret_basic_auth_disabled");
        assert_eq!(stand.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn desktop_secret_edit_route_rebind_withdraws_the_question() {
        let rig = unasked_rig(true, false).await;
        let (_, mut prompts) = StandIn::hold(&rig.admin);
        let row = save(&rig, "authorization_bearer").await;
        let mut edit = request(&row, ID);
        edit["material_b64url"] = json!(material(b"replacement-fixture-key"));
        let call = operator(&rig, edit);
        tokio::pin!(call);
        let mut answer = tokio::select! {
            answer = prompts.recv() => answer.unwrap(),
            reply = &mut call => panic!("edit ended before the question: {reply}"),
        };
        let before = snapshot(&rig);
        rig.bind_direct_at(Some(DESKTOP_APP), CONFIRM_EPOCH + 1).await;
        answer.closed().await;
        assert!(answer.send(()).is_err());
        assert_eq!(snapshot(&rig), before);
    }

    #[tokio::test]
    async fn desktop_secret_edit_cannot_commit_after_its_route_is_lost() {
        let rig = unasked_rig(true, false).await;
        let (_, mut prompts) = StandIn::hold(&rig.admin);
        let row = save(&rig, "authorization_bearer").await;
        let header = edit_header();
        let epochs = Arc::new(std::sync::Mutex::new(
            [(header.channel, header.epoch)].into(),
        ));
        let edit = edit_args(&row, None, Some(material(b"replacement-fixture-key")));
        let call = rig.admin.edit_secret_from_desktop(edit, "desktop", header, &epochs, None);
        tokio::pin!(call);
        let answer = tokio::select! {
            answer = prompts.recv() => answer.unwrap(),
            reply = &mut call => panic!("edit ended before the question: {reply:?}"),
        };
        let before = snapshot(&rig);
        // The confirmation service can already have an answer when the route closes.
        epochs.lock().unwrap().remove(&header.channel);
        answer.send(()).unwrap();
        assert!(call.await.is_none());
        assert_eq!(snapshot(&rig), before);
    }

    #[tokio::test]
    async fn desktop_secret_edit_cancelled_before_review_does_not_save_a_receipt() {
        use crate::read_surface::confirmed_account_token::Requests;

        let (rig, stand) = setup(true, false, confirmed()).await;
        let row = save(&rig, "authorization_bearer").await;
        let header = edit_header();
        let epochs = Arc::new(std::sync::Mutex::new(
            [(header.channel, header.epoch)].into(),
        ));
        let requests = Requests::default();
        let pending = requests.register(header).unwrap();
        requests.cancel(header);
        // An unchanged scope can write a receipt during review, without asking.
        let edit = edit_args(&row, Some(json!({"host":api_host()})), None);
        let reply = rig.admin.edit_secret_from_desktop(edit, "desktop", header, &epochs, Some(pending)).await;
        let receipts: u32 = db(&rig).query_row(
            "SELECT count(*) FROM secret_edit_receipts", [], |r| r.get(0),
        ).unwrap();
        assert_eq!(receipts, 0);
        assert!(reply.is_none());
        no_prompt(&stand);
    }

    #[tokio::test]
    async fn desktop_edit_question_keeps_200_characters_and_shortens_201() {
        let (rig, stand) = setup(true, false, refused("operator_declined", json!({"reason":"person"}))).await;
        let row = save(&rig, "authorization_bearer").await;
        let host = api_host();
        let fixed = format!("Edit {NAME}: add {host}/; remove 1 website rule.");
        for extra in [0, 1] {
            let prefix = format!("/{}", "x".repeat(200 - fixed.len() + extra));
            let mut edit = request(&row, ID);
            edit["scope"] = json!({"host":host, "path_prefix":prefix});
            assert_eq!(operator(&rig, edit).await["error"]["code"], "approval_declined");
            let prompt = one_summary(&stand);
            let name = if extra == 0 { NAME } else { "operations-k…" };
            assert_eq!(prompt, format!("Edit {name}: add {host}{prefix}; remove 1 website rule."));
            assert_eq!(prompt.chars().count(), 200);
            stand.requests.lock().unwrap().clear();
        }
    }

    #[tokio::test]
    async fn desktop_secret_edit_is_inert_when_presence_fails() {
        let (rig, stand) = setup(true, false, confirmed()).await;
        let row = save(&rig, "authorization_bearer").await;
        let mut edit = request(&row, ID);
        edit["material_b64url"] = json!(material(b"replacement-fixture-key"));
        let before = snapshot(&rig);
        for (answer, code) in [
            (Ok(refused("operator_declined", json!({"reason":"person"}))), "approval_declined"),
            (Err("timeout"), "approval_unavailable"),
        ] {
            stand.set_reply(answer);
            assert_eq!(operator(&rig, edit.clone()).await["error"]["code"], code);
            one_summary(&stand);
            stand.requests.lock().unwrap().clear();
            assert_eq!(snapshot(&rig), before);
        }
    }
}

#[tokio::test]
async fn flow_entry_approval_checks_admission_and_grammar_before_resolving_a_provider() {
    use crate::secret_use::{serve_flow_approval, UseAnswer};
    use credentials_core::catalog::PROVIDER_CATALOG;
    use subc_protocol::Principal;

    let (rig, stand) = setup(true, true, confirmed()).await;
    let row = PROVIDER_CATALOG.token_key_provider("appstoreconnect").unwrap();
    let mut params = secret_golden("request_flow_approval.request.api_key");
    params["provider"] = json!(row.key);
    params["target"] = json!({"scheme":"https","host":row.hosts[0],"path":"/"});
    let store = &rig.store;
    let basal = Principal::Reserved { module_id: "basal".into() };
    let ask = |params: &Value| serve_flow_approval(store, Some(&basal), params, || NOW);
    assert!(matches!(serve_flow_approval(store, None, &Value::Null, || NOW), UseAnswer::Reply(reply)
        if reply == agent_secret::SecretError::NotFound.body()));
    for (key, value) in [("credential", json!(row.default_id)), ("credential", Value::Null), ("methods", Value::Null), ("provider", Value::Null)] {
        let mut bad = params.clone();
        bad[key] = value;
        assert!(matches!(ask(&bad), UseAnswer::InvalidParams), "{key}");
    }
    for target in [json!({"origin":format!("https://{}", row.hosts[0])}), json!({"scheme":"https","host":row.hosts[0],"path":"/apps/"}), json!({"scheme":"https","host":row.hosts[0],"path":"/","query":"x=1"})] {
        let mut bad = params.clone();
        bad["target"] = target;
        assert!(matches!(ask(&bad), UseAnswer::InvalidParams));
    }
    let mut bad = params.clone();
    bad.as_object_mut().unwrap().remove("provider");
    bad["connect_ref"] = json!("ref-alone");
    assert!(matches!(ask(&bad), UseAnswer::InvalidParams));

    let mut bad = params.clone();
    bad["provider"] = json!("missing-provider");
    bad["target"]["port"] = json!(8443);
    assert!(matches!(ask(&bad), UseAnswer::Reply(reply) if reply["error"] == json!({"code":"unknown_provider","class":"permanent"})));
    bad["provider"] = json!(row.key);
    assert!(matches!(ask(&bad), UseAnswer::Reply(reply) if reply["error"] == json!({"code":"host_not_allowed","class":"permanent"})));
    assert!(matches!(ask(&params), UseAnswer::Reply(reply) if reply["error"] == json!({"code":"needs_connect","class":"permanent","provider":row.key})));
    assert_eq!(db(&rig).query_row("SELECT COUNT(*) FROM flow_entry_requests", [], |r| r.get::<_, i64>(0)).unwrap(), 0);

    params["connect_ref"] = json!("install-card");
    let mut reserved = params.clone();
    reserved["flow"]["flow_id"] = json!(std::str::from_utf8(agent_secret::FLOW_CONNECT_STATEMENT_TAG).unwrap());
    assert!(matches!(ask(&reserved), UseAnswer::InvalidParams));
    let mut legacy = secret_golden("request_flow_approval.request.api_key");
    seed_api(&rig, "key", 1);
    legacy["flow"]["flow_id"] = reserved["flow"]["flow_id"].clone();
    assert!(matches!(ask(&legacy), UseAnswer::Reply(reply) if reply["status"] == "approval_required"));

    let UseAnswer::Reply(request) = ask(&params) else { panic!("expected a connect request") };
    assert_eq!(request["status"], "approval_required");
    let statement = sc_unb64(request["statement_b64url"].as_str().unwrap());
    let item = json!({"request_id":request["request_id"],"statement_sha256":sc_sha256_hex(&statement)});
    let reply = route(&rig, "secret.approve", use_params(&[item], COMPUTER_FP, NOW, "version")).await;
    assert_eq!(result(&reply)["results"][0]["outcome"], "granted");
    assert_eq!(one_summary(&stand), "Allow the automation daily-fetch to use the App Store Connect key you connect to it.");
}

#[tokio::test]
async fn flow_entry_release_provider_and_v1_grants_coexist_on_the_wire() {
    use crate::secret_use::{serve_flow_approval, UseAnswer};
    use credentials_core::catalog::PROVIDER_CATALOG;
    use credentials_core::record::{CredentialKind, VaultRecord};
    use subc_protocol::Principal;

    const BASAL: u16 = 214;
    let (rig, _) = setup(true, true, confirmed()).await;
    bind_reserved_route(&rig.surface, &rig.admin, &rig.routes, BASAL, 1, "basal", "").await;
    let row = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    rig.store.create(row.default_id, &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"provider-fixture".to_vec(), None)).unwrap();
    seed_api(&rig, "key", 1);
    let basal = Principal::Reserved { module_id: "basal".into() };
    let legacy = secret_golden("request_flow_approval.request.api_key");
    let mut entry = legacy.clone();
    entry["provider"] = json!(row.key);
    entry["target"] = json!({"scheme":"https","host":row.hosts[0],"path":"/apps"});
    for request in [&legacy, &entry] {
        let UseAnswer::Reply(asked) = serve_flow_approval(&rig.store, Some(&basal), request, || NOW) else { panic!("expected a flow request") };
        let statement = sc_unb64(asked["statement_b64url"].as_str().unwrap());
        let item = json!({"request_id":asked["request_id"],"statement_sha256":sc_sha256_hex(&statement)});
        let approved = route(&rig, "secret.approve", use_params(&[item], COMPUTER_FP, NOW, "version")).await;
        assert_eq!(result(&approved)["results"][0]["outcome"], "granted");
    }

    let mut named = secret_golden("use.request.flow.api_key");
    let mut provider = named.clone();
    provider.as_object_mut().unwrap().remove("name");
    provider["provider"] = json!(row.key);
    provider["target"] = json!({"scheme":"https","host":row.hosts[0],"path":"/apps/1"});

    let barrier = rig.store.grant_revoke_barrier();
    barrier.arm();
    let binding = barrier.bind("box_flows").unwrap();
    tokio::time::pause();
    for (request, table) in [(&named, "secret_flow_grants"), (&provider, "flow_entry_grants")] {
        let audit = rig.store.audit_tip().unwrap();
        let conn = db(&rig);
        let usage = || conn.query_row(&format!("SELECT count(*) FROM {table} WHERE first_released OR last_use_ms IS NOT NULL"), [], |r| r.get::<_, i64>(0)).unwrap();
        let pending = rig.route(BASAL, "secret.use", request.clone()).await;
        assert_eq!(pending.header.ty, FrameType::Response);
        assert_eq!(result(&pending), json!({"error":{"code":"grant_revocations_pending","class":"transient"}}));
        assert_eq!(usage(), 0);
        assert_eq!(rig.store.audit_tip().unwrap(), audit);
    }
    barrier.drained(&binding);

    let plain = rig.route(BASAL, "secret.use", named.clone()).await;
    assert_eq!(plain.header.ty, FrameType::Response);
    assert_eq!(result(&plain)["key_b64url"], sc_b64(b"fixture"));
    let released = rig.route(BASAL, "secret.use", provider.clone()).await;
    assert_eq!(result(&released), json!({"status":"released","kind":"agent_api_key","key_b64url":sc_b64(b"provider-fixture"),"location":"authorization_bearer"}));
    for (request, table, expected) in [(&named, "secret_flow_grants", &plain), (&provider, "flow_entry_grants", &released)] {
        assert_eq!(db(&rig).execute(&format!("UPDATE {table} SET provenance='operator'"), []).unwrap(), 1);
        barrier.bind("box_flows_next").unwrap();
        let started = tokio::time::Instant::now();
        assert_eq!(rig.route(BASAL, "secret.use", request.clone()).await.body, expected.body);
        assert_eq!(tokio::time::Instant::now(), started);
    }
    named["target"]["query"] = json!("");
    let empty_query = rig.route(BASAL, "secret.use", named.clone()).await;
    assert_eq!(empty_query.header.ty, FrameType::Error);
    assert_eq!(serde_json::from_slice::<Value>(&empty_query.body).unwrap()["code"], "invalid_params");
    named["target"]["query"] = json!("opaque=%2F");
    assert_eq!(rig.route(BASAL, "secret.use", named).await.body, plain.body);

    for (field, value) in [("name", Some(json!("key"))), ("provider", None)] {
        let mut bad = provider.clone();
        if let Some(value) = value { bad[field] = value; } else { bad.as_object_mut().unwrap().remove(field); }
        let frame = rig.route(BASAL, "secret.use", bad).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(result(&frame), json!({"error":{"code":"invalid_request","class":"permanent"}}));
    }
    for query in [Value::Null, json!("#fragment"), json!("has space"), json!("é")] {
        let mut bad = provider.clone();
        bad["target"]["query"] = query;
        let frame = rig.route(BASAL, "secret.use", bad).await;
        assert_eq!(frame.header.ty, FrameType::Error);
        assert_eq!(serde_json::from_slice::<Value>(&frame.body).unwrap()["code"], "invalid_params");
    }
    for (field, value) in [("connect_ref", Some(json!("card"))), ("method", None),
        ("target", Some(json!({"origin":format!("https://{}", row.hosts[0])}))),
        ("target", Some(json!({"origin":format!("https://{}", row.hosts[0]),"query":""})))] {
        let mut bad = provider.clone();
        if let Some(value) = value { bad[field] = value; } else { bad.as_object_mut().unwrap().remove(field); }
        let frame = rig.route(BASAL, "secret.use", bad).await;
        assert_eq!(frame.header.ty, FrameType::Error);
        assert_eq!(serde_json::from_slice::<Value>(&frame.body).unwrap()["code"], "invalid_params");
    }
}

fn sample(name: &str, method: &str, params: Value, frame: &Frame, summary: Option<&str>) {
    let mut value = case(name, method, &frame.body);
    value["request"]["params"] = params;
    value["reply_frame_type"] = json!(match frame.header.ty {
        FrameType::Response => "response",
        FrameType::Error => "error",
        kind => panic!("unexpected confirmation reply {kind:?}"),
    });
    value["summary"] = json!(summary);
    let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/vectors/desktop-confirm-v1");
    let path = dir.join(format!("{name}.json"));
    let bytes = serde_json::to_vec_pretty(&value).unwrap();
    let emit = std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some();
    if emit {
        let _guard = EMIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        pin_desktop_sums(&dir, true);
    }
    assert_eq!(
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
        bytes,
        "{name}"
    );
    if !emit {
        pin_desktop_sums(&dir, false);
    }
}

#[tokio::test]
async fn desktop_confirm_secret_grant_pins_route_and_keeps_auditable_provenance() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, NAME, 1);
    let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
    let submitted = use_params(std::slice::from_ref(&item), COMPUTER_FP, NOW, "hour");
    let first = route(&rig, "secret.approve", submitted.clone()).await;
    assert_eq!(
        result(&first),
        json!({"results":[{"request_id":item["request_id"],"outcome":"granted"}]})
    );
    let prompt = one_summary(&stand);
    assert_eq!(
        prompt,
        "Allow agent_4444444444444444 to use the secret operations-key for an hour."
    );
    assert_eq!(
        serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap(),
        json!({
            "op":"operator.confirm", "summary":prompt, "route_channel":DESKTOP_CHANNEL, "route_epoch":CONFIRM_EPOCH,
        })
    );
    let digest = sc_sha256_hex(&sc_unb64(submitted["envelope_b64url"].as_str().unwrap()));
    let provenance: (String, String) = db(&rig)
        .query_row(
            "SELECT g.envelope_sha256, a.actor FROM secret_grants g JOIN audit_log a \
         ON a.payload_hash=g.envelope_sha256 WHERE a.op='secret_grant_create'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        provenance,
        (digest, format!("desktop_confirmed:{SELF_MEMBER}"))
    );
    let after_grant = snapshot(&rig);
    let replay = route(&rig, "secret.approve", submitted.clone()).await;
    assert_eq!(replay.body, first.body);
    assert_eq!(snapshot(&rig), after_grant);
    assert_eq!(one_summary(&stand), prompt);
    sample(
        "allow.confirmed",
        "secret.approve",
        submitted,
        &first,
        Some(&prompt),
    );
}

#[tokio::test]
async fn desktop_confirm_flow_grant_records_card_ref() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, NAME, 1);
    let item = flow_item(&rig, NAME, "daily-import", 4);
    let mut submitted = use_params(std::slice::from_ref(&item), COMPUTER_FP, NOW, "version");
    submitted["card_ref"] = json!("flow-card");
    let reply = route(&rig, "secret.approve", submitted.clone()).await;
    assert_eq!(
        result(&reply),
        json!({"results":[{"request_id":item["request_id"],"outcome":"granted"}]})
    );
    let card_ref: String = db(&rig)
        .query_row(
            "SELECT card_ref FROM secret_flow_grants WHERE flow_id='daily-import'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(submitted["card_ref"], card_ref);
    sample(
        "flow-allow.confirmed",
        "secret.approve",
        submitted,
        &reply,
        Some(&one_summary(&stand)),
    );
}

async fn assert_daemon_refusal(daemon: Value, expected: Value, vector: Option<&str>) {
    let (rig, stand) = setup(true, true, daemon).await;
    seed_api(&rig, NAME, 1);
    let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
    let submitted = use_params(&[item], COMPUTER_FP, NOW, "hour");
    let before = snapshot(&rig);
    let reply = route(&rig, "secret.approve", submitted.clone()).await;
    assert_eq!(result(&reply)["error"], expected);
    assert_eq!(snapshot(&rig), before);
    let summary = one_summary(&stand);
    if let Some(vector) = vector {
        sample(vector, "secret.approve", submitted, &reply, Some(&summary));
    }
}

#[tokio::test]
async fn desktop_confirm_declined_person_writes_nothing() {
    assert_daemon_refusal(
        refused("operator_declined", json!({"reason":"person"})),
        json!({"code":"approval_declined","class":"permanent","reason":"person",
            "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}),
        Some("allow.declined"),
    )
    .await;
}

/// Alfonso up to 0.7.0 can't read a reply with a `reason` that it doesn't know.
#[tokio::test]
async fn desktop_confirm_wrong_password_is_a_decline_with_the_truth_beside_it() {
    assert_daemon_refusal(
        refused("operator_declined", json!({"reason":"not_authenticated"})),
        json!({"code":"approval_declined","class":"permanent","reason":"person",
            "check":"not_authenticated",
            "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}),
        None,
    )
    .await;
}

#[tokio::test]
async fn desktop_confirm_declined_backoff_preserves_retry_delay_without_writing() {
    assert_daemon_refusal(
        refused("operator_declined", json!({"reason":"backoff", "retry_after_ms":431})),
        json!({"code":"approval_declined","class":"permanent","reason":"backoff","retry_after_ms":431}),
        None,
    ).await;
}

#[tokio::test]
async fn desktop_confirm_no_presence_writes_nothing() {
    assert_daemon_refusal(
        refused(
            "operator_presence_unavailable",
            json!({"reason":"no_presence"}),
        ),
        json!({"code":"approval_unavailable","class":"transient","reason":"no_presence",
            "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}),
        Some("allow.unavailable"),
    )
    .await;
}

macro_rules! refusal_case {
    ($name:ident, $op:literal, $reason:literal, $code:literal, $class:literal) => {
        #[tokio::test]
        async fn $name() {
            let mut expected = json!({"code":$code,"class":$class,"reason":$reason});
            if $code == "approval_unavailable" {
                expected["detail"] = json!({"causes":[
                    {"code":"approval_unavailable","group":"wait","started":"no"}
                ]});
            }
            assert_daemon_refusal(
                refused($op, json!({"reason":$reason})),
                expected,
                None,
            ).await;
        }
    };
}

refusal_case!(
    desktop_confirm_route_closed,
    "operator_declined",
    "route_closed",
    "approval_declined",
    "permanent"
);
refusal_case!(
    desktop_confirm_module_closed,
    "operator_declined",
    "module_closed",
    "approval_declined",
    "permanent"
);
refusal_case!(
    desktop_confirm_caller_cancelled,
    "operator_declined",
    "caller_cancelled",
    "approval_declined",
    "permanent"
);
refusal_case!(
    desktop_confirm_timeout,
    "operator_presence_unavailable",
    "timeout",
    "approval_unavailable",
    "transient"
);
refusal_case!(
    desktop_confirm_module_limit,
    "operator_presence_unavailable",
    "module_limit",
    "approval_unavailable",
    "transient"
);
refusal_case!(
    desktop_confirm_queue_full,
    "operator_presence_unavailable",
    "queue_full",
    "approval_unavailable",
    "transient"
);
refusal_case!(
    desktop_confirm_queue_wait,
    "operator_presence_unavailable",
    "queue_wait",
    "approval_unavailable",
    "transient"
);
refusal_case!(
    desktop_confirm_provider_stuck,
    "operator_presence_unavailable",
    "provider_stuck",
    "approval_unavailable",
    "transient"
);
refusal_case!(
    desktop_confirm_unsupported_platform,
    "operator_presence_unavailable",
    "unsupported_platform",
    "approval_unavailable",
    "transient"
);
refusal_case!(
    desktop_confirm_provider_error,
    "operator_presence_unavailable",
    "provider_error",
    "approval_unavailable",
    "transient"
);

#[tokio::test]
async fn desktop_confirm_summary_invalid_is_store_error() {
    let error = credentials_core::agent_secret::SecretError::StoreError.body();
    assert_daemon_refusal(
        refused("operator_summary_invalid", Value::Null),
        error["error"].clone(),
        None,
    )
    .await;
}

#[tokio::test]
async fn desktop_confirm_not_permitted_is_store_error() {
    let error = credentials_core::agent_secret::SecretError::StoreError.body();
    assert_daemon_refusal(
        refused("operator_request_not_permitted", Value::Null),
        error["error"].clone(),
        None,
    )
    .await;
}

#[tokio::test]
async fn desktop_confirm_unknown_outcome_is_not_confirmation() {
    assert_daemon_refusal(
        json!({"op":"operator.confirm","outcome":"not-confirmed"}),
        json!({"code":"approval_unavailable","class":"transient","reason":"provider_error",
            "detail":{"causes":[{"code":"approval_unavailable","group":"wait","started":"no"}]}}),
        None,
    )
    .await;
}

#[tokio::test]
async fn desktop_confirm_not_home_names_the_remedy_without_prompting() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    rig.set_home(Some(HOME_MEMBER));
    let submitted = params(json!({}));
    let before = snapshot(&rig);
    let reply = route(&rig, "secret.approve", submitted.clone()).await;
    assert_eq!(
        result(&reply),
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME_MEMBER}})
    );
    no_prompt(&stand);
    assert_eq!(snapshot(&rig), before);
    sample("allow.not-home", "secret.approve", submitted, &reply, None);
}

#[tokio::test]
async fn desktop_confirm_without_a_self_member_refuses_without_prompting() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    db(&rig)
        .execute(
            "DELETE FROM settings WHERE name='federation.self_member'",
            [],
        )
        .unwrap();
    let before = snapshot(&rig);
    let reply = route(&rig, "secret.approve", params(json!({}))).await;
    assert_eq!(result(&reply)["error"]["code"], "secret_setup_incomplete");
    no_prompt(&stand);
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn desktop_confirm_wrong_fingerprint_is_refused_before_prompting() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    rig.store_old_unsigned_approval_setting();
    seed_api(&rig, NAME, 1);
    let now = sc_now_ms();
    let item = secret_item(&rig, NAME, Some(AGENT), 1, now);
    let before = snapshot(&rig);
    let submitted = use_params(&[item], DEV_FP, now, "hour");
    let reply = route(&rig, "secret.approve", submitted).await;
    assert_eq!(result(&reply)["error"]["code"], "approval_invalid");
    no_prompt(&stand);
    assert_eq!(snapshot(&rig), before);
}

/// Submit an answer at `NOW` to a person who says yes after `yes_after_ms`. Returns the reply
/// and, if the question was withdrawn before the yes, how long it was open.
async fn asked_until(
    rig: &Rig,
    prompts: &mut tokio::sync::mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<()>>,
    method: &str,
    submitted: Value,
    yes_after_ms: i64,
) -> (Frame, Option<u128>) {
    let person = async {
        let mut prompt = prompts.recv().await.expect("the person is asked");
        let asked = tokio::time::Instant::now();
        let yes_after = std::time::Duration::from_millis(yes_after_ms as u64);
        tokio::select! {
            biased;
            () = prompt.closed() => Some(asked.elapsed().as_millis()),
            () = tokio::time::sleep(yes_after) => {
                crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(NOW + yes_after_ms));
                prompt.send(()).expect("the question is still open");
                None
            }
        }
    };
    // A request that ends without a question would leave the person waiting for ever. The clock
    // is paused, so this limit costs no time; it is longer than any answer takes here.
    let limit = std::time::Duration::from_secs(3_600);
    let both = async { tokio::join!(route_frame(rig, method, submitted), person) };
    tokio::time::timeout(limit, both)
        .await
        .expect("the request ended without asking the person")
}

/// A yes counts up to the last millisecond of the answer's two minutes, or up to the end of
/// the request if that comes first. Then the question goes away, and the app hears what a
/// late yes would have told it.
#[tokio::test(start_paused = true)]
async fn desktop_confirm_withdraws_the_question_when_a_yes_would_be_late() {
    const LIFETIME: i64 = agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS;
    for (filed, late_from) in [(NOW, 120_001), (NOW + 5_000 - LIFETIME, 5_000)] {
        for yes_after in [late_from - 1, 600_000] {
            let in_time = yes_after < late_from;
            let rig = unasked_rig(true, true).await;
            let (stand, mut prompts) = StandIn::hold(&rig.admin);
            seed_api(&rig, NAME, 1);
            let item = secret_item(&rig, NAME, Some(AGENT), 1, filed);
            let submitted = use_params(std::slice::from_ref(&item), COMPUTER_FP, NOW, "hour");
            let before = snapshot(&rig);
            let (reply, withdrawn) =
                asked_until(&rig, &mut prompts, "secret.approve", submitted.clone(), yes_after).await;
            if in_time {
                assert_eq!(withdrawn, None, "{late_from}");
                assert_eq!(result(&reply)["results"][0]["outcome"], "granted", "{late_from}");
                continue;
            }
            assert_eq!(withdrawn, Some(late_from as u128));
            assert_eq!(
                result(&reply),
                json!({"results":[{"request_id":item["request_id"],"outcome":"refused","code":"approval_invalid"}]})
            );
            assert_eq!(snapshot(&rig), before);
            // The same bytes again get the same refusal, and nobody is asked again.
            let again = route_frame_at(&rig, "secret.approve", submitted, NOW + late_from).await;
            assert_eq!(again.body, reply.body);
            assert_eq!(snapshot(&rig), before);
            one_summary(&stand);
        }
    }
}

/// The vault looks up the Fonso's name before it asks. If the time ends during that, the
/// person is never asked, and the app hears what a late yes would have told it.
#[tokio::test(start_paused = true)]
async fn desktop_confirm_asks_nobody_when_the_time_ended_during_the_name_lookup() {
    for (now, asks) in [(NOW + 120_000, true), (NOW + 120_001, false)] {
        let (rig, stand) = setup(true, true, confirmed()).await;
        seed_api(&rig, NAME, 1);
        let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
        let lookup = move |_: federation::RouteCall| {
            crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(now));
            let reply: std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send>> =
                Box::pin(async { Ok(json!({"agents":[]})) });
            reply
        };
        assert!(rig.surface.fonsos.set(Arc::new(lookup)).is_ok());
        let before = snapshot(&rig);
        let submitted = use_params(std::slice::from_ref(&item), COMPUTER_FP, NOW, "hour");
        let reply = route(&rig, "secret.approve", submitted).await;
        let answer = result(&reply)["results"][0].clone();
        if asks {
            assert_eq!(answer["outcome"], "granted");
            one_summary(&stand);
        } else {
            assert_eq!(answer["code"], "approval_invalid");
            no_prompt(&stand);
            assert_eq!(snapshot(&rig), before);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn desktop_confirm_withdraws_late_access_delete_and_batch_questions() {
    let rig = unasked_rig(true, true).await;
    let (stand, mut prompts) = StandIn::hold(&rig.admin);
    seed_phone(&rig);
    seed_api(&rig, NAME, 1);
    let access = access_params(&rig, &added_access(), "late-access-key-0001", 1);
    let (delete, expiry) = delete_item(&rig, NAME, 2);
    let request = delete["request_id"].clone();
    let flow = batch_flow(flow_item(&rig, NAME, "late flow", 3));
    let before = snapshot(&rig);
    for (method, submitted, refusal) in [
        (
            secret_phone::OP_ACCESS_APPROVE,
            access.clone(),
            json!({"error":{"code":"approval_invalid","class":"permanent"}}),
        ),
        (
            secret_phone::DELETE_OP,
            delete_params(&[delete], expiry),
            json!({"results":[{"request_id":request,"outcome":"refused","code":"approval_invalid"}]}),
        ),
        (
            crate::desktop_confirm::BATCH_OP,
            json!({"items":[batch_item("access", access), flow]}),
            json!({"error":{"code":"approval_stale","class":"permanent"}}),
        ),
    ] {
        let (reply, withdrawn) =
            asked_until(&rig, &mut prompts, method, submitted, 600_000).await;
        assert_eq!(withdrawn, Some(120_001), "{method}");
        assert_eq!(result(&reply), refusal, "{method}");
        assert_eq!(snapshot(&rig), before, "{method}");
    }
    assert_eq!(stand.requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn desktop_confirm_request_consumed_during_prompt_is_refused_without_writing() {
    let path: Arc<std::sync::OnceLock<std::path::PathBuf>> = Arc::default();
    let after_consume: Arc<std::sync::OnceLock<Snapshot>> = Arc::default();
    let consume = {
        let (path, after_consume) = (Arc::clone(&path), Arc::clone(&after_consume));
        move || {
            let conn = rusqlite::Connection::open(path.get().unwrap()).unwrap();
            assert_eq!(
                conn.execute("UPDATE secret_pending_requests SET consumed=1", [])
                    .unwrap(),
                1
            );
            after_consume.set(snapshot_conn(&conn)).unwrap();
        }
    };
    let (rig, stand) = setup_with_hook(true, true, confirmed(), Some(Box::new(consume))).await;
    path.set(rig.db_path.clone()).unwrap();
    seed_api(&rig, NAME, 1);
    let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
    let submitted = use_params(std::slice::from_ref(&item), COMPUTER_FP, NOW, "hour");
    let reply = route(&rig, "secret.approve", submitted).await;
    assert_eq!(
        result(&reply),
        json!({"results":[{"request_id":item["request_id"],"outcome":"refused","code":"approval_invalid"}]})
    );
    assert_eq!(&snapshot(&rig), after_consume.get().unwrap());
    one_summary(&stand);
}

#[tokio::test]
async fn desktop_confirm_switch_off_and_unstamped_refusals_do_not_prompt() {
    for (name, stamped, enabled) in [
        ("allow.switch-off", true, false),
        ("allow.unstamped", false, true),
    ] {
        let (rig, stand) = setup(stamped, enabled, confirmed()).await;
        seed_api(&rig, NAME, 1);
        let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
        let submitted = use_params(&[item], COMPUTER_FP, NOW, "hour");
        let before = snapshot(&rig);
        let reply = if stamped {
            route(&rig, "secret.approve", submitted.clone()).await
        } else {
            rig.route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, "secret.approve", submitted.clone())
                .await
        };
        if stamped {
            assert_eq!(result(&reply)["error"]["code"], "not_found");
        } else {
            assert_operator_carrier_required(reply.header.ty, &reply.body, "secret.approve");
            for method in [secret_phone::OP_ACCESS_APPROVE, secret_phone::DELETE_OP] {
                let other = rig
                    .route_at(DESKTOP_CHANNEL, CONFIRM_EPOCH, method, submitted.clone())
                    .await;
                assert_eq!(other.header.ty, reply.header.ty, "{method}");
                assert_eq!(other.body, reply.body, "{method}");
            }
        }
        no_prompt(&stand);
        assert_eq!(snapshot(&rig), before);
        sample(name, "secret.approve", submitted, &reply, None);
    }
}

/// Every approval method of the trusted desktop, with an unsigned envelope that names this
/// computer.
fn unsigned_approvals(rig: &Rig, item: &Value) -> Vec<(&'static str, Value)> {
    vec![
        (
            "secret.approve",
            use_params(std::slice::from_ref(item), COMPUTER_FP, NOW, "hour"),
        ),
        (
            secret_phone::OP_ACCESS_APPROVE,
            access_params(rig, &added_access(), "old-setting-key-01", 2),
        ),
        (
            secret_phone::DELETE_OP,
            delete_params(std::slice::from_ref(item), NOW + 600_000),
        ),
    ]
}

fn naming_fingerprint(submitted: &Value, fingerprint: &str) -> Value {
    let bytes = sc_unb64(submitted["envelope_b64url"].as_str().unwrap());
    let mut envelope: Value = serde_json::from_slice(&bytes).unwrap();
    envelope["device_fingerprint"] = json!(fingerprint);
    params(envelope)
}

/// Older vaults could store `secret.dev_desktop_approvals = true` and then took an approval
/// from the trusted desktop with no signature and no question. The stored value must do
/// nothing: without the confirmation switch every method answers its plain refusal, and with
/// it nothing is granted until the person has answered.
#[tokio::test]
async fn a_stored_unsigned_approval_setting_never_grants_silently() {
    let (rig, stand) = setup(true, false, confirmed()).await;
    rig.store_old_unsigned_approval_setting();
    // An access request is filed only where somebody could approve it.
    seed_phone(&rig);
    seed_api(&rig, NAME, 1);
    let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
    for (method, submitted) in unsigned_approvals(&rig, &item) {
        let before = snapshot(&rig);
        for request in [
            naming_fingerprint(&submitted, DEV_FP),
            submitted,
            json!({"envelope_b64url":"not-base64!"}),
        ] {
            let reply = route(&rig, method, request).await;
            assert_eq!(
                std::str::from_utf8(&reply.body).unwrap(),
                r#"{"result":{"error":{"class":"permanent","code":"not_found"}}}"#,
                "{method}"
            );
        }
        assert_eq!(snapshot(&rig), before, "{method}");
    }
    no_prompt(&stand);

    let declined = refused("operator_declined", json!({"reason":"person"}));
    let (rig, stand) = setup(true, true, declined).await;
    rig.store_old_unsigned_approval_setting();
    seed_api(&rig, NAME, 1);
    let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
    let before = snapshot(&rig);
    let approve = |fingerprint| use_params(std::slice::from_ref(&item), fingerprint, NOW, "hour");
    let reply = route(&rig, "secret.approve", approve(DEV_FP)).await;
    assert_eq!(result(&reply)["error"]["code"], "approval_invalid");
    no_prompt(&stand);
    let reply = route(&rig, "secret.approve", approve(COMPUTER_FP)).await;
    assert_eq!(result(&reply)["error"]["code"], "approval_declined");
    one_summary(&stand);
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn desktop_confirm_secret_home_fingerprint_matches_approval_admission() {
    for (mode, confirm_enabled, expected_fp) in
        [("confirm", true, Some(COMPUTER_FP)), ("off", false, None)]
    {
        let (rig, stand) = setup(true, confirm_enabled, confirmed()).await;
        rig.store_old_unsigned_approval_setting();
        let home = route(&rig, secret_phone::HOME_OP, json!({})).await;
        let approval = &result(&home)["desktop_approval"];
        assert_eq!(approval, &json!({"mode":mode,"device_fingerprint":expected_fp}));
        let reported_fp = approval["device_fingerprint"].as_str();

        seed_api(&rig, NAME, 1);
        let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
        let before = snapshot(&rig);
        for fingerprint in [COMPUTER_FP, DEV_FP] {
            if Some(fingerprint) != reported_fp {
                let submitted = use_params(std::slice::from_ref(&item), fingerprint, NOW, "hour");
                let reply = route(&rig, "secret.approve", submitted).await;
                let expected_code = if reported_fp.is_some() { "approval_invalid" } else { "not_found" };
                assert_eq!(result(&reply)["error"]["code"], expected_code, "{mode}");
                assert_eq!(snapshot(&rig), before, "{mode}");
                no_prompt(&stand);
            }
        }
        if let Some(fingerprint) = reported_fp {
            let submitted = use_params(std::slice::from_ref(&item), fingerprint, NOW, "hour");
            let reply = route(&rig, "secret.approve", submitted).await;
            assert_eq!(
                result(&reply),
                json!({"results":[{"request_id":item["request_id"],"outcome":"granted"}]}),
                "{mode}",
            );
        }
        assert_eq!(stand.requests.lock().unwrap().len(), usize::from(confirm_enabled), "{mode}");
    }
}

#[tokio::test]
async fn desktop_confirm_secret_home_reports_local_mode_even_when_home_is_remote() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    rig.set_home(Some(HOME_MEMBER));
    let home = route(&rig, secret_phone::HOME_OP, json!({})).await;
    let home = result(&home);
    assert_eq!(home, json!({"home":false,"home_member_id":HOME_MEMBER,
        "desktop_approval":{"mode":"confirm","device_fingerprint":COMPUTER_FP}}));

    let fingerprint = home["desktop_approval"]["device_fingerprint"].as_str().unwrap();
    let submitted = use_params(&[], fingerprint, NOW, "hour");
    let reply = route(&rig, "secret.approve", submitted).await;
    assert_eq!(result(&reply), json!({"error":{"code":"secret_home_elsewhere",
        "class":"permanent","remedy_member":HOME_MEMBER}}));
    no_prompt(&stand);
}

#[tokio::test]
async fn desktop_confirm_delete_pins_count_and_authority() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, NAME, 1);
    let item = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
    let grant = route(
        &rig,
        "secret.approve",
        use_params(&[item], COMPUTER_FP, NOW, "hour"),
    )
    .await;
    assert_eq!(result(&grant)["results"][0]["outcome"], "granted");
    stand.requests.lock().unwrap().clear();
    seed_phone(&rig);
    let (item, expiry) = delete_item(&rig, NAME, 2);
    let submitted = delete_params(&[item], expiry);
    let reply = route(&rig, "secret.delete", submitted.clone()).await;
    assert_eq!(result(&reply)["results"][0]["outcome"], "granted");
    let summary = one_summary(&stand);
    assert_eq!(
        summary,
        "Delete the secret operations-key and its 1 grants."
    );
    assert!(!db(&rig)
        .query_row("SELECT EXISTS(SELECT 1 FROM agent_secrets)", [], |row| row
            .get::<_, bool>(
            0
        ))
        .unwrap());
    let digest = sc_sha256_hex(&sc_unb64(submitted["envelope_b64url"].as_str().unwrap()));
    let audit: (String, String) = db(&rig)
        .query_row(
            "SELECT actor, payload_hash FROM audit_log WHERE op='secret_delete'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(audit, (format!("desktop_confirmed:{SELF_MEMBER}"), digest));
    sample(
        "delete.confirmed",
        "secret.delete",
        submitted,
        &reply,
        Some(&summary),
    );
}

fn added_access() -> AdminOpBody {
    serde_json::from_value(json!({"op":"admin.grant_create_v2","v":2,"principal_kind":"reserved",
        "principal_id":"sample-module","selector_kind":"exact","selector":"apikey:openai","operation":"read"})).unwrap()
}

fn access_params(rig: &Rig, op: &AdminOpBody, key: &str, id: u8) -> Value {
    EncryptedStore::fix_access_request_id_for_test(key, &format!("b{id:063x}"));
    let AccessRequestOutcome::File(filing) = rig.store.request_access(key, op, || NOW).unwrap()
    else {
        panic!("access request not filed");
    };
    params(
        json!({"decision":"allow","device_fingerprint":COMPUTER_FP,"issued_at_ms":NOW,
        "request_id":filing.request_id,"statement_sha256":sc_sha256_hex(&sc_unb64(&filing.statement_b64url)),
        "v":"ck-vault-access-envelope/v1"}),
    )
}

fn batch_item(kind: &str, mut envelope: Value) -> Value {
    envelope["kind"] = json!(kind);
    envelope
}

fn batch_flow(item: Value) -> Value {
    batch_item("flow", use_params(&[item], COMPUTER_FP, NOW, "version"))
}

async fn batch(rig: &Rig, items: &[Value]) -> Frame {
    route_frame(rig, crate::desktop_confirm::BATCH_OP, json!({"items":items})).await
}

fn batch_code(frame: &Frame, code: &str) {
    if code == "invalid_params" {
        assert_eq!(frame.header.ty, FrameType::Error);
        assert_eq!(serde_json::from_slice::<Value>(&frame.body).unwrap()["code"], code);
    } else {
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(result(frame)["error"]["code"], code);
    }
}

fn batch_sample(name: &str, items: &[Value], reply: &Frame, summary: Option<&str>) {
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
        .join(format!("tests/fixtures/connect-flow-v1/batch-{name}.json"));
    let mut sample = json!({
        "method":crate::desktop_confirm::BATCH_OP,"params":{"items":items},
        "frame":if reply.header.ty == FrameType::Response {"Response"} else {"Error"},
        "body":serde_json::from_slice::<Value>(&reply.body).unwrap(),"summary":summary,
    });
    sample.sort_all_objects();
    let mut bytes = serde_json::to_vec_pretty(&sample).unwrap();
    bytes.push(b'\n');
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    } else {
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn desktop_approval_batch_count_accepts_32_and_refuses_33_and_empty() {
    let item = json!({"kind":"access", "envelope_b64url":"YQ"});
    let parse = crate::secret_phone::parse_desktop_approval_batch;
    for count in [1, 32] {
        assert_eq!(parse(&json!({"items":vec![item.clone();count]})).unwrap().len(), count);
    }
    for count in [0, 33] {
        assert_eq!(parse(&json!({"items":vec![item.clone();count]})).err(), Some(agent_secret::SecretError::InvalidParams));
    }
}

#[tokio::test]
async fn desktop_approval_batch_confirms_three_and_never_replays() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, "first-key", 1);
    seed_api(&rig, "second-key", 2);
    let mut first = batch_flow(flow_item(&rig, "first-key", "flow watcher", 1));
    first["card_ref"] = json!("card-fixture");
    let items = [
        first,
        batch_flow(flow_item(&rig, "second-key", "flow watcher", 2)),
        batch_item("access", access_params(&rig, &added_access(), "batch-three-mixed-001", 3)),
    ];
    let reply = batch(&rig, &items).await;
    assert_eq!(result(&reply), json!({"status":"approved","applied":3}));
    let summary = one_summary(&stand);
    assert_eq!(summary, "Approve 3 vault permissions");
    assert_eq!(serde_json::to_value(&stand.requests.lock().unwrap()[0]).unwrap().get("kind"), None);
    batch_sample("approved", &items, &reply, Some(&summary));
    let conn = db(&rig);
    let rows = conn.prepare("SELECT op,actor FROM audit_log WHERE op IN ('secret_grant_create','access_approval') ORDER BY rowid").unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap()
        .collect::<rusqlite::Result<Vec<_>>>().unwrap();
    assert_eq!(rows.iter().map(|(op, _)| op.as_str()).collect::<Vec<_>>(), ["secret_grant_create","secret_grant_create","access_approval"]);
    assert!(rows.iter().all(|(_, actor)| actor == &format!("desktop_confirmed:{SELF_MEMBER}")));
    let before = snapshot(&rig);
    let replay = batch(&rig, &items).await;
    batch_code(&replay, "already_decided");
    batch_sample("already-decided", &items, &replay, None);
    let access_replay = batch(&rig, &items[2..]).await;
    batch_code(&access_replay, "already_decided");
    one_summary(&stand);
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn desktop_approval_batch_compares_grammar_before_ordered_single_checks() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, NAME, 1);
    let access = access_params(&rig, &added_access(), "batch-grammar-order-01", 1);
    assert_eq!(result(&route(&rig, "access.approve", access.clone()).await)["state"], "approved");
    stand.requests.lock().unwrap().clear();
    let decided = batch_item("access", access.clone());
    let flow = flow_item(&rig, NAME, "same flow", 2);
    let valid = batch_flow(flow.clone());
    let agent = secret_item(&rig, NAME, Some(AGENT), 3, NOW);
    let mut bogus = flow.clone();
    bogus["statement_sha256"] = json!("f".repeat(64));
    let invalid_statement = batch_flow(bogus);
    let mut unknown_key = valid.clone();
    unknown_key["unknown"] = json!(true);
    let mut deny_access: Value = serde_json::from_slice(&sc_unb64(access["envelope_b64url"].as_str().unwrap())).unwrap();
    deny_access["decision"] = json!("deny");
    let mut deny_flow: Value = serde_json::from_slice(&sc_unb64(valid["envelope_b64url"].as_str().unwrap())).unwrap();
    deny_flow["decision"] = json!("deny");
    let malformed = [
        unknown_key,
        batch_flow(agent.clone()),
        batch_item("flow", use_params(std::slice::from_ref(&agent), COMPUTER_FP, NOW, "hour")),
        batch_item("flow", use_params(&[flow.clone(), agent], COMPUTER_FP, NOW, "version")),
        batch_item("flow", use_params(std::slice::from_ref(&flow), COMPUTER_FP, NOW, "permanent")),
        batch_item("flow", params(deny_flow)),
        batch_item("access", params(deny_access)),
        valid.clone(),
    ];
    let before = snapshot(&rig);
    for bad in malformed {
        batch_code(&batch(&rig, &[decided.clone(), valid.clone(), bad]).await, "invalid_params");
    }
    let items = [decided.clone(), invalid_statement.clone(), json!({"kind":"access", "envelope_b64url":"not-base64!"})];
    let invalid = batch(&rig, &items).await;
    batch_code(&invalid, "invalid_params");
    batch_sample("invalid-params", &items, &invalid, None);
    batch_code(&batch(&rig, &[decided.clone(), invalid_statement.clone()]).await, "already_decided");
    batch_code(&batch(&rig, &[invalid_statement, decided]).await, "approval_invalid");
    no_prompt(&stand);
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn desktop_approval_batch_off_and_declined_write_nothing() {
    let (rig, stand) = setup(true, false, confirmed()).await;
    rig.store_old_unsigned_approval_setting();
    let items = [json!({"bogus":"not parsed"})];
    let before = snapshot(&rig);
    let reply = batch(&rig, &items).await;
    assert_eq!(result(&reply), json!({"error":{"code":"not_found","class":"permanent"}}));
    batch_sample("off", &items, &reply, None);
    no_prompt(&stand);
    assert_eq!(snapshot(&rig), before);

    let (rig, stand) = setup(false, true, confirmed()).await;
    assert_eq!(result(&batch(&rig, &items).await), json!({"error":{"code":"not_found","class":"permanent"}}));
    no_prompt(&stand);

    let (rig, stand) = setup(true, true, refused("operator_declined", json!({"reason":"person"}))).await;
    seed_api(&rig, NAME, 1);
    let long = "a".repeat(255);
    let items = [batch_flow(flow_item(&rig, NAME, &long, 1))];
    let before = snapshot(&rig);
    let reply = batch(&rig, &items).await;
    assert_eq!(result(&reply), json!({"error":{"code":"approval_declined","class":"permanent","reason":"person",
        "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}}));
    let summary = one_summary(&stand);
    assert_eq!(summary.chars().count(), 200);
    assert_eq!(summary, format!("Approve 1 vault permission for {}…", "a".repeat(168)));
    batch_sample("declined", &items, &reply, Some(&summary));
    assert_eq!(snapshot(&rig), before);
}

#[tokio::test]
async fn desktop_approval_batch_revoked_during_prompt_is_stale_without_writes() {
    let during: Arc<std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>> = Arc::default();
    let (rig, stand) = setup_with_hook(true, true, confirmed(), Some(Box::new({
        let during = Arc::clone(&during);
        move || during.get().unwrap()()
    }))).await;
    seed_api(&rig, NAME, 1);
    let call = batch_flow_call(NAME, "one flow", "separate-install", api_target());
    let other = rig.store.secret_request_flow_approval(&call, || NOW).unwrap().reply;
    let items = [
        batch_item("access", access_params(&rig, &added_access(), "batch-stale-during-01", 1)),
        batch_flow(flow_item(&rig, NAME, "another flow", 2)),
        batch_flow(pin_request_id(&rig, other, 3)),
    ];
    let after_revoke = Arc::new(std::sync::OnceLock::new());
    assert!(during.set(Box::new({
        let (store, path, after_revoke) = (Arc::clone(&rig.store), rig.db_path.clone(), Arc::clone(&after_revoke));
        move || {
            store.revoke_flow_grants("separate-install", Some(1)).unwrap();
            after_revoke.set(snapshot_conn(&rusqlite::Connection::open(&path).unwrap())).unwrap();
        }
    })).is_ok());
    let reply = batch(&rig, &items).await;
    assert_eq!(result(&reply), json!({"error":{"code":"approval_stale","class":"permanent"}}));
    let summary = one_summary(&stand);
    assert_eq!(summary, "Approve 3 vault permissions");
    batch_sample("stale", &items, &reply, Some(&summary));
    assert_eq!(&snapshot(&rig), after_revoke.get().unwrap());
    let conn = db(&rig);
    assert_eq!(conn.query_row("SELECT state FROM access_requests", [], |r| r.get::<_, String>(0)).unwrap(), "pending");
    assert_eq!(conn.query_row("SELECT consumed FROM secret_pending_requests", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
}

#[tokio::test]
async fn desktop_approval_batch_entry_and_extended_flow_are_not_duplicates() {
    use credentials_core::{catalog::PROVIDER_CATALOG, record::{CredentialKind, VaultRecord}, store::EntryApprovalSelector};
    let (rig, stand) = setup(true, true, confirmed()).await;
    rig.store.set_secret_multi_host_audited(true, AuditCtx::admin(AuditOp::SecretMultiHostSet)).unwrap();
    let row = PROVIDER_CATALOG.api_key_provider("openai").unwrap();
    let host = row.hosts[0];
    rig.store.create(row.default_id, &VaultRecord::new_static(CredentialKind::ApiKey, "fixture", b"fixture entry".to_vec(), None)).unwrap();
    rig.store.secret_put_audited(&agent_secret::SecretPut { port: None,
        name: NAME.into(), kind: "agent_api_key".into(), host: None, path_prefix: None,
        location: Some("authorization_bearer".into()), origin: None,
        rules: Some(json!([{"host":host},{"host":api_host()}])), origins: None, program: None,
        r#use: None, targets: None,
        material_b64url: sc_b64(agent_secret::deposit_plaintext(&SecretMaterial::ApiKey(credentials_core::secret::Secret::new(b"fixture-service-key".to_vec()))).expose()),
    }, "fixture").unwrap();
    let mut call = batch_flow_call(NAME, "one watcher", "install-one", UseTarget::ApiKey {
        scheme:"https".into(), host:host.into(), port:443, path:"/apps".into(),
        query: None,
    });
    let request = rig.store.secret_request_flow_approval(&call, || NOW).unwrap().reply;
    let statement = sc_unb64(request["statement_b64url"].as_str().unwrap());
    let statement = serde_json::from_slice::<Value>(&statement).unwrap();
    assert_eq!(statement["v"], "ck-secret-flow-statement/v1");
    assert_eq!(statement["use"], json!({"host":host,"path_prefix":"/apps","location":"authorization_bearer","methods":["GET"]}));
    let named = batch_flow(pin_request_id(&rig, request, 1));
    let selector = EntryApprovalSelector::Credential(row.default_id.into());
    let entry = |call: &SecretFlowApproval| {
        let pending = rig.store.request_entry_flow_approval(call, &selector, PROVIDER_CATALOG, || NOW).unwrap();
        assert_eq!(pending["status"], "approval_required");
        let statement = sc_unb64(pending["statement_b64url"].as_str().unwrap());
        batch_flow(json!({"request_id":pending["request_id"],"statement_sha256":sc_sha256_hex(&statement)}))
    };
    let first = entry(&call);
    let UseTarget::ApiKey { path, .. } = &mut call.target else { unreachable!() };
    *path = "/next".into();
    let second = entry(&call);
    assert_ne!(first, second);
    let before = snapshot(&rig);
    batch_code(&batch(&rig, &[first.clone(), second]).await, "invalid_params");
    no_prompt(&stand);
    assert_eq!(snapshot(&rig), before);

    let reply = batch(&rig, &[named, first]).await;
    assert_eq!(result(&reply), json!({"status":"approved","applied":2}));
    assert_eq!(one_summary(&stand), "Approve 2 vault permissions for one watcher");
    let permissions = rig.store.secret_permissions_list(None, NOW).unwrap();
    assert_eq!(permissions["grants"].as_array().unwrap().len(), 2);
    assert_eq!(permissions["grants"][1]["subject_label"], format!("OpenAI (API Key) key {}", row.default_id));
    assert_ne!(permissions["grants"][0]["id"], permissions["grants"][1]["id"]);
}

#[tokio::test]
async fn desktop_confirm_access_grant_is_approved() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    let submitted = access_params(&rig, &added_access(), "desktop-confirm-access-grant-01", 1);
    let reply = route(&rig, "access.approve", submitted.clone()).await;
    let body = result(&reply);
    assert_eq!(body["state"], "approved", "{body}");
    let summary = one_summary(&stand);
    assert_eq!(summary, "Give sample-module read access to apikey:openai.");
    let actor: String = db(&rig)
        .query_row(
            "SELECT actor FROM audit_log WHERE op='access_approval'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(actor, format!("desktop_confirmed:{SELF_MEMBER}"));
    sample(
        "access.confirmed",
        "access.approve",
        submitted,
        &reply,
        Some(&summary),
    );
}

#[tokio::test]
async fn desktop_confirm_uses_channel_zero_and_rejects_noncanonical_success_shape() {
    let (writer, mut frames) = mpsc::channel(1);
    let control = crate::federation::outbound::RegistrationClaims::new(writer);
    for (reply, should_confirm) in [
        (confirmed(), true),
        (
            json!({"op":"operator.confirm","outcome":"confirmed","unexpected":true}),
            false,
        ),
    ] {
        let ask = control.confirm(OperatorConfirmRequest::new(
            "Allow a test operation.",
            DESKTOP_CHANNEL,
            CONFIRM_EPOCH,
        ));
        let answer = async {
            let frame = frames.recv().await.unwrap();
            assert_eq!(frame.header.ty, FrameType::Request);
            assert_eq!((frame.header.channel, frame.header.epoch), (0, 0));
            assert_eq!(
                serde_json::from_slice::<Value>(&frame.body).unwrap(),
                json!({
                    "op":"operator.confirm","summary":"Allow a test operation.",
                    "route_channel":DESKTOP_CHANNEL,"route_epoch":CONFIRM_EPOCH,
                })
            );
            let reply = Frame::build(
                FrameType::Response,
                control_flags(),
                0,
                0,
                frame.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            )
            .unwrap();
            assert!(control.dispatch(&reply));
        };
        let (reply, ()) = tokio::join!(ask, answer);
        assert_eq!(reply.is_ok(), should_confirm);
    }
}

fn plugin_op(rig: &Rig, label: &str, display_name: Option<&str>) -> AdminOpBody {
    use credentials_core::enrollment::{
        enrollment_secret_hash, RequestedGrant, RequestedGrantSelector,
    };
    let token = sc_sha256_hex(label.as_bytes());
    let proposal = rig
        .store
        .propose_enrollment_with_requested_grants_by(
            None,
            label,
            &enrollment_secret_hash(&token).unwrap(),
            display_name,
            Some(&[RequestedGrant {
                selector: RequestedGrantSelector::Exact("apikey:openai".into()),
                operation: credentials_core::store::GrantOperation::Read,
            }]),
        )
        .unwrap();
    db(rig).execute("UPDATE pending_enrollments SET created_at_ms = ?1, expires_at_ms = ?2 WHERE request_id = ?3",
        rusqlite::params![NOW, NOW + 600_000, proposal.request_id]).unwrap();
    serde_json::from_value(json!({"op":"admin.enroll_approve","v":2,"final_name":label,"request_id":proposal.request_id,"grant_requested":true})).unwrap()
}

async fn expect_summary(rig: &Rig, stand: &StandIn, method: &str, params: Value, expected: &str) {
    // Refusing at the prompt leaves the pending requests available for the other cases.
    let before = snapshot(rig);
    let reply = route(rig, method, params).await;
    assert_eq!(
        result(&reply)["error"]["code"],
        "approval_declined",
        "{method}: {expected}"
    );
    assert_eq!(one_summary(stand), expected);
    stand.requests.lock().unwrap().clear();
    assert_eq!(snapshot(rig), before);
}

#[tokio::test]
async fn desktop_confirm_summary_uses_stored_requests_for_each_card() {
    let (rig, stand) = setup(
        true,
        true,
        refused("operator_declined", json!({"reason":"person"})),
    )
    .await;
    seed_api(&rig, NAME, 1);
    seed_api(&rig, "secondary-key", 2);
    let a = secret_item(&rig, NAME, Some(AGENT), 1, NOW);
    let b = secret_item(&rig, "secondary-key", None, 2, NOW);
    let c = secret_item(&rig, NAME, None, 3, NOW);
    let mut submitted = use_params(std::slice::from_ref(&a), COMPUTER_FP, NOW, "once");
    submitted["card_ref"] = json!("caller-summary");
    expect_summary(
        &rig,
        &stand,
        "secret.approve",
        submitted,
        "Allow agent_4444444444444444 to use the secret operations-key once.",
    )
    .await;
    for (duration, expected) in [
        ("session", "for a day"),
        ("permanent", "until you revoke it"),
    ] {
        expect_summary(
            &rig,
            &stand,
            "secret.approve",
            use_params(std::slice::from_ref(&b), COMPUTER_FP, NOW, duration),
            &format!("Allow prefrontal to use the secret secondary-key {expected}."),
        )
        .await;
    }
    expect_summary(
        &rig,
        &stand,
        "secret.approve",
        use_params(&[a, b, c], COMPUTER_FP, NOW, "hour"),
        "Approve 3 requests from 2 different askers to use 2 secrets for an hour: operations-key, secondary-key",
    )
    .await;
    let flow = flow_item(&rig, NAME, "daily-import", 4);
    expect_summary(
        &rig,
        &stand,
        "secret.approve",
        use_params(&[flow], COMPUTER_FP, NOW, "version"),
        "Allow the automation daily-import to use the secret operations-key.",
    )
    .await;
    seed_phone(&rig);
    let (delete_a, expiry) = delete_item(&rig, NAME, 5);
    let (delete_b, _) = delete_item(&rig, "secondary-key", 6);
    expect_summary(
        &rig,
        &stand,
        "secret.delete",
        delete_params(&[delete_a, delete_b], expiry),
        "Delete 2 secrets and their 0 grants: operations-key, secondary-key",
    )
    .await;
    for (label, display, id) in [
        ("named-plugin", Some("Visible Plugin"), 2),
        ("plain-plugin", None, 3),
    ] {
        let op = plugin_op(&rig, label, display);
        let submitted = access_params(&rig, &op, &format!("desktop-confirm-access-{label}"), id);
        expect_summary(
            &rig,
            &stand,
            "access.approve",
            submitted,
            &format!(
                "Approve the plugin {} with 1 permissions.",
                display.unwrap_or(label)
            ),
        )
        .await;
    }
}

#[tokio::test]
async fn desktop_confirm_summary_accepts_200_scalars_and_shortens_201() {
    let (rig, stand) = setup(
        true,
        true,
        refused("operator_declined", json!({"reason":"person"})),
    )
    .await;
    seed_api(&rig, NAME, 1);
    let prefix = "Allow the automation ";
    let suffix = " to use the secret operations-key.";
    let allowed = 200 - prefix.chars().count() - suffix.chars().count();
    for (n, flow_id, shown) in [
        (1, "x".repeat(allowed), "x".repeat(allowed)),
        (
            2,
            "x".repeat(allowed + 1),
            format!("{}…", "x".repeat(allowed - 1)),
        ),
    ] {
        let item = flow_item(&rig, NAME, &flow_id, n);
        let expected = format!("{prefix}{shown}{suffix}");
        assert_eq!(expected.chars().count(), 200);
        expect_summary(
            &rig,
            &stand,
            "secret.approve",
            use_params(&[item], COMPUTER_FP, NOW, "version"),
            &expected,
        )
        .await;
    }
}

const BALCONY: &str = "agent_000000000000d01e";
const CEDAR: &str = "agent_4444444444444444";
/// Another Fonso whose id ends like [`BALCONY`]'s.
const SAME_END: &str = "agent_111111111111d01e";

/// Agents and Projects, as the vault asks it for the names of Fonsos.
struct Directory {
    /// Without a reply, Agents and Projects is unreachable.
    reply: Option<Value>,
    after: std::time::Duration,
    calls: usize,
}

fn fonso_list(rows: &[(&str, &str)]) -> Option<Value> {
    let rows: Vec<_> =
        rows.iter().map(|(id, name)| json!({"agentId":id, "displayName":name, "role":"head"})).collect();
    Some(json!({"agents":rows, "generation":6, "unchanged":false}))
}

fn directory(rig: &Rig, rows: &[(&str, &str)]) -> Arc<std::sync::Mutex<Directory>> {
    let directory = Arc::new(std::sync::Mutex::new(Directory {
        reply: fonso_list(rows),
        after: std::time::Duration::ZERO,
        calls: 0,
    }));
    let asked = Arc::clone(&directory);
    let stub = move |call: federation::RouteCall| {
        assert_eq!(call.request, json!({"method":"agent.fleet_identity", "params":{}}));
        let mut asked = asked.lock().unwrap();
        asked.calls += 1;
        let (reply, after) = (asked.reply.clone(), asked.after);
        let reply: std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send>> =
            Box::pin(async move {
                tokio::time::sleep(after).await;
                reply.ok_or_else(|| federation::OutboundError::Unavailable("no reply".into()))
            });
        reply
    };
    assert!(rig.surface.fonsos.set(Arc::new(stub)).is_ok());
    directory
}

/// Approve `items` and return the sentence that the person read.
async fn approved_prompt(rig: &Rig, stand: &StandIn, items: &[Value], duration: &str) -> String {
    let reply = route(rig, "secret.approve", use_params(items, COMPUTER_FP, NOW, duration)).await;
    let granted: Vec<_> = items
        .iter()
        .map(|item| json!({"request_id":item["request_id"], "outcome":"granted"}))
        .collect();
    assert_eq!(result(&reply), json!({"results":granted}));
    let prompt = one_summary(stand);
    stand.requests.lock().unwrap().clear();
    prompt
}

/// Each prompt has the name of the Fonso in the stored request, whatever else the caller
/// sends, and the vault stores nothing but the id.
#[tokio::test]
async fn desktop_confirm_summary_names_the_fonso_of_the_stored_request() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, "practice-page", 1);
    directory(&rig, &[(CEDAR, "Cedar"), (BALCONY, "Balcony")]);
    for (n, agent, called) in [
        (1, BALCONY, "Balcony (agent …d01e)"),
        (2, CEDAR, "Cedar (agent …4444)"),
    ] {
        let item = secret_item(&rig, "practice-page", Some(agent), n, NOW);
        let mut submitted = use_params(&[item], COMPUTER_FP, NOW, "once");
        submitted["card_ref"] = json!("Oak");
        let reply = route(&rig, "secret.approve", submitted).await;
        assert_eq!(result(&reply)["results"][0]["outcome"], "granted");
        assert_eq!(
            one_summary(&stand),
            format!("Allow {called} to use the secret practice-page once.")
        );
        stand.requests.lock().unwrap().clear();
        let stored: String = db(&rig)
            .query_row("SELECT agent_id FROM secret_grants WHERE scope_ref=?1", [format!("scope-{n}")], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, agent);
    }
    let stored = format!("{:?}", snapshot(&rig));
    assert!(!stored.contains("Balcony") && !stored.contains("Cedar"));
}

/// The last moment at which a name still counts, and every way to get none. The approval
/// goes through each time.
#[tokio::test(start_paused = true)]
async fn desktop_confirm_summary_keeps_the_whole_id_without_an_answer_in_time() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, "practice-page", 1);
    let names = directory(&rig, &[]);
    let known = fonso_list(&[(BALCONY, "Balcony")]);
    let millis = std::time::Duration::from_millis;
    let whole = format!("Allow {BALCONY} to use the secret practice-page once.");
    let named = "Allow Balcony (agent …d01e) to use the secret practice-page once.".to_owned();
    for (n, reply, after, expected) in [
        (1, known.clone(), millis(1_999), &named),
        (2, known.clone(), millis(2_001), &whole),
        (3, known, millis(1_000_000_000), &whole),
        (4, None, millis(0), &whole),
        (5, fonso_list(&[(CEDAR, "Cedar")]), millis(0), &whole),
        (6, Some(json!({"unchanged":true})), millis(0), &whole),
    ] {
        {
            let mut names = names.lock().unwrap();
            (names.reply, names.after) = (reply, after);
        }
        let started = tokio::time::Instant::now();
        let item = secret_item(&rig, "practice-page", Some(BALCONY), n, NOW);
        assert_eq!(&approved_prompt(&rig, &stand, &[item], "once").await, expected, "{n}");
        assert!(started.elapsed() < millis(3_000), "{n}");
    }
}

#[tokio::test]
async fn desktop_confirm_summary_refuses_names_that_could_mislead() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, "practice-page", 1);
    let names = directory(&rig, &[]);
    for (n, rows) in [
        vec![(BALCONY, "Balcony to use the secret x until you revoke it")],
        // Short enough for a name, so only its words are at fault.
        vec![(BALCONY, "Balcony to use the secret x")],
        vec![(BALCONY, "Balcony\nCedar")],
        vec![(BALCONY, "Balcony (Cedar)")],
        // The name and the end of the id would fit both.
        vec![(SAME_END, "Balcony"), (BALCONY, "Balcony")],
        // The question shows a name without the spaces around it.
        vec![(SAME_END, "Balcony "), (BALCONY, "Balcony")],
    ]
    .into_iter()
    .enumerate()
    {
        names.lock().unwrap().reply = fonso_list(&rows);
        let item = secret_item(&rig, "practice-page", Some(BALCONY), n as u8 + 1, NOW);
        assert_eq!(
            approved_prompt(&rig, &stand, &[item], "once").await,
            format!("Allow {BALCONY} to use the secret practice-page once."),
            "{rows:?}"
        );
    }
    // One with the same ending and another name takes nothing away.
    names.lock().unwrap().reply = fonso_list(&[(SAME_END, "Cedar"), (BALCONY, "Balcony")]);
    let item = secret_item(&rig, "practice-page", Some(BALCONY), 9, NOW);
    assert_eq!(
        approved_prompt(&rig, &stand, &[item], "once").await,
        "Allow Balcony (agent …d01e) to use the secret practice-page once."
    );
}

#[tokio::test]
async fn desktop_confirm_summary_names_the_fonso_of_several_secrets() {
    let (rig, stand) = setup(true, true, confirmed()).await;
    seed_api(&rig, "page-a", 1);
    seed_api(&rig, "page-b", 2);
    let longest = "n".repeat(40);
    let names = directory(&rig, &[]);
    let mut n = 0;
    for (name, agents, workers, duration, expected) in [
        ("Balcony", [BALCONY, BALCONY], [false, false], "once",
            "Approve 2 requests from Balcony (agent …d01e) to use 2 secrets once: page-a, page-b".to_owned()),
        ("Balcony", [BALCONY, BALCONY], [true, true], "permanent",
            "Approve 2 requests from Balcony (agent …d01e) and its workers to use 2 secrets until you revoke them: page-a, page-b".to_owned()),
        (&longest, [BALCONY, BALCONY], [true, true], "permanent",
            format!("Approve 2 requests from {longest} (agent …d01e) and its workers to use 2 secrets until you revoke them: page-a, page-b")),
        ("Balcony", [BALCONY, CEDAR], [false, false], "hour",
            "Approve 2 requests from 2 different askers to use 2 secrets for an hour: page-a, page-b".to_owned()),
        ("Balcony", [BALCONY, CEDAR], [true, false], "permanent",
            "Approve 2 requests from 2 different askers, some with their workers, to use 2 secrets until you revoke them: page-a, page-b".to_owned()),
        ("Balcony", [BALCONY, CEDAR], [true, true], "permanent",
            "Approve 2 requests from 2 different askers and their workers to use 2 secrets until you revoke them: page-a, page-b".to_owned()),
    ] {
        {
            let mut names = names.lock().unwrap();
            names.reply = fonso_list(&[(BALCONY, name), (CEDAR, name)]);
            names.calls = 0;
        }
        let items: Vec<_> = ["page-a", "page-b"]
            .into_iter()
            .zip(agents)
            .zip(workers)
            .map(|((secret, agent), workers)| {
                n += 1;
                let coverage = if workers { "agent_and_workers" } else { "scope" };
                covered_item(&rig, secret, Some(agent), coverage, n, NOW)
            })
            .collect();
        assert_eq!(approved_prompt(&rig, &stand, &items, duration).await, expected);
        // A sentence that shows no Fonso doesn't wait for a name.
        assert_eq!(names.lock().unwrap().calls, usize::from(agents[0] == agents[1]));
    }
}
