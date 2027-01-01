use super::*;
use crate::federation::{
    ingress::{map_route_caller, map_route_caller_with_phone, PhoneCaller},
    MappingGate, RouteCaller,
};
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::{key::MasterKey, test_support::TestTempDir};
use p256::ecdsa::SigningKey;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use subc_protocol::Principal;

const FP: &str = "11111111111111111111111111111111";

async fn phone_reply(store: &Arc<EncryptedStore>, method: &str, params: &Value) -> Value {
    match serve_with_lookup(
        Arc::clone(store),
        FP,
        Some("production"),
        method,
        params,
        tokio::time::Instant::now() + PHONE_OP_DEADLINE,
        async { Some(paired()) },
    )
    .await
    {
        PhoneAnswer::Reply(reply) => reply,
        _ => panic!("expected a phone result for {method}"),
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse(method: &str, params: &Value) -> Result<PhoneOperation, SecretError> {
    super::parse(method, params, false)
}

#[test]
fn revoke_grant_accepts_a_local_ulid_or_a_fleet_record_id_and_nothing_else() {
    let revoked = |id: &str| match parse("secret.revoke_grant", &json!({"grant_id": id})) {
        Ok(PhoneOperation::Revoke { grant_id }) => Ok(grant_id),
        Ok(_) => panic!("secret.revoke_grant parsed as another operation"),
        Err(error) => Err(error),
    };
    for id in [
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "0123456789abcdef0123456789abcdef",
    ] {
        assert_eq!(revoked(id), Ok(id.to_owned()));
    }
    for id in [
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdeg0123456789abcdef",
        "",
    ] {
        assert_eq!(revoked(id), Err(SecretError::InvalidParams), "{id:?}");
    }
}

#[tokio::test]
async fn phone_shown_revoke_grammar_rejects_malformed_and_duplicate_fields_before_pairing() {
    let (_root, store) = rig("shown-revoke-grammar");
    let id = "0123456789abcdef0123456789abcdef";
    let digest = "ab".repeat(32);
    let computer = format!("fed-computer:{FP}");
    let shown = json!({"grant_id":id,"record_digest":digest,"computer":computer});
    let params = json!({"shown":shown});
    let Ok(PhoneOperation::ShownRevoke(valid)) = parse(REVOKE_OP, &params) else {
        panic!("expected shown request")
    };
    assert_eq!(
        (
            valid.grant_id.as_str(),
            valid.record_digest.as_str(),
            valid.computer.as_str()
        ),
        (id, digest.as_str(), computer.as_str())
    );
    let mut invalid = vec![
        json!({}),
        json!({"shown":null}),
        json!({"shown":[]}),
        // A struct decoder can also accept all its fields in a positional array.
        json!({"shown":[id,computer,digest]}),
        json!({"grant_id":id,"shown":shown}),
        json!({"extra":true,"shown":shown}),
    ];
    for (field, value) in [
        ("grant_id", json!("01ARZ3NDEKTSV4RRFFQ69G5FAV")),
        ("grant_id", json!(id.to_ascii_uppercase())),
        ("grant_id", json!(&id[..31])),
        ("grant_id", json!(null)),
        ("record_digest", json!(digest.to_ascii_uppercase())),
        ("record_digest", json!(&digest[..63])),
        ("record_digest", json!(3)),
        ("computer", json!(FP)),
        ("computer", json!("fed-computer:AA".to_owned() + &FP[2..])),
        ("computer", json!(&computer[..computer.len() - 1])),
        ("extra", json!(1)),
    ] {
        let mut bad = params.clone();
        bad["shown"][field] = value;
        invalid.push(bad);
    }
    for field in ["grant_id", "record_digest", "computer"] {
        let mut bad = params.clone();
        bad["shown"].as_object_mut().unwrap().remove(field);
        invalid.push(bad);
    }
    let raw = |params: &str| format!(r#"{{"method":"{REVOKE_OP}","params":{params}}}"#);
    let decode = |raw: String| {
        let frame = crate::Frame::build_with_version(
            crate::PROTOCOL_VERSION,
            crate::FrameType::Request,
            crate::Flags::new(false, crate::Priority::Interactive, false),
            5,
            1,
            1,
            raw.into_bytes(),
        )
        .unwrap();
        crate::RouteRequest::decode(frame)
            .body
            .map(|request| request.params)
    };
    assert_eq!(decode(raw(&params.to_string())).unwrap(), params);
    // The last value would pass a JSON Value decoder.
    for raw in [
        raw(&format!(r#"{{"shown":null,"shown":{shown}}}"#)),
        raw(&format!(
            r#"{{"shown":{{"grant_id":"wrong","grant_id":"{id}","record_digest":"{digest}","computer":"{computer}"}}}}"#
        )),
        raw(&format!(
            r#"{{"shown":{{"grant_id":"{id}","record_digest":"wrong","record_digest":"{digest}","computer":"{computer}"}}}}"#
        )),
        raw(&format!(
            r#"{{"shown":{{"grant_id":"{id}","record_digest":"{digest}","computer":null,"computer":"{computer}"}}}}"#
        )),
    ] {
        invalid.push(decode(raw).unwrap());
    }
    // A later params object must not hide a shown form and turn it into an ID-only revoke.
    assert!(decode(format!(
        r#"{{"method":"{REVOKE_OP}","params":{params},"params":{{"grant_id":"{id}"}}}}"#
    ))
    .is_err());
    assert_eq!(
        decode(raw(&format!(r#"{{"grant_id":"wrong","grant_id":"{id}"}}"#))).unwrap(),
        json!({"grant_id":id})
    );
    for params in invalid {
        let reply = serve_with_lookup(
            Arc::clone(&store),
            FP,
            Some("production"),
            REVOKE_OP,
            &params,
            tokio::time::Instant::now() + PHONE_OP_DEADLINE,
            async { panic!("malformed shown input must not look up pairing") },
        )
        .await;
        assert_eq!(code(reply), "invalid_params", "{params}");
    }
}

fn rig(tag: &str) -> (TestTempDir, Arc<EncryptedStore>) {
    let root = TestTempDir::new(format!("secret-phone-{tag}-{}", std::process::id()));
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([91; 32])).unwrap();
    (root, Arc::new(store))
}
fn paired() -> Value {
    json!({"devices":[{"class":"phone","fingerprint":FP,"pairing_id":"pair-A"}]})
}
fn code(answer: PhoneAnswer) -> String {
    match answer {
        PhoneAnswer::Reply(v) => v["error"]["code"].as_str().unwrap().to_owned(),
        PhoneAnswer::ConnectDescription { .. } => panic!("expected a refusal, not catalog data"),
        PhoneAnswer::PushSecrets(_) => panic!("expected a refusal, not alert secrets"),
        PhoneAnswer::InvalidParams(_) => "invalid_params".into(),
        PhoneAnswer::PermissionsOperatorRequired => "permissions_operator_required".into(),
    }
}

#[test]
fn phone_mapping_requires_both_gates_and_exact_authenticated_harness() {
    let callosum = Principal::Reserved {
        module_id: "callosum".into(),
    };
    for member in [MappingGate::On, MappingGate::Off, MappingGate::Unreadable] {
        for phone in [MappingGate::On, MappingGate::Off, MappingGate::Unreadable] {
            let harness = format!("fed-phone:{FP}");
            let actual = map_route_caller_with_phone(&callosum, &harness, member, phone);
            let expected = if member == MappingGate::On && phone == MappingGate::On {
                RouteCaller::Phone(FP.into())
            } else if member == MappingGate::Off {
                RouteCaller::Principal(crate::federation::ingress::ScopedCaller::hand_only(None))
            } else {
                RouteCaller::Refused
            };
            assert_eq!(actual, expected);
            assert!(actual.principal().is_none());
            let app_harness = format!("fed-app:{FP}");
            let expected_app = if member == MappingGate::On && phone == MappingGate::On {
                RouteCaller::Phone(PhoneCaller {
                    class: ApproverClass::App,
                    ..FP.into()
                })
            } else {
                expected
            };
            assert_eq!(
                map_route_caller_with_phone(&callosum, &app_harness, member, phone),
                expected_app
            );
            for malformed in [
                "fed-phone:",
                "fed-phone:1111111111111111111111111111111A",
                "fed-phone:1111111111111111111111111111111",
                "fed-phone:111111111111111111111111111111111",
            ] {
                assert!(!matches!(
                    map_route_caller_with_phone(&callosum, malformed, member, phone),
                    RouteCaller::Phone(_)
                ));
                let app = malformed.replacen("fed-phone:", "fed-app:", 1);
                assert_eq!(
                    map_route_caller_with_phone(&callosum, malformed, member, phone),
                    map_route_caller_with_phone(&callosum, &app, member, phone)
                );
            }
            for principal in [
                Principal::Direct,
                Principal::Reserved {
                    module_id: "aft".into(),
                },
                Principal::Unverified,
            ] {
                for harness in [&harness, &app_harness] {
                    assert_eq!(
                        map_route_caller_with_phone(&principal, harness, member, phone),
                        RouteCaller::Principal(
                            crate::federation::ingress::ScopedCaller::hand_only(Some(
                                principal.clone()
                            ))
                        )
                    );
                }
            }
            for harness in [
                "callosum-self",
                "fed-computer:22222222222222222222222222222222",
                "fed-watch:abc",
            ] {
                assert_eq!(
                    map_route_caller_with_phone(&callosum, harness, member, phone),
                    map_route_caller(&callosum, harness, member)
                );
            }
        }
    }
}

#[tokio::test]
async fn phone_passkey_without_daemon_continuation_is_not_found() {
    let (_root, store) = rig("no-passkey-continuation");
    for build in [None, Some("production")] {
        for (method, params) in [
            ("unknown.operation", json!({})),
            (OP_PASSKEY_SEAL_PHONE, json!({"handle":"not-inspected"})),
            (OP_PASSKEY_SEAL_PHONE, json!({})),
        ] {
            let PhoneAnswer::Reply(reply) =
                serve(Arc::clone(&store), None, FP, build, method, &params).await
            else {
                panic!("expected a uniform reply for {method}");
            };
            assert_eq!(reply, SecretError::NotFound.body());
        }
    }
}

#[tokio::test]
async fn phone_allowlist_and_bearers_fail_before_lookup() {
    let (_root, store) = rig("allowlist");
    assert_eq!(PHONE_OPS.len(), 15);
    assert!(PHONE_OPS.contains(&OP_PASSKEY_SEAL_PHONE));
    assert!(ATTESTED_PHONE_OPS.contains(&OP_PASSKEY_SEAL_PHONE));
    for method in [
        crate::secret_copies::CHECK_OP,
        crate::secret_copies::COPIES_OP,
        crate::key_take_back::OP,
    ] {
        assert!(PHONE_OPS.contains(&method));
        assert!(!ATTESTED_PHONE_OPS.contains(&method));
    }
    for method in [
        "credential.get",
        "credential.get_scoped",
        "auth.watch_scoped",
        "admin.secret_phone_gate_set",
        "credential.remote_token",
        "policy.request_action",
        "policy.approve_action",
    ] {
        let polled = AtomicBool::new(false);
        let result = serve_with_lookup(
            Arc::clone(&store),
            FP,
            Some("production"),
            method,
            &json!({}),
            tokio::time::Instant::now() + PHONE_OP_DEADLINE,
            async {
                polled.store(true, Ordering::SeqCst);
                Some(paired())
            },
        )
        .await;
        assert_eq!(code(result), "not_found", "{method}");
        assert!(!polled.load(Ordering::SeqCst));
    }
    for method in PHONE_OPS {
        for params in [
            json!({"handle":"cs1_bearer"}),
            json!({"enrollment_token":"token"}),
        ] {
            let polled = AtomicBool::new(false);
            let result = serve_with_lookup(
                Arc::clone(&store),
                FP,
                Some("production"),
                method,
                &params,
                tokio::time::Instant::now() + PHONE_OP_DEADLINE,
                async {
                    polled.store(true, Ordering::SeqCst);
                    Some(paired())
                },
            )
            .await;
            assert_eq!(code(result), "invalid_params");
            assert!(!polled.load(Ordering::SeqCst));
        }
    }
}

#[test]
fn secret_approve_checks_its_envelope_and_card_ref_grammar() {
    for (params, accepted) in [
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ"}),
            true,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ","card_ref":"!"}),
            true,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ","card_ref":"x".repeat(64)}),
            true,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ","card_ref":"x".repeat(65)}),
            false,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ","card_ref":""}),
            false,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ","card_ref":"a b"}),
            false,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ","card_ref":"é"}),
            false,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ","card_ref":null}),
            false,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ","unknown":false}),
            false,
        ),
        (json!({"envelope_b64url":"AA"}), false),
        (json!({"signature_b64url":"AQ"}), false),
        (
            json!({"envelope_b64url":"AB","signature_b64url":"AQ"}),
            false,
        ),
        (
            json!({"envelope_b64url":"AA","signature_b64url":"AQ="}),
            false,
        ),
    ] {
        assert_eq!(
            parse("secret.approve", &params).is_ok(),
            accepted,
            "{params}"
        );
    }
}

#[test]
fn only_secret_approve_takes_digests_and_only_as_a_list_of_strings() {
    let with = |digests: Value| json!({"envelope_b64url":"AA", "signature_b64url":"AQ", "digests":digests});
    // The list rules belong to the signature check, so any list of strings passes here.
    for list in [json!([]), json!(["one"]), json!(["b", "a", "a"])] {
        let expected: Vec<String> = serde_json::from_value(list.clone()).unwrap();
        assert!(matches!(
            parse("secret.approve", &with(list)),
            Ok(PhoneOperation::Approve { digests: Some(digests), .. }) if digests == expected
        ));
    }
    assert!(matches!(
        parse(
            "secret.approve",
            &json!({"envelope_b64url":"AA", "signature_b64url":"AQ"})
        ),
        Ok(PhoneOperation::Approve { digests: None, .. })
    ));
    for wrong in [
        json!(null),
        json!("a"),
        json!({}),
        json!([1]),
        json!(["a", null]),
    ] {
        assert!(
            parse("secret.approve", &with(wrong.clone())).is_err(),
            "{wrong}"
        );
        let mut params = with(wrong);
        params["card_ref"] = json!("card");
        assert!(parse_signed_desktop_approval(&params).is_err());
    }
    let list = with(json!(["a", "b"]));
    for method in [OP_ACCESS_APPROVE, DELETE_OP] {
        assert!(parse(method, &list).is_err(), "{method}");
    }
    assert!(parse_desktop_confirmation("secret.approve", &list).is_err());
    let item = json!({"kind":"flow", "envelope_b64url":"AA", "digests":["a", "b"]});
    assert!(parse_desktop_approval_batch(&json!({"items":[item]})).is_err());
}

#[tokio::test]
async fn phone_grammar_and_size_errors_precede_pairing() {
    assert!(parse(
        "secret.approve",
        &json!({"envelope_b64url":"AA","signature_b64url":"AA","card_ref":"x".repeat(64)})
    )
    .is_ok());
    let (_root, store) = rig("grammar");
    for (method, params, expected) in [
        (
            "secret.approve",
            json!({"envelope_b64url":"AB","signature_b64url":"AA"}),
            "invalid_params",
        ),
        (
            "secret.approve",
            json!({"envelope_b64url":"AA=","signature_b64url":"AA"}),
            "invalid_params",
        ),
        (
            "secret.approve",
            json!({"envelope_b64url":"AA","signature_b64url":"AA","card_ref":"x".repeat(65)}),
            "invalid_params",
        ),
        ("secret.delete", json!({"name":".bad"}), "invalid_params"),
        (
            "secret.delete",
            json!({"name":"x".repeat(65)}),
            "limit_exceeded",
        ),
        ("secret.list", json!({"unexpected":true}), "invalid_params"),
        (
            "secret.revoke_grant",
            json!({"grant_id":"bad"}),
            "invalid_params",
        ),
    ] {
        let polled = AtomicBool::new(false);
        let result = serve_with_lookup(
            Arc::clone(&store),
            FP,
            Some("production"),
            method,
            &params,
            tokio::time::Instant::now() + PHONE_OP_DEADLINE,
            async {
                polled.store(true, Ordering::SeqCst);
                Some(paired())
            },
        )
        .await;
        assert_eq!(code(result), expected);
        assert!(!polled.load(Ordering::SeqCst));
    }
    let mut d = json!({"deposit_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","member_id":"fed-computer:22222222222222222222222222222222","name":"token","kind":"agent_api_key","host":"x.test","location":"authorization_bearer","enc_b64url":URL_SAFE_NO_PAD.encode([0;32]),"ciphertext_b64url":URL_SAFE_NO_PAD.encode(vec![0;MAX_DEPOSIT_CIPHERTEXT])});
    assert!(parse("secret.deposit", &d).is_ok());
    d["ciphertext_b64url"] = json!(URL_SAFE_NO_PAD.encode(vec![0; MAX_DEPOSIT_CIPHERTEXT + 1]));
    assert!(matches!(
        parse("secret.deposit", &d),
        Err(SecretError::LimitExceeded)
    ));
    d.as_object_mut().unwrap().remove("location");
    assert!(matches!(
        parse("secret.deposit", &d),
        Err(SecretError::InvalidParams)
    ));
}

#[tokio::test]
async fn phone_pairing_is_uncached_and_observation_survives_deadline() {
    let start = tokio::time::Instant::now();
    assert!(before_deadline(
        start + PHONE_OP_DEADLINE - std::time::Duration::from_millis(1),
        start + PHONE_OP_DEADLINE
    ));
    assert!(!before_deadline(
        start + PHONE_OP_DEADLINE,
        start + PHONE_OP_DEADLINE
    ));
    let (root, store) = rig("lookup");
    let far = || tokio::time::Instant::now() + PHONE_OP_DEADLINE;
    assert_eq!(
        code(
            serve_with_lookup(
                Arc::clone(&store),
                FP,
                Some("production"),
                "secret.list",
                &json!({}),
                far(),
                async { Some(paired()) }
            )
            .await
        ),
        "phone_not_registered"
    );
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT pairing_id FROM secret_phone_observations WHERE fingerprint=?1",
            [FP],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "pair-A"
    );
    let expired = tokio::time::Instant::now() - std::time::Duration::from_millis(1);
    assert_eq!(code(serve_with_lookup(Arc::clone(&store),FP,None,"secret.list",&json!({}),expired,async {Some(json!({"devices":[{"class":"phone","fingerprint":FP,"pairing_id":"pair-B"}]}))}).await),"pairing_unavailable");
    assert_eq!(
        conn.query_row(
            "SELECT pairing_id FROM secret_phone_observations WHERE fingerprint=?1",
            [FP],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "pair-B"
    );
    let (send, recv) = tokio::sync::oneshot::channel();
    assert_eq!(
        code(
            serve_with_lookup(
                Arc::clone(&store),
                FP,
                Some("production"),
                "secret.list",
                &json!({}),
                expired,
                async { recv.await.ok() }
            )
            .await
        ),
        "pairing_unavailable"
    );
    assert!(send.send(paired()).is_err());
    assert_eq!(
        conn.query_row("SELECT count(*) FROM secret_phone_keys", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        code(
            serve_with_lookup(
                Arc::clone(&store),
                FP,
                Some("production"),
                "secret.list",
                &json!({}),
                far(),
                async { Some(json!({"devices":[]})) }
            )
            .await
        ),
        "phone_not_registered"
    );
    assert!(conn
        .query_row(
            "SELECT pairing_id FROM secret_phone_observations WHERE fingerprint=?1",
            [FP],
            |r| r.get::<_, Option<String>>(0)
        )
        .unwrap()
        .is_none());
    assert_eq!(
        code(
            serve_with_lookup(
                Arc::clone(&store),
                FP,
                Some("production"),
                "secret.list",
                &json!({}),
                far(),
                async { Some(json!({"code":"fed_not_ready"})) }
            )
            .await
        ),
        "pairing_unavailable"
    );
}

#[tokio::test]
async fn phone_deposit_keys_skips_pairing_and_requires_setup() {
    let (_root, store) = rig("deposit-keys");
    let polled = AtomicBool::new(false);
    assert_eq!(
        code(
            serve_with_lookup(
                Arc::clone(&store),
                FP,
                None,
                "secret.deposit_keys",
                &json!({}),
                tokio::time::Instant::now() + PHONE_OP_DEADLINE,
                async {
                    polled.store(true, Ordering::SeqCst);
                    None
                }
            )
            .await
        ),
        "secret_setup_incomplete"
    );
    assert!(!polled.load(Ordering::SeqCst));
    store.ensure_secret_deposit_key().unwrap();
    store
        .set_federation_self_member_audited(
            "fed-computer:22222222222222222222222222222222",
            credentials_core::audit::AuditCtx::admin(
                credentials_core::audit::AuditOp::FederationSelfSet,
            ),
        )
        .unwrap();
    let response = serve_with_lookup(
        Arc::clone(&store),
        FP,
        Some("production"),
        "secret.deposit_keys",
        &json!({}),
        tokio::time::Instant::now() + PHONE_OP_DEADLINE,
        async { panic!("deposit_keys must not look up pairing") },
    )
    .await;
    let PhoneAnswer::Reply(body) = response else {
        panic!("expected reply")
    };
    assert_eq!(
        body["member_id"],
        "fed-computer:22222222222222222222222222222222"
    );
    assert_eq!(body["keys"].as_array().unwrap().len(), 1);
    assert_eq!(body["keys"][0]["state"], "current");
    assert_eq!(body["keys"][0]["pub"].as_str().unwrap().len(), 64);
    assert_eq!(
        body["keys"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["key_id", "pub", "state"]
    );
}
fn extended_deposit_params(kind: &str, fields: Value) -> Value {
    let mut params = json!({
        "deposit_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "member_id": "fed-computer:22222222222222222222222222222222",
        "name": "token", "kind": kind,
        "enc_b64url": URL_SAFE_NO_PAD.encode([0; 32]), "ciphertext_b64url": "AA"
    });
    params
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    if kind == "agent_api_key" {
        params["location"] = json!("authorization_bearer");
    }
    params
}

#[test]
fn phone_extended_deposit_scope_corpus_pins_grammar_psl_and_precedence() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../credentials-core/tests/vectors/multi-host/secret-scope-match-v1.json"
    ))
    .unwrap();
    for case in corpus["cases"].as_array().unwrap() {
        if case["form"] != "input" {
            continue;
        }
        let params = extended_deposit_params(case["kind"].as_str().unwrap(), case["scope"].clone());
        let parsed = parse("secret.deposit", &params);
        if let Some(expected) = case["expect"].get("scope_refused") {
            assert_eq!(
                parsed.err().unwrap().code(),
                expected.as_str().unwrap(),
                "{}",
                case["case"]
            );
        } else {
            assert!(parsed.is_ok(), "{}: {:?}", case["case"], parsed.err());
        }
    }
}

#[test]
fn phone_extended_deposit_key_sets_are_closed_and_presence_is_by_key() {
    let api = extended_deposit_params("agent_api_key", json!({"rules": [{"host":"*.x.test"}]}));
    let login = extended_deposit_params(
        "site_login",
        json!({"origins": ["https://b.test", "https://a.test"]}),
    );
    for params in [&api, &login] {
        assert!(parse("secret.deposit", params).is_ok());
        for key in params.as_object().unwrap().keys() {
            let mut missing = params.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(parse("secret.deposit", &missing).is_err(), "missing {key}");
        }
        let mut unknown = params.clone();
        unknown["unexpected"] = json!(null);
        assert!(matches!(
            parse("secret.deposit", &unknown),
            Err(SecretError::InvalidParams)
        ));
    }
    for (base, key, value) in [
        (&api, "host", json!(null)),
        (&api, "path_prefix", json!(null)),
        (&api, "origins", json!(["https://a.test", "https://b.test"])),
        (&api, "rules", json!(null)),
        (&api, "rules", json!({"host":"*.x.test"})),
        (&api, "rules", json!([])),
        (&api, "rules", json!([{"host":false}])),
        (
            &api,
            "rules",
            json!([{"host":"*.x.test", "path_prefix":null}]),
        ),
        (&api, "rules", json!([{"host":"*.x.test", "extra":true}])),
        (&login, "origin", json!(null)),
        (&login, "rules", json!([])),
        (&login, "origins", json!(null)),
        (&login, "origins", json!("https://a.test")),
        (&login, "origins", json!([])),
        (&login, "origins", json!([false, "https://a.test"])),
    ] {
        let mut params = base.clone();
        params[key] = value;
        assert!(
            matches!(
                parse("secret.deposit", &params),
                Err(SecretError::InvalidParams)
            ),
            "{params}"
        );
    }
    let PhoneOperation::Deposit(parsed) = parse("secret.deposit", &login).unwrap() else {
        panic!()
    };
    assert_eq!(
        parsed.scope,
        SecretScope::SiteLoginOrigins {
            origins: vec!["https://b.test".into(), "https://a.test".into()]
        }
    );
}

#[test]
fn phone_extended_deposit_accepts_8_rules_and_4_origins_and_refuses_the_next_entry() {
    use credentials_core::agent_secret::{MAX_SECRET_ORIGINS, MAX_SECRET_RULES};
    for (kind, key, cap) in [
        ("agent_api_key", "rules", MAX_SECRET_RULES),
        ("site_login", "origins", MAX_SECRET_ORIGINS),
    ] {
        for count in [cap, cap + 1] {
            let entries: Vec<Value> = (0..count)
                .map(|i| {
                    if key == "rules" {
                        json!({"host":format!("h{i}.test")})
                    } else {
                        json!(format!("https://h{i}.test"))
                    }
                })
                .collect();
            let params = extended_deposit_params(kind, json!({key: entries}));
            let parsed = parse("secret.deposit", &params);
            if count == cap {
                assert!(parsed.is_ok());
            } else {
                assert!(matches!(parsed, Err(SecretError::LimitExceeded)));
            }
        }
    }
}

#[test]
fn phone_program_only_deposit_requires_the_true_mark_in_place_of_every_scope_field() {
    let mut params = extended_deposit_params("agent_api_key", json!({"programs_only": true}));
    params.as_object_mut().unwrap().remove("location");
    let PhoneOperation::Deposit(deposit) = parse("secret.deposit", &params).unwrap() else {
        panic!("expected a deposit");
    };
    assert_eq!(deposit.scope, SecretScope::ProgramsOnly);

    let refused = |params| {
        assert!(matches!(
            parse("secret.deposit", &params),
            Err(SecretError::InvalidParams)
        ));
    };
    let mut missing = params.clone();
    missing.as_object_mut().unwrap().remove("programs_only");
    refused(missing);
    for marker in [Value::Null, json!(false), json!("true"), json!(1)] {
        let mut wrong = params.clone();
        wrong["programs_only"] = marker;
        refused(wrong);
    }
    for field in [
        "host",
        "rules",
        "location",
        "path_prefix",
        "port",
        "origin",
        "origins",
        "program",
        "use",
        "targets",
    ] {
        let mut extra = params.clone();
        extra[field] = Value::Null;
        refused(extra);
    }
    let mut sudo = extended_deposit_params(
        "local_program",
        json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
    );
    assert!(parse("secret.deposit", &sudo).is_ok());
    sudo["programs_only"] = json!(true);
    refused(sudo);
}

#[tokio::test]
async fn phone_program_only_deposit_matches_recorded_aad_and_list_on_all_routes() {
    use credentials_core::agent_secret::{self, SecretMaterial};
    use credentials_core::federation::PhoneProof;
    use sha2::{Digest, Sha256};

    let mut params: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/program-secret-deposit-v1/deposit-aad.json"
    ))
    .unwrap();
    let recorded =
        include_str!("../../credentials-module/tests/fixtures/program-secret-deposit-v1/list.json");
    let (root, store) = rig("program-only-deposit");
    let set_enabled = |enabled| {
        store
            .set_secret_local_programs_audited(
                enabled,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
    };
    set_enabled(true);
    let member = params["member_id"].as_str().unwrap();
    store
        .set_federation_self_member_audited(member, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    assert_eq!(
        store.secret_desktop_list(|| 0).unwrap(),
        json!({"secrets": []})
    );
    store.ensure_secret_deposit_key().unwrap();

    let sender = credentials_core::kem::generate_key().unwrap();
    let (deposit_pub, _) = credentials_core::kem::public_half(&sender).unwrap();
    let signer = SigningKey::from_bytes((&[7; 32]).into()).unwrap();
    let approval_pub = signer.verifying_key().to_encoded_point(false);
    let register = json!({
        "deposit_pub": hex_bytes(&deposit_pub),
        "approval_pub": hex_bytes(approval_pub.as_bytes()),
    });
    assert_eq!(
        phone_reply(&store, "secret.phone_keys_register", &register).await,
        json!({"status":"stored"})
    );
    let app = |method, params| {
        serve_with_pairing(
            Arc::clone(&store),
            ApproverDevice {
                class: ApproverClass::App,
                fingerprint: "22222222222222222222222222222222",
            },
            None,
            method,
            params,
            tokio::time::Instant::now() + PHONE_OP_DEADLINE,
            async {
                Lookup::Found(ApproverPairing {
                    id: "pair-app".into(),
                    approval_key_fingerprint: Some(format!(
                        "{:x}",
                        Sha256::digest(approval_pub.as_bytes())
                    )),
                    phone_proof: PhoneProof::Unreported,
                })
            },
            None,
            None,
            None,
        )
    };
    assert!(matches!(
        app("secret.phone_keys_register", &register).await,
        PhoneAnswer::Reply(reply) if reply == json!({"status":"stored"})
    ));
    let list_args = json!({});
    let check_lists = |expected: Value| {
        let phone = phone_reply(&store, LIST_OP, &list_args);
        let app = app(LIST_OP, &list_args);
        let desktop = serve_trusted_desktop(Arc::clone(&store), LIST_OP, &list_args);
        async move {
            assert_eq!(phone.await, expected);
            for answer in [app.await, desktop.await] {
                let PhoneAnswer::Reply(reply) = answer else {
                    panic!("expected a list reply");
                };
                assert_eq!(reply, expected);
            }
        }
    };
    check_lists(json!({"secrets": [], "program_keys": true})).await;

    let aad_hex = params.as_object_mut().unwrap().remove("aad_hex").unwrap();
    let aad_hex = aad_hex.as_str().unwrap();
    let aad = hex(aad_hex, aad_hex.len() / 2).unwrap();
    let value = SecretMaterial::ApiKey(credentials_core::secret::Secret::new(b"k".to_vec()));
    let (enc, ciphertext) = credentials_core::kem::seal_auth(
        &sender,
        &store.secret_deposit_public_key().unwrap().public_key,
        agent_secret::deposit_plaintext(&value).expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    params["enc_b64url"] = json!(URL_SAFE_NO_PAD.encode(enc));
    params["ciphertext_b64url"] = json!(URL_SAFE_NO_PAD.encode(ciphertext));
    set_enabled(false);
    check_lists(json!({"secrets": []})).await;
    assert_eq!(
        phone_reply(&store, "secret.deposit", &params).await,
        json!({"error":{"code":"secret_local_programs_disabled","class":"permanent"}})
    );
    check_lists(json!({"secrets": []})).await;
    set_enabled(true);
    let stored = phone_reply(&store, "secret.deposit", &params).await;
    assert_eq!(stored["status"], "stored", "{stored}");
    let incarnation = stored["incarnation"].as_str().unwrap();
    assert_eq!(incarnation.len(), 32);
    assert!(incarnation
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    let mut sample: Value = serde_json::from_str(recorded).unwrap();
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        sample = phone_reply(&store, LIST_OP, &json!({})).await;
        sample["program_secrets"][0]["incarnation"] = json!("11111111111111111111111111111111");
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../credentials-module/tests/fixtures/program-secret-deposit-v1/list.json");
        std::fs::write(path, serde_json::to_string_pretty(&sample).unwrap() + "\n").unwrap();
    }
    sample["program_secrets"][0]["incarnation"] = json!(incarnation);
    check_lists(sample.clone()).await;
    assert_eq!(
        phone_reply(&store, "secret.deposit", &params).await,
        json!({"status":"already_stored"})
    );

    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let home = "fed-computer:44444444444444444444444444444444";
    conn.execute(
        "INSERT INTO settings(name,value,updated_at_ms) VALUES('secrets.home_member',?1,0)",
        [home],
    )
    .unwrap();
    check_lists(
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":home}}),
    )
    .await;
    conn.execute("UPDATE secret_permission_state SET mode='fleet'", [])
        .unwrap();
    sample["mode"] = json!("fleet");
    sample["catch_up"] = json!({"complete": false});
    check_lists(sample.clone()).await;
    set_enabled(false);
    sample.as_object_mut().unwrap().remove("program_keys");
    check_lists(sample).await;
}

#[test]
fn phone_local_program_deposit_key_set_is_closed() {
    let params = extended_deposit_params(
        "local_program",
        json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
    );
    assert!(parse("secret.deposit", &params).is_ok());
    for key in params.as_object().unwrap().keys() {
        let mut missing = params.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(
            matches!(
                parse("secret.deposit", &missing),
                Err(SecretError::InvalidParams)
            ),
            "missing {key}"
        );
    }
    for (key, value) in [
        ("origin", json!(null)),
        ("extra", json!(null)),
        ("use", json!("other_use")),
        ("targets", json!([{"user":"root","extra":null}])),
    ] {
        let mut changed = params.clone();
        changed[key] = value;
        assert!(matches!(
            parse("secret.deposit", &changed),
            Err(SecretError::InvalidParams)
        ));
    }
}

#[tokio::test]
async fn basic_auth_phone_location_grammar_preserves_transport_refusals() {
    let (_root, store) = rig("basic-location-grammar");
    let mut params = extended_deposit_params("agent_api_key", json!({"host":"x.test"}));
    params["location"] = json!(format!("authorization_basic:{}", "a".repeat(128)));
    assert!(parse("secret.deposit", &params).is_ok());
    for (user, limit) in [
        ("user:password".into(), false),
        (String::new(), false),
        ("a".repeat(129), true),
        ("usér".into(), false),
    ] {
        params["location"] = json!(format!("authorization_basic:{user}"));
        let polled = AtomicBool::new(false);
        let answer = serve_with_lookup(
            Arc::clone(&store),
            FP,
            Some("production"),
            "secret.deposit",
            &params,
            tokio::time::Instant::now() + PHONE_OP_DEADLINE,
            async {
                polled.store(true, Ordering::SeqCst);
                Some(paired())
            },
        )
        .await;
        if limit {
            assert!(
                matches!(answer, PhoneAnswer::Reply(ref reply) if reply == &json!({"error":{"code":"limit_exceeded","class":"context_overflow"}}))
            );
        } else {
            assert!(matches!(answer, PhoneAnswer::InvalidParams(_)));
        }
        assert!(!polled.load(Ordering::SeqCst));
    }
}

/// The phone app's Secrets page on a computer that was not the secrets home: an unregistered
/// phone registers, lists and adds a secret through the real phone parser and dispatch once
/// the vault has switched to fleet permissions, and is refused `secret_home_elsewhere` before.
#[tokio::test]
async fn an_unregistered_phone_registers_lists_and_deposits_on_a_remote_vault_after_the_switch() {
    use credentials_core::agent_secret::{self, SecretMaterial};
    let member = "fed-computer:22222222222222222222222222222222";
    let home = "fed-computer:44444444444444444444444444444444";
    let (root, store) = rig("fleet-page");
    store.ensure_secret_deposit_key().unwrap();
    store
        .set_federation_self_member_audited(member, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO settings(name,value,updated_at_ms) VALUES('secrets.home_member',?1,0)",
        [home],
    )
    .unwrap();
    let sender = credentials_core::kem::generate_key().unwrap();
    let (deposit_pub, _) = credentials_core::kem::public_half(&sender).unwrap();
    let signer = SigningKey::from_bytes((&[7; 32]).into()).unwrap();
    let register = json!({
        "deposit_pub":hex_bytes(&deposit_pub),
        "approval_pub":hex_bytes(signer.verifying_key().to_encoded_point(false).as_bytes()),
    });
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    let deposit_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let aad = agent_secret::deposit_aad(deposit_id, member, "token", &scope).unwrap();
    let material = SecretMaterial::ApiKey(credentials_core::secret::Secret::new(
        b"secret-canary-fixture".to_vec(),
    ));
    let (enc, ciphertext) = credentials_core::kem::seal_auth(
        &sender,
        &store.secret_deposit_public_key().unwrap().public_key,
        agent_secret::deposit_plaintext(&material).expose(),
        agent_secret::DEPOSIT_INFO,
        &aad,
    )
    .unwrap();
    let deposit = json!({
        "deposit_id":deposit_id, "member_id":member, "name":"token", "kind":"agent_api_key",
        "host":"x.test", "location":"authorization_bearer",
        "enc_b64url":URL_SAFE_NO_PAD.encode(enc), "ciphertext_b64url":URL_SAFE_NO_PAD.encode(ciphertext),
    });
    let elsewhere =
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":home}});
    let phone = format!("fed-phone:{FP}");
    // A phone that seals a recovery file is checked here, before the file is made.
    let file_key = || {
        let device = || ApproverDevice::from_harness(&phone).unwrap();
        let crate::federation::Lookup::Found(pairing) =
            crate::federation::ingress::decode_approver_pairing(&paired(), device())
        else {
            panic!("the phone is paired");
        };
        store.secret_approver_approval_key(device(), Some(&pairing), || true)
    };
    assert_eq!(file_key(), Err(elsewhere.clone()));
    for (method, params) in [
        ("secret.phone_keys_register", &register),
        ("secret.list", &json!({})),
        ("secret.deposit", &deposit),
    ] {
        assert_eq!(
            phone_reply(&store, method, params).await,
            elsewhere,
            "{method}"
        );
    }

    conn.execute("UPDATE secret_permission_state SET mode='fleet'", [])
        .unwrap();
    assert_eq!(
        phone_reply(&store, "secret.phone_keys_register", &register).await,
        json!({"status":"stored"})
    );
    assert!(file_key().is_ok());
    // The fleet-mode page: no secrets yet, and catch-up is not complete.
    assert_eq!(
        phone_reply(&store, "secret.list", &json!({})).await,
        json!({"mode":"fleet","catch_up":{"complete":false},"secrets":[]})
    );
    assert_eq!(
        phone_reply(&store, "secret.deposit", &deposit).await["status"],
        "stored"
    );
    let listed = phone_reply(&store, "secret.list", &json!({})).await;
    assert_eq!(listed["secrets"][0]["name"], "token", "{listed}");
}

#[tokio::test]
async fn phone_shown_list_only_retires_after_pairing_registration_and_role_admission() {
    use credentials_core::{
        agent_secret::SecretScope,
        store::fleet_records::ShownStatus,
        test_support::{fleet_records, secret_page},
    };

    const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const MACHINE: &str = "22222222222222222222222222222222";
    const TARGET: &str = "44444444444444444444444444444444";
    let (root, store) = rig("shown-list-admission");
    secret_page::switched(&store, FLEET, true);
    store
        .set_federation_self_member_audited(
            &format!("fed-computer:{MACHINE}"),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    };
    let signer = SigningKey::from_bytes((&[35; 32]).into()).unwrap();
    let input = secret_page::agent_grant_input(
        "000000000000000000000000000000cc",
        TARGET,
        "token",
        &scope,
        "agent_a",
        false,
        None,
    );
    let (key, bytes) = fleet_records::device_grant(input, FLEET, 10, 1000, &signer);
    credentials_core::fleet_record_guard::record_shown(&store, Some(MACHINE), &bytes, 20).unwrap();

    // The test route checks pairing before invoking the same page source as the daemon.
    let read = std::sync::atomic::AtomicUsize::new(0);
    let list = |found: bool, close_role: bool, status: ShownStatus| {
        let store = Arc::clone(&store);
        let db_path = root.join("store.db");
        let read = &read;
        let key = key.clone();
        async move {
            let source_store = Arc::clone(&store);
            serve_with_lookup_and_page(
                store,
                FP,
                Some("production"),
                LIST_OP,
                &json!({}),
                tokio::time::Instant::now() + PHONE_OP_DEADLINE,
                async {
                    Some(if found {
                        paired()
                    } else {
                        json!({"devices": []})
                    })
                },
                Some(Box::new(move || {
                    Box::pin(async move {
                        read.fetch_add(1, Ordering::SeqCst);
                        let shown_groups =
                            source_store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
                        assert_eq!(shown_groups.len(), 1);
                        if close_role {
                            let conn = rusqlite::Connection::open(db_path).unwrap();
                            conn.execute("UPDATE secret_permission_state SET mode='forwarded'", [])
                                .unwrap();
                        }
                        SecretPage {
                            machine: Some(MACHINE.into()),
                            shown_groups,
                            shown_statuses: BTreeMap::from([(key, status)]),
                            ..SecretPage::default()
                        }
                    })
                })),
            )
            .await
        }
    };
    assert_eq!(
        code(list(false, false, ShownStatus::Ended).await),
        "phone_not_registered"
    );
    assert_eq!(read.load(Ordering::SeqCst), 0);
    assert_eq!(
        code(list(true, false, ShownStatus::Ended).await),
        "phone_not_registered"
    );
    assert_eq!(read.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.fleet_shown_groups(Some(MACHINE), 20).unwrap().len(),
        1
    );

    let conn = rusqlite::Connection::open(root.join("store.db")).unwrap();
    let home = format!("fed-computer:{TARGET}");
    conn.execute(
        "INSERT INTO settings(name,value,updated_at_ms) VALUES('secrets.home_member',?1,0)",
        [&home],
    )
    .unwrap();
    let PhoneAnswer::Reply(refusal) = list(true, true, ShownStatus::Ended).await else {
        panic!("expected home refusal");
    };
    assert_eq!(
        refusal,
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":home}})
    );
    conn.execute("UPDATE secret_permission_state SET mode='fleet'", [])
        .unwrap();
    assert_eq!(
        store.fleet_shown_groups(Some(MACHINE), 20).unwrap().len(),
        1
    );

    let sender = credentials_core::kem::generate_key().unwrap();
    let (deposit, _) = credentials_core::kem::public_half(&sender).unwrap();
    let register = json!({"deposit_pub": hex_bytes(&deposit),
        "approval_pub": hex_bytes(signer.verifying_key().to_encoded_point(false).as_bytes())});
    assert_eq!(
        phone_reply(&store, "secret.phone_keys_register", &register).await,
        json!({"status":"stored"})
    );
    let paired_fingerprint = "55555555555555555555555555555555";
    let PhoneAnswer::Reply(applied) =
        list(true, false, ShownStatus::Applied(paired_fingerprint.into())).await
    else {
        panic!("expected a list reply");
    };
    assert_eq!(
        applied["shown_grants"][0],
        json!({
            "computer":format!("fed-computer:{paired_fingerprint}"), "name":"token", "can_revoke":true,
            "grant":{"grant_id":key.id, "record_digest":key.digest, "state":"live",
                     "duration":"permanent", "holder":{"kind":"agent", "agent_id":"agent_a", "workers":false}}
        })
    );
    // Fail at commit, after the list has selected the ended candidate for retirement.
    // Neither the updated phone observation nor the in-memory removal may survive.
    let before = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(
        conn.execute("UPDATE secret_phone_observations SET observed_at_ms=0", [])
            .unwrap(),
        1
    );
    conn.execute_batch(
        "CREATE TABLE parent (id INTEGER PRIMARY KEY);
         CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_list_commit AFTER UPDATE ON secret_phone_observations
         BEGIN INSERT INTO child VALUES (1); END;",
    )
    .unwrap();
    assert_eq!(
        code(list(true, false, ShownStatus::Ended).await),
        "store_error"
    );
    let after = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
    assert_eq!(after.len(), 1, "a failed list must not retire a candidate");
    assert!(after[0].same_candidates(&before[0]));
    let observed = || {
        let query = "SELECT observed_at_ms FROM secret_phone_observations";
        conn.query_row(query, [], |r| r.get::<_, i64>(0)).unwrap()
    };
    assert_eq!(observed(), 0);
    conn.execute_batch("DROP TRIGGER fail_list_commit").unwrap();
    let PhoneAnswer::Reply(page) = list(true, false, ShownStatus::Ended).await else {
        panic!("expected list reply");
    };
    assert_eq!(page["mode"], "fleet");
    assert!(observed() > 0);
    assert!(page.get("shown_grants").is_none());
    assert!(store
        .fleet_shown_groups(Some(MACHINE), 20)
        .unwrap()
        .is_empty());
}

#[test]
fn trimming_keeps_a_waiting_revocation_before_an_earlier_unpressed_row() {
    let rows = json!([
        {"computer":"one", "name":"a", "grant":{"state":"live"}, "can_revoke":true},
        {"computer":"two", "name":"b", "grant":{"state":"live","removing":true,
          "removing_since_ms":20}, "can_revoke":false},
    ]);
    let full = json!({"mode":"fleet", "secrets":[{"name":"checked"}], "shown_grants": rows});
    let mut fitted = full.clone();
    fit_shown_grants(&mut fitted, wrapped_page_len(&full), wrapped_page_len);
    assert_eq!(fitted, full);
    let mut preferred = full.clone();
    preferred["shown_grants"] = json!([rows[1]]);
    fit_shown_grants(&mut fitted, wrapped_page_len(&preferred), wrapped_page_len);
    assert_eq!(fitted, preferred);
    assert!(fitted.get("shown_grants_incomplete").is_none());
}

#[test]
fn shown_reply_fits_exactly_at_the_frame_body_limit_but_not_one_byte_over() {
    let rows = json!([
        {"computer":"fed-computer:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "name":"café\\first\"",
         "grant":{"state":"live"}, "can_revoke":true},
        {"computer":"fed-computer:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "name":"茶\\last\"",
         "grant":{"state":"live"}, "can_revoke":false},
    ]);
    let wire_len = |page: &Value| serde_json::to_vec(&crate::wrap_result(page)).unwrap().len();
    let mut reply = json!({"mode":"fleet", "secrets":[{"name":"résumé\\\"", "checked":""}],
                          "shown_grants": rows});
    assert_eq!(SECRET_LIST_BODY_LIMIT, 4_194_283);
    let checked = "x".repeat(4_194_283 - wire_len(&reply));
    reply["secrets"][0]["checked"] = json!(checked);
    assert_eq!(wire_len(&reply), 4_194_283);
    assert_eq!(limit_shown_grants(reply.clone()), reply);

    reply["secrets"][0]["checked"] = json!(checked + "x");
    assert_eq!(wire_len(&reply), 4_194_284);
    let checked_secrets = reply["secrets"].clone();
    let fitted = limit_shown_grants(reply);
    assert_eq!(fitted["shown_grants"], json!([rows[0]]));
    assert_eq!(fitted["secrets"], checked_secrets);

    let base = json!({"mode":"fleet", "secrets":[{"name":"checked"}]});
    let mut small = base.clone();
    small["shown_grants"] = rows;
    fit_shown_grants(&mut small, wire_len(&base), wrapped_page_len);
    assert_eq!(small, base);
    let mut no_eligible = base.clone();
    fit_shown_grants(&mut no_eligible, 0, |_| {
        panic!("the checked page must not be sized")
    });
    assert_eq!(no_eligible, base);
}
