use super::*;

const OLD_KEY: &str = "f05fcd1fe8d7be51";
const OLD_PUBLIC: &str = "7d34a4815fa6b982535e60af3bd9b49556816080f1641ff81d2b7c8ae8268a44";
const NEXT_KEY: &str = "65cf5c9b1de5d41f";
const NEXT_PUBLIC: &str = "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20";

/// The vault's own recorded requests and replies, read from the vault's repository.
fn samples() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/push-secret-v1/cases.json");
    let mut samples: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    serde_json::from_value(samples["cases"].take()).unwrap()
}

fn sample(name: &str) -> Value {
    samples()
        .into_iter()
        .find(|case| case["case"] == name)
        .unwrap_or_else(|| panic!("no recorded case {name}"))
}

fn reply(name: &str) -> Value {
    let case = sample(name);
    assert_eq!(case["frame"], "response", "{name}");
    case["reply"].clone()
}

fn next_key(created: bool) -> NextPushSenderKey {
    NextPushSenderKey {
        credential_id: "kem:mac-push:2".into(),
        key_id: NEXT_KEY.into(),
        public_key_hex: NEXT_PUBLIC.into(),
        created,
    }
}

#[test]
fn recorded_sender_key_replies_decode() {
    assert_eq!(
        decode_push_sender_keys_reply(reply("sender_keys_none")).unwrap(),
        []
    );
    assert_eq!(
        decode_push_sender_keys_reply(reply("sender_keys_old_one_without_root")).unwrap(),
        [
            PushSenderKey {
                credential_id: "kem:mac-push:2".into(),
                key_id: NEXT_KEY.into(),
                public_key_hex: NEXT_PUBLIC.into(),
                has_secret: true,
                created_at_ms: 1_786_536_000_000,
            },
            PushSenderKey {
                credential_id: "kem:mac-push:1".into(),
                key_id: OLD_KEY.into(),
                public_key_hex: OLD_PUBLIC.into(),
                has_secret: false,
                created_at_ms: 1_755_000_000_000,
            },
        ]
    );
    let left = decode_push_sender_keys_reply(reply("sender_keys_after_retirement")).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].credential_id, "kem:mac-push:2");

    for (name, created) in [
        ("next_makes_a_key", true),
        ("next_again_returns_the_same_key", false),
    ] {
        assert_eq!(
            decode_push_sender_key_next_reply(reply(name)).unwrap(),
            next_key(created)
        );
    }
    for (name, outcome) in [
        ("retire_older", SenderKeyRetirement::Retired),
        ("retire_again_absent", SenderKeyRetirement::Absent),
        ("retire_unknown_absent", SenderKeyRetirement::Absent),
    ] {
        assert_eq!(
            decode_push_sender_key_retire_reply(reply(name)).unwrap(),
            outcome
        );
    }
}

/// Every recorded refusal of the operations this client has, in both kinds of frame.
#[test]
fn recorded_refusals_have_their_class_code_and_typed_form() {
    let mut seen = 0;
    for case in samples() {
        let name = case["case"].as_str().unwrap();
        let reply = case["reply"].clone();
        let method = case["request"]["method"].as_str().unwrap();
        if case["frame"] == "error" {
            if method != "push.secrets_read" {
                let bytes = serde_json::to_vec(&reply).unwrap();
                let error = decode_established_route_wire_error(Flags(0), &bytes);
                assert_eq!(error.class, CredentialErrorClass::Unclassified, "{name}");
                assert_eq!(error.code(), "invalid_params", "{name}");
                assert_eq!(error.refusal(), None, "{name}");
                seen += 1;
            }
            continue;
        }
        if reply["result"].get("error").is_none() {
            continue;
        }
        let error = match method {
            "credential.seal" => decode_seal_reply(reply).unwrap_err(),
            "push.sender_keys_read" => decode_push_sender_keys_reply(reply).unwrap_err(),
            "push.sender_key_next" => decode_push_sender_key_next_reply(reply).unwrap_err(),
            "push.sender_key_retire" => decode_push_sender_key_retire_reply(reply).unwrap_err(),
            _ => continue,
        };
        let (class, refusal) = match name {
            "seal_unknown_secret" => (
                CredentialErrorClass::Permanent,
                Some(VaultRefusal::PushSecretUnknown),
            ),
            "retire_newest_in_use" => (
                CredentialErrorClass::Permanent,
                Some(VaultRefusal::PushKeyInUse),
            ),
            _ => (CredentialErrorClass::CredentialAbsent, None),
        };
        assert_eq!((error.class, error.refusal()), (class, refusal), "{name}");
        assert!(!error.retryable(), "{name}");
        seen += 1;
    }
    assert_eq!(seen, 8, "the recorded refusals");
}

/// Only the vault's own permanent refusal gets a typed form, and it changes nothing else
/// about the error.
#[test]
fn a_typed_refusal_needs_the_vaults_answer_and_the_permanent_class() {
    use CredentialErrorClass as Class;
    let refused = |code: &str, class: Value| {
        decode_seal_reply(json!({"result": {"error": {"code": code, "class": class}}})).unwrap_err()
    };
    for (code, refusal) in [
        ("push_secret_unknown", Some(VaultRefusal::PushSecretUnknown)),
        ("push_key_in_use", Some(VaultRefusal::PushKeyInUse)),
        ("push_secret_unknown ", None),
        ("PUSH_KEY_IN_USE", None),
        ("invalid_recipient_key", None),
        ("corrupt", None),
    ] {
        let error = refused(code, json!("permanent"));
        assert_eq!(error.refusal(), refusal, "{code}");
        assert_eq!(error.class, Class::Permanent, "{code}");
        assert_eq!(error.code(), "credential_permanent", "{code}");
        assert_eq!(
            error.to_string(),
            format!("credential_permanent: credential service rejected the request: {code}")
        );
    }
    for code in ["push_secret_unknown", "push_key_in_use"] {
        for (class, expected, text) in [
            (
                json!("transient"),
                Class::Transient,
                format!("credential_transient: credential service rejected the request: {code}"),
            ),
            (
                json!("auth_required"),
                Class::AuthRequired,
                format!(
                    "credential_auth_required: credential service rejected the request: {code}"
                ),
            ),
            (
                json!("context_overflow"),
                Class::ContextOverflow,
                format!(
                    "credential_context_overflow: credential service rejected the request: {code}"
                ),
            ),
            (
                json!("future_class"),
                Class::Unclassified,
                format!("{code}: credential service returned an unclassified error"),
            ),
            (
                Value::Null,
                Class::Unclassified,
                format!("{code}: credential service returned an unclassified error"),
            ),
        ] {
            let error = refused(code, class);
            assert_eq!(error.refusal(), None, "{text}");
            assert_eq!(error.class, expected, "{text}");
            assert_eq!(error.to_string(), text);
        }
        // An error frame describes the route or the request, whatever its text says.
        let frame = json!({"code": code, "class": "permanent", "message": code});
        let frame = serde_json::to_vec(&frame).unwrap();
        for error in [
            decode_wire_error(&frame),
            decode_established_route_wire_error(Flags(0), &frame),
        ] {
            assert_eq!(error.refusal(), None);
            assert_eq!(error.class, Class::Unclassified);
            assert_eq!(error.code(), code);
            assert_eq!(error.to_string(), format!("{code}: {code}"));
        }
    }
    let absent = refused("not_found", json!("permanent"));
    assert_eq!(absent.refusal(), None);
    assert_eq!(
        absent.to_string(),
        "credential_absent: credential service rejected the request: not_found"
    );
}

type Refused = fn(Value) -> Option<CredentialErrorClass>;

const LIST: Refused = |v| decode_push_sender_keys_reply(v).err().map(|e| e.class);
const NEXT: Refused = |v| decode_push_sender_key_next_reply(v).err().map(|e| e.class);
const RETIRE: Refused = |v| {
    decode_push_sender_key_retire_reply(v)
        .err()
        .map(|e| e.class)
};

#[test]
fn sender_key_replies_need_every_member_and_ignore_unknown_ones() {
    let hex = |length: usize| json!("0".repeat(length));
    for (decode, name, row, members) in [
        (
            LIST,
            "sender_keys_old_one_without_root",
            "/result/keys/1",
            vec![
                ("credential_id", vec![json!(1), json!("")]),
                ("key_id", vec![json!(1), hex(16), hex(15), json!("")]),
                ("public_key", vec![json!(1), hex(64), hex(63)]),
                ("has_secret", vec![json!("true"), json!(1)]),
                (
                    "created_at_ms",
                    vec![json!("1755000000000"), json!(1.5), json!(true)],
                ),
            ],
        ),
        (
            NEXT,
            "next_makes_a_key",
            "/result",
            vec![
                ("credential_id", vec![json!(1), json!("")]),
                ("key_id", vec![json!(1), json!("65CF5C9B1DE5D41F")]),
                ("public_key", vec![json!(1), hex(64)]),
                ("created", vec![json!("true"), json!(1)]),
            ],
        ),
        (
            RETIRE,
            "retire_older",
            "/result",
            vec![("outcome", vec![json!(1), json!("removed"), json!("")])],
        ),
    ] {
        let mut extended = reply(name);
        extended["result"]["added_later"] = json!({"x": 1});
        extended.pointer_mut(row).unwrap()["added_later"] = json!([1]);
        assert_eq!(
            decode(extended),
            None,
            "{name}: unknown members are ignored"
        );
        for (member, wrong) in members {
            let mut missing = reply(name);
            let object = missing.pointer_mut(row).unwrap().as_object_mut().unwrap();
            assert!(object.remove(member).is_some(), "{name} {member}");
            let mut broken = vec![missing];
            for value in wrong.into_iter().chain([Value::Null]) {
                let mut reply = reply(name);
                reply.pointer_mut(row).unwrap()[member] = value;
                broken.push(reply);
            }
            for reply in broken {
                let class = decode(reply.clone());
                assert_eq!(
                    class,
                    Some(CredentialErrorClass::InvalidResponse),
                    "{reply}"
                );
            }
        }
    }
    for keys in [Value::Null, json!({}), json!([null]), json!("")] {
        let class = LIST(json!({"result": {"keys": keys}}));
        assert_eq!(class, Some(CredentialErrorClass::InvalidResponse));
    }
    assert_eq!(
        LIST(json!({"result": {}})),
        Some(CredentialErrorClass::InvalidResponse)
    );
}

/// The recorded seal requests, built from the raw bytes that a caller has.
fn seal_request(info: &'static [u8], phone: Option<SealPhone<'static>>) -> SealRequest<'static> {
    const RECIPIENT: [u8; 32] = [
        0x38, 0xab, 0x66, 0x4b, 0xd8, 0x6f, 0x77, 0xd7, 0xe6, 0x6b, 0xdd, 0x9a, 0xe0, 0x79, 0x29,
        0x13, 0xa9, 0x4f, 0xd8, 0xb3, 0x3a, 0x12, 0x60, 0x02, 0x7e, 0x4b, 0x46, 0xc1, 0xf4, 0x88,
        0x4c, 0x67,
    ];
    SealRequest {
        credential_id: "kem:mac-push:2",
        recipient_public_key: &RECIPIENT,
        info,
        aad: &[0x03, 0x49, 0x69, 0x89, 0x3a, 0x6e, 0x6d, 0x46, 0xf7],
        plaintext: b"text",
        phone,
    }
}

const V3_INFO: &[u8] = b"cortexkit-push-seal/v3/auth-psk";

#[test]
fn seal_sends_phone_in_lowercase_hex_and_only_when_it_is_set() {
    let phone = SealPhone {
        fingerprint: &[0x11; 16],
        psk_id: [0xbe, 0xbd, 0x89, 0x6f, 0x24, 0x2f, 0xe7, 0x68],
    };
    let with = credential_seal_request(seal_request(V3_INFO, Some(phone)));
    let without = credential_seal_request(seal_request(V3_INFO, None));
    assert_eq!(with, sample("seal_unknown_secret")["request"]);
    assert_eq!(without, sample("seal_v3_info_without_phone")["request"]);

    let bytes = |phone: &str| {
        format!(
            concat!(
                r#"{{"method":"credential.seal","params":{{"aad_b64":"A0lpiTpubUb3","#,
                r#""credential_id":"kem:mac-push:2","#,
                r#""info_b64":"Y29ydGV4a2l0LXB1c2gtc2VhbC92My9hdXRoLXBzaw==",{}"#,
                r#""plaintext_b64":"dGV4dA==","#,
                r#""recipient_public_key_b64":"OKtmS9hvd9fma92a4HkpE6lP2LM6EmACfktGwfSITGc="}}}}"#,
            ),
            phone
        )
    };
    assert_eq!(serde_json::to_string(&without).unwrap(), bytes(""));
    assert_eq!(
        serde_json::to_string(&with).unwrap(),
        bytes(concat!(
            r#""phone":{"fingerprint":"11111111111111111111111111111111","#,
            r#""psk_id":"bebd896f242fe768"},"#
        ))
    );
}

#[cfg(feature = "transport")]
mod calls {
    use super::*;

    type Reply = Result<Value, CredentialResolverError>;

    /// Answers in order and keeps the bytes of every request.
    #[derive(Clone, Default)]
    struct Vault {
        replies: Arc<Mutex<VecDeque<Reply>>>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl CredentialConsumerConnection for Vault {
        fn credential_request<'a>(
            &'a mut self,
            request: Value,
            operation: &'a str,
        ) -> CredentialResolverFuture<'a, Reply> {
            assert_eq!(request["method"], operation);
            let request = String::from_utf8(transport::encode_request(&request).unwrap()).unwrap();
            self.requests.lock().unwrap().push(request);
            let reply = self.replies.lock().unwrap().pop_front();
            Box::pin(async move { reply.expect("no reply is left") })
        }
    }

    impl CredentialConsumerConnector for Vault {
        fn connect<'a>(
            &'a self,
        ) -> CredentialResolverFuture<
            'a,
            Result<Box<dyn CredentialConsumerConnection>, CredentialResolverError>,
        > {
            Box::pin(async { Ok(Box::new(self.clone()) as Box<dyn CredentialConsumerConnection>) })
        }
    }

    fn resolver(replies: Vec<Reply>) -> (Vault, ClaustrumCredentialResolver) {
        let vault = Vault {
            replies: Arc::new(Mutex::new(replies.into())),
            ..Vault::default()
        };
        let target =
            LiveCredentialGetTarget::new(Arc::new(vault.clone()), CREDENTIAL_CALL_DEADLINE);
        let resolver = ClaustrumCredentialResolver::with_target(Arc::new(target), 2);
        (vault, resolver)
    }

    fn sent(vault: &Vault) -> Vec<String> {
        vault.requests.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn sender_key_operations_send_the_recorded_requests() {
        let (vault, resolver) = resolver(vec![
            Ok(reply("sender_keys_old_one_without_root")),
            Ok(reply("next_makes_a_key")),
            Ok(reply("retire_older")),
            Ok(reply("retire_newest_in_use")),
        ]);
        assert_eq!(resolver.push_sender_keys().await.unwrap().len(), 2);
        assert_eq!(
            resolver.push_sender_key_next().await.unwrap(),
            next_key(true)
        );
        assert_eq!(
            resolver.push_sender_key_retire("kem:mac-push:1").await,
            Ok(SenderKeyRetirement::Retired)
        );
        let in_use = resolver.push_sender_key_retire("kem:mac-push:2").await;
        assert_eq!(
            in_use.unwrap_err().refusal(),
            Some(VaultRefusal::PushKeyInUse)
        );
        let requests = sent(&vault);
        assert_eq!(
            requests,
            [
                r#"{"method":"push.sender_keys_read","params":{}}"#,
                r#"{"method":"push.sender_key_next","params":{}}"#,
                r#"{"method":"push.sender_key_retire","params":{"credential_id":"kem:mac-push:1"}}"#,
                r#"{"method":"push.sender_key_retire","params":{"credential_id":"kem:mac-push:2"}}"#,
            ]
        );
        for (name, request) in [
            "sender_keys_old_one_without_root",
            "next_makes_a_key",
            "retire_older",
            "retire_newest_in_use",
        ]
        .into_iter()
        .zip(&requests)
        {
            let request: Value = serde_json::from_str(request).unwrap();
            assert_eq!(request, sample(name)["request"], "{name}");
        }
    }

    /// The listing is repeated after a lost answer or a transient refusal. Making and
    /// retiring a key and sealing are not, though a second attempt would succeed.
    #[tokio::test(start_paused = true)]
    async fn only_the_list_of_sender_keys_is_retried() {
        let store_error =
            json!({"result": {"error": {"code": "store_error", "class": "transient"}}});
        for failure in [
            Ok(store_error),
            Err(CredentialResolverError::transport("the answer is lost")),
        ] {
            let after = |success: Value| resolver(vec![failure.clone(), Ok(success)]);

            let (vault, client) = after(reply("sender_keys_old_one_without_root"));
            assert_eq!(client.push_sender_keys().await.unwrap().len(), 2);
            assert_eq!(sent(&vault).len(), 2);

            let (vault, client) = after(reply("next_makes_a_key"));
            assert!(client.push_sender_key_next().await.unwrap_err().retryable());
            assert_eq!(sent(&vault).len(), 1);

            let (vault, client) = after(reply("retire_older"));
            let retired = client.push_sender_key_retire("kem:mac-push:1").await;
            assert!(retired.unwrap_err().retryable());
            assert_eq!(sent(&vault).len(), 1);

            let (vault, client) = after(json!({"result": {
                "enc_b64": base64::engine::general_purpose::STANDARD.encode([1; 32]),
                "ciphertext_b64": base64::engine::general_purpose::STANDARD.encode([1; 20]),
                "key_id": NEXT_KEY,
            }}));
            let phone = SealPhone {
                fingerprint: &[0x11; 16],
                psk_id: [1; 8],
            };
            let sealed = client.seal(seal_request(V3_INFO, Some(phone))).await;
            assert!(sealed.unwrap_err().retryable());
            assert_eq!(sent(&vault).len(), 1);
        }
    }

    #[tokio::test]
    async fn a_seal_with_an_unknown_secret_is_a_typed_refusal() {
        let (_, client) = resolver(vec![Ok(reply("seal_unknown_secret"))]);
        let phone = SealPhone {
            fingerprint: &[0x11; 16],
            psk_id: [1; 8],
        };
        let refused = client.seal(seal_request(V3_INFO, Some(phone))).await;
        assert_eq!(
            refused.unwrap_err().refusal(),
            Some(VaultRefusal::PushSecretUnknown)
        );
    }
}
