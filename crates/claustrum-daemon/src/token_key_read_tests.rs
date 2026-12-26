use super::*;
use credentials_core::store::TokenKeyWriteMode;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use p256::{
    ecdsa::SigningKey,
    pkcs8::{EncodePrivateKey, LineEnding},
};
use read_surface::{GetOutcome, GetResult, ReadError};
use serde_json::Value;
use std::sync::atomic::{AtomicI64, Ordering};

const ID: &str = "tokenkey:appstoreconnect";
const ISSUER: &str = "00000000-0000-0000-0000-000000000001";
const KEY_ID: &str = "FIXTURE001";
const NOW: i64 = 20_000_123;

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&[42; 32]).unwrap()
}

fn field_set() -> Vec<u8> {
    let pem = signing_key().to_pkcs8_pem(LineEnding::LF).unwrap();
    serde_json::to_vec(&json!({"issuer_id": ISSUER, "key_id": KEY_ID, "private_key": pem.as_str()}))
        .unwrap()
}

fn put(store: &EncryptedStore, replace: bool) -> String {
    store
        .store_token_key_audited(
            ID,
            field_set(),
            &[],
            &["connector".into()],
            if replace { TokenKeyWriteMode::Replace } else { TokenKeyWriteMode::Create { media: None } },
            "fixture",
            credentials_core::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap()
        .0
}

fn grant(store: &EncryptedStore, principal: &str, operation: GrantOperation) {
    store
        .create_read_grant_audited(
            "reserved",
            principal,
            SelectorKind::Category,
            "connector",
            operation,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
}

fn grant_crypto(store: &EncryptedStore, id: &str) {
    for operation in [
        GrantOperation::Sign,
        GrantOperation::Seal,
        GrantOperation::Open,
    ] {
        store
            .create_read_grant_audited(
                "reserved",
                "reader",
                SelectorKind::Exact,
                id,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }
}

fn handle(store: &EncryptedStore, id: &str) -> String {
    let handle = credentials_core::store::mint_handle().unwrap();
    store
        .put_handle_hash(&handle.hash, id, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    handle.raw
}

struct Rig {
    surface: Arc<ReadSurface>,
    admin: Arc<admin_surface::AdminSurface>,
    store: Arc<EncryptedStore>,
    now: Arc<AtomicI64>,
}

fn rig() -> Rig {
    let (_, admin, store) = scoped_rig(144);
    let now = Arc::new(AtomicI64::new(NOW));
    let clock = now.clone();
    let engine = RefreshEngine::new(
        store.clone(),
        Vec::new(),
        Arc::new(crate::test_support::NoHttp),
    )
    .with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
    let surface = Arc::new(ReadSurface::new(
        Arc::new(engine),
        FetchLimiter::new(Caps::default()),
    ));
    put(&store, false);
    grant(&store, "reader", GrantOperation::Read);
    Rig {
        surface,
        admin,
        store,
        now,
    }
}

fn got(outcome: GetOutcome) -> GetResult {
    let GetOutcome::Ok(reply) = outcome else {
        panic!("expected a token")
    };
    reply
}

fn refused(outcome: GetOutcome) -> ReadError {
    let GetOutcome::Err { error } = outcome else {
        panic!("expected a vault refusal")
    };
    error.code
}

fn verify_jwt(reply: &GetResult, expected_scope: Option<&[&str]>, now: i64) {
    let jwt = std::str::from_utf8(&reply.payload).unwrap();
    let parts: Vec<_> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let public = signing_key().verifying_key().to_encoded_point(false);
    let verifier = ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_FIXED,
        public.as_bytes(),
    );
    assert!(verifier
        .verify(signing_input.as_bytes(), &signature)
        .is_ok());
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert!(header == json!({"alg": "ES256", "kid": KEY_ID, "typ": "JWT"}));
    let iat = now / 1000;
    let mut expected =
        json!({"iss": ISSUER, "iat": iat, "exp": iat + 1140, "aud": "appstoreconnect-v1"});
    if let Some(scope) = expected_scope {
        expected["scope"] = json!(scope);
    }
    assert!(claims == expected);
    assert_eq!(reply.expires_at_ms, Some((iat + 1140) * 1000));
}

#[test]
fn token_key_scope_boundaries() {
    let accepts = |scope| {
        serde_json::from_value::<read_surface::GetScopedParams>(
            json!({"credential_id": ID, "scope": scope}),
        )
        .is_ok()
    };
    assert!(accepts(json!(["GET /apps"])));
    assert!(!accepts(json!([])));
    let mut entries: Vec<_> = (0..16).map(|i| format!("GET /apps/{i}")).collect();
    assert!(accepts(json!(entries)));
    entries.push("GET /apps/16".into());
    assert!(!accepts(json!(entries)));
    assert!(accepts(json!([format!("GET /{}", "x".repeat(507))])));
    assert!(!accepts(json!([format!("GET /{}", "x".repeat(508))])));
    for invalid in [
        json!(null),
        json!([null]),
        json!(["GET /x", "GET /x"]),
        json!(["HEAD /x"]),
        json!(["GET /x?q=1"]),
    ] {
        assert!(!accepts(invalid));
    }
}

#[tokio::test]
async fn token_key_serves_verified_jwts_and_audits_each_read_path() {
    let Rig {
        surface,
        store,
        now,
        ..
    } = rig();
    let caller = federation::ingress::ScopedCaller::hand_only(Some(reserved("reader")));
    let scoped =
        |scope| serde_json::from_value(json!({"credential_id": ID, "scope": scope})).unwrap();
    let unscoped = serde_json::from_value(json!({"credential_id": ID})).unwrap();
    let connector_version = crate::connectors::list(&store, 0).unwrap().0["version"].clone();
    let reply = got(surface.get_scoped(&caller, &unscoped).await);
    verify_jwt(&reply, None, NOW);
    let debug = format!("{reply:?}");
    assert!(debug.contains(&format!("payload_len: {}", reply.payload.len())));
    assert!(!debug.contains(std::str::from_utf8(&reply.payload).unwrap()));
    assert!(!debug.contains(&format!("{:?}", reply.payload)));
    let mut wire = serde_json::to_value(&reply).unwrap();
    wire["payload"] = json!("<jwt>");
    let provider = &credentials_core::catalog::TOKEN_KEY_PROVIDERS[0];
    assert_eq!(
        wire,
        json!({"payload": "<jwt>", "expires_at_ms": 21_140_000,
        "record_version": 1, "credential_id": ID, "auth": {"header": "authorization", "scheme": "bearer"},
        "hosts": provider.hosts, "invalid_key": null})
    );

    let narrowed = got(surface
        .get_scoped(&caller, &scoped(json!(["POST /v1/builds", "GET /v1/apps"])))
        .await);
    verify_jwt(&narrowed, Some(&["GET /v1/apps", "POST /v1/builds"]), NOW);
    now.store(NOW + 1000, Ordering::SeqCst);
    let cached = got(surface
        .get_scoped(&caller, &scoped(json!(["GET /v1/apps", "POST /v1/builds"])))
        .await);
    assert!(cached.payload == narrowed.payload);
    assert_eq!(cached.expires_at_ms, narrowed.expires_at_ms);
    let mut scoped_wire = serde_json::to_value(&cached).unwrap();
    scoped_wire["payload"] = json!("<jwt>");
    pin_token_key_read_sample("scoped-read.json", json!({
        "method": OP_GET_SCOPED,
        "unscoped": {"params":{"credential_id":ID},"result":wire},
        "cached_narrowed": {"params":{"credential_id":ID,"scope":["POST /v1/builds","GET /v1/apps"]},"result":scoped_wire},
    }));

    let handle = handle(&store, ID);
    let params = read_surface::GetParams {
        handle: handle.clone(),
        min_ttl_ms: None,
        force_refresh: true,
    };
    let single = got(surface.get(0x10007, &params).await);
    verify_jwt(&single, None, NOW + 1000);
    assert!(single.scoped_descriptor.is_none());
    now.store(NOW + 2000, Ordering::SeqCst);
    let many = read_surface::GetManyParams {
        items: vec![params],
    };
    let batch = got(surface.get_many(8, &many).await.pop().unwrap());
    verify_jwt(&batch, None, NOW + 2000);
    assert!(batch.scoped_descriptor.is_none());
    let cached = got(surface
        .get_many(
            9,
            &read_surface::GetManyParams {
                items: vec![read_surface::GetParams {
                    handle,
                    min_ttl_ms: None,
                    force_refresh: false,
                }],
            },
        )
        .await
        .pop()
        .unwrap());
    assert!(cached.payload == batch.payload);
    assert_eq!(cached.expires_at_ms, batch.expires_at_ms);
    assert_eq!(store.meta(ID).unwrap().record_version, 1);
    assert_eq!(store.meta(ID).unwrap().token_ends_at_ms, None);
    assert_eq!(
        crate::connectors::list(&store, 0).unwrap().0["version"],
        connector_version
    );

    let audits: Vec<_> = store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|row| row.op == "token_key_mint")
        .collect();
    assert_eq!(audits.len(), 4);
    assert_eq!(
        audits
            .iter()
            .map(|row| row.actor.as_str())
            .collect::<Vec<_>>(),
        ["reader", "reader", "conn-7", "conn-8"]
    );
    assert_eq!(
        audits[1].credential_id.as_deref(),
        Some("tokenkey:appstoreconnect|scope:[\"GET /v1/apps\",\"POST /v1/builds\"]")
    );
}

fn pin_token_key_read_sample(filename: &str, mut sample: Value) {
    sample.sort_all_objects();
    let bytes = serde_json::to_string_pretty(&sample).unwrap() + "\n";
    assert!(!bytes.contains(ISSUER));
    assert!(!bytes.contains(KEY_ID));
    assert!(!bytes.contains("BEGIN PRIVATE KEY"));
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
        .join("tests/fixtures/token-key-v1").join(filename);
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, &bytes).unwrap();
    }
    assert!(std::fs::read_to_string(path).unwrap() == bytes, "{filename} drifted");
}

#[tokio::test]
async fn token_key_scope_grammar_precedes_admission_and_kind_follows_it() {
    let Rig {
        surface,
        admin,
        store,
        ..
    } = rig();
    let call = |principal, id: &str, scope| {
        deposit_cookie_frame(
            &surface,
            &admin,
            principal,
            OP_GET_SCOPED,
            json!({"credential_id": id, "scope": scope}),
        )
    };
    let mut cases = serde_json::Map::new();
    for (name, malformed) in [
        ("null_scope", json!(null)),
        ("query_in_scope", json!(["GET /x?q=do-not-echo"])),
        ("duplicate_scope", json!(["GET /x", "GET /x"])),
    ] {
        let frame = call(None, ID, malformed.clone()).await;
        assert_eq!(frame.header.ty, FrameType::Error);
        let body = deposit_cookie_body(&frame);
        assert_eq!(body["code"], "invalid_params");
        assert!(!body.to_string().contains("do-not-echo"));
        let sample_scope = if name == "query_in_scope" { json!(["GET /x?<query>"]) } else { malformed };
        cases.insert(name.to_owned(), json!({"frame":"Error","params":{"credential_id":ID,"scope":sample_scope},"body":body}));
    }

    const LOCAL: &str = "apikey:active";
    const REMOTE: &str = "oauth:anthropic:token-scope";
    store
        .set_categories_audited(
            LOCAL,
            credentials_core::store::SetCategoryMode::Set,
            &["connector".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    store
        .remote_add_audited(&credentials_core::federation::NewRemoteRecord {
            credential_id: REMOTE.into(),
            home_member: "fed-computer:aa11bb22cc33dd44ee55ff6600112233".into(),
            refresh_adapter: Some("anthropic".into()),
            home_version: 1,
            categories: vec!["connector".into()],
            detected_plan: None,
            provider_ids: Vec::new(),
            identity: Default::default(),
        })
        .unwrap();
    for id in [LOCAL, REMOTE] {
        let scope = json!(["GET /x"]);
        let denied = call(None, id, scope.clone()).await;
        assert_eq!(
            deposit_cookie_body(&denied)["result"]["error"]["code"],
            "not_found"
        );
        let allowed = call(Some(reserved("reader")), id, scope).await;
        assert_eq!(
            deposit_cookie_body(&allowed)["result"]["error"],
            json!({"code": "scope_unsupported", "class": "permanent"})
        );
        cases.insert(if id == LOCAL { "local_not_token_key" } else { "remote_copy" }.to_owned(),
            json!({"frame":"Response","params":{"credential_id":id,"scope":["GET /x"]},"body":deposit_cookie_body(&allowed)}));
    }
    let ttl = deposit_cookie_frame(&surface, &admin, Some(reserved("reader")), OP_GET_SCOPED,
        json!({"credential_id": ID,"min_ttl_ms":1_080_001})).await;
    let ttl_body = deposit_cookie_body(&ttl);
    assert_eq!(ttl_body["result"]["error"], json!({"code":"ttl_unsatisfiable","class":"context_overflow"}));
    cases.insert("ttl_unsatisfiable".into(), json!({"frame":"Response","params":{"credential_id":ID,"min_ttl_ms":1_080_001},"body":ttl_body}));
    pin_token_key_read_sample("scoped-refusals.json", json!({"method":OP_GET_SCOPED,"cases":cases}));
}

#[tokio::test]
async fn token_key_admitted_handle_batch_and_scoped_reads_refuse_the_replacement() {
    for operation in [OP_GET, OP_GET_MANY, OP_GET_SCOPED] {
        let Rig { surface, store, .. } = rig();
        let caller = federation::ingress::ScopedCaller::hand_only(Some(reserved("reader")));
        let params = read_surface::GetParams {
            handle: handle(&store, ID),
            min_ttl_ms: None,
            force_refresh: false,
        };
        let writer = store.clone();
        surface.set_incarnation_hook("admitted", move || {
            put(&writer, true);
        });
        let outcome = match operation {
            OP_GET => surface.get(7, &params).await,
            OP_GET_MANY => surface
                .get_many(
                    7,
                    &read_surface::GetManyParams {
                        items: vec![params],
                    },
                )
                .await
                .pop()
                .unwrap(),
            _ => {
                surface
                    .get_scoped(
                        &caller,
                        &serde_json::from_value(json!({"credential_id": ID})).unwrap(),
                    )
                    .await
            }
        };
        assert_eq!(refused(outcome), ReadError::NotFound, "{operation}");
        assert!(store
            .read_audit(None)
            .unwrap()
            .iter()
            .all(|row| row.op != "token_key_mint"));
    }
}

fn assert_no_field_set(value: &Value, fields: &[u8], operation: &str) {
    match value {
        Value::String(s) => {
            for marker in [ISSUER, KEY_ID, "-----BEGIN PRIVATE KEY-----", "private_key"] {
                assert!(
                    !s.contains(marker),
                    "{operation} returned a token-key field"
                );
            }
            for decoded in [STANDARD.decode(s), URL_SAFE_NO_PAD.decode(s)]
                .into_iter()
                .flatten()
            {
                assert!(
                    !decoded.windows(fields.len()).any(|window| window == fields),
                    "{operation} encoded the field set"
                );
            }
        }
        Value::Array(values) => {
            if let Some(bytes) = values
                .iter()
                .map(|value| u8::try_from(value.as_u64()?).ok())
                .collect::<Option<Vec<_>>>()
            {
                assert!(
                    !bytes.windows(fields.len()).any(|window| window == fields),
                    "{operation} returned the field set as bytes"
                );
            }
            for value in values {
                assert_no_field_set(value, fields, operation);
            }
        }
        Value::Object(object) => {
            assert!(
                !object.contains_key("private_key"),
                "{operation} returned the field set as an object"
            );
            for value in object.values() {
                assert_no_field_set(value, fields, operation);
            }
        }
        _ => {}
    }
}

fn open_params(id: &str) -> Value {
    json!({"credential_id": id, "enc_b64": STANDARD.encode([1; 32]), "ciphertext_b64": STANDARD.encode([1; 16]),
        "aad_b64": "", "info_b64": ""})
}

fn seal_params(id: &str) -> Value {
    let mut recipient = [0; 32];
    recipient[0] = 9;
    json!({"credential_id": id, "recipient_public_key_b64": STANDARD.encode(recipient),
        "plaintext_b64": "YQ==", "info_b64": "", "aad_b64": ""})
}

#[tokio::test]
async fn token_key_crypto_refusals_preserve_the_old_non_kem_refusals() {
    let Rig {
        surface,
        admin,
        store,
        ..
    } = rig();
    const ORDINARY: &str = "apikey:active";
    store
        .set_categories_audited(
            ORDINARY,
            credentials_core::store::SetCategoryMode::Set,
            &["connector".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    grant_crypto(&store, ID);
    grant_crypto(&store, ORDINARY);
    for (op, params, expected) in [
        (
            OP_SIGN,
            json!({"credential_id": ID, "payload_b64": "YQ=="}),
            "kind_not_signable",
        ),
        (
            OP_PUBLIC_KEY,
            json!({"credential_id": ID}),
            "kind_not_signable",
        ),
        (OP_OPEN, open_params(ID), "kind_not_signable"),
        (OP_SEAL, seal_params(ID), "kind_not_signable"),
        (OP_OPEN, open_params(ORDINARY), "kind_not_openable"),
        (OP_SEAL, seal_params(ORDINARY), "not_found"),
    ] {
        let frame =
            deposit_cookie_frame(&surface, &admin, Some(reserved("reader")), op, params).await;
        assert_eq!(
            deposit_cookie_body(&frame)["result"]["error"]["code"],
            expected,
            "{op}"
        );
    }
}

#[tokio::test]
async fn token_key_field_set_never_leaves_a_manifest_read_or_admin_reply() {
    let Rig {
        surface,
        admin,
        store,
        ..
    } = rig();
    let routes = Arc::new(RouteEpochs::default());
    bind_reserved_route(&surface, &admin, &routes, 7, 1, "reader", "alfonso").await;
    grant_crypto(&store, ID);
    let handle = handle(&store, ID);
    let fields = field_set();
    let (control, _control_rx) = mpsc::channel(1);
    let (route, mut replies) = mpsc::channel(8);
    let egress = Egress { control, route };
    let declared = manifest("claustrum", None);
    let reads = declared
        .provides
        .iter()
        .flat_map(|role| match role {
            ProviderRole::ManagementSurface { operations, .. } => operations.as_slice(),
            _ => &[],
        })
        .filter(|op| matches!(op.kind, ManagementOperationKind::Query));
    let mut verified_reads = 0;
    for (index, op) in reads.enumerate() {
        let method = op.name.as_str();
        let corr = u64::try_from(index).unwrap() + 1;
        let params = match method {
            OP_GET => json!({"handle": handle}),
            OP_GET_MANY => json!({"items": [{"handle": handle}]}),
            OP_OPEN => open_params(ID),
            OP_SEAL => seal_params(ID),
            OP_SIGN => json!({"credential_id": ID, "payload_b64": "YQ=="}),
            OP_LIST_SCOPED | OP_WATCH_SCOPED | "connectors.list" | "connectors.watch"
            | "login.providers" => json!({}),
            // These queries are not credential readers. Still exercise their dispatch
            // with a token-key id present, without granting unrelated capabilities.
            _ => json!({"credential_id": ID}),
        };
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            7,
            1,
            corr,
            serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
        )
        .unwrap();
        handle_frame(frame, &egress, &surface, &admin, &routes)
            .await
            .unwrap();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let frame = replies.recv().await.expect("route reply");
                assert_no_field_set(&deposit_cookie_body(&frame), &fields, method);
                if frame.header.corr == corr {
                    break frame;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{method} gave no reply"));
        let body = deposit_cookie_body(&frame);
        match method {
            OP_GET | OP_GET_SCOPED => assert!(
                body["result"]["payload"].is_array(),
                "{method} did not serve a token"
            ),
            OP_GET_MANY => assert!(
                body["results"][0]["payload"].is_array(),
                "batch did not serve a token"
            ),
            OP_SIGN | OP_PUBLIC_KEY | OP_OPEN | OP_SEAL => assert_eq!(
                body["result"]["error"]["code"], "kind_not_signable",
                "{method}"
            ),
            _ => {}
        }
        verified_reads += 1;
        let cancel = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Cancel,
            Flags::new(false, Priority::Interactive, false),
            7,
            1,
            corr,
            Vec::new(),
        )
        .unwrap();
        handle_frame(cancel, &egress, &surface, &admin, &routes)
            .await
            .unwrap();
    }
    assert!(verified_reads >= 10);

    use credentials_core::{admin_ops::apply, AdminOpBody, ADMIN_OP_SCHEMA_V2};
    let v = ADMIN_OP_SCHEMA_V2;
    // Both admin operations that derive bytes directly from an addressed credential
    // must refuse. Status projects metadata only; transfer cannot load this kind.
    for body in [
        AdminOpBody::OperatorSign {
            v,
            id: ID.into(),
            payload_b64: "YQ==".into(),
        },
        AdminOpBody::SigningPublicKey { v, id: ID.into() },
        AdminOpBody::Status { v },
        AdminOpBody::TransferSend {
            v,
            credential_id: ID.into(),
            to: "fed-computer:aa11bb22cc33dd44ee55ff6600112233".into(),
        },
    ] {
        let op = body.op_name();
        match apply(&store, body, "fixture", credentials_core::admin_approval::ApprovalContext::Exempt) {
            Ok(value) => assert_no_field_set(&value, &fields, op),
            Err(error) => assert_no_field_set(&json!(error.to_string()), &fields, op),
        }
    }
}
