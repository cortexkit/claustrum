use super::*;
use crate::{
    operator_confirmation::{confirmed, StandIn},
    operator_op_tests::Rig,
    secret_phone,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use credentials_core::{
    admin_ops::ADMIN_OP_SCHEMA_V2,
    audit::{AuditCtx, AuditOp},
    enrollment::{enrollment_secret_hash, RequestedGrant, RequestedGrantSelector},
    store::{
        AccessRequestFiling, AccessRequestOutcome, GrantOperation, SecretHomeRole, SelectorKind,
    },
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subc_protocol::Principal;

const APPROVE: &str = "access.approve";
const REQUEST: &str = "operator.request";
const STATUS: &str = "operator.request_status";
const KEY: &str = "desktop-request_1";
const PHONE: &str = "11111111111111111111111111111111";
const HOME: &str = "fed-computer:22222222222222222222222222222222";

fn assert_frame(frame: Frame, kind: FrameType, body: Value) {
    assert_eq!(frame.header.ty, kind);
    assert_eq!(serde_json::from_slice::<Value>(&frame.body).unwrap(), body);
}

fn response(frame: Frame, result: Value) {
    assert_frame(frame, FrameType::Response, json!({"result":result}));
}

fn error(code: &str, class: &str) -> Value {
    json!({"error":{"code":code,"class":class}})
}

fn invalid_params_frame(frame: Frame) {
    assert_frame(
        frame,
        FrameType::Error,
        json!({"code":"invalid_params","message":"params not decodable: invalid secret params"}),
    );
}

fn set_confirm(rig: &Rig, enabled: bool) {
    rig.store
        .set_secret_desktop_confirm_audited(
            enabled,
            AuditCtx::admin(AuditOp::SecretDesktopConfirmSet),
        )
        .unwrap();
}

fn scalar<T: rusqlite::types::FromSql>(rig: &Rig, sql: &str) -> T {
    rig.db().query_row(sql, [], |row| row.get(0)).unwrap()
}

fn grant(selector: &str) -> Value {
    json!({"op":"admin.grant_create_v2","v":ADMIN_OP_SCHEMA_V2,
        "principal_kind":"reserved","principal_id":"fixture",
        "selector_kind":"exact","selector":selector,"operation":"read"})
}

fn enroll(rig: &Rig, name: &str) -> Value {
    let pending = rig
        .store
        .propose_enrollment(name, &enrollment_secret_hash(&"ab".repeat(32)).unwrap())
        .unwrap();
    json!({"op":"admin.enroll_approve","v":ADMIN_OP_SCHEMA_V2,
        "request_id":pending.request_id,"final_name":name})
}

fn seed(rig: &Rig, op: Value, at: i64) -> AccessRequestFiling {
    let AccessRequestOutcome::File(filing) = rig
        .store
        .request_access(KEY, &serde_json::from_value(op).unwrap(), || at)
        .unwrap()
    else {
        panic!("expected a request awaiting filing")
    };
    filing
}

fn envelope(filing: &AccessRequestFiling, fingerprint: &str, issued_at_ms: i64) -> Value {
    let statement = URL_SAFE_NO_PAD.decode(&filing.statement_b64url).unwrap();
    json!({"decision":"allow","device_fingerprint":fingerprint,"issued_at_ms":issued_at_ms,
        "request_id":filing.request_id,"statement_sha256":format!("{:x}", Sha256::digest(statement)),
        "v":"ck-vault-access-envelope/v1"})
}

fn canonical(mut envelope: Value) -> Vec<u8> {
    envelope.sort_all_objects();
    serde_json::to_vec(&envelope).unwrap()
}

fn desktop_params(envelope: Value) -> Value {
    json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(canonical(envelope))})
}

fn set_remote(rig: &Rig) {
    rig.store
        .set_federation_self_member_audited(
            "fed-computer:33333333333333333333333333333333",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    rig.store
        .set_secret_home_audited(Some(HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    assert!(matches!(
        rig.store.secret_home_role(),
        SecretHomeRole::Remote { .. }
    ));
}

#[test]
fn access_manifest_declares_each_route_with_its_kind() {
    let manifest = manifest("claustrum", None);
    let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
        panic!("expected the management surface");
    };
    for (name, kind) in [
        (REQUEST, ManagementOperationKind::Mutate),
        (APPROVE, ManagementOperationKind::Mutate),
        (STATUS, ManagementOperationKind::Query),
        ("enrollment.list", ManagementOperationKind::Query),
        ("login.providers", ManagementOperationKind::Query),
    ] {
        assert_eq!(
            operations
                .iter()
                .filter(|op| op.name == name)
                .map(|op| &op.kind)
                .collect::<Vec<_>>(),
            vec![&kind],
            "{name}"
        );
    }
}

#[test]
fn access_route_debug_omits_request_keys_and_envelopes() {
    for (method, key) in [(REQUEST, "request_key"), (APPROVE, "envelope_b64url")] {
        let request = ReadRequest {
            method: method.into(),
            params: json!({(key): "fixture-marker"}),
        };
        let debug = format!("{request:?}");
        assert!(debug.contains(method));
        assert!(!debug.contains("fixture-marker"));
    }
}

#[tokio::test]
async fn access_operator_routes_require_the_stamp_and_never_widen_via_operator_op() {
    let rig = Rig::new(vec![]);
    let grant = grant("apikey:openai");
    let enroll = enroll(&rig, "fixture-plugin");
    let status = json!({"request_id":"a".repeat(64)});
    set_confirm(&rig, true);
    for app in [None, Some("another-app")] {
        rig.bind(1, Principal::Direct, app, None).await;
        for (method, params) in [
            (REQUEST, json!({"request_key":KEY,"op":grant})),
            (STATUS, status.clone()),
            (APPROVE, json!({"envelope_b64url":"AA"})),
        ] {
            for params in [params, json!(false)] {
                let frame = rig.request(method, params).await;
                assert_operator_carrier_required(frame.header.ty, &frame.body, method);
            }
        }
    }
    rig.bind_desktop().await;
    for op in [grant, enroll] {
        response(
            rig.request(OP_OPERATOR_OP, op).await,
            json!({"error":{
                "code":"operator_op_not_allowed","class":"permanent",
                "message":"This operation is not available from the desktop app."
            }}),
        );
    }
    assert_eq!(scalar::<i64>(&rig, "SELECT count(*) FROM read_grants"), 0);
    assert_eq!(
        scalar::<i64>(&rig, "SELECT count(*) FROM enrolled_consumers"),
        0
    );
    assert_eq!(
        scalar::<i64>(&rig, "SELECT count(*) FROM access_requests"),
        0
    );
}

#[tokio::test]
async fn access_operator_request_checks_params_and_status_tracks_pending_expired_and_pruned() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let op = grant("apikey:openai");
    let params = json!({"request_key":KEY,"op":op});
    for bad in [
        json!({"request_key":KEY,"op":op,"extra":true}),
        json!({"request_key":"short","op":op}),
        json!({"request_key":KEY,"op":null}),
    ] {
        response(
            rig.request(REQUEST, bad).await,
            error("invalid_params", "permanent"),
        );
    }
    response(
        rig.request(REQUEST, params.clone()).await,
        error("no_approver", "transient"),
    );
    set_confirm(&rig, true);
    let mut sign = op.clone();
    sign["operation"] = json!("sign");
    response(
        rig.request(REQUEST, json!({"request_key":KEY,"op":sign}))
            .await,
        error("op_not_requestable", "permanent"),
    );
    let mut bad_version = op.clone();
    bad_version["v"] = json!(99);
    response(
        rig.request(REQUEST, json!({"request_key":KEY,"op":bad_version}))
            .await,
        error("op_version_unsupported", "permanent"),
    );
    let mut unenrolled = op.clone();
    unenrolled["principal_kind"] = json!("enrolled");
    response(
        rig.request(REQUEST, json!({"request_key":KEY,"op":unenrolled}))
            .await,
        error("principal_not_enrolled", "permanent"),
    );
    response(
        rig.request(
            REQUEST,
            json!({"request_key":KEY,"op":grant("signing:bus-leaf:1")}),
        )
        .await,
        error("bus_key_reserved", "permanent"),
    );

    // When no card is filed, the same key still refers to one committed, unfiled request.
    for _ in 0..2 {
        response(
            rig.request(REQUEST, params.clone()).await,
            error("card_unavailable", "transient"),
        );
    }
    response(
        rig.request(
            REQUEST,
            json!({"request_key":KEY,"op":grant("apikey:google")}),
        )
        .await,
        error("request_key_reused", "permanent"),
    );
    response(
        rig.request(REQUEST, json!({"request_key":"desktop-request_2","op":op}))
            .await,
        error("access_request_pending", "permanent"),
    );
    let (id, expires, card): (String, i64, String) = rig
        .db()
        .query_row(
            "SELECT request_id, expires_at_ms, card_state FROM access_requests",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(card, "unfiled");
    assert_eq!(scalar::<i64>(&rig, "SELECT count(*) FROM read_grants"), 0);
    let status = json!({"request_id":id});
    response(
        rig.request(STATUS, status.clone()).await,
        json!({"state":"pending","expires_at_ms":expires}),
    );
    response(
        rig.request(STATUS, json!({"request_id":id,"extra":0}))
            .await,
        error("invalid_params", "permanent"),
    );
    response(
        rig.request(STATUS, json!({"request_id":"a".repeat(64)}))
            .await,
        error("not_found", "permanent"),
    );

    let past = secret_phone::wall_now_ms() - 1;
    rig.db()
        .execute(
            "UPDATE access_requests SET created_at_ms=?1-5000, expires_at_ms=?1",
            [past],
        )
        .unwrap();
    response(
        rig.request(STATUS, status.clone()).await,
        json!({"state":"expired","expires_at_ms":past}),
    );
    assert_eq!(
        scalar::<String>(&rig, "SELECT state FROM access_requests"),
        "pending"
    );
    rig.store.sweep_access_requests(|| past).unwrap();
    rig.store
        .sweep_access_requests(|| past + 24 * 60 * 60 * 1000)
        .unwrap();
    response(
        rig.request(STATUS, status).await,
        error("not_found", "permanent"),
    );
}

#[tokio::test]
async fn access_approve_desktop_checks_exact_params_and_returns_approved_status() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    for params in [json!({}), json!({"envelope_b64url":"AA","card_ref":"card"})] {
        response(
            rig.request(APPROVE, params).await,
            error("not_found", "permanent"),
        );
    }
    set_confirm(&rig, true);
    rig.store
        .set_federation_self_member_audited(HOME, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    let stand = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    for params in [
        json!({}),
        json!({"envelope_b64url":"AA","card_ref":"card"}),
        json!({"envelope_b64url":"AA","signature_b64url":"AA"}),
        json!({"envelope_b64url":"AA","enrollment_token":null}),
    ] {
        invalid_params_frame(rig.request(APPROVE, params).await);
    }
    response(
        rig.request(APPROVE, json!({"envelope_b64url":"AA"})).await,
        error("approval_invalid", "permanent"),
    );
    let now = secret_phone::wall_now_ms();
    let request = seed(&rig, grant("apikey:openai"), now);
    let params = desktop_params(envelope(
        &request,
        HOME.strip_prefix("fed-computer:").unwrap(),
        now,
    ));
    let result = json!({"grant_created":true});
    assert!(stand.requests.lock().unwrap().is_empty());
    response(
        rig.request(APPROVE, params).await,
        json!({"state":"approved","request_id":request.request_id,"result":result}),
    );
    response(
        rig.request(STATUS, json!({"request_id":request.request_id}))
            .await,
        json!({"state":"approved","expires_at_ms":request.expires_at_ms,"result":result}),
    );
    assert_eq!(
        scalar::<i64>(&rig, "SELECT count(*) FROM secret_phone_keys"),
        0
    );
    let audit = rig.store.read_audit(None).unwrap();
    assert!(
        audit
            .iter()
            .any(|row| row.actor == format!("desktop_confirmed:{HOME}")
                && row.op == "access_approval")
    );
    assert_eq!(stand.requests.lock().unwrap().len(), 1);
}

#[test]
fn access_approve_queued_on_remote_rechecks_the_confirm_switch_before_role() {
    crate::operator_op_tests::single_blocking_worker().block_on(async {
        let rig = Rig::new(vec![]);
        rig.bind_desktop().await;
        set_remote(&rig);
        set_confirm(&rig, true);
        let params = json!({"envelope_b64url":"AA"});
        let elsewhere = json!({"error":{"code":"secret_home_elsewhere",
            "class":"permanent","remedy_member":HOME}});
        response(
            rig.request(APPROVE, params.clone()).await,
            elsewhere.clone(),
        );
        response(
            rig.request(
                REQUEST,
                json!({"request_key":KEY,"op":grant("apikey:openai")}),
            )
            .await,
            elsewhere,
        );

        let (entered, occupied) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            wait.blocking_recv().unwrap();
        });
        occupied.await.unwrap();
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            7,
            1,
            1,
            serde_json::to_vec(&json!({"method":APPROVE,"params":params})).unwrap(),
        )
        .unwrap();
        let (writer, mut replies) = mpsc::channel(1);
        let approve = dispatch_route_request(
            frame,
            &writer,
            &rig.surface,
            &rig.admin,
            rig.admin.route_caller(7),
            None,
        );
        tokio::pin!(approve);
        // Poll until the check of the switch waits for the occupied blocking pool.
        tokio::select! {
            biased;
            _ = &mut approve => panic!("the approval should be queued"),
            _ = std::future::ready(()) => {},
        }
        set_confirm(&rig, false);
        release.send(()).unwrap();
        blocker.await.unwrap();
        approve.await.unwrap();
        response(
            replies.recv().await.unwrap(),
            error("not_found", "permanent"),
        );
        response(
            rig.request(APPROVE, params).await,
            error("not_found", "permanent"),
        );
    });
}

fn paired() -> Value {
    json!({"devices":[{"class":"phone","fingerprint":PHONE,"pairing_id":"pair-A"}]})
}

fn register(rig: &Rig) -> SigningKey {
    let signer = SigningKey::from_slice(&[7; 32]).unwrap();
    let key = signer.verifying_key().to_encoded_point(false);
    rig.db().execute(
        "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms)
         VALUES (?1, 'pair-A', zeroblob(32), ?2, 0)", rusqlite::params![PHONE, key.as_bytes()],
    ).unwrap();
    signer
}

fn phone_params(envelope: Value, signer: &SigningKey) -> Value {
    let bytes = canonical(envelope);
    let signature: Signature = signer.sign(&bytes);
    json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(&bytes),
        "signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
}

async fn phone(rig: &Rig, params: Value, build: Option<&str>, lookup: Option<Value>) -> Frame {
    let answer = secret_phone::serve_with_lookup(
        Arc::clone(&rig.store),
        PHONE,
        build,
        APPROVE,
        &params,
        tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE,
        std::future::ready(lookup),
    )
    .await;
    let header = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        12,
        1,
        1,
        vec![],
    )
    .unwrap()
    .header;
    let (writer, mut frames) = mpsc::channel(1);
    send_phone_answer(&writer, header, answer).await.unwrap();
    let reply = frames.recv().await.unwrap();
    assert_eq!(
        (reply.header.channel, reply.header.epoch, reply.header.corr),
        (12, 1, 1)
    );
    reply
}

async fn approved_phone_build(rig: &Rig, params: Value) -> Frame {
    phone(rig, params, Some("production"), Some(paired())).await
}

#[tokio::test]
async fn access_approve_phone_refusal_frames_follow_attestation_pairing_and_role() {
    let rig = Rig::new(vec![]);
    let params = json!({"envelope_b64url":"AA","signature_b64url":"AQ"});
    for build in [None, Some("simulator"), Some("development")] {
        response(
            phone(&rig, params.clone(), build, None).await,
            error("phone_not_attested", "permanent"),
        );
    }
    for bad in [
        json!({"envelope_b64url":"AA"}),
        json!({"envelope_b64url":"AA","signature_b64url":"AQ","card_ref":"card"}),
    ] {
        invalid_params_frame(phone(&rig, bad, Some("production"), None).await);
    }
    response(
        phone(&rig, params.clone(), Some("production"), None).await,
        error("pairing_unavailable", "transient"),
    );
    response(
        approved_phone_build(&rig, params.clone()).await,
        error("phone_not_registered", "permanent"),
    );

    rig.bind_desktop().await;
    set_confirm(&rig, true);
    let desktop = json!({"envelope_b64url":"AA"});
    set_remote(&rig);
    let elsewhere =
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME}});
    response(
        phone(
            &rig,
            params.clone(),
            Some("production"),
            Some(json!({"devices":[]})),
        )
        .await,
        error("phone_not_registered", "permanent"),
    );
    response(
        approved_phone_build(&rig, params.clone()).await,
        elsewhere.clone(),
    );
    response(rig.request(APPROVE, desktop.clone()).await, elsewhere);
    rig.store
        .set_federation_self_member_audited(HOME, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    let incomplete = json!({"error":{"code":"remote_setup_incomplete","class":"permanent","remedy_member":HOME}});
    response(approved_phone_build(&rig, params).await, incomplete.clone());
    response(rig.request(APPROVE, desktop).await, incomplete.clone());
    response(
        rig.request(
            REQUEST,
            json!({"request_key":KEY,"op":grant("apikey:openai")}),
        )
        .await,
        incomplete,
    );
    assert_eq!(
        scalar::<i64>(&rig, "SELECT count(*) FROM secret_phone_observations"),
        0
    );
}

#[tokio::test]
async fn access_approve_phone_preserves_decision_and_operation_refusal_frames() {
    let rig = Rig::new(vec![]);
    rig.bind_desktop().await;
    let signer = register(&rig);
    let mut op = enroll(&rig, "fixture-proposal");
    op["final_name"] = json!("fixture-plugin");
    let now = secret_phone::wall_now_ms();
    let request = seed(&rig, op, now);
    let allow = envelope(&request, PHONE, now);
    let invalid = error("approval_invalid", "permanent");
    for (field, value) in [
        ("v", json!("ck-broker-action-envelope/v1")),
        ("decision", json!("decline")),
        ("statement_sha256", json!("a".repeat(64))),
        ("issued_at_ms", json!(now - 180_000)),
        ("request_id", json!("01ARZ3NDEKTSV4RRFFQ69G5FAV")),
        ("request_id", json!("A".repeat(64))),
        ("request_id", json!("a".repeat(64))),
    ] {
        let mut bad = allow.clone();
        bad[field] = value;
        response(
            approved_phone_build(&rig, phone_params(bad, &signer)).await,
            invalid.clone(),
        );
    }
    let wrong_key = SigningKey::from_slice(&[8; 32]).unwrap();
    response(
        approved_phone_build(&rig, phone_params(allow.clone(), &wrong_key)).await,
        invalid,
    );
    let status = json!({"request_id":request.request_id});
    response(
        rig.request(STATUS, status.clone()).await,
        json!({"state":"pending","expires_at_ms":request.expires_at_ms}),
    );

    rig.enroll("fixture-plugin");
    let refused = error("enrollment_name_in_use", "permanent");
    let params = phone_params(allow.clone(), &signer);
    response(
        approved_phone_build(&rig, params.clone()).await,
        refused.clone(),
    );
    response(approved_phone_build(&rig, params).await, refused);
    response(
        rig.request(STATUS, status).await,
        json!({"state":"failed",
        "expires_at_ms":request.expires_at_ms,"refusal":"enrollment_name_in_use"}),
    );
    let mut different = allow;
    different["issued_at_ms"] = json!(now + 1);
    response(
        approved_phone_build(&rig, phone_params(different, &signer)).await,
        error("already_decided", "permanent"),
    );
    assert_eq!(
        scalar::<i64>(&rig, "SELECT count(*) FROM secret_phone_observations"),
        0
    );

    // Break the store after admission to distinguish a transient failure from an invalid approval.
    rig.db()
        .execute("DROP TABLE secret_phone_keys", [])
        .unwrap();
    response(
        approved_phone_build(
            &rig,
            json!({"envelope_b64url":"AA","signature_b64url":"AQ"}),
        )
        .await,
        error("store_error", "transient"),
    );
}

#[tokio::test]
async fn access_approve_distinguishes_expired_requests_from_invalid_issue_times() {
    let now = secret_phone::wall_now_ms();
    for (created, code) in [
        (now - 59 * 60 * 1000, "approval_invalid"),
        (now - 61 * 60 * 1000, "expired"),
    ] {
        let rig = Rig::new(vec![]);
        let signer = register(&rig);
        let request = seed(&rig, grant("apikey:openai"), created);
        let allow = envelope(&request, PHONE, request.expires_at_ms);
        response(
            approved_phone_build(&rig, phone_params(allow, &signer)).await,
            error(code, "permanent"),
        );
        assert_eq!(
            scalar::<String>(&rig, "SELECT state FROM access_requests"),
            if code == "expired" {
                "expired"
            } else {
                "pending"
            }
        );
    }
}

#[tokio::test]
async fn access_approve_forwards_apply_and_preflight_refusals_unchanged() {
    for code in [
        "enrollment_name_has_grants",
        "principal_not_enrolled",
        "statement_changed",
        "not_found",
    ] {
        let rig = Rig::new(vec![]);
        let signer = register(&rig);
        let now = secret_phone::wall_now_ms();
        let mut op = if code == "principal_not_enrolled" {
            rig.enroll("fixture-plugin");
            let mut op = grant("apikey:openai");
            op["principal_kind"] = json!("enrolled");
            op["principal_id"] = json!("fixture-plugin");
            op
        } else {
            enroll(&rig, "fixture-plugin")
        };
        if code == "statement_changed" {
            op["grant_requested"] = json!(true);
        }
        let request = seed(&rig, op.clone(), now);
        match code {
            "enrollment_name_has_grants" => rig.store.create_read_grant_audited(
                "enrolled", "fixture-plugin", SelectorKind::Exact, "apikey:openai",
                GrantOperation::Read, AuditCtx::admin(AuditOp::GrantCreate),
            ).unwrap(),
            "principal_not_enrolled" => { rig.store.revoke_enrollment("fixture-plugin", "fixture").unwrap(); }
            "statement_changed" => {
                let grants = serde_json::to_string(&[RequestedGrant {
                    selector: RequestedGrantSelector::Exact("apikey:openai".into()), operation: GrantOperation::Read,
                }]).unwrap();
                rig.db().execute("UPDATE pending_enrollments SET requested_grants_json=?1 WHERE request_id=?2",
                    rusqlite::params![grants, op["request_id"].as_str().unwrap()]).unwrap();
            }
            "not_found" => rig.db().execute_batch(
                "CREATE TRIGGER refuse_apply AFTER UPDATE OF state ON access_requests
                 WHEN NEW.state='approved' BEGIN
                    UPDATE pending_enrollments SET state='denied' WHERE request_id=NEW.enrollment_request_id;
                 END;",
            ).unwrap(),
            _ => unreachable!(),
        }
        response(
            approved_phone_build(&rig, phone_params(envelope(&request, PHONE, now), &signer)).await,
            error(code, "permanent"),
        );
        assert_eq!(
            scalar::<String>(&rig, "SELECT state FROM access_requests"),
            "failed",
            "{code}"
        );
    }
}
