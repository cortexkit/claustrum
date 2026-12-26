use super::federation_fixture_support::{
    self as support, Held, Ledger, Reply, Responder, SharedCallosumStandIn,
};
use super::*;
use crate::usage_forwarder::{self, UsageForwarder};

const USAGE_ID: &str = "oauth:claude:synthetic";

fn usage_enrollment(store: &EncryptedStore) -> String {
    let secret = "c".repeat(64);
    let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
    let proposed = store.propose_enrollment("synthetic", &hash).unwrap();
    // Callers deliberately pre-provision enrolled:synthetic read grants; approval opts in.
    store
        .approve_enrollment_with_grants(&proposed.request_id, "synthetic", true, "operator")
        .unwrap();
    match store
        .poll_enrollment(&proposed.request_id, &secret)
        .unwrap()
    {
        credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
        other => panic!("expected enrollment token: {other:?}"),
    }
}

fn usage_seed(store: &EncryptedStore) {
    store
        .create(
            USAGE_ID,
            &VaultRecord::new_static(CredentialKind::ApiKey, "test", b"synthetic".to_vec(), None),
        )
        .unwrap();
}

fn usage_grant(
    store: &EncryptedStore,
    kind: &str,
    name: &str,
    selector_kind: SelectorKind,
    selector: &str,
    operation: GrantOperation,
) {
    store
        .create_read_grant_audited(
            kind,
            name,
            selector_kind,
            selector,
            operation,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap()
}

async fn usage_frame(
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    principal: Option<subc_protocol::Principal>,
    params: serde_json::Value,
) -> Frame {
    deposit_cookie_frame(surface, admin, principal, OP_USAGE_REPORT_SCOPED, params).await
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_status_auth_failure_and_usage_require_an_ungated_read_grant() {
    let reader = "route-gate-reader";
    for (method, params, accepted) in [
        (OP_STATUS, json!({"credential_id":USAGE_ID}), "ready"),
        (OP_REPORT_AUTH_FAILURE, json!({"credential_id":USAGE_ID,"record_version":1,"provider_status":401}), "accepted"),
        (OP_USAGE_REPORT_SCOPED, json!({"credential_id":USAGE_ID,"reading":{"observedAtMs":12,"provider":"claude","headers":{}}}), "accepted"),
    ] {
        let (surface, admin, store) = deposit_cookie_rig(201);
        usage_seed(&store);
        usage_grant(&store, "reserved", reader, SelectorKind::Exact, USAGE_ID, GrantOperation::Read);
        let conn = rusqlite::Connection::open(&store.db_path).unwrap();
        let mark = |provenance| assert_eq!(conn.execute("UPDATE read_grants SET provenance=?1 WHERE principal_id=?2", [provenance, reader]).unwrap(), 1);
        mark("card");
        let barrier = store.grant_revoke_barrier();
        barrier.arm();
        let first = barrier.bind("box_report").unwrap();
        let call = || deposit_cookie_frame(&surface, &admin, Some(reserved(reader)), method, params.clone());
        let audit = store.audit_tip().unwrap();
        let before = store.recent_auth_events(64).unwrap().len();
        let frame = call().await;
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(deposit_cookie_body(&frame), json!({"result":{"error":{"code":"grant_revocations_pending","class":"transient"}}}), "{method}");
        assert_eq!(store.audit_tip().unwrap(), audit);
        assert_eq!(store.recent_auth_events(64).unwrap().len(), before);
        assert!(surface.usage.pending().is_empty());

        barrier.drained(&first);
        let body = deposit_cookie_body(&call().await);
        assert_eq!(body["result"][accepted], true, "{method}: {body}");
        barrier.bind("box_report_next").unwrap();
        mark("operator");
        let start = tokio::time::Instant::now();
        let body = deposit_cookie_body(&call().await);
        assert_eq!(body["result"][accepted], true, "{method}: {body}");
        assert_eq!(tokio::time::Instant::now(), start);
    }
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_deposit_cookie_does_not_create_or_audit_while_closed() {
    let (surface, admin, store) = deposit_cookie_rig(201);
    deposit_cookie_grant(&store, "cerebellum", GrantOperation::Deposit);
    let conn = rusqlite::Connection::open(&store.db_path).unwrap();
    let mark = |provenance| assert_eq!(conn.execute("UPDATE read_grants SET provenance=?1 WHERE operation='deposit'", [provenance]).unwrap(), 1);
    mark("card");
    let barrier = store.grant_revoke_barrier();
    barrier.arm();
    let binding = barrier.bind("box_deposit").unwrap();
    let before = deposit_cookie_counts(&store);
    let call = |params| deposit_cookie_frame(&surface, &admin, deposit_cookie_principal(), OP_DEPOSIT_COOKIE, params);
    let frame = call(deposit_cookie_params()).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    assert_eq!(deposit_cookie_body(&frame), json!({"result":{"error":{"code":"grant_revocations_pending","class":"transient"}}}));
    assert_eq!(deposit_cookie_counts(&store), before);
    barrier.drained(&binding);
    assert_eq!(deposit_cookie_body(&call(deposit_cookie_params()).await)["result"]["outcome"], "created");

    barrier.bind("box_deposit_next").unwrap();
    mark("operator");
    let mut params = deposit_cookie_params();
    params["cookie"] = json!("session=replacement");
    let start = tokio::time::Instant::now();
    assert_eq!(deposit_cookie_body(&call(params).await)["result"]["outcome"], "replaced");
    assert_eq!(tokio::time::Instant::now(), start);
}

#[test]
fn usage_report_scoped_manifest_and_request_key_set_are_pinned() {
    let manifest = manifest("claustrum", None);
    let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else {
        panic!("management surface")
    };
    let op = operations
        .iter()
        .find(|op| op.name == OP_USAGE_REPORT_SCOPED)
        .expect("declared usage op");
    assert_eq!(op.kind, ManagementOperationKind::Query);
    for token in [None, Some("synthetic-token".into())] {
        let expected = if token.is_some() {
            vec!["credential_id", "reading", "enrollment_token"]
        } else {
            vec!["credential_id", "reading"]
        };
        assert_request_key_set(
            read_surface::UsageReportScopedParams {
                credential_id: USAGE_ID.into(),
                reading: json!({}),
                enrollment_token: token,
            },
            &expected,
            OP_USAGE_REPORT_SCOPED,
        );
    }
}

#[tokio::test]
async fn usage_report_scoped_granted_enrollment_queues_vouched_row_and_records_first_use_once() {
    let (surface, admin, store) = deposit_cookie_rig(201);
    usage_seed(&store);
    usage_grant(
        &store,
        "enrolled",
        "synthetic",
        SelectorKind::Exact,
        USAGE_ID,
        GrantOperation::Read,
    );
    let token = usage_enrollment(&store);
    let audit = store.read_audit(None).unwrap().len();
    let reading =
        json!({"observedAtMs": 12, "provider": "claude", "headers": {"arbitrary": "opaque"}});
    for _ in 0..2 {
        let frame = usage_frame(
            &surface,
            &admin,
            None,
            json!({
                "credential_id": USAGE_ID, "enrollment_token": token, "reading": reading,
            }),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Response);
        assert_eq!(
            deposit_cookie_body(&frame),
            json!({"result":{"accepted":true}})
        );
    }
    assert_eq!(
        surface.usage.pending(),
        vec![json!({
            "observedAtMs":12, "provider":"claude", "headers":{"arbitrary":"opaque"},
            "credentialId":USAGE_ID, "vouched":{"principal":"enrolled:synthetic", "credentialId":USAGE_ID},
        })]
    );
    assert_eq!(store.read_audit(None).unwrap().len(), audit);
    let events: Vec<_> = store
        .recent_auth_events(100)
        .unwrap()
        .into_iter()
        .filter(|event| event.kind == "scoped_first_use" && event.credential_id == USAGE_ID)
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].principal_kind.as_deref(), Some("enrolled"));
    assert_eq!(events[0].principal_id.as_deref(), Some("synthetic"));
    assert_eq!(events[0].detail.as_deref(), Some("read"));
}

#[tokio::test]
async fn usage_report_scoped_requires_a_record_even_with_an_exact_grant() {
    let (surface, admin, store) = deposit_cookie_rig(202);
    usage_grant(&store, "reserved", "usage", SelectorKind::Exact, USAGE_ID, GrantOperation::Read);
    let principal = Some(reserved("usage"));
    let params = json!({"credential_id": USAGE_ID, "reading": {}});
    let refused = usage_frame(&surface, &admin, principal.clone(), params.clone()).await;
    let missing = deposit_cookie_frame(&surface, &admin, principal.clone(), "credential.get_scoped",
        json!({"credential_id": USAGE_ID})).await;
    assert_eq!(refused.header.ty, FrameType::Response);
    assert_eq!(refused.body, missing.body);
    assert!(surface.usage.pending().is_empty());

    usage_seed(&store);
    let accepted = usage_frame(&surface, &admin, principal, params).await;
    assert_eq!(deposit_cookie_body(&accepted), json!({"result":{"accepted":true}}));
    assert_eq!(surface.usage.pending().len(), 1);
}

#[tokio::test]
async fn usage_report_scoped_category_grants_work_and_refusals_are_get_scoped_bytes() {
    let (surface, admin, store) = deposit_cookie_rig(202);
    usage_seed(&store);
    store
        .set_categories_audited(
            USAGE_ID,
            credentials_core::store::SetCategoryMode::Set,
            &["llm-provider".into()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    usage_grant(
        &store,
        "reserved",
        "reader",
        SelectorKind::Category,
        "llm-provider",
        GrantOperation::Read,
    );
    let principal = Some(reserved("reader"));
    let good = usage_frame(
        &surface,
        &admin,
        principal.clone(),
        json!({"credential_id":USAGE_ID,"reading":{}}),
    )
    .await;
    assert_eq!(
        deposit_cookie_body(&good),
        json!({"result":{"accepted":true}})
    );
    assert_eq!(
        surface.usage.pending()[0]["vouched"]["principal"],
        "reserved:reader"
    );
    for (who, id) in [
        (Some(reserved("ungranted")), USAGE_ID),
        (principal.clone(), "unknown"),
    ] {
        let report = usage_frame(
            &surface,
            &admin,
            who.clone(),
            json!({"credential_id":id,"reading":{}}),
        )
        .await;
        let get = deposit_cookie_frame(
            &surface,
            &admin,
            who,
            OP_GET_SCOPED,
            json!({"credential_id":id}),
        )
        .await;
        assert_eq!(report.body, get.body);
        assert_eq!(
            deposit_cookie_body(&report),
            json!({"result":{"error":{"code":"not_found","class":"permanent"}}})
        );
    }
    store
        .revoke_read_grant_audited(
            "reserved",
            "reader",
            SelectorKind::Category,
            "llm-provider",
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantRevoke),
        )
        .unwrap();
    let report = usage_frame(
        &surface,
        &admin,
        principal.clone(),
        json!({"credential_id":USAGE_ID,"reading":{}}),
    )
    .await;
    let get = deposit_cookie_frame(
        &surface,
        &admin,
        principal,
        OP_GET_SCOPED,
        json!({"credential_id":USAGE_ID}),
    )
    .await;
    assert_eq!(report.body, get.body);
    assert_eq!(surface.usage.pending().len(), 1);
}

#[tokio::test]
async fn usage_report_scoped_revoked_enrollment_never_falls_back_to_reserved_identity() {
    let (surface, admin, store) = deposit_cookie_rig(203);
    usage_seed(&store);
    usage_grant(
        &store,
        "enrolled",
        "synthetic",
        SelectorKind::Exact,
        USAGE_ID,
        GrantOperation::Read,
    );
    usage_grant(
        &store,
        "reserved",
        "reader",
        SelectorKind::Exact,
        USAGE_ID,
        GrantOperation::Read,
    );
    let token = usage_enrollment(&store);
    store.revoke_enrollment("synthetic", "operator").unwrap();
    let params = json!({"credential_id":USAGE_ID,"enrollment_token":token});
    let mut report_params = params.clone();
    report_params["reading"] = json!({});
    let report = usage_frame(&surface, &admin, Some(reserved("reader")), report_params).await;
    let get = deposit_cookie_frame(
        &surface,
        &admin,
        Some(reserved("reader")),
        OP_GET_SCOPED,
        params,
    )
    .await;
    assert_eq!(report.body, get.body);
    assert_eq!(
        deposit_cookie_body(&report)["result"]["error"]["code"],
        "not_found"
    );
    assert!(surface.usage.pending().is_empty());
}

#[tokio::test]
async fn usage_report_scoped_reading_accepts_15360_bytes_and_refuses_15361_and_invalid_shapes() {
    let (surface, admin, store) = deposit_cookie_rig(204);
    usage_seed(&store);
    usage_grant(
        &store,
        "reserved",
        "reader",
        SelectorKind::Exact,
        USAGE_ID,
        GrantOperation::Read,
    );
    let principal = Some(reserved("reader"));
    let reading = json!({"x": "a".repeat(15_352)});
    assert_eq!(serde_json::to_vec(&reading).unwrap().len(), 15_360);
    let good = usage_frame(
        &surface,
        &admin,
        principal.clone(),
        json!({"credential_id":USAGE_ID,"reading":reading}),
    )
    .await;
    assert_eq!(
        deposit_cookie_body(&good),
        json!({"result":{"accepted":true}})
    );
    let invalid = [
        json!({"x":"a".repeat(15_353)}),
        json!({"credentialId":null}),
        json!({"vouched":null}),
        json!([]),
        json!(null),
        json!(1),
        json!("object"),
    ];
    assert_eq!(serde_json::to_vec(&invalid[0]).unwrap().len(), 15_361);
    for reading in invalid {
        let refused = usage_frame(
            &surface,
            &admin,
            principal.clone(),
            json!({"credential_id":USAGE_ID,"reading":reading}),
        )
        .await;
        assert_eq!(refused.header.ty, FrameType::Error);
        assert_eq!(deposit_cookie_body(&refused)["code"], "invalid_params");
    }
    assert_eq!(surface.usage.pending().len(), 1);
}

#[test]
fn usage_report_scoped_insula_vectors_match_row_and_decode_ignored_reason() {
    use sha2::{Digest, Sha256};
    let root = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
        .join("tests/fixtures/insula/usage-observe-v1");
    let sums = std::fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    assert_eq!(sums.lines().count(), 9);
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        assert_eq!(
            format!(
                "{:x}",
                Sha256::digest(std::fs::read(root.join(name)).unwrap())
            ),
            sum,
            "{name}"
        );
    }
    let request: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join("claustrum-vouched-claude-request.json")).unwrap(),
    )
    .unwrap();
    let expected = &request["params"]["observations"][0];
    let mut reading = expected.as_object().unwrap().clone();
    reading.remove("credentialId");
    reading.remove("vouched");
    assert_eq!(
        usage_forwarder::vouched_row(reading, USAGE_ID, "enrolled", "synthetic"),
        *expected
    );
    let reply = usage_forwarder::decode_reply(
        serde_json::from_slice(
            &std::fs::read(root.join("claustrum-vouched-claude-reply.json")).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let queue = UsageForwarder::default();
    queue.record_reply(2, Some(reply));
    assert_eq!(
        queue.metrics(),
        json!({"usageForwardedRows":2,"usageDroppedRows":0,"usageIgnoredReasons":{"unknown_credential":1}})
    );
}

fn usage_row(id: &str, reading: serde_json::Value) -> serde_json::Value {
    usage_forwarder::vouched_row(
        reading.as_object().unwrap().clone(),
        id,
        "enrolled",
        "synthetic",
    )
}

#[test]
fn usage_report_scoped_queue_holds_256_credentials_and_evicts_only_on_the_257th() {
    let queue = UsageForwarder::default();
    enqueue_credentials(&queue, 0..256);
    assert_eq!(queue.pending().len(), 256);
    assert_eq!(queue.metrics()["usageDroppedRows"], 0);
    enqueue_credentials(&queue, 256..257);
    assert_eq!(queue.pending().len(), 256);
    assert_eq!(queue.pending()[0]["credentialId"], "credential-1");
    assert_eq!(queue.pending()[255]["credentialId"], "credential-256");
    assert_eq!(queue.metrics()["usageDroppedRows"], 1);
}

fn enqueue_credentials(queue: &UsageForwarder, ids: std::ops::Range<usize>) {
    for id in ids {
        queue.enqueue(usage_row(&format!("credential-{id}"), json!({})));
    }
}

/// Insula, taking every reading.
fn takes_everything() -> Reply {
    Reply::Handler(Responder(Arc::new(|params: serde_json::Value| {
        Box::pin(async move {
            let rows = params["observations"].as_array().unwrap().len();
            Reply::Ok(json!({"accepted":rows,"ignored":[]}))
        })
    })))
}

/// The credentials in each batch that insula received, in order.
fn batches(stand_in: &SharedCallosumStandIn) -> Vec<Vec<String>> {
    stand_in
        .ledger()
        .into_iter()
        .filter_map(|entry| match entry {
            Ledger::Request { target, params, .. } if target == "insula" => Some(
                params["observations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["credentialId"].as_str().unwrap().to_owned())
                    .collect(),
            ),
            _ => None,
        })
        .collect()
}

fn credentials(ids: std::ops::Range<usize>) -> Vec<String> {
    ids.map(|id| format!("credential-{id}")).collect()
}

/// Full batches go out without waiting for the cadence; the clock doesn't move here before
/// the incomplete one.
#[tokio::test(start_paused = true)]
async fn usage_report_scoped_burst_of_84_logins_arrives_whole_in_batches_of_16() {
    let root = support::temp_root("usage-burst");
    let stand_in = SharedCallosumStandIn::start(&root).await;
    stand_in.answer(support::TARGET_MODULE, "usage.observe", takes_everything());
    let client = federation::OutboundClient::for_daemon(
        stand_in.connection_file(),
        "claustrum",
        Some("usage-nonce"),
    );
    let queue = Arc::new(UsageForwarder::default());
    let _guard = AbortOnDrop(Arc::clone(&queue).spawn(client));
    enqueue_credentials(&queue, 0..15);
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(queue.pending().len(), 15, "one short of a batch still waits");

    enqueue_credentials(&queue, 15..84);
    support::wait_until(|| queue.metrics()["usageForwardedRows"] == 80).await;
    assert_eq!(queue.pending().len(), 4);
    tokio::time::advance(usage_forwarder::USAGE_FLUSH_INTERVAL).await;
    support::wait_until(|| queue.metrics()["usageForwardedRows"] == 84).await;
    assert_eq!(
        batches(&stand_in),
        [0..16, 16..32, 32..48, 48..64, 64..80, 80..84].map(credentials)
    );
    assert_eq!(queue.metrics()["usageDroppedRows"], 0);
}

/// An unreachable insula costs one batch per try. The readings behind it wait, newer ones
/// replace them, and they all arrive when it is back.
#[tokio::test(start_paused = true)]
async fn usage_report_scoped_keeps_the_rest_of_the_queue_while_insula_is_away() {
    let root = support::temp_root("usage-away");
    let stand_in = SharedCallosumStandIn::start(&root).await;
    let held = Held::new();
    stand_in.answer(support::TARGET_MODULE, "usage.observe", Reply::Hold(held.clone()));
    let client = federation::OutboundClient::for_daemon(
        stand_in.connection_file(),
        "claustrum",
        Some("usage-nonce"),
    );
    let queue = Arc::new(UsageForwarder::default());
    enqueue_credentials(&queue, 0..40);
    let _guard = AbortOnDrop(Arc::clone(&queue).spawn(client));
    support::wait_for_signal(held.arrived()).await;
    tokio::time::advance(usage_forwarder::USAGE_DELIVERY_DEADLINE).await;
    support::wait_until(|| queue.metrics()["usageDroppedRows"] == 16).await;
    assert_eq!(queue.pending().len(), 24);

    // More readings start no further try before the cadence does.
    stand_in.answer(support::TARGET_MODULE, "usage.observe", takes_everything());
    queue.enqueue(usage_row("credential-20", json!({"observedAtMs":2})));
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(batches(&stand_in).len(), 1);
    assert_eq!(queue.metrics()["usageDroppedRows"], 17, "the replaced reading");

    let left = usage_forwarder::USAGE_FLUSH_INTERVAL - usage_forwarder::USAGE_DELIVERY_DEADLINE;
    tokio::time::advance(left).await;
    support::wait_until(|| queue.metrics()["usageForwardedRows"] == 24).await;
    let sent = batches(&stand_in);
    assert_eq!(sent.iter().map(Vec::len).collect::<Vec<_>>(), [16, 16, 8]);
    assert_eq!(sent[0], credentials(0..16));
    let mut arrived = sent[1..].concat();
    assert_eq!(arrived.pop().unwrap(), "credential-20", "the newest reading is last");
    let mut expected = credentials(16..40);
    expected.retain(|id| id != "credential-20");
    assert_eq!(arrived, expected);
    assert_eq!(queue.metrics()["usageDroppedRows"], 17);
}

#[test]
fn usage_observe_counts_16_reasons_of_64_bytes_by_name_and_the_rest_together() {
    let queue = UsageForwarder::default();
    let ignore = |reason: &str| {
        let reply = json!({"accepted":0,"ignored":[{"reason":reason}]});
        assert!(queue.record_reply(1, usage_forwarder::decode_reply(reply).ok()));
    };
    let longest = "r".repeat(64);
    ignore(&longest);
    ignore(&format!("{longest}r"));
    ignore("other");
    for n in 0..15 {
        ignore(&format!("reason-{n}"));
    }
    let reasons = queue.metrics()["usageIgnoredReasons"].clone();
    assert_eq!(reasons.as_object().unwrap().len(), 17);
    assert_eq!(reasons[&longest], 1);
    assert_eq!(reasons["reason-14"], 1);
    assert_eq!(reasons["other"], 2);

    for n in 0..1_000 {
        ignore(&format!("new-reason-{n}"));
    }
    ignore("reason-14");
    let metrics = queue.metrics();
    let reasons = metrics["usageIgnoredReasons"].as_object().unwrap();
    assert_eq!(reasons.len(), 17);
    assert_eq!(reasons["reason-14"], 2);
    assert_eq!(reasons["other"], 1_002);
    let total: u64 = reasons.values().map(|count| count.as_u64().unwrap()).sum();
    assert_eq!(metrics["usageForwardedRows"], total);
}

#[tokio::test(start_paused = true)]
async fn usage_report_scoped_coalesces_newest_and_tie_latest_once_in_one_attested_batch() {
    let root = support::temp_root("usage-coalesce");
    let stand_in = SharedCallosumStandIn::start(&root).await;
    // The federation stand-in scripts replies under TARGET_MODULE but records each
    // route's real target in its ledger, which we assert below is insula.
    stand_in.answer(
        support::TARGET_MODULE,
        "usage.observe",
        Reply::Ok(json!({"accepted":2,"ignored":[]})),
    );
    let client = federation::OutboundClient::for_daemon(
        stand_in.connection_file(),
        "claustrum",
        Some("usage-nonce"),
    );
    let queue = Arc::new(UsageForwarder::default());
    queue.enqueue(usage_row(
        USAGE_ID,
        json!({"observedAtMs": 12,"value":"old"}),
    ));
    queue.enqueue(usage_row(
        USAGE_ID,
        json!({"observedAtMs": 14,"value":"new"}),
    ));
    queue.enqueue(usage_row(
        USAGE_ID,
        json!({"observedAtMs": 13,"value":"late-but-old"}),
    ));
    queue.enqueue(usage_row(
        USAGE_ID,
        json!({"observedAtMs": 14,"value":"tie-latest"}),
    ));
    // Provider fields, including invalid timestamps, remain insula's responsibility.
    queue.enqueue(usage_row("no-time", json!({"observedAtMs":"invalid"})));
    let guard = AbortOnDrop(Arc::clone(&queue).spawn(client));
    tokio::task::yield_now().await;
    assert!(stand_in.methods("insula").is_empty());
    tokio::time::advance(usage_forwarder::USAGE_FLUSH_INTERVAL).await;
    support::wait_until(|| queue.metrics()["usageForwardedRows"] == 2).await;
    let requests: Vec<_> = stand_in
        .ledger()
        .into_iter()
        .filter_map(|entry| match entry {
            Ledger::Request {
                target,
                method,
                params,
            } if target == "insula" && method == "usage.observe" => Some(params),
            _ => None,
        })
        .collect();
    assert_eq!(
        requests,
        vec![json!({"observations":[
            usage_row(USAGE_ID, json!({"observedAtMs":14,"value":"tie-latest"})),
            usage_row("no-time", json!({"observedAtMs":"invalid"})),
        ]})]
    );
    let opens = stand_in.opens("insula");
    assert_eq!(opens.len(), 1);
    assert_eq!(
        opens[0]["consumer_identity"],
        json!({"module_id":"claustrum","launch_nonce":"usage-nonce"})
    );
    assert_eq!(
        opens[0]["target"],
        serde_json::to_value(federation::management_surface("insula")).unwrap()
    );
    assert!(queue.pending().is_empty());
    tokio::time::advance(usage_forwarder::USAGE_FLUSH_INTERVAL).await;
    tokio::task::yield_now().await;
    assert_eq!(stand_in.methods("insula"), ["usage.observe"]);
    assert_eq!(queue.metrics()["usageDroppedRows"], 3);
    drop(guard);
}

#[tokio::test(start_paused = true)]
async fn usage_report_scoped_stalled_insula_never_blocks_reports_or_reads_and_batch_is_dropped() {
    let (surface, admin, store) = deposit_cookie_rig(205);
    usage_seed(&store);
    usage_grant(
        &store,
        "reserved",
        "reader",
        SelectorKind::Exact,
        USAGE_ID,
        GrantOperation::Read,
    );
    let root = support::temp_root("usage-stalled");
    let stand_in = SharedCallosumStandIn::start(&root).await;
    let held = Held::new();
    stand_in.answer(
        support::TARGET_MODULE,
        "usage.observe",
        Reply::Hold(held.clone()),
    );
    let client = federation::OutboundClient::for_daemon(
        stand_in.connection_file(),
        "claustrum",
        Some("usage-nonce"),
    );
    let principal = Some(reserved("reader"));
    let initial = usage_frame(
        &surface,
        &admin,
        principal.clone(),
        json!({"credential_id":USAGE_ID,"reading":{}}),
    )
    .await;
    assert_eq!(
        deposit_cookie_body(&initial),
        json!({"result":{"accepted":true}})
    );
    let queue = Arc::clone(&surface.usage);
    let delivering_queue = Arc::clone(&queue);
    let delivery = tokio::spawn(async move { delivering_queue.flush(&client).await });
    support::wait_for_signal(held.arrived()).await;
    assert!(!delivery.is_finished());
    let report = usage_frame(
        &surface,
        &admin,
        principal.clone(),
        json!({"credential_id":USAGE_ID,"reading":{"observedAtMs":2}}),
    );
    let get = deposit_cookie_frame(
        &surface,
        &admin,
        principal,
        OP_GET_SCOPED,
        json!({"credential_id":USAGE_ID}),
    );
    let (reported, got) = support::wait_for_signal(async { tokio::join!(report, get) }).await;
    assert_eq!(
        deposit_cookie_body(&reported),
        json!({"result":{"accepted":true}})
    );
    assert_eq!(
        deposit_cookie_body(&got)["result"]["payload"],
        json!(b"synthetic")
    );
    assert!(
        !delivery.is_finished(),
        "neither route waited for insula's reply"
    );
    support::resolved_after_advance(delivery, usage_forwarder::USAGE_DELIVERY_DEADLINE).await;
    assert_eq!(queue.metrics()["usageDroppedRows"], 1);
    assert_eq!(
        queue.pending().len(),
        1,
        "reports admitted during I/O survive for the next batch"
    );
    let ModuleControlResponse::HealthCheck {
        metrics: Some(metrics),
        ..
    } = health_report_with_usage(&surface)
    else {
        panic!("health metrics")
    };
    assert_eq!(metrics["usageDroppedRows"], 1);
    assert_eq!(metrics["usageForwardedRows"], 0);
    assert_eq!(metrics["usageIgnoredReasons"], json!({}));
    assert_eq!(stand_in.methods("insula"), ["usage.observe"]);
}

#[tokio::test]
async fn usage_report_scoped_wire_contract_goldens_are_checked() {
    let (surface, admin, store) = deposit_cookie_rig(206);
    usage_seed(&store);
    usage_grant(
        &store,
        "reserved",
        "reader",
        SelectorKind::Exact,
        USAGE_ID,
        GrantOperation::Read,
    );
    let request = secret_golden("usage.report_scoped.request");
    assert_eq!(request["method"], OP_USAGE_REPORT_SCOPED);
    let params: read_surface::UsageReportScopedParams =
        serde_json::from_value(request["params"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&params).unwrap(), request["params"]);
    let reply = usage_frame(
        &surface,
        &admin,
        Some(reserved("reader")),
        request["params"].clone(),
    )
    .await;
    assert_eq!(
        deposit_cookie_body(&reply),
        secret_golden("usage.report_scoped.result")
    );
}

#[test]
fn usage_report_scoped_malformed_reply_drops_batch_without_accepting_partial_verdicts() {
    let queue = UsageForwarder::default();
    for reply in [
        json!({}),
        json!({"accepted":1,"ignored":{}}),
        json!({"accepted":0,"ignored":[]}),
    ] {
        queue.record_reply(1, usage_forwarder::decode_reply(reply).ok());
    }
    assert_eq!(queue.metrics()["usageDroppedRows"], 3);
    assert_eq!(queue.metrics()["usageForwardedRows"], 0);
}

#[tokio::test]
async fn usage_observe_module_refusal_drops_the_batch() {
    let root = support::temp_root("usage-module-refusal");
    let stand_in = SharedCallosumStandIn::start(&root).await;
    stand_in.answer(support::TARGET_MODULE, "usage.observe", Reply::RouteRefusal("overloaded".into()));
    let client = federation::OutboundClient::for_daemon(stand_in.connection_file(), "claustrum", Some("usage-nonce"));
    let queue = UsageForwarder::default();
    queue.enqueue(json!({"credentialId":"synthetic"}));
    support::wait_for_signal(queue.flush(&client)).await;
    assert!(queue.pending().is_empty());
    assert_eq!(queue.metrics()["usageDroppedRows"], 1);
    assert_eq!(queue.metrics()["usageForwardedRows"], 0);
    assert_eq!(stand_in.methods("insula"), ["usage.observe"]);
}
