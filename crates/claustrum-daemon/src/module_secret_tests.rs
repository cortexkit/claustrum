use super::*;
use crate::module_secret::{self as wire, ModuleSecretError};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use crate::desktop_confirm::{ConfirmFailure, OperatorConfirmation};
use std::sync::Mutex;
use subc_protocol::peer::{CallerAttestation, CallerClaim, CallerOrigin};
use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};
use tokio::sync::oneshot;

fn attestation(claim: CallerClaim, first_party: bool) -> CallerAttestation {
    CallerAttestation::new("module-secret-test", 1, 1, claim, first_party, CallerOrigin::Release, "approved").unwrap()
}

fn caller(module: &str) -> federation::RouteCaller {
    let mut caller = federation::ingress::ScopedCaller::hand_only(Some(reserved(module)));
    caller.attestation = Some(attestation(CallerClaim::Own, false));
    federation::RouteCaller::Principal(caller)
}

async fn frame(
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    caller: federation::RouteCaller,
    method: &str,
    params: serde_json::Value,
) -> Frame {
    frame_on(&open_routes(), surface, admin, caller, method, params).await.unwrap()
}

fn open_routes() -> Arc<RouteEpochs> {
    let routes = Arc::new(RouteEpochs::default());
    routes.install(51, 1);
    routes
}

async fn frame_on(
    routes: &Arc<RouteEpochs>,
    surface: &Arc<ReadSurface>,
    admin: &Arc<admin_surface::AdminSurface>,
    caller: federation::RouteCaller,
    method: &str,
    params: serde_json::Value,
) -> Option<Frame> {
    let (writer, mut responses) = mpsc::channel(2);
    let request = Frame::build_with_version(
        PROTOCOL_VERSION, FrameType::Request, Flags::new(false, Priority::Interactive, false),
        51, 1, 1, serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    ).unwrap();
    let mut request = RouteRequest::decode(request);
    assert!(routes.pending_confirmations().track_route(&mut request));
    let carrier = secret_carrier(&request, admin, &caller);
    dispatch_request(request, &writer, surface, admin, caller, carrier, routes).await.unwrap();
    let reply = responses.try_recv().ok();
    assert!(responses.try_recv().is_err(), "one response per request");
    reply
}

async fn call(
    surface: &Arc<ReadSurface>, admin: &Arc<admin_surface::AdminSurface>, module: &str,
    method: &str, params: serde_json::Value,
) -> serde_json::Value {
    let frame = frame(surface, admin, caller(module), method, params).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice(&frame.body).unwrap()
}

fn refusal(error: ModuleSecretError) -> serde_json::Value {
    wrap_result(wire::reply(error))
}

#[derive(Default)]
struct SetAsideConfirmation {
    asked: Mutex<Vec<serde_json::Value>>,
    declined: std::sync::atomic::AtomicBool,
    held: Option<mpsc::UnboundedSender<oneshot::Sender<()>>>,
}

#[async_trait::async_trait]
impl OperatorConfirmation for SetAsideConfirmation {
    async fn confirm(&self, _: OperatorConfirmRequest) -> Result<OperatorConfirmReply, ConfirmFailure> {
        panic!("the identity question must be asked on this computer")
    }

    async fn confirm_here(&self, request: serde_json::Value) -> Result<serde_json::Value, ConfirmFailure> {
        self.asked.lock().unwrap().push(request);
        if let Some(held) = &self.held {
            let (answer, prompted) = oneshot::channel();
            held.send(answer).unwrap();
            prompted.await.unwrap();
        }
        if self.declined.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ConfirmFailure::Refused(serde_json::from_value(json!({
                "code": subc_protocol::error_codes::OPERATOR_DECLINED,
                "message":"test declined", "detail":{"reason":"person"},
            })).unwrap()));
        }
        Ok(json!({"op":"operator.confirm", "outcome":"confirmed",
            "answered_at":"this_computer", "interactive":true}))
    }
}

fn set_aside(version: Option<u64>) -> serde_json::Value {
    json!({"name":"identity", "expected_version":version})
}

fn callosum_owner() -> credentials_core::store::module_secrets::ModuleSecretOwner {
    credentials_core::store::module_secrets::ModuleSecretOwner::new("callosum").unwrap()
}

#[tokio::test]
async fn module_secret_set_aside_refuses_disallowed_pairs_wrong_version_null_and_full_before_prompting() {
    let (surface, admin, store) = deposit_cookie_rig(207);
    let service = Arc::new(SetAsideConfirmation::default());
    admin.attach_desktop_confirmation(service.clone());
    for (module, name) in [("callosum", "identity"), ("callosum", "other"), ("other", "identity")] {
        assert_eq!(call(&surface, &admin, module, wire::PUT, json!({"name":name,"value":"AQ==","protected":true})).await["result"]["created"], true);
    }
    let owner = callosum_owner();
    for i in 2..64 {
        store.put_module_secret(&owner, &format!("item-{i}"), b"fixture", None, None).unwrap();
    }
    let before = store.audit_tip().unwrap();
    for (module, params, error) in [
        ("other", set_aside(Some(1)), ModuleSecretError::Protected),
        ("absent", set_aside(None), ModuleSecretError::Protected),
        ("callosum", json!({"name":"other","expected_version":1}), ModuleSecretError::Protected),
        ("callosum", json!({"name":"absent","expected_version":null}), ModuleSecretError::Protected),
        ("callosum", set_aside(Some(2)), ModuleSecretError::VersionConflict),
        ("callosum", set_aside(None), ModuleSecretError::VersionConflict),
        ("callosum", set_aside(Some(1)), ModuleSecretError::Limit),
    ] {
        assert_eq!(call(&surface, &admin, module, wire::SET_ASIDE, params).await, refusal(error));
    }
    assert!(service.asked.lock().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), before);
    assert!(store.get_module_secret(&owner, "identity").is_ok());
}

#[tokio::test]
async fn module_secret_set_aside_asks_exactly_once_even_when_absent_at_every_safety_level() {
    use credentials_core::settings::SafetySettings;
    let (surface, admin, store) = deposit_cookie_rig(208);
    let service = Arc::new(SetAsideConfirmation::default());
    admin.attach_desktop_confirmation(service.clone());
    for (i, safety) in [SafetySettings::default(), SafetySettings::STRICT].into_iter().enumerate() {
        store.record_safety_raises(safety).unwrap();
        assert_eq!(store.advisory_safety_settings(), safety);
        assert_eq!(call(&surface, &admin, "callosum", wire::SET_ASIDE, set_aside(None)).await,
            json!({"result":{"set_aside":null}}));
        let asked = service.asked.lock().unwrap();
        assert_eq!(asked.len(), i + 1);
        assert_eq!(asked[i]["summary"], "Give this computer a new identity in Connected Devices? Every pairing on it ends.");
        assert_eq!(asked[i]["answer_at"], "this_computer");
        assert!(asked[i]["kind"].is_null());
    }
    assert!(store.list_all_module_secrets().unwrap().is_empty());
    let audit = store.read_audit(None).unwrap();
    let rows: Vec<_> = audit.iter().filter(|row| row.op == "module_secret_set_aside").collect();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.payload_hash.is_none() && row.credential_id.as_deref() == Some("module-secret|callosum|identity")));
}

#[tokio::test]
async fn module_secret_set_aside_decline_never_changes_item_or_audit() {
    let (surface, admin, store) = deposit_cookie_rig(209);
    let service = Arc::new(SetAsideConfirmation::default());
    service.declined.store(true, std::sync::atomic::Ordering::Relaxed);
    admin.attach_desktop_confirmation(service.clone());
    store.put_module_secret(&callosum_owner(), "identity", b"old identity", None, Some(true)).unwrap();
    let before = store.list_all_module_secrets().unwrap();
    let tip = store.audit_tip().unwrap();
    assert_eq!(call(&surface, &admin, "callosum", wire::SET_ASIDE, set_aside(Some(1))).await,
        json!({"result":{"error":{"code":"approval_declined", "class":"permanent"}}}));
    assert_eq!(service.asked.lock().unwrap().len(), 1);
    assert_eq!(store.audit_tip().unwrap(), tip);
    assert_eq!(store.list_all_module_secrets().unwrap(), before);
    assert!(store.get_module_secret(&callosum_owner(), "identity").unwrap().value.expose() == b"old identity");
}

#[tokio::test]
async fn module_secret_set_aside_drops_closed_route_and_rechecks_present_row_after_yes() {
    for race in ["closed", "new-version", "same-version", "appeared"] {
        let (surface, admin, store) = deposit_cookie_rig(210);
        let (held, mut asked) = mpsc::unbounded_channel();
        admin.attach_desktop_confirmation(Arc::new(SetAsideConfirmation { held: Some(held), ..Default::default() }));
        let owner = callosum_owner();
        let expected = (race != "appeared").then_some(1);
        if expected.is_some() {
            store.put_module_secret(&owner, "identity", b"old identity", None, None).unwrap();
        }
        let routes = open_routes();
        let call = frame_on(&routes, &surface, &admin, caller("callosum"), wire::SET_ASIDE, set_aside(expected));
        tokio::pin!(call);
        let answer = tokio::select! {
            reply = &mut call => panic!("replied before asking for confirmation: {reply:?}"),
            answer = asked.recv() => answer.unwrap(),
        };
        match race {
            "closed" => routes.remove(51),
            "new-version" => {
                store.put_module_secret(&owner, "identity", b"new version", Some(1), None).unwrap();
            }
            "same-version" => {
                let competing = store.check_module_secret_set_aside(&owner, "identity", Some(1)).unwrap();
                store.set_aside_module_secret(&competing, || Some(())).unwrap();
                let written = store.put_module_secret(&owner, "identity", b"replacement identity", None, Some(true)).unwrap();
                assert_eq!(written.version, 1);
            }
            "appeared" => {
                store.put_module_secret(&owner, "identity", b"new identity", None, Some(true)).unwrap();
            }
            _ => unreachable!(),
        }
        let before = store.list_all_module_secrets().unwrap();
        let tip = store.audit_tip().unwrap();
        answer.send(()).unwrap();
        let response = call.await;
        if race == "closed" {
            assert!(response.is_none(), "a reply reached the closed route");
        } else {
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&response.unwrap().body).unwrap(),
                refusal(ModuleSecretError::VersionConflict), "{race}");
        }
        assert_eq!(store.list_all_module_secrets().unwrap(), before);
        assert_eq!(store.audit_tip().unwrap(), tip);
    }
}

#[tokio::test]
async fn module_secret_set_aside_rebinds_and_protects_without_a_value_in_reply_audit_or_logs() {
    let (surface, admin, store) = deposit_cookie_rig(211);
    admin.attach_desktop_confirmation(Arc::new(SetAsideConfirmation::default()));
    let owner = callosum_owner();
    let canary = "synthetic-identity-value-never-printed";
    let encoded = STANDARD.encode(canary);
    let logs = credentials_core::test_support::log_capture::CapturedLogs::new();
    let _capture = logs.on_this_thread();
    let reserved = json!({"name":"identity.before-1", "value":encoded, "protected":true});
    assert_eq!(call(&surface, &admin, "callosum", wire::PUT, reserved.clone()).await, refusal(ModuleSecretError::Protected));
    store.put_module_secret(&owner, "identity", canary.as_bytes(), None, Some(true)).unwrap();
    let result = call(&surface, &admin, "callosum", wire::SET_ASIDE, set_aside(Some(1))).await;
    assert_eq!(result, json!({"result":{"set_aside":"identity.before-1"}}));
    let audit = store.read_audit(None).unwrap();
    let rows: Vec<_> = audit.iter().filter(|row| row.op == "module_secret_set_aside").collect();
    assert_eq!(rows.len(), 1);
    let row = rows[0];
    assert_eq!(row.actor, "reserved:callosum");
    assert_eq!(row.credential_id.as_deref(), Some("module-secret|callosum|identity->module-secret|callosum|identity.before-1"));
    assert!(row.payload_hash.is_none());
    let captured = format!("{result}{row:?}");
    let byte_list = canary.as_bytes().iter().map(u8::to_string).collect::<Vec<_>>();
    for form in [canary.to_owned(), encoded.clone(), byte_list.join(", "), byte_list.join(",")] {
        assert!(!captured.contains(&form));
        logs.assert_never_logged(wire::SET_ASIDE, [&form]);
    }
    assert!(!logs.lines_where(|line| line.target == "approvals").is_empty(), "the prompt outcome was captured");
    assert!(matches!(store.get_module_secret(&owner, "identity"), Err(ModuleSecretError::NotFound)));
    let returned = call(&surface, &admin, "callosum", wire::GET, json!({"name":"identity.before-1"})).await;
    assert!(returned == json!({"result":{"name":"identity.before-1", "version":1, "value":encoded, "protected":true}}), "archived value or metadata did not survive");
    assert_eq!(call(&surface, &admin, "callosum", wire::PUT, reserved).await, refusal(ModuleSecretError::Protected));
    assert_eq!(call(&surface, &admin, "callosum", wire::DELETE, json!({"name":"identity.before-1","expected_version":1})).await, refusal(ModuleSecretError::Protected));
}

#[test]
fn module_secret_manifest_kinds_are_exact() {
    let manifest = manifest(credentials_core::MODULE_ID, None);
    let ProviderRole::ManagementSurface { operations, .. } = &manifest.provides[0] else { panic!("management surface") };
    for (method, kind) in [
        (wire::GET, ManagementOperationKind::Query), (wire::LIST, ManagementOperationKind::Query),
        (wire::PUT, ManagementOperationKind::Mutate), (wire::DELETE, ManagementOperationKind::Mutate),
        (wire::SET_ASIDE, ManagementOperationKind::Mutate),
    ] {
        let found: Vec<_> = operations.iter().filter(|op| op.name == method).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, kind);
    }
}

#[tokio::test]
async fn module_secret_admission_matrix_is_uniform_before_decode() {
    let (surface, admin, store) = deposit_cookie_rig(201);
    let principal = |principal| federation::RouteCaller::Principal(federation::ingress::ScopedCaller::hand_only(principal));
    let mut relay = federation::ingress::ScopedCaller::hand_only(Some(reserved("relay")));
    relay.attestation = Some(attestation(CallerClaim::Relay, true));
    let refused = [
        principal(Some(reserved("missing-attestation"))),
        federation::RouteCaller::Principal(relay),
        principal(Some(subc_protocol::Principal::Direct)),
        principal(Some(subc_protocol::Principal::Unverified)), principal(None),
        federation::RouteCaller::Member("member".into()),
        federation::RouteCaller::Phone("phone".into()), federation::RouteCaller::Refused,
        caller("Uppercase"), caller(&"a".repeat(65)), caller("pipe|owner"), caller(""),
    ];
    let expected = serde_json::to_vec(&uniform_not_found()).unwrap();
    for rejected in refused {
        for method in [wire::PUT, wire::GET, wire::DELETE, wire::LIST, wire::SET_ASIDE] {
            for params in [json!(null), json!({"unexpected":"never echo"})] {
                let reply = frame(&surface, &admin, rejected.clone(), method, params).await;
                assert_eq!(reply.header.ty, FrameType::Response, "{rejected:?} {method}");
                assert_eq!(reply.body, expected, "{rejected:?} {method}");
            }
        }
    }
    for bearer in ["handle", "enrollment_token"] {
        for value in [json!(null), json!("bearer")] {
            let params = json!({bearer: value});
            let reply = frame(&surface, &admin, caller("module"), wire::LIST, params).await;
            assert_eq!(reply.body, expected);
            let direct = principal(Some(subc_protocol::Principal::Direct));
            let reply = frame(&surface, &admin, direct, wire::LIST, json!({bearer:"enrolled:consumer"})).await;
            assert_eq!(reply.body, expected);
        }
    }
    for first_party in [true, false] {
        admin.record_connector_bind(51, 1, reserved("own"), "own", None, None,
            Some(&attestation(CallerClaim::Own, first_party)), None);
        let snapshot = admin.route_caller(51);
        assert!(wire::admit(&snapshot, &json!({})).is_some());
        let reply = frame(&surface, &admin, snapshot, wire::LIST, json!({})).await;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap(), json!({"result":{"items":[]}}));
    }
    assert!(store.list_all_module_secrets().unwrap().is_empty());
}

#[tokio::test]
async fn module_secret_two_modules_have_disjoint_names_and_lists() {
    let (surface, admin, _store) = deposit_cookie_rig(202);
    let put = |value| json!({"name":"key", "value":value});
    assert_eq!(call(&surface, &admin, "one", wire::PUT, put("AQ==")).await,
        json!({"result":{"name":"key","version":1,"created":true}}));
    assert_eq!(call(&surface, &admin, "two", wire::GET, json!({"name":"key"})).await, uniform_not_found());
    assert_eq!(call(&surface, &admin, "two", wire::DELETE, json!({"name":"key"})).await, uniform_not_found());
    assert_eq!(call(&surface, &admin, "two", wire::LIST, json!({})).await, json!({"result":{"items":[]}}));
    call(&surface, &admin, "two", wire::PUT, put("Ag==")).await;
    for (module, value) in [("one", "AQ=="), ("two", "Ag==")] {
        assert_eq!(call(&surface, &admin, module, wire::GET, json!({"name":"key"})).await,
            json!({"result":{"name":"key","version":1,"protected":false,"value":value}}));
        let list = call(&surface, &admin, module, wire::LIST, json!({})).await;
        assert_eq!(list["result"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(list["result"]["items"][0]["name"], "key");
        assert!(list["result"]["items"][0].get("value").is_none());
        call(&surface, &admin, module, wire::DELETE, json!({"name":"key"})).await;
    }
}

#[tokio::test]
async fn module_secret_validation_refuses_without_store_or_audit_writes() {
    let (surface, admin, store) = deposit_cookie_rig(203);
    let before = store.with_raw_conn(|conn| conn.query_row("SELECT count(*) FROM audit_log", [], |row| row.get::<_, i64>(0))).unwrap();
    let mut cases = vec![
        (wire::PUT, json!({"name":"key","value":"AQ==","extra":true})),
        (wire::GET, json!({"name":"key","extra":true})),
        (wire::DELETE, json!({"name":"key","extra":true})),
        (wire::LIST, json!({"extra":true})),
        (wire::PUT, json!({"name":"key","value":42})),
        (wire::GET, json!({"name":false})),
        (wire::DELETE, json!({"name":"key","expected_version":0})),
        (wire::PUT, json!({"name":"key","value":"AQ==","expected_version":0})),
        (wire::PUT, json!({"name":"key","value":"AQ==","expected_version":-1})),
        (wire::PUT, json!({"name":"key","value":"AQ==","protected":"true"})),
        (wire::SET_ASIDE, json!({"name":"identity", "expected_version":null, "extra":true})),
        (wire::SET_ASIDE, json!({"name":"identity"})),
        (wire::SET_ASIDE, json!({"expected_version":null})),
        (wire::SET_ASIDE, json!({"name":"identity", "expected_version":0})),
        (wire::SET_ASIDE, json!({"name":"identity", "expected_version":-1})),
        (wire::SET_ASIDE, json!({"name":"identity", "expected_version":"1"})),
        (wire::SET_ASIDE, json!({"name":"identity", "expected_version":1.0})),
    ];
    for method in [wire::PUT, wire::GET, wire::DELETE, wire::LIST, wire::SET_ASIDE] {
        cases.push((method, json!(null)));
        cases.push((method, json!([])));
    }
    for name in ["".into(), "A".into(), "_name".into(), "bad|name".into(), "é".into(), "a".repeat(65)] {
        for method in [wire::PUT, wire::GET, wire::DELETE] {
            let mut params = json!({"name":name});
            if method == wire::PUT { params["value"] = json!("AQ=="); }
            cases.push((method, params));
        }
    }
    for value in ["".into(), "AQ".into(), "AR==".into(), "AQ==\n".into(), "AQ===".into(), "_w==".into(), STANDARD.encode(vec![0; 65_537])] {
        cases.push((wire::PUT, json!({"name":"key", "value":value})));
    }
    for (method, params) in cases {
        assert_eq!(call(&surface, &admin, "validation", method, params).await, refusal(ModuleSecretError::InvalidParams));
        assert!(store.list_all_module_secrets().unwrap().is_empty());
        let after = store.with_raw_conn(|conn| conn.query_row("SELECT count(*) FROM audit_log", [], |row| row.get::<_, i64>(0))).unwrap();
        assert_eq!(after, before);
    }
}

#[tokio::test]
async fn module_secret_null_version_never_overwrites_or_deletes() {
    let (surface, admin, store) = deposit_cookie_rig(203);
    let put = json!({"name":"key", "value":"AQ=="});
    let name = json!({"name":"key"});
    call(&surface, &admin, "version", wire::PUT, put).await;
    let original = call(&surface, &admin, "version", wire::GET, name.clone()).await;
    let tip = store.audit_tip().unwrap();
    for (method, params) in [
        (wire::PUT, json!({"name":"key", "value":"Ag==", "expected_version":null})),
        (wire::DELETE, json!({"name":"key", "expected_version":null})),
    ] {
        assert_eq!(call(&surface, &admin, "version", method, params).await,
            refusal(ModuleSecretError::InvalidParams), "{method}");
        let after = call(&surface, &admin, "version", wire::GET, name.clone()).await;
        assert!(after == original, "{method} changed the item");
        assert_eq!(store.audit_tip().unwrap(), tip);
    }
    let replaced = call(&surface, &admin, "version", wire::PUT, json!({"name":"key", "value":"Ag=="})).await;
    assert_eq!(replaced["result"]["version"], 2);
    let deleted = call(&surface, &admin, "version", wire::DELETE, name).await;
    assert_eq!(deleted["result"]["deleted"], true);
}

#[tokio::test]
async fn module_secret_wire_boundaries_accept_at_and_refuse_past() {
    let (surface, admin, _store) = deposit_cookie_rig(204);
    let owner = "m".repeat(64);
    let name = "n".repeat(64);
    let value = STANDARD.encode(vec![0x59; 65_536]);
    assert_eq!(call(&surface, &admin, &owner, wire::PUT, json!({"name":name,"value":value})).await,
        json!({"result":{"name":name,"version":1,"created":true}}));
    assert_eq!(call(&surface, &admin, &owner, wire::GET, json!({"name":name})).await,
        json!({"result":{"name":name,"version":1,"protected":false,"value":value}}));
    assert_eq!(call(&surface, &admin, &"m".repeat(65), wire::GET, json!({"name":name})).await, uniform_not_found());
    assert_eq!(call(&surface, &admin, &owner, wire::PUT, json!({"name":"n".repeat(65),"value":"AQ=="})).await, refusal(ModuleSecretError::InvalidParams));
    assert_eq!(call(&surface, &admin, &owner, wire::PUT, json!({"name":"large","value":STANDARD.encode(vec![0;65_537])})).await, refusal(ModuleSecretError::InvalidParams));
    for i in 1..64 {
        assert_eq!(call(&surface, &admin, &owner, wire::PUT, json!({"name":format!("item-{i:02}"),"value":"AQ=="})).await["result"]["created"], true);
    }
    assert_eq!(call(&surface, &admin, &owner, wire::LIST, json!({})).await["result"]["items"].as_array().unwrap().len(), 64);
    assert_eq!(call(&surface, &admin, &owner, wire::PUT, json!({"name":"overflow","value":"AQ=="})).await, refusal(ModuleSecretError::Limit));
    assert_eq!(call(&surface, &admin, &owner, wire::PUT, json!({"name":name,"value":"AQ==","expected_version":1})).await,
        json!({"result":{"name":name,"version":2,"created":false}}));
}

#[tokio::test]
async fn module_secret_wire_fixture_and_refusal_table_are_exact() {
    use credentials_core::envelope::{self, RecordBinding};
    use std::collections::{BTreeMap, BTreeSet};
    let (surface, admin, store) = deposit_cookie_rig(205);
    let mut success = BTreeMap::new();
    success.insert("create", call(&surface, &admin, "fixture", wire::PUT, json!({"name":"key","value":"AQID"})).await);
    success.insert("replace", call(&surface, &admin, "fixture", wire::PUT, json!({"name":"key","value":"BAU=","expected_version":1})).await);
    success.insert("get", call(&surface, &admin, "fixture", wire::GET, json!({"name":"key"})).await);
    success.insert("create_protected", call(&surface, &admin, "fixture", wire::PUT, json!({"name":"protected","value":"Bg==","protected":true})).await);
    success.insert("get_protected", call(&surface, &admin, "fixture", wire::GET, json!({"name":"protected"})).await);
    store.with_raw_conn(|conn| conn.execute("UPDATE module_secrets SET updated_at_ms=123", [])).unwrap();
    success.insert("list", call(&surface, &admin, "fixture", wire::LIST, json!({})).await);
    success.insert("list_empty", call(&surface, &admin, "empty", wire::LIST, json!({})).await);

    let mut errors = BTreeMap::new();
    errors.insert("invalid_params", call(&surface, &admin, "fixture", wire::PUT, json!({"name":"key","value":"AQ==","protected":true})).await);
    errors.insert("not_found", call(&surface, &admin, "fixture", wire::GET, json!({"name":"absent"})).await);
    errors.insert("module_secret_protected", call(&surface, &admin, "fixture", wire::PUT, json!({"name":"protected","value":"AQ==","expected_version":9,"protected":true})).await);
    assert_eq!(call(&surface, &admin, "fixture", wire::DELETE, json!({"name":"protected","expected_version":9})).await, errors["module_secret_protected"]);
    errors.insert("module_secret_version_conflict", call(&surface, &admin, "fixture", wire::PUT, json!({"name":"key","value":"AQ==","expected_version":1,"protected":true})).await);
    assert_eq!(call(&surface, &admin, "fixture", wire::DELETE, json!({"name":"key","expected_version":1})).await, errors["module_secret_version_conflict"]);
    assert_eq!(call(&surface, &admin, "fixture", wire::PUT, json!({"name":"absent","value":"AQ==","expected_version":1})).await, errors["module_secret_version_conflict"]);
    for i in 0..64 {
        call(&surface, &admin, "full", wire::PUT, json!({"name":format!("item-{i}"),"value":"AQ=="})).await;
    }
    errors.insert("module_secret_limit", call(&surface, &admin, "full", wire::PUT, json!({"name":"overflow","value":"AQ=="})).await);
    assert_eq!(call(&surface, &admin, "full", wire::PUT, json!({"name":"overflow","value":"AQ==","expected_version":1})).await, errors["module_secret_version_conflict"]);

    let blob = envelope::seal(&MasterKey::from_bytes([7; MASTER_KEY_LEN]), b"other-key", &RecordBinding {
        credential_id: "module-secret|fixture|key", record_version: 2,
    }).unwrap();
    store.with_raw_conn(|conn| conn.execute("UPDATE module_secrets SET envelope=?1 WHERE module_id='fixture' AND name='key'", [blob])).unwrap();
    errors.insert("vault_locked", call(&surface, &admin, "fixture", wire::GET, json!({"name":"key"})).await);
    store.with_raw_conn(|conn| conn.execute("UPDATE module_secrets SET envelope=x'00' WHERE module_id='fixture' AND name='key'", [])).unwrap();
    errors.insert("corrupt", call(&surface, &admin, "fixture", wire::GET, json!({"name":"key"})).await);
    assert_eq!(call(&surface, &admin, "fixture", wire::GET, json!({"name":"key"})).await, errors["corrupt"]);
    success.insert("list_corrupt", call(&surface, &admin, "fixture", wire::LIST, json!({})).await);
    success.insert("delete", call(&surface, &admin, "fixture", wire::DELETE, json!({"name":"key","expected_version":2})).await);

    store.with_raw_conn(|conn| conn.execute_batch("CREATE TRIGGER refuse_module_audit BEFORE INSERT ON audit_log WHEN NEW.op LIKE 'module_secret_%' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;")).unwrap();
    errors.insert("store_error", call(&surface, &admin, "fixture", wire::PUT, json!({"name":"rolled-back","value":"AQ=="})).await);
    assert_eq!(call(&surface, &admin, "fixture", wire::GET, json!({"name":"rolled-back"})).await, errors["not_found"]);

    let set_aside = record_set_aside_wire_cases().await;
    success.insert("set_aside", set_aside[0]["steps"][0]["reply"].clone());
    success.insert("set_aside_absent", set_aside[1]["steps"][0]["reply"].clone());
    for (index, code) in [(4, "approval_declined"), (5, "approval_unavailable")] {
        errors.insert(code, set_aside[index]["steps"][0]["reply"].clone());
    }
    crate::phone_sample_pin::pin("module-secret-set-aside-v1", "CK_EMIT_MODULE_SECRET_WIRE", &json!(set_aside));

    let all = [
        ModuleSecretError::InvalidParams, ModuleSecretError::NotFound, ModuleSecretError::Protected,
        ModuleSecretError::VersionConflict, ModuleSecretError::Limit,
        ModuleSecretError::Corrupt, ModuleSecretError::VaultLocked, ModuleSecretError::Store,
    ];
    let mut codes = BTreeSet::new();
    for error in all {
        let code = match error {
            ModuleSecretError::InvalidParams => "invalid_params",
            ModuleSecretError::NotFound => "not_found",
            ModuleSecretError::Protected => "module_secret_protected",
            ModuleSecretError::VersionConflict => "module_secret_version_conflict",
            ModuleSecretError::Limit => "module_secret_limit",
            ModuleSecretError::Corrupt => "corrupt",
            ModuleSecretError::VaultLocked => "vault_locked",
            ModuleSecretError::Store => "store_error",
        };
        assert_eq!(errors[code], refusal(error), "{code}");
        assert!(codes.insert((code.to_string(), error.class().to_string())));
    }
    for (code, class) in [("approval_declined", "permanent"), ("approval_unavailable", "transient")] {
        assert_eq!(errors[code], json!({"result":{"error":{"code":code,"class":class}}}));
        assert!(codes.insert((code.to_owned(), class.to_owned())));
    }
    let doc = include_str!("../../../docs/wire-contract-v1.md");
    let table = doc.split("### Module-secret refusals").nth(1).unwrap().split("\n## ").next().unwrap();
    let documented: BTreeSet<_> = table.lines().filter_map(|line| {
        let columns: Vec<_> = line.split('|').map(str::trim).collect();
        if columns.get(1).is_some_and(|column| column.starts_with('`')) {
            Some((columns[1].trim_matches('`').to_owned(), columns[2].trim_matches('`').to_owned()))
        } else { None }
    }).collect();
    assert_eq!(documented, codes);
    let generated = json!({"success":success,"refusals":errors});
    let text = format!("{}\n", serde_json::to_string_pretty(&generated).unwrap());
    if std::env::var_os("CK_EMIT_MODULE_SECRET_WIRE").is_some() {
        std::fs::write(concat!(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"), "/tests/fixtures/module_secret_wire_contract.json"), &text).unwrap();
    } else {
        assert_eq!(text, include_str!("../../credentials-module/tests/fixtures/module_secret_wire_contract.json"));
    }
}

async fn record_set_aside_wire_cases() -> Vec<serde_json::Value> {
    async fn record(
        surface: &Arc<ReadSurface>,
        admin: &Arc<admin_surface::AdminSurface>,
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let reply = call(surface, admin, "callosum", method, params.clone()).await;
        json!({"request":{"method":method,"params":params},"reply":reply})
    }
    let case = |name, step| json!({"name":name,"steps":[step]});
    let (surface, admin, store) = deposit_cookie_rig(212);
    let service = Arc::new(SetAsideConfirmation::default());
    admin.attach_desktop_confirmation(service.clone());
    let owner = callosum_owner();
    let seed = |store: &EncryptedStore| {
        store.put_module_secret(&owner, "identity", b"synthetic Connected Devices identity", None, Some(true)).unwrap();
    };
    seed(&store);
    let first = record(&surface, &admin, wire::SET_ASIDE, set_aside(Some(1))).await;
    assert_eq!(first["reply"], json!({"result":{"set_aside":"identity.before-1"}}));
    let absent = record(&surface, &admin, wire::SET_ASIDE, set_aside(None)).await;
    assert_eq!(absent["reply"], json!({"result":{"set_aside":null}}));
    seed(&store);
    let conflict = record(&surface, &admin, wire::SET_ASIDE, set_aside(Some(2))).await;
    assert_eq!(conflict["reply"], refusal(ModuleSecretError::VersionConflict));
    let second = record(&surface, &admin, wire::SET_ASIDE, set_aside(Some(1))).await;
    assert_eq!(second["reply"], json!({"result":{"set_aside":"identity.before-2"}}));
    seed(&store);
    service.declined.store(true, std::sync::atomic::Ordering::Relaxed);
    let declined = record(&surface, &admin, wire::SET_ASIDE, set_aside(Some(1))).await;
    let other_name = record(&surface, &admin, wire::SET_ASIDE, json!({"name":"another-item","expected_version":null})).await;
    assert_eq!(other_name["reply"], refusal(ModuleSecretError::Protected));
    let (surface, admin, store) = deposit_cookie_rig(213);
    seed(&store);
    let unavailable = record(&surface, &admin, wire::SET_ASIDE, set_aside(Some(1))).await;
    assert!(store.get_module_secret(&owner, "identity").is_ok());

    admin.attach_desktop_confirmation(Arc::new(SetAsideConfirmation::default()));
    store.with_raw_conn(|conn| conn.execute("UPDATE module_secrets SET envelope=x'0001', updated_at_ms=123 WHERE name='identity'", [])).unwrap();
    let damaged = record(&surface, &admin, wire::GET, json!({"name":"identity"})).await;
    assert_eq!(damaged["reply"], refusal(ModuleSecretError::Corrupt));
    let before = record(&surface, &admin, wire::LIST, json!({})).await;
    assert_eq!(before["reply"]["result"]["items"], json!([{"name":"identity", "version":1,
        "protected":true, "state":"corrupt", "updated_at_ms":123}]));
    let version = before["reply"]["result"]["items"][0]["version"].as_u64().unwrap();
    let archived = record(&surface, &admin, wire::SET_ASIDE, set_aside(Some(version))).await;
    assert_eq!(archived["reply"], json!({"result":{"set_aside":"identity.before-1"}}));
    let carried = store.with_raw_conn(|conn| {
        conn.query_row("SELECT envelope FROM module_secrets WHERE module_id='callosum' AND name='identity.before-1'", [], |row| row.get::<_, Vec<u8>>(0))
    }).unwrap();
    assert_eq!(carried, [0, 1]);
    store.with_raw_conn(|conn| conn.execute("UPDATE module_secrets SET updated_at_ms=456 WHERE name='identity.before-1'", [])).unwrap();
    let after = record(&surface, &admin, wire::LIST, json!({})).await;
    assert_eq!(after["reply"]["result"]["items"], json!([{"name":"identity.before-1", "version":1,
        "protected":true, "state":"corrupt", "updated_at_ms":456}]));
    assert!(matches!(store.get_module_secret(&owner, "identity.before-1"), Err(ModuleSecretError::Corrupt)));

    vec![case("present", first), case("absent", absent), case("version_conflict", conflict),
        case("second_archive", second), case("declined", declined), case("unavailable", unavailable),
        case("other_name", other_name), json!({"name":"quarantined_identity","steps":[damaged, before, archived, after]})]
}
