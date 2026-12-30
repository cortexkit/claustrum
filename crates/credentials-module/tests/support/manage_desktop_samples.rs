//! Producer for the `manage-desktop-v1` sample set: what differs when the desktop app on
//! another paired computer sends a `manage.*` operation, recorded from the real handler with
//! the `manage-phone-v1` recorder. The README beside the samples says who reads them and how
//! to regenerate them.

use super::super::desktop::{desktop, paired};
use super::*;

const SET: &str = "manage-desktop-v1";
const LOGIN: &str = "oauth:anthropic:manage-login";

/// Record one request from `caller`, with the route it came from.
async fn record_from(
    record: &mut Recorder,
    rig: &Rig,
    caller: &PhoneCaller,
    (name, given): (&str, &str),
    (method, params): (&str, Value),
) -> Value {
    let mut case = exchange(rig, (caller, Ok(paired())), given, method, params).await;
    case["route"] = json!(caller.device().route_id());
    record.case(name, case.clone());
    case
}

/// The same label from a phone, which isn't asked, and from a desktop, which is.
async fn record_label(record: &mut Recorder) {
    let from = [
        (
            phone(),
            "set_plan.phone",
            "The phone sets a plan. It isn't asked.",
        ),
        (
            desktop(),
            "set_plan.desktop",
            "The desktop app sends the same request. Its person is asked and confirms.",
        ),
    ];
    for (index, (caller, name, given)) in from.into_iter().enumerate() {
        let rig = rig(180 + index as u8);
        let body = row_body(SET_PLAN, ID, &record.remember(&local_key(&rig.store)));
        let request = (SET_PLAN, body.clone());
        let case = record_from(record, &rig, &caller, (name, given), request).await;
        assert_eq!(
            case.get("confirm").is_some(),
            caller.class == ApproverClass::App,
            "{case}"
        );
        assert_eq!(case["reply"]["body"]["result"], json!({"plan_tier":"pro"}));
        if caller.class == ApproverClass::App {
            let name = "set_plan.desktop.already_set";
            let given = "The same request again: the row has that plan, so nobody is asked.";
            let request = (SET_PLAN, body);
            let case = record_from(record, &rig, &caller, (name, given), request).await;
            assert!(case.get("confirm").is_none(), "{case}");
            assert_eq!(case["reply"]["body"]["result"], json!({"plan_tier":"pro"}));
        }
    }
}

/// The reply reports the override, not the effective plan. Read the latter from the list
/// just as the app does after the person returns to automatic detection.
async fn record_automatic_plan(record: &mut Recorder, rig: &Rig, incarnation: &str) {
    let plan = || {
        let (listing, _) = crate::connectors::list(&rig.store, FIXED_MS as u64).unwrap();
        let rows = listing["rows"].as_array().unwrap();
        rows.iter().find(|row| row["id"] == LOGIN).unwrap()["plan"].clone()
    };
    rig.store
        .set_plan_audited(LOGIN, Some("max_20x"), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    assert_eq!(plan()["source"], "operator");
    assert_eq!(plan()["tier"], "max_20x");
    let body = json!({"credential_id":LOGIN,"incarnation":incarnation,"plan_tier":null});
    let named = (
        "set_plan.desktop.automatic",
        "The desktop clears a manual Max plan. The next listing shows the detected Pro plan.",
    );
    let case = record_from(record, rig, &desktop(), named, (SET_PLAN, body)).await;
    assert!(case["confirm"].is_object(), "{case}");
    assert_eq!(case["reply"]["body"]["result"], json!({"plan_tier":null}));
    assert_eq!(
        plan(),
        json!({"tier":"pro","source":"detected","name":"Pro"})
    );
}

/// Restore the detected plan on a shared login, then sign out. Also record the refusals a
/// desktop gets when its person can't be asked.
async fn record_login(record: &mut Recorder) {
    let rig = rig(182);
    let login = credentials_core::OAuthCredential {
        access_token: TOKEN_CANARY.to_owned().into(),
        refresh_token: TOKEN_CANARY.to_owned().into(),
        expires_at_ms: Some(4_102_444_800_000),
        token_url: String::new(),
        client_id: None,
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    let mut login = VaultRecord::new_oauth("login", "anthropic", login, KEY_CANARY.to_vec());
    login.detected_plan = Some(credentials_core::plan_detection::DetectedPlan {
        tier: Some("pro".into()),
        raw: None,
        observed_at_ms: 1,
    });
    rig.store.create(LOGIN, &login).unwrap();
    let incarnation = record.remember(&local_incarnation(&rig.store, LOGIN));
    record_automatic_plan(record, &rig, &incarnation).await;
    let body = row_body(LOGOUT, LOGIN, &incarnation);
    let before = audit_len(&rig.store);
    for (reason, given) in [
        (
            "no_key",
            "This computer has no approval key of that desktop app yet.",
        ),
        (
            "not_connected",
            "Alfonso isn't connected on the desktop that sent the request.",
        ),
    ] {
        let unavailable = refused(
            error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
            json!({"reason":reason}),
        );
        set_reply(&rig, Ok(unavailable));
        let name = format!("approval_unavailable.{reason}");
        let request = (LOGOUT, body.clone());
        let case = record_from(record, &rig, &desktop(), (&name, given), request).await;
        let error = &case["reply"]["body"]["result"]["error"];
        assert_eq!(error["reason"], reason, "{case}");
        assert!(error["message"].is_string(), "{case}");
    }
    let given = "A paired computer's vault sends the request. It is no phone or desktop app.";
    let mut case = from_computer(&rig, given, LOGOUT, body.clone()).await;
    assert_eq!(
        case["reply"],
        json!({"frame":"Response", "body":crate::uniform_not_found()})
    );
    case["route"] = json!(HOME);
    record.case("not_found.fed_computer", case);
    assert_eq!(audit_len(&rig.store), before, "no refusal changed anything");

    set_reply(&rig, Ok(confirmed()));
    let given = "The desktop app signs out of a login that lives on this computer. Its person is \
                 asked and confirms.";
    let named = ("logout.desktop", given);
    let case = record_from(record, &rig, &desktop(), named, (LOGOUT, body)).await;
    assert_eq!(case["reply"]["body"]["result"]["state_changed"], true);
    assert_eq!(case["confirm"]["route_channel"], CHANNEL);
    assert_eq!(case["confirm"]["route_epoch"], EPOCH);
}

/// The list a desktop reads a secret's `sync.items` from, and the change that sends them back.
async fn record_secret(record: &mut Recorder) {
    use super::super::sync_fixture::SECRET_NAME;
    use credentials_core::federation::{ApproverPairing, PhoneProof};
    use credentials_core::store::PhoneOperation;
    // The curve's generator point: a valid public key that no test needs to sign with.
    const APPROVAL_PUB: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
                                4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    let rig = rig(183);
    apply_copy_generation(&rig.store, ID, 0, 1);
    rig.store.ensure_secret_deposit_key().unwrap();
    rig.store
        .set_federation_self_member_audited(
            &this_computer(),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let approval_pub: Vec<u8> = (0..APPROVAL_PUB.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&APPROVAL_PUB[at..at + 2], 16).unwrap())
        .collect();
    let app = desktop();
    let pairing = ApproverPairing {
        id: "pairing-desktop".into(),
        approval_key_fingerprint: Some(sha256_hex(&approval_pub)),
        phone_proof: PhoneProof::Unreported,
    };
    let from_app = |op: PhoneOperation| {
        let (now, live) = (FIXED_MS, || true);
        rig.store
            .secret_approver_operation(app.device(), Some(&pairing), now, &op, live, || now)
            .unwrap()
    };
    from_app(PhoneOperation::Register {
        deposit_pub: vec![2; 32],
        approval_pub,
    });
    let mut list = from_app(PhoneOperation::List);
    let row = &list["secrets"][0];
    assert_eq!(row["name"], SECRET_NAME);
    let incarnation = record.remember(row["incarnation"].as_str().unwrap());
    let items: Vec<Value> = row["sync"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| json!({"item_id":item["item_id"], "version":item["version"]}))
        .collect();
    crate::test_support::project_legacy_secret_list(&mut list);
    record.case(
        "secret_list.desktop",
        json!({
            "given": "The desktop app reads the Fonsos' secrets. The row of a secret that sync \
                      shares has the set that a change sends back.",
            "route": app.device().route_id(),
            "request": {"method":"secret.list", "params":{}},
            "reply": {"frame":"Response", "body":crate::wrap_result(list)},
        }),
    );
    let body = json!({
        "name":SECRET_NAME, "incarnation":incarnation, "this_computer_only":true, "items":items,
    });
    let named = (
        "secret_set_this_computer_only.desktop",
        "The desktop app keeps that secret on this computer only, with the set from the list. \
         Its person is asked and confirms.",
    );
    let request = (SECRET_SET_THIS_COMPUTER_ONLY, body);
    let case = record_from(record, &rig, &app, named, request).await;
    assert_eq!(
        case["reply"]["body"]["result"],
        json!({"this_computer_only":true})
    );
    assert!(case["confirm"].is_object(), "{case}");
}

#[tokio::test]
async fn manage_desktop_samples_are_producer_generated_and_pinned() {
    let mut record = Recorder::default();
    record_label(&mut record).await;
    record_login(&mut record).await;
    record_secret(&mut record).await;
    let mut corpus = json!({
        "v": "ck-manage-desktop-samples/v1",
        "capability": DESKTOP_CAPABILITY,
        "cases": record.cases,
    });
    scrub(&mut corpus, &record.incarnations, INCARNATION);
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    assert_no_material(&bytes);
    assert!(!bytes.contains(std::str::from_utf8(KEY_CANARY).unwrap()));
    assert!(!bytes.contains(TOKEN_CANARY));
    pin_set(
        SET,
        &[
            (
                "README.md",
                include_bytes!("../fixtures/manage-desktop-v1/README.md"),
            ),
            ("cases.json", bytes.as_bytes()),
        ],
    );
}
