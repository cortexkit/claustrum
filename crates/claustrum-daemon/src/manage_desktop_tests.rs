//! `manage.*` on the route of a paired desktop app (`fed-app:`): it needs its pairing but no
//! build mark, its person is asked about every change, and it reads why nobody was asked.

use super::*;

const DESKTOP: &str = "22222222222222222222222222222222";

/// The paired desktop app. Its route carries no build mark.
pub(super) fn desktop() -> PhoneCaller {
    PhoneCaller {
        class: ApproverClass::App,
        fingerprint: DESKTOP.into(),
        peer_build: None,
    }
}

/// The pairing roster of a computer that is paired with the desktop app and the phone.
pub(super) fn paired() -> Value {
    let mut roster = roster();
    let app = json!({"class":"app","fingerprint":DESKTOP,"pairing_id":"pairing-desktop"});
    roster["devices"].as_array_mut().unwrap().push(app);
    roster
}

/// A request from the paired desktop app. `None` when nothing was sent back.
async fn send(rig: &Rig, method: &str, params: Value) -> Option<Value> {
    call_as(rig, &desktop(), Ok(paired()), method, params).await
}

async fn ask(rig: &Rig, method: &str, params: Value) -> Value {
    let reply = send(rig, method, params).await;
    reply.expect("the route stays live")
}

/// [`prepare`] for every operation, the two labels included.
fn prepare_any(store: &EncryptedStore, method: &str) -> (Value, Option<Value>) {
    match method {
        SET_PLAN => {
            let body = json!({"credential_id":ID,"plan_tier":"pro","incarnation":key(store)});
            (body, Some(json!({"plan_tier":"pro"})))
        }
        SET_CHARGE_BASIS => {
            let body =
                json!({"credential_id":ID,"charge_basis":"metered_api","incarnation":key(store)});
            (body, Some(json!({"charge_basis":"metered_api"})))
        }
        _ => prepare(store, method),
    }
}

/// A program's file can be confirmed and removed only from a phone.
fn desktop_ops() -> impl Iterator<Item = &'static str> {
    OPS.into_iter().filter(|op| !is_program_change(op))
}

/// Every operation asks once at every level, also the two labels that a phone changes
/// without a question. Only `confirmed` changes anything.
#[tokio::test]
async fn a_desktop_is_asked_about_every_change_at_every_level() {
    let mut seed = 0;
    for level in LEVELS {
        for method in desktop_ops() {
            seed += 1;
            let rig = rig(seed);
            level.apply(&rig.store);
            let (body, success) = prepare_any(&rig.store, method);
            let at = format!("{method} at {level:?}");
            let before = audit_len(&rig.store);

            let declined = refused(error_codes::OPERATOR_DECLINED, json!({"reason":"person"}));
            set_reply(&rig, Ok(declined));
            let reply = ask(&rig, method, body.clone()).await;
            assert_eq!(code(&reply), "approval_declined", "{at}");
            set_reply(&rig, Err("timeout"));
            let reply = ask(&rig, method, body.clone()).await;
            assert_eq!(
                reply,
                json!({"error":{"code":"approval_unavailable","class":"transient","reason":"timeout"}}),
                "{at}"
            );
            assert_eq!(audit_len(&rig.store), before, "{at}: nothing changed");

            set_reply(&rig, Ok(confirmed()));
            let reply = ask(&rig, method, body).await;
            assert_eq!(Some(reply), success, "{at}");
            // The fixture row has no reported problem, so clearing it writes nothing.
            if method != CLEAR_CONDITION {
                let row = rig.store.read_audit(None).unwrap().pop().unwrap();
                assert!(audit_len(&rig.store) > before, "{at}: applied");
                // The choice between two versions adds which one was kept.
                let actor = row.actor.split(';').next().unwrap();
                assert_eq!(actor, format!("operator_device:fed-app:{DESKTOP}"), "{at}");
            }
            let sent = requests(&rig);
            assert_eq!(sent.len(), 3, "{at}: one request per call");
            for request in &sent {
                assert_one_phone_request(request, method);
            }
        }
    }
}

/// A label the row already has is answered like a phone's request for it: with success,
/// without a question and without a write. Any difference asks.
#[tokio::test]
async fn a_label_that_is_already_there_is_answered_without_a_question() {
    let rig = rig(201);
    let incarnation = key(&rig.store);
    let plan = |change: Value| {
        let mut body = json!({"credential_id":ID,"incarnation":incarnation});
        let fields = change.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(fields);
        body
    };
    let allowance = |amount: &str| json!({"amount":amount,"unit":"usd"});
    let steps = [
        (SET_PLAN, json!({"plan_tier":null}), false),
        (SET_PLAN, json!({"plan_tier":"pro"}), true),
        (SET_PLAN, json!({"plan_tier":"pro"}), false),
        (SET_PLAN, json!({"plan_tier":"pro","since_ms":5}), true),
        (SET_PLAN, json!({"plan_tier":"pro","since_ms":5}), false),
        (SET_PLAN, json!({"plan_tier":"pro"}), true),
        (SET_PLAN, json!({"plan_tier":"plus"}), true),
        (SET_PLAN, json!({"plan_tier":null}), true),
        (SET_CHARGE_BASIS, json!({"charge_basis":null}), false),
        (
            SET_CHARGE_BASIS,
            json!({"charge_basis":"metered_api"}),
            true,
        ),
        (
            SET_CHARGE_BASIS,
            json!({"charge_basis":"metered_api"}),
            false,
        ),
        (
            SET_CHARGE_BASIS,
            json!({"charge_basis":"metered_api","allowance":allowance("10")}),
            true,
        ),
        (
            SET_CHARGE_BASIS,
            json!({"charge_basis":"metered_api","allowance":allowance("10")}),
            false,
        ),
        (
            SET_CHARGE_BASIS,
            json!({"charge_basis":"metered_api","allowance":allowance("20")}),
            true,
        ),
        (
            SET_CHARGE_BASIS,
            json!({"charge_basis":"subscription_included"}),
            true,
        ),
    ];
    for (method, change, asks) in steps {
        let at = format!("{method} {change}");
        let (asked, written) = (requests(&rig).len(), audit_len(&rig.store));
        let reply = ask(&rig, method, plan(change.clone())).await;
        assert!(reply.get("error").is_none(), "{at}: {reply}");
        let expected = usize::from(asks);
        assert_eq!(requests(&rig).len(), asked + expected, "{at}");
        assert_eq!(audit_len(&rig.store), written + expected, "{at}");
        // The phone sends the value that is there now, which goes through the
        // counterpart's own code.
        let phone = call(&rig, method, plan(change)).await;
        assert_eq!(reply, phone, "{at}");
        assert_eq!(audit_len(&rig.store), written + expected, "{at}");
    }
}

/// The pairing decides, by class and fingerprint. A missing build mark refuses a phone and
/// says nothing about a desktop.
#[tokio::test]
async fn a_desktop_needs_its_pairing_and_no_build_mark() {
    let rig = rig(202);
    let incarnation = key(&rig.store);
    let before = audit_len(&rig.store);
    let paired_as_phone =
        json!({"devices":[{"class":"phone","fingerprint":DESKTOP,"pairing_id":"p"}]});
    let unavailable = || Err(federation::OutboundError::Unavailable("fixture".into()));
    let phone_without_mark = PhoneCaller {
        class: ApproverClass::Phone,
        ..desktop()
    };
    for op in desktop_ops() {
        let cases = [
            (desktop(), unavailable(), "pairing_unavailable"),
            (desktop(), Ok(roster()), "phone_not_registered"),
            (
                desktop(),
                Ok(paired_as_phone.clone()),
                "phone_not_registered",
            ),
            (
                phone_without_mark.clone(),
                Ok(paired_as_phone.clone()),
                "phone_not_attested",
            ),
            // Past the pairing, the body is read next.
            (desktop(), Ok(paired()), "invalid_params"),
        ];
        for (caller, roster, expected) in cases {
            // Sync is on, so every operation reads the body right after the pairing.
            let body = json!({"unknown":true});
            let reply = call_as(&rig, &caller, roster, op, body).await.unwrap();
            assert_eq!(code(&reply), expected, "{op} {:?}", caller.class);
        }
    }
    assert!(requests(&rig).is_empty());
    assert_eq!(audit_len(&rig.store), before);
    let reply = ask(&rig, LOGOUT, json!({"id":ID,"incarnation":incarnation})).await;
    assert_eq!(reply["state_changed"], true, "{reply}");
}

/// A yes that arrives after the desktop's route was bound again changes nothing, and the new
/// opener gets no reply.
#[tokio::test]
async fn a_desktop_route_rebound_during_the_question_changes_nothing() {
    for (index, method) in desktop_ops().enumerate() {
        let rig = rig_with(210 + index as u8, Some(Ok(confirmed())), |_, epochs| {
            Some(Box::new(move || {
                epochs.lock().unwrap().insert(CHANNEL, EPOCH + 1);
            }) as Hook)
        });
        let (body, _) = prepare_any(&rig.store, method);
        let before = audit_len(&rig.store);
        assert_eq!(send(&rig, method, body).await, None, "{method}");
        assert_eq!(audit_len(&rig.store), before, "{method}");
        assert_eq!(requests(&rig).len(), 1, "{method}");
    }
}

/// The two ordinary reasons why a desktop's person can't be asked come with a sentence.
/// Every other reason, and a phone's route, keep the plain form.
#[tokio::test]
async fn a_desktop_reads_why_nobody_could_be_asked() {
    let rig = rig(203);
    let (body, _) = prepare(&rig.store, LOGOUT);
    let before = audit_len(&rig.store);
    let plain =
        |reason: &str| json!({"code":"approval_unavailable","class":"transient","reason":reason});
    for (reason, message) in [
        (
            "no_key",
            Some("The other computer doesn't have this app's approval key yet."),
        ),
        (
            "not_connected",
            Some("Alfonso is disconnected on this computer. Try again when it reconnects."),
        ),
        ("no_presence", None),
        ("something_new", None),
    ] {
        let unavailable = refused(
            error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
            json!({"reason":reason}),
        );
        set_reply(&rig, Ok(unavailable));
        let mut expected = plain(reason);
        if let Some(message) = message {
            expected["message"] = json!(message);
        }
        let reply = ask(&rig, LOGOUT, body.clone()).await;
        assert_eq!(reply["error"], expected, "{reason}");
        let reply = call(&rig, LOGOUT, body.clone()).await;
        assert_eq!(reply["error"], plain(reason), "a phone, {reason}");
    }
    assert_eq!(audit_len(&rig.store), before);
}
