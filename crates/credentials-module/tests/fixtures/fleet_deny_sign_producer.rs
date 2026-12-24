use super::producer::{install_signing_key, pin_cases, Cases, Routes, CALLOSUM};
use super::*;
use ring::signature::{UnparsedPublicKey, ED25519};

/// Any caller but Connected Devices. Service Connections is a guard that denies.
const PLEXUS: u16 = 84;

fn deny() -> Value {
    json!({
        "computers": "fleet",
        "fleet_id": FLEET,
        "id": format!("{:032x}", 0x21),
        "issued_at_ms": 1_700_000_000_000u64,
        "issuer": "plexus",
        "kind": "fleet-deny/v1",
        "payload_digest": fingerprint(br#"{"forbids":"test-only"}"#),
    })
}

fn with(mut record: Value, member: &str, value: Value) -> Value {
    record[member] = value;
    record
}

fn request(record: &Value) -> Value {
    // `serde_json` keeps members sorted here, which makes these the canonical bytes.
    json!({"record_b64url": URL_SAFE_NO_PAD.encode(serde_json::to_vec(record).unwrap())})
}

fn refusal(code: &str, class: &str) -> Value {
    wrap_result(json!({"error": {"code": code, "class": class}}))
}

#[tokio::test]
async fn fleet_deny_sign_producer_samples_are_pinned() {
    let mut cases = Cases::new();
    let (surface, admin, store, _, _root) = scoped_rig_with_db(235);
    let routes = Routes::new(surface, admin);
    routes.admin.record_bind_at(
        PLEXUS,
        1,
        Principal::Reserved {
            module_id: "plexus".into(),
        },
        "",
    );
    install_signing_key(&store);
    // The seed that `install_signing_key` stores.
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let public_key = key.public_key().as_ref();
    // The README names this key for readers who check the signatures themselves.
    assert_eq!(
        URL_SAFE_NO_PAD.encode(public_key),
        "6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw"
    );

    let here = with(deny(), "computers", json!([MACHINE]));
    let reply = routes
        .capture(
            &mut cases,
            "no_current_fleet",
            CALLOSUM,
            RECORD_SIGN,
            request(&deny()),
        )
        .await;
    assert_eq!(reply, refusal("no_current_fleet", "permanent"));
    store.fleet_name_current(FLEET).unwrap();

    for (name, record) in [
        ("sign_deny_fleet", deny()),
        ("sign_deny_fleet_repeated", deny()),
        ("sign_deny_this_computer", here),
    ] {
        let reply = routes
            .capture(&mut cases, name, CALLOSUM, RECORD_SIGN, request(&record))
            .await;
        let signed = &reply["result"];
        assert_eq!(signed["signer"], json!({"key":"computer","box_id":MACHINE}));
        let input = json!({
            "kind": "fleet-signature/v1",
            "record_digest": fingerprint(&serde_json::to_vec(&record).unwrap()),
            "signer": signed["signer"],
        });
        let signature = URL_SAFE_NO_PAD
            .decode(signed["signature_b64url"].as_str().unwrap())
            .unwrap();
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(&serde_json::to_vec(&input).unwrap(), &signature)
            .unwrap();
    }
    assert_eq!(cases["sign_deny_fleet"], cases["sign_deny_fleet_repeated"]);

    let lift = json!({
        "computers": "fleet",
        "fleet_id": FLEET,
        "id": format!("{:032x}", 0x22),
        "issued_at_ms": 1_700_000_001_000u64,
        "issuer": "plexus",
        "kind": "fleet-deny-lift/v1",
        "lifts": [{
            "deny_digest": fingerprint(&serde_json::to_vec(&deny()).unwrap()),
            "deny_id": deny()["id"],
        }],
    });
    for (name, code, record) in [
        (
            "other_computer",
            "deny_not_addressed",
            with(deny(), "computers", json!([PEER])),
        ),
        (
            "this_and_another_computer",
            "deny_not_addressed",
            with(deny(), "computers", json!([MACHINE, PEER])),
        ),
        (
            "fleet_mismatch",
            "fleet_mismatch",
            with(deny(), "fleet_id", json!("b".repeat(32))),
        ),
        // The signing handler reads the real clock, so the date must stay ahead of it.
        (
            "issued_in_future",
            "issued_in_future",
            with(deny(), "issued_at_ms", json!(4_102_444_800_000u64)),
        ),
        (
            "issuer_claustrum",
            "deny_not_requested",
            with(deny(), "issuer", json!("claustrum")),
        ),
        (
            "deny_with_an_end",
            "record_invalid",
            with(deny(), "deliver_until_ms", json!(1_700_000_600_000u64)),
        ),
        ("lift", "record_kind_not_signable", lift),
    ] {
        let reply = routes
            .capture(&mut cases, name, CALLOSUM, RECORD_SIGN, request(&record))
            .await;
        assert_eq!(reply, refusal(code, "permanent"), "{name}");
    }

    let reply = routes
        .capture(
            &mut cases,
            "other_caller",
            PLEXUS,
            RECORD_SIGN,
            request(&deny()),
        )
        .await;
    assert_eq!(reply, crate::uniform_not_found());

    let (surface, admin, store, _, _root) = scoped_rig_with_db(234);
    store.fleet_name_current(FLEET).unwrap();
    let nameless = Routes::without_machine(surface, admin);
    let reply = nameless
        .capture(
            &mut cases,
            "machine_id_unavailable",
            CALLOSUM,
            RECORD_SIGN,
            request(&deny()),
        )
        .await;
    assert_eq!(reply, refusal("machine_id_unavailable", "transient"));
    pin_cases(&cases, "fleet-deny-sign-v1", "CK_EMIT_FLEET_DENY_VECTORS");
}
