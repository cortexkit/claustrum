//! `phone-fleet-connect-v1`: the phone answering a connection item of a grants-form install
//! card, recorded from the real `secret.request_flow_approval` and phone-route handlers.
//!
//! On a vault in `"fleet"` mode a declared install turns a saved key into a signed grant row
//! but still files a connect statement for a new connection. The phone answers that statement
//! with `secret.approve`, and the vault checks the envelope against the device's Connected
//! Devices consent key in the fleet key book, not the approval key the phone registered with
//! `secret.phone_keys_register`. A vault that has not switched checks the registered key.
//! `tests/fixtures/phone-fleet-connect-v1/README.md` describes each case.

use super::*;
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};

const SET: &str = "phone-fleet-connect-v1";
/// The phone's Connected Devices fingerprint; its route is `fed-phone:<this>`.
const PHONE: &str = "11111111111111111111111111111111";
const PAIRING: &str = "pair-A";
/// The secret material `Rig::put_saved_key` stores for the saved key; no sample may carry it.
const SAVED_KEY_MATERIAL: &[u8] = b"fixture";

/// The approval key the phone registers with each vault through `secret.phone_keys_register`.
fn registered_key() -> SigningKey {
    SigningKey::from_slice(&[0x6b; 32]).unwrap()
}

fn public(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `method` on the phone's route, through the handler the route calls, with Connected
/// Devices listing the phone's pairing and the clock fixed at `NOW`.
async fn phone(rig: &Rig, method: &str, params: &Value) -> Value {
    crate::secret_phone::BROKER_ACTION_TEST_CLOCK_MS.set(Some(NOW));
    let answer = crate::secret_phone::serve_with_lookup(
        Arc::clone(&rig.store),
        PHONE,
        Some("production"),
        method,
        params,
        tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE,
        async {
            Some(json!({"devices":[{"class":"phone","fingerprint":PHONE,"pairing_id":PAIRING}]}))
        },
    )
    .await;
    crate::secret_phone::BROKER_ACTION_TEST_CLOCK_MS.set(None);
    let crate::secret_phone::PhoneAnswer::Reply(reply) = answer else {
        panic!("{method}: expected a phone reply");
    };
    reply
}

/// Register the phone's deposit and approval keys with `rig`'s vault.
async fn register(rig: &Rig) -> Value {
    let params =
        json!({"deposit_pub":hex(&[0x42; 32]), "approval_pub":hex(&public(&registered_key()))});
    let reply = phone(rig, "secret.phone_keys_register", &params).await;
    assert_eq!(reply, json!({"status":"stored"}));
    json!({"method":"secret.phone_keys_register", "request":params, "reply":reply})
}

/// `secret.request_flow_approval` as Automations sends it.
fn flow_ask(rig: &Rig, request: &Value) -> Value {
    json!({"method":"secret.request_flow_approval", "request":request, "reply":rig.ask(request)})
}

/// Ask for a connection item and return the vault's statement reply under a fixed request id.
///
/// The vault draws 80 random bits for a statement's request id, and the phone signs that id,
/// so a sample must fix it before the phone answers. The first ask files the statement; the
/// test then renames the filed request to an id that keeps the drawn time part and ends in
/// `serial`, in every table that holds it, with the statement bytes rewritten to match. The
/// recorded reply is the second ask's: the vault hands back a request it filed for the same
/// item only when the stored statement equals the one it would build for that id, so the
/// recording proves the rewritten bytes are the vault's own.
fn ask_connection(rig: &Rig, request: &Value, serial: u8) -> Value {
    let first = rig.ask(request);
    assert_eq!(first["status"], "approval_required", "{first}");
    let drawn = first["request_id"].as_str().unwrap().to_owned();
    let fixed = format!("{}{:016}", &drawn[..10], serial);
    let statement = String::from_utf8(
        URL_SAFE_NO_PAD
            .decode(first["statement_b64url"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
    .replace(&drawn, &fixed)
    .into_bytes();
    rig.db
        .execute_batch("PRAGMA foreign_keys = OFF; BEGIN;")
        .unwrap();
    rig.db
        .execute(
            "UPDATE flow_entry_requests SET request_id = ?1, statement_bytes = ?2 WHERE request_id = ?3",
            rusqlite::params![fixed, statement, drawn],
        )
        .unwrap();
    rig.db
        .execute(
            "UPDATE secret_filed_requests SET request_id = ?1, statement_bytes = ?2, statement_sha256 = ?3
              WHERE request_id = ?4",
            rusqlite::params![fixed, statement, sha256_hex(&statement), drawn],
        )
        .unwrap();
    rig.db
        .execute(
            "UPDATE secret_filed_request_generations SET request_id = ?1 WHERE request_id = ?2",
            rusqlite::params![fixed, drawn],
        )
        .unwrap();
    rig.db.execute_batch("COMMIT;").unwrap();

    let call = flow_ask(rig, request);
    let reply = &call["reply"];
    assert_eq!(reply["status"], "approval_required", "{call}");
    assert_eq!(reply["request_id"], fixed.as_str());
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(reply["statement_b64url"].as_str().unwrap())
            .unwrap(),
        statement
    );
    assert_eq!(reply["expires_at_ms"], first["expires_at_ms"]);
    let decoded: Value = serde_json::from_slice(&statement).unwrap();
    assert_eq!(decoded["v"], "ck-secret-flow-connect-statement/v1");
    assert!(decoded.get("mode").is_none(), "{decoded}");
    call
}

/// The phone's `secret.approve` params for the statement in `reply`: an envelope naming
/// `fingerprint` as its signer, signed by `key`.
fn approve_params(reply: &Value, fingerprint: &str, key: &SigningKey) -> Value {
    let statement = URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    let envelope = credentials_core::agent_secret::ApprovalEnvelope {
        v: "ck-secret-use-envelope/v1".into(),
        items: vec![credentials_core::agent_secret::ApprovalItem {
            request_id: reply["request_id"].as_str().unwrap().into(),
            statement_sha256: sha256_hex(&statement),
        }],
        decision: "allow".into(),
        duration: "version".into(),
        grant_expires_at_ms: 0,
        device_fingerprint: fingerprint.into(),
        issued_at_ms: u64::try_from(NOW).unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    sign(&envelope, key)
}

fn sign(envelope: &[u8], key: &SigningKey) -> Value {
    // RFC 6979 signatures: the same key and bytes give the same signature on every run.
    let signature: Signature = key.sign(envelope);
    json!({"envelope_b64url":URL_SAFE_NO_PAD.encode(envelope),
        "signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())})
}

/// What the vault holds for the connection request after an answer: whether the request is
/// consumed, how many connection grants exist, and how many answers it saved for resends.
fn vault_after(rig: &Rig, request_id: &str) -> Value {
    let consumed: bool = rig
        .db
        .query_row(
            "SELECT consumed FROM flow_entry_requests WHERE request_id = ?1",
            [request_id],
            |row| row.get(0),
        )
        .unwrap();
    json!({"request_consumed":consumed, "flow_entry_grants":rig.count("flow_entry_grants"),
        "saved_approval_replies":rig.count("secret_approval_replies")})
}

fn approve_call(params: &Value, reply: &Value, after: Value) -> Value {
    json!({"method":"secret.approve", "request":params, "reply":reply, "vault_after":after})
}

#[tokio::test]
async fn phone_fleet_connect_samples_are_pinned() {
    // One install on a fleet vault: a saved OpenAI key and a new Anthropic connection.
    let saved = api_request(
        json!({"name":"fetch-key", "credential":saved_key_id()}),
        host("openai"),
    );
    let connection = api_request(
        json!({"name":"anthropic", "provider":"anthropic", "connect_ref":"new-key"}),
        host("anthropic"),
    );
    let fleet = rig(46, true);
    let consent = count_consent_key(&fleet);
    let consent_fingerprint = sha256_hex(&public(&consent));
    fleet.put_saved_key(saved_key_id());
    let mut cases = Vec::new();

    let fleet_register = register(&fleet).await;
    let (saved_call, connection_call) = with_fixed_ids(0x0202_0000, || {
        (
            flow_ask(&fleet, &saved),
            ask_connection(&fleet, &connection, 0),
        )
    });
    assert!(reader_accepts(&saved_call["reply"]), "{saved_call}");
    let statement = connection_call["reply"].clone();
    let request_id = statement["request_id"].as_str().unwrap().to_owned();
    cases.push(json!({"case":"declared-install", "vault":"fleet",
        "calls":[fleet_register, saved_call, connection_call]}));

    // The envelope the phone must send: it names the consent key and is signed by it.
    let consent_params = approve_params(&statement, &consent_fingerprint, &consent);

    // The same envelope signed with the registered approval key: the consent key does not
    // verify it, so the whole reply is `approval_invalid`.
    let mut registered_params = consent_params.clone();
    registered_params["signature_b64url"] = sign(
        &URL_SAFE_NO_PAD
            .decode(consent_params["envelope_b64url"].as_str().unwrap())
            .unwrap(),
        &registered_key(),
    )["signature_b64url"]
        .clone();
    let reply = phone(&fleet, "secret.approve", &registered_params).await;
    assert_eq!(
        reply,
        json!({"error":{"code":"approval_invalid","class":"permanent"}})
    );
    let nothing_granted = json!({"request_consumed":false, "flow_entry_grants":0,
        "saved_approval_replies":0});
    assert_eq!(vault_after(&fleet, &request_id), nothing_granted);
    let wrong_signature =
        approve_call(&registered_params, &reply, vault_after(&fleet, &request_id));
    // The envelope a phone still answering as before the switch sends: it names the phone's
    // route fingerprint, which is not in the fleet key book.
    let forwarded_params = approve_params(&statement, PHONE, &registered_key());
    let reply = phone(&fleet, "secret.approve", &forwarded_params).await;
    assert_eq!(
        reply,
        json!({"results":[{"request_id":request_id, "outcome":"refused",
            "code":"approval_key_unknown"}]})
    );
    assert_eq!(vault_after(&fleet, &request_id), nothing_granted);
    let forwarded_form = approve_call(&forwarded_params, &reply, vault_after(&fleet, &request_id));
    cases.push(json!({"case":"registered-key-refused", "vault":"fleet",
        "calls":[wrong_signature, forwarded_form]}));

    // The consent key's envelope is granted; the earlier refusals saved no answer for it.
    let reply = phone(&fleet, "secret.approve", &consent_params).await;
    assert_eq!(
        reply,
        json!({"results":[{"request_id":request_id, "outcome":"granted"}]})
    );
    let after = vault_after(&fleet, &request_id);
    assert_eq!(after["request_consumed"], true);
    assert_eq!(after["flow_entry_grants"], 1);
    cases.push(json!({"case":"consent-key-granted", "vault":"fleet",
        "calls":[approve_call(&consent_params, &reply, after)]}));

    // For contrast, a vault that has not switched takes the same connection item answered with
    // the registered approval key, in an envelope naming the phone's route fingerprint.
    let forwarded = rig(47, false);
    let forwarded_register = register(&forwarded).await;
    let connection_call = ask_connection(&forwarded, &connection, 1);
    let statement = connection_call["reply"].clone();
    let request_id = statement["request_id"].as_str().unwrap().to_owned();
    let params = approve_params(&statement, PHONE, &registered_key());
    let reply = phone(&forwarded, "secret.approve", &params).await;
    assert_eq!(
        reply,
        json!({"results":[{"request_id":request_id, "outcome":"granted"}]})
    );
    let after = vault_after(&forwarded, &request_id);
    assert_eq!(after["request_consumed"], true);
    assert_eq!(after["flow_entry_grants"], 1);
    cases.push(
        json!({"case":"forwarded-vault-registered-key", "vault":"forwarded",
        "calls":[forwarded_register, connection_call, approve_call(&params, &reply, after)]}),
    );

    let samples = json!({
        "samples": SET,
        "at_ms": NOW,
        "vault_member_id": MEMBER,
        "phone": {"fingerprint":PHONE, "pairing_id":PAIRING, "build":"production",
            "registered_approval_public_key_hex":hex(&public(&registered_key())),
            "registered_approval_key_fingerprint":sha256_hex(&public(&registered_key())),
            "consent_public_key_hex":hex(&public(&consent)),
            "consent_key_fingerprint":consent_fingerprint},
        "cases": cases,
    });
    let text = samples.to_string();
    for form in [
        URL_SAFE_NO_PAD.encode(SAVED_KEY_MATERIAL),
        hex(SAVED_KEY_MATERIAL),
    ] {
        assert!(!text.contains(&form), "a sample carries secret material");
    }
    crate::phone_sample_pin::pin(SET, "CK_EMIT_SECRET_VECTORS", &samples);
}
