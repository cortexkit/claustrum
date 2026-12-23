//! Which approval key a paired phone may register and sign with, for each proof of the
//! genuine app that Callosum reports on the phone's row (`attested_by`).

use super::*;
use crate::tests::phone_build_bind;
use credentials_core::federation::{ApproverClass, ApproverDevice};

const PAIRED_DEVICES_V7: &[u8] =
    include_bytes!("../fixtures/callosum/paired-devices-v7/cases.json");

fn public(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn phone_roster(attested_by: Option<Value>, proof: Option<&[u8]>) -> Value {
    let proof = proof.map(digest);
    let mut body = roster(proof.as_deref(), PAIRING);
    body["devices"][0]["class"] = json!("phone");
    if let Some(attested_by) = attested_by {
        body["devices"][0]["attested_by"] = attested_by;
    }
    body
}

fn android(proof: Option<&[u8]>) -> Value {
    phone_roster(Some(json!("android_key")), proof)
}

fn status(status: &str) -> Value {
    json!({"result":{"status":status}})
}

impl Fixture {
    async fn phone() -> Self {
        let f = Self::new().await;
        f.bind_phone(FP).await;
        f
    }

    async fn bind_phone(&self, fingerprint: &str) {
        phone_build_bind(
            &self.rig.surface,
            &self.rig.admin,
            &self.rig.routes,
            (7, 1),
            format!("fed-phone:{fingerprint}"),
            Some(json!("production")),
        )
        .await;
    }

    async fn ask(&self, method: &str, params: &Value) -> Value {
        self.send(method, params, NOW, FrameType::Response).await
    }

    async fn register(&self, key: &[u8]) -> Value {
        self.ask(REGISTER, &register_params(key)).await
    }

    /// Send a request that must be refused with `code` and write nothing at all: no key,
    /// pairing observation, diagnostic or audit row.
    async fn refused_unwritten(&self, method: &str, params: &Value, code: &str) {
        let db = self.rig.db();
        let version = || {
            db.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
                .unwrap()
        };
        let before = version();
        assert_eq!(self.ask(method, params).await, refusal(code), "{method}");
        assert_eq!(version(), before, "{method} must not write");
    }

    fn stored(&self, fingerprint: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        let db = self.rig.db();
        let mut rows = db
            .prepare(
                "SELECT deposit_pub, approval_pub FROM secret_phone_keys WHERE fingerprint = ?1",
            )
            .unwrap();
        let mut rows = rows
            .query_map([fingerprint], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap();
        let first = rows.next().map(Result::unwrap);
        assert!(rows.next().is_none(), "one pairing holds one key row");
        first
    }
}

#[tokio::test]
async fn android_row_decides_which_approval_key_is_registered_and_replaced() {
    let f = Fixture::phone().await;
    let (first, second) = (public(&signer()), public(&replacement_signer()));

    for proof in [None, Some(second.as_slice())] {
        f.answer_roster(android(proof));
        f.refused_unwritten(REGISTER, &register_params(&first), "approval_key_unproven")
            .await;
    }
    assert_eq!(f.stored(FP), None);

    // A row that proves an RSA key doesn't make RSA acceptable on a phone route.
    f.answer_roster(android(Some(RSA_SPKI)));
    let error = f
        .send(REGISTER, &register_params(RSA_SPKI), NOW, FrameType::Error)
        .await;
    assert_eq!(error["code"], "invalid_params");

    f.answer_roster(android(Some(&first)));
    assert_eq!(f.register(&first).await, status("stored"));
    assert_eq!(f.register(&first).await, status("already_stored"));

    // While the row still proves the stored key, neither of the phone's keys changes.
    f.refused_unwritten(REGISTER, &register_params(&second), "approval_key_unproven")
        .await;
    let mut new_deposit = register_params(&first);
    new_deposit["deposit_pub"] = json!(hex(&[0x43; 32]));
    let audit = f.rig.store.read_audit(None).unwrap();
    assert_eq!(
        f.ask(REGISTER, &new_deposit).await,
        refusal("phone_key_conflict")
    );
    assert_eq!(f.rig.store.read_audit(None).unwrap(), audit);
    assert_eq!(f.stored(FP), Some((vec![0x42; 32], first.clone())));

    f.answer_roster(android(Some(&second)));
    f.refused_unwritten(REGISTER, &register_params(&first), "approval_key_unproven")
        .await;
    let mut replacement = register_params(&second);
    replacement["deposit_pub"] = json!(hex(&[0x43; 32]));
    assert_eq!(f.ask(REGISTER, &replacement).await, status("replaced"));
    assert_eq!(f.stored(FP), Some((vec![0x43; 32], second)));
    let replaced = f.rig.store.read_audit(None).unwrap();
    assert_eq!(replaced.len(), audit.len() + 1);
    let row = replaced
        .iter()
        .find(|row| row.op == "secret_phone_replace")
        .unwrap();
    assert_eq!(row.actor, format!("fed-phone:{FP}"));
}

#[tokio::test]
async fn android_signed_answers_need_a_row_that_names_the_stored_key() {
    let f = Fixture::phone().await;
    let (stored, other) = (public(&signer()), public(&replacement_signer()));
    f.answer_roster(android(Some(&stored)));
    assert_eq!(f.register(&stored).await, status("stored"));
    let (secret, _) = secret_params(&f);
    let (access, _) = access_params(&f);
    let approved = f.ask("access.approve", &access).await;
    assert_eq!(approved["result"]["state"], "approved");

    let seal = json!({
        "envelope_b64url":"AA", "signature_b64url":"AA", "credential_id_b64url":"AA",
        "kem_ciphertext_b64url":URL_SAFE_NO_PAD.encode([0; 1088]),
        "sealed_prf_b64url":URL_SAFE_NO_PAD.encode([0; 72]),
    });
    let device = ApproverDevice {
        class: ApproverClass::Phone,
        fingerprint: FP,
    };
    // Filing a recovery card first asks whether any paired approver could answer it.
    let can_answer = |body: &Value| {
        let federation::Lookup::Found(pairing) =
            federation::ingress::decode_approver_pairing(body, device)
        else {
            panic!("the phone is paired");
        };
        f.rig
            .store
            .secret_approver_keys_registered(device, &pairing)
            .unwrap()
    };
    for proof in [Some(other.as_slice()), None] {
        let body = android(proof);
        assert!(!can_answer(&body));
        f.answer_roster(body);
        for (method, params) in [
            // The access approval was already recorded, so this one is a retry.
            ("access.approve", &access),
            ("secret.approve", &secret),
            ("manifest.approve", &secret),
            ("policy.approve_action", &secret),
            ("secret.delete", &secret),
            ("secret.delete", &json!({"name":"sample-secret"})),
            ("recovery.passkey_seal_phone", &seal),
        ] {
            f.refused_unwritten(method, params, "approval_key_unproven")
                .await;
        }
    }

    let body = android(Some(&stored));
    assert!(can_answer(&body));
    f.answer_roster(body);
    assert_eq!(f.ask("access.approve", &access).await, approved);
    let granted = f.ask("secret.approve", &secret).await;
    assert_eq!(granted["result"]["results"][0]["outcome"], "granted");
}

#[tokio::test]
async fn phone_without_an_accepted_proof_keeps_its_keys_but_registers_none() {
    let f = Fixture::phone().await;
    let (first, second) = (public(&signer()), public(&replacement_signer()));
    let unaccepted = [
        json!("none"),
        json!("a_later_proof"),
        json!(""),
        json!(true),
        json!(["android_key"]),
        Value::Null,
    ];
    for attested_by in &unaccepted {
        // Naming the submitted key doesn't stand in for the missing proof.
        f.answer_roster(phone_roster(Some(attested_by.clone()), Some(&first)));
        f.refused_unwritten(REGISTER, &register_params(&first), "phone_not_attested")
            .await;
        assert_eq!(f.stored(FP), None, "{attested_by}");
    }

    f.answer_roster(phone_roster(Some(json!("app_attest")), None));
    assert_eq!(f.register(&first).await, status("stored"));
    let keys = f.stored(FP);
    let audit = f.rig.store.read_audit(None).unwrap();
    let mut new_deposit = register_params(&first);
    new_deposit["deposit_pub"] = json!(hex(&[0x43; 32]));
    for attested_by in &unaccepted {
        f.answer_roster(phone_roster(Some(attested_by.clone()), Some(&second)));
        for changed in [&register_params(&second), &new_deposit] {
            f.refused_unwritten(REGISTER, changed, "phone_not_attested")
                .await;
        }
        assert_eq!(f.register(&first).await, status("already_stored"));
        assert_eq!(f.stored(FP), keys, "{attested_by}");
        assert_eq!(f.rig.store.read_audit(None).unwrap(), audit);
    }

    // The route's release mark, not the row, still admits signed answers.
    f.answer_roster(phone_roster(Some(json!("none")), None));
    let (access, _) = access_params(&f);
    let approved = f.ask("access.approve", &access).await;
    assert_eq!(approved["result"]["state"], "approved");
}

#[tokio::test]
async fn iphone_and_older_rows_keep_create_only_keys() {
    let (first, second) = (public(&signer()), public(&replacement_signer()));
    for attested_by in [Some(json!("app_attest")), None] {
        let f = Fixture::phone().await;
        // The row names the iPhone's other key, which must not matter here.
        f.answer_roster(phone_roster(attested_by.clone(), Some(&second)));
        assert_eq!(f.register(&first).await, status("stored"));
        assert_eq!(f.register(&first).await, status("already_stored"));
        assert_eq!(f.register(&second).await, refusal("phone_key_conflict"));
        assert_eq!(f.stored(FP), Some((vec![0x42; 32], first.clone())));

        let (secret, _) = secret_params(&f);
        let granted = f.ask("secret.approve", &secret).await;
        assert_eq!(granted["result"]["results"][0]["outcome"], "granted");
    }
}

#[tokio::test]
async fn callosum_v7_phone_rows_drive_registration() {
    let vectors: Value = serde_json::from_slice(PAIRED_DEVICES_V7).unwrap();
    let case = |name: &str| {
        vectors["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()
    };
    let read = &case("phone_proofs_read")["reply"];
    let [android_without_key, iphone, android, unproven] =
        read["devices"].as_array().unwrap().as_slice()
    else {
        panic!("phone_proofs_read lists four phones");
    };
    let proofs = [android_without_key, iphone, android, unproven].map(|row| &row["attested_by"]);
    assert_eq!(proofs, ["android_key", "app_attest", "android_key", "none"]);
    let id = |row: &Value| row["fingerprint"].as_str().unwrap().to_owned();
    let (iphone_key, android_key) = (
        decode(&iphone["approval_public_key_b64url"]),
        decode(&android["approval_public_key_b64url"]),
    );

    let f = Fixture::new().await;
    f.answer_roster(read.clone());
    for (row, key, code) in [
        (android, &iphone_key, "approval_key_unproven"),
        (android_without_key, &android_key, "approval_key_unproven"),
        (unproven, &android_key, "phone_not_attested"),
    ] {
        f.bind_phone(&id(row)).await;
        f.refused_unwritten(REGISTER, &register_params(key), code)
            .await;
        assert_eq!(f.stored(&id(row)), None);
    }
    // The key registered here is not the one an iPhone's row names.
    f.bind_phone(&id(iphone)).await;
    assert_eq!(f.register(&android_key).await, status("stored"));

    // The phone's key before it changed to the published one.
    let mut earlier = read.clone();
    earlier["devices"][2]["approval_key_fingerprint"] = json!(digest(&iphone_key));
    f.bind_phone(&id(android)).await;
    f.answer_roster(earlier);
    assert_eq!(f.register(&iphone_key).await, status("stored"));
    f.answer_roster(read.clone());
    assert_eq!(f.register(&android_key).await, status("replaced"));
    assert_eq!(
        f.stored(&id(android)),
        Some((vec![0x42; 32], android_key.clone()))
    );

    // Google withdraws the other Android phone's key between the two notices.
    let [mut before, after]: [Value; 2] = case("phone_proofs_watch")["notices"]
        .as_array()
        .unwrap()
        .clone()
        .try_into()
        .unwrap();
    let phone = id(android_without_key);
    before["devices"][0]["approval_key_fingerprint"] = json!(digest(&android_key));
    f.bind_phone(&phone).await;
    f.answer_roster(before);
    assert_eq!(f.register(&android_key).await, status("stored"));
    f.answer_roster(after);
    f.refused_unwritten(
        REGISTER,
        &register_params(&iphone_key),
        "phone_not_attested",
    )
    .await;
    assert_eq!(f.register(&android_key).await, status("already_stored"));
    assert_eq!(f.stored(&phone), Some((vec![0x42; 32], android_key)));
}
