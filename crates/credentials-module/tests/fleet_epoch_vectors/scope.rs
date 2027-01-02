use super::{
    call, call_as, decode, encode, install, key, member, open_wrap, pinned_cases, public, seal_wrap,
};
use crate::support::{
    temp_root, HomeStore, Reply, SharedCallosumStandIn, VaultFixture, TARGET_MODULE,
};
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::fleet::{FleetWrap, WRAP_DOMAIN};
use credentials_core::EncryptedStore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc};

pub(super) const F_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(super) const F_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub(super) const F_C: &str = "cccccccccccccccccccccccccccccccc";

pub(super) struct Samples<'a> {
    pub(super) store: &'a Arc<EncryptedStore>,
    pub(super) fixture: &'a VaultFixture,
    pub(super) cases: Vec<Value>,
}

impl Samples<'_> {
    pub(super) async fn record(
        &mut self,
        name: &str,
        method: &str,
        params: Value,
        expected: Value,
    ) {
        self.record_as("entorhinal", name, method, params, expected)
            .await;
    }

    pub(super) async fn record_as(
        &mut self,
        caller: &str,
        name: &str,
        method: &str,
        params: Value,
        expected: Value,
    ) {
        let response = call_as(
            self.store,
            Some(self.fixture),
            caller,
            method,
            params.clone(),
        )
        .await;
        assert_eq!(response, expected, "{name}");
        self.cases
            .push(json!({"name":name,"caller":format!("reserved:{caller}"),
            "method":method,"params":params,"response":response}));
    }
}

pub(super) fn refusal(code: &str, class: &str) -> Value {
    json!({"error":{"code":code,"class":class}})
}

fn invalid_params() -> Value {
    json!({"transport_error":{"code":"invalid_params","message":"params not decodable: invalid fleet parameters"}})
}

fn pinned_open_items(cases: &Value) -> Vec<Value> {
    cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "open_held_batch")
        .expect("the pinned batch contains both production-sealed records")["params"]["items"]
        .as_array()
        .unwrap()
        .clone()
}

pub(super) async fn mint(
    store: &Arc<EncryptedStore>,
    fixture: &VaultFixture,
    members: &[String],
) -> Value {
    let reply = call(
        store,
        Some(fixture),
        "fleet.epoch_mint",
        json!({"members":members}),
    )
    .await;
    assert!(reply["mint_id"].is_string(), "fixture mint must succeed");
    json!({"epoch":reply["epoch"],"mint_id":reply["mint_id"]})
}

fn set_self(store: &EncryptedStore, n: usize) {
    store
        .set_federation_self_member_audited(&member(n), AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
}

#[tokio::test]
async fn fleet_scope_samples_are_producer_generated_and_pinned() {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fleet-scope-v1");
    let emitting = std::env::var_os("CK_EMIT_FLEET_SCOPE_VECTORS").is_some();
    let pinned = pinned_cases(&folder.join("cases.json"), emitting);

    let root = temp_root("fleet-scope-vectors");
    let bus = SharedCallosumStandIn::start(root.path()).await;
    let a = VaultFixture::new(root.path(), "a", &format!("{:032x}", 1), &bus);
    let b = VaultFixture::new(root.path(), "b", &format!("{:032x}", 2), &bus);
    let a_store = HomeStore::open(&a.data_dir).store;
    let b_store = HomeStore::open(&b.data_dir).store;
    let a_pem = install(&a_store, 1, 0x11);
    let b_pem = install(&b_store, 2, 0x22);
    let a_public = public(&a_pem);
    let b_public = public(&b_pem);
    let peers: Vec<Value> = [(1, a_public), (2, b_public)]
        .into_iter()
        .map(|(n, public)| {
            let hex: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
            json!({"fingerprint":format!("{n:032x}"),"class":"computer","key_record":{"keys":{
                "fleet_epoch_wrap_x25519":{"pub":hex,"version":"1"}}}})
        })
        .collect();
    bus.answer(
        TARGET_MODULE,
        "callosum.peer_keys_read",
        Reply::Ok(json!({"peers":peers})),
    );

    assert_eq!(
        call(&a_store, None, "fleet.name_current", json!({"fleet":F_A})).await,
        json!({"fleet":F_A,"named":true})
    );
    let mut keys = Vec::new();
    let mut open_items = pinned.as_ref().map_or_else(Vec::new, pinned_open_items);
    let mut opened_items = Vec::new();
    let mut last_body = Value::Null;
    for (epoch, seed) in [(1, 0x31), (2, 0x32)] {
        keys.push(key(epoch, seed));
        last_body = json!({"keys":keys,"kind":"join","v":WRAP_DOMAIN});
        let seed_wrap = seal_wrap(&b_pem, &a_public, 2, 1, &last_body, seed);
        assert_eq!(
            call(
                &a_store,
                Some(&a),
                "fleet.epoch_import",
                json!({"wrap":seed_wrap})
            )
            .await,
            json!({"epochs":[epoch],"already_held":false})
        );
        let plaintext = encode(format!("fleet A record at epoch {epoch}"));
        let aad = encode(b"fleet scope sample");
        if pinned.is_none() {
            let sealed = call(
                &a_store,
                None,
                "fleet.epoch_seal",
                json!({"aad":aad,"plaintext":plaintext}),
            )
            .await;
            assert_eq!(sealed["epoch"], epoch);
            open_items.push(json!({"epoch":epoch,"nonce":sealed["nonce"],
                "ciphertext":sealed["ciphertext"],"aad":aad}));
        }
        opened_items.push(json!({"plaintext":plaintext}));
    }
    // Keep the real wrap payload, but regenerate its HPKE encapsulation with
    // fixed test input so the scoped import request is byte-stable.
    let produced = call(
        &a_store,
        Some(&a),
        "fleet.epoch_wrap_for",
        json!({"member_id":member(2)}),
    )
    .await;
    let wrap: FleetWrap = serde_json::from_value(produced["wrap"].clone()).unwrap();
    let body = open_wrap(&b_pem, &a_public, &wrap);
    assert_eq!(body, last_body);
    let join = seal_wrap(&a_pem, &b_public, 1, 2, &body, 0x41);

    let mut samples = Samples {
        store: &b_store,
        fixture: &b,
        cases: Vec::new(),
    };
    let a_target = json!({"fleet":F_A});
    let b_target = json!({"fleet":F_B});
    let c_target = json!({"fleet":F_C});
    let import_a = json!({"fleet":F_A,"wrap":join});
    samples
        .record(
            "list_unnamed",
            "fleet.list",
            json!({}),
            json!({"current":null,
        "fleets":[{"fleet":null,"current_epoch":null,"epochs":[]}]}),
        )
        .await;
    samples
        .record(
            "import_while_unnamed",
            "fleet.epoch_import",
            import_a.clone(),
            refusal("fleet_unnamed", "permanent"),
        )
        .await;
    samples
        .record(
            "name_current",
            "fleet.name_current",
            b_target.clone(),
            json!({"fleet":F_B,"named":true}),
        )
        .await;
    samples
        .record(
            "name_retry",
            "fleet.name_current",
            b_target.clone(),
            json!({"fleet":F_B,"named":false}),
        )
        .await;
    samples
        .record(
            "name_conflict",
            "fleet.name_current",
            a_target.clone(),
            refusal("fleet_name_conflict", "permanent"),
        )
        .await;

    let pending = mint(&b_store, &b, &[member(1), member(2)]).await;
    assert_eq!(
        call(&b_store, None, "fleet.epoch_commit", pending).await,
        json!({"epoch":1,"state":"current"})
    );
    samples
        .record(
            "import_held",
            "fleet.epoch_import",
            import_a,
            json!({"epochs":[1,2],"already_held":false}),
        )
        .await;
    samples
        .record(
            "list_current_and_held",
            "fleet.list",
            json!({}),
            json!({"current":F_B,
        "fleets":[{"fleet":F_B,"current_epoch":1,"epochs":[1]},
            {"fleet":F_A,"current_epoch":2,"epochs":[1,2]}]}),
        )
        .await;
    samples
        .record(
            "status_held",
            "fleet.epoch_status",
            a_target.clone(),
            json!({"current":2,"held":[1,2],"pending":null,"sealing_blocked_by":[]}),
        )
        .await;
    samples
        .record(
            "status_unknown",
            "fleet.epoch_status",
            c_target.clone(),
            refusal("fleet_not_held", "permanent"),
        )
        .await;

    assert_eq!(open_items.len(), 2);
    assert_eq!(open_items[0]["epoch"], 1);
    assert_eq!(open_items[1]["epoch"], 2);
    let mut open = open_items[0].clone();
    open["fleet"] = json!(F_A);
    let batch = json!({"fleet":F_A,"items":open_items});
    samples
        .record(
            "open_held",
            "fleet.epoch_open",
            open.clone(),
            opened_items[0].clone(),
        )
        .await;
    samples
        .record(
            "open_held_batch",
            "fleet.epoch_open_batch",
            batch.clone(),
            json!({"items":opened_items}),
        )
        .await;
    let mut unknown_batch = batch.clone();
    unknown_batch["fleet"] = json!(F_C);
    samples
        .record(
            "open_batch_unknown",
            "fleet.epoch_open_batch",
            unknown_batch,
            refusal("fleet_not_held", "permanent"),
        )
        .await;
    samples
        .record(
            "seal_rejects_selector",
            "fleet.epoch_seal",
            json!({"fleet":F_A,"aad":"","plaintext":""}),
            invalid_params(),
        )
        .await;
    for caller in ["prefrontal", "magic-context"] {
        samples
            .record_as(
                caller,
                &format!("{caller}_list_refused"),
                "fleet.list",
                json!({}),
                refusal("not_found", "permanent"),
            )
            .await;
        samples
            .record_as(
                caller,
                &format!("{caller}_open_rejects_selector"),
                "fleet.epoch_open",
                open.clone(),
                invalid_params(),
            )
            .await;
        samples
            .record_as(
                caller,
                &format!("{caller}_batch_rejects_selector"),
                "fleet.epoch_open_batch",
                batch.clone(),
                invalid_params(),
            )
            .await;
    }

    // At capacity even a well-formed wrap that would fail authentication is
    // refused before the store tries to open it.
    let mut bad_wrap = serde_json::to_value(join).unwrap();
    let mut ct = decode(&bad_wrap["ct"]);
    ct[0] ^= 1;
    bad_wrap["ct"] = json!(encode(ct));
    samples
        .record(
            "import_third_fleet",
            "fleet.epoch_import",
            json!({"fleet":F_C,"wrap":bad_wrap}),
            refusal("fleet_epoch_capacity", "permanent"),
        )
        .await;

    let pending = mint(&b_store, &b, &[member(1), member(2)]).await;
    assert_eq!(pending["epoch"], 2);
    samples
        .record(
            "adopt_while_pending",
            "fleet.adopt",
            a_target.clone(),
            refusal("fleet_epoch_pending", "transient"),
        )
        .await;
    assert_eq!(
        call(&b_store, None, "fleet.epoch_discard", pending).await,
        json!({"epoch":2,"state":"discarded"})
    );

    // The held fleet contains members 1 and 2, not B's temporary Self id.
    set_self(&b_store, 3);
    samples
        .record(
            "adopt_nonmember",
            "fleet.adopt",
            a_target.clone(),
            refusal("fleet_members_mismatch", "permanent"),
        )
        .await;
    set_self(&b_store, 2);
    samples
        .record(
            "adopt_held",
            "fleet.adopt",
            a_target.clone(),
            json!({"fleet":F_A,"adopted":true}),
        )
        .await;
    samples
        .record(
            "adopt_retry",
            "fleet.adopt",
            a_target.clone(),
            json!({"fleet":F_A,"adopted":false}),
        )
        .await;
    samples
        .record(
            "drop_current",
            "fleet.drop",
            a_target,
            refusal("fleet_is_current", "permanent"),
        )
        .await;
    samples
        .record(
            "drop_held",
            "fleet.drop",
            b_target.clone(),
            json!({"fleet":F_B,"dropped":true}),
        )
        .await;
    samples
        .record(
            "drop_retry",
            "fleet.drop",
            b_target,
            json!({"fleet":F_B,"dropped":false}),
        )
        .await;

    let mut generated =
        serde_json::to_vec_pretty(&json!({"version":"fleet-scope-v1","cases":samples.cases}))
            .unwrap();
    generated.push(b'\n');
    let readme = std::fs::read(folder.join("README.md")).unwrap();
    let checksums = format!(
        "{:x}  README.md\n{:x}  cases.json\n",
        Sha256::digest(readme),
        Sha256::digest(&generated)
    );
    for (name, bytes) in [
        ("cases.json", generated.as_slice()),
        ("SHA256SUMS", checksums.as_bytes()),
    ] {
        let path = folder.join(name);
        if emitting {
            std::fs::write(&path, bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(path).unwrap(),
            bytes,
            "fleet scope sample {name} changed"
        );
    }
}
