//! The `fleet-begin-v1` samples: a computer that gets a lost one's data back begins a new
//! fleet, and undoing the restore goes back to the former one.
use super::scope::{mint, refusal, Samples, F_A, F_B, F_C};
use super::{install, member};
use crate::support::{temp_root, HomeStore, SharedCallosumStandIn, VaultFixture};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn begin(expected: &str, run: &str) -> Value {
    json!({"expected_fleet":expected,"request_key":run})
}

/// Mint and commit the next key. The mint ids are random, so these calls are not samples.
async fn key(samples: &Samples<'_>) -> Value {
    let pending = mint(samples.store, samples.fixture, &[member(1)]).await;
    let committed = super::call(samples.store, None, "fleet.epoch_commit", pending.clone()).await;
    assert_eq!(committed["state"], "current");
    committed["epoch"].clone()
}

#[tokio::test]
async fn fleet_begin_samples_are_producer_generated_and_pinned() {
    let root = temp_root("fleet-begin-vectors");
    let bus = SharedCallosumStandIn::start(root.path()).await;
    let fixture = VaultFixture::new(root.path(), "a", &format!("{:032x}", 1), &bus);
    let store = HomeStore::open(&fixture.data_dir).store;
    install(&store, 1, 0x11);
    let mut samples = Samples {
        store: &store,
        fixture: &fixture,
        cases: Vec::new(),
    };
    let list = |current: Value, fleets: Value| json!({"current":current,"fleets":fleets});
    let empty = json!({"fleet":null,"current_epoch":null,"epochs":[]});
    let former = json!({"fleet":F_A,"current_epoch":1,"epochs":[1]});
    let successor = json!({"fleet":F_B,"current_epoch":1,"epochs":[1]});
    let no = json!({"begun":false});
    let yes = json!({"begun":true});

    for (caller, name) in [
        ("callosum", "begin_by_connected_devices"),
        ("prefrontal", "begin_by_agent_coordination"),
    ] {
        samples
            .record_as(
                caller,
                name,
                "fleet.begin",
                begin(F_A, "run-1"),
                refusal("not_found", "permanent"),
            )
            .await;
    }
    samples
        .record(
            "begin_on_an_empty_vault",
            "fleet.begin",
            begin(F_A, "run-1"),
            no.clone(),
        )
        .await;
    assert_eq!(key(&samples).await, 1);
    samples
        .record(
            "begin_while_unnamed",
            "fleet.begin",
            begin(F_A, "run-1"),
            refusal("fleet_unnamed", "permanent"),
        )
        .await;
    samples
        .record(
            "name_the_first_fleet",
            "fleet.name_current",
            json!({"fleet":F_A}),
            json!({"fleet":F_A,"named":true}),
        )
        .await;
    samples
        .record(
            "begin_with_another_fleet",
            "fleet.begin",
            begin(F_C, "run-1"),
            refusal("fleet_name_conflict", "permanent"),
        )
        .await;
    let pending = mint(&store, &fixture, &[member(1)]).await;
    samples
        .record(
            "begin_while_pending",
            "fleet.begin",
            begin(F_A, "run-1"),
            refusal("fleet_epoch_pending", "transient"),
        )
        .await;
    super::call(&store, None, "fleet.epoch_discard", pending).await;

    samples
        .record("begin", "fleet.begin", begin(F_A, "run-1"), yes.clone())
        .await;
    samples
        .record(
            "list_after_begin",
            "fleet.list",
            json!({}),
            list(Value::Null, json!([empty, former])),
        )
        .await;
    samples
        .record(
            "begin_again",
            "fleet.begin",
            begin(F_A, "run-1"),
            no.clone(),
        )
        .await;
    assert_eq!(key(&samples).await, 1, "the new fleet starts at epoch 1");
    samples
        .record(
            "name_the_new_fleet",
            "fleet.name_current",
            json!({"fleet":F_B}),
            json!({"fleet":F_B,"named":true}),
        )
        .await;
    samples
        .record(
            "list_after_naming",
            "fleet.list",
            json!({}),
            list(json!(F_B), json!([successor, former])),
        )
        .await;
    samples
        .record(
            "begin_again_after_naming",
            "fleet.begin",
            begin(F_A, "run-1"),
            no,
        )
        .await;
    samples
        .record(
            "undo_after_naming",
            "fleet.adopt",
            json!({"fleet":F_A}),
            json!({"fleet":F_A,"adopted":true}),
        )
        .await;
    samples
        .record(
            "begin_while_a_fleet_is_held",
            "fleet.begin",
            begin(F_A, "run-2"),
            refusal("fleet_epoch_capacity", "permanent"),
        )
        .await;
    samples
        .record(
            "drop_the_held_fleet",
            "fleet.drop",
            json!({"fleet":F_B}),
            json!({"fleet":F_B,"dropped":true}),
        )
        .await;
    samples
        .record(
            "begin_for_a_second_restore",
            "fleet.begin",
            begin(F_A, "run-2"),
            yes,
        )
        .await;
    mint(&store, &fixture, &[member(1)]).await;
    samples
        .record(
            "undo_before_naming",
            "fleet.adopt",
            json!({"fleet":F_A}),
            json!({"fleet":F_A,"adopted":true}),
        )
        .await;
    samples
        .record(
            "list_after_undo",
            "fleet.list",
            json!({}),
            list(json!(F_A), json!([former])),
        )
        .await;

    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fleet-begin-v1");
    let mut generated =
        serde_json::to_vec_pretty(&json!({"version":"fleet-begin-v1","cases":samples.cases}))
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
        if std::env::var_os("CK_EMIT_FLEET_BEGIN_VECTORS").is_some() {
            std::fs::write(path, bytes).unwrap();
        } else {
            assert_eq!(std::fs::read(path).unwrap(), bytes, "{name} drifted");
        }
    }
}
