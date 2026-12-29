use super::*;
use crate::federation::hub_binding::{computers_by_machine, shown_computers_by_machine};
use credentials_core::store::fleet_records::ShownHolder;
use serde_json::json;

const A: &str = "00000000000000000000000000000001";
const B: &str = "00000000000000000000000000000002";
const X: &str = "00000000000000000000000000000011";
const Y: &str = "00000000000000000000000000000012";

fn grant(id: u8, target: &str) -> ShownGrant {
    ShownGrant {
        fleet: "ef".repeat(16),
        key: RecordKey {
            id: format!("{id:032x}"),
            digest: format!("{id:064x}"),
        },
        target: target.into(),
        signer: "f1".repeat(32),
        issued_at_ms: 10,
        expires_at_ms: None,
        name: "token".into(),
        row_key: "ab".repeat(32),
        action_id: "use".into(),
        holder: ShownHolder::Agent {
            agent_id: "agent_a".into(),
            workers: false,
        },
        methods: None,
        sign_in: false,
        history_row: None,
    }
}

fn row(grant: &ShownGrant, state: &str) -> Value {
    json!({
        "id": grant.key.id, "digest": grant.key.digest, "kind": "fleet-grant/v1",
        "known": true, "targets_complete": true,
        "targets": [{"machine_id": grant.target, "state": state, "revision": 1,
                     "result_at_ms": 9_007_199_254_740_991_u64}],
    })
}

#[test]
fn raw_roster_uses_both_directions_without_changing_the_checked_view() {
    let peer =
        |machine, key| json!({"machine_id": machine, "fingerprint": key, "class": "computer"});
    let ambiguous = json!({"peers": [peer(A, X), peer(B, X), peer(B, Y)]});
    assert_eq!(
        computers_by_machine(&ambiguous),
        BTreeMap::from([(A.into(), X.into())])
    );
    assert_eq!(
        shown_computers_by_machine(&ambiguous),
        Some(BTreeMap::new())
    );
    assert_eq!(
        shown_computers_by_machine(&json!({"peers": [peer(B,Y), peer(A,X)]})),
        Some(BTreeMap::from([(A.into(), X.into()), (B.into(), Y.into())]))
    );
    assert_eq!(
        shown_computers_by_machine(&json!({"peers": [peer(A,X), peer(A,X)]})),
        Some(BTreeMap::new())
    );
    assert_eq!(
        shown_computers_by_machine(&json!({"peers": []})),
        Some(BTreeMap::new())
    );
    for bad in [
        json!({}),
        json!({"peers": {}}),
        json!({"error": null, "peers": []}),
    ] {
        assert_eq!(shown_computers_by_machine(&bad), None);
    }
}

#[test]
fn shown_status_identity_errors_void_the_batch_but_target_errors_are_local() {
    let (a, b, c) = (grant(1, A), grant(2, B), grant(3, A));
    let (applied, ended, third) = (row(&a, "applied"), row(&b, "removed"), row(&c, "applied"));
    let status = |r: Value| {
        let reply = json!({"records": [r, ended.clone(), applied.clone()]});
        let rows = parse_batch(&[&a, &b, &c], &reply).unwrap();
        assert!(matches!(rows[1], (_, TargetStatus::Ended)));
        assert!(matches!(rows[2], (_, TargetStatus::Applied)));
        rows[0].1
    };
    for (field, bad) in [
        ("known", json!(false)),
        ("known", Value::Null),
        ("kind", json!("fleet-revoke/v1")),
        ("targets_complete", json!(false)),
        ("targets", json!([])),
        ("targets", json!([third["targets"][0], third["targets"][0]])),
        ("targets", ended["targets"].clone()),
    ] {
        let mut malformed = third.clone();
        malformed[field] = bad;
        assert!(
            matches!(status(malformed), TargetStatus::Undecided),
            "{field}"
        );
    }
    for field in ["revision", "result_at_ms"] {
        for bad in [
            json!(0),
            json!(-1),
            json!(9_007_199_254_740_992_u64),
            json!(1.0),
            json!("1"),
            Value::Null,
        ] {
            let mut malformed = third.clone();
            malformed["targets"][0][field] = bad;
            assert!(
                matches!(status(malformed), TargetStatus::Undecided),
                "{field}"
            );
        }
    }
    let mut unreadable = third.clone();
    unreadable["digest"] = json!(0);
    let mut wrong_pair = third.clone();
    wrong_pair["digest"] = applied["digest"].clone();
    for invalid in [
        json!({"records": [applied, ended, unreadable]}),
        json!({"records": [applied, ended, wrong_pair]}),
        json!({"records": [applied, ended, applied]}),
        json!({"records": [applied, ended]}),
        json!({"error": null, "records": [applied, ended, third]}),
    ] {
        assert!(parse_batch(&[&a, &b, &c], &invalid).is_none(), "{invalid}");
    }
}

#[test]
fn shown_status_only_accepts_current_applied_or_terminal_target_results() {
    let a = grant(1, A);
    for applied in ["applied", "applied_overridden"] {
        assert!(matches!(
            target_status(&a, &row(&a, applied)),
            Some(TargetStatus::Applied)
        ));
    }
    for ended in ["removed", "expired", "superseded"] {
        assert!(matches!(
            target_status(&a, &row(&a, ended)),
            Some(TargetStatus::Ended)
        ));
    }
    for unknown in [
        "waiting",
        "unconfirmed",
        "unverifiable",
        "unknown",
        "refused",
    ] {
        assert!(target_status(&a, &row(&a, unknown)).is_none());
    }
    let mut refusal = row(&a, "refused");
    refusal["targets"][0]["reason"] = json!("signer_unknown");
    assert!(target_status(&a, &refusal).is_none());
    refusal["targets"][0]["reason"] = json!("window_ended");
    assert!(matches!(
        target_status(&a, &refusal),
        Some(TargetStatus::Ended)
    ));
}

#[test]
fn carrier_sample_status_has_two_targets_and_cannot_witness_a_vault_candidate() {
    let samples: Value = serde_json::from_slice(include_bytes!(
        "../../../credentials-core/tests/fixtures/callosum/fleet-record-shown-v1/cases.json"
    ))
    .unwrap();
    let case = samples["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "status_of_shown_grant")
        .unwrap();
    let row = &case["reply"]["records"][0];
    let mut candidate = grant(1, row["targets"][1]["machine_id"].as_str().unwrap());
    candidate.key = RecordKey {
        id: row["id"].as_str().unwrap().into(),
        digest: row["digest"].as_str().unwrap().into(),
    };
    assert_eq!(status_request([&candidate.key]), case["request"]);
    let rows = parse_batch(&[&candidate], &case["reply"]).unwrap();
    assert!(matches!(rows[0].1, TargetStatus::Undecided));
}
