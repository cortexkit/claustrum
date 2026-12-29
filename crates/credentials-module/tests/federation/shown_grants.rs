//! Replays the synthetic examples captured from the full route rig and the terminal tests.

use super::{
    admin::authenticated_surface,
    support::{catalogue_kind, temp_root, HomeStore, OpKind, TwoVaults},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use claustrum_daemon::test_access::admin_surface::{AdminOutcome, AdminSurface};
use credentials_core::{
    admin_auth::{AdminMacKey, TranscriptParts},
    fleet_record_guard::record_shown,
    test_support::secret_page,
    MasterKey,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_protocol::Principal;

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MACHINE: &str = "0000000000000000000000000000000a";
const ROUTES: &str = include_str!("../fixtures/shown-grants-v1/routes.json");
const TERMINAL: &str = include_str!("../fixtures/shown-grants-v1/terminal.json");
const SUMS: &str = include_str!("../fixtures/shown-grants-v1/SHA256SUMS");
const GUIDE: &str = include_str!("../fixtures/shown-grants-v1/README.md");

#[test]
fn shown_grants_catalogue_declares_only_the_vault_offer_operation() {
    assert_eq!(catalogue_kind("fleet.record_shown"), Some(OpKind::Mutate));
}

#[test]
fn shown_grants_recorded_samples_replay_without_permission() {
    let root = temp_root("replay-shown-fixtures");
    let store = HomeStore::open(&root).store;
    secret_page::switched(&store, FLEET, true);
    let cases: Value = serde_json::from_str(ROUTES).unwrap();
    let machine = &cases["studio_roster"]["peers"][0];
    let studio = format!("fed-computer:{}", machine["fingerprint"].as_str().unwrap());
    assert_eq!(machine["label"], "Studio");
    assert_ne!(machine["machine_id"], machine["fingerprint"]);
    for route in ["phone", "desktop"] {
        let case = &cases[route];
        for offer in case["offers"].as_array().unwrap() {
            let bytes = URL_SAFE_NO_PAD
                .decode(
                    offer["request"]["params"]["container_b64url"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
            assert_eq!(offer["request"]["method"], "fleet.record_shown");
            assert_eq!(offer["reply"], json!({"result":{}}));
            record_shown(&store, Some(MACHINE), &bytes, 20).unwrap();
            let status = &offer["status"];
            let groups = store.fleet_shown_groups(Some(MACHINE), 20).unwrap();
            let candidate = groups
                .iter()
                .flat_map(|group| group.members())
                .find(|member| member.grant.key.id == status["id"])
                .unwrap();
            assert_eq!(candidate.grant.key.digest, status["digest"]);
            assert_eq!(status["targets"][0]["machine_id"], candidate.grant.target);
            assert!(store
                .fleet_held_record(&candidate.grant.key)
                .unwrap()
                .is_none());
        }
        let shown = &case["list"][route]["result"]["shown_grants"];
        assert_eq!(shown.as_array().unwrap().len(), 3);
        assert!(shown
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["computer"] == studio));
        assert_eq!(
            shown,
            &case["list"]["authenticated_operator"]["reply"]["result"]["shown_grants"]
        );
        for row in case["removing"]["result"]["shown_grants"]
            .as_array()
            .unwrap()
        {
            assert_eq!(row["can_revoke"], false);
            assert_eq!(row["grant"]["removing"], true);
        }
        let checked = &cases[format!("{route}_checked_revoke")];
        for page in ["offline_page", "restarted_page"] {
            assert!(checked[page]["result"].is_object());
            let kept = checked[page]["result"]["shown_grants"].as_array().unwrap();
            assert_eq!(kept.len(), 3);
            assert!(kept
                .iter()
                .all(|row| row["grant"]["removing_since_ms"] == 1_700_000_000_000_i64));
        }
        assert!(checked["confirmed_page"]["result"]
            .get("shown_grants")
            .is_none());
    }
    let incomplete = &cases["incomplete_kept_revocations"]["reply"]["result"];
    assert_eq!(incomplete["shown_grants_incomplete"], true);
    assert!(!incomplete["secrets"][0]["fleet_grants"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(store
        .fleet_secret_inert_listing()
        .unwrap()
        .copies
        .is_empty());
}

#[test]
fn before_pending_revocations_a_shown_grant_reader_ignores_the_press_time() {
    #[derive(Debug, Deserialize, PartialEq)]
    struct OldShownGrant {
        grant_id: String,
        record_digest: String,
        holder: Value,
        state: String,
        removing: bool,
    }
    let cases: Value = serde_json::from_str(ROUTES).unwrap();
    let mut kept = cases["phone_checked_revoke"]["restarted_page"]["result"]["shown_grants"][0]
        ["grant"]
        .clone();
    assert_eq!(kept["removing_since_ms"], 1_700_000_000_000_i64);
    let old: OldShownGrant = serde_json::from_value(kept.clone()).unwrap();
    kept.as_object_mut()
        .unwrap()
        .remove("removing_since_ms")
        .unwrap();
    assert_eq!(old, serde_json::from_value::<OldShownGrant>(kept).unwrap());
}

#[test]
fn shown_grants_are_ignored_by_the_old_reader_but_the_old_writer_refuses_them() {
    // The pre-extension reader did not deny unknown fields. The writer has a required
    // outer grant_id, so a nested-only request cannot silently revoke by ID.
    #[derive(Debug, Deserialize, PartialEq)]
    struct OldPage {
        mode: String,
        catch_up: Value,
        secrets: Vec<Value>,
        #[serde(default)]
        ssh_keys: Vec<Value>,
        #[serde(default)]
        other_computers: Vec<Value>,
    }
    #[derive(Debug, Deserialize, PartialEq)]
    struct OldRevoke {
        grant_id: String,
    }
    let cases: Value = serde_json::from_str(ROUTES).unwrap();
    for route in ["phone", "desktop"] {
        let case = &cases[route];
        let page = &case["list"][route]["result"];
        let old_page: OldPage = serde_json::from_value(page.clone()).unwrap();
        let mut without = page.clone();
        without
            .as_object_mut()
            .unwrap()
            .remove("shown_grants")
            .unwrap();
        assert_eq!(
            old_page,
            serde_json::from_value::<OldPage>(without).unwrap()
        );
        let plain = &case["plain"][if route == "phone" {
            "phone_request"
        } else {
            "desktop_op_body"
        }];
        assert_eq!(
            serde_json::from_value::<OldRevoke>(plain.clone())
                .unwrap()
                .grant_id,
            plain["grant_id"]
        );
        assert!(
            serde_json::from_value::<OldRevoke>(case["revokes"][0]["request"].clone()).is_err()
        );
    }
}

#[test]
fn shown_grants_samples_pin_the_route_and_terminal_bytes() {
    let expected: String = [
        ("README.md", GUIDE),
        ("routes.json", ROUTES),
        ("terminal.json", TERMINAL),
    ]
    .into_iter()
    .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes.as_bytes())))
    .collect();
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/shown-grants-v1/SHA256SUMS"
            ),
            &expected,
        )
        .unwrap();
        return;
    }
    assert_eq!(SUMS, expected);

    let terminal: Value = serde_json::from_str(TERMINAL).unwrap();
    for verb in ["list", "grants"] {
        let output = terminal[verb]["stdout"].as_str().unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(output.matches("shown:").count(), 1);
        assert!(lines[0].contains("removal has started") && !lines[0].contains("shown:"));
        assert!(lines[1].contains("methods=GET") && lines[1].contains("expiry=none"));
        assert!(output.contains("even if the row disappears"));
        assert!(!output.contains("last_use"));
    }
    assert_eq!(terminal["list"]["stdout"], terminal["grants"]["stdout"]);
}

/// Send the same op-body bytes that the samples present inside the authenticated envelope.
async fn run_signed_page(admin: &AdminSurface, op: &Value) -> AdminOutcome {
    let channel = 51;
    admin.record_bind_at(channel, 0, Principal::Direct, "");
    let AdminOutcome::Challenge { nonce_hex, .. } =
        admin.challenge_as(channel, 0, Some(&Principal::Direct))
    else {
        panic!("admin.challenge refused");
    };
    let nonce = credentials_core::enrollment::decode_lower_hex_32(&nonce_hex).unwrap();
    let body = op.to_string();
    let key = MasterKey::from_bytes([42; 32]); // The federation HomeStore fixture key.
    let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
        vault_id: &[9; 32],
        key_id: key.key_id(),
        nonce: &nonce,
        op_body: body.as_bytes(),
    });
    let hex: String = tag.iter().map(|byte| format!("{byte:02x}")).collect();
    admin
        .execute_as(channel, 0, Some(&Principal::Direct), body.as_bytes(), &hex)
        .await
}

#[tokio::test]
async fn shown_grants_authenticated_operator_refuses_invalid_request_without_evidence() {
    let root = temp_root("shown-operator-replay");
    let vaults = TwoVaults::new(&root).await;
    let home = HomeStore::open(&vaults.b.data_dir);
    secret_page::switched(&home.store, FLEET, true);
    let admin = authenticated_surface(&home, &vaults.b, None);
    let cases: Value = serde_json::from_str(ROUTES).unwrap();
    let op = &cases["desktop"]["list"]["authenticated_operator"]["op_body"];
    let mut invalid = op.clone();
    invalid["machine"] = json!(MACHINE);
    let opens = vaults.callosum.ledger().len();
    assert!(matches!(
        run_signed_page(&admin, &invalid).await,
        AdminOutcome::Refused(_)
    ));
    assert_eq!(vaults.callosum.ledger().len(), opens);
    // This public harness has no machine context. An otherwise valid fleet page
    // refuses rather than presenting a misleading empty view.
    assert!(matches!(
        run_signed_page(&admin, op).await,
        AdminOutcome::Refused(_)
    ));
    assert_eq!(vaults.callosum.ledger().len(), opens);
}
