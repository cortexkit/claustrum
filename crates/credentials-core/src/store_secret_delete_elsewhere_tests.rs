//! Store step 1 of deleting another computer's local-program password (v3).

use super::*;
use crate::admin_approval::ApprovalGuard;
use crate::agent_secret::{
    deposit_plaintext, SecretMaterial, SecretPut, SECRET_ISSUE_SKEW_LIMIT_MS,
    SECRET_PENDING_LIFETIME_LIMIT_MS,
};
use crate::audit::{AuditCtx, AuditOp};
use crate::federation::{ApproverClass, ApproverDevice, ApproverPairing, PhoneProof};
use crate::store::{
    approver_key::{ApprovalText, Reader},
    federation_store, taxonomy_tests, DesktopApproval, DesktopApprovalCheck, DesktopApprovalOp,
    FleetPageInputs, PhoneOperation, SyncApplyOutcome, SyncReadContext,
};
use crate::test_support::TestTempDir;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sha2::{Digest, Sha256};

const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const C: &str = "cccccccccccccccccccccccccccccccc";
const NOW: i64 = 1_700_000_000_000;
const STREAM: &str = "pair";

const FA: &str = "11111111111111111111111111111111";
const FB: &str = "22222222222222222222222222222222";
const FC: &str = "33333333333333333333333333333333";
const FD: &str = "44444444444444444444444444444444";
const FE: &str = "55555555555555555555555555555555";
/// Lower than `FA`, used as a machine's extra fingerprint.
const F0: &str = "01111111111111111111111111111111";
/// A 32-hex string usable both as a pairing fingerprint and as a machine id.
const FP_ID: &str = "0123456789abcdef0123456789abcdef";

fn fed(hex_part: &str) -> String {
    format!("{MEMBER_ID_PREFIX}{hex_part}")
}

type PendingRow = (String, String, String, String, Vec<u8>, i64, bool);

struct Vault {
    _root: TestTempDir,
    store: EncryptedStore,
    machine: String,
}

impl Vault {
    fn new(label: &str, machine: &str, seed: u8) -> Self {
        let (root, store) = taxonomy_tests::rig(label, seed);
        store.ensure_sync_key().unwrap();
        store
            .set_federation_self_member_audited(
                &fed(machine),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(
                    tx,
                    crate::federation::MEMBER_MAPPING_SETTING,
                    "true",
                )?;
                let token = crate::store::sync::recovery_id_tx(tx)?.unwrap();
                assert!(crate::store::sync::end_sync_recovery_tx(tx, &token)?);
                Ok(())
            })
            .unwrap();
        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        store.settle_local_programs(Some(machine)).unwrap();
        Self {
            _root: root,
            store,
            machine: machine.to_owned(),
        }
    }

    fn put_scope(&self, name: &str, password: &str, this_computer_only: bool) {
        let material =
            SecretMaterial::LocalProgram(crate::secret::Secret::new(password.to_owned()));
        self.store
            .secret_put_approved(
                &SecretPut {
                    port: None,
                    name: name.into(),
                    kind: "local_program".into(),
                    host: None,
                    path_prefix: None,
                    location: None,
                    origin: None,
                    rules: None,
                    origins: None,
                    program: Some("sudo".into()),
                    r#use: Some("sudo_password".into()),
                    targets: Some(json!([{"user":"root"}])),
                    material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
                },
                "fixture",
                ApprovalGuard::EXEMPT,
                this_computer_only,
            )
            .unwrap();
    }

    fn put(&self, name: &str, password: &str) {
        self.put_scope(name, password, false);
    }

    /// A live or removed `sync_peers` row. `box_id` is the machine, `fingerprint` the pairing.
    fn peer_row(&self, fingerprint: &str, box_id: &str, stream_key: &str, removed: bool) {
        self.store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO sync_peers (fingerprint, stream_key, box, removed) VALUES (?1,?2,?3,?4)",
                    rusqlite::params![fingerprint, stream_key, box_id, removed],
                )
            })
            .unwrap();
    }

    fn set_peer_removed(&self, fingerprint: &str, removed: bool) {
        self.store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE sync_peers SET removed=?2 WHERE fingerprint=?1",
                    rusqlite::params![fingerprint, removed],
                )
            })
            .unwrap();
    }

    fn receive(&self, writer: &str, generation: u64, items: &[Value], notes: &[Value]) {
        let list = json!({
            "kind": "list",
            "generation": generation.to_string(),
            "items": items,
            "notes": notes,
            "for_you": {"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]},
        });
        let bytes = serde_json::to_vec(&list).unwrap();
        let outcome = self
            .store
            .apply_current_sync_list(
                &SyncReadContext {
                    fingerprint: writer,
                    stream_key: STREAM,
                    writer_box: writer,
                    own_box: &self.machine,
                    generation,
                },
                &bytes,
                || true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(outcome, SyncApplyOutcome::Applied);
        // apply_current_sync_list records the writer in sync_peers; remove that row so
        // each test's sync_peers live pairings are exactly the ones it set up itself.
        self.store
            .fenced_write(|tx| {
                tx.execute(
                    "DELETE FROM sync_peers WHERE fingerprint=?1 AND stream_key=?2",
                    rusqlite::params![writer, STREAM],
                )
            })
            .unwrap();
    }

    fn list(&self, paired: Option<&BTreeMap<String, String>>) -> Value {
        self.store
            .secret_desktop_list_with(
                FleetPageInputs {
                    machine: Some(&self.machine),
                    reports: None,
                    relayed_ends: None,
                    paired,
                },
                || NOW,
            )
            .unwrap()
    }

    fn set_fleet_mode(&self) {
        self.store
            .fenced_write(|tx| tx.execute("UPDATE secret_permission_state SET mode = 'fleet'", []))
            .unwrap();
    }

    /// `(computer, items)` listed for a specific group `computer` and password `name`.
    fn listed_in(
        &self,
        group_computer: &str,
        name: &str,
        paired: Option<&BTreeMap<String, String>>,
    ) -> Vec<SyncResolveCandidate> {
        let list = self.list(paired);
        for group in list["programs_elsewhere"].as_array().into_iter().flatten() {
            if group["computer"] != group_computer {
                continue;
            }
            for secret in group["secrets"].as_array().into_iter().flatten() {
                if secret["name"] == name {
                    return secret["sync"]["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|item| SyncResolveCandidate {
                            item_id: item["item_id"].as_str().unwrap().to_owned(),
                            version: item["version"].as_u64().unwrap(),
                        })
                        .collect();
                }
            }
        }
        panic!("{name} at {group_computer} not listed elsewhere in {list}");
    }

    fn listed_computers(
        &self,
        name: &str,
        paired: Option<&BTreeMap<String, String>>,
    ) -> Vec<String> {
        let list = self.list(paired);
        let mut found = Vec::new();
        for group in list["programs_elsewhere"].as_array().into_iter().flatten() {
            for secret in group["secrets"].as_array().into_iter().flatten() {
                if secret["name"] == name {
                    found.push(group["computer"].as_str().unwrap().to_owned());
                }
            }
        }
        found
    }

    fn prepare(
        &self,
        name: &str,
        computer: &str,
        items: &[SyncResolveCandidate],
        paired: Option<&BTreeMap<String, String>>,
        now: i64,
    ) -> Result<Value, SecretError> {
        self.store
            .secret_desktop_delete_elsewhere_request(name, computer, items, paired, || now)
    }

    fn count_sql(&self, sql: &str) -> i64 {
        self.store
            .fenced_write(|tx| tx.query_row(sql, [], |r| r.get::<_, i64>(0)))
            .unwrap()
    }

    fn execute_sql(&self, sql: &str) {
        self.store
            .fenced_write(|tx| tx.execute(sql, []).map(|_| ()))
            .unwrap();
    }

    fn pending_rows(&self) -> Vec<PendingRow> {
        self.store
            .fenced_write(|tx| {
                let mut stmt = tx.prepare(
                    "SELECT request_id, request_kind, secret_name, incarnation, statement_bytes, request_expires_at_ms, consumed FROM secret_pending_requests ORDER BY request_id",
                )?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .unwrap()
    }
}

fn item(id_n: u32, owner: &str, address: &str, version: u64) -> Value {
    password_item(id_n, owner, address, version, "pw")
}

fn password_item(id_n: u32, owner: &str, address: &str, version: u64, password: &str) -> Value {
    let material = SecretMaterial::LocalProgram(crate::secret::Secret::new(password.to_owned()));
    json!({
        "item_id": format!("{id_n:032x}"),
        "owner": owner,
        "name": {"domain":"secret","id":address},
        "version": version,
        "created_at_ms": 100 + i64::from(id_n),
        "value": {
            "kind": "local_program",
            "scope": {"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]},
            "material": STANDARD.encode(deposit_plaintext(&material).expose()),
        },
    })
}

/// An item carrying a member of a newer build: it waits for an update of this vault
/// rather than becoming a live readable candidate or a damaged item.
fn newer_item(id_n: u32, owner: &str, address: &str, version: u64) -> Value {
    let mut value = item(id_n, owner, address, version);
    value["value"]["newer_member"] = json!(true);
    value
}

fn cand(value: &Value) -> SyncResolveCandidate {
    SyncResolveCandidate {
        item_id: value["item_id"].as_str().unwrap().to_owned(),
        version: value["version"].as_u64().unwrap(),
    }
}

fn addr(name: &str, machine: &str) -> String {
    format!("{name}@{machine}")
}

fn decode_statement(reply: &Value) -> (Vec<u8>, DeleteStatementV3) {
    assert_eq!(reply["status"], "approval_required");
    let bytes = URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    let statement = DeleteStatementV3::decode(&bytes).unwrap();
    (bytes, statement)
}

fn observation_count(store: &EncryptedStore, fingerprint: &str) -> i64 {
    store
        .fenced_write(|tx| {
            tx.query_row(
                "SELECT COUNT(*) FROM secret_phone_observations WHERE fingerprint=?1",
                [fingerprint],
                |r| r.get::<_, i64>(0),
            )
        })
        .unwrap()
}

#[test]
fn v3_prepare_issues_canonical_statement_and_address_binding() {
    let b = Vault::new("v3-canonical-b", B, 11);
    b.peer_row(FA, A, "pair-a", false);
    let item_a = item(1, A, &addr("sudo", A), 3);
    b.receive(A, 1, std::slice::from_ref(&item_a), &[]);
    let computer = fed(FA);
    let items = b.listed_in(&computer, "sudo", None);
    assert_eq!(items.len(), 1);

    let reply = b.prepare("sudo", &computer, &items, None, NOW).unwrap();
    assert_eq!(
        reply["expires_at_ms"],
        json!(NOW + SECRET_PENDING_LIFETIME_LIMIT_MS)
    );
    let (bytes, statement) = decode_statement(&reply);
    assert_eq!(
        statement.request_id(),
        reply["request_id"].as_str().unwrap()
    );
    assert_eq!(statement.member_id(), fed(B));
    assert_eq!(statement.name(), "sudo");
    assert_eq!(statement.computer(), computer);
    assert_eq!(
        statement.request_expires_at_ms(),
        NOW + SECRET_PENDING_LIFETIME_LIMIT_MS
    );
    assert_eq!(statement.items().len(), 1);
    assert_eq!(statement.items()[0].item_id, items[0].item_id);
    assert_eq!(statement.items()[0].version, items[0].version);
    assert_eq!(statement.canonical_bytes().unwrap(), bytes);

    // Exact wire shape and canonical member order, with no incarnation or display name.
    let text = String::from_utf8(bytes.clone()).unwrap();
    let expected = format!(
        "{{\"all_computers\":true,\"items\":[{{\"item_id\":\"{}\",\"version\":3}}],\"member_id\":\"{}\",\"request_expires_at_ms\":{},\"request_id\":\"{}\",\"secret\":{{\"computer\":\"{}\",\"kind\":\"local_program\",\"name\":\"sudo\"}},\"v\":\"ck-secret-delete-statement/v3\"}}",
        items[0].item_id,
        fed(B),
        NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
        statement.request_id(),
        computer
    );
    assert_eq!(text, expected);

    // Pending row binding: plain name in secret_name, sync address in incarnation.
    let rows = b.pending_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, statement.request_id());
    assert_eq!(rows[0].1, "delete");
    assert_eq!(rows[0].2, "sudo");
    assert_eq!(rows[0].3, addr("sudo", A));
    assert_eq!(rows[0].4, bytes);
    assert_eq!(rows[0].5, NOW + SECRET_PENDING_LIFETIME_LIMIT_MS);
    assert!(!rows[0].6);

    let binding = ElsewhereDeleteBinding::from_address(&addr("sudo", A)).unwrap();
    assert_eq!(binding.name(), "sudo");
    assert_eq!(
        local_programs::split_address(binding.address()).unwrap().1,
        A
    );
    assert_eq!(binding.address(), addr("sudo", A));
    assert_eq!(ElsewhereDeleteBinding::new("sudo", A).unwrap(), binding);

    // Strict split_address and name validation on both directions of the helper.
    for bad_address in [
        "sudo".to_owned(),
        "sudo@short".to_owned(),
        addr("sudo", &A.to_uppercase()),
        addr("sudo", &format!("{A}cc")),
        addr("sudo", &format!("{}@", &A[..31])),
        "bad name@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        "-bad@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
    ] {
        assert!(
            ElsewhereDeleteBinding::from_address(&bad_address).is_none(),
            "{bad_address}"
        );
    }
    assert!(ElsewhereDeleteBinding::new("sudo", "short").is_none());
    assert!(ElsewhereDeleteBinding::new("bad/name", A).is_none());
    assert!(ElsewhereDeleteBinding::new(&"a".repeat(65), A).is_none());
}

#[test]
fn only_v3_rows_carry_the_address_binding_and_local_namesake_leaves_them_alone() {
    let b = Vault::new("v3-coexist-b", B, 12);
    b.peer_row(FA, A, "pair-a", false);
    b.peer_row(FC, C, "pair-c", false);
    b.put("sudo", "b's own sudo");
    b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
    b.receive(C, 1, &[item(2, C, &addr("sudo", C), 1)], &[]);

    // Local namesake's own v2 delete request uses the 32-hex row incarnation.
    let local_reply = b
        .store
        .secret_desktop_delete_request("sudo", || NOW)
        .unwrap();
    let local_bytes = URL_SAFE_NO_PAD
        .decode(local_reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    let local_statement: Value = serde_json::from_slice(&local_bytes).unwrap();
    assert_eq!(local_statement["v"], "ck-secret-delete-statement/v2");
    assert!(local_statement.get("computer").is_none());

    let items_a = b.listed_in(&fed(FA), "sudo", None);
    let items_c = b.listed_in(&fed(FC), "sudo", None);
    let r_a1 = b.prepare("sudo", &fed(FA), &items_a, None, NOW).unwrap();
    let r_c = b.prepare("sudo", &fed(FC), &items_c, None, NOW).unwrap();
    let id_a = r_a1["request_id"].as_str().unwrap();
    let id_c = r_c["request_id"].as_str().unwrap();
    let local_id = local_reply["request_id"].as_str().unwrap();
    assert_ne!(id_a, id_c);
    assert_ne!(id_a, local_id);
    assert_ne!(id_c, local_id);

    // Every v3 row carries an address binding; every local v2 row carries none.
    for (_, kind, name, incarnation, bytes, _, _) in b.pending_rows() {
        assert_eq!(kind, "delete");
        assert_eq!(name, "sudo");
        let statement: Value = serde_json::from_slice(&bytes).unwrap();
        if statement["v"] == "ck-secret-delete-statement/v3" {
            assert!(local_programs::split_address(&incarnation).is_some());
            assert!(ElsewhereDeleteBinding::from_address(&incarnation)
                .is_some_and(|b| b.name() == name));
        } else {
            assert!(local_programs::split_address(&incarnation).is_none());
            assert_eq!(incarnation.len(), 32);
        }
    }

    // Deleting the local namesake leaves both other-computer requests live and reusable.
    b.store
        .secret_operator_delete_audited("sudo", "fixture")
        .unwrap();
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
        0
    );
    let r_a2 = b
        .prepare("sudo", &fed(FA), &items_a, None, NOW + 5_000)
        .unwrap();
    let r_c2 = b
        .prepare("sudo", &fed(FC), &items_c, None, NOW + 5_000)
        .unwrap();
    assert_eq!(r_a2, r_a1);
    assert_eq!(r_c2, r_c);

    // Replacing the local namesake also leaves both other-computer requests usable.
    b.put("sudo", "b's replacement sudo");
    let r_a3 = b
        .prepare("sudo", &fed(FA), &items_a, None, NOW + 10_000)
        .unwrap();
    let r_c3 = b
        .prepare("sudo", &fed(FC), &items_c, None, NOW + 10_000)
        .unwrap();
    assert_eq!(r_a3, r_a1);
    assert_eq!(r_c3, r_c);
    assert_eq!(b.pending_rows().len(), 2, "only the two v3 rows remain");
    let rows_after = b.pending_rows();
    assert!(rows_after.iter().any(|r| r.0 == id_a));
    assert!(rows_after.iter().any(|r| r.0 == id_c));
}

#[test]
fn step1_projection_is_shared_with_list_and_two_fingerprints_select_only_lowest() {
    let b = Vault::new("v3-projection-b", B, 13);
    b.peer_row(FA, A, "pair-a", false);
    b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);

    // Both list modes list the same computer id, and step 1 selects by it.
    for fleet in [false, true] {
        if fleet {
            b.set_fleet_mode();
        }
        let roster: BTreeMap<String, String> = [(A.to_owned(), FB.to_owned())].into();
        assert_eq!(b.listed_computers("sudo", Some(&roster)), vec![fed(FB)]);
        assert_eq!(b.listed_computers("sudo", None), vec![fed(FA)]);
        let items = b.listed_in(&fed(FB), "sudo", Some(&roster));
        let reply = b
            .prepare("sudo", &fed(FB), &items, Some(&roster), NOW)
            .unwrap();
        assert_eq!(decode_statement(&reply).1.computer(), fed(FB));
        // With no roster, the roster's id selects nothing and stored pairing selects it.
        assert_eq!(
            b.prepare("sudo", &fed(FB), &items, None, NOW),
            Err(SecretError::NotFound)
        );
        let items_stored = b.listed_in(&fed(FA), "sudo", None);
        let stored_reply = b
            .prepare("sudo", &fed(FA), &items_stored, None, NOW)
            .unwrap();
        assert_eq!(decode_statement(&stored_reply).1.computer(), fed(FA));
    }

    // Two live stored fingerprints and no roster entry: lowest selects, other refuses.
    b.peer_row(FE, A, "pair-a2", false); // FE > FA, inserted first or last makes no difference
    let items = b.listed_in(&fed(FA), "sudo", None);
    assert_eq!(b.listed_computers("sudo", None), vec![fed(FA)]);
    assert!(b.prepare("sudo", &fed(FA), &items, None, NOW).is_ok());
    assert_eq!(
        b.prepare("sudo", &fed(FE), &items, None, NOW),
        Err(SecretError::NotFound)
    );

    // A still lower fingerprint becomes the selected one; removed rows never count.
    b.peer_row(F0, A, "pair-a0", false); // F0 < FA
    assert_eq!(b.listed_computers("sudo", None), vec![fed(F0)]);
    assert!(b.prepare("sudo", &fed(F0), &items, None, NOW).is_ok());
    assert_eq!(
        b.prepare("sudo", &fed(FA), &items, None, NOW),
        Err(SecretError::NotFound)
    );
    b.set_peer_removed(F0, true);
    assert_eq!(b.listed_computers("sudo", None), vec![fed(FA)]);
    assert!(b.prepare("sudo", &fed(FA), &items, None, NOW).is_ok());

    // Roster still wins over stored pairings even with several stored fingerprints.
    let roster: BTreeMap<String, String> = [(A.to_owned(), FE.to_owned())].into();
    assert_eq!(b.listed_computers("sudo", Some(&roster)), vec![fed(FE)]);
    assert!(b
        .prepare("sudo", &fed(FE), &items, Some(&roster), NOW)
        .is_ok());
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
}

fn approval_pub_bytes(key: &SigningKey) -> Vec<u8> {
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn pairing_for(
    key: &SigningKey,
    pairing_id: &str,
    proof: PhoneProof,
    with_fp: bool,
) -> ApproverPairing {
    let pub_bytes = approval_pub_bytes(key);
    ApproverPairing {
        id: pairing_id.to_owned(),
        approval_key_fingerprint: if with_fp {
            Some(format!("{:x}", Sha256::digest(&pub_bytes)))
        } else {
            None
        },
        phone_proof: proof,
    }
}

fn register_key_row(vault: &Vault, fingerprint: &str, pairing_id: &str, key: &SigningKey) {
    let pub_bytes = approval_pub_bytes(key);
    vault
        .store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO secret_phone_keys (fingerprint, pairing_id, deposit_pub, approval_pub, created_at_ms) VALUES (?1,?2,?3,?4,?5)",
                rusqlite::params![fingerprint, pairing_id, vec![3u8; 32], pub_bytes, NOW],
            )
        })
        .unwrap();
}

#[test]
fn v3_prepare_checks_self_member_and_grammar_without_local_fallback() {
    let b = Vault::new("v3-grammar-b", B, 14);
    b.peer_row(FA, A, "pair-a", false);
    b.put("sudo", "local sudo namesake");
    let it = item(1, A, &addr("sudo", A), 1);
    b.receive(A, 1, &[it], &[]);
    let computer = fed(FA);
    let listed_items = b.listed_in(&computer, "sudo", None);

    // Malformed values and duplicate ids are invalid_params; length limit keeps limit_exceeded.
    let too_long_name = "a".repeat(65);
    let mut bad_cases: Vec<(String, String, Vec<SyncResolveCandidate>, SecretError)> = vec![
        (
            "bad name".to_owned(),
            computer.clone(),
            listed_items.clone(),
            SecretError::InvalidParams,
        ),
        (
            "bad/name".to_owned(),
            computer.clone(),
            listed_items.clone(),
            SecretError::InvalidParams,
        ),
        (
            too_long_name,
            computer.clone(),
            listed_items.clone(),
            SecretError::LimitExceeded,
        ),
    ];
    for bad_computer in [
        "not-a-computer".to_owned(),
        A.to_owned(),
        fed(&A.to_uppercase()),
        fed("short"),
    ] {
        bad_cases.push((
            "sudo".to_owned(),
            bad_computer,
            listed_items.clone(),
            SecretError::InvalidParams,
        ));
    }
    for bad_items in [
        Vec::new(),
        vec![listed_items[0].clone(), listed_items[0].clone()],
        vec![SyncResolveCandidate {
            item_id: listed_items[0].item_id.clone(),
            version: 0,
        }],
        vec![SyncResolveCandidate {
            item_id: listed_items[0].item_id.clone(),
            version: 9_007_199_254_740_992,
        }],
        vec![SyncResolveCandidate {
            item_id: A.to_uppercase(),
            version: 1,
        }],
        vec![SyncResolveCandidate {
            item_id: format!("{}g", &A[..31]),
            version: 1,
        }],
    ] {
        bad_cases.push((
            "sudo".to_owned(),
            computer.clone(),
            bad_items,
            SecretError::InvalidParams,
        ));
    }
    for (name, comp, items, expected) in bad_cases {
        assert_eq!(
            b.prepare(&name, &comp, &items, None, NOW),
            Err(expected),
            "{name} {comp} {items:?}"
        );
    }
    // None of those started a local delete request or a v3 request.
    assert_eq!(b.pending_rows().len(), 0);

    // Unset self member id gives secret_setup_incomplete on both routes, storing nothing.
    b.execute_sql("DELETE FROM settings WHERE name='federation.self_member'");
    assert_eq!(
        b.prepare("sudo", &computer, &listed_items, None, NOW),
        Err(SecretError::SecretSetupIncomplete)
    );
    let key = signing_key();
    register_key_row(&b, FD, "pair-dev", &key);
    let device = ApproverDevice {
        class: ApproverClass::App,
        fingerprint: FD,
    };
    let pairing = pairing_for(&key, "pair-dev", PhoneProof::Unreported, true);
    let op = PhoneOperation::DeleteElsewhereRequest {
        name: "sudo".to_owned(),
        computer: computer.clone(),
        items: listed_items.clone(),
    };
    assert_eq!(
        b.store
            .secret_approver_operation(device, Some(&pairing), NOW, &op, || true, || NOW),
        Err(SecretError::SecretSetupIncomplete)
    );
    assert_eq!(b.pending_rows().len(), 0);
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
        1,
        "local namesake untouched"
    );
}

#[test]
fn v3_prepare_is_in_check_key_proof_and_keeps_all_prepare_checks() {
    let b = Vault::new("v3-keyproof-b", B, 15);
    b.peer_row(FA, A, "pair-a", false);
    b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
    let stored_items = b.listed_in(&fed(FA), "sudo", None);
    let roster: BTreeMap<String, String> = [(A.to_owned(), FB.to_owned())].into();
    let roster_items = b.listed_in(&fed(FB), "sudo", Some(&roster));

    let key = signing_key();
    let android_fp = "66666666666666666666666666666666";
    let app_fp = "77777777777777777777777777777777";
    register_key_row(&b, android_fp, "pair-android", &key);
    register_key_row(&b, app_fp, "pair-app", &key);

    // Android phone (pairing row decides key) and paired desktop (App) both pass.
    for (class, fp, pairing_id, proof) in [
        (
            ApproverClass::Phone,
            android_fp,
            "pair-android",
            PhoneProof::AndroidKey,
        ),
        (
            ApproverClass::App,
            app_fp,
            "pair-app",
            PhoneProof::Unreported,
        ),
    ] {
        let device = ApproverDevice {
            class,
            fingerprint: fp,
        };
        let pairing = pairing_for(&key, pairing_id, proof, true);
        let op = PhoneOperation::DeleteElsewhereRequest {
            name: "sudo".to_owned(),
            computer: fed(FB),
            items: roster_items.clone(),
        };
        let reply = b
            .store
            .secret_approver_operation_with_page(
                device,
                Some(&pairing),
                NOW,
                &op,
                FleetPageInputs {
                    machine: None,
                    reports: None,
                    relayed_ends: None,
                    paired: Some(&roster),
                },
                || true,
                || NOW,
            )
            .unwrap();
        assert_eq!(decode_statement(&reply).1.computer(), fed(FB));
        assert_eq!(observation_count(&b.store, fp), 1);

        // Plain secret_approver_operation without a roster uses stored-pairing id.
        let op_stored = PhoneOperation::DeleteElsewhereRequest {
            name: "sudo".to_owned(),
            computer: fed(FA),
            items: stored_items.clone(),
        };
        assert!(b
            .store
            .secret_approver_operation(device, Some(&pairing), NOW, &op_stored, || true, || NOW)
            .is_ok());
    }

    // Fresh device identifiers so observation assertions are exact.
    let mk_fp = |n: u8| format!("{n:032x}");
    for (idx, (class, proof)) in [
        (ApproverClass::Phone, PhoneProof::AndroidKey),
        (ApproverClass::App, PhoneProof::Unreported),
    ]
    .into_iter()
    .enumerate()
    {
        let base = 50u8 + (idx as u8) * 16;
        let key = signing_key();

        // (a) Not admitted.
        let fp = mk_fp(base);
        register_key_row(&b, &fp, "pair-p", &key);
        let device = ApproverDevice {
            class,
            fingerprint: fp.as_str(),
        };
        let pairing = pairing_for(&key, "pair-p", proof, true);
        let op = PhoneOperation::DeleteElsewhereRequest {
            name: "sudo".to_owned(),
            computer: fed(FA),
            items: stored_items.clone(),
        };
        assert_eq!(
            b.store
                .secret_approver_operation(device, Some(&pairing), NOW, &op, || false, || NOW),
            Err(SecretError::PairingUnavailable)
        );
        assert_eq!(observation_count(&b.store, &fp), 0);

        // (b) Missing pairing row. For App the row-decides-key check runs before
        // observation; for Phone row_decides_key is false without a pairing row so the
        // ordinary phone observation path applies. Both refuse and store no request.
        let fp = mk_fp(base + 1);
        register_key_row(&b, &fp, "pair-p", &key);
        let device = ApproverDevice {
            class,
            fingerprint: fp.as_str(),
        };
        assert_eq!(
            b.store
                .secret_approver_operation(device, None, NOW, &op, || true, || NOW),
            Err(SecretError::PhoneNotRegistered)
        );
        assert_eq!(
            observation_count(&b.store, &fp),
            i64::from(class == ApproverClass::Phone)
        );

        // (c) Row decides key but pairing row does not prove it.
        let fp = mk_fp(base + 2);
        register_key_row(&b, &fp, "pair-p", &key);
        let device = ApproverDevice {
            class,
            fingerprint: fp.as_str(),
        };
        let unproven = pairing_for(&key, "pair-p", proof, false);
        assert_eq!(
            b.store
                .secret_approver_operation(device, Some(&unproven), NOW, &op, || true, || NOW),
            Err(SecretError::ApprovalKeyUnproven)
        );
        assert_eq!(observation_count(&b.store, &fp), 0);

        // (d) Pairing row proves a different key than the stored approval key.
        let fp = mk_fp(base + 3);
        register_key_row(&b, &fp, "pair-p", &key);
        let device = ApproverDevice {
            class,
            fingerprint: fp.as_str(),
        };
        let mut wrong_fp_pairing = pairing_for(&key, "pair-p", proof, true);
        wrong_fp_pairing.approval_key_fingerprint = Some("0".repeat(64));
        assert_eq!(
            b.store.secret_approver_operation(
                device,
                Some(&wrong_fp_pairing),
                NOW,
                &op,
                || true,
                || NOW
            ),
            Err(SecretError::ApprovalKeyUnproven)
        );
        assert_eq!(observation_count(&b.store, &fp), 0);

        // (e) Approval key never registered with this vault.
        let fp = mk_fp(base + 4);
        let device = ApproverDevice {
            class,
            fingerprint: fp.as_str(),
        };
        assert_eq!(
            b.store
                .secret_approver_operation(device, Some(&pairing), NOW, &op, || true, || NOW),
            Err(SecretError::PhoneNotRegistered)
        );
        assert_eq!(observation_count(&b.store, &fp), 0);
    }
    assert_eq!(
        b.pending_rows().len(),
        2,
        "only the two successful prepares stored requests"
    );

    // Domain refusals on an admitted phone route keep pairing observation, store no request.
    let phone_key = signing_key();
    let phone_fp = "88888888888888888888888888888888";
    register_key_row(&b, phone_fp, "pair-obs", &phone_key);
    let device = ApproverDevice {
        class: ApproverClass::Phone,
        fingerprint: phone_fp,
    };
    let pairing = pairing_for(&phone_key, "pair-obs", PhoneProof::AndroidKey, true);
    let not_found_op = PhoneOperation::DeleteElsewhereRequest {
        name: "sudo".to_owned(),
        computer: fed("99999999999999999999999999999999"),
        items: stored_items.clone(),
    };
    assert_eq!(
        b.store.secret_approver_operation(
            device,
            Some(&pairing),
            NOW,
            &not_found_op,
            || true,
            || NOW
        ),
        Err(SecretError::NotFound)
    );
    assert_eq!(observation_count(&b.store, phone_fp), 1);
    assert_eq!(b.pending_rows().len(), 2);

    // Trusted desktop refusals store no request and no phone observation.
    let before_desktop = b.count_sql("SELECT COUNT(*) FROM secret_phone_observations");
    assert_eq!(
        b.prepare(
            "sudo",
            &fed("99999999999999999999999999999999"),
            &stored_items,
            None,
            NOW
        ),
        Err(SecretError::NotFound)
    );
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM secret_phone_observations"),
        before_desktop
    );
    assert_eq!(b.pending_rows().len(), 2);

    // Remote home role refusal is unchanged and stores no v3 request.
    let other_home = fed(C);
    b.store
        .fenced_write(|tx| {
            federation_store::write_setting_tx(tx, crate::store::SECRET_HOME_SETTING, &other_home)
        })
        .unwrap();
    let desktop_role = b
        .prepare("sudo", &fed(FA), &stored_items, None, NOW)
        .unwrap();
    assert_eq!(desktop_role["error"]["code"], "secret_home_elsewhere");
    let phone_role = b
        .store
        .secret_approver_operation(device, Some(&pairing), NOW, &not_found_op, || true, || NOW)
        .unwrap();
    assert_eq!(phone_role["error"]["code"], "secret_home_elsewhere");
    assert_eq!(b.pending_rows().len(), 2);
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM secret_phone_observations"),
        before_desktop
    );
}

#[test]
fn second_machine_with_listed_id_is_not_found_regardless_of_password() {
    // (a) Collision from the roster, when second machine has no password of that name.
    for second_has_other_password in [false, true] {
        let b = Vault::new(
            &format!("v3-roster-coll-{second_has_other_password}"),
            B,
            if second_has_other_password { 21 } else { 22 },
        );
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
        if second_has_other_password {
            // Second machine C has only a differently named password saved here.
            b.receive(C, 1, &[item(5, C, &addr("deploy", C), 1)], &[]);
        }
        let roster: BTreeMap<String, String> =
            [(A.to_owned(), FB.to_owned()), (C.to_owned(), FB.to_owned())].into();
        let items = b.listed_in(&fed(FB), "sudo", Some(&roster));
        assert_eq!(
            b.prepare("sudo", &fed(FB), &items, Some(&roster), NOW),
            Err(SecretError::NotFound)
        );
        assert_eq!(b.pending_rows().len(), 0);

        // Roster entry on C alone also collides with A's stored-pairing id when it names FA.
        let roster_one: BTreeMap<String, String> = [(C.to_owned(), FA.to_owned())].into();
        assert_eq!(
            b.prepare("sudo", &fed(FA), &items, Some(&roster_one), NOW),
            Err(SecretError::NotFound)
        );
    }

    // (b) Collision from a live stored pairing that isn't the second machine's lowest,
    // and even when the pinned target also has that id. Removed rows are ignored.
    {
        let b = Vault::new("v3-pairing-coll", B, 23);
        // Target A has live pairing F_t (FB) as its only pairing.
        b.peer_row(FB, A, "pair-a1", false);
        b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
        let items = b.listed_in(&fed(FB), "sudo", None);
        assert!(b.prepare("sudo", &fed(FB), &items, None, NOW).is_ok());

        // Second machine C has live pairings F0 (lowest) and FB (not its lowest).
        b.peer_row(F0, C, "pair-c0", false);
        b.peer_row(FB, C, "pair-c1", false);
        assert_eq!(
            b.prepare("sudo", &fed(FB), &items, None, NOW),
            Err(SecretError::NotFound),
            "non-lowest live pairing of C collides even though C projects to F0"
        );
        assert_eq!(
            b.pending_rows().len(),
            1,
            "no extra request stored on refusal"
        );

        // Once C's FB row is removed it never counts again.
        b.execute_sql(&format!(
            "UPDATE sync_peers SET removed=1 WHERE fingerprint='{FB}' AND box='{C}'"
        ));
        assert!(b.prepare("sudo", &fed(FB), &items, None, NOW).is_ok());
    }

    // (c) Unpaired machine with a password saved here whose machine id is the listed id,
    // also when it has only a removed pairing row and a password of another name.
    {
        let b = Vault::new("v3-unpaired-coll", B, 24);
        // Target A's pairing fingerprint happens to be the hex string FP_ID.
        b.peer_row(FP_ID, A, "pair-a", false);
        b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
        let items = b.listed_in(&fed(FP_ID), "sudo", None);
        assert_eq!(b.listed_computers("sudo", None), vec![fed(FP_ID)]);
        assert!(b.prepare("sudo", &fed(FP_ID), &items, None, NOW).is_ok());

        // Unpaired machine whose machine id IS FP_ID, with a removed pairing and no password.
        b.peer_row(FC, FP_ID, "pair-u-old", true); // removed row: box is FP_ID, ignored
        assert!(
            b.prepare("sudo", &fed(FP_ID), &items, None, NOW).is_ok(),
            "removed pairing row does not count as a live pairing, and no password saved there"
        );

        // Give that unpaired machine a password of another name -> machine id collision.
        b.receive(FP_ID, 1, &[item(9, FP_ID, &addr("deploy", FP_ID), 1)], &[]);
        assert_eq!(
            b.prepare("sudo", &fed(FP_ID), &items, None, NOW),
            Err(SecretError::NotFound)
        );
        // Even when the roster distinguishes them, the deletion commit uses only
        // stored pairings and would see the unpaired machine under this id.
        let roster = [(FP_ID.to_owned(), FC.to_owned())].into();
        assert_eq!(b.listed_in(&fed(FP_ID), "sudo", Some(&roster)), items);
        assert_eq!(
            b.prepare("sudo", &fed(FP_ID), &items, Some(&roster), NOW),
            Err(SecretError::NotFound)
        );
        assert_eq!(b.pending_rows().len(), 1);
    }

    // (d) Second machine projects to listed id via roster while also having no sync_peers row.
    {
        let b = Vault::new("v3-roster-only-coll", B, 25);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
        let items = b.listed_in(&fed(FA), "sudo", None);
        // Roster gives C fingerprint FA too (C is only in roster, no pairing, no password).
        let roster: BTreeMap<String, String> = [(C.to_owned(), FA.to_owned())].into();
        assert_eq!(
            b.prepare("sudo", &fed(FA), &items, Some(&roster), NOW),
            Err(SecretError::NotFound)
        );
        // Without that roster C is unknown and A is unique again.
        assert!(b.prepare("sudo", &fed(FA), &items, None, NOW).is_ok());
    }
}

#[test]
fn an_earlier_listing_cannot_identify_a_remote_password_when_both_local_ids_are_gone() {
    let b = Vault::new("unknown-local-machine", B, 37);
    b.peer_row(FA, A, "pair-a", false);
    b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
    let items = b.listed_in(&fed(FA), "sudo", None);
    b.execute_sql("UPDATE sync_state SET current_box=NULL");
    assert!(b.prepare("sudo", &fed(FA), &items, None, NOW).is_ok());
    b.store.settle_local_programs(None).unwrap();
    assert!(b.listed_computers("sudo", None).is_empty());
    assert_eq!(
        b.prepare("sudo", &fed(FA), &items, None, NOW + 1),
        Err(SecretError::NotFound)
    );
    assert_eq!(b.pending_rows().len(), 1);
}

#[test]
fn missing_own_wrong_or_local_row_selection_is_not_found() {
    let b = Vault::new("v3-rule2-b", B, 26);
    b.peer_row(FA, A, "pair-a", false);
    b.peer_row(FB, B, "pair-b", false); // B's own live pairing fingerprint FB
    b.put("sudo", "b's local sudo");
    b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
    let items_a = b.listed_in(&fed(FA), "sudo", None);

    // Missing id (well-formed but no machine projects to it).
    let unknown = fed("99999999999999999999999999999999");
    assert_eq!(
        b.prepare("sudo", &unknown, &items_a, None, NOW),
        Err(SecretError::NotFound)
    );

    // Wrong id: valid computer id of another machine paired here, but items/name not there.
    b.peer_row(FC, C, "pair-c", false);
    assert_eq!(
        b.prepare("sudo", &fed(FC), &items_a, None, NOW),
        Err(SecretError::NotFound)
    );

    // Wrong name: A has sudo but not deploy, even though B itself has sudo.
    assert_eq!(
        b.prepare("deploy", &fed(FA), &items_a, None, NOW),
        Err(SecretError::NotFound)
    );

    // Own-machine selection is not_found via B's pairing id and via B's machine id.
    let own_items = vec![cand(&item(1, A, &addr("sudo", B), 1))];
    assert_eq!(
        b.prepare("sudo", &fed(FB), &own_items, None, NOW),
        Err(SecretError::NotFound)
    );
    assert_eq!(
        b.prepare("sudo", &fed(B), &own_items, None, NOW),
        Err(SecretError::NotFound)
    );

    // Never falls back to local deletion of B's own sudo: no request rows added.
    assert_eq!(b.pending_rows().len(), 0);
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
        1
    );

    // names_computer is more permissive (accepts removed pairings); v3 must not use it.
    b.peer_row(FD, A, "pair-a-removed", true); // removed pairing FD on machine A
    let names_computer_true = b
        .store
        .fenced_write(|tx| local_programs::names_computer(tx, &fed(FD), A))
        .unwrap();
    assert!(names_computer_true);
    assert_eq!(
        b.prepare("sudo", &fed(FD), &items_a, None, NOW),
        Err(SecretError::NotFound)
    );
}

#[test]
fn a_local_row_wins_even_with_a_complete_live_set_for_its_address() {
    let b = Vault::new("restored-local-row", B, 38);
    b.peer_row(FA, A, "pair-a", false);
    b.receive(C, 1, &[item(1, C, &addr("sudo", A), 1)], &[]);
    b.put("sudo", "local password");
    let items = b.listed_in(&fed(FA), "sudo", None);
    assert!(b.prepare("sudo", &fed(FA), &items, None, NOW).is_ok());

    // Model a retained row from A without the separate this-computer-only filter.
    // The reviewed versions must still match, or the set check alone would refuse.
    b.store
        .fenced_write(|tx| {
            let rows = local_programs::rows(tx)?;
            assert_eq!(rows.len(), 1);
            local_programs::bind_row_tx(tx, &rows[0].incarnation, A)?;
            let (_, live) = live::local_program_live_snapshot(tx, &b.store.key)?;
            let target = &live[&addr("sudo", A)];
            assert!(!target.needs_update);
            assert_eq!(target.items, items);
            Ok(())
        })
        .unwrap();
    assert!(b.listed_computers("sudo", None).is_empty());
    assert_eq!(
        b.prepare("sudo", &fed(FA), &items, None, NOW + 1),
        Err(SecretError::NotFound)
    );
    assert_eq!(b.pending_rows().len(), 1);
}

#[test]
fn local_row_kept_from_another_computer_is_not_found() {
    // Vault originally ran on A and kept a this-computer-only row, then started on B.
    let mut b = Vault::new("v3-kept-row", A, 27);
    b.put_scope("kept", "password kept from a", true);
    b.store.settle_local_programs(Some(B)).unwrap();
    b.machine = B.to_string();

    b.peer_row(FA, A, "pair-a", false);
    let kept_address = addr("kept", A);
    let here = b
        .store
        .fenced_write(|tx| Ok(local_programs::row_name(tx, &kept_address)?.map(str::to_owned)))
        .unwrap();
    assert_eq!(here, Some("kept".to_owned()));
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='kept'"),
        1
    );
    assert_eq!(b.machine, B.to_string());

    // Positive control: another name at the same machine A has no local row here, so
    // with matching live items it prepares normally. Writer C owns both items.
    let plain_other = item(41, C, &addr("other", A), 1);
    b.receive(C, 1, std::slice::from_ref(&plain_other), &[]);
    assert!(b
        .prepare("other", &fed(FA), &[cand(&plain_other)], None, NOW)
        .is_ok());

    // The kept local row's address is not_found and nothing is deleted.
    let kept_item = item(40, C, &addr("kept", A), 1);
    b.receive(C, 2, &[plain_other, kept_item.clone()], &[]);
    assert_eq!(
        b.prepare("kept", &fed(FA), &[cand(&kept_item)], None, NOW),
        Err(SecretError::NotFound)
    );
    assert_eq!(b.pending_rows().len(), 1);
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='kept'"),
        1,
        "local row kept from another computer stays"
    );
}

#[test]
fn unreadable_address_is_sync_update_needed_without_storing_request() {
    // 1. Never readable address of a paired target: no backing row, not in programs_elsewhere,
    // yet needs_update is true and step 1 answers sync_update_needed with no request stored.
    {
        let b = Vault::new("v3-never-readable-paired", B, 30);
        b.peer_row(FA, A, "pair-a", false);
        let waiting = newer_item(70, A, &addr("sudo", A), 1);
        b.receive(A, 1, std::slice::from_ref(&waiting), &[]);
        assert_eq!(
            b.count_sql(&format!(
                "SELECT COUNT(*) FROM sync_name_backing WHERE domain='secret' AND name='{}'",
                addr("sudo", A)
            )),
            0,
            "never-readable address has no backing row"
        );
        assert!(b.listed_computers("sudo", None).is_empty());
        assert_eq!(
            b.prepare("sudo", &fed(FA), &[cand(&waiting)], None, NOW),
            Err(SecretError::SyncUpdateNeeded)
        );
        assert_eq!(
            b.prepare(
                "sudo",
                &fed(FA),
                &[SyncResolveCandidate {
                    item_id: FP_ID.to_owned(),
                    version: 1,
                }],
                None,
                NOW
            ),
            Err(SecretError::SyncUpdateNeeded)
        );
        assert_eq!(b.pending_rows().len(), 0);
    }

    // 2. Never readable address of an UNPAIRED target: selected by machine id.
    {
        let unpaired_machine = "dddddddddddddddddddddddddddddddd";
        let b = Vault::new("v3-never-readable-unpaired", B, 31);
        let waiting = newer_item(71, unpaired_machine, &addr("sudo", unpaired_machine), 1);
        b.receive(unpaired_machine, 1, std::slice::from_ref(&waiting), &[]);
        assert_eq!(
            b.count_sql("SELECT COUNT(*) FROM sync_peers WHERE removed=0"),
            0
        );
        assert!(b.listed_computers("sudo", None).is_empty());
        assert_eq!(
            b.prepare("sudo", &fed(unpaired_machine), &[cand(&waiting)], None, NOW),
            Err(SecretError::SyncUpdateNeeded)
        );
        assert_eq!(b.pending_rows().len(), 0);
    }

    // 3. Readable before, then only unreadable data: backing row stays, no readable item.
    {
        let b = Vault::new("v3-readable-before", B, 32);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(72, A, &addr("sudo", A), 1)], &[]);
        assert_eq!(b.listed_computers("sudo", None), vec![fed(FA)]);
        let old_items = b.listed_in(&fed(FA), "sudo", None);

        b.receive(A, 2, &[newer_item(72, A, &addr("sudo", A), 2)], &[]);
        assert_eq!(
            b.count_sql(&format!(
                "SELECT COUNT(*) FROM sync_name_backing WHERE domain='secret' AND name='{}'",
                addr("sudo", A)
            )),
            1,
            "backing row from before stays"
        );
        assert!(b.listed_computers("sudo", None).is_empty());
        assert_eq!(
            b.prepare("sudo", &fed(FA), &old_items, None, NOW),
            Err(SecretError::SyncUpdateNeeded)
        );
        assert_eq!(b.pending_rows().len(), 0);

        // 4. Beside a readable version: listed with sync.update_needed, still sync_update_needed,
        // even before item-set comparison.
        let readable = item(73, A, &addr("sudo", A), 3);
        b.receive(
            A,
            3,
            &[readable, newer_item(74, A, &addr("sudo", A), 1)],
            &[],
        );
        let listed_now = b.listed_in(&fed(FA), "sudo", None);
        assert_eq!(listed_now.len(), 1, "only the readable version is listed");
        assert_eq!(
            b.prepare("sudo", &fed(FA), &listed_now, None, NOW),
            Err(SecretError::SyncUpdateNeeded)
        );
        let wrong_items = vec![SyncResolveCandidate {
            item_id: "fedcba9876543210fedcba9876543210".to_owned(),
            version: 9,
        }];
        assert_eq!(
            b.prepare("sudo", &fed(FA), &wrong_items, None, NOW),
            Err(SecretError::SyncUpdateNeeded)
        );
        assert_eq!(b.pending_rows().len(), 0);
    }

    // 5. A waiting note or peer-only need names no address and does not make a machine have
    // a password saved here; an address in Live::update_needed does.
    {
        let b = Vault::new("v3-peer-only-need", B, 33);
        // Target A has pairing fingerprint FP_ID. Unpaired machine FP_ID has that machine id.
        b.peer_row(FP_ID, A, "pair-a", false);
        b.receive(A, 1, &[item(75, A, &addr("sudo", A), 1)], &[]);
        let items = b.listed_in(&fed(FP_ID), "sudo", None);

        // Writer whose fingerprint and machine box are FP_ID sends only a waiting note.
        let note = json!({
            "owner": FP_ID,
            "item_id": "0000000000000000000000000000abcd",
            "version": 1,
            "future_note": true,
        });
        b.receive(FP_ID, 1, &[], &[note]);
        assert_eq!(
            b.count_sql(&format!(
                "SELECT COUNT(*) FROM sync_peers WHERE box='{FP_ID}' AND removed=0"
            )),
            0,
            "FP_ID machine has no live stored pairing"
        );
        let (machines_after_note, _) = b
            .store
            .fenced_write(|tx| live::local_program_live_snapshot(tx, &b.store.key))
            .unwrap();
        assert!(!machines_after_note.contains(FP_ID));
        assert!(!b
            .store
            .fenced_write(|tx| has_local_id_collision(tx, A, FP_ID, &machines_after_note))
            .unwrap());
        // Target A's sudo still prepares: peer-only note need created no collision.
        assert!(b.prepare("sudo", &fed(FP_ID), &items, None, NOW).is_ok());

        // Control: once that unpaired machine has an ADDRESS in Live::update_needed, it
        // counts as having a password saved here and collides with FP_ID.
        b.receive(
            FP_ID,
            2,
            &[newer_item(76, FP_ID, &addr("sudo", FP_ID), 1)],
            &[],
        );
        let (machines_after_addr, _) = b
            .store
            .fenced_write(|tx| live::local_program_live_snapshot(tx, &b.store.key))
            .unwrap();
        assert!(machines_after_addr.contains(FP_ID));
        assert!(b
            .store
            .fenced_write(|tx| has_local_id_collision(tx, A, FP_ID, &machines_after_addr))
            .unwrap());
        assert_eq!(
            b.prepare("sudo", &fed(FP_ID), &items, None, NOW),
            Err(SecretError::NotFound)
        );
    }
}

#[test]
fn item_set_mismatches_different_values_and_damaged_items() {
    let b = Vault::new("v3-items-and-damaged", B, 34);
    b.peer_row(FA, A, "pair-a", false);
    b.peer_row(FC, C, "pair-c", false);

    // Two live versions with different values at sudo@A, written by two writers.
    let v1 = password_item(1, A, &addr("sudo", A), 4, "first-value");
    let v2 = password_item(2, C, &addr("sudo", A), 9, "second-value");
    b.receive(A, 1, std::slice::from_ref(&v1), &[]);
    b.receive(C, 1, std::slice::from_ref(&v2), &[]);
    let computer_a = fed(FA);
    let list_a = b.list(None);
    let group_a = &list_a["programs_elsewhere"][0];
    assert_eq!(group_a["computer"], computer_a);
    assert!(
        group_a["secrets"][0].get("sync_conflict").is_some(),
        "values differ so list reports sync_conflict, which delete does not refuse"
    );
    let items = b.listed_in(&computer_a, "sudo", None);
    assert_eq!(items.len(), 2);

    // Complete set in either order is accepted, different values included.
    let first_ok = b.prepare("sudo", &computer_a, &items, None, NOW).unwrap();
    let mut reversed = items.clone();
    reversed.reverse();
    let second_ok = b
        .prepare("sudo", &computer_a, &reversed, None, NOW + 1)
        .unwrap();
    assert_eq!(first_ok, second_ok, "reuse ignores input item order");
    assert_eq!(b.pending_rows().len(), 1);

    // Missing (partial), changed, additional and wrong-name sets are not_found.
    let mut partial = items.clone();
    partial.remove(0);
    let mut changed = items.clone();
    changed[0].version += 1;
    let mut additional = items.clone();
    additional.push(SyncResolveCandidate {
        item_id: "f".repeat(32),
        version: 1,
    });
    for bad in [partial, changed, additional] {
        assert_eq!(
            b.prepare("sudo", &computer_a, &bad, None, NOW),
            Err(SecretError::NotFound)
        );
    }
    assert_eq!(
        b.prepare("deploy", &computer_a, &items, None, NOW),
        Err(SecretError::NotFound)
    );
    assert_eq!(b.pending_rows().len(), 1);

    // Stale set after writer A replaces its item (C's v2 is still live beside it).
    let replacement = password_item(3, A, &addr("sudo", A), 1, "replacement");
    b.receive(A, 2, std::slice::from_ref(&replacement), &[]);
    assert_eq!(
        b.prepare("sudo", &computer_a, &items, None, NOW),
        Err(SecretError::NotFound)
    );
    assert_eq!(b.pending_rows().len(), 1);
    let new_items = b.listed_in(&computer_a, "sudo", None);
    assert_eq!(new_items.len(), 2);
    assert!(new_items.contains(&cand(&replacement)));
    assert!(b
        .prepare("sudo", &computer_a, &new_items, None, NOW)
        .is_ok());

    // Damaged item alone (Live::unavailable): not_found, never sync_update_needed.
    let alone_damaged = item(30, C, &addr("deploy", C), 1);
    b.receive(C, 2, std::slice::from_ref(&alone_damaged), &[]);
    let items_c = b.listed_in(&fed(FC), "deploy", None);
    assert_eq!(items_c, vec![cand(&alone_damaged)]);
    b.execute_sql(&format!(
        "UPDATE sync_retained_lists SET corrupt=1 WHERE fingerprint='{C}'"
    ));
    assert!(b.listed_computers("deploy", None).is_empty());
    assert_eq!(
        b.prepare("deploy", &fed(FC), &items_c, None, NOW),
        Err(SecretError::NotFound)
    );

    // Damaged item beside a readable reviewed version does not refuse the deletion:
    // two writers write items to the same address, then one writer's list is damaged.
    let w_ok = "abababababababababababababababab";
    let w_bad = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    let addr_ok = addr("okname", A);
    let item_ok = item(31, w_ok, &addr_ok, 1);
    let item_bad = item(32, w_bad, &addr_ok, 1);
    b.receive(w_ok, 1, std::slice::from_ref(&item_ok), &[]);
    b.receive(w_bad, 1, std::slice::from_ref(&item_bad), &[]);
    assert_eq!(b.listed_in(&computer_a, "okname", None).len(), 2);
    b.execute_sql(&format!(
        "UPDATE sync_retained_lists SET corrupt=1 WHERE fingerprint='{w_bad}'"
    ));
    let remaining = b.listed_in(&computer_a, "okname", None);
    assert_eq!(remaining, vec![cand(&item_ok)]);
    assert!(b
        .prepare("okname", &computer_a, &remaining, None, NOW)
        .is_ok());
}

#[test]
fn io_error_is_store_error_not_absence() {
    let b = Vault::new("v3-io-error", B, 35);
    b.peer_row(FA, A, "pair-a", false);
    b.receive(A, 1, &[item(1, A, &addr("sudo", A), 1)], &[]);
    let computer = fed(FA);
    let items = b.listed_in(&computer, "sudo", None);

    // Simulate a SQLite failure reading backing rows (rename table away).
    b.execute_sql("ALTER TABLE sync_name_backing RENAME TO sync_name_backing_moved");
    assert_eq!(
        b.prepare("sudo", &computer, &items, None, NOW),
        Err(SecretError::StoreError)
    );

    let device = ApproverDevice {
        class: ApproverClass::Phone,
        fingerprint: FD,
    };
    let key = signing_key();
    register_key_row(&b, FD, "pair-p", &key);
    let pairing = pairing_for(&key, "pair-p", PhoneProof::AppAttest, false);
    let op = PhoneOperation::DeleteElsewhereRequest {
        name: "sudo".to_owned(),
        computer,
        items,
    };
    assert_eq!(
        b.store
            .secret_approver_operation(device, Some(&pairing), NOW, &op, || true, || NOW),
        Err(SecretError::StoreError)
    );
    assert_eq!(b.pending_rows().len(), 0);
}

#[test]
fn controlled_clock_reuse_keeps_original_expiry_and_ten_minute_lifetime() {
    let b = Vault::new("v3-clock-reuse", B, 36);
    b.peer_row(FA, A, "pair-a", false);
    let i2 = item(2, A, &addr("sudo", A), 3);
    let i9 = item(9, C, &addr("sudo", A), 7);
    b.receive(A, 1, std::slice::from_ref(&i2), &[]);
    b.receive(C, 1, std::slice::from_ref(&i9), &[]);
    let computer = fed(FA);
    // Pass items in one order then the other; statement sorts them by item id.
    let forward = vec![cand(&i2), cand(&i9)];
    let reverse = vec![cand(&i9), cand(&i2)];

    let r1 = b.prepare("sudo", &computer, &reverse, None, NOW).unwrap();
    assert_eq!(r1["expires_at_ms"], json!(NOW + 600_000));
    let (_, s1) = decode_statement(&r1);
    assert_eq!(s1.request_expires_at_ms(), NOW + 600_000);
    assert_eq!(
        s1.items()
            .iter()
            .map(|i| i.item_id.as_str())
            .collect::<Vec<_>>(),
        {
            let mut ids = vec![
                i2["item_id"].as_str().unwrap(),
                i9["item_id"].as_str().unwrap(),
            ];
            ids.sort_unstable();
            ids
        }
    );

    // Later repeat with items reversed returns identical request id, bytes and expiry.
    let r2 = b
        .prepare("sudo", &computer, &forward, None, NOW + 120_000)
        .unwrap();
    assert_eq!(r2, r1);

    // Reuse also holds across phone/desktop paired route and trusted desktop route.
    let key = signing_key();
    register_key_row(&b, FD, "pair-dev", &key);
    let device = ApproverDevice {
        class: ApproverClass::App,
        fingerprint: FD,
    };
    let pairing = pairing_for(&key, "pair-dev", PhoneProof::Unreported, true);
    let op = PhoneOperation::DeleteElsewhereRequest {
        name: "sudo".to_owned(),
        computer: computer.clone(),
        items: forward.clone(),
    };
    let phone_reply = b
        .store
        .secret_approver_operation(
            device,
            Some(&pairing),
            NOW + 150_000,
            &op,
            || true,
            || NOW + 150_000,
        )
        .unwrap();
    assert_eq!(phone_reply, r1);
    assert_eq!(b.pending_rows().len(), 1);

    // A changed live version issues a different statement, never the old one.
    let i2_v4 = item(2, A, &addr("sudo", A), 4);
    b.receive(A, 2, std::slice::from_ref(&i2_v4), &[]);
    let changed_set = vec![cand(&i2_v4), cand(&i9)];
    let r3 = b
        .prepare("sudo", &computer, &changed_set, None, NOW + 300_000)
        .unwrap();
    assert_ne!(r3["request_id"], r1["request_id"]);
    assert_ne!(r3["statement_b64url"], r1["statement_b64url"]);
    assert_eq!(r3["expires_at_ms"], json!(NOW + 300_000 + 600_000));
    assert_eq!(
        b.pending_rows().len(),
        2,
        "earlier live statement kept until expiry"
    );

    // Repeat of new set reuses new statement with its original expiry.
    let mut changed_reversed = changed_set.clone();
    changed_reversed.reverse();
    assert_eq!(
        b.prepare("sudo", &computer, &changed_reversed, None, NOW + 400_000)
            .unwrap(),
        r3
    );

    // Once the new statement expires it is cleaned up and a fresh one is issued.
    let after_expiry = NOW + 300_000 + 600_000 + 1;
    let r4 = b
        .prepare("sudo", &computer, &changed_set, None, after_expiry)
        .unwrap();
    assert_ne!(r4["request_id"], r3["request_id"]);
    assert_eq!(r4["expires_at_ms"], json!(after_expiry + 600_000));
    assert_eq!(
        b.pending_rows().len(),
        1,
        "expired requests swept on new prepare"
    );
}

fn allow_all_chars(_: char) -> bool {
    true
}

fn refuse_fff9(c: char) -> bool {
    c != '\u{fff9}'
}

fn enable_desktop_confirm(vault: &Vault) {
    vault
        .store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
}

fn envelope_for(
    device_fp: &str,
    entries: &[(&str, &[u8])],
    decision: &str,
    duration: &str,
    issued_at_ms: i64,
    grant_expires_at_ms: i64,
) -> Vec<u8> {
    let items: Vec<Value> = entries
        .iter()
        .map(|(request_id, bytes)| {
            json!({
                "request_id": request_id,
                "statement_sha256": crate::store::sha256_hex_of_bytes(bytes),
            })
        })
        .collect();
    let mut value = json!({
        "v": "ck-secret-use-envelope/v1",
        "items": items,
        "decision": decision,
        "duration": duration,
        "grant_expires_at_ms": grant_expires_at_ms,
        "device_fingerprint": device_fp,
        "issued_at_ms": issued_at_ms,
    });
    value.sort_all_objects();
    serde_json::to_vec(&value).unwrap()
}

fn prepared_envelope(vault: &Vault, reply: &Value) -> (Vec<u8>, Vec<u8>, i64) {
    let statement_bytes = URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    let request_id = reply["request_id"].as_str().unwrap();
    let expiry = reply["expires_at_ms"].as_i64().unwrap();
    let envelope = envelope_for(
        &vault.machine,
        &[(request_id, statement_bytes.as_slice())],
        "delete",
        "none",
        NOW,
        expiry,
    );
    (envelope, statement_bytes, expiry)
}

fn desktop_preview(
    vault: &Vault,
    envelope: &[u8],
    now: i64,
) -> Result<DesktopApprovalCheck, SecretError> {
    vault
        .store
        .check_desktop_approval(DesktopApprovalOp::Delete, envelope.to_vec(), None, now)
}

fn expect_desktop_plan(check: DesktopApprovalCheck) -> DesktopApproval {
    let DesktopApprovalCheck::Confirm(plan) = check else {
        panic!("expected desktop confirmation for valid v3 delete");
    };
    plan
}

fn confirmed_desktop_plan(vault: &Vault, reply: &Value) -> (DesktopApproval, Vec<u8>) {
    let (envelope, _, _) = prepared_envelope(vault, reply);
    let plan = expect_desktop_plan(desktop_preview(vault, &envelope, NOW + 1).unwrap());
    (plan, envelope)
}

fn assert_desktop_preview_error(
    result: Result<DesktopApprovalCheck, SecretError>,
    expected: SecretError,
) {
    match result {
        Err(error) => assert_eq!(error, expected),
        Ok(_) => panic!("expected desktop refusal {expected:?}"),
    }
}

fn bookkeeping(vault: &Vault) -> [i64; 5] {
    [
        vault.count_sql("SELECT COUNT(*) FROM secret_phone_observations"),
        vault.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
        vault.count_sql("SELECT COUNT(*) FROM audit_log WHERE op='secret_delete'"),
        vault.count_sql("SELECT COUNT(*) FROM secret_pending_requests WHERE consumed!=0"),
        vault.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
    ]
}

fn assert_single_item_approval_invalid(check: DesktopApprovalCheck, request_id: &str) {
    let DesktopApprovalCheck::Reply(reply) = check else {
        panic!("expected per-item refusal, got confirmation");
    };
    assert_eq!(
        reply,
        json!({"results": [{"request_id": request_id, "outcome": "refused", "code": "approval_invalid"}]})
    );
}

fn assert_two_item_approval_invalid(check: DesktopApprovalCheck, first_id: &str, second_id: &str) {
    let DesktopApprovalCheck::Reply(reply) = check else {
        panic!("mixed envelope must not prompt");
    };
    assert_eq!(
        reply,
        json!({"results": [
            {"request_id": first_id, "outcome": "refused", "code": "approval_invalid"},
            {"request_id": second_id, "outcome": "refused", "code": "approval_invalid"},
        ]})
    );
}

#[test]
fn delete_elsewhere_checked_desktop_plan_target_summary_and_shared_question() {
    const D_MACHINE: &str = "dddddddddddddddddddddddddddddddd";
    let b = Vault::new("v3-desktop-target-b", B, 41);
    enable_desktop_confirm(&b);
    b.peer_row(FA, A, "pair-a", false);
    b.receive(
        C,
        1,
        &[password_item(101, C, &addr("sudo", A), 3, "alpha-value")],
        &[],
    );
    b.receive(
        D_MACHINE,
        1,
        &[password_item(
            102,
            D_MACHINE,
            &addr("sudo", A),
            7,
            "beta-value",
        )],
        &[],
    );
    b.put("sudo", "b's own sudo namesake");
    let roster: BTreeMap<String, String> = [(A.to_owned(), FB.to_owned())].into();
    let items = b.listed_in(&fed(FB), "sudo", Some(&roster));
    assert_eq!(items.len(), 2);
    let reply = b
        .prepare("sudo", &fed(FB), &items, Some(&roster), NOW)
        .unwrap();
    let (envelope, statement_bytes, expiry) = prepared_envelope(&b, &reply);
    assert_eq!(expiry, NOW + SECRET_PENDING_LIFETIME_LIMIT_MS);

    let before = bookkeeping(&b);
    let plan = expect_desktop_plan(desktop_preview(&b, &envelope, NOW + 1).unwrap());
    assert_eq!(plan.elsewhere_computer(), Some(fed(FB).as_str()));
    let target = plan.elsewhere_target().expect("typed v3 target on plan");
    assert_eq!(target.computer(), fed(FB));
    assert_eq!(target.machine(), A);
    assert_eq!(target.name(), "sudo");

    let canonical = format!(
        "Delete all synced copies of the saved password sudo for {}?",
        fed(FB)
    );
    assert_eq!(plan.summary(), canonical);
    assert_eq!(plan.question(&|_| Some("FonsoName".into())), canonical);
    assert!(!plan.summary().contains(&fed(B)), "serving vault omitted");
    assert!(!plan.summary().contains(&fed(C)), "writer C omitted");
    assert!(!plan.summary().contains(D_MACHINE), "writer D omitted");
    assert!(!plan.summary().contains("grant"));
    assert!(!plan.summary().contains("differ"));
    assert!(!plan.summary().contains("Birch"));
    assert_eq!(
        plan.late_from_ms(),
        NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1,
        "cutoff is earlier of request expiry and issue window end"
    );

    let roster_reply = |name: &str, entry_machine: &str, self_name: &str| {
        json!({
            "self": {"fingerprint": B, "machine_id": B, "name": self_name},
            "computers": [{"fingerprint": FB, "machine_id": entry_machine, "name": name}],
        })
    };
    let birch = roster_reply("Birch", A, "Oak");
    let alder = roster_reply("Alder", A, "Oak");
    let desktop_birch = plan.question_with_computer_label(&|_| None, Some(&birch), allow_all_chars);
    assert_eq!(
        desktop_birch,
        "Delete all synced copies of the saved password sudo for Birch?"
    );
    assert_eq!(
        plan.question_with_computer_label(&|_| None, Some(&alder), allow_all_chars),
        "Delete all synced copies of the saved password sudo for Alder?"
    );
    assert_eq!(plan.summary(), canonical, "rename does not change summary");

    let approval_text = ApprovalText {
        input: envelope.clone(),
        statements: vec![statement_bytes.clone()],
        ..ApprovalText::default()
    };
    let reader = Reader {
        machine: &b.machine,
        fingerprint: &b.machine,
        now_ms: (NOW + 1) as u64,
        local_time: &crate::test_support::approver_texts::local_time,
        fonso_name: &|_| None,
    };
    for roster_opt in [Some(&birch), Some(&alder), None] {
        let expected_desktop =
            plan.question_with_computer_label(&|_| None, roster_opt, allow_all_chars);
        let signable = b
            .store
            .read_approver_text_with_computer_names(
                &reader,
                &approval_text,
                roster_opt,
                allow_all_chars,
            )
            .unwrap()
            .unwrap();
        assert_eq!(signable.question(), expected_desktop);
    }
    let compatible = b
        .store
        .read_approver_text(&reader, &approval_text)
        .unwrap()
        .unwrap();
    assert_eq!(compatible.question(), canonical);

    let shared_name = roster_reply("Birch", A, "birch");
    let expected_shared =
        plan.question_with_computer_label(&|_| None, Some(&shared_name), allow_all_chars);
    assert_eq!(
        expected_shared,
        format!(
            "Delete all synced copies of the saved password sudo for Birch ({})?",
            fed(FB)
        )
    );
    assert_eq!(
        b.store
            .read_approver_text_with_computer_names(
                &reader,
                &approval_text,
                Some(&shared_name),
                allow_all_chars,
            )
            .unwrap()
            .unwrap()
            .question(),
        expected_shared
    );

    let wrong_machine = roster_reply("Birch", C, "Oak");
    assert_eq!(
        plan.question_with_computer_label(&|_| None, Some(&wrong_machine), allow_all_chars),
        canonical
    );
    let annotated = roster_reply("Bi\u{fff9}rch", A, "Oak");
    assert_eq!(
        plan.question_with_computer_label(&|_| None, Some(&annotated), refuse_fff9),
        canonical
    );
    assert_eq!(
        plan.question_with_computer_label(&|_| None, Some(&annotated), allow_all_chars),
        "Delete all synced copies of the saved password sudo for Bi\u{fff9}rch?"
    );
    assert_eq!(bookkeeping(&b), before);
    assert!(b
        .store
        .read_approver_text_with_computer_names(
            &Reader {
                machine: reader.machine,
                fingerprint: reader.fingerprint,
                now_ms: plan.late_from_ms() as u64,
                local_time: reader.local_time,
                fonso_name: reader.fonso_name,
            },
            &approval_text,
            Some(&birch),
            allow_all_chars,
        )
        .unwrap()
        .is_err());
}

#[test]
fn delete_elsewhere_mixed_request_never_checks_the_local_password_first() {
    let b = Vault::new("v3-mixed-stale", B, 48);
    enable_desktop_confirm(&b);
    b.peer_row(FA, A, "pair-a", false);
    b.put("sudo", "local namesake");
    b.receive(A, 1, &[item(305, A, &addr("sudo", A), 1)], &[]);
    let items = b.listed_in(&fed(FA), "sudo", None);
    let remote = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
    let local = b
        .store
        .secret_desktop_delete_request("sudo", || NOW)
        .unwrap();
    let (local_envelope, local_bytes, expiry) = prepared_envelope(&b, &local);
    let (_, remote_bytes, remote_expiry) = prepared_envelope(&b, &remote);
    assert_eq!(expiry, remote_expiry);
    let local_id = local["request_id"].as_str().unwrap();
    let remote_id = remote["request_id"].as_str().unwrap();
    assert!(matches!(
        desktop_preview(&b, &local_envelope, NOW + 1),
        Ok(DesktopApprovalCheck::Confirm(_))
    ));

    // The local request alone now reports a stale selection. Pairing it with an
    // elsewhere request must reject the entire batch before looking up that selection.
    b.execute_sql("DELETE FROM agent_secrets WHERE name='sudo'");
    assert_desktop_preview_error(
        desktop_preview(&b, &local_envelope, NOW + 1),
        SecretError::NotFound,
    );
    let first = (local_id, local_bytes.as_slice());
    let second = (remote_id, remote_bytes.as_slice());
    let before = bookkeeping(&b);
    for pair in [[first, second], [second, first]] {
        let mixed = envelope_for(&b.machine, &pair, "delete", "none", NOW, expiry);
        assert_two_item_approval_invalid(
            desktop_preview(&b, &mixed, NOW + 1).unwrap(),
            pair[0].0,
            pair[1].0,
        );
        assert_eq!(bookkeeping(&b), before);
    }
}

#[test]
fn delete_elsewhere_desktop_mixed_multiple_and_item_checks_precede_domain_checks() {
    let b = Vault::new("v3-desktop-mixed-b", B, 42);
    enable_desktop_confirm(&b);
    b.peer_row(FA, A, "pair-a", false);
    b.put("sudo", "local namesake");
    let it = item(301, A, &addr("sudo", A), 1);
    b.receive(A, 1, std::slice::from_ref(&it), &[]);
    let items = b.listed_in(&fed(FA), "sudo", None);
    let v3_reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
    let (v3_envelope, v3_bytes, expiry) = prepared_envelope(&b, &v3_reply);
    let v3_id = v3_reply["request_id"].as_str().unwrap().to_owned();

    let v2_reply = b
        .store
        .secret_desktop_delete_request("sudo", || NOW)
        .unwrap();
    let v2_bytes = URL_SAFE_NO_PAD
        .decode(v2_reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    let v2_id = v2_reply["request_id"].as_str().unwrap().to_owned();
    assert_ne!(v2_id, v3_id);

    let before = bookkeeping(&b);
    for pair in [
        [
            (v3_id.as_str(), v3_bytes.as_slice()),
            (v2_id.as_str(), v2_bytes.as_slice()),
        ],
        [
            (v2_id.as_str(), v2_bytes.as_slice()),
            (v3_id.as_str(), v3_bytes.as_slice()),
        ],
    ] {
        let mixed = envelope_for(&b.machine, &pair, "delete", "none", NOW, expiry);
        assert_two_item_approval_invalid(
            desktop_preview(&b, &mixed, NOW + 1).unwrap(),
            pair[0].0,
            pair[1].0,
        );
        assert_eq!(bookkeeping(&b), before);
    }

    // Classification from stored row precedes consumed/expired checks.
    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET consumed=1 WHERE request_id='{v3_id}'"
    ));
    let mixed = envelope_for(
        &b.machine,
        &[
            (v3_id.as_str(), v3_bytes.as_slice()),
            (v2_id.as_str(), v2_bytes.as_slice()),
        ],
        "delete",
        "none",
        NOW,
        expiry,
    );
    assert_two_item_approval_invalid(
        desktop_preview(&b, &mixed, NOW + 1).unwrap(),
        &v3_id,
        &v2_id,
    );
    assert_single_item_approval_invalid(
        desktop_preview(&b, &v3_envelope, NOW + 1).unwrap(),
        &v3_id,
    );
    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET consumed=0 WHERE request_id='{v3_id}'"
    ));
    assert_single_item_approval_invalid(desktop_preview(&b, &v3_envelope, expiry).unwrap(), &v3_id);

    for (duration, end) in [
        ("hour", NOW + 3_600_000),
        ("hour", expiry),
        ("once", NOW + 600_000),
    ] {
        let bad_end = envelope_for(
            &b.machine,
            &[(v3_id.as_str(), v3_bytes.as_slice())],
            "delete",
            duration,
            NOW,
            end,
        );
        assert_single_item_approval_invalid(
            desktop_preview(&b, &bad_end, NOW + 1).unwrap(),
            &v3_id,
        );
    }
    let allow = envelope_for(
        &b.machine,
        &[(v3_id.as_str(), v3_bytes.as_slice())],
        "allow",
        "none",
        NOW,
        expiry,
    );
    assert_single_item_approval_invalid(desktop_preview(&b, &allow, NOW + 1).unwrap(), &v3_id);

    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET secret_name='other' WHERE request_id='{v3_id}'"
    ));
    assert_single_item_approval_invalid(
        desktop_preview(&b, &v3_envelope, NOW + 1).unwrap(),
        &v3_id,
    );
    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET secret_name='sudo' WHERE request_id='{v3_id}'"
    ));
    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET incarnation='sudo' WHERE request_id='{v3_id}'"
    ));
    assert_single_item_approval_invalid(
        desktop_preview(&b, &v3_envelope, NOW + 1).unwrap(),
        &v3_id,
    );
    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET incarnation='{}' WHERE request_id='{v3_id}'",
        addr("sudo", A)
    ));
    // Clean binding previews again before the next isolated tampers.
    expect_desktop_plan(desktop_preview(&b, &v3_envelope, NOW + 1).unwrap());

    // Flow rows, row-expiry disagreement with the statement, statement hash mismatch,
    // and envelopes issued at or after request expiry never preview a v3 deletion.
    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET flow_id='flow-1' WHERE request_id='{v3_id}'"
    ));
    assert_single_item_approval_invalid(
        desktop_preview(&b, &v3_envelope, NOW + 1).unwrap(),
        &v3_id,
    );
    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET flow_id=NULL WHERE request_id='{v3_id}'"
    ));

    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET request_expires_at_ms={} WHERE request_id='{v3_id}'",
        expiry - 10_000
    ));
    assert_single_item_approval_invalid(
        desktop_preview(&b, &v3_envelope, NOW + 1).unwrap(),
        &v3_id,
    );
    b.execute_sql(&format!(
        "UPDATE secret_pending_requests SET request_expires_at_ms={expiry} WHERE request_id='{v3_id}'"
    ));

    let mut wrong_hash: Value = serde_json::from_slice(&v3_envelope).unwrap();
    wrong_hash["items"][0]["statement_sha256"] = json!("0".repeat(64));
    wrong_hash.sort_all_objects();
    assert_single_item_approval_invalid(
        desktop_preview(&b, &serde_json::to_vec(&wrong_hash).unwrap(), NOW + 1).unwrap(),
        &v3_id,
    );

    // At `now = expiry - 1`, only `issued >= expiry` differs between the boundary and its control.
    for issued in [expiry, expiry + 1] {
        let late_issued = envelope_for(
            &b.machine,
            &[(v3_id.as_str(), v3_bytes.as_slice())],
            "delete",
            "none",
            issued,
            expiry,
        );
        assert_single_item_approval_invalid(
            desktop_preview(&b, &late_issued, expiry - 1).unwrap(),
            &v3_id,
        );
    }
    let boundary_ok = envelope_for(
        &b.machine,
        &[(v3_id.as_str(), v3_bytes.as_slice())],
        "delete",
        "none",
        expiry - 1,
        expiry,
    );
    expect_desktop_plan(desktop_preview(&b, &boundary_ok, expiry - 1).unwrap());
    assert_eq!(bookkeeping(&b), before);
}

#[test]
fn delete_elsewhere_desktop_domain_refusals_and_pinned_mapping_on_commit_preview() {
    // 1. Unreadable data arriving after preview refuses preview and commit with
    // SyncUpdateNeeded and stores no reply, observation, consumption or audit.
    {
        let b = Vault::new("v3-commit-update-needed", B, 43);
        enable_desktop_confirm(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.put("sudo", "local namesake");
        let it = item(401, A, &addr("sudo", A), 1);
        b.receive(A, 1, std::slice::from_ref(&it), &[]);
        let items = b.listed_in(&fed(FA), "sudo", None);
        let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
        let (plan, envelope) = confirmed_desktop_plan(&b, &reply);
        b.receive(A, 2, &[newer_item(401, A, &addr("sudo", A), 2)], &[]);
        let before = bookkeeping(&b);
        assert_desktop_preview_error(
            desktop_preview(&b, &envelope, NOW + 2),
            SecretError::SyncUpdateNeeded,
        );
        assert_eq!(
            b.store
                .commit_desktop_approval(plan, || NOW + 2)
                .unwrap_err(),
            SecretError::SyncUpdateNeeded
        );
        assert_eq!(bookkeeping(&b), before);
    }

    // 2. Vault starts under the pinned machine id between prepare and commit.
    {
        let b = Vault::new("v3-commit-local-row", B, 44);
        enable_desktop_confirm(&b);
        b.peer_row(FA, A, "pair-a", false);
        let it = item(402, A, &addr("sudo", A), 1);
        b.receive(A, 1, std::slice::from_ref(&it), &[]);
        let items = b.listed_in(&fed(FA), "sudo", None);
        let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
        let (plan, envelope) = confirmed_desktop_plan(&b, &reply);
        b.store.settle_local_programs(Some(A)).unwrap();
        let before = bookkeeping(&b);
        assert_desktop_preview_error(
            desktop_preview(&b, &envelope, NOW + 2),
            SecretError::NotFound,
        );
        assert_eq!(
            b.store
                .commit_desktop_approval(plan, || NOW + 2)
                .unwrap_err(),
            SecretError::NotFound
        );
        assert_eq!(bookkeeping(&b), before);
        let (_, live) = b
            .store
            .fenced_write(|tx| live::local_program_live_snapshot(tx, &b.store.key))
            .unwrap();
        assert_eq!(live[&addr("sudo", A)].items, items, "reviewed items kept");
    }

    // 3. Local collision appearing between prepare and commit (another machine's
    // non-lowest live fingerprint equal to statement target hex).
    {
        let b = Vault::new("v3-commit-collision", B, 45);
        enable_desktop_confirm(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(403, A, &addr("sudo", A), 1)], &[]);
        let items = b.listed_in(&fed(FA), "sudo", None);
        let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
        let (plan, envelope) = confirmed_desktop_plan(&b, &reply);
        b.peer_row(F0, C, "pair-c-low", false);
        b.peer_row(FA, C, "pair-c-high", false);
        let before = bookkeeping(&b);
        assert_desktop_preview_error(
            desktop_preview(&b, &envelope, NOW + 2),
            SecretError::NotFound,
        );
        assert_eq!(
            b.store
                .commit_desktop_approval(plan, || NOW + 2)
                .unwrap_err(),
            SecretError::NotFound
        );
        assert_eq!(bookkeeping(&b), before);
    }

    // 4. Item set changed after preview refuses with NotFound, keeps items and request.
    {
        let b = Vault::new("v3-commit-items-changed", B, 46);
        enable_desktop_confirm(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(404, A, &addr("sudo", A), 1)], &[]);
        let items = b.listed_in(&fed(FA), "sudo", None);
        let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
        let (plan, envelope) = confirmed_desktop_plan(&b, &reply);
        b.receive(A, 2, &[item(404, A, &addr("sudo", A), 2)], &[]);
        let before = bookkeeping(&b);
        assert_desktop_preview_error(
            desktop_preview(&b, &envelope, NOW + 2),
            SecretError::NotFound,
        );
        assert_eq!(
            b.store
                .commit_desktop_approval(plan, || NOW + 2)
                .unwrap_err(),
            SecretError::NotFound
        );
        assert_eq!(bookkeeping(&b), before);
    }

    // 5. Unpairing and re-pairing under another fingerprint never recompute pinned target
    // or canonical summary during preview.
    {
        let b = Vault::new("v3-preview-unpair-pinned", B, 47);
        enable_desktop_confirm(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(405, A, &addr("sudo", A), 1)], &[]);
        let roster: BTreeMap<String, String> = [(A.to_owned(), FB.to_owned())].into();
        let items = b.listed_in(&fed(FB), "sudo", Some(&roster));
        let reply = b
            .prepare("sudo", &fed(FB), &items, Some(&roster), NOW)
            .unwrap();
        let (first, envelope) = confirmed_desktop_plan(&b, &reply);
        b.set_peer_removed(FA, true);
        b.peer_row(FC, A, "pair-a-new", false);
        let second = expect_desktop_plan(desktop_preview(&b, &envelope, NOW + 2).unwrap());
        assert_eq!(first.summary(), second.summary());
        assert_eq!(second.elsewhere_computer(), Some(fed(FB).as_str()));
        assert_eq!(second.elsewhere_target().map(|t| t.machine()), Some(A));
        assert!(first
            .elsewhere_target()
            .unwrap()
            .same_review(second.elsewhere_target().unwrap()));
    }
}

#[path = "store_secret_delete_elsewhere_commit_tests.rs"]
mod commit;
