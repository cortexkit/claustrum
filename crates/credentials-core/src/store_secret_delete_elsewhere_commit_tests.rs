//! Committing a reviewed password deletion, including rollback and exact resends.

use super::*;
use crate::store::sync::{insert_owned_item_tx, SyncName};
use rusqlite::OptionalExtension;

const ROUTES: [Step2Route; 3] = [
    Step2Route::Phone,
    Step2Route::PairedDesktop,
    Step2Route::TrustedDesktop,
];
const PAIRED_ROUTES: [Step2Route; 2] = [Step2Route::Phone, Step2Route::PairedDesktop];
const DAY_MS: i64 = 86_400_000;
type StatementEntries<'a> = Vec<(&'a str, &'a [u8])>;
type StatementMutation = (&'static str, Box<dyn Fn(&mut Value)>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step2Route {
    Phone,
    PairedDesktop,
    TrustedDesktop,
}

impl Step2Route {
    fn is_paired(self) -> bool {
        !matches!(self, Self::TrustedDesktop)
    }

    fn approver_class(self) -> ApproverClass {
        match self {
            Self::Phone => ApproverClass::Phone,
            Self::PairedDesktop => ApproverClass::App,
            Self::TrustedDesktop => unreachable!("trusted desktop has no paired approver"),
        }
    }

    fn proof(self) -> PhoneProof {
        match self {
            Self::Phone => PhoneProof::AndroidKey,
            Self::PairedDesktop => PhoneProof::Unreported,
            Self::TrustedDesktop => unreachable!("trusted desktop has no attestation proof"),
        }
    }

    fn fingerprint(self) -> &'static str {
        match self {
            Self::Phone => "66666666666666666666666666666666",
            Self::PairedDesktop => "77777777777777777777777777777777",
            Self::TrustedDesktop => unreachable!("trusted desktop route uses self member"),
        }
    }

    fn pairing_id(self) -> &'static str {
        match self {
            Self::Phone => "pair-phone-commit",
            Self::PairedDesktop => "pair-app-commit",
            Self::TrustedDesktop => unreachable!("trusted desktop has no pairing id"),
        }
    }

    fn key(self) -> SigningKey {
        signing_key()
    }

    fn pairing(self) -> ApproverPairing {
        pairing_for(&self.key(), self.pairing_id(), self.proof(), true)
    }

    fn register(self, vault: &Vault) {
        if self.is_paired() {
            register_key_row(vault, self.fingerprint(), self.pairing_id(), &self.key());
        } else {
            enable_desktop_confirm(vault);
        }
    }

    fn device_fingerprint(self, vault: &Vault) -> String {
        if self.is_paired() {
            self.fingerprint().to_owned()
        } else {
            vault.machine.clone()
        }
    }

    fn expected_actor(self, vault_machine: &str) -> String {
        match self {
            Self::Phone | Self::PairedDesktop => self.approver_class().route_id(self.fingerprint()),
            Self::TrustedDesktop => format!("desktop_confirmed:fed-computer:{vault_machine}"),
        }
    }

    fn envelope(
        self,
        vault: &Vault,
        entries: &[(&str, &[u8])],
        decision: &str,
        duration: &str,
        issued: i64,
        end: i64,
    ) -> Vec<u8> {
        envelope_for(
            &self.device_fingerprint(vault),
            entries,
            decision,
            duration,
            issued,
            end,
        )
    }

    fn commit(self, vault: &Vault, envelope: &[u8], now: i64) -> Result<Value, SecretError> {
        self.commit_with(vault, envelope, now, true, None)
    }

    /// Run step 2 the way each route's store caller runs it. On trusted desktop,
    /// `check_desktop_approval` answers a reply without prompting and only a checked
    /// plan reaches `commit_desktop_approval`, as in the daemon.
    fn commit_with(
        self,
        vault: &Vault,
        envelope: &[u8],
        now: i64,
        admitted: bool,
        paired_roster: Option<&BTreeMap<String, String>>,
    ) -> Result<Value, SecretError> {
        match self {
            Self::TrustedDesktop => match desktop_preview(vault, envelope, now)? {
                DesktopApprovalCheck::Reply(reply) => Ok(reply),
                DesktopApprovalCheck::Confirm(plan) => {
                    vault.store.commit_desktop_approval(plan, || now)
                }
            },
            Self::Phone | Self::PairedDesktop => {
                let signature: Signature = self.key().sign(envelope);
                let op = PhoneOperation::DeleteCommit {
                    envelope: envelope.to_vec(),
                    signature: signature.to_der().as_bytes().to_vec(),
                };
                let device = ApproverDevice {
                    class: self.approver_class(),
                    fingerprint: self.fingerprint(),
                };
                let pairing = self.pairing();
                vault.store.secret_approver_operation_with_page(
                    device,
                    Some(&pairing),
                    now,
                    &op,
                    FleetPageInputs {
                        machine: None,
                        reports: None,
                        relayed_ends: None,
                        paired: paired_roster,
                    },
                    move || admitted,
                    move || now,
                )
            }
        }
    }
}

fn granted_body(request_id: &str) -> Value {
    json!({"results":[{"request_id":request_id,"outcome":"granted"}]})
}

fn refused_body(request_ids: &[&str]) -> Value {
    let results: Vec<Value> = request_ids
        .iter()
        .map(|id| json!({"request_id":id,"outcome":"refused","code":"approval_invalid"}))
        .collect();
    json!({"results":results})
}

fn envelope_for_reply(
    route: Step2Route,
    vault: &Vault,
    reply: &Value,
    issued: i64,
    duration: &str,
    decision: &str,
    end: i64,
) -> Vec<u8> {
    let statement_bytes = URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    route.envelope(
        vault,
        &[(
            reply["request_id"].as_str().unwrap(),
            statement_bytes.as_slice(),
        )],
        decision,
        duration,
        issued,
        end,
    )
}

fn default_envelope(route: Step2Route, vault: &Vault, reply: &Value) -> Vec<u8> {
    let expiry = reply["expires_at_ms"].as_i64().unwrap();
    envelope_for_reply(route, vault, reply, NOW, "none", "delete", expiry)
}

fn sql_exec(vault: &Vault, sql: &str, params: &[&dyn rusqlite::ToSql]) {
    vault
        .store
        .fenced_write(|tx| {
            tx.execute(sql, rusqlite::params_from_iter(params.iter().copied()))
                .map(|_| ())
        })
        .unwrap();
}

fn table_rows(vault: &Vault, table: &str) -> Vec<Vec<rusqlite::types::Value>> {
    vault
        .store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
            let columns = stmt.column_count();
            let rows = stmt
                .query_map([], |row| {
                    (0..columns)
                        .map(|i| row.get::<_, rusqlite::types::Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
}

/// Secret rows, grants, pending requests, sync items/notes/retirements and audit rows.
/// None of these may change on a refused commit, including request consumption.
fn secret_state(vault: &Vault) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
    [
        "agent_secrets",
        "secret_grants",
        "secret_pending_requests",
        "sync_owned_items",
        "sync_retired_items",
        "sync_replace_notes",
        "sync_deletion_memory",
        "sync_live_peer_refs",
        "sync_name_backing",
        "audit_log",
    ]
    .iter()
    .map(|table| table_rows(vault, table))
    .collect()
}

fn all_persistent_state(vault: &Vault) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
    let mut tables: Vec<_> = secret_state(vault);
    for table in [
        "secret_approval_replies",
        "secret_phone_observations",
        "sync_held_rows",
    ] {
        tables.push(table_rows(vault, table));
    }
    tables
}

fn address_items(vault: &Vault, address: &str) -> Vec<SyncResolveCandidate> {
    let (_, by_address) = vault
        .store
        .fenced_write(|tx| live::local_program_live_snapshot(tx, &vault.store.key))
        .unwrap();
    by_address
        .get(address)
        .map(|state| state.items.clone())
        .unwrap_or_default()
}

fn address_needs_update(vault: &Vault, address: &str) -> bool {
    let (_, by_address) = vault
        .store
        .fenced_write(|tx| live::local_program_live_snapshot(tx, &vault.store.key))
        .unwrap();
    by_address
        .get(address)
        .is_some_and(|state| state.needs_update)
}

fn put_api_key(vault: &Vault, name: &str) {
    let material =
        SecretMaterial::ApiKey(crate::secret::Secret::new(b"fixture-service-key".to_vec()));
    vault
        .store
        .secret_put_audited(
            &SecretPut {
                port: None,
                name: name.into(),
                kind: "agent_api_key".into(),
                host: Some("x.test".into()),
                path_prefix: None,
                location: Some("authorization_bearer".into()),
                origin: None,
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
            },
            "fixture",
        )
        .unwrap();
}

fn grant_local_password(vault: &Vault, name: &str) {
    vault
        .store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,asking_member_id) SELECT 'grant-keep-' || name, name, incarnation, 'reserved:prefrontal-core', 'worker', 'W', 'scope', 'permanent', 0, ?2, 'hash', '' FROM agent_secrets WHERE name=?1",
                rusqlite::params![name, NOW],
            )
            .map(|_| ())
        })
        .unwrap();
}

fn secret_delete_audits(vault: &Vault) -> Vec<(Option<String>, Option<String>, String)> {
    vault
        .store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT credential_id, payload_hash, actor FROM audit_log WHERE op='secret_delete' ORDER BY rowid",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
}

fn observation_time(vault: &Vault, fingerprint: &str) -> Option<i64> {
    vault
        .store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT observed_at_ms FROM secret_phone_observations WHERE fingerprint=?1",
                [fingerprint],
                |r| r.get(0),
            )
            .optional()
        })
        .unwrap()
}

fn consumed_of(vault: &Vault, request_id: &str) -> Option<i64> {
    vault
        .store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT consumed FROM secret_pending_requests WHERE request_id=?1",
                [request_id],
                |r| r.get(0),
            )
            .optional()
        })
        .unwrap()
}

/// Rewrite a pending row's stored statement and its stored digest together, so tests
/// can isolate one semantic statement or binding check without tripping the digest
/// equality check first. Returns the new canonical statement bytes.
fn rewrite_pending_statement(
    vault: &Vault,
    request_id: &str,
    mutate: impl FnOnce(&mut Value),
) -> Vec<u8> {
    vault
        .store
        .fenced_write(|tx| {
            let raw: Vec<u8> = tx.query_row(
                "SELECT statement_bytes FROM secret_pending_requests WHERE request_id=?1",
                [request_id],
                |r| r.get(0),
            )?;
            let mut value: Value = serde_json::from_slice(&raw).unwrap();
            mutate(&mut value);
            value.sort_all_objects();
            let bytes = serde_json::to_vec(&value).unwrap();
            let digest = crate::store::sha256_hex_of_bytes(&bytes);
            tx.execute(
                "UPDATE secret_pending_requests SET statement_bytes=?2, statement_sha256=?3 WHERE request_id=?1",
                rusqlite::params![request_id, bytes, digest],
            )?;
            Ok(bytes)
        })
        .unwrap()
}

/// Assert that a whole-reply domain refusal (`NotFound` or `SyncUpdateNeeded`) or a
/// store error changed no secret state and stored no observation or kept reply, and on
/// trusted desktop also that `check_desktop_approval` refuses the same way.
fn assert_whole_refusal_without_bookkeeping(
    route: Step2Route,
    vault: &Vault,
    envelope: &[u8],
    now: i64,
    expected: SecretError,
) {
    let before_all = all_persistent_state(vault);
    assert_eq!(
        route.commit(vault, envelope, now),
        Err(expected),
        "{route:?} commit must refuse with {expected:?}"
    );
    assert_eq!(
        all_persistent_state(vault),
        before_all,
        "{route:?} whole-reply refusal changed state, observation or kept replies"
    );
    if route == Step2Route::TrustedDesktop {
        assert_desktop_preview_error(desktop_preview(vault, envelope, now), expected);
        assert_eq!(all_persistent_state(vault), before_all);
    }
}

#[test]
fn delete_elsewhere_commit_grants_on_all_routes_and_binds_audit_and_consumption() {
    for (index, route) in ROUTES.into_iter().enumerate() {
        for fleet in [false, true] {
            let b = Vault::new(
                &format!("v3-commit-grant-{index}-{fleet}"),
                B,
                80 + index as u8 * 2 + u8::from(fleet),
            );
            if fleet {
                b.set_fleet_mode();
            }
            route.register(&b);
            // Local namesake with a grant, plus a separate local pending delete request
            // (v2 on a local API key) that must stay pending and later commit locally.
            b.put("sudo", "b's own sudo password");
            grant_local_password(&b, "sudo");
            put_api_key(&b, "localapi");
            sql_exec(
                &b,
                "UPDATE sync_state SET current_box=?1 WHERE singleton=1",
                &[&b.machine],
            );
            let local_req = b
                .store
                .secret_desktop_delete_request("localapi", || NOW)
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(
                    &URL_SAFE_NO_PAD
                        .decode(local_req["statement_b64url"].as_str().unwrap())
                        .unwrap()
                )
                .unwrap()["v"],
                json!(agent_secret::SYNC_DELETE_STATEMENT_TAG),
                "localapi delete request is v2"
            );
            let local_req_id = local_req["request_id"].as_str().unwrap().to_owned();

            // Another computer C also has its own sudo and an item of its own writing at A's address.
            b.peer_row(FA, A, "pair-a", false);
            b.peer_row(FC, C, "pair-c", false);
            let a_item = item(901, A, &addr("sudo", A), 3);
            let c_at_a = password_item(902, C, &addr("sudo", A), 7, "c's value at a");
            let c_own = item(903, C, &addr("sudo", C), 2);
            b.receive(A, 1, std::slice::from_ref(&a_item), &[]);
            b.receive(C, 1, &[c_at_a.clone(), c_own.clone()], &[]);

            let roster: BTreeMap<String, String> = [(A.to_owned(), FB.to_owned())].into();
            let items_a = b.listed_in(&fed(FB), "sudo", Some(&roster));
            assert_eq!(
                items_a.len(),
                2,
                "both A's and C's items at sudo@A reviewed"
            );
            let reply_a = b
                .prepare("sudo", &fed(FB), &items_a, Some(&roster), NOW)
                .unwrap();
            let req_a_id = reply_a["request_id"].as_str().unwrap().to_owned();
            assert_ne!(req_a_id, local_req_id);

            let items_c = b.listed_in(&fed(FC), "sudo", None);
            let reply_c = b.prepare("sudo", &fed(FC), &items_c, None, NOW).unwrap();
            let req_c_id = reply_c["request_id"].as_str().unwrap().to_owned();
            assert_ne!(req_a_id, req_c_id);

            // Also an earlier still-live v3 request for the same address (superseded item set)
            // must not be consumed by committing the current one.
            let mut superseded = items_a.clone();
            superseded[0].version += 1;
            let bytes_old_stmt = DeleteStatementV3::new(
                "01HF7YAT0000000000000000ZZ",
                &fed(B),
                "sudo",
                &fed(FB),
                &superseded
                    .iter()
                    .map(|item| crate::agent_secret::DeleteStatementV3Item {
                        item_id: item.item_id.clone(),
                        version: item.version,
                    })
                    .collect::<Vec<_>>(),
                NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
            )
            .unwrap()
            .canonical_bytes()
            .unwrap();
            let old_digest = crate::store::sha256_hex_of_bytes(&bytes_old_stmt);
            sql_exec(
                &b,
                "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms) VALUES ('01HF7YAT0000000000000000ZZ','delete','sudo',?1,?2,?3,?4,?5)",
                &[
                    &addr("sudo", A),
                    &fed(B),
                    &bytes_old_stmt,
                    &old_digest,
                    &(NOW + SECRET_PENDING_LIFETIME_LIMIT_MS),
                ],
            );

            let envelope = default_envelope(route, &b, &reply_a);
            let envelope_hash = phone::hex(&payload_hash(&envelope));
            let audits_before = secret_delete_audits(&b).len();

            assert_eq!(
                route.commit(&b, &envelope, NOW + 1).unwrap(),
                granted_body(&req_a_id),
                "{route:?} fleet={fleet}"
            );

            assert_eq!(
                consumed_of(&b, &req_a_id),
                Some(1),
                "exactly the committed request is consumed"
            );
            assert_eq!(consumed_of(&b, &req_c_id), Some(0));
            assert_eq!(consumed_of(&b, &local_req_id), Some(0));
            assert_eq!(consumed_of(&b, "01HF7YAT0000000000000000ZZ"), Some(0));
            assert!(
                address_items(&b, &addr("sudo", A)).is_empty(),
                "sudo@A deleted here"
            );
            assert_eq!(
                address_items(&b, &addr("sudo", C)).len(),
                1,
                "sudo@C untouched"
            );
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
                1,
                "local namesake row stays"
            );
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM secret_grants WHERE secret_name='sudo'"),
                1,
                "local namesake grant stays"
            );
            assert!(b.store.secrets_sync().unwrap(), "sync settings preserved");

            let audits = secret_delete_audits(&b);
            assert_eq!(audits.len(), audits_before + 1);
            assert_eq!(
                audits.last().unwrap(),
                &(
                    Some(format!("secret|{}", addr("sudo", A))),
                    Some(envelope_hash.clone()),
                    route.expected_actor(&b.machine),
                ),
                "one SecretDelete audit bound to actor, address and envelope hash"
            );
            assert_eq!(
                route.commit(&b, &envelope, NOW + 2).unwrap(),
                granted_body(&req_a_id),
                "resend of committed envelope returns kept reply"
            );
            assert_eq!(secret_delete_audits(&b).len(), audits_before + 1);

            if route.is_paired() {
                assert_eq!(
                    observation_time(&b, route.fingerprint()),
                    Some(NOW + 2),
                    "exact resend still updates pairing observation without a new deletion"
                );
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_approval_replies WHERE delete_op=1"),
                    1,
                    "one committed delete envelope keeps one reply across exact resend"
                );
            } else {
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_phone_observations"),
                    0,
                    "trusted desktop stores no observation"
                );
            }

            // The other v3 request and the local namesake's delete request are still usable.
            let env_c = default_envelope(route, &b, &reply_c);
            assert_eq!(
                route.commit(&b, &env_c, NOW + 3).unwrap(),
                granted_body(&req_c_id),
                "other v3 pending request stays usable"
            );
            assert!(address_items(&b, &addr("sudo", C)).is_empty());

            let local_expiry = local_req["expires_at_ms"].as_i64().unwrap();
            let local_env =
                envelope_for_reply(route, &b, &local_req, NOW, "none", "delete", local_expiry);
            let local_outcome = route.commit(&b, &local_env, NOW + 4).unwrap();
            assert_eq!(
                local_outcome,
                granted_body(&local_req_id),
                "other local pending delete request still commits locally"
            );
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='localapi'"),
                0,
                "local request deleted its own secret"
            );
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
                1,
                "local sudo namesake and its grant still untouched"
            );
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM secret_grants WHERE secret_name='sudo'"),
                1
            );
        }
    }
}

#[test]
fn delete_elsewhere_commit_v1_and_v2_positive_controls_still_pass() {
    for (index, route) in ROUTES.into_iter().enumerate() {
        let b = Vault::new(&format!("v3-v1v2-controls-{index}"), B, 100 + index as u8);
        route.register(&b);
        // Unsynced this-computer-only password gives a v1 statement.
        b.put_scope("onlyhere", "unsynced password", true);
        let v1_req = b
            .store
            .secret_desktop_delete_request("onlyhere", || NOW)
            .unwrap();
        let v1_bytes = URL_SAFE_NO_PAD
            .decode(v1_req["statement_b64url"].as_str().unwrap())
            .unwrap();
        let v1_stmt: Value = serde_json::from_slice(&v1_bytes).unwrap();
        assert_eq!(v1_stmt["v"], json!("ck-secret-delete-statement/v1"));
        let v1_env = envelope_for_reply(
            route,
            &b,
            &v1_req,
            NOW,
            "none",
            "delete",
            v1_req["expires_at_ms"].as_i64().unwrap(),
        );
        let v1_id = v1_req["request_id"].as_str().unwrap();
        assert_eq!(
            route.commit(&b, &v1_env, NOW + 1).unwrap(),
            granted_body(v1_id)
        );
        assert_eq!(
            b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='onlyhere'"),
            0
        );

        // Synced name in this vault's own `secrets` gives a v2 statement.
        put_api_key(&b, "syncedkey");
        sql_exec(
            &b,
            "UPDATE sync_state SET current_box=?1 WHERE singleton=1",
            &[&b.machine],
        );
        let v2_req = b
            .store
            .secret_desktop_delete_request("syncedkey", || NOW + 5)
            .unwrap();
        let v2_bytes = URL_SAFE_NO_PAD
            .decode(v2_req["statement_b64url"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&v2_bytes).unwrap()["v"],
            json!(agent_secret::SYNC_DELETE_STATEMENT_TAG)
        );
        let v2_env = envelope_for_reply(
            route,
            &b,
            &v2_req,
            NOW + 5,
            "none",
            "delete",
            v2_req["expires_at_ms"].as_i64().unwrap(),
        );
        let v2_id = v2_req["request_id"].as_str().unwrap();
        assert_eq!(
            route.commit(&b, &v2_env, NOW + 6).unwrap(),
            granted_body(v2_id)
        );
        assert_eq!(
            b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='syncedkey'"),
            0
        );
    }
}

#[test]
fn delete_elsewhere_commit_kept_reply_answers_resends_until_kept_until() {
    for (index, route) in ROUTES.into_iter().enumerate() {
        let b = Vault::new(&format!("v3-kept-resend-{index}"), B, 120 + index as u8);
        route.register(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(600, A, &addr("sudo", A), 1)], &[]);
        let items = b.listed_in(&fed(FA), "sudo", None);
        let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
        let req_id = reply["request_id"].as_str().unwrap().to_owned();
        let expiry = reply["expires_at_ms"].as_i64().unwrap();
        let envelope = default_envelope(route, &b, &reply);
        let kept_until = expiry + DAY_MS;

        let first = route.commit(&b, &envelope, NOW).unwrap();
        assert_eq!(first, granted_body(&req_id));

        // A replacement password appears at the same address after the commit. A kept
        // reply must answer without deleting it or consuming anything again.
        b.receive(A, 2, &[item(601, A, &addr("sudo", A), 5)], &[]);
        let replacement_items = address_items(&b, &addr("sudo", A));
        assert_eq!(replacement_items.len(), 1);

        for now in [NOW + 119_000, NOW + 121_000, expiry, kept_until - 1] {
            assert_eq!(
                route.commit(&b, &envelope, now).unwrap(),
                first,
                "{route:?} resend at {now} must return kept reply"
            );
            assert_eq!(
                address_items(&b, &addr("sudo", A)),
                replacement_items,
                "{route:?} resend deleted the new password"
            );
            assert_eq!(
                secret_delete_audits(&b)
                    .iter()
                    .filter(|(target, _, _)| target.as_deref()
                        == Some(format!("secret|{}", addr("sudo", A)).as_str()))
                    .count(),
                1,
                "no new SecretDelete audit on replay"
            );
            if route.is_paired() {
                assert_eq!(observation_time(&b, route.fingerprint()), Some(now));
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                    1
                );
            } else {
                // The desktop preview answers the kept reply without a confirmation plan.
                match desktop_preview(&b, &envelope, now).unwrap() {
                    DesktopApprovalCheck::Reply(reply) => assert_eq!(reply, first),
                    DesktopApprovalCheck::Confirm(_) => {
                        panic!("kept reply on trusted desktop must not prompt")
                    }
                }
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                    1
                );
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_phone_observations"),
                    0
                );
            }
        }

        // At KEPT_UNTIL the reply is no longer served: the consumed request refuses
        // approval_invalid. Paired routes sweep the expired row and keep none; trusted
        // desktop stores nothing at all (its stale row is only filtered by time).
        let state_at_kept_until = all_persistent_state(&b);
        assert_eq!(
            route.commit(&b, &envelope, kept_until).unwrap(),
            refused_body(&[&req_id])
        );
        assert_eq!(address_items(&b, &addr("sudo", A)), replacement_items);
        if route.is_paired() {
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                0
            );
        } else {
            assert_eq!(all_persistent_state(&b), state_at_kept_until);
            match desktop_preview(&b, &envelope, kept_until).unwrap() {
                DesktopApprovalCheck::Reply(reply) => assert_eq!(reply, refused_body(&[&req_id])),
                DesktopApprovalCheck::Confirm(_) => panic!("expired request prompted"),
            }
        }
    }

    // A different envelope over a request consumed by an earlier envelope is
    // approval_invalid and never hides the first envelope's kept reply.
    for (index, route) in ROUTES.into_iter().enumerate() {
        let b = Vault::new(
            &format!("v3-cross-envelope-consumed-{index}"),
            B,
            130 + index as u8,
        );
        route.register(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(610, A, &addr("sudo", A), 1)], &[]);
        let items = b.listed_in(&fed(FA), "sudo", None);
        let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
        let req_id = reply["request_id"].as_str().unwrap().to_owned();
        let first_env = default_envelope(route, &b, &reply);
        let first = route.commit(&b, &first_env, NOW).unwrap();

        // Same request id and digest, different issue time -> different envelope hash.
        let second_env = envelope_for_reply(
            route,
            &b,
            &reply,
            NOW + 1_000,
            "none",
            "delete",
            reply["expires_at_ms"].as_i64().unwrap(),
        );
        assert_ne!(first_env, second_env);
        assert_eq!(
            route.commit(&b, &second_env, NOW + 1_000).unwrap(),
            refused_body(&[&req_id])
        );
        // Original envelope still answers from its own kept reply.
        assert_eq!(route.commit(&b, &first_env, NOW + 2_000).unwrap(), first);
        // Resending second_env also returns its kept refusal during its issue window.
        assert_eq!(
            route.commit(&b, &second_env, NOW + 2_000).unwrap(),
            refused_body(&[&req_id])
        );
        if route.is_paired() {
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                2
            );
        } else {
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                1
            );
        }
    }
}

#[test]
fn delete_elsewhere_commit_mixed_envelopes_refuse_all_items_with_route_bookkeeping() {
    for route in ROUTES {
        // Control: a stale v2 local request whose secret row is gone refuses alone with
        // whole-reply NotFound, so mixed approval_invalid precedes that sync check.
        {
            let b = Vault::new(&format!("v3-mixed-stale-control-{route:?}"), B, 141);
            route.register(&b);
            b.put("localtwo", "local two password");
            let v2_only = b
                .store
                .secret_desktop_delete_request("localtwo", || NOW)
                .unwrap();
            let v2_only_env = envelope_for_reply(
                route,
                &b,
                &v2_only,
                NOW,
                "none",
                "delete",
                v2_only["expires_at_ms"].as_i64().unwrap(),
            );
            b.execute_sql("DELETE FROM agent_secrets WHERE name='localtwo'");
            assert_eq!(
                route.commit(&b, &v2_only_env, NOW + 1),
                Err(SecretError::NotFound)
            );
        }

        for case in 0..14usize {
            let seed = 150 + case as u8 + (route.is_paired() as u8) * 40;
            let b = Vault::new(&format!("v3-mixed-{route:?}-{case}"), B, seed);
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(700, A, &addr("sudo", A), 1)], &[]);
            b.receive(C, 1, &[item(701, C, &addr("sudo", C), 1)], &[]);
            b.put("sudo", "local sudo namesake");
            b.put("localtwo", "local two");
            b.put_scope("unsynced1", "v1 password", true);

            let items_a = b.listed_in(&fed(FA), "sudo", None);
            let v3_a_reply = b.prepare("sudo", &fed(FA), &items_a, None, NOW).unwrap();
            let (v3_a_bytes, _) = decode_statement(&v3_a_reply);
            let v3_a_id = v3_a_reply["request_id"].as_str().unwrap().to_owned();

            let items_c = b.listed_in(&fed(C), "sudo", None);
            let v3_c_reply = b.prepare("sudo", &fed(C), &items_c, None, NOW).unwrap();
            let (v3_c_bytes, _) = decode_statement(&v3_c_reply);
            let v3_c_id = v3_c_reply["request_id"].as_str().unwrap().to_owned();

            let v1_reply = b
                .store
                .secret_desktop_delete_request("unsynced1", || NOW)
                .unwrap();
            let v1_bytes = URL_SAFE_NO_PAD
                .decode(v1_reply["statement_b64url"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&v1_bytes).unwrap()["v"],
                json!("ck-secret-delete-statement/v1")
            );
            let v1_id = v1_reply["request_id"].as_str().unwrap().to_owned();

            let v2_reply = b
                .store
                .secret_desktop_delete_request("localtwo", || NOW)
                .unwrap();
            let v2_bytes = URL_SAFE_NO_PAD
                .decode(v2_reply["statement_b64url"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&v2_bytes).unwrap()["v"],
                json!(agent_secret::SYNC_DELETE_STATEMENT_TAG)
            );
            let v2_id = v2_reply["request_id"].as_str().unwrap().to_owned();

            if case == 12 {
                // Genuinely expired v3 statement by clock (statement and row expiry
                // agree), inside the envelope's issue window, beside a live v1.
                let expiry = NOW + 10_000;
                let bytes = rewrite_pending_statement(&b, &v3_a_id, |v| {
                    v["request_expires_at_ms"] = json!(expiry);
                });
                sql_exec(&b, "UPDATE secret_pending_requests SET request_expires_at_ms=?2 WHERE request_id=?1", &[&v3_a_id, &expiry]);
                let entries = vec![
                    (v3_a_id.as_str(), bytes.as_slice()),
                    (v1_id.as_str(), v1_bytes.as_slice()),
                ];
                let mixed = route.envelope(&b, &entries, "delete", "none", NOW, expiry);
                let expected = refused_body(&[v3_a_id.as_str(), v1_id.as_str()]);
                let secret_before = secret_state(&b);
                assert_eq!(route.commit(&b, &mixed, expiry).unwrap(), expected);
                assert_eq!(secret_state(&b), secret_before);
                assert_eq!(address_items(&b, &addr("sudo", A)), items_a);
                if route.is_paired() {
                    assert_eq!(observation_time(&b, route.fingerprint()), Some(expiry));
                    assert_eq!(
                        b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                        1
                    );
                } else {
                    assert_eq!(
                        b.count_sql("SELECT COUNT(*) FROM secret_phone_observations"),
                        0
                    );
                    assert_eq!(
                        b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                        0
                    );
                }
                assert_eq!(route.commit(&b, &mixed, expiry + 1).unwrap(), expected);
                continue;
            }

            let (entries, issued, commit_now, env_end): (StatementEntries<'_>, i64, i64, i64) =
                match case {
                    0 => (
                        vec![
                            (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                            (v1_id.as_str(), v1_bytes.as_slice()),
                        ],
                        NOW,
                        NOW + 1,
                        NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                    ),
                    1 => (
                        vec![
                            (v1_id.as_str(), v1_bytes.as_slice()),
                            (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                        ],
                        NOW,
                        NOW + 1,
                        NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                    ),
                    2 => (
                        vec![
                            (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                            (v2_id.as_str(), v2_bytes.as_slice()),
                        ],
                        NOW,
                        NOW + 1,
                        NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                    ),
                    3 => (
                        vec![
                            (v2_id.as_str(), v2_bytes.as_slice()),
                            (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                        ],
                        NOW,
                        NOW + 1,
                        NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                    ),
                    4 => (
                        vec![
                            (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                            (v3_c_id.as_str(), v3_c_bytes.as_slice()),
                        ],
                        NOW,
                        NOW + 1,
                        NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                    ),
                    5 => {
                        b.execute_sql("DELETE FROM agent_secrets WHERE name='localtwo'");
                        (
                            vec![
                                (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                                (v2_id.as_str(), v2_bytes.as_slice()),
                            ],
                            NOW,
                            NOW + 1,
                            NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                        )
                    }
                    6 => {
                        b.execute_sql("DELETE FROM agent_secrets WHERE name='localtwo'");
                        (
                            vec![
                                (v2_id.as_str(), v2_bytes.as_slice()),
                                (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                            ],
                            NOW,
                            NOW + 1,
                            NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                        )
                    }
                    7 => {
                        sql_exec(&b, "UPDATE secret_pending_requests SET request_expires_at_ms=?2 WHERE request_id=?1", &[&v1_id, &(NOW - 1)]);
                        (
                            vec![
                                (v1_id.as_str(), v1_bytes.as_slice()),
                                (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                            ],
                            NOW,
                            NOW + 1,
                            NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                        )
                    }
                    8 => {
                        sql_exec(&b, "UPDATE secret_pending_requests SET request_expires_at_ms=?2 WHERE request_id=?1", &[&v1_id, &(NOW - 1)]);
                        (
                            vec![
                                (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                                (v1_id.as_str(), v1_bytes.as_slice()),
                            ],
                            NOW,
                            NOW + 1,
                            NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                        )
                    }
                    9 => {
                        // Expired stored row: still a v3 row before expiry checks.
                        sql_exec(&b, "UPDATE secret_pending_requests SET request_expires_at_ms=?2 WHERE request_id=?1", &[&v3_a_id, &(NOW - 1)]);
                        (
                            vec![
                                (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                                (v1_id.as_str(), v1_bytes.as_slice()),
                            ],
                            NOW,
                            NOW + 1,
                            NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                        )
                    }
                    10 => {
                        // Consumed stored row: still a v3 row before consumption checks.
                        sql_exec(
                            &b,
                            "UPDATE secret_pending_requests SET consumed=1 WHERE request_id=?1",
                            &[&v3_a_id],
                        );
                        (
                            vec![
                                (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                                (v1_id.as_str(), v1_bytes.as_slice()),
                            ],
                            NOW,
                            NOW + 1,
                            NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                        )
                    }
                    11 => {
                        // Cleaned-up v1 row beside v3.
                        sql_exec(
                            &b,
                            "DELETE FROM secret_pending_requests WHERE request_id=?1",
                            &[&v1_id],
                        );
                        (
                            vec![
                                (v1_id.as_str(), v1_bytes.as_slice()),
                                (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                            ],
                            NOW,
                            NOW + 1,
                            NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                        )
                    }
                    _ => (
                        vec![
                            (v1_id.as_str(), v1_bytes.as_slice()),
                            (v2_id.as_str(), v2_bytes.as_slice()),
                            (v3_a_id.as_str(), v3_a_bytes.as_slice()),
                        ],
                        NOW,
                        NOW + 1,
                        NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
                    ),
                };

            let mixed = route.envelope(&b, &entries, "delete", "none", issued, env_end);
            let ids: Vec<&str> = entries.iter().map(|(id, _)| *id).collect();
            let expected = refused_body(&ids);
            let secret_before = secret_state(&b);
            let in_window = commit_now.abs_diff(issued) <= SECRET_ISSUE_SKEW_LIMIT_MS as u64;

            assert_eq!(
                route.commit(&b, &mixed, commit_now).unwrap(),
                expected,
                "{route:?} case {case} first mixed refusal"
            );
            assert_eq!(
                secret_state(&b),
                secret_before,
                "{route:?} case {case} mutated secret state"
            );
            assert_eq!(
                address_items(&b, &addr("sudo", A)),
                items_a,
                "sudo@A untouched"
            );
            assert_eq!(
                address_items(&b, &addr("sudo", C)),
                items_c,
                "sudo@C untouched"
            );

            if route.is_paired() {
                assert_eq!(observation_time(&b, route.fingerprint()), Some(commit_now));
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                    i64::from(in_window),
                );
            } else {
                match desktop_preview(&b, &mixed, commit_now).unwrap() {
                    DesktopApprovalCheck::Reply(reply) => assert_eq!(reply, expected),
                    DesktopApprovalCheck::Confirm(_) => panic!("mixed envelope prompted"),
                }
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                    0
                );
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_phone_observations"),
                    0
                );
            }

            // Exact resend inside the issue window gives the same reply and no mutation.
            assert_eq!(route.commit(&b, &mixed, commit_now + 1).unwrap(), expected);
            assert_eq!(secret_state(&b), secret_before);

            if case == 0 && route.is_paired() {
                // Remove the v3 row so only the kept reply can still refuse v1 alongside
                // it: proves the mixed refusal is kept for an exact resend in window.
                sql_exec(
                    &b,
                    "DELETE FROM secret_pending_requests WHERE request_id=?1",
                    &[&v3_a_id],
                );
                let after_row_removal = secret_state(&b);
                assert_eq!(route.commit(&b, &mixed, commit_now + 2).unwrap(), expected);
                assert_eq!(secret_state(&b), after_row_removal);
                assert_eq!(
                    b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                    1
                );
            }
        }

        // Past the issue window, a mixed envelope still refuses every item and stores
        // no new kept reply on any route.
        {
            let b = Vault::new(&format!("v3-mixed-late-window-{route:?}"), B, 205);
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(710, A, &addr("sudo", A), 1)], &[]);
            b.put_scope("unsynced1", "v1 password", true);
            let items = b.listed_in(&fed(FA), "sudo", None);
            let v3_reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
            let (v3_bytes, _) = decode_statement(&v3_reply);
            let v1_reply = b
                .store
                .secret_desktop_delete_request("unsynced1", || NOW)
                .unwrap();
            let v1_bytes = URL_SAFE_NO_PAD
                .decode(v1_reply["statement_b64url"].as_str().unwrap())
                .unwrap();
            let v3_id = v3_reply["request_id"].as_str().unwrap();
            let v1_id = v1_reply["request_id"].as_str().unwrap();
            let mixed = route.envelope(
                &b,
                &[(v3_id, v3_bytes.as_slice()), (v1_id, v1_bytes.as_slice())],
                "delete",
                "none",
                NOW,
                NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
            );
            let late = NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1_000;
            let secret_before = secret_state(&b);
            assert_eq!(
                route.commit(&b, &mixed, late).unwrap(),
                refused_body(&[v3_id, v1_id])
            );
            assert_eq!(secret_state(&b), secret_before);
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                0
            );
            if route.is_paired() {
                assert_eq!(observation_time(&b, route.fingerprint()), Some(late));
            }
        }
    }
}

fn check_per_item_refusal(
    route: Step2Route,
    label: &str,
    seed: u8,
    build: impl FnOnce(&Vault, Step2Route) -> (Vec<u8>, i64, String),
) {
    let b = Vault::new(label, B, seed);
    route.register(&b);
    b.peer_row(FA, A, "pair-a", false);
    b.receive(A, 1, &[item(800, A, &addr("sudo", A), 1)], &[]);
    b.put("sudo", "local sudo namesake");
    grant_local_password(&b, "sudo");
    let (envelope, now, request_id) = build(&b, route);
    let expected = refused_body(&[request_id.as_str()]);
    let secret_before = secret_state(&b);

    assert_eq!(
        route.commit(&b, &envelope, now).unwrap(),
        expected,
        "per-item refusal {label} ({route:?})"
    );
    assert_eq!(
        secret_state(&b),
        secret_before,
        "secret state changed in {label} ({route:?})"
    );
    if route.is_paired() {
        assert_eq!(
            observation_time(&b, route.fingerprint()),
            Some(now),
            "{label}"
        );
        let value: Value = serde_json::from_slice(&envelope).unwrap();
        let issued = value["issued_at_ms"].as_i64().unwrap();
        let in_window = now.abs_diff(issued) <= SECRET_ISSUE_SKEW_LIMIT_MS as u64;
        assert_eq!(
            b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
            i64::from(in_window),
            "kept refusal reply rule in {label} ({route:?})"
        );
    } else {
        assert_eq!(
            b.count_sql("SELECT COUNT(*) FROM secret_phone_observations"),
            0
        );
        assert_eq!(
            b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
            0
        );
        match desktop_preview(&b, &envelope, now).unwrap() {
            DesktopApprovalCheck::Reply(reply) => {
                assert_eq!(reply, expected, "desktop preview {label}")
            }
            DesktopApprovalCheck::Confirm(_) => panic!("refused v3 item prompted in {label}"),
        }
        assert_eq!(secret_state(&b), secret_before);
    }
}

fn prepare_one_v3(vault: &Vault) -> Value {
    let items = vault.listed_in(&fed(FA), "sudo", None);
    vault.prepare("sudo", &fed(FA), &items, None, NOW).unwrap()
}

#[test]
fn delete_elsewhere_commit_per_item_request_envelope_and_duration_refusals() {
    for (r_idx, route) in ROUTES.into_iter().enumerate() {
        let base_seed = 30 + (r_idx as u8) * 40;
        let mut seed = base_seed;

        // Unknown request id (never stored, valid ULID shape and digest shape).
        seed += 1;
        check_per_item_refusal(route, "v3-unknown-request", seed, |b, route| {
            let unknown = format!("{:026}", 987_654_321u64);
            let envelope = route.envelope(
                b,
                &[(unknown.as_str(), b"unrelated statement bytes")],
                "delete",
                "none",
                NOW,
                NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
            );
            (envelope, NOW + 1, unknown)
        });

        // Stored v3 row removed by cleanup: item is now an unknown request.
        seed += 1;
        check_per_item_refusal(route, "v3-cleaned-row-unknown", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            sql_exec(
                b,
                "DELETE FROM secret_pending_requests WHERE request_id=?1",
                &[&req_id],
            );
            let env = default_envelope(route, b, &reply);
            (env, NOW + 1, req_id)
        });

        // Expired at the exact expiry millisecond (still inside issue window).
        seed += 1;
        check_per_item_refusal(route, "v3-expired-at-expiry", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let expiry = reply["expires_at_ms"].as_i64().unwrap();
            let env =
                envelope_for_reply(route, b, &reply, expiry - 60_000, "none", "delete", expiry);
            (env, expiry, req_id)
        });

        // Issued at or after request expiry while still before it on the clock.
        seed += 1;
        check_per_item_refusal(route, "v3-issued-after-expiry", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let expiry = reply["expires_at_ms"].as_i64().unwrap();
            let env = envelope_for_reply(route, b, &reply, expiry, "none", "delete", expiry);
            (env, expiry - 1, req_id)
        });

        // Already consumed without a kept reply.
        seed += 1;
        check_per_item_refusal(route, "v3-already-consumed", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            sql_exec(
                b,
                "UPDATE secret_pending_requests SET consumed=1 WHERE request_id=?1",
                &[&req_id],
            );
            (default_envelope(route, b, &reply), NOW + 1, req_id)
        });

        // Durations other than none, including ends that match that duration's own end.
        for (duration, end_offset, label) in [
            ("hour", 3_600_000i64, "hour-own-end"),
            ("hour", 600_000i64, "hour-req-end"),
            ("once", 600_000i64, "once-matching-end"),
            ("session", 86_400_000i64, "session-own-end"),
        ] {
            seed += 1;
            check_per_item_refusal(route, label, seed, move |b, route| {
                let reply = prepare_one_v3(b);
                let req_id = reply["request_id"].as_str().unwrap().to_owned();
                let expiry = reply["expires_at_ms"].as_i64().unwrap();
                let end = if duration == "hour" && end_offset == 600_000 {
                    expiry
                } else {
                    NOW + end_offset
                };
                let env = envelope_for_reply(route, b, &reply, NOW, duration, "delete", end);
                (env, NOW + 1, req_id)
            });
        }
        seed += 1;
        check_per_item_refusal(route, "v3-permanent-zero-end", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let env = envelope_for_reply(route, b, &reply, NOW, "permanent", "delete", 0);
            (env, NOW + 1, req_id)
        });

        // Envelope end mismatch with duration none.
        seed += 1;
        check_per_item_refusal(route, "v3-none-end-mismatch", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let expiry = reply["expires_at_ms"].as_i64().unwrap();
            let env = envelope_for_reply(route, b, &reply, NOW, "none", "delete", expiry - 1);
            (env, NOW + 1, req_id)
        });

        // Wrong decision, wrong digest, unknown statement tag.
        seed += 1;
        check_per_item_refusal(route, "v3-decision-allow", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let expiry = reply["expires_at_ms"].as_i64().unwrap();
            let env = envelope_for_reply(route, b, &reply, NOW, "none", "allow", expiry);
            (env, NOW + 1, req_id)
        });
        seed += 1;
        check_per_item_refusal(route, "v3-wrong-digest", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let expiry = reply["expires_at_ms"].as_i64().unwrap();
            let mut value: Value = serde_json::from_slice(&envelope_for_reply(
                route, b, &reply, NOW, "none", "delete", expiry,
            ))
            .unwrap();
            value["items"][0]["statement_sha256"] = json!("0".repeat(64));
            value.sort_all_objects();
            (serde_json::to_vec(&value).unwrap(), NOW + 1, req_id)
        });
        seed += 1;
        check_per_item_refusal(route, "v3-unknown-statement-tag", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let bytes = rewrite_pending_statement(b, &req_id, |v| {
                v["v"] = json!("ck-secret-delete-statement/v4");
            });
            let expiry = reply["expires_at_ms"].as_i64().unwrap();
            let env = route.envelope(
                b,
                &[(req_id.as_str(), bytes.as_slice())],
                "delete",
                "none",
                NOW,
                expiry,
            );
            (env, NOW + 1, req_id)
        });

        // Issue time bounds: issued before requested - skew (in window otherwise), and
        // now outside skew of issued (outside window).
        seed += 1;
        check_per_item_refusal(route, "v3-issued-too-early", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let expiry = reply["expires_at_ms"].as_i64().unwrap();
            let early = NOW - SECRET_ISSUE_SKEW_LIMIT_MS - 1;
            let env = envelope_for_reply(route, b, &reply, early, "none", "delete", expiry);
            (env, early, req_id)
        });
        seed += 1;
        check_per_item_refusal(route, "v3-now-outside-window", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let expiry = reply["expires_at_ms"].as_i64().unwrap();
            let now = NOW + SECRET_ISSUE_SKEW_LIMIT_MS + 1;
            let env = envelope_for_reply(route, b, &reply, NOW, "none", "delete", expiry);
            (env, now, req_id)
        });

        // Recompute the digest so the vault checks the changed statement against
        // the saved request instead of rejecting a stale digest first.
        let statement_mutations: Vec<StatementMutation> = vec![
            (
                "all-computers-false",
                Box::new(|v| v["all_computers"] = json!(false)),
            ),
            (
                "all-computers-missing",
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("all_computers");
                }),
            ),
            (
                "secret-incarnation-added",
                Box::new(|v| v["secret"]["incarnation"] = json!("1".repeat(32))),
            ),
            (
                "top-incarnation-added",
                Box::new(|v| v["incarnation"] = json!("1".repeat(32))),
            ),
            (
                "asking-member-added",
                Box::new(|v| v["asking_member_id"] = json!(format!("fed-computer:{C}"))),
            ),
            (
                "wrong-kind-api-key",
                Box::new(|v| v["secret"]["kind"] = json!("agent_api_key")),
            ),
            (
                "statement-name-other",
                Box::new(|v| v["secret"]["name"] = json!("othername")),
            ),
            (
                "statement-request-id-other",
                Box::new(|v| v["request_id"] = json!(format!("{:026}", 777_777u64))),
            ),
            (
                "statement-expiry-mismatch",
                Box::new(move |v| v["request_expires_at_ms"] = json!(NOW + 599_000)),
            ),
        ];
        for (label, mutate) in statement_mutations {
            seed += 1;
            check_per_item_refusal(route, label, seed, move |b, route| {
                let reply = prepare_one_v3(b);
                let req_id = reply["request_id"].as_str().unwrap().to_owned();
                let expiry = reply["expires_at_ms"].as_i64().unwrap();
                let bytes = rewrite_pending_statement(b, &req_id, |v| mutate(v));
                let env = route.envelope(
                    b,
                    &[(req_id.as_str(), bytes.as_slice())],
                    "delete",
                    "none",
                    NOW,
                    expiry,
                );
                (env, NOW + 1, req_id)
            });
        }

        // Pending row column mismatches against an otherwise clean statement/envelope.
        for (label, column, value) in [
            ("row-secret-name-other", "secret_name", "othername"),
            ("row-incarnation-not-address", "incarnation", "sudo"),
            ("row-request-kind-approve", "request_kind", "approve"),
            (
                "row-asking-member-set",
                "asking_member_id",
                "fed-computer:99999999999999999999999999999999",
            ),
            ("row-flow-id-set", "flow_id", "flow-1"),
            ("row-local-use-set", "local_use", "{}"),
        ] {
            seed += 1;
            check_per_item_refusal(route, label, seed, move |b, route| {
                let reply = prepare_one_v3(b);
                let req_id = reply["request_id"].as_str().unwrap().to_owned();
                let sql =
                    format!("UPDATE secret_pending_requests SET {column}=?2 WHERE request_id=?1");
                sql_exec(b, &sql, &[&req_id, &value]);
                (default_envelope(route, b, &reply), NOW + 1, req_id)
            });
        }

        seed += 1;
        check_per_item_refusal(route, "row-member-id-changed", seed, |b, route| {
            let reply = prepare_one_v3(b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let other_member = fed(C);
            sql_exec(
                b,
                "UPDATE secret_pending_requests SET member_id=?2 WHERE request_id=?1",
                &[&req_id, &other_member],
            );
            (default_envelope(route, b, &reply), NOW + 1, req_id)
        });

        // Envelope signed over a statement whose secret.computer was changed, without
        // the stored row matching it: digest check refuses it.
        seed += 1;
        check_per_item_refusal(
            route,
            "envelope-changed-computer-digest",
            seed,
            |b, route| {
                let reply = prepare_one_v3(b);
                let req_id = reply["request_id"].as_str().unwrap().to_owned();
                let expiry = reply["expires_at_ms"].as_i64().unwrap();
                let raw = URL_SAFE_NO_PAD
                    .decode(reply["statement_b64url"].as_str().unwrap())
                    .unwrap();
                let mut value: Value = serde_json::from_slice(&raw).unwrap();
                value["secret"]["computer"] = json!(fed(FC));
                value.sort_all_objects();
                let changed = serde_json::to_vec(&value).unwrap();
                let env = route.envelope(
                    b,
                    &[(req_id.as_str(), changed.as_slice())],
                    "delete",
                    "none",
                    NOW,
                    expiry,
                );
                (env, NOW + 1, req_id)
            },
        );
    }

    // Boundary positive control on phone route: now = expiry - 1 grants; and
    // now = issued + SKEW (last millisecond of window) grants.
    {
        let b = Vault::new("v3-commit-expiry-boundary-grant", B, 250);
        Step2Route::Phone.register(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(810, A, &addr("sudo", A), 1)], &[]);
        let reply = prepare_one_v3(&b);
        let req_id = reply["request_id"].as_str().unwrap().to_owned();
        let expiry = reply["expires_at_ms"].as_i64().unwrap();
        let env = envelope_for_reply(
            Step2Route::Phone,
            &b,
            &reply,
            expiry - 60_000,
            "none",
            "delete",
            expiry,
        );
        assert_eq!(
            Step2Route::Phone.commit(&b, &env, expiry - 1).unwrap(),
            granted_body(&req_id)
        );
    }
    {
        let b = Vault::new("v3-commit-window-boundary-grant", B, 251);
        Step2Route::Phone.register(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(811, A, &addr("sudo", A), 1)], &[]);
        let reply = prepare_one_v3(&b);
        let req_id = reply["request_id"].as_str().unwrap().to_owned();
        let env = default_envelope(Step2Route::Phone, &b, &reply);
        let last_ms = NOW + SECRET_ISSUE_SKEW_LIMIT_MS;
        assert_eq!(
            Step2Route::Phone.commit(&b, &env, last_ms).unwrap(),
            granted_body(&req_id)
        );
        assert_eq!(
            b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
            1
        );
    }
}

#[test]
fn delete_elsewhere_commit_domain_refusals_and_precedence_on_all_routes() {
    for (r_idx, route) in ROUTES.into_iter().enumerate() {
        // 1. Vault starts under the pinned machine id between prepare and commit:
        // local row, its items and its grants all stay.
        {
            let b = Vault::new(&format!("v3-dom-settle-{r_idx}"), B, 40 + r_idx as u8);
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(950, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            b.store.settle_local_programs(Some(A)).unwrap();
            grant_local_password(&b, "sudo");
            let items_after_settle = address_items(&b, &addr("sudo", A));
            assert!(!items_after_settle.is_empty());
            assert!(b
                .store
                .fenced_write(|tx| local_programs::row_name(tx, &addr("sudo", A))
                    .map(|n| n.map(str::to_owned)))
                .unwrap()
                .is_some());
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
            assert_eq!(address_items(&b, &addr("sudo", A)), items_after_settle);
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
                1
            );
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM secret_grants WHERE secret_name='sudo'"),
                1
            );
        }

        // 2. Password gone (deleted via CLI between prepare and commit).
        {
            let b = Vault::new(&format!("v3-dom-gone-{r_idx}"), B, 50 + r_idx as u8);
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(951, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            let listed = b.listed_in(&fed(FA), "sudo", None);
            b.store
                .delete_other_computers_secret("sudo", &fed(FA), Some(&listed), "cli")
                .unwrap();
            assert!(address_items(&b, &addr("sudo", A)).is_empty());
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
        }

        // 3. Items changed (version bumped by writer) and replaced item set.
        {
            let b = Vault::new(
                &format!("v3-dom-items-changed-{r_idx}"),
                B,
                60 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(952, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            b.receive(A, 2, &[item(952, A, &addr("sudo", A), 2)], &[]);
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
        }

        // 4. Additional item from another writer makes reviewed set incomplete.
        {
            let b = Vault::new(&format!("v3-dom-item-added-{r_idx}"), B, 70 + r_idx as u8);
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(953, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            b.receive(C, 1, &[item(954, C, &addr("sudo", A), 1)], &[]);
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
        }

        // 5a. Local collision between steps: another machine's non-lowest live
        // fingerprint equals target hex, even with no password of that name there.
        {
            let b = Vault::new(&format!("v3-dom-collision-fp-{r_idx}"), B, 80 + r_idx as u8);
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(955, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            b.peer_row(F0, C, "pair-c-low", false);
            b.peer_row(FA, C, "pair-c-high", false);
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
        }

        // 5b. Unpaired machine whose machine id equals target hex gets a password
        // saved here between prepare and commit.
        {
            let b = Vault::new(
                &format!("v3-dom-collision-unpaired-machine-{r_idx}"),
                B,
                90 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FP_ID, A, "pair-a", false);
            b.receive(A, 1, &[item(956, A, &addr("sudo", A), 1)], &[]);
            let items = b.listed_in(&fed(FP_ID), "sudo", None);
            let reply = b.prepare("sudo", &fed(FP_ID), &items, None, NOW).unwrap();
            b.receive(FP_ID, 1, &[item(957, FP_ID, &addr("sudo", FP_ID), 1)], &[]);
            assert_eq!(
                b.count_sql(&format!(
                    "SELECT COUNT(*) FROM sync_peers WHERE box='{FP_ID}' AND removed=0"
                )),
                0
            );
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
            assert_eq!(address_items(&b, &addr("sudo", FP_ID)).len(), 1);
        }

        // 6a. Only unreadable data left at pinned address (paired target).
        {
            let b = Vault::new(
                &format!("v3-dom-unreadable-only-{r_idx}"),
                B,
                100 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(958, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            b.receive(A, 2, &[newer_item(958, A, &addr("sudo", A), 2)], &[]);
            assert!(address_items(&b, &addr("sudo", A)).is_empty());
            assert!(address_needs_update(&b, &addr("sudo", A)));
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::SyncUpdateNeeded,
            );
            assert_eq!(
                consumed_of(&b, reply["request_id"].as_str().unwrap()),
                Some(0)
            );
        }

        // 6b. Unreadable data with a readable version beside it, AND a local collision
        // present too: sync_update_needed still wins over not_found on step 2.
        {
            let b = Vault::new(
                &format!("v3-dom-unreadable-beside-{r_idx}"),
                B,
                110 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(959, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            b.receive(
                A,
                2,
                &[
                    item(960, A, &addr("sudo", A), 3),
                    newer_item(961, A, &addr("sudo", A), 1),
                ],
                &[],
            );
            assert_eq!(
                address_items(&b, &addr("sudo", A)).len(),
                1,
                "a readable version sits beside unreadable data"
            );
            assert!(address_needs_update(&b, &addr("sudo", A)));
            // Also add a conflicting live pairing for another machine with target hex.
            b.peer_row(FA, C, "pair-c-collide", false);
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::SyncUpdateNeeded,
            );
        }

        // 6c. Unpaired target with only unreadable data, and with readable beside it.
        for (variant, with_readable) in [("only", false), ("beside", true)] {
            let b = Vault::new(
                &format!("v3-dom-unpaired-unreadable-{variant}-{r_idx}"),
                B,
                120 + r_idx as u8 + u8::from(with_readable) * 20,
            );
            route.register(&b);
            let machine_d = "dddddddddddddddddddddddddddddddd";
            let a_d = addr("sudo", machine_d);
            b.receive(machine_d, 1, &[item(962, machine_d, &a_d, 1)], &[]);
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM sync_peers WHERE removed=0"),
                0
            );
            let listed = b.listed_in(&fed(machine_d), "sudo", None);
            let reply = b
                .prepare("sudo", &fed(machine_d), &listed, None, NOW)
                .unwrap();
            if with_readable {
                b.receive(
                    machine_d,
                    2,
                    &[
                        item(963, machine_d, &a_d, 3),
                        newer_item(964, machine_d, &a_d, 1),
                    ],
                    &[],
                );
            } else {
                b.receive(machine_d, 2, &[newer_item(964, machine_d, &a_d, 2)], &[]);
            }
            assert!(address_needs_update(&b, &a_d));
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM sync_peers WHERE removed=0"),
                0,
                "target unpaired"
            );
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::SyncUpdateNeeded,
            );
        }

        // 7. Changed secret.computer in stored statement to another machine's real id:
        // local collision check finds that machine and refuses not_found.
        {
            let b = Vault::new(
                &format!("v3-dom-changed-computer-collision-{r_idx}"),
                B,
                180 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.peer_row(FC, C, "pair-c", false);
            b.receive(A, 1, &[item(965, A, &addr("sudo", A), 1)], &[]);
            b.receive(C, 1, &[item(966, C, &addr("sudo", C), 1)], &[]);
            let reply = prepare_one_v3(&b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let bytes = rewrite_pending_statement(&b, &req_id, |v| {
                v["secret"]["computer"] = json!(fed(FC))
            });
            let envelope = route.envelope(
                &b,
                &[(req_id.as_str(), bytes.as_slice())],
                "delete",
                "none",
                NOW,
                NOW + SECRET_PENDING_LIFETIME_LIMIT_MS,
            );
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 1,
                SecretError::NotFound,
            );
            assert_eq!(address_items(&b, &addr("sudo", A)).len(), 1);
            assert_eq!(address_items(&b, &addr("sudo", C)).len(), 1);
        }

        // 8. Tampered target address binding in pending row: refuses, deletes nothing
        // at the tampered address or the original one.
        {
            let b = Vault::new(
                &format!("v3-dom-tampered-address-binding-{r_idx}"),
                B,
                190 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(967, A, &addr("sudo", A), 1)], &[]);
            b.receive(C, 1, &[item(968, C, &addr("sudo", C), 1)], &[]);
            let reply = prepare_one_v3(&b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let wrong_address = addr("sudo", C);
            sql_exec(
                &b,
                "UPDATE secret_pending_requests SET incarnation=?2 WHERE request_id=?1",
                &[&req_id, &wrong_address],
            );
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 1,
                SecretError::NotFound,
            );
        }

        // 9. Damaged item (`Live::unavailable`): alone gives not_found (not update need);
        // beside a reviewed version deletion succeeds and retires it.
        {
            let b = Vault::new(
                &format!("v3-dom-damaged-alone-{r_idx}"),
                B,
                200 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(969, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            // Remove A's readable item and leave only a damaged owned item at sudo@A.
            b.receive(A, 2, &[], &[]);
            let value_bytes =
                serde_json::to_vec(&item(970, B, &addr("sudo", A), 1)["value"]).unwrap();
            b.store
                .fenced_write(|tx| {
                    let id = insert_owned_item_tx(
                        tx,
                        &b.store.key,
                        SyncName::Secret(&addr("sudo", A)),
                        NOW,
                        None,
                        &value_bytes,
                    )?;
                    tx.execute(
                        "UPDATE sync_owned_items SET corrupt=1 WHERE item_id=?1",
                        [&id],
                    )?;
                    Ok(())
                })
                .unwrap();
            assert!(address_items(&b, &addr("sudo", A)).is_empty());
            assert!(
                !address_needs_update(&b, &addr("sudo", A)),
                "damaged item is not an update need"
            );
            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
        }
        {
            let b = Vault::new(
                &format!("v3-dom-damaged-beside-{r_idx}"),
                B,
                210 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(971, A, &addr("sudo", A), 1)], &[]);
            let value_bytes =
                serde_json::to_vec(&item(972, B, &addr("sudo", A), 1)["value"]).unwrap();
            b.store
                .fenced_write(|tx| {
                    let id = insert_owned_item_tx(
                        tx,
                        &b.store.key,
                        SyncName::Secret(&addr("sudo", A)),
                        NOW,
                        None,
                        &value_bytes,
                    )?;
                    tx.execute(
                        "UPDATE sync_owned_items SET corrupt=1 WHERE item_id=?1",
                        [&id],
                    )?;
                    Ok(())
                })
                .unwrap();
            let items = b.listed_in(&fed(FA), "sudo", None);
            assert_eq!(items.len(), 1, "damaged item is absent from sync.items");
            let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let envelope = default_envelope(route, &b, &reply);
            assert_eq!(
                route.commit(&b, &envelope, NOW + 1).unwrap(),
                granted_body(&req_id)
            );
            assert!(address_items(&b, &addr("sudo", A)).is_empty());
            let owned_left = format!(
                "SELECT COUNT(*) FROM sync_owned_items WHERE domain='secret' AND name='{}'",
                addr("sudo", A)
            );
            assert_eq!(
                b.count_sql(&owned_left),
                0,
                "owned items at address retired"
            );
        }
    }
}

fn count_where(vault: &Vault, sql: &str, param: &str) -> i64 {
    vault
        .store
        .fenced_write(|tx| tx.query_row(sql, [param], |r| r.get(0)))
        .unwrap()
}

fn removal_target_for(
    vault: &Vault,
    fingerprint: &str,
    stream_key: &str,
) -> crate::store::sync::SyncRemovalTarget {
    vault
        .store
        .sync_removal_targets()
        .unwrap()
        .into_iter()
        .find(|t| t.fingerprint == fingerprint && t.stream_key == stream_key)
        .expect("removal target present in sync_peers")
}

#[test]
fn delete_elsewhere_commit_unpairing_via_confirm_sync_removal() {
    for (r_idx, route) in ROUTES.into_iter().enumerate() {
        // A. Removal leaves all reviewed ids and versions unchanged (reviewed item is
        // written by C at A's address, not by removed writer A). Also holds when A is
        // then paired again under another fingerprint.
        for re_pair in [false, true] {
            let b = Vault::new(
                &format!("v3-unpair-unchanged-{re_pair}-{r_idx}"),
                B,
                20 + r_idx as u8 + u8::from(re_pair) * 30,
            );
            route.register(&b);
            b.receive(A, 1, &[], &[]);
            b.peer_row(A, A, STREAM, false);
            b.receive(
                C,
                1,
                &[
                    item(1000, C, &addr("sudo", A), 1),
                    item(1001, C, &addr("sudo", C), 1),
                ],
                &[],
            );
            let listed_id = fed(A);
            let items = b.listed_in(&listed_id, "sudo", None);
            assert_eq!(items.len(), 1);
            let items_c_before = b.listed_in(&fed(C), "sudo", None);
            assert_eq!(items_c_before.len(), 1);
            let reply = b.prepare("sudo", &listed_id, &items, None, NOW).unwrap();

            let target = removal_target_for(&b, A, STREAM);
            assert!(b
                .store
                .confirm_sync_removal(&b.machine, &target, || true)
                .unwrap());
            assert_eq!(
                count_where(
                    &b,
                    "SELECT COUNT(*) FROM sync_peers WHERE fingerprint=?1 AND removed=0",
                    A
                ),
                0
            );
            assert_eq!(
                address_items(&b, &addr("sudo", A)),
                items,
                "reviewed ids and versions unchanged by removal"
            );

            if re_pair {
                b.peer_row(FC, A, "pair-a-new", false);
            }
            let envelope = default_envelope(route, &b, &reply);
            // A poison roster in step 2 page inputs must be ignored entirely.
            let poison: BTreeMap<String, String> = [(A.to_owned(), FE.to_owned())].into();
            let granted_reply = route
                .commit_with(&b, &envelope, NOW + 2, true, Some(&poison))
                .unwrap();
            let req_id = reply["request_id"].as_str().unwrap();
            assert_eq!(
                granted_reply,
                granted_body(req_id),
                "{route:?} granted after unpair (re_pair={re_pair})"
            );
            assert!(
                address_items(&b, &addr("sudo", A)).is_empty(),
                "pinned address sudo@A deleted"
            );
            assert_eq!(
                address_items(&b, &addr("sudo", C)).len(),
                1,
                "sudo@C untouched"
            );
            assert_eq!(consumed_of(&b, req_id), Some(1));
        }

        // A2. Statement computer came from a roster fingerprint FB; unpairing A and
        // re-pairing under FC never recomputes the pinned machine.
        {
            let b = Vault::new(
                &format!("v3-unpair-roster-pinned-{r_idx}"),
                B,
                80 + r_idx as u8,
            );
            route.register(&b);
            b.receive(A, 1, &[], &[]);
            b.peer_row(A, A, STREAM, false);
            b.receive(C, 1, &[item(1002, C, &addr("sudo", A), 1)], &[]);
            let roster: BTreeMap<String, String> = [(A.to_owned(), FB.to_owned())].into();
            let items = b.listed_in(&fed(FB), "sudo", Some(&roster));
            assert_eq!(items.len(), 1);
            let reply = b
                .prepare("sudo", &fed(FB), &items, Some(&roster), NOW)
                .unwrap();

            let target = removal_target_for(&b, A, STREAM);
            assert!(b
                .store
                .confirm_sync_removal(&b.machine, &target, || true)
                .unwrap());
            b.peer_row(FC, A, "pair-a-other", false);
            let envelope = default_envelope(route, &b, &reply);
            let req_id = reply["request_id"].as_str().unwrap();
            assert_eq!(
                route.commit(&b, &envelope, NOW + 2).unwrap(),
                granted_body(req_id)
            );
            assert!(address_items(&b, &addr("sudo", A)).is_empty());
        }

        // B. Removing writer A creates a new item id because this vault owns no equal
        // value: whole-reply not_found and nothing deleted.
        {
            let b = Vault::new(&format!("v3-unpair-new-id-{r_idx}"), B, 100 + r_idx as u8);
            route.register(&b);
            b.receive(A, 1, &[item(1010, A, &addr("sudo", A), 1)], &[]);
            b.peer_row(A, A, STREAM, false);
            let listed_id = fed(A);
            let items = b.listed_in(&listed_id, "sudo", None);
            assert_eq!(items.len(), 1);
            let reply = b.prepare("sudo", &listed_id, &items, None, NOW).unwrap();

            let target = removal_target_for(&b, A, STREAM);
            assert!(b
                .store
                .confirm_sync_removal(&b.machine, &target, || true)
                .unwrap());
            let after_items = address_items(&b, &addr("sudo", A));
            assert_eq!(
                after_items.len(),
                1,
                "password still lives at sudo@A under takeover"
            );
            assert_ne!(
                after_items[0].item_id, items[0].item_id,
                "takeover minted a new item id"
            );

            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
            assert_eq!(address_items(&b, &addr("sudo", A)), after_items);
        }

        // C. Removing writer A when this vault already owns an equal value only drops
        // the old id: whole-reply not_found and nothing deleted.
        for own_before_prepare in [true, false] {
            let b = Vault::new(
                &format!("v3-unpair-equal-value-{own_before_prepare}-{r_idx}"),
                B,
                120 + r_idx as u8 + u8::from(own_before_prepare) * 20,
            );
            route.register(&b);
            let a_item = item(1020, A, &addr("sudo", A), 1);
            b.receive(A, 1, std::slice::from_ref(&a_item), &[]);
            b.peer_row(A, A, STREAM, false);

            let value_bytes = serde_json::to_vec(&a_item["value"]).unwrap();
            let insert_own = |b: &Vault, bytes: &[u8]| -> String {
                b.store
                    .fenced_write(|tx| {
                        insert_owned_item_tx(
                            tx,
                            &b.store.key,
                            SyncName::Secret(&addr("sudo", A)),
                            NOW,
                            None,
                            bytes,
                        )
                    })
                    .unwrap()
            };
            let own_id = if own_before_prepare {
                insert_own(&b, &value_bytes)
            } else {
                String::new()
            };
            let items = b.listed_in(&fed(A), "sudo", None);
            assert_eq!(items.len(), if own_before_prepare { 2 } else { 1 });
            let reply = b.prepare("sudo", &fed(A), &items, None, NOW).unwrap();
            let own_id = if own_before_prepare {
                own_id
            } else {
                insert_own(&b, &value_bytes)
            };

            let target = removal_target_for(&b, A, STREAM);
            assert!(b
                .store
                .confirm_sync_removal(&b.machine, &target, || true)
                .unwrap());
            let after_items = address_items(&b, &addr("sudo", A));
            assert_eq!(after_items.len(), 1, "only the old id dropped");
            assert_eq!(
                after_items[0].item_id, own_id,
                "this vault's equal item kept"
            );

            let envelope = default_envelope(route, &b, &reply);
            assert_whole_refusal_without_bookkeeping(
                route,
                &b,
                &envelope,
                NOW + 2,
                SecretError::NotFound,
            );
            assert_eq!(
                address_items(&b, &addr("sudo", A)),
                after_items,
                "own item still not deleted"
            );
        }
    }
}

#[test]
fn delete_elsewhere_commit_works_with_sync_off_offline_unpaired_and_ignores_roster() {
    for (r_idx, route) in ROUTES.into_iter().enumerate() {
        // Sync off here: deletion is still granted, copies here go, notes are queued
        // locally, and sync stays off (no forced enabling or contact).
        for fleet in [false, true] {
            let b = Vault::new(
                &format!("v3-sync-off-{fleet}-{r_idx}"),
                B,
                40 + r_idx as u8 + u8::from(fleet) * 10,
            );
            if fleet {
                b.set_fleet_mode();
            }
            route.register(&b);
            b.put("sudo", "local namesake");
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(1030, A, &addr("sudo", A), 1)], &[]);
            // Also an item written by C at A's address.
            b.receive(C, 1, &[item(1031, C, &addr("sudo", A), 2)], &[]);
            let listed_id = fed(FA);
            let items = b.listed_in(&listed_id, "sudo", None);
            assert_eq!(items.len(), 2);
            let reply = b.prepare("sudo", &listed_id, &items, None, NOW).unwrap();
            b.store.record_secrets_sync(false).unwrap();
            assert!(!b.store.secrets_sync().unwrap());

            let notes_before = table_rows(&b, "sync_replace_notes").len();
            let envelope = default_envelope(route, &b, &reply);
            let req_id = reply["request_id"].as_str().unwrap();
            assert_eq!(
                route.commit(&b, &envelope, NOW + 1).unwrap(),
                granted_body(req_id)
            );
            assert!(
                address_items(&b, &addr("sudo", A)).is_empty(),
                "copies here gone with sync off"
            );
            assert!(
                table_rows(&b, "sync_replace_notes").len() > notes_before,
                "notes queued for when sync is on"
            );
            assert!(
                !b.store.secrets_sync().unwrap(),
                "sync setting preserved as off"
            );
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
                1
            );
        }

        // Unpaired target selected by machine id, offline (never contacted): granted.
        {
            let b = Vault::new(&format!("v3-offline-unpaired-{r_idx}"), B, 90 + r_idx as u8);
            route.register(&b);
            let machine_d = "dddddddddddddddddddddddddddddddd";
            let address_d = addr("sudo", machine_d);
            b.receive(machine_d, 1, &[item(1032, machine_d, &address_d, 1)], &[]);
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM sync_peers WHERE removed=0"),
                0
            );
            let items = b.listed_in(&fed(machine_d), "sudo", None);
            let reply = b
                .prepare("sudo", &fed(machine_d), &items, None, NOW)
                .unwrap();
            let envelope = default_envelope(route, &b, &reply);
            let req_id = reply["request_id"].as_str().unwrap();
            assert_eq!(
                route.commit(&b, &envelope, NOW + 1).unwrap(),
                granted_body(req_id)
            );
            assert!(address_items(&b, &address_d).is_empty());
        }

        // Unpaired between steps via removed pairing flag (no confirm removal needed
        // when no item changes): still granted for the pinned machine, never recomputed.
        {
            let b = Vault::new(
                &format!("v3-offline-unpaired-between-{r_idx}"),
                B,
                120 + r_idx as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(1033, A, &addr("sudo", A), 1)], &[]);
            let items = b.listed_in(&fed(FA), "sudo", None);
            let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
            b.set_peer_removed(FA, true);
            let envelope = default_envelope(route, &b, &reply);
            let req_id = reply["request_id"].as_str().unwrap();
            assert_eq!(
                route.commit(&b, &envelope, NOW + 1).unwrap(),
                granted_body(req_id)
            );
            assert!(address_items(&b, &addr("sudo", A)).is_empty());
        }
    }
}

#[test]
fn delete_elsewhere_commit_late_audit_failure_rolls_back_and_retry_replay_work() {
    let b = Vault::new("v3-late-audit-rollback", B, 61);
    Step2Route::Phone.register(&b);
    enable_desktop_confirm(&b);
    b.peer_row(FA, A, "pair-a", false);
    b.receive(A, 1, &[item(1040, A, &addr("sudo", A), 1)], &[]);
    b.receive(C, 1, &[item(1041, C, &addr("sudo", A), 4)], &[]);
    // This vault's own healthy item at the same address too.
    let own_value = serde_json::to_vec(&item(1042, B, &addr("sudo", A), 1)["value"]).unwrap();
    b.store
        .fenced_write(|tx| {
            insert_owned_item_tx(
                tx,
                &b.store.key,
                SyncName::Secret(&addr("sudo", A)),
                NOW,
                None,
                &own_value,
            )
            .map(|_| ())
        })
        .unwrap();

    b.put("sudo", "local sudo namesake");
    grant_local_password(&b, "sudo");
    let local_req = b
        .store
        .secret_desktop_delete_request("sudo", || NOW)
        .unwrap();
    let local_req_id = local_req["request_id"].as_str().unwrap().to_owned();

    let items = b.listed_in(&fed(FA), "sudo", None);
    assert_eq!(
        items.len(),
        3,
        "peer-owned (A and C) and own item all reviewed"
    );
    let reply = b.prepare("sudo", &fed(FA), &items, None, NOW).unwrap();
    let req_id = reply["request_id"].as_str().unwrap().to_owned();
    let phone_env = default_envelope(Step2Route::Phone, &b, &reply);
    let phone_hash = phone::hex(&payload_hash(&phone_env));
    let desktop_env = default_envelope(Step2Route::TrustedDesktop, &b, &reply);

    let before = all_persistent_state(&b);
    let audit_tip = b.store.audit_tip().unwrap();
    let mut writes = b.store.subscribe_writes();
    writes.borrow_and_update();

    b.store
        .fenced_write(|tx| {
            tx.execute_batch(
                "CREATE TRIGGER stop_elsewhere_delete_audit BEFORE INSERT ON audit_log \
                 WHEN NEW.op = 'secret_delete' BEGIN \
                 SELECT RAISE(ABORT, 'stop elsewhere delete audit'); END;",
            )
        })
        .unwrap();
    writes.borrow_and_update();

    // Late audit failure on signed phone commit: everything rolls back, no commit signal.
    assert_eq!(
        Step2Route::Phone.commit(&b, &phone_env, NOW + 1),
        Err(SecretError::StoreError)
    );
    assert_eq!(
        all_persistent_state(&b),
        before,
        "phone commit left partial writes after audit failure"
    );
    assert_eq!(b.store.audit_tip().unwrap(), audit_tip);
    assert!(
        !writes.has_changed().unwrap(),
        "rolled-back delete sent no write notification"
    );

    // Same failure on trusted desktop commit (preview succeeds, write rolls back).
    assert_eq!(
        Step2Route::TrustedDesktop.commit(&b, &desktop_env, NOW + 1),
        Err(SecretError::StoreError)
    );
    assert_eq!(
        all_persistent_state(&b),
        before,
        "desktop commit left partial writes after audit failure"
    );
    assert_eq!(b.store.audit_tip().unwrap(), audit_tip);
    assert!(!writes.has_changed().unwrap());

    // Drop trigger: retry with the same phone request, envelope and actor succeeds.
    b.store
        .fenced_write(|tx| tx.execute_batch("DROP TRIGGER stop_elsewhere_delete_audit"))
        .unwrap();
    writes.borrow_and_update();
    let first = Step2Route::Phone.commit(&b, &phone_env, NOW + 2).unwrap();
    assert_eq!(first, granted_body(&req_id));
    assert!(
        writes.has_changed().unwrap(),
        "committed delete notifies writes"
    );
    assert!(
        address_items(&b, &addr("sudo", A)).is_empty(),
        "sudo@A deleted once"
    );
    assert_eq!(consumed_of(&b, &req_id), Some(1));
    assert_eq!(
        consumed_of(&b, &local_req_id),
        Some(0),
        "local namesake request untouched"
    );
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM agent_secrets WHERE name='sudo'"),
        1
    );
    assert_eq!(
        b.count_sql("SELECT COUNT(*) FROM secret_grants WHERE secret_name='sudo'"),
        1
    );
    let expected_audit_target = format!("secret|{}", addr("sudo", A));
    let matching: Vec<_> = secret_delete_audits(&b)
        .into_iter()
        .filter(|(target, _, _)| target.as_deref() == Some(expected_audit_target.as_str()))
        .collect();
    assert_eq!(
        matching,
        vec![(
            Some(expected_audit_target),
            Some(phone_hash),
            Step2Route::Phone.expected_actor(&b.machine)
        )],
        "exactly one SecretDelete entry bound to actor, address and envelope hash"
    );
    let notes_after = table_rows(&b, "sync_replace_notes");
    let retired_after = table_rows(&b, "sync_retired_items");

    // Replay returns the same answer and writes no further notes, retirements or audits.
    assert_eq!(
        Step2Route::Phone.commit(&b, &phone_env, NOW + 3).unwrap(),
        first
    );
    assert_eq!(table_rows(&b, "sync_replace_notes"), notes_after);
    assert_eq!(table_rows(&b, "sync_retired_items"), retired_after);
    assert_eq!(
        secret_delete_audits(&b)
            .into_iter()
            .filter(|(target, _, _)| target.as_deref()
                == Some(format!("secret|{}", addr("sudo", A)).as_str()))
            .count(),
        1
    );
    assert_eq!(consumed_of(&b, &local_req_id), Some(0));

    // A store read failure on domain check is the existing store error, not absence.
    for (r_idx, route) in ROUTES.into_iter().enumerate() {
        let s = Vault::new(
            &format!("v3-store-error-domain-{r_idx}"),
            B,
            70 + r_idx as u8,
        );
        route.register(&s);
        s.peer_row(FA, A, "pair-a", false);
        s.receive(A, 1, &[item(1045, A, &addr("sudo", A), 1)], &[]);
        let r = prepare_one_v3(&s);
        let rid = r["request_id"].as_str().unwrap().to_owned();
        let env = default_envelope(route, &s, &r);
        s.execute_sql("ALTER TABLE sync_name_backing RENAME TO sync_name_backing_moved");
        assert_eq!(
            route.commit(&s, &env, NOW + 1),
            Err(SecretError::StoreError)
        );
        assert_eq!(consumed_of(&s, &rid), Some(0));
        assert_eq!(
            s.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
            0
        );
        assert_eq!(secret_delete_audits(&s).len(), 0);
    }
}

#[test]
fn delete_elsewhere_commit_admission_signature_attestation_and_proof_checks_hold() {
    for route in PAIRED_ROUTES {
        // Invalid signature: refused as route signature failure (Err(ApprovalInvalid)),
        // observation kept, no replay entry, nothing deleted or consumed.
        {
            let b = Vault::new(
                &format!("v3-bad-sig-{route:?}"),
                B,
                200 + route.is_paired() as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(1050, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            let req_id = reply["request_id"].as_str().unwrap().to_owned();
            let env = default_envelope(route, &b, &reply);
            let wrong_key = SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
            let sig: Signature = wrong_key.sign(env.as_slice());
            let op = PhoneOperation::DeleteCommit {
                envelope: env.clone(),
                signature: sig.to_der().as_bytes().to_vec(),
            };
            let device = ApproverDevice {
                class: route.approver_class(),
                fingerprint: route.fingerprint(),
            };
            let pairing = route.pairing();
            let secret_before = secret_state(&b);
            assert_eq!(
                b.store.secret_approver_operation(
                    device,
                    Some(&pairing),
                    NOW + 1,
                    &op,
                    || true,
                    || NOW + 1
                ),
                Err(SecretError::ApprovalInvalid)
            );
            assert_eq!(secret_state(&b), secret_before);
            assert_eq!(observation_time(&b, route.fingerprint()), Some(NOW + 1));
            assert_eq!(
                b.count_sql("SELECT COUNT(*) FROM secret_approval_replies"),
                0
            );

            // Even after a successful commit, a resend with a bad signature is refused
            // before the kept reply is consulted, and deletes nothing new.
            assert_eq!(
                route.commit(&b, &env, NOW + 2).unwrap(),
                granted_body(&req_id)
            );
            assert_eq!(
                b.store.secret_approver_operation(
                    device,
                    Some(&pairing),
                    NOW + 3,
                    &op,
                    || true,
                    || NOW + 3
                ),
                Err(SecretError::ApprovalInvalid)
            );
            assert_eq!(secret_delete_audits(&b).len(), 1);
        }

        // Envelope naming a different device_fingerprint than the route's fingerprint.
        {
            let b = Vault::new(
                &format!("v3-wrong-fp-{route:?}"),
                B,
                210 + route.is_paired() as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(1051, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            let raw = URL_SAFE_NO_PAD
                .decode(reply["statement_b64url"].as_str().unwrap())
                .unwrap();
            let env = route.envelope(
                &b,
                &[(reply["request_id"].as_str().unwrap(), raw.as_slice())],
                "delete",
                "none",
                NOW,
                reply["expires_at_ms"].as_i64().unwrap(),
            );
            // Rebuild envelope naming another fingerprint.
            let mut value: Value = serde_json::from_slice(&env).unwrap();
            value["device_fingerprint"] = json!(vault_other_fp());
            value.sort_all_objects();
            let bytes = serde_json::to_vec(&value).unwrap();
            assert_eq!(
                route.commit(&b, &bytes, NOW + 1),
                Err(SecretError::ApprovalInvalid)
            );
            assert_eq!(address_items(&b, &addr("sudo", A)).len(), 1);
            assert_eq!(
                consumed_of(&b, reply["request_id"].as_str().unwrap()),
                Some(0)
            );
        }

        // Unavailable pairing lookup for the calling device -> pairing_unavailable on
        // step 2, with no observation and no mutation.
        {
            let b = Vault::new(
                &format!("v3-pairing-unavailable-{route:?}"),
                B,
                220 + route.is_paired() as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(1052, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            let env = default_envelope(route, &b, &reply);
            let secret_before = secret_state(&b);
            assert_eq!(
                route.commit_with(&b, &env, NOW + 1, false, None),
                Err(SecretError::PairingUnavailable)
            );
            assert_eq!(secret_state(&b), secret_before);
            assert_eq!(observation_time(&b, route.fingerprint()), None);
        }

        // Key-proof and registration refusals before any deletion.
        {
            let b = Vault::new(
                &format!("v3-proof-checks-{route:?}"),
                B,
                230 + route.is_paired() as u8,
            );
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(1053, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            let env = default_envelope(route, &b, &reply);
            let sig: Signature = route.key().sign(env.as_slice());
            let op = PhoneOperation::DeleteCommit {
                envelope: env.clone(),
                signature: sig.to_der().as_bytes().to_vec(),
            };
            let device = ApproverDevice {
                class: route.approver_class(),
                fingerprint: route.fingerprint(),
            };
            let secret_before = secret_state(&b);

            // Key never registered: PhoneNotRegistered.
            assert_eq!(
                b.store.secret_approver_operation(
                    device,
                    Some(&route.pairing()),
                    NOW + 1,
                    &op,
                    || true,
                    || NOW + 1
                ),
                Err(SecretError::PhoneNotRegistered)
            );
            assert_eq!(observation_time(&b, route.fingerprint()), None);
            assert_eq!(secret_state(&b), secret_before);

            register_key_row(&b, route.fingerprint(), route.pairing_id(), &route.key());

            // Pairing row proves no approval key, or a different approval key.
            let unproven = pairing_for(&route.key(), route.pairing_id(), route.proof(), false);
            assert_eq!(
                b.store.secret_approver_operation(
                    device,
                    Some(&unproven),
                    NOW + 1,
                    &op,
                    || true,
                    || NOW + 1
                ),
                Err(SecretError::ApprovalKeyUnproven)
            );
            let mut wrong_fp = route.pairing();
            wrong_fp.approval_key_fingerprint = Some("0".repeat(64));
            assert_eq!(
                b.store.secret_approver_operation(
                    device,
                    Some(&wrong_fp),
                    NOW + 1,
                    &op,
                    || true,
                    || NOW + 1
                ),
                Err(SecretError::ApprovalKeyUnproven)
            );
            assert_eq!(observation_time(&b, route.fingerprint()), None);
            assert_eq!(secret_state(&b), secret_before);

            // Missing pairing row refuses without deleting.
            assert_eq!(
                b.store
                    .secret_approver_operation(device, None, NOW + 1, &op, || true, || NOW + 1),
                Err(SecretError::PhoneNotRegistered)
            );
            assert_eq!(secret_state(&b), secret_before);
        }

        // Remote home role refusal is unchanged on step 2.
        {
            let b = Vault::new(
                &format!("v3-home-role-{route:?}"),
                B,
                240 + route.is_paired() as u8,
            );
            route.register(&b);
            b.peer_row(FA, A, "pair-a", false);
            b.receive(A, 1, &[item(1054, A, &addr("sudo", A), 1)], &[]);
            let reply = prepare_one_v3(&b);
            let env = default_envelope(route, &b, &reply);
            let other_home = fed(C);
            b.store
                .fenced_write(|tx| {
                    federation_store::write_setting_tx(
                        tx,
                        crate::store::SECRET_HOME_SETTING,
                        &other_home,
                    )
                })
                .unwrap();
            let secret_before = secret_state(&b);
            let refused = route.commit(&b, &env, NOW + 1).unwrap();
            assert_eq!(refused["error"]["code"], json!("secret_home_elsewhere"));
            assert_eq!(secret_state(&b), secret_before);
        }
    }

    // Trusted desktop with secret.desktop_confirm off: step 1 issues, step 2 refuses
    // uniformly with not_found and stores/deletes nothing.
    {
        let b = Vault::new("v3-desktop-confirm-off-step2", B, 245);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(1055, A, &addr("sudo", A), 1)], &[]);
        let reply = prepare_one_v3(&b);
        assert!(!b.store.secret_desktop_confirm_enabled().unwrap());
        let route = Step2Route::TrustedDesktop;
        let env = default_envelope(route, &b, &reply);
        let before = all_persistent_state(&b);
        assert_desktop_preview_error(desktop_preview(&b, &env, NOW + 1), SecretError::NotFound);
        assert_eq!(route.commit(&b, &env, NOW + 1), Err(SecretError::NotFound));
        assert_eq!(all_persistent_state(&b), before);
    }
}

fn vault_other_fp() -> &'static str {
    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
}

#[test]
fn delete_elsewhere_v3_statement_never_approves_use_or_other_kind() {
    for route in ROUTES {
        let b = Vault::new(
            &format!("v3-never-approves-{route:?}"),
            B,
            246 + route.is_paired() as u8,
        );
        route.register(&b);
        b.peer_row(FA, A, "pair-a", false);
        b.receive(A, 1, &[item(1060, A, &addr("sudo", A), 1)], &[]);
        b.put("sudo", "local namesake");
        let reply = prepare_one_v3(&b);
        let req_id = reply["request_id"].as_str().unwrap().to_owned();
        let expiry = reply["expires_at_ms"].as_i64().unwrap();
        let secret_before = secret_state(&b);

        // Envelope with allow decision over the v3 statement.
        let allow_env = envelope_for_reply(route, &b, &reply, NOW, "once", "allow", NOW + 600_000);
        match route {
            Step2Route::TrustedDesktop => {
                match b
                    .store
                    .check_desktop_approval(DesktopApprovalOp::Secret, allow_env, None, NOW + 1)
                    .unwrap()
                {
                    DesktopApprovalCheck::Reply(reply) => {
                        assert_eq!(reply, refused_body(&[&req_id]))
                    }
                    DesktopApprovalCheck::Confirm(_) => panic!("v3 never approves use on desktop"),
                }
            }
            Step2Route::Phone | Step2Route::PairedDesktop => {
                let sig: Signature = route.key().sign(allow_env.as_slice());
                let op = PhoneOperation::Approve {
                    envelope: allow_env,
                    signature: sig.to_der().as_bytes().to_vec(),
                    digests: None,
                    card_ref: None,
                };
                let device = ApproverDevice {
                    class: route.approver_class(),
                    fingerprint: route.fingerprint(),
                };
                let pairing = route.pairing();
                assert_eq!(
                    b.store
                        .secret_approver_operation(
                            device,
                            Some(&pairing),
                            NOW + 1,
                            &op,
                            || true,
                            || NOW + 1
                        )
                        .unwrap(),
                    refused_body(&[&req_id])
                );
            }
        }

        // A delete-decision envelope submitted to secret.approve is also refused.
        let stmt_bytes = URL_SAFE_NO_PAD
            .decode(reply["statement_b64url"].as_str().unwrap())
            .unwrap();
        let del_env = route.envelope(
            &b,
            &[(req_id.as_str(), stmt_bytes.as_slice())],
            "delete",
            "none",
            NOW,
            expiry,
        );
        match route {
            Step2Route::TrustedDesktop => {
                match b
                    .store
                    .check_desktop_approval(DesktopApprovalOp::Secret, del_env, None, NOW + 1)
                    .unwrap()
                {
                    DesktopApprovalCheck::Reply(reply) => {
                        assert_eq!(reply, refused_body(&[&req_id]))
                    }
                    DesktopApprovalCheck::Confirm(_) => {
                        panic!("delete envelope never approves use")
                    }
                }
            }
            Step2Route::Phone | Step2Route::PairedDesktop => {
                let sig: Signature = route.key().sign(del_env.as_slice());
                let op = PhoneOperation::Approve {
                    envelope: del_env,
                    signature: sig.to_der().as_bytes().to_vec(),
                    digests: None,
                    card_ref: None,
                };
                let device = ApproverDevice {
                    class: route.approver_class(),
                    fingerprint: route.fingerprint(),
                };
                let pairing = route.pairing();
                assert_eq!(
                    b.store
                        .secret_approver_operation(
                            device,
                            Some(&pairing),
                            NOW + 1,
                            &op,
                            || true,
                            || NOW + 1
                        )
                        .unwrap(),
                    refused_body(&[&req_id])
                );
            }
        }

        assert_eq!(
            secret_state(&b),
            secret_before,
            "no secret or request changed when v3 used for approve"
        );
        assert_eq!(address_items(&b, &addr("sudo", A)).len(), 1);
    }
}
