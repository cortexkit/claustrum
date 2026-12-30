use super::*;
use crate::secret_use::{serve_program_input, UseAnswer};
use credentials_core::{
    agent_secret::{ApprovalEnvelope, ApprovalItem, USE_ENVELOPE_TAG},
    store::{
        secret_program_places::{SecretProgramFile, SecretProgramPlaceOwner},
        DesktopApprovalCheck, DesktopApprovalOp, FiledCardKind,
    },
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
};
use subc_protocol::Principal;

const PROGRAM_CAP: &str = "secret-program-input/v1";
const LIFETIME_MS: i64 = 600_000;
const KEY_NAME: &str = "review-key";

struct Run {
    fixture: Fixture,
    call: Value,
    path: PathBuf,
    file: SecretProgramFile,
    incarnation: String,
}

impl Run {
    async fn new(fleet: bool, now: i64) -> Self {
        let fixture = Fixture::on_machine(MIGRATION_MACHINE).await;
        if fleet {
            fleet_agent_card_seed(&fixture);
        } else {
            seed_review_key(&fixture);
            fixture
                .rig
                .store
                .set_federation_self_member_audited(
                    MIGRATION_MEMBER,
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .unwrap();
        }
        fixture.answer(ANSWERS, page(0, vec![]));
        let path = fixture._root.canonicalize().unwrap().join("archive-tool");
        #[cfg(target_os = "linux")]
        let bytes = b"\x7fELF synthetic program";
        #[cfg(target_os = "macos")]
        let bytes = b"\xcf\xfa\xed\xfe synthetic program";
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let file = SecretProgramFile {
            file: path.to_str().unwrap().into(),
            size: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(bytes)),
        };
        let incarnation = fixture
            .rig
            .db()
            .query_row(
                "SELECT incarnation FROM agent_secrets WHERE name=?1",
                [KEY_NAME],
                |r| r.get(0),
            )
            .unwrap();
        let call = json!({"name":KEY_NAME,"stamp":fleet_agent_card_head("H", 1),"target":{
            "use":"program_input", "program":path, "written":path, "sha256":file.sha256,
            "args":["", "word with \"quotes\""], "workdir":"/work/example", "start_id":"a".repeat(32),
            "purpose":"save an archive", "expects":"an archive", "undoable":"no"
        }});
        let run = Self {
            fixture,
            call,
            path,
            file,
            incarnation,
        };
        run.enable(true);
        run.add_place(&run.path, &"f".repeat(32), now);
        run
    }

    fn enable(&self, enabled: bool) {
        self.fixture
            .rig
            .store
            .set_secret_local_programs_audited(
                enabled,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
    }

    fn add_place(&self, path: &Path, id: &str, now: i64) {
        let made = self
            .fixture
            .rig
            .store
            .add_secret_program_place(
                SecretProgramPlaceOwner {
                    name: KEY_NAME,
                    incarnation: &self.incarnation,
                    machine_id: Some(MIGRATION_MACHINE),
                },
                path.to_str().unwrap(),
                &self.file,
                now,
            )
            .unwrap();
        assert_eq!(
            self.fixture
                .rig
                .db()
                .execute(
                    "UPDATE secret_program_places SET place_id=?1 WHERE place_id=?2",
                    [id, &made.place.place_id],
                )
                .unwrap(),
            1
        );
    }

    async fn ask(&self, call: &Value, now: i64) -> Value {
        let client = self.fixture.client();
        let cingulate = Cingulate::new(&client);
        let principal = Principal::Reserved {
            module_id: "aft".into(),
        };
        let answer = serve_program_input(
            &self.fixture.rig.store,
            Some(MIGRATION_MACHINE),
            Some(&principal),
            call,
            move || now,
            cingulate.program_input_ready(),
        )
        .await
        .unwrap();
        let UseAnswer::Reply(reply) = answer else {
            panic!("expected a program-input reply")
        };
        reply
    }

    fn ready(&self) {
        self.fixture
            .stand
            .set_catalog_modules(fleet_agent_catalog(&[PROGRAM_CAP]));
        self.fixture.answer(
            APP_FEATURES,
            apps(&[("desktop", &["secret-program-input"]), ("phone", &[])]),
        );
    }

    fn count(&self, sql: &str) -> i64 {
        self.fixture
            .rig
            .db()
            .query_row(sql, [], |r| r.get(0))
            .unwrap()
    }

    fn envelope(&self, id: &str, issued: i64) -> Vec<u8> {
        let digest = self
            .fixture
            .rig
            .db()
            .query_row(
                "SELECT statement_sha256 FROM secret_filed_requests WHERE request_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        ApprovalEnvelope {
            v: std::str::from_utf8(USE_ENVELOPE_TAG).unwrap().into(),
            items: vec![ApprovalItem {
                request_id: id.into(),
                statement_sha256: digest,
            }],
            decision: "allow".into(),
            duration: "once".into(),
            issued_at_ms: issued as u64,
            grant_expires_at_ms: (issued + LIFETIME_MS) as u64,
            device_fingerprint: MIGRATION_MACHINE.into(),
        }
        .canonical_bytes()
        .unwrap()
    }
}

#[tokio::test]
async fn program_input_files_only_when_one_app_and_approvals_support_it_in_both_modes() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let unfiled = json!({"status":"approval_required"});
        let f = &run.fixture;
        for reply in [
            apps(&[]),
            apps(&[
                ("phone", &["secret-program-input"]),
                ("desktop", &["secret-use-envelope"]),
            ]),
            Reply::Ok(json!({"apps":[{"lacks":null}]})),
            Reply::RouteRefusal("consent_unavailable".into()),
        ] {
            f.answer(APP_FEATURES, reply);
            assert_eq!(run.ask(&run.call, now).await, unfiled);
        }
        run.ready();
        f.stand
            .set_catalog_modules(fleet_agent_catalog(&["secret-use-envelope/v1"]));
        assert_eq!(run.ask(&run.call, now).await, unfiled);
        for table in [
            "secret_program_open_starts",
            "secret_filed_requests",
            "secret_pending_requests",
            "secret_agent_cards",
        ] {
            assert_eq!(
                run.count(&format!("SELECT count(*) FROM {table}")),
                0,
                "{table}"
            );
        }
        assert!(f.requests(FILINGS).is_empty());
        assert!(f.requests(APP_FEATURES).iter().all(|request| *request
            == json!({"features":[
                "secret-use-approval", "secret-use-envelope", "secret-program-input"
            ]})));

        run.ready();
        let first = run.ask(&run.call, now).await;
        let id = first["request_id"].as_str().unwrap();
        assert_eq!(first["expires_at_ms"], now + LIFETIME_MS);
        if fleet {
            assert_eq!(
                first,
                json!({"status":"approval_required","request_id":id,"expires_at_ms":now+LIFETIME_MS})
            );
        } else {
            let bytes = BASE64_URL_SAFE_NO_PAD
                .decode(first["statement_b64url"].as_str().unwrap())
                .unwrap();
            let statement: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(statement["v"], "ck-secret-local-use-statement/v1");
            assert_eq!(statement["run"]["args"], run.call["target"]["args"]);
        }
        let after_new = f.requests(APP_FEATURES).len();
        let alias = run.path.with_file_name("another-tool");
        symlink(&run.path, &alias).unwrap();
        run.add_place(&alias, &"0".repeat(32), now + 1);
        assert_eq!(run.ask(&run.call, now + 1).await, first);
        assert_eq!(f.requests(APP_FEATURES).len(), after_new);
        let stored_place: String = f
            .rig
            .db()
            .query_row(
                "SELECT place_id FROM secret_program_open_starts WHERE request_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored_place, "f".repeat(32));

        let mut next = run.call.clone();
        next["target"]["workdir"] = json!("/work/another");
        assert_eq!(
            run.ask(&next, now + 2).await,
            json!({"error":{"code":"start_used","class":"permanent"}})
        );
        assert_eq!(run.ask(&run.call, now + 2).await, first);
        next = run.call.clone();
        next["target"]["start_id"] = json!("b".repeat(32));
        let another = run.ask(&next, now + 3).await;
        assert_ne!(another["request_id"].as_str().unwrap(), id);
        assert_eq!(run.count("SELECT count(*) FROM secret_filed_requests"), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn program_input_waits_at_most_three_seconds_for_readiness_before_writing() {
    let now = 1_000;
    let run = wait_for_signal(Run::new(false, now)).await;
    run.ready();
    let held = Held::new();
    run.fixture.answer(APP_FEATURES, Reply::Hold(held.clone()));
    let mut use_call = std::pin::pin!(run.ask(&run.call, now));
    held.arrived_before(&mut use_call).await;
    assert_eq!(run.count("SELECT count(*) FROM secret_filed_requests"), 0);
    tokio::time::advance(Duration::from_millis(2_999)).await;
    assert!(support::poll_once(use_call.as_mut()).await.is_none());
    tokio::time::advance(Duration::from_millis(2)).await;
    assert_eq!(
        wait_for_signal(use_call).await,
        json!({"status":"approval_required"})
    );
    held.release(apps(&[("desktop", &[])]));
    assert_eq!(
        run.count("SELECT count(*) FROM secret_program_open_starts"),
        0
    );
    assert_eq!(run.count("SELECT count(*) FROM secret_filed_requests"), 0);
}

#[tokio::test]
async fn program_input_refiles_lost_card_only_when_ready_and_keeps_its_deadline() {
    let now = wall_now_ms();
    let run = Run::new(true, now).await;
    let f = &run.fixture;
    run.ready();
    f.answer(FILINGS, card_reply("original-run-card"));
    let first = run.ask(&run.call, now).await;
    let expires = first["expires_at_ms"].as_i64().unwrap();
    fleet_agent_card_pass(f, &mut Some(0)).await;
    let sent = f.requests(FILINGS);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["dedup_key"], first["request_id"]);
    let bytes = BASE64_URL_SAFE_NO_PAD
        .decode(
            sent[0]["secret_use"]["items"][0]["statement_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement["v"], "ck-secret-local-use-statement/v2");
    assert_eq!(statement["request_expires_at_ms"], expires);
    assert_eq!(statement["durations"], json!(["once"]));

    f.answer(
        "consent.get",
        Reply::RouteRefusal("elicitation_not_owner".into()),
    );
    f.answer(
        APP_FEATURES,
        apps(&[("desktop", &["secret-program-input"])]),
    );
    // A different connection asks about the card before trying to file it again.
    fleet_agent_card_pass(f, &mut Some(0)).await;
    assert_eq!(
        f.requests("consent.get"),
        [json!({"elicitation_id":"original-run-card"})]
    );
    assert_eq!(f.requests(FILINGS), sent);
    assert_eq!(
        run.count("SELECT count(*) FROM secret_agent_cards WHERE active=1 AND card_id IS NULL"),
        1
    );
    assert_eq!(run.ask(&run.call, now + 1).await, first);

    run.ready();
    f.answer(FILINGS, card_reply("restored-run-card"));
    fleet_agent_card_pass(f, &mut Some(0)).await;
    assert_eq!(f.requests(FILINGS), [sent[0].clone(), sent[0].clone()]);
    assert_eq!(run.count("SELECT count(*) FROM secret_filed_requests"), 1);
    let cards = f.rig.store.filed_cards(expires - 1).unwrap();
    assert!(cards
        .iter()
        .any(|card| card.kind == FiledCardKind::Secret && card.card_id == "restored-run-card"));
    f.rig.store.sweep_agent_card_filings(expires, true).unwrap();
    assert_eq!(
        run.count("SELECT count(*) FROM secret_program_open_starts"),
        0
    );
    assert!(f
        .rig
        .store
        .agent_card_filing_plan(expires)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn program_input_approval_records_an_isolated_claim_in_both_modes() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let reply = run.ask(&run.call, now).await;
        let id = reply["request_id"].as_str().unwrap();
        let store = &run.fixture.rig.store;
        let bytes = run.envelope(id, now + 1);
        let check = |bytes, now| {
            store
                .check_desktop_approval(DesktopApprovalOp::Secret, bytes, None, now)
                .unwrap()
        };
        let DesktopApprovalCheck::Confirm(plan) = check(bytes.clone(), now + 1) else {
            panic!("the open card should be confirmable");
        };
        run.enable(false);
        let refusal = store.commit_desktop_approval(plan, || now + 1).unwrap();
        assert_eq!(
            refusal["results"][0]["code"],
            "secret_local_programs_disabled"
        );
        assert_eq!(
            run.count(
                "SELECT count(*) FROM secret_program_open_starts WHERE approved_at_ms IS NOT NULL"
            ),
            0
        );
        run.enable(true);

        let DesktopApprovalCheck::Confirm(plan) = check(bytes, now + 1) else {
            panic!("the answer that the disabled switch refused did not use up the card");
        };
        let approval = store.commit_desktop_approval(plan, || now + 1).unwrap();
        assert_eq!(approval["results"][0]["outcome"], "granted");
        assert_eq!(
            run.count("SELECT approved_at_ms FROM secret_program_open_starts"),
            now + 1
        );
        assert_eq!(run.count("SELECT count(*) FROM secret_grants"), 0);
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_spent_starts"),
            0
        );
        let retry = run.ask(&run.call, now + 2).await;
        assert_eq!(retry["error"]["class"], "transient");
        assert!(retry.get("value").is_none());
        assert_eq!(run.count("SELECT count(*) FROM secret_filed_requests"), 1);
        assert!(matches!(
            check(run.envelope(id, now + 3), now + 3),
            DesktopApprovalCheck::Reply(_)
        ));
        assert_eq!(
            run.count("SELECT approved_at_ms FROM secret_program_open_starts"),
            now + 1
        );
    }
}

#[tokio::test]
async fn program_input_decline_pauses_only_runs_and_uses_the_existing_expiry_cleanup() {
    let now = wall_now_ms();
    let run = Run::new(true, now).await;
    run.ready();
    let f = &run.fixture;
    f.answer(FILINGS, card_reply("declined-run-card"));
    let original = run.ask(&run.call, now).await;
    fleet_agent_card_pass(f, &mut Some(0)).await;
    let sent = f.requests(FILINGS);
    f.answer(ANSWERS, page(1, vec![json!({"kind":"secret_use", "state":"answered",
        "elicitation_id":"declined-run-card", "answered_choice_id":"decline", "secret_use":sent[0]["secret_use"]})]));
    fleet_agent_card_pass(f, &mut Some(0)).await;
    assert_eq!(
        run.count("SELECT count(*) FROM secret_program_open_starts"),
        0
    );
    let until = run.count("SELECT until_ms FROM secret_decline_cooldowns");
    let mut next = run.call.clone();
    next["target"]["start_id"] = json!("b".repeat(32));
    assert_eq!(
        run.ask(&next, until - 1).await["error"],
        json!({"code":"pending_limit","class":"transient","reason":"declined"})
    );
    assert_eq!(
        run.count("SELECT count(*) FROM secret_decline_cooldowns WHERE agent_id='review-agent'"),
        0
    );
    fleet_agent_card_use(f, fleet_agent_card_head("H", 1), "scope", until - 1);
    assert_ne!(
        run.ask(&next, until).await["request_id"],
        original["request_id"]
    );
    // Cleanup runs on a later pass even though the row's agent key isn't an agent id.
    f.rig
        .store
        .sweep_agent_card_filings(until + 86_400_000, true)
        .unwrap();
    assert_eq!(
        run.count("SELECT count(*) FROM secret_decline_cooldowns"),
        0
    );
}
