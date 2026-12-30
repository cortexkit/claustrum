use super::*;
use crate::secret_use::{serve_program_input, serve_program_input_cancel, UseAnswer};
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
const ORIGINAL_VALUE: &str = "fixture-service-key";
const PLACE_ID: &str = "ffffffffffffffffffffffffffffffff";

struct Run {
    fixture: Fixture,
    call: Value,
    path: PathBuf,
    file: SecretProgramFile,
    incarnation: String,
}

impl Run {
    async fn new(fleet: bool, now: i64) -> Self {
        Self::with_legacy_key(fleet, now, seed_review_key).await
    }

    async fn with_legacy_key(fleet: bool, now: i64, seed: impl FnOnce(&Fixture)) -> Self {
        let fixture = Fixture::on_machine(MIGRATION_MACHINE).await;
        if fleet {
            fleet_agent_card_seed(&fixture);
        } else {
            seed(&fixture);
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
        run.add_place(&run.path, PLACE_ID, now);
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
        self.add_other_place(path, id, &self.file, now);
    }

    fn owner(&self) -> SecretProgramPlaceOwner<'_> {
        SecretProgramPlaceOwner {
            name: KEY_NAME,
            incarnation: &self.incarnation,
            machine_id: Some(MIGRATION_MACHINE),
        }
    }

    fn add_other_place(&self, path: &Path, id: &str, file: &SecretProgramFile, now: i64) {
        let made = self
            .fixture
            .rig
            .store
            .add_secret_program_place(self.owner(), path.to_str().unwrap(), file, now)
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
        self.ask_on(&self.fixture.rig, call, now).await
    }

    fn cancel(&self, call: &Value, bound: &Value, now: i64) -> Value {
        self.cancel_on(call, Some(bound), now)
    }

    fn cancel_on(&self, call: &Value, bound: Option<&Value>, now: i64) -> Value {
        let reply = serve_program_input_cancel(
            &self.fixture.rig.store,
            Some(&Principal::Reserved {
                module_id: "aft".into(),
            }),
            bound,
            json!({"stamp": call["stamp"], "start_id": call["target"]["start_id"]}),
            now,
        );
        let UseAnswer::Reply(reply) = reply else {
            panic!("expected a cancel reply");
        };
        reply
    }

    async fn ask_on(&self, rig: &Rig, call: &Value, now: i64) -> Value {
        let client = self.fixture.client();
        let cingulate = Cingulate::new(&client);
        let principal = Principal::Reserved {
            module_id: "aft".into(),
        };
        let answer = serve_program_input(
            &rig.store,
            Some(MIGRATION_MACHINE),
            Some(&principal),
            call,
            move || now,
            cingulate.program_input_readiness(),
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

    fn approve(&self, id: &str, now: i64) {
        let store = &self.fixture.rig.store;
        let DesktopApprovalCheck::Confirm(plan) = store
            .check_desktop_approval(DesktopApprovalOp::Secret, self.envelope(id, now), None, now)
            .unwrap()
        else {
            panic!("the open card should be confirmable");
        };
        let approval = store.commit_desktop_approval(plan, || now).unwrap();
        assert_eq!(approval["results"][0]["outcome"], "granted");
    }

    fn new_bytes(&self, path: &Path, suffix: &[u8]) -> SecretProgramFile {
        let bytes = [fs::read(&self.path).unwrap().as_slice(), suffix].concat();
        fs::write(path, &bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        SecretProgramFile {
            file: path.to_str().unwrap().into(),
            size: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(&bytes)),
        }
    }

    fn confirm(&self, file: &SecretProgramFile, now: i64) {
        let store = &self.fixture.rig.store;
        let confirmation = store.list_secret_program_places(self.owner()).unwrap()[0]
            .confirmation_id
            .clone();
        let updated = store
            .confirm_secret_program_place(self.owner(), PLACE_ID, &confirmation, file, now)
            .unwrap();
        assert!(updated.changed);
    }

    fn edit_value(&self, value: &str) {
        self.edit(None, Some(value));
    }

    fn edit(&self, scope: Option<&Value>, value: Option<&str>) {
        use credentials_core::{
            agent_secret::{deposit_plaintext, SecretMaterial},
            secret::Secret,
            store::{SecretEdit, SecretEditOutcome},
        };
        let revision: u64 = self
            .count("SELECT revision FROM agent_secrets WHERE name='review-key'")
            .try_into()
            .unwrap();
        let edit_id = format!("01HF7YAT00{revision:016}");
        let material = value.map(|value| {
            BASE64_URL_SAFE_NO_PAD.encode(
                deposit_plaintext(&SecretMaterial::ApiKey(Secret::new(
                    value.as_bytes().to_vec(),
                )))
                .expose(),
            )
        });
        let edit = SecretEdit {
            edit_id: &edit_id,
            name: KEY_NAME,
            incarnation: &self.incarnation,
            revision,
            scope,
            material_b64url: material.as_deref(),
            items: None,
        };
        let admit = |_: &rusqlite::Connection| Ok(());
        let store = &self.fixture.rig.store;
        let SecretEditOutcome::Confirm(review) =
            store.review_secret_edit(&edit, "fixture", &admit).unwrap()
        else {
            panic!("a changed value or website needs review");
        };
        store
            .commit_secret_edit(&edit, "fixture", &review, &admit)
            .unwrap();
    }
}

#[tokio::test]
async fn program_input_reader_samples_cover_approval_release_and_cancel() {
    let now = 1_000;
    let mut cases = Vec::new();
    for (mode, fleet) in [("forwarded", false), ("fleet", true)] {
        let run = Run::new(fleet, now).await;
        let alias = run.path.with_file_name("linked-archive-tool");
        symlink(&run.path, &alias).unwrap();
        let mut call = run.call.clone();
        if fleet {
            call["target"]["written"] = json!(alias);
        }
        let normalize = |text: &str| {
            text.replace(alias.to_str().unwrap(), "/usr/local/bin/archive-tool")
                .replace(run.path.to_str().unwrap(), "/opt/archive/bin/archive-tool")
                .replace(&run.file.sha256, &"ab".repeat(32))
                .replace(&run.incarnation, &"1".repeat(32))
        };
        let normalized_call: Value = serde_json::from_str(&normalize(&call.to_string())).unwrap();
        let f = &run.fixture;
        f.answer(APP_FEATURES, apps(&[]));
        let unfiled = run.ask(&call, now).await;
        run.ready();
        let mut pending = run.ask(&call, now).await;
        let id = pending["request_id"].as_str().unwrap().to_owned();
        let sample_id = "01HF7YAT000000000000000100";
        pending["request_id"] = json!(sample_id);
        if !fleet {
            let bytes = BASE64_URL_SAFE_NO_PAD
                .decode(pending["statement_b64url"].as_str().unwrap())
                .unwrap();
            let statement = normalize(std::str::from_utf8(&bytes).unwrap()).replace(&id, sample_id);
            pending["statement_b64url"] = json!(BASE64_URL_SAFE_NO_PAD.encode(statement));
        }

        let cancel = |call: &Value| run.cancel(call, &call["stamp"], now);
        let cancelled_open = cancel(&call);
        let repeated_cancel = cancel(&call);
        let use_after_cancel = run.ask(&call, now).await;
        let mut approved = call.clone();
        approved["target"]["start_id"] = json!("b".repeat(32));
        let question = run.ask(&approved, now).await;
        run.approve(question["request_id"].as_str().unwrap(), now);
        let cancelled_yes = cancel(&approved);
        approved["target"]["start_id"] = json!("c".repeat(32));
        let question = run.ask(&approved, now).await;
        run.approve(question["request_id"].as_str().unwrap(), now);
        let released = run.ask(&approved, now).await;

        cases.push(json!({
            "mode": mode,
            "use_params": normalized_call,
            "without_reader": unfiled,
            "pending": pending,
            "cancel_open": {
                "params": {"stamp": call["stamp"], "start_id": call["target"]["start_id"]},
                "reply": cancelled_open,
            },
            "cancel_unused_yes": {
                "params": {"stamp": call["stamp"], "start_id": "b".repeat(32)},
                "reply": cancelled_yes,
            },
            "repeat_cancel_open": repeated_cancel,
            "use_after_cancel": use_after_cancel,
            "release": released,
        }));
    }
    const FILE: &str = "../fixtures/program-input-v1/use.json";
    let mut bytes = serde_json::to_string_pretty(&cases).unwrap();
    bytes.push('\n');
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-module/tests/fixtures/program-input-v1/use.json"
            ),
            bytes,
        )
        .unwrap();
    } else {
        assert_eq!(
            include_str!("../fixtures/program-input-v1/use.json"),
            bytes,
            "{FILE}"
        );
    }
}

#[tokio::test]
async fn program_input_files_only_when_one_app_and_approvals_support_it_in_both_modes() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let recorded: Value =
            serde_json::from_str(include_str!("../fixtures/program-input-v1/unfiled.json"))
                .unwrap();
        let unavailable = &recorded["approvals_unavailable"];
        let no_app = &recorded["no_app_can_show"];
        let f = &run.fixture;
        for (reply, unfiled) in [
            (apps(&[]), no_app),
            (
                apps(&[
                    ("phone", &["secret-program-input"]),
                    ("desktop", &["secret-use-envelope"]),
                ]),
                no_app,
            ),
            // One app can't, and what the other one can do is unreadable.
            (
                Reply::Ok(json!({"apps":[
                    {"kind":"phone","lacks":["secret-program-input"]}, {"kind":"desktop","lacks":null},
                ]})),
                unavailable,
            ),
            (
                Reply::Ok(json!({"apps":[{"kind":"","lacks":[]}]})),
                unavailable,
            ),
            (Reply::Ok(json!({"apps":null})), unavailable),
            (
                Reply::RouteRefusal("consent_unavailable".into()),
                unavailable,
            ),
        ] {
            f.answer(APP_FEATURES, reply);
            assert_eq!(run.ask(&run.call, now).await, *unfiled);
        }
        // An older Approvals can't take the card, whatever the apps can show.
        f.stand
            .set_catalog_modules(fleet_agent_catalog(&["secret-use-envelope/v1"]));
        for reply in [apps(&[]), apps(&[("desktop", &[])])] {
            f.answer(APP_FEATURES, reply);
            assert_eq!(run.ask(&run.call, now).await, *unavailable);
        }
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

fn assert_released(reply: Value, value: &str) {
    assert_eq!(
        reply,
        json!({
            "status":"released", "kind":"agent_api_key", "use":"program_input", "value":value,
        })
    );
}

fn assert_start_used(reply: Value) {
    assert_eq!(
        reply,
        json!({"error":{"code":"start_used", "class":"permanent"}})
    );
}

#[tokio::test]
async fn program_input_release_spends_once_and_audits_the_original_place_in_both_modes() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let question = run.ask(&run.call, now).await;
        let id = question["request_id"].as_str().unwrap();
        let alias = run.path.with_file_name("another-archive-tool");
        symlink(&run.path, &alias).unwrap();
        run.add_place(&alias, &"0".repeat(32), now + 1);
        run.approve(id, now + 2);

        let another = run.path.with_file_name("other-program");
        let other_file = run.new_bytes(&another, b"other");
        run.add_other_place(&another, &"9".repeat(32), &other_file, now + 2);
        for (field, replacement) in [
            ("args", json!(["other"])),
            ("workdir", json!("/work/other")),
        ] {
            let mut different = run.call.clone();
            different["target"][field] = replacement;
            assert_start_used(run.ask(&different, now + 3).await);
        }
        let mut different_program = run.call.clone();
        different_program["target"]["program"] = json!(another);
        different_program["target"]["written"] = json!(another);
        different_program["target"]["sha256"] = json!(other_file.sha256);
        assert_start_used(run.ask(&different_program, now + 3).await);

        let mut holds = run.fixture.rig.store.test_hold_program_release_reads();
        let first = run.ask(&run.call, now + 4);
        let second = run.ask(&run.call, now + 4);
        tokio::pin!(first, second);
        let resume_first = tokio::select! {
            signal = holds.recv() => signal.unwrap(),
            _ = &mut first => panic!("the first call skipped the full release read"),
        };
        let resume_second = tokio::select! {
            signal = holds.recv() => signal.unwrap(),
            _ = &mut second => panic!("the second call skipped the full release read"),
        };
        resume_first.send(()).unwrap();
        resume_second.send(()).unwrap();
        let (first, second) = tokio::join!(first, second);
        let (released, refused) = if first["status"] == "released" {
            (first, second)
        } else {
            (second, first)
        };
        assert_released(released, ORIGINAL_VALUE);
        assert_start_used(refused);

        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_open_starts"),
            0
        );
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_spent_starts"),
            1
        );
        assert_eq!(run.count("SELECT count(*) FROM secret_grants"), 0);
        assert_eq!(
            run.count("SELECT count(*) FROM audit_log WHERE op='secret_local_release'"),
            1
        );
        let (target, actor, hash): (String, String, String) = run.fixture.rig.db().query_row(
            "SELECT credential_id,actor,payload_hash FROM audit_log WHERE op='secret_local_release'", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        let payload = br#"{"place_id":"ffffffffffffffffffffffffffffffff","program":"file","start_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","use":"program_input"}"#;
        let mut framed = (payload.len() as u64).to_le_bytes().to_vec();
        framed.extend_from_slice(payload);
        assert_eq!(hash, format!("{:x}", Sha256::digest(&framed)));
        assert_eq!(target, "secret|review-key");
        assert_eq!(actor, "reserved:aft");
        let cleartext_in_questions: i64 = run.fixture.rig.db().query_row(
            "SELECT (SELECT count(*) FROM secret_filed_requests WHERE instr(statement_bytes, ?1)>0)
                  + (SELECT count(*) FROM secret_agent_cards WHERE instr(request_body, ?1)>0)",
            [ORIGINAL_VALUE.as_bytes()],
            |r| r.get(0),
        ).unwrap();
        assert_eq!(cleartext_in_questions, 0);

        assert_start_used(run.ask(&run.call, now + 5).await);
        let mut unrelated = run.call.clone();
        unrelated["target"]["start_id"] = json!("b".repeat(32));
        assert_eq!(
            run.ask(&unrelated, now + 6).await["status"],
            "approval_required"
        );
        let updated_file = run.new_bytes(&run.path, b"changed");
        let mut updated_call = run.call.clone();
        updated_call["target"]["sha256"] = json!(updated_file.sha256);
        let reopened = run.fixture.rig.copy_fixture("spent-start");
        assert_start_used(run.ask_on(&reopened, &different_program, now + 7).await);
        assert_start_used(run.ask_on(&reopened, &updated_call, now + 7).await);
    }
}

#[tokio::test]
async fn program_input_opening_a_backup_ends_its_unused_yes() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let question = run.ask(&run.call, now).await;
        let id = question["request_id"].as_str().unwrap();
        run.approve(id, now + 1);
        let mut pending = run.call.clone();
        pending["target"]["start_id"] = json!("b".repeat(32));
        let pending_question = run.ask(&pending, now).await;
        let pending_id = pending_question["request_id"].as_str().unwrap();

        seed_sudo(&run.fixture);
        let sudo = sudo_params(fleet_agent_card_head("H", 1), "sudo -k");
        let ask_sudo = |rig: &Rig| {
            let UseAnswer::Reply(reply) = crate::secret_use::serve_on_machine(
                &rig.store,
                Some(MIGRATION_MACHINE),
                Some(&Principal::Reserved {
                    module_id: "aft".into(),
                }),
                &sudo,
                || now + 3,
            ) else {
                panic!("expected a sudo reply");
            };
            assert_eq!(reply["status"], "approval_required");
            reply["request_id"].as_str().unwrap().to_owned()
        };
        let sudo_id = ask_sudo(&run.fixture.rig);

        let open_saved = run.fixture.rig.snapshot_fixture("before-release");
        assert_released(run.ask(&run.call, now + 2).await, ORIGINAL_VALUE);
        let saved = open_saved();
        if fleet {
            saved
                .store
                .fleet_records_caught_up(MIGRATION_FLEET, 1)
                .unwrap();
        }
        let from_backup = run.ask_on(&saved, &run.call, now + 3).await;
        assert_eq!(from_backup["status"], "approval_required");
        assert_ne!(from_backup["request_id"], id);
        assert!(from_backup.get("value").is_none());
        let pending_from_backup = run.ask_on(&saved, &pending, now + 3).await;
        assert_eq!(pending_from_backup["status"], "approval_required");
        assert_ne!(pending_from_backup["request_id"], pending_id);
        assert_eq!(ask_sudo(&saved), sudo_id);
        assert!(matches!(
            saved
                .store
                .check_desktop_approval(
                    DesktopApprovalOp::Secret,
                    run.envelope(pending_id, now + 4),
                    None,
                    now + 4,
                )
                .unwrap(),
            DesktopApprovalCheck::Reply(_)
        ));
    }
}

#[tokio::test]
async fn program_input_last_read_retries_current_checks_after_concurrent_changes() {
    for fleet in [false, true] {
        for change in [
            "remove",
            "remove_with_alternate",
            "confirm",
            "edit",
            "switch",
        ] {
            let now = 1_000;
            let run = Run::new(fleet, now).await;
            run.ready();
            let question = run.ask(&run.call, now).await;
            let id = question["request_id"].as_str().unwrap();
            run.approve(id, now + 1);

            let store = &run.fixture.rig.store;
            let mut holds = store.test_hold_program_release_reads();
            let release = run.ask(&run.call, now + 3);
            tokio::pin!(release);
            let resume = tokio::select! {
                signal = holds.recv() => signal.unwrap(),
                _ = &mut release => panic!("the release did not wait for a full read"),
            };
            match change {
                "remove" => assert!(store
                    .remove_secret_program_place(run.owner(), PLACE_ID)
                    .unwrap()),
                "remove_with_alternate" => {
                    let alternate = run.path.with_file_name("another-archive-tool");
                    symlink(&run.path, &alternate).unwrap();
                    run.add_place(&alternate, &"0".repeat(32), now);
                    assert!(store
                        .remove_secret_program_place(run.owner(), PLACE_ID)
                        .unwrap());
                }
                "confirm" => run.confirm(&run.new_bytes(&run.path, b"new version"), now + 2),
                "edit" => {
                    run.edit_value("fixture-temporary-service-key");
                    run.edit_value(ORIGINAL_VALUE);
                }
                "switch" => run.enable(false),
                _ => unreachable!(),
            }
            drop(holds);
            resume.send(()).unwrap();
            let result = release.await;
            assert!(result.get("value").is_none());
            assert_eq!(
                run.count("SELECT count(*) FROM secret_program_spent_starts"),
                0
            );
            assert_eq!(
                run.count("SELECT count(*) FROM audit_log WHERE op='secret_local_release'"),
                0
            );
            match change {
                "remove" => assert_eq!(result["error"]["code"], "program_not_listed"),
                "confirm" => assert_eq!(result["error"]["code"], "program_stale"),
                "edit" | "remove_with_alternate" => {
                    assert_eq!(result["status"], "approval_required");
                    assert_ne!(result["request_id"], id);
                }
                "switch" => {
                    assert_eq!(result["error"]["code"], "secret_local_programs_disabled");
                    run.enable(true);
                    let retry = run.ask(&run.call, now + 4).await;
                    assert_eq!(retry["status"], "approval_required");
                    assert_ne!(retry["request_id"], id);
                }
                _ => unreachable!(),
            }
        }
    }
}

#[tokio::test]
async fn program_input_fleet_pause_during_release_read_keeps_the_approval_unspent() {
    for changed_file in [false, true] {
        let now = 1_000;
        let run = Run::new(true, now).await;
        run.ready();
        let question = run.ask(&run.call, now).await;
        let id = question["request_id"].as_str().unwrap();
        run.approve(id, now + 1);

        let store = &run.fixture.rig.store;
        let mut holds = store.test_hold_program_release_reads();
        let release = run.ask(&run.call, now + 2);
        tokio::pin!(release);
        let resume = tokio::select! {
            signal = holds.recv() => signal.unwrap(),
            _ = &mut release => panic!("the release did not wait for a full read"),
        };
        store.fleet_guard_watch_unsupported();
        drop(holds);
        resume.send(()).unwrap();
        assert_eq!(
            release.await,
            json!({"error":{"code":"grant_revocations_pending","class":"transient"}})
        );
        assert_eq!(run.count("SELECT count(*) FROM secret_filed_requests"), 1);
        assert_eq!(
            run.count(
                "SELECT count(*) FROM secret_program_open_starts WHERE approved_at_ms IS NOT NULL"
            ),
            1
        );
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_spent_starts"),
            0
        );
        assert_eq!(
            run.count("SELECT count(*) FROM audit_log WHERE op='secret_local_release'"),
            0
        );

        run.enable(false);
        let mut other_start = run.call.clone();
        other_start["target"]["start_id"] = json!("b".repeat(32));
        assert_eq!(
            run.ask(&other_start, now + 2).await["error"]["code"],
            "secret_local_programs_disabled"
        );
        run.enable(true);
        if changed_file {
            run.new_bytes(&run.path, b"changed during the pause");
        }
        store.fleet_records_caught_up(MIGRATION_FLEET, 1).unwrap();
        let retry = run.ask(&run.call, now + 3).await;
        if changed_file {
            assert_eq!(retry["error"]["code"], "program_changed");
            assert_eq!(
                run.count("SELECT count(*) FROM secret_program_spent_starts"),
                0
            );
        } else {
            assert_released(retry, ORIGINAL_VALUE);
            assert_start_used(run.ask(&run.call, now + 4).await);
        }
    }
}

#[tokio::test]
async fn program_input_release_keeps_approval_across_a_website_edit_and_an_unused_switch_change() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let question = run.ask(&run.call, now).await;
        let id = question["request_id"].as_str().unwrap();
        run.approve(id, now + 1);
        edit_and_restore_review_key(&run.fixture, "/other-repos");
        run.enable(false);
        run.enable(true);
        assert_released(run.ask(&run.call, now + 2).await, ORIGINAL_VALUE);
    }
}

#[tokio::test]
async fn program_input_requires_a_new_confirmation_and_new_yes_after_file_changes() {
    for fleet in [false, true] {
        for when in ["before", "during", "after"] {
            let now = 1_000;
            let run = Run::new(fleet, now).await;
            run.ready();
            let old = if when != "before" {
                Some(run.ask(&run.call, now).await)
            } else {
                None
            };
            if when == "after" {
                run.approve(
                    old.as_ref().unwrap()["request_id"].as_str().unwrap(),
                    now + 1,
                );
            }
            let updated = run.new_bytes(&run.path, b"another release");
            let refusal = run.ask(&run.call, now + 2).await;
            assert_eq!(refusal["error"]["code"], "program_changed");
            assert_eq!(
                run.count("SELECT count(*) FROM secret_program_open_starts"),
                0
            );
            assert_eq!(
                run.count("SELECT count(*) FROM audit_log WHERE op='secret_local_release'"),
                0
            );
            run.confirm(&updated, now + 3);
            let mut call = run.call.clone();
            call["target"]["sha256"] = json!(updated.sha256);
            let next = run.ask(&call, now + 4).await;
            assert_eq!(next["status"], "approval_required");
            if let Some(old) = old {
                assert_ne!(next["request_id"], old["request_id"]);
                assert!(matches!(
                    run.fixture
                        .rig
                        .store
                        .check_desktop_approval(
                            DesktopApprovalOp::Secret,
                            run.envelope(old["request_id"].as_str().unwrap(), now + 5),
                            None,
                            now + 5,
                        )
                        .unwrap(),
                    DesktopApprovalCheck::Reply(_)
                ));
            }
            run.approve(next["request_id"].as_str().unwrap(), now + 5);
            assert_released(run.ask(&call, now + 6).await, ORIGINAL_VALUE);
        }
    }
}

#[tokio::test]
async fn program_input_unchanged_confirmation_keeps_a_yes_but_a_round_trip_ends_it() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let store = &run.fixture.rig.store;
        let question = run.ask(&run.call, now).await;
        run.approve(question["request_id"].as_str().unwrap(), now);
        let first = store.list_secret_program_places(run.owner()).unwrap()[0]
            .confirmation_id
            .clone();
        let repeated = store
            .confirm_secret_program_place(run.owner(), PLACE_ID, &first, &run.file, now)
            .unwrap();
        assert!(!repeated.changed);
        assert_eq!(repeated.place.confirmation_id, first);
        assert_released(run.ask(&run.call, now).await, ORIGINAL_VALUE);

        let mut next = run.call.clone();
        next["target"]["start_id"] = json!("b".repeat(32));
        let question = run.ask(&next, now).await;
        let id = question["request_id"].as_str().unwrap();
        run.approve(id, now);
        let original = fs::read(&run.path).unwrap();
        run.confirm(&run.new_bytes(&run.path, b"other build"), now);
        fs::write(&run.path, original).unwrap();
        run.confirm(&run.file, now);
        assert_ne!(
            store.list_secret_program_places(run.owner()).unwrap()[0].confirmation_id,
            first
        );
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_open_starts"),
            0
        );
        let again = run.ask(&next, now).await;
        assert_eq!(again["status"], "approval_required");
        assert_ne!(again["request_id"], id);
    }
}

#[tokio::test]
async fn program_input_ends_on_expiry_key_deletion_and_an_unusable_value_edit() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let initial = run.ask(&run.call, now).await;
        run.approve(initial["request_id"].as_str().unwrap(), now);

        let now = initial["expires_at_ms"].as_i64().unwrap();
        let after_expiry = run.ask(&run.call, now).await;
        assert_eq!(after_expiry["status"], "approval_required");
        assert_ne!(after_expiry["request_id"], initial["request_id"]);
        run.approve(after_expiry["request_id"].as_str().unwrap(), now);
        let too_long = "x".repeat(credentials_core::agent_secret::MAX_PROGRAM_INPUT_KEY_BYTES + 1);
        run.edit_value(&too_long);
        let unusable = run.ask(&run.call, now).await;
        assert_eq!(unusable["error"]["code"], "program_value_unusable");
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_open_starts"),
            0
        );
        assert_eq!(run.count("SELECT count(*) FROM secret_program_places"), 1);

        run.edit_value(ORIGINAL_VALUE);
        let usable = run.ask(&run.call, now).await;
        assert_eq!(usable["status"], "approval_required");
        assert_ne!(usable["request_id"], after_expiry["request_id"]);
        run.approve(usable["request_id"].as_str().unwrap(), now);
        assert_released(run.ask(&run.call, now).await, ORIGINAL_VALUE);

        let mut next = run.call.clone();
        next["target"]["start_id"] = json!("b".repeat(32));
        let last = run.ask(&next, now).await;
        run.approve(last["request_id"].as_str().unwrap(), now);
        assert_eq!(
            run.fixture
                .rig
                .store
                .secret_operator_delete_audited(KEY_NAME, "fixture")
                .unwrap(),
            json!({"status":"deleted"})
        );
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_open_starts"),
            0
        );
        assert_eq!(run.ask(&next, now).await["error"]["code"], "not_found");
    }
}

#[tokio::test]
async fn program_input_link_move_ends_yes_even_when_the_new_file_has_the_same_bytes() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let store = &run.fixture.rig.store;
        assert!(store
            .remove_secret_program_place(run.owner(), PLACE_ID)
            .unwrap());
        let link = run.path.with_file_name("chosen-archive-tool");
        symlink(&run.path, &link).unwrap();
        run.add_place(&link, PLACE_ID, now);
        let mut call = run.call.clone();
        call["target"]["written"] = json!(link);
        let question = run.ask(&call, now).await;
        run.approve(question["request_id"].as_str().unwrap(), now + 1);

        let updated = run.new_bytes(&run.path.with_file_name("archive-next"), b"");
        assert_eq!(updated.sha256, run.file.sha256);
        fs::remove_file(&link).unwrap();
        symlink(&updated.file, &link).unwrap();
        let stale = run.ask(&call, now + 2).await;
        assert_eq!(stale["error"]["code"], "program_stale");
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_open_starts"),
            0
        );
        call["target"]["program"] = json!(updated.file);
        let changed = run.ask(&call, now + 3).await;
        assert_eq!(changed["error"]["code"], "program_changed");
        run.confirm(&updated, now + 4);
        let next = run.ask(&call, now + 5).await;
        assert_eq!(next["status"], "approval_required");
        assert_ne!(next["request_id"], question["request_id"]);
        run.approve(next["request_id"].as_str().unwrap(), now + 6);
        assert_released(run.ask(&call, now + 7).await, ORIGINAL_VALUE);
    }
}

/// Code Tools notes each start before it asks, and ends the noted ones after its own restart.
#[tokio::test]
async fn program_input_cancel_ends_an_open_request_after_code_tools_restarted() {
    let mut fuller = json!(fleet_agent_card_head("H", 1));
    fuller["workdir"] = json!("/work/other");
    for bound in [
        None,
        Some(json!(fleet_agent_card_head("H", 2))),
        Some(fuller),
    ] {
        let now = 1_000;
        let run = Run::new(true, now).await;
        run.ready();
        // A start that never asked isn't noted without its exact route.
        assert_eq!(
            run.cancel_on(&run.call, bound.as_ref(), now),
            json!({"status":"not_open"})
        );
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_spent_starts"),
            0
        );

        assert_eq!(run.ask(&run.call, now).await["status"], "approval_required");
        assert_eq!(
            run.cancel_on(&run.call, bound.as_ref(), now),
            json!({"status":"cancelled"}),
            "{bound:?}"
        );
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_open_starts"),
            0
        );
        assert_start_used(run.ask(&run.call, now).await);
    }
}

#[tokio::test]
async fn program_input_cancel_only_ends_its_bound_scope_and_epoch() {
    for fleet in [false, true] {
        let now = 1_000;
        let run = Run::new(fleet, now).await;
        run.ready();
        let question = run.ask(&run.call, now).await;
        let id = question["request_id"].as_str().unwrap();
        run.approve(id, now);

        for stamp in [
            fleet_agent_card_head("other", 1),
            fleet_agent_card_head("H", 2),
        ] {
            let mut other = run.call.clone();
            other["stamp"] = json!(stamp);
            if stamp.scope_ref != "H" {
                assert_eq!(
                    run.cancel(&run.call, &other["stamp"], now),
                    json!({"status":"not_open"}),
                    "another Fonso's route"
                );
            }
            assert_eq!(
                run.cancel(&other, &other["stamp"], now),
                json!({"status":"not_open"})
            );
            assert_start_used(run.ask(&other, now).await);
            assert_eq!(run.count("SELECT count(*) FROM secret_program_open_starts WHERE approved_at_ms IS NOT NULL"), 1);
        }

        assert_eq!(
            run.cancel(&run.call, &run.call["stamp"], now),
            json!({"status":"cancelled"})
        );
        assert_eq!(
            run.cancel(&run.call, &run.call["stamp"], now),
            json!({"status":"not_open"})
        );
        assert_start_used(run.ask(&run.call, now).await);
        assert_eq!(
            run.count("SELECT count(*) FROM secret_program_open_starts"),
            0
        );
        assert_eq!(
            run.count("SELECT count(*) FROM audit_log WHERE op='secret_local_release'"),
            0
        );
        assert_eq!(
            run.count("SELECT count(*) FROM secret_decline_cooldowns"),
            0
        );

        let mut next = run.call.clone();
        next["target"]["start_id"] = json!("b".repeat(32));
        let next_question = run.ask(&next, now).await;
        assert_eq!(next_question["status"], "approval_required");
        assert_ne!(next_question["request_id"], id);
        run.approve(next_question["request_id"].as_str().unwrap(), now);
        assert_released(run.ask(&next, now).await, ORIGINAL_VALUE);
    }
}

#[tokio::test]
async fn program_input_cancel_withdraws_vault_cards_even_after_an_answer() {
    crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(Some(1_000));
    for stage in ["unsent", "open", "answered"] {
        let now = 1_000;
        let run = Run::new(true, now).await;
        run.ready();
        let f = &run.fixture;
        f.answer(FILINGS, card_reply("stopped-run-card"));
        f.answer(WITHDRAW, card_reply("stopped-run-card"));
        let question = run.ask(&run.call, now).await;
        let id = question["request_id"].as_str().unwrap();
        if stage != "unsent" {
            fleet_agent_card_pass(f, &mut Some(0)).await;
            assert_eq!(f.requests(FILINGS).len(), 1);
        }
        if stage == "answered" {
            run.approve(id, now);
            f.rig
                .db()
                .execute(
                    "UPDATE secret_agent_cards SET settled_card_id=card_id WHERE request_id=?1",
                    [id],
                )
                .unwrap();
        }
        assert_eq!(
            run.cancel(&run.call, &run.call["stamp"], now),
            json!({"status":"cancelled"})
        );
        if stage == "open" {
            let sent = f.requests(FILINGS);
            f.rig.store.apply_agent_card_record(&json!({
                "kind":"secret_use", "state":"answered", "elicitation_id":"stopped-run-card",
                "answered_choice_id":"decline", "secret_use":sent[0]["secret_use"],
            }), now).unwrap();
            assert_eq!(
                run.count("SELECT count(*) FROM secret_decline_cooldowns"),
                0
            );
        }
        fleet_agent_card_pass(f, &mut Some(0)).await;
        if stage == "unsent" {
            assert!(f.requests(FILINGS).is_empty());
            assert!(f.requests(WITHDRAW).is_empty());
        } else {
            assert_eq!(
                f.requests(WITHDRAW),
                [json!({"elicitation_id":"stopped-run-card"})]
            );
        }
        if stage != "answered" {
            assert!(matches!(
                f.rig
                    .store
                    .check_desktop_approval(
                        DesktopApprovalOp::Secret,
                        run.envelope(id, now),
                        None,
                        now,
                    )
                    .unwrap(),
                DesktopApprovalCheck::Reply(_)
            ));
        }
        assert_start_used(run.ask(&run.call, now).await);
    }
    crate::secret_phone::APPROVAL_TEST_CLOCK_MS.set(None);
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

#[tokio::test]
async fn program_input_first_website_keeps_places_and_requests_but_a_new_value_ends_requests() {
    use credentials_core::{
        admin_approval::ApprovalContext,
        admin_ops::{apply, AdminOpBody, SecretPutBody},
        agent_secret::{deposit_plaintext, SecretMaterial},
    };

    for approved in [false, true] {
        let now = 1_000;
        let run = Run::with_legacy_key(false, now, |fixture| {
            let store = &fixture.rig.store;
            store
                .set_secret_local_programs_audited(
                    true,
                    AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
                )
                .unwrap();
            let material = SecretMaterial::ApiKey(ORIGINAL_VALUE.as_bytes().to_vec().into());
            apply(
                store,
                AdminOpBody::SecretPut(SecretPutBody::programs_only(
                    KEY_NAME.into(),
                    BASE64_URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose()),
                    None,
                )),
                "fixture",
                ApprovalContext::Exempt,
            )
            .unwrap();
        })
        .await;
        run.ready();
        let store = &run.fixture.rig.store;
        let first = run.ask(&run.call, now).await;
        let id = first["request_id"].as_str().unwrap();
        if approved {
            run.approve(id, now + 1);
        }
        let places = store.list_secret_program_places(run.owner()).unwrap();
        assert_eq!(places.len(), 1);

        run.edit(
            Some(&json!({"host":"x.test", "location":"authorization_bearer"})),
            None,
        );
        assert_eq!(
            store.list_secret_program_places(run.owner()).unwrap(),
            places
        );
        if !approved {
            assert_eq!(run.ask(&run.call, now + 2).await["request_id"], id);
            run.approve(id, now + 3);
        }
        assert_released(run.ask(&run.call, now + 4).await, ORIGINAL_VALUE);

        let mut next = run.call.clone();
        next["target"]["start_id"] = json!("b".repeat(32));
        let next_question = run.ask(&next, now + 5).await;
        let old_id = next_question["request_id"].as_str().unwrap();
        if approved {
            run.approve(old_id, now + 6);
        }
        run.edit_value("fixture-replacement-key");
        let replacement = run.ask(&next, now + 7).await;
        assert_eq!(replacement["status"], "approval_required");
        assert_ne!(replacement["request_id"], old_id);
        run.approve(replacement["request_id"].as_str().unwrap(), now + 8);
        assert_released(run.ask(&next, now + 9).await, "fixture-replacement-key");
    }
}
