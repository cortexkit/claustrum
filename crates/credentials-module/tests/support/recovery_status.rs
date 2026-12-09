use super::*;
use crate::recovery_status_route::{DISCARD, STATUS};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt::Write as _};

const DISCARD_PROMPT: &str = "Discard this vault's unfinished recovery key change";
const REPLACE_PROMPT: &str = "Replace this vault's unreadable recovery key";
const FIXED_OPENED: i64 = 1_800_000_000_000;
const FIXED_KEPT: i64 = 1_800_000_000_001;
const SAMPLE_KEY_ID: &str = "00000000000000000000000000000002";

async fn request(rig: &Rig, method: &str, params: Value) -> mpsc::Receiver<Frame> {
    rig.dispatch(method, DESKTOP, 1, params).await
}

fn stage_replacement(rig: &Rig) -> RecoveryKey {
    let pending = RecoveryKey::new([10; 32]);
    rig.store
        .stage_recovery_key(RecoveryChange::Replaced, &pending)
        .unwrap();
    rig.store
        .publish_recovery_wrap(rig.dir(), &pending)
        .unwrap();
    pending
}

#[tokio::test]
async fn status_uses_the_newest_matching_keep_audit_row_and_stable_open_time() {
    let before_open = crate::read_surface::now_ms();
    let rig = Rig::new(ConfirmHooks::default());
    let after_open = crate::read_surface::now_ms();
    let id = rig.seed_key();
    sql(
        rig.dir(),
        "UPDATE audit_log SET ts_ms = 31 WHERE op = 'recovery_key_created'",
    );
    sql(rig.dir(), "INSERT INTO audit_log \
        (seq, ts_ms, op, credential_id, payload_hash, actor, alarm, prev_mac, entry_mac, alarm_reason) \
        SELECT seq + 1, ts_ms + 1, op, credential_id, \
        '00000000000000000000000000000003', actor, alarm, prev_mac, entry_mac, alarm_reason \
        FROM audit_log WHERE op = 'recovery_key_created'");
    let report = result(request(&rig, STATUS, json!({})).await, 1).await;
    assert_eq!(report["recovery_key_id"], id);
    assert_eq!(report["kept_at_ms"], 31);
    assert!((before_open..=after_open).contains(&report["vault_opened_at_ms"].as_i64().unwrap()));

    sql(
        rig.dir(),
        "DELETE FROM audit_log WHERE op = 'recovery_key_created' AND ts_ms = 31",
    );
    rig.bind(DESKTOP, 2, Some("alfonso-desktop"));
    let next = result(rig.dispatch(STATUS, DESKTOP, 2, json!({})).await, 2).await;
    assert_eq!(next["recovery_key_id"], id);
    assert!(next["kept_at_ms"].is_null());
    assert_eq!(next["vault_opened_at_ms"], report["vault_opened_at_ms"]);
}

#[tokio::test]
async fn discard_restores_the_confirmed_wrap_and_audits_atomically() {
    let rig = Rig::new(ConfirmHooks::default());
    let old = rig.seed_key();
    let old_key = RecoveryKey::new([42; 32]);
    let pending = stage_replacement(&rig);
    assert_wrap_opens(&rig, &pending);
    let before = rig.store.audit_tip().unwrap();
    let mut prompts = rig.prompts();
    sql(
        rig.dir(),
        "CREATE TRIGGER reject_discard_audit BEFORE INSERT ON audit_log \
        WHEN NEW.op = 'recovery_key_change_discarded' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
    );
    let mut refused = request(&rig, DISCARD, json!({})).await;
    approve(expect_prompt(&mut prompts, &mut refused, DISCARD_PROMPT, 1).await);
    assert_refusal(result(refused, 1).await, "store_error", "transient");
    rig.assert_status(Some(&old), true);
    assert_eq!(rig.store.audit_tip().unwrap(), before);

    sql(rig.dir(), "DROP TRIGGER reject_discard_audit");
    rig.surface.update_recovery_health_details(
        None,
        Some(RecoveryHealError::UnopenablePending.health_detail()),
        false,
    );
    let mut accepted = request(&rig, DISCARD, json!({})).await;
    approve(expect_prompt(&mut prompts, &mut accepted, DISCARD_PROMPT, 1).await);
    let report = result(accepted, 1).await;
    assert_eq!(
        report,
        result(request(&rig, STATUS, json!({})).await, 1).await
    );
    assert_eq!(report["recovery_key_id"], old);
    assert_eq!(report["recovery_change_pending"], false);
    assert_wrap_opens(&rig, &old_key);
    assert!(!rig.health().contains("recovery maintenance failed"));
    let audit = rig.store.read_audit(None).unwrap();
    let discarded: Vec<_> = audit
        .iter()
        .filter(|row| row.op == "recovery_key_change_discarded")
        .collect();
    assert_eq!(discarded.len(), 1);
    assert_eq!(discarded[0].actor, "operator_app:alfonso-desktop");
    assert!(discarded[0].payload_hash.is_none());
    assert_eq!(
        report["kept_at_ms"],
        audit
            .iter()
            .find(|row| row.op == "recovery_key_created")
            .unwrap()
            .ts_ms
    );
}

#[tokio::test]
async fn discard_succeeds_without_writing_if_another_change_already_removed_pending() {
    let rig = Rig::new(ConfirmHooks::default());
    let old = rig.seed_key();
    stage_replacement(&rig);
    let mut prompts = rig.prompts();
    let mut discard = request(&rig, DISCARD, json!({})).await;
    let answer = expect_prompt(&mut prompts, &mut discard, DISCARD_PROMPT, 1).await;
    rig.store.repair_pending_recovery_change(rig.dir()).unwrap();
    let audit = rig.store.read_audit(None).unwrap();
    assert_eq!(audit.last().unwrap().op, "recovery_key_change_discarded");
    assert_eq!(audit.last().unwrap().actor, "offline-cli");
    let tip = rig.store.audit_tip().unwrap();
    let wrap = wrap_path(rig.dir(), &master_key());
    let before = fs::read(&wrap).unwrap();
    approve(answer);
    let report = result(discard, 1).await;
    assert_eq!(report["recovery_key_id"], old);
    assert_eq!(report["recovery_change_pending"], false);
    assert_eq!(rig.store.audit_tip().unwrap(), tip);
    assert!(fs::read(wrap).unwrap() == before);
}

#[tokio::test]
async fn discard_does_not_write_if_its_route_retires_during_approval() {
    let rig = Rig::new(ConfirmHooks::default());
    rig.seed_key();
    let pending = stage_replacement(&rig);
    let mut prompts = rig.prompts();
    let mut discard = request(&rig, DISCARD, json!({})).await;
    let answer = expect_prompt(&mut prompts, &mut discard, DISCARD_PROMPT, 1).await;
    let tip = rig.store.audit_tip().unwrap();
    rig.bind(DESKTOP, 2, Some("alfonso-desktop"));
    approve(answer);
    assert!(discard.recv().await.is_none());
    assert!(rig.store.has_pending_recovery_key().unwrap());
    assert_eq!(rig.store.audit_tip().unwrap(), tip);
    assert_wrap_opens(&rig, &pending);
}

#[derive(Default)]
struct Samples(BTreeMap<String, Vec<u8>>);

impl Samples {
    fn record(&mut self, name: &str, body: Vec<u8>) {
        assert!(self.0.insert(format!("{name}.json"), body).is_none());
    }

    fn report(&mut self, name: &str, frame: Frame, opened_at: i64, kept_at: Option<i64>) {
        assert_eq!(frame.header.ty, FrameType::Response);
        let mut body: Value = serde_json::from_slice(&frame.body).unwrap();
        let report = &mut body["result"];
        assert_eq!(report["vault_opened_at_ms"], opened_at);
        assert_eq!(report["kept_at_ms"], json!(kept_at));
        report["vault_opened_at_ms"] = json!(FIXED_OPENED);
        if kept_at.is_some() {
            report["kept_at_ms"] = json!(FIXED_KEPT);
        }
        self.record(name, serde_json::to_vec(&body).unwrap());
    }

    async fn refusal(
        &mut self,
        op: &str,
        code: &str,
        class: &str,
        mut expected: Value,
        rx: mpsc::Receiver<Frame>,
    ) {
        let frame = reply(rx, DESKTOP, 1).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        expected["code"] = json!(code);
        expected["class"] = json!(class);
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body, json!({"result":{"error":expected}}));
        self.record(&format!("{op}.{code}"), frame.body);
    }

    fn pin(self) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/recovery-status-desktop-v1");
        let emit = std::env::var("CK_EMIT_RECOVERY_STATUS_FIXTURES").as_deref() == Ok("1");
        let compare_or_emit = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            if emit {
                if fs::read(&path).ok().as_deref() != Some(bytes) {
                    fs::write(path, bytes).unwrap();
                }
            } else {
                let pinned = fs::read(&path).unwrap_or_else(|error| panic!("read {name}: {error}"));
                assert!(pinned == bytes, "fixture bytes changed: {name}");
            }
        };
        let mut sums = String::new();
        for (name, bytes) in self.0 {
            writeln!(sums, "{:x}  {name}", Sha256::digest(&bytes)).unwrap();
            compare_or_emit(&name, &bytes);
        }
        compare_or_emit("SHA256SUMS", sums.as_bytes());
    }
}

async fn capture_admission(samples: &mut Samples, rig: &Rig) {
    rig.bind(2, 1, None);
    for (op, method) in [("status", STATUS), ("discard", DISCARD)] {
        let malformed = json!({"unexpected":true});
        let denied = reply(rig.dispatch(method, 2, 1, malformed.clone()).await, 2, 1).await;
        assert_operator_carrier_required(denied.header.ty, &denied.body, method);
        samples.record(&format!("{op}.operator_carrier_required"), denied.body);
        samples
            .refusal(
                op,
                "not_found",
                "permanent",
                json!({}),
                request(rig, method, json!({"enrollment_token":null})).await,
            )
            .await;
        samples
            .refusal(
                op,
                "invalid_params",
                "permanent",
                json!({}),
                request(rig, method, malformed).await,
            )
            .await;
        for params in [json!(null), json!([])] {
            assert_refusal(
                result(request(rig, method, params).await, 1).await,
                "invalid_params",
                "permanent",
            );
        }
        samples.record(
            &format!("{op}.request"),
            serde_json::to_vec(&json!({"method":method,"params":{}})).unwrap(),
        );
    }
}

async fn capture_approval_refusals(
    samples: &mut Samples,
    rig: &Rig,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
) {
    for (code, class, provider_code, reason) in [
        (
            "approval_declined",
            "permanent",
            "operator_declined",
            "person",
        ),
        (
            "approval_unavailable",
            "transient",
            "operator_presence_unavailable",
            "no_presence",
        ),
    ] {
        let mut denied = request(rig, DISCARD, json!({})).await;
        let answer = expect_prompt(prompts, &mut denied, DISCARD_PROMPT, 1).await;
        let error = serde_json::from_value(
            json!({"code":provider_code,"message":"test refusal","detail":{"reason":reason}}),
        )
        .unwrap();
        assert!(answer
            .send(Err(desktop_confirm::ConfirmFailure::Refused(error)))
            .is_ok());
        samples
            .refusal("discard", code, class, json!({"reason":reason}), denied)
            .await;
        assert!(rig.store.has_pending_recovery_key().unwrap());
    }
}

async fn capture_fenced_discard(samples: &mut Samples) {
    let rig = Rig::new(ConfirmHooks::default());
    rig.seed_key();
    let pending = stage_replacement(&rig);
    let mut prompts = rig.prompts();
    let mut discard = request(&rig, DISCARD, json!({})).await;
    let answer = expect_prompt(&mut prompts, &mut discard, DISCARD_PROMPT, 1).await;
    let tip = rig.store.audit_tip().unwrap();
    let wrap = wrap_path(rig.dir(), &master_key());
    let before = fs::read(&wrap).unwrap();
    sql(
        rig.dir(),
        "UPDATE cortexkit_fence SET epoch = epoch + 1 WHERE id = 0",
    );
    assert!(
        !rig.store.is_fenced_out(),
        "the old writer has not observed the new lease yet"
    );
    approve(answer);
    samples
        .refusal(
            "discard",
            "recovery_change_unfinished",
            "transient",
            json!({}),
            discard,
        )
        .await;
    assert!(rig.store.is_fenced_out());
    assert!(rig.store.has_pending_recovery_key().unwrap());
    assert_eq!(rig.store.audit_tip().unwrap(), tip);
    assert!(fs::read(wrap).unwrap() == before);
    assert_wrap_opens(&rig, &pending);
}

async fn capture_unreadable_replace(
    samples: &mut Samples,
    rig: &Rig,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
) {
    let stale = rig.prepare(true, prompts).await;
    damage_confirmed_row(rig.dir());
    samples.report(
        "status.unreadable",
        reply(request(rig, STATUS, json!({})).await, DESKTOP, 1).await,
        rig.store.opened_at_ms(),
        None,
    );
    samples
        .refusal(
            "unreadable-replace",
            "recovery_key_changed",
            "permanent",
            json!({}),
            request(rig, CONFIRM, params(&stale)).await,
        )
        .await;

    let mut replies = request(rig, PREPARE, json!({"replace":true})).await;
    let (prompt, answer) = tokio::select! {
        prompt = prompts.recv() => prompt.unwrap(),
        _ = replies.recv() => panic!("the route finished without an approval prompt"),
    };
    let prompt = serde_json::to_vec(&prompt).unwrap();
    assert_eq!(
        prompt,
        serde_json::to_vec(&OperatorConfirmRequest::new(REPLACE_PROMPT, DESKTOP, 1)).unwrap()
    );
    samples.record("unreadable-replace.prompt", prompt);
    approve(answer);
    let mut prepared = result(replies, 1).await;
    assert!(confirm_ids(&params(&prepared)).is_some());
    assert!(prepared["expires_at_ms"].as_u64().is_some());
    let key = opened_key(&mut prepared);
    let mut confirmed = rig.confirm(&prepared).await;
    assert_eq!(confirmed, json!({"recovery_key_id": recovery_key_id(&key)}));
    assert_wrap_opens(rig, &key);
    prepared["request_id"] = json!("00000000000000000000000000000001");
    prepared["recovery_key_id"] = json!(SAMPLE_KEY_ID);
    prepared["words"] = json!("<recovery-words>");
    prepared["expires_at_ms"] = json!(1_800_000_600_000_u64);
    confirmed["recovery_key_id"] = json!(SAMPLE_KEY_ID);
    for (name, body) in [
        ("unreadable-replace.prepare", prepared),
        ("unreadable-replace.confirm", confirmed),
    ] {
        samples.record(name, serde_json::to_vec(&json!({"result":body})).unwrap());
    }
}

#[tokio::test]
async fn desktop_recovery_status_samples_match_the_handlers() {
    let mut samples = Samples::default();
    let rig = Rig::new(ConfirmHooks::default());
    let opened = rig.store.opened_at_ms();
    capture_admission(&mut samples, &rig).await;
    let status = || async { reply(request(&rig, STATUS, json!({})).await, DESKTOP, 1).await };
    samples.report("status.no-key", status().await, opened, None);
    samples
        .refusal(
            "discard",
            "no_recovery_change",
            "permanent",
            json!({}),
            request(&rig, DISCARD, json!({})).await,
        )
        .await;

    let kept_id = rig.seed_key();
    let kept = rig.store.read_audit(None).unwrap().last().unwrap().ts_ms;
    let fleet = rig.admin.fleet_recovery();
    assert_ne!(kept_id, SAMPLE_KEY_ID);
    fleet.set_for_test(Some(SAMPLE_KEY_ID), false);
    samples.report("status.kept", status().await, opened, Some(kept));
    samples.report(
        "status.this-computer-differs",
        status().await,
        opened,
        Some(kept),
    );
    fleet.set_for_test(Some(&kept_id), false);
    samples.report("status.kept-agreeing", status().await, opened, Some(kept));
    fleet.set_for_test(None, true);
    samples.report("status.fleet-conflict", status().await, opened, Some(kept));
    fleet.set_for_test(None, false);

    stage_replacement(&rig);
    samples.report("status.pending", status().await, opened, Some(kept));
    sql(
        rig.dir(),
        "ALTER TABLE vault_secrets RENAME TO unavailable_vault_secrets",
    );
    for (op, method) in [("status", STATUS), ("discard", DISCARD)] {
        samples
            .refusal(
                op,
                "store_error",
                "transient",
                json!({}),
                request(&rig, method, json!({})).await,
            )
            .await;
    }
    sql(
        rig.dir(),
        "ALTER TABLE unavailable_vault_secrets RENAME TO vault_secrets",
    );

    let mut prompts = rig.prompts();
    capture_approval_refusals(&mut samples, &rig, &mut prompts).await;
    let mut discarded = request(&rig, DISCARD, json!({})).await;
    approve(expect_prompt(&mut prompts, &mut discarded, DISCARD_PROMPT, 1).await);
    samples.report(
        "discard.success",
        reply(discarded, DESKTOP, 1).await,
        opened,
        Some(kept),
    );

    capture_unreadable_replace(&mut samples, &rig, &mut prompts).await;
    capture_fenced_discard(&mut samples).await;
    samples.pin();
}
