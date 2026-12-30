use super::*;
use crate::{
    federation::outbound::RegistrationClaims,
    operator_confirmation::{confirmed, refused},
    secret_phone::APPROVAL_TEST_CLOCK_MS,
};
use credentials_core::{
    agent_secret::{self, SecretMaterial, SecretScope},
    fleet_record_guard::with_fixed_ids,
    key::{MasterKey, MASTER_KEY_LEN},
};
use rusqlite::params;
use subc_protocol::{error_codes::OPERATOR_DECLINED, Frame, FrameType};
use tokio::sync::mpsc;

#[path = "secret_card_day_samples.rs"]
mod card_day_samples;

const SET: &str = "desktop-fleet-local-v1.1";
const NOW: i64 = 1_766_000_000_000;
const INCARNATION: &str = "d35c0000000000000000000000000001";

fn pin_secret_incarnation(rig: &Rig) {
    let key = MasterKey::from_bytes([crate::operator_op_tests::SEED; MASTER_KEY_LEN]);
    let scope = SecretScope::ApiKey {
        host: "x.test".into(),
        path_prefix: Some("/repos".into()),
        location: "authorization_bearer".into(),
    };
    let material = SecretMaterial::ApiKey(credentials_core::secret::Secret::new(
        b"fixture-key".to_vec(),
    ));
    let sealed = agent_secret::seal(&key, INCARNATION, "review-key", &scope, &material).unwrap();
    let mut conn = rig.db();
    let tx = conn.transaction().unwrap();
    credentials_core::test_support::secret_fixtures::pin_incarnation(
        &tx,
        "review-key",
        INCARNATION,
        Some(&sealed),
    )
    .unwrap();
    tx.commit().unwrap();
}

/// Replace the random part of the handler's request id before the filing pass sends it.
/// The test counter fixes alternative record ids, but not agent-card request ids.
fn pin_request_id(rig: &Rig, scope_ref: &str, serial: u8) {
    let mut conn = rig.db();
    let tx = conn.transaction().unwrap();
    tx.execute_batch("PRAGMA defer_foreign_keys = ON").unwrap();
    let (drawn, bytes, body): (String, Vec<u8>, Vec<u8>) = tx
        .query_row(
            "SELECT c.request_id, f.statement_bytes, c.request_body FROM secret_agent_cards c
             JOIN secret_filed_requests f USING(request_id)
             WHERE c.asking_ref=?1 AND c.active=1 AND c.attempts=0",
            [scope_ref],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let fixed = format!("{}{:016}", &drawn[..10], serial);
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement["request_id"], drawn);
    statement["request_id"] = json!(fixed);
    let bytes = serde_json::to_vec(&statement).unwrap();
    let encoded = BASE64_URL_SAFE_NO_PAD.encode(&bytes);
    let mut body: Value = serde_json::from_slice(&body).unwrap();
    if body["kind"] == "grant" {
        body["grant"]["local_statement_b64url"] = json!(encoded);
    } else {
        assert_eq!(body["kind"], "secret_use");
        body["dedup_key"] = json!(fixed);
        body["secret_use"]["items"][0]["request_id"] = json!(fixed);
        body["secret_use"]["items"][0]["statement_b64url"] = json!(encoded);
    }
    tx.execute(
        "UPDATE secret_filed_requests SET request_id=?1, statement_bytes=?2, statement_sha256=?3
         WHERE request_id=?4",
        params![fixed, bytes, sha256_hex(&bytes), drawn],
    )
    .unwrap();
    tx.execute(
        "UPDATE secret_prepared_records SET request_id=?1 WHERE request_id=?2",
        params![fixed, drawn],
    )
    .unwrap();
    tx.execute(
        "UPDATE secret_agent_cards SET request_id=?1, request_body=?2 WHERE request_id=?3",
        params![fixed, serde_json::to_vec(&body).unwrap(), drawn],
    )
    .unwrap();
    tx.commit().unwrap();
}

fn request_id(card: &Value) -> String {
    serde_json::from_slice::<Value>(&statement(card)).unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn exchange(method: &str, params: &Value, reply: Value) -> Value {
    json!({"request":{"method":method, "params":params}, "reply":reply})
}

fn cingulate_call(method: &str, params: &Value) -> Value {
    json!({"target":"cingulate", "method":method, "params":params})
}

async fn file_card(t: &mut Answers, stamp: &ScopeStamp, serial: u8, kind: &str) -> (Value, Value) {
    let params = review_key_params(stamp, "scope");
    let filings = t.filings();
    let reply = with_fixed_ids(u128::from(serial) << 16, || t.use_reply(&params, NOW));
    waits_for_card(&t.f, &reply);
    // This published set is for Desktop, which reads only the status of a use. The members
    // that name the card are recorded in the `secret-use-fleet` samples.
    let reply = json!({"status":reply["status"]});
    pin_request_id(&t.f.rig, &stamp.scope_ref, serial);
    t.pass().await;
    assert_eq!(t.filings(), filings + 1);
    let card = t.f.requests(FILINGS).pop().unwrap();
    assert_eq!(card["kind"], kind);
    match kind {
        "grant" => {
            assert_eq!(card["grant"]["alternatives"].as_array().unwrap().len(), 2);
            assert_eq!(card["grant"]["local_choices"], json!(["once", "session"]));
        }
        "secret_use" => assert_eq!(
            card["secret_use"]["items"][0]["request_id"],
            request_id(&card)
        ),
        _ => unreachable!(),
    }
    let mut filing = cingulate_call(FILINGS, &card);
    filing["caller"] = json!("reserved:claustrum");
    (
        card,
        json!({"use":exchange("secret.use", &params, reply), "filing":filing}),
    )
}

async fn late_answer(t: &mut Answers, card: &Value) -> Value {
    let id = request_id(card);
    let elicitation = card_id(card);
    let before = vault_after(&t.f.rig, &id);
    assert_eq!(before["grant_count"], 0, "the once grant was spent");
    assert_eq!(before["card"]["card_id"], elicitation);
    let signed = envelope(card, "session", NOW, &t.fingerprint(), &t.device);
    let record = local_answer(&elicitation, "session", &signed);
    t.feed(vec![record.clone()]).await;
    let cursor = t.f.rig.store.access_answers_cursor().unwrap();
    assert_eq!(cursor, t.cursor);
    let pending = t.count("SELECT count(*) FROM secret_pending_answers");
    assert_eq!(pending, 0, "a late record must not queue a grant");
    t.f.rig
        .store
        .settle_fleet_card_answers(&t.keys(), NOW)
        .unwrap();
    let after = vault_after(&t.f.rig, &id);
    let grants_added =
        after["grant_count"].as_i64().unwrap() - before["grant_count"].as_i64().unwrap();
    assert_eq!(grants_added, 0);
    assert_eq!(after["card"]["active"], false);
    assert_eq!(after["card"]["settled_card_id"], elicitation);
    let withdrawals = t.f.requests(WITHDRAW);
    assert!(
        withdrawals.is_empty(),
        "an answered card needs no withdrawal"
    );
    let mut feed = last_feed(t, json!({"cursor":cursor, "records":[record]}));
    feed["outcome"] =
        json!({"stored_cursor":cursor,"pending_answer_count":pending,"grants_added":grants_added});
    json!({"feed":feed, "withdrawals":withdrawals, "vault_after":after})
}

async fn withdraw_unanswered(t: &mut Answers, card: &Value) -> Value {
    let id = request_id(card);
    let cursor = t.f.rig.store.access_answers_cursor().unwrap();
    let previous = t.f.requests(WITHDRAW).len();
    t.pass().await;
    let calls = t.f.requests(WITHDRAW);
    assert_eq!(
        &calls[previous..],
        &[json!({"elicitation_id":card_id(card)})]
    );
    let after = vault_after(&t.f.rig, &id);
    assert_eq!(
        after["card"],
        json!({"active":false, "card_id":null, "settled_card_id":null})
    );
    json!({"feed":last_feed(t, json!({"cursor":cursor, "records":[]})),
        "withdrawal":cingulate_call(WITHDRAW, calls.last().unwrap()), "vault_after":after})
}

fn last_feed(t: &Answers, expected: Value) -> Value {
    let feed =
        t.f.stand
            .routed_replies()
            .into_iter()
            .rev()
            .find(|response| response.target == "cingulate" && response.method == ANSWERS)
            .unwrap();
    assert_eq!(feed.body, expected);
    assert_eq!(feed.body["cursor"].as_i64(), t.ack);
    json!({"target":feed.target, "request":{"method":feed.method,
        "params":t.f.requests(ANSWERS).pop().unwrap()}, "reply":feed.body})
}

#[tokio::test]
async fn desktop_fleet_local_samples_are_pinned() {
    APPROVAL_TEST_CLOCK_MS.set(Some(NOW));
    let mut t = Answers::with_machine(SAMPLE_MACHINE).await;
    let rig = Arc::clone(&t.f.rig);
    pin_secret_incarnation(&rig);
    rig.store
        .set_federation_self_member_audited(
            SAMPLE_MEMBER,
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    rig.store
        .set_secret_desktop_confirm_audited(true, AuditCtx::admin(AuditOp::SecretDesktopConfirmSet))
        .unwrap();
    let mut subc = ScriptedSubc::attach(&rig);

    let home = subc
        .call_without_confirm(&rig, "secret.home", &json!({}))
        .await;
    let fingerprint = SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap();
    assert_eq!(
        home["reply"],
        json!({"result":{"home":true, "home_member_id":null, "mode":"fleet",
        "desktop_approval":{"mode":"confirm","device_fingerprint":fingerprint}}})
    );

    let (head, filed) = file_card(&mut t, &fleet_agent_card_head("H", 1), 1, "grant").await;
    let (_, record, _) = alternative(&head, 0);
    let record: Value = serde_json::from_slice(&record).unwrap();
    assert_distinct_computer_ids(
        &decoded(&head["grant"]["local_statement_b64url"]),
        &record["computers"][0],
    );
    let decline = subc.approve(&rig, &head, "once", false).await;
    let once = subc.approve(&rig, &head, "once", true).await;
    assert_eq!(decline["request"], once["request"]);
    let use_params = &filed["use"]["request"]["params"];
    let mut released = t.use_reply(use_params, NOW);
    assert_eq!(released["status"], "released");
    // The test checks delivery of the synthetic key, but the recording keeps no secret material.
    let material = released
        .as_object_mut()
        .unwrap()
        .remove("key_b64url")
        .unwrap();
    assert!(
        decoded(&material) == b"fixture-key",
        "the vault returned the wrong key"
    );
    let next_use = exchange("secret.use", use_params, released);
    let late = late_answer(&mut t, &head).await;

    let (closed_card, closed_file) =
        file_card(&mut t, &fleet_agent_card_head("HC", 1), 2, "grant").await;
    let closed = subc.approve(&rig, &closed_card, "once", true).await;
    let next_pass = withdraw_unanswered(&mut t, &closed_card).await;
    let (session_card, session_file) =
        file_card(&mut t, &fleet_agent_card_head("HS", 1), 3, "grant").await;
    let session = subc.approve(&rig, &session_card, "session", true).await;
    let (hour_card, hour_file) =
        file_card(&mut t, &fleet_agent_card_head("HH", 1), 4, "grant").await;
    let hour_id = request_id(&hour_card);
    let before_hour = vault_after(&rig, &hour_id);
    let mut hour = subc
        .call_without_confirm(&rig, "secret.approve", &desktop_params(&hour_card, "hour"))
        .await;
    assert_eq!(
        hour["reply"],
        json!({"result":{"results":[{"request_id":hour_id,
        "outcome":"refused", "code":"mode_unsupported"}]}})
    );
    hour["vault_after"] = vault_after(&rig, &hour_id);
    assert_eq!(hour["vault_after"], before_hour);
    let (worker_card, worker_file) = file_card(&mut t, &worker("W", 1), 5, "secret_use").await;
    let worker_once = subc.approve(&rig, &worker_card, "once", true).await;

    APPROVAL_TEST_CLOCK_MS.set(None);
    crate::phone_sample_pin::pin(
        SET,
        "CK_EMIT_DESKTOP_FLEET_LOCAL_SAMPLES",
        &json!({"cases":[
            {"case":"home-desktop-fleet", "call":home},
            {"case":"head-card-filed", "card":filed},
            {"case":"declined", "approval":decline},
            {"case":"once-granted", "approval":once, "next_use":next_use},
            {"case":"late-approvals-answer", "answer":late},
            {"case":"closed-without-answer", "card":closed_file, "approval":closed, "next_pass":next_pass},
            {"case":"session-granted", "card":session_file, "approval":session},
            {"case":"hour-refused", "card":hour_file, "approval":hour},
            {"case":"worker-card", "card":worker_file, "approval":worker_once},
        ]}),
    );
}

fn vault_after(rig: &Rig, request_id: &str) -> Value {
    let conn = rig.db();
    let card = conn
        .query_row(
            "SELECT active, card_id, settled_card_id FROM secret_agent_cards WHERE request_id=?1",
            [request_id],
            |r| {
                Ok(
                    json!({"active":r.get::<_, bool>(0)?, "card_id":r.get::<_, Option<String>>(1)?,
            "settled_card_id":r.get::<_, Option<String>>(2)?}),
                )
            },
        )
        .unwrap();
    let mut query = conn
        .prepare(
            "SELECT secret_name, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                card_ref, session_epoch FROM secret_grants ORDER BY scope_ref, duration",
        )
        .unwrap();
    let grants: Vec<Value> = query.query_map([], |r| Ok(json!({
        "secret_name":r.get::<_, String>(0)?, "scope_ref":r.get::<_, String>(1)?,
        "coverage":r.get::<_, String>(2)?, "duration":r.get::<_, String>(3)?,
        "expires_at_ms":r.get::<_, i64>(4)?, "granted_at_ms":r.get::<_, i64>(5)?,
        "card_ref":r.get::<_, Option<String>>(6)?, "session_epoch":r.get::<_, Option<i64>>(7)?,
    }))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    json!({"grant_count":grants.len(), "grants":grants, "card":card})
}

fn desktop_params(card: &Value, duration: &str) -> Value {
    let fingerprint = SAMPLE_MEMBER.strip_prefix("fed-computer:").unwrap();
    json!({"envelope_b64url":BASE64_URL_SAFE_NO_PAD.encode(unsigned_envelope(card, duration, NOW,
        fingerprint)), "card_ref":card_id(card)})
}

/// A scripted peer for the SubC registration control lane, not an operator presence provider.
/// The real confirmation transport writes a frame here; no prompt goes outside the test.
pub(in super::super) struct ScriptedSubc {
    claims: Arc<RegistrationClaims>,
    frames: mpsc::Receiver<Frame>,
}

impl ScriptedSubc {
    pub(in super::super) fn attach(rig: &Rig) -> Self {
        let (writer, frames) = mpsc::channel(1);
        let claims = Arc::new(RegistrationClaims::new(writer));
        rig.admin.attach_desktop_confirmation(claims.clone());
        Self { claims, frames }
    }

    async fn call_without_confirm(&mut self, rig: &Rig, method: &str, params: &Value) -> Value {
        let frame = tokio::select! {
            biased;
            _ = self.frames.recv() => panic!("{method} unexpectedly asked for confirmation"),
            frame = rig.request(method, params.clone()) => frame,
        };
        assert_eq!(frame.header.ty, FrameType::Response);
        exchange(method, params, serde_json::from_slice(&frame.body).unwrap())
    }

    async fn approve(&mut self, rig: &Rig, card: &Value, duration: &str, confirm: bool) -> Value {
        let params = desktop_params(card, duration);
        let id = request_id(card);
        let before = vault_after(rig, &id);
        let mut call = self
            .answer_confirmation(rig, &params, confirm, || {
                assert_eq!(
                    vault_after(rig, &id),
                    before,
                    "vault wrote before operator.confirm"
                );
            })
            .await;
        call["vault_after"] = vault_after(rig, &id);
        if confirm {
            assert_eq!(
                call["reply"],
                json!({"result":{"results":[{"request_id":id,"outcome":"granted"}]}})
            );
            assert_eq!(
                call["vault_after"]["card"]["active"], false,
                "desktop grant must close its card"
            );
            assert_eq!(
                call["vault_after"]["grants"].as_array().unwrap().len(),
                before["grants"].as_array().unwrap().len() + 1
            );
            let grant = call["vault_after"]["grants"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["card_ref"] == card_id(card))
                .unwrap();
            let envelope: ApprovalEnvelope =
                serde_json::from_slice(&decoded(&params["envelope_b64url"])).unwrap();
            assert_eq!(grant["duration"], duration);
            assert_eq!(grant["expires_at_ms"], envelope.grant_expires_at_ms);
        } else {
            assert_eq!(
                call["reply"],
                json!({"result":{"error":{
                "code":"approval_declined", "class":"permanent", "reason":"person",
                "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}}})
            );
            assert_eq!(call["vault_after"], before, "decline wrote to the vault");
            assert_eq!(before["grant_count"], 0);
            assert_eq!(before["card"]["active"], true);
        }
        call
    }

    pub(in super::super) async fn answer_confirmation(
        &mut self,
        rig: &Rig,
        params: &Value,
        confirm: bool,
        before_answer: impl FnOnce(),
    ) -> Value {
        let answer = rig.request("secret.approve", params.clone());
        tokio::pin!(answer);
        let prompt = tokio::select! {
            frame = &mut answer => panic!("secret.approve returned before confirmation: {}",
                serde_json::from_slice::<Value>(&frame.body).unwrap()),
            prompt = self.frames.recv() => prompt.unwrap(),
        };
        assert_eq!(prompt.header.ty, FrameType::Request);
        assert_eq!((prompt.header.channel, prompt.header.epoch), (0, 0));
        let request: Value = serde_json::from_slice(&prompt.body).unwrap();
        assert_eq!(request["op"], "operator.confirm");
        before_answer();
        let (kind, frame_type, body) = if confirm {
            (FrameType::Response, "Response", confirmed())
        } else {
            (
                FrameType::Error,
                "Error",
                refused(OPERATOR_DECLINED, json!({"reason":"person"})),
            )
        };
        let frame = Frame::build(
            kind,
            crate::control_flags(),
            0,
            0,
            prompt.header.corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        assert!(self.claims.dispatch(&frame));
        let reply = answer.await;
        assert_eq!(reply.header.ty, FrameType::Response);
        assert_eq!(request["route_channel"], reply.header.channel);
        assert_eq!(request["route_epoch"], reply.header.epoch);
        let mut call = exchange(
            "secret.approve",
            params,
            serde_json::from_slice(&reply.body).unwrap(),
        );
        call["confirmation"] =
            json!({"request":request, "reply":{"frame_type":frame_type,"body":body}});
        call
    }
}
