use crate::approver_key::tests::{Rig as SignerRig, DESKTOP as SIGNER_DESKTOP};
use credentials_core::EncryptedStore;
use std::{pin::pin, time::Duration};

mod samples {
    include!("../../credentials-module/tests/support/secret_delete_elsewhere_samples.rs");
}

const COMPUTERS: &str = "callosum.computers_read";
const SIGN: &str = "approver.sign";

fn roster(rows: Vec<Value>) -> Value {
    json!({"self":{"fingerprint":COMPUTER_FP,"machine_id":OWN_BOX,"name":"Cedar"},"computers":rows})
}

fn target(name: &str) -> Value {
    json!({"fingerprint":STORED_FP,"machine_id":TARGET_BOX,"name":name,"online":false})
}

fn sign_params(commit: &Value, requests: &[&Value]) -> Value {
    let mut requests = requests.to_vec();
    requests.sort_by_key(|request| request["request_id"].as_str().unwrap());
    json!({"input_b64url":commit["envelope_b64url"],"statements_b64url":requests.iter().map(|request| &request["statement_b64url"]).collect::<Vec<_>>()})
}

fn signer_commit(requests: &[&Value], public: &[u8], issued: i64) -> Value {
    let call = Route::Trusted.commit(requests);
    reissue(&call, &sc_sha256_hex(public), issued)
}

fn reissue(call: &Value, fingerprint: &str, issued: i64) -> Value {
    let mut envelope: Value = serde_json::from_slice(&sc_unb64(call["envelope_b64url"].as_str().unwrap())).unwrap();
    envelope["device_fingerprint"] = json!(fingerprint);
    envelope["issued_at_ms"] = json!(issued);
    params(envelope)
}

async fn signer_call(signer: &mut SignerRig, call: Value, now: i64) -> Value {
    let old = APPROVAL_TEST_CLOCK_MS.replace(Some(now));
    let (kind, reply) = signer.call_on(SIGNER_DESKTOP, SIGN, call).await;
    APPROVAL_TEST_CLOCK_MS.set(old);
    assert_eq!(kind, FrameType::Response, "{reply}");
    reply["result"].clone()
}

fn attach_signer(signer: &SignerRig, outbound: &SharedCallosumStandIn) {
    assert!(signer.admin.home().attach_outbound(federation::OutboundClient::for_daemon(
        outbound.connection_file(), "claustrum", Some("delete-elsewhere-signer"),
    )));
}

fn name_reads(outbound: &SharedCallosumStandIn) -> usize {
    outbound.methods("callosum").iter().filter(|method| *method == COMPUTERS).count()
}

fn assert_signed_meaning(request: &Value, commit: &Value, name: &str) -> String {
    let statement_bytes = sc_unb64(request["statement_b64url"].as_str().unwrap());
    assert_eq!(statement(request, V3), json!({
        "all_computers":true,
        "items":[{"item_id":format!("{:032x}",1),"version":1},{"item_id":format!("{:032x}",2),"version":2}],
        "member_id": SELF_MEMBER,
        "request_expires_at_ms": NOW + 600_000,
        "request_id":request["request_id"],
        "secret":{"computer":computer(STORED_FP),"kind":"local_program","name":name},
        "v":V3,
    }));
    let envelope = sc_unb64(commit["envelope_b64url"].as_str().unwrap());
    let decoded: Value = serde_json::from_slice(&envelope).unwrap();
    assert_eq!(decoded["items"], json!([{"request_id":request["request_id"],"statement_sha256":sc_sha256_hex(&statement_bytes)}]));
    assert_eq!(decoded["grant_expires_at_ms"], NOW + 600_000);
    sc_sha256_hex(&envelope)
}

fn verify_signed_reply(reply: &Value, commit: &Value, public: &[u8]) {
    let signature = sc_unb64(reply["signature_b64url"].as_str().unwrap_or_else(|| panic!("expected a signature: {reply}")));
    let envelope = sc_unb64(commit["envelope_b64url"].as_str().unwrap());
    agent_secret::verify_approval_signature(&envelope, &signature, public).unwrap();
}

#[derive(Clone, Copy)]
enum Display<'a> {
    Name(&'a str),
    Both(&'a str),
    Id,
}

fn expected_question(password: &str, display: Display<'_>) -> String {
    let id = computer(STORED_FP);
    let who = match display {
        Display::Name(name) => name.to_owned(),
        Display::Both(name) => format!("{name} ({id})"),
        Display::Id => id,
    };
    format!("Delete all synced copies of the saved password {password} for {who}?")
}

async fn sentence_case(signer: &mut SignerRig, public: &[u8], reply: Reply, name: &str, desktop: Display<'_>, sign: Display<'_>) {
    let (rig, confirmation) = setup(true, true, confirmed()).await;
    let (outbound, _root) = callosum(&rig).await;
    publish_named(&rig, name);
    let app = Route::Trusted;
    let list = app.ask(&rig, LIST_OP, json!({})).await;
    let request = app.ask(&rig, DELETE_OP, reviewed_name(&list, STORED_FP, name)).await;
    let desktop_commit = app.commit(&[&request]);
    let signer_commit = signer_commit(&[&request], public, NOW);
    let sign_hash = assert_signed_meaning(&request, &signer_commit, name);
    let desktop_hash = assert_signed_meaning(&request, &desktop_commit, name);
    assert_eq!(name_reads(&outbound), 0);
    answer(&outbound, COMPUTERS, reply.clone());

    // The signer has its own local Connected Devices route, with no shared logins.
    let signer_root = support::temp_root("delete-elsewhere-signer-names");
    let signer_outbound = SharedCallosumStandIn::start(&signer_root).await;
    attach_signer(signer, &signer_outbound);
    answer(&signer_outbound, COMPUTERS, reply);
    let signed = signer_call(signer, sign_params(&signer_commit, &[&request]), NOW).await;
    let prompt = signer.asked();
    assert_eq!(prompt.len(), 1, "{signed}");
    assert_eq!(prompt[0]["summary"], expected_question(name, sign));
    verify_signed_reply(&signed, &signer_commit, public);
    let signatures = signer.signatures();
    assert_eq!(signatures.len(), 1);
    assert_eq!(signatures[0].payload_hash.as_deref(), Some(sign_hash.as_str()));
    assert_eq!(signer_outbound.methods("callosum"), [COMPUTERS]);

    let deleted = app.ask(&rig, DELETE_OP, desktop_commit.clone()).await;
    assert_granted(&deleted, &request);
    assert_eq!(one_summary(&confirmation), expected_question(name, desktop));
    let audits: Vec<_> = rig.store.read_audit(None).unwrap().into_iter().filter(|entry| entry.op == "secret_delete").collect();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].credential_id.as_deref(), Some(format!("secret|{name}@{TARGET_BOX}").as_str()));
    assert_eq!(audits[0].payload_hash.as_deref(), Some(desktop_hash.as_str()));
    assert_eq!(app.ask(&rig, DELETE_OP, desktop_commit).await, deleted);
    assert_eq!(one_summary(&confirmation), expected_question(name, desktop));
    assert_eq!(outbound.methods("callosum"), [COMPUTERS]);
}

#[tokio::test]
async fn both_readers_use_raw_computer_names_without_changing_reviewed_bytes() {
    use Display::{Both, Id, Name};

    let birch = target("Birch");
    let other = |name| json!({"fingerprint":ROSTER_FP,"machine_id":FLEET,"name":name});
    let mut cases = vec![
        ("offline", roster(vec![birch.clone()]), Name("Birch"), Name("Birch")),
        ("unnamed peers", roster(vec![birch.clone(), json!({"fingerprint":ROSTER_FP}), other("")]), Name("Birch"), Name("Birch")),
        ("same as self", json!({"self":{"fingerprint":COMPUTER_FP,"name":"Birch"},"computers":[birch]}), Both("Birch"), Both("Birch")),
        ("three named peers", roster(vec![birch.clone(), other("Birch"), json!({"fingerprint":APP_FP,"name":"Birch"})]), Both("Birch"), Both("Birch")),
        ("unusable fingerprint", roster(vec![birch.clone(), json!({"fingerprint":"no","name":"Birch"})]), Both("Birch"), Both("Birch")),
        ("case", roster(vec![birch.clone(), other("bIRCH")]), Both("Birch"), Both("Birch")),
        ("invisible duplicate", roster(vec![birch.clone(), other("Bi\u{200b}rch")]), Both("Birch"), Both("Birch")),
        ("self missing", json!({"computers":[birch]}), Both("Birch"), Both("Birch")),
        ("self isn't an object", json!({"self":false,"computers":[birch]}), Both("Birch"), Both("Birch")),
        ("self name isn't a string", json!({"self":{"name":null},"computers":[birch]}), Both("Birch"), Both("Birch")),
        ("peer isn't an object", roster(vec![birch.clone(), json!(true)]), Both("Birch"), Both("Birch")),
        ("peer name isn't a string", roster(vec![birch.clone(), json!({"name":23})]), Both("Birch"), Both("Birch")),
        ("target in self", json!({"self":birch,"computers":[]}), Name("Birch"), Name("Birch")),
        ("different id even with target machine", roster(vec![json!({"name":"Birch","machine_id":TARGET_BOX,"fingerprint":ROSTER_FP})]), Id, Id),
        ("target absent", roster(vec![]), Id, Id),
        ("target unnamed", roster(vec![json!({"fingerprint":STORED_FP,"machine_id":TARGET_BOX})]), Id, Id),
        ("error reply", json!({"error":{"code":"fed_not_ready"},"self":{},"computers":[birch]}), Id, Id),
        ("computers missing", json!({"self":birch}), Id, Id),
        ("computers is not an array", json!({"self":birch,"computers":{}}), Id, Id),
        ("target names conflict", roster(vec![birch.clone(), target("Alder")]), Id, Id),
        ("target names conflict reversed", roster(vec![target("Alder"), birch.clone()]), Id, Id),
        ("wrong target machine", roster(vec![json!({"fingerprint":STORED_FP,"name":"Birch","machine_id":FLEET})]), Id, Name("Birch")),
        ("unsafe after cleaning", roster(vec![target("Bi\u{200b}rch")]), Id, Id),
    ];
    for (first, last) in [(TARGET_BOX, FLEET), (FLEET, TARGET_BOX)] {
        cases.push(("target machines conflict", roster(vec![
            json!({"fingerprint":STORED_FP,"name":"Birch","machine_id":first}),
            json!({"fingerprint":STORED_FP,"name":"Birch","machine_id":last}),
        ]), Id, Id));
    }
    for unsafe_name in [computer(ROSTER_FP), computer(ROSTER_FP).to_uppercase(), "ab".repeat(16), "AB".repeat(16)] {
        cases.push(("id used as a name", roster(vec![target(&unsafe_name)]), Id, Id));
    }
    // Test the difference over all scalars inside a name, not just at a trimmed edge.
    let extra = (0..=char::MAX as u32).filter_map(char::from_u32).filter(|&c| {
        let label = format!("Bi{c}rch");
        let unchanged = EncryptedStore::clean_approval_label_for_test(&label) == label;
        assert!(!unchanged || crate::operator_admission::valid_remove_summary(&label));
        !subc_protocol::manifest::is_display_safe_char(c) && unchanged
    }).min();
    if let Some(c) = extra {
        cases.push(("only the daemon's display predicate rejects it", roster(vec![target(&format!("Bi{c}rch"))]), Id, Id));
    }
    for (case, raw, desktop, sign) in cases {
        let mut signer = SignerRig::new(167);
        let public = signer.create().await;
        assert!(signer.asked().is_empty(), "{case}");
        sentence_case(&mut signer, &public, Reply::Ok(raw), "sudo", desktop, sign).await;
    }
    let mut signer = SignerRig::new(167);
    let public = signer.create().await;
    sentence_case(&mut signer, &public, Reply::RouteRefusal("fed_not_ready".into()), "sudo", Id, Id).await;

    let mut signer = SignerRig::new(167);
    let public = signer.create().await;
    let long = "B".repeat(240);
    let cut = format!("{}…9d3c5b…{}", "B".repeat(14), "B".repeat(13));
    let raw = roster(vec![target(&long), other(&long)]);
    sentence_case(&mut signer, &public, Reply::Ok(raw), &"s".repeat(64), Both(&cut), Both(&cut)).await;
}

#[tokio::test(start_paused = true)]
async fn both_readers_stop_lookup_at_the_earlier_approval_cutoff() {
    for (issued, cutoff) in [(NOW, NOW + 120_001), (NOW + 599_000, NOW + 600_000)] {
        let (rig, confirmation) = setup(true, true, confirmed()).await;
        let (outbound, _root) = support::wait_for_signal(callosum(&rig)).await;
        let mut signer = SignerRig::new(167);
        let public = signer.create().await;
        attach_signer(&signer, &outbound);
        publish(&rig);
        let app = Route::Trusted;
        let list = app.ask(&rig, LIST_OP, json!({})).await;
        let request = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;
        let desktop = reissue(&app.commit(&[&request]), COMPUTER_FP, issued);
        let sign = sign_params(&signer_commit(&[&request], &public, issued), &[&request]);
        let before = snapshot(&rig);
        let left_ms = 500;
        let left = Duration::from_millis(left_ms as u64);
        let now = cutoff - left_ms;

        let held = support::Held::new();
        answer(&outbound, COMPUTERS, Reply::Hold(held.clone()));
        let mut call = pin!(route_frame_at(&rig, DELETE_OP, desktop.clone(), now));
        held.arrived_before(&mut call).await;
        tokio::time::advance(left).await;
        let refused = result(&support::wait_for_signal(call).await);
        held.release(Reply::Ok(roster(vec![target("Birch")])));
        assert_eq!(refused, json!({"results":[{"request_id":request["request_id"],"outcome":"refused","code":"approval_invalid"}]}));
        assert_eq!(refused, result(&route_frame_at(&rig, DELETE_OP, desktop, cutoff).await));
        assert_eq!(name_reads(&outbound), 1, "already late desktop request");
        no_prompt(&confirmation);
        assert_eq!(snapshot(&rig), before);

        let held = support::Held::new();
        answer(&outbound, COMPUTERS, Reply::Hold(held.clone()));
        let refused = {
            let mut call = pin!(signer_call(&mut signer, sign.clone(), now));
            held.arrived_before(&mut call).await;
            tokio::time::advance(left).await;
            support::wait_for_signal(call).await
        };
        held.release(Reply::Ok(roster(vec![target("Birch")])));
        assert_eq!(refused, json!({"error":{"code":"text_not_signable","class":"permanent"}}));
        assert_eq!(refused, signer_call(&mut signer, sign, cutoff).await);
        assert_eq!(name_reads(&outbound), 2, "already late signer request");
        assert!(signer.asked().is_empty());
        assert!(signer.signatures().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn both_readers_keep_the_computer_name_just_before_the_lookup_limit() {
    let (rig, confirmation) = setup(true, true, confirmed()).await;
    let (outbound, _root) = support::wait_for_signal(callosum(&rig)).await;
    let mut signer = SignerRig::new(167);
    let public = signer.create().await;
    attach_signer(&signer, &outbound);
    publish(&rig);
    let app = Route::Trusted;
    let list = app.ask(&rig, LIST_OP, json!({})).await;
    let request = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;
    let answer_at_limit = || {
        let held = support::Held::new();
        answer(&outbound, COMPUTERS, Reply::Hold(held.clone()));
        held
    };
    let commit = signer_commit(&[&request], &public, NOW);
    let signed = {
        let held = answer_at_limit();
        let mut call = pin!(signer_call(&mut signer, sign_params(&commit, &[&request]), NOW));
        held.arrived_before(&mut call).await;
        tokio::time::advance(Duration::from_millis(1_999)).await;
        held.release(Reply::Ok(roster(vec![target("Birch")])));
        support::wait_for_signal(call).await
    };
    let question = expected_question("sudo", Display::Name("Birch"));
    assert_eq!(signer.asked()[0]["summary"], question);
    verify_signed_reply(&signed, &commit, &public);

    let held = answer_at_limit();
    let mut call = pin!(app.ask(&rig, DELETE_OP, app.commit(&[&request])));
    held.arrived_before(&mut call).await;
    tokio::time::advance(Duration::from_millis(1_999)).await;
    held.release(Reply::Ok(roster(vec![target("Birch")])));
    assert_granted(&support::wait_for_signal(call).await, &request);
    assert_eq!(one_summary(&confirmation), question);
}

#[tokio::test(start_paused = true)]
async fn both_readers_share_a_cutoff_that_resists_wall_clock_changes() {
    use crate::secret_delete_names::Cutoff;

    let previous = APPROVAL_TEST_CLOCK_MS.replace(Some(NOW));
    let cutoff = Cutoff::new(NOW + 500);
    // A forward clock correction can expire the request before the timer fires.
    APPROVAL_TEST_CLOCK_MS.set(Some(NOW + 500));
    let late = cutoff.while_live(async { panic!("started a late lookup") }).await;
    assert!(late.is_err());

    // A backward correction must not extend the budget already measured.
    APPROVAL_TEST_CLOCK_MS.set(Some(NOW - 1_000));
    tokio::time::advance(Duration::from_millis(499)).await;
    assert!(cutoff.while_live(async {}).await.is_ok());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(cutoff.is_late(NOW - 1_000));
    APPROVAL_TEST_CLOCK_MS.set(previous);
}

#[tokio::test(start_paused = true)]
async fn a_stalled_local_roster_releases_both_questions_without_holding_the_store() {
    let (rig, confirmation) = setup(true, true, confirmed()).await;
    let (outbound, _root) = support::wait_for_signal(callosum(&rig)).await;
    let mut signer = SignerRig::new(167);
    let public = signer.create().await;
    attach_signer(&signer, &outbound);
    publish(&rig);
    let app = Route::Trusted;
    let list = app.ask(&rig, LIST_OP, json!({})).await;
    let request = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;
    let commit = signer_commit(&[&request], &public, NOW);
    let signer_store = Arc::clone(&signer.store);
    let held = support::Held::new();
    answer(&outbound, COMPUTERS, Reply::Hold(held.clone()));
    let signed = {
        let mut call = pin!(signer_call(&mut signer, sign_params(&commit, &[&request]), NOW));
        held.arrived_before(&mut call).await;
        let during = support::wait_for_signal(tokio::task::spawn_blocking(move || signer_store.secret_desktop_list(|| NOW))).await;
        assert!(during.unwrap().is_ok(), "a store transaction finished during the lookup");
        tokio::time::advance(Duration::from_secs(2)).await;
        support::wait_for_signal(call).await
    };
    held.release(Reply::Ok(roster(vec![target("Birch")])));
    assert_eq!(signer.asked()[0]["summary"], expected_question("sudo", Display::Id));
    assert_signed_meaning(&request, &commit, "sudo");
    verify_signed_reply(&signed, &commit, &public);

    let commit = app.commit(&[&request]);
    let held = support::Held::new();
    answer(&outbound, COMPUTERS, Reply::Hold(held.clone()));
    let mut call = pin!(app.ask(&rig, DELETE_OP, commit.clone()));
    held.arrived_before(&mut call).await;
    let store = Arc::clone(&rig.store);
    let during = support::wait_for_signal(tokio::task::spawn_blocking(move || store.secret_desktop_list(|| NOW))).await;
    assert_eq!(during.unwrap().unwrap(), list);
    tokio::time::advance(Duration::from_secs(2)).await;
    let reply = support::wait_for_signal(call).await;
    held.release(Reply::Ok(roster(vec![target("Birch")])));
    assert_granted(&reply, &request);
    assert_signed_meaning(&request, &commit, "sudo");
    assert_eq!(one_summary(&confirmation), expected_question("sudo", Display::Id));
    assert_eq!(outbound.methods("callosum"), [COMPUTERS, COMPUTERS]);
}

#[tokio::test]
async fn desktop_and_signer_name_snapshots_survive_a_rename_during_confirmation() {
    let rig = unasked_rig(true, true).await;
    let (confirmation, mut prompt) = StandIn::hold(&rig.admin);
    let (outbound, _root) = callosum(&rig).await;
    let mut signer = SignerRig::new(167);
    let public = signer.create().await;
    let mut signer_prompt = signer.hold();
    attach_signer(&signer, &outbound);
    publish(&rig);
    let app = Route::Trusted;
    let list = app.ask(&rig, LIST_OP, json!({})).await;
    let request = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;

    answer(&outbound, COMPUTERS, Reply::Ok(roster(vec![target("Birch")])));
    let commit = signer_commit(&[&request], &public, NOW);
    let signed = {
        let call = signer_call(&mut signer, sign_params(&commit, &[&request]), NOW);
        let person = async {
            let question = signer_prompt.recv().await.unwrap();
            answer(&outbound, COMPUTERS, Reply::Ok(roster(vec![target("Alder")])));
            question.answer.send(()).unwrap();
        };
        support::wait_for_signal(async { tokio::join!(call, person) }).await.0
    };
    let prompts = signer.asked();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0]["summary"], expected_question("sudo", Display::Name("Birch")));
    assert_signed_meaning(&request, &commit, "sudo");
    verify_signed_reply(&signed, &commit, &public);
    assert_eq!(name_reads(&outbound), 1);

    let commit = app.commit(&[&request]);
    let person = async {
        let question = prompt.recv().await.unwrap();
        assert_eq!(one_summary(&confirmation), expected_question("sudo", Display::Name("Alder")));
        answer(&outbound, COMPUTERS, Reply::Ok(roster(vec![target("Oak")])));
        question.send(()).unwrap();
    };
    let (deleted, ()) = support::wait_for_signal(async { tokio::join!(app.ask(&rig, DELETE_OP, commit.clone()), person) }).await;
    assert_granted(&deleted, &request);
    assert_signed_meaning(&request, &commit, "sudo");
    assert_eq!(one_summary(&confirmation), expected_question("sudo", Display::Name("Alder")));
    assert_eq!(name_reads(&outbound), 2);
}

#[tokio::test]
async fn desktop_named_question_does_not_authorize_a_changed_target_or_version() {
    for changed_version in [false, true] {
        let rig = unasked_rig(true, true).await;
        let (confirmation, mut prompt) = StandIn::hold(&rig.admin);
        let (outbound, _root) = callosum(&rig).await;
        publish(&rig);
        answer(&outbound, COMPUTERS, Reply::Ok(roster(vec![target("Birch")])));
        let app = Route::Trusted;
        let list = app.ask(&rig, LIST_OP, json!({})).await;
        let request = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;
        let commit = app.commit(&[&request]);
        let person = async {
            let question = prompt.recv().await.unwrap();
            assert_eq!(one_summary(&confirmation), expected_question("sudo", Display::Name("Birch")));
            if changed_version {
                publish_generation(&rig, "sudo", 2, 3);
            } else {
                rig.store.settle_local_programs(Some(TARGET_BOX)).unwrap();
            }
            let changed = app.ask(&rig, LIST_OP, json!({})).await;
            let before = snapshot(&rig);
            question.send(()).unwrap();
            (changed, before)
        };
        let (refused, (changed, before)) = support::wait_for_signal(async {
            tokio::join!(app.ask(&rig, DELETE_OP, commit), person)
        }).await;
        assert_eq!(refused, SecretError::NotFound.body());
        assert_eq!(app.ask(&rig, LIST_OP, json!({})).await, changed);
        assert_eq!(snapshot(&rig), before);
        assert_eq!(name_reads(&outbound), 1);
    }
}

#[tokio::test]
async fn signer_output_with_its_registered_key_has_the_same_paired_delete_admission_for_v2_and_v3() {
    let (rig, confirmation) = setup(true, true, confirmed()).await;
    let (outbound, _root) = callosum(&rig).await;
    let mut signer = SignerRig::new(167);
    let public = signer.create().await;
    attach_signer(&signer, &outbound);
    answer(&outbound, COMPUTERS, Reply::Ok(roster(vec![target("Birch")])));

    // The calling app is paired under its route id, with the signing vault's key registered
    // for that pairing. The key fingerprint and the route fingerprint are different ids.
    let key_id = sc_sha256_hex(&public);
    assert_ne!(key_id, APP_FP);
    let mut roster = device_roster();
    roster["devices"][1]["approval_key_fingerprint"] = json!(key_id);
    answer(&outbound, PAIRING, Reply::Ok(roster));
    assert_eq!(db(&rig).execute("UPDATE secret_phone_keys SET approval_pub=?1 WHERE fingerprint=?2 AND pairing_id='pair-app'", rusqlite::params![public, APP_FP]).unwrap(), 1);

    publish(&rig);
    let app = Route::App;
    let list = app.ask(&rig, LIST_OP, json!({})).await;
    let legacy = app.ask(&rig, DELETE_OP, json!({"name":"synced-key"})).await;
    let elsewhere = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;
    let before = snapshot(&rig);
    for (request, tag) in [(&legacy, "ck-secret-delete-statement/v2"), (&elsewhere, V3)] {
        statement(request, tag);
        let mut commit = signer_commit(&[request], &public, NOW);
        let reply = signer_call(&mut signer, sign_params(&commit, &[request]), NOW).await;
        verify_signed_reply(&reply, &commit, &public);
        assert_eq!(signer.asked().len(), 1);
        commit["signature_b64url"] = reply["signature_b64url"].clone();
        // The signer signs only the key id; paired delete accepts only the caller's route id.
        let refused = app.ask(&rig, DELETE_OP, commit).await;
        assert_eq!(refused, json!({"error":{"code":"approval_invalid","class":"permanent"}}));
    }
    assert_eq!(snapshot(&rig), before);
    assert_eq!(name_reads(&outbound), 1, "only the signer looked up a v3 name");
    no_prompt(&confirmation);
}

#[tokio::test]
async fn mixed_and_multiple_v3_never_read_names_and_v1_v2_never_need_them() {
    let (rig, confirmation) = setup(true, false, confirmed()).await;
    let (outbound, _root) = callosum(&rig).await;
    let mut signer = SignerRig::new(167);
    let public = signer.create().await;
    attach_signer(&signer, &outbound);
    answer(&outbound, COMPUTERS, Reply::Ok(roster(vec![target("Birch")])));
    publish(&rig);
    seed_api(&rig, "local-key", 7);
    let app = Route::Trusted;
    let list = app.ask(&rig, LIST_OP, json!({})).await;
    let initial = app.ask(&rig, DELETE_OP, reviewed(&list, STORED_FP)).await;
    let v3_commit = app.commit(&[&initial]);

    assert_eq!(app.ask(&rig, DELETE_OP, v3_commit).await, SecretError::NotFound.body());
    let provides = || crate::manifest("claustrum", None).capabilities.unwrap().provides;
    let off = provides();
    assert_eq!(off.iter().filter(|cap| *cap == "secret-delete-elsewhere/v1").count(), 1);
    assert!(off.iter().any(|cap| cap == "manage-desktop/v1"));
    rig.set_desktop_confirm(true);
    assert_eq!(off, provides());

    seed::switched(&rig.store, FLEET, true);
    add_fresh_copy(&rig);
    let updated = app.ask(&rig, LIST_OP, json!({})).await;
    let next = app.ask(&rig, DELETE_OP, reviewed(&updated, ROSTER_FP)).await;
    let v1 = app.ask(&rig, DELETE_OP, json!({"name":"local-key"})).await;
    let v2 = app.ask(&rig, DELETE_OP, json!({"name":"synced-key"})).await;
    let before = snapshot(&rig);
    assert_ne!(initial["request_id"], next["request_id"]);
    for pair in [[&initial, &next], [&initial, &v1], [&initial, &v2]] {
        let signer_envelope = signer_commit(&pair, &public, NOW);
        assert_eq!(signer_call(&mut signer, sign_params(&signer_envelope, &pair), NOW).await,
            json!({"error":{"code":"text_not_signable","class":"permanent"}}));
        let mut ids = pair.map(|request| request["request_id"].as_str().unwrap());
        ids.sort_unstable();
        let refused = app.ask(&rig, DELETE_OP, app.commit(&pair)).await;
        assert_eq!(refused, json!({"results":ids.map(|id| json!({"request_id":id,"outcome":"refused","code":"approval_invalid"}))}));
    }
    assert_eq!(snapshot(&rig), before);
    assert!(signer.asked().is_empty());
    assert!(signer.signatures().is_empty());
    no_prompt(&confirmation);
    assert_eq!(name_reads(&outbound), 0);

    for (request, tag) in [(&v1, "ck-secret-delete-statement/v1"), (&v2, "ck-secret-delete-statement/v2")] {
        statement(request, tag);
        let commit = signer_commit(&[request], &public, NOW);
        let signed = signer_call(&mut signer, sign_params(&commit, &[request]), NOW).await;
        verify_signed_reply(&signed, &commit, &public);
        assert_eq!(signer.asked().len(), 1);
        assert_granted(&app.ask(&rig, DELETE_OP, app.commit(&[request])).await, request);
    }
    assert_eq!(confirmation.requests.lock().unwrap().len(), 2);
    assert_eq!(name_reads(&outbound), 0);
}
