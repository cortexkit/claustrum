use super::*;
use crate::recovery_transfer::approval_replay::{check_readers, feature_question, Replay};
use credentials_core::{recovery_transfer::RefusalCode, store::approver_key::HeldApproverKey};
use sha2::{Digest, Sha256};

const GET: &str = "consent.get";
const FEATURES: &str = "consent.app_features";
const BASE: u64 = 1_700_000_000_000;
const END: u64 = BASE + 3_600_000;
const CAPS: &[&str] = &[
    "vault-recovery-transfer/v1",
    "served-time/v1",
    "consent-get-by-key/v1",
];

fn provider(state: &str, provides: &[&str]) -> Value {
    json!({"module_id":"cingulate", "state":state, "capabilities":{"provides":provides}})
}

fn set_provider(f: &Fixture, provides: &[&str]) {
    f.stand
        .set_catalog_modules(vec![provider("running", provides)]);
}

macro_rules! sample {
    ($set:literal, $file:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../fixtures/cingulate/",
            $set,
            "/",
            $file,
            ".json"
        )))
        .unwrap()
    };
}

fn phone_samples() -> Value {
    sample!("vault-recovery-transfer-served-v1", "phone-wins")
}

fn case<'a>(samples: &'a Value, name: &str) -> &'a Value {
    samples["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case"] == name)
        .unwrap_or_else(|| panic!("missing case {name}"))
}

fn read_card(sample: &Value) -> &Value {
    &sample["reply"]["result"]
}

fn pending_record(answered: &Value) -> Value {
    let mut pending = answered.clone();
    pending["state"] = json!("pending");
    pending.as_object_mut().unwrap().retain(|field, _| {
        !field.starts_with("answered_")
            && !matches!(field.as_str(), "envelope_b64url" | "signature_b64url")
    });
    pending
}

fn text<'a>(obj: &'a Value, field: &str) -> &'a str {
    obj[field].as_str().unwrap()
}

fn signer(name: &str) -> Value {
    let vectors = sample!("vault-recovery-transfer-statements-v1", "envelopes");
    vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap()
        .clone()
}

fn phone_row() -> Value {
    // Written, not recorded. The public key and route ID come from the phone envelope example.
    let phone = signer("phone");
    let point = BASE64_URL_SAFE_NO_PAD
        .decode(text(&phone, "public_key_b64url"))
        .unwrap();
    json!({
        "class": "phone", "fingerprint": phone["device_fingerprint"], "pairing_id": "written-pairing-1",
        "direct_pairing": true, "attested_by": "app_attest", "approval_key_source": "self",
        "approval_key_fingerprint": format!("{:x}", Sha256::digest(&point)),
        "approval_public_key_b64url": phone["public_key_b64url"],
    })
}

fn phone_roster() -> Value {
    json!({"devices":[phone_row()]})
}

fn desktop() -> HeldApproverKey {
    let local = signer("local-desktop");
    HeldApproverKey {
        public_key: BASE64_URL_SAFE_NO_PAD
            .decode(text(&local, "public_key_b64url"))
            .unwrap(),
        fingerprint: text(&local, "device_fingerprint").into(),
        registered: true,
    }
}

fn filing_statement(filing: &Value) -> &str {
    text(&filing["vault_recovery_transfer"], "statement_b64url")
}

fn setup(f: &Fixture) {
    set_provider(f, CAPS);
    f.answer(ANSWERS, page(0, vec![]));
    f.answer(FEATURES, apps(&[("phone", &[]), ("desktop", &[])]));
}

async fn pass(f: &Fixture, transfer: &approval_pass::Pass, acked: &mut Option<i64>) -> bool {
    let client = f.client();
    let cingulate = Cingulate::new(&client);
    wait_for_signal(run_pass_with_transfer(
        &cingulate,
        &f.rig.store,
        f.rig.routes.phone_requests(),
        acked,
        Some(transfer),
    ))
    .await
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_duplicate_providers_cannot_combine_capabilities_to_file() {
    let f = Fixture::new().await;
    setup(&f);
    f.stand.set_catalog_modules(vec![
        provider("running", &["vault-recovery-transfer/v1"]),
        provider("running", &["served-time/v1"]),
    ]);
    f.answer(
        FILINGS,
        Reply::Ok(json!({"elicitation_id":"should-not-file"})),
    );
    let recorded = phone_samples();
    let params = &case(&recorded, "file-on-the-vault-route")["request"]["params"];
    let replay = Replay::new(filing_statement(params), &phone_roster(), Some(desktop()));
    let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());

    pass(&f, &transfer, &mut Some(0)).await;
    assert!(
        f.requests(FILINGS).is_empty(),
        "split capabilities filed a card"
    );
    assert!(f.requests(FEATURES).is_empty());
    assert_eq!(
        replay.state(),
        (
            json!("failed"),
            None,
            Some(RefusalCode::TransferApprovalsUnavailable)
        )
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_contended_reservations_defer_without_blocking_other_cards() {
    let f = Fixture::new().await;
    setup(&f);
    let recorded = phone_samples();
    let params = &case(&recorded, "file-on-the-vault-route")["request"]["params"];
    let answer = read_card(case(&recorded, "vault-winner-get"));
    let replay = Replay::new(filing_statement(params), &phone_roster(), Some(desktop()));
    let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());
    replay.prior_filing(&f.rig.store, params);
    f.answer(GET, Reply::Ok(pending_record(answer)));
    let mut acked = Some(0);
    assert!(pass(&f, &transfer, &mut acked).await);
    assert_eq!(
        replay.state(),
        (json!("waiting"), Some("el_1".into()), None)
    );

    let lookups = f.requests(GET);
    let obligation = replay.obligation();
    f.answer(GET, Reply::Ok(answer.clone()));
    f.answer(ANSWERS, page(1, vec![]));
    f.answer(FILINGS, Reply::Ok(json!({"elicitation_id":"other-card"})));
    f.seed("unrelated-request", "api:unrelated", wall_now_ms());
    let held = wait_for_signal(replay.hold_giving()).await;
    assert!(pass(&f, &transfer, &mut acked).await);
    assert_eq!(acked, Some(1));
    assert_eq!(f.requests(FILINGS).len(), 1);
    assert_eq!(f.requests(FILINGS)[0]["kind"], "vault_access");
    assert_eq!(f.requests(GET), lookups);
    assert!(f.requests(WITHDRAW).is_empty());
    assert_eq!(
        f.rig.store.recovery_transfer_withdrawals().unwrap(),
        [obligation]
    );

    held.release().await;
    assert!(pass(&f, &transfer, &mut acked).await);
    assert_eq!(
        replay.claim(),
        Some(text(&phone_row(), "approval_key_fingerprint").into())
    );
    assert!(f.requests(WITHDRAW).is_empty());
}

#[test]
fn recovery_transfer_feature_query_accepts_thirty_two_devices_but_not_thirty_three() {
    let rows = |count: usize| {
        (1..=count)
            .rev()
            .map(|n| {
                let mut row = phone_row();
                row["fingerprint"] = json!(format!("{n:032x}"));
                row
            })
            .collect::<Vec<_>>()
    };
    let devices = feature_question(&json!({"devices": rows(32)})).unwrap()["devices"].clone();
    let expected = (1..=32).map(|n| format!("{n:032x}")).collect::<Vec<_>>();
    assert_eq!(devices, json!(expected));
    assert_eq!(
        feature_question(&json!({"devices": rows(33)})),
        Err(RefusalCode::TransferNoReader)
    );
}

#[test]
fn recovery_transfer_uses_one_strong_phone_row_or_no_signer() {
    assert!(feature_question(&phone_roster()).is_ok());
    for (field, bad) in [
        ("class", json!("sim")),
        ("class", json!("app")),
        ("direct_pairing", json!("true")),
        ("direct_pairing", json!(false)),
        ("attested_by", json!("none")),
        ("attested_by", json!("other")),
        ("approval_key_source", json!("vouched")),
        ("approval_key_fingerprint", json!("00".repeat(32))),
        (
            "approval_public_key_b64url",
            json!(BASE64_URL_SAFE_NO_PAD.encode([4; 65])),
        ),
    ] {
        let mut row = phone_row();
        row[field] = bad;
        assert_eq!(
            feature_question(&json!({"devices":[row]})),
            Err(RefusalCode::TransferNoReader),
            "{field}"
        );
    }
    for field in [
        "direct_pairing",
        "attested_by",
        "approval_public_key_b64url",
    ] {
        let mut row = phone_row();
        row.as_object_mut().unwrap().remove(field);
        assert_eq!(
            feature_question(&json!({"devices":[row]})),
            Err(RefusalCode::TransferNoReader),
            "{field}"
        );
    }
    let mut indirect = phone_row();
    indirect["direct_pairing"] = json!(false);
    let mut unattested = phone_row();
    unattested["attested_by"] = json!("none");
    unattested["fingerprint"] = json!("b2".repeat(16));
    assert_eq!(
        feature_question(&json!({"devices":[indirect,unattested]})),
        Err(RefusalCode::TransferNoReader)
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_reader_check_uses_capabilities_and_eligible_app_kinds() {
    let f = Fixture::new().await;
    setup(&f);
    let examples = phone_samples();
    let recorded = case(&examples, "vault-asks-about-both-apps");
    f.answer(FEATURES, Reply::Ok(read_card(recorded).clone()));
    let client = f.client();
    assert_eq!(
        wait_for_signal(check_readers(&client, &phone_roster(), Some(desktop()))).await,
        Ok(json!({"phone":true,"local_desktop":true}))
    );
    let mut requests = f.requests(FEATURES);
    requests.sort_by_key(|params| params["local_desktop"].as_bool().unwrap());
    assert_eq!(
        requests,
        [
            json!({"features":["vault-recovery-transfer","served-time"],"local_desktop":false,
            "devices":[phone_row()["fingerprint"].clone()]}),
            json!({"features":["vault-recovery-transfer","served-time","vault-recovery-transfer-local"],"local_desktop":true}),
        ]
    );

    f.answer(
        FEATURES,
        apps(&[("phone", &["served-time"]), ("desktop", &[])]),
    );
    assert_eq!(
        wait_for_signal(check_readers(&client, &phone_roster(), Some(desktop()))).await,
        Ok(json!({"phone":false,"local_desktop":true}))
    );
    assert_eq!(
        wait_for_signal(check_readers(
            &client,
            &json!({"devices":[]}),
            Some(desktop())
        ))
        .await,
        Ok(json!({"phone":false,"local_desktop":true}))
    );
    assert_eq!(
        f.requests(FEATURES).last().unwrap(),
        &json!({"features":["vault-recovery-transfer","served-time","vault-recovery-transfer-local"],"local_desktop":true})
    );

    f.answer(
        FEATURES,
        apps(&[("phone", &["served-time"]), ("other_computer", &[])]),
    );
    assert_eq!(
        wait_for_signal(check_readers(&client, &phone_roster(), None)).await,
        Err(RefusalCode::TransferNoReader)
    );
    let prior = f.requests(FEATURES).len();
    for row in [
        provider("running", &["vault-recovery-transfer/v1"]),
        provider("restarting", CAPS),
    ] {
        f.stand.set_catalog_modules(vec![row]);
        assert_eq!(
            wait_for_signal(check_readers(&client, &phone_roster(), None)).await,
            Err(RefusalCode::TransferApprovalsUnavailable)
        );
    }
    assert_eq!(f.requests(FEATURES).len(), prior);
    assert!(f.requests(FILINGS).is_empty());

    set_provider(&f, CAPS);
    f.answer(FEATURES, Reply::RouteRefusal("home_unavailable".into()));
    assert_eq!(
        wait_for_signal(check_readers(&client, &phone_roster(), None)).await,
        Err(RefusalCode::TransferApprovalsUnavailable)
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_reader_check_rejects_an_old_desktop_even_with_a_key() {
    let f = Fixture::new().await;
    setup(&f);
    f.answer(
        FEATURES,
        apps(&[("desktop", &["vault-recovery-transfer-local"])]),
    );
    assert_eq!(
        wait_for_signal(check_readers(
            &f.client(),
            &json!({"devices":[]}),
            Some(desktop())
        ))
        .await,
        Err(RefusalCode::TransferNoReader)
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_reader_questions_run_in_parallel_and_fail_independently() {
    for (unreadable_desktop, other_ready) in
        [(true, true), (false, true), (true, false), (false, false)]
    {
        let f = Fixture::new().await;
        setup(&f);
        let both_started = Arc::new(tokio::sync::Barrier::new(2));
        f.answer(
            FEATURES,
            Reply::Handler(Responder(Arc::new(move |params| {
                let both_started = both_started.clone();
                Box::pin(async move {
                    both_started.wait().await;
                    let desktop = params["local_desktop"].as_bool().unwrap();
                    if desktop == unreadable_desktop {
                        Reply::Ok(json!({"apps":"unreadable"}))
                    } else if other_ready {
                        apps(&[(if desktop { "desktop" } else { "phone" }, &[])])
                    } else {
                        apps(&[])
                    }
                })
            }))),
        );
        let result =
            wait_for_signal(check_readers(&f.client(), &phone_roster(), Some(desktop()))).await;
        assert_eq!(
            result,
            if other_ready {
                Ok(json!({"phone":unreadable_desktop,"local_desktop":!unreadable_desktop}))
            } else {
                Err(RefusalCode::TransferApprovalsUnavailable)
            }
        );
    }
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_files_once_after_persisting_the_obligation_and_recovers_exactly() {
    let f = Fixture::new().await;
    setup(&f);
    let recorded = phone_samples();
    let filing = &case(&recorded, "file-on-the-vault-route")["request"]["params"];
    let replay = Replay::new(filing_statement(filing), &phone_roster(), Some(desktop()));
    let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());
    let store = Arc::clone(&f.rig.store);
    let obligation = replay.obligation();
    f.answer(
        FILINGS,
        Reply::Handler(Responder(Arc::new(move |_| {
            assert_eq!(
                store.recovery_transfer_withdrawals().unwrap(),
                std::slice::from_ref(&obligation)
            );
            Box::pin(async { Reply::Ok(json!({"error":{"code":"home_unavailable"}})) })
        }))),
    );
    let mut acked = Some(0);
    assert!(pass(&f, &transfer, &mut acked).await);
    assert_eq!(f.requests(FILINGS), std::slice::from_ref(filing));
    assert_eq!(replay.state(), (json!("requesting"), None, None));

    let mut pending = pending_record(read_card(case(&recorded, "vault-winner-get")));
    f.answer(GET, Reply::Ok(pending.clone()));
    f.stand
        .set_catalog_modules(vec![provider("restarting", CAPS)]);
    assert!(pass(&f, &transfer, &mut acked).await);
    assert!(f.requests(GET).is_empty());
    assert_eq!(replay.state(), (json!("requesting"), None, None));
    assert_eq!(f.requests(FILINGS), std::slice::from_ref(filing));
    assert_eq!(
        f.rig.store.recovery_transfer_withdrawals().unwrap(),
        [replay.obligation()]
    );
    set_provider(&f, CAPS);
    let mut wrong = pending.clone();
    wrong["vault_recovery_transfer"]["eligible_devices"] = json!([]);
    f.answer(GET, Reply::Ok(wrong));
    pass(&f, &transfer, &mut acked).await;
    assert_eq!(replay.state(), (json!("requesting"), None, None));
    let mut wrong = pending.clone();
    wrong["vault_recovery_transfer"]["local_desktop"] = json!(false);
    f.answer(GET, Reply::Ok(wrong));
    pass(&f, &transfer, &mut acked).await;
    assert_eq!(replay.state(), (json!("requesting"), None, None));

    f.answer(GET, Reply::Ok(pending.clone()));
    pass(&f, &transfer, &mut acked).await;
    assert_eq!(
        replay.state(),
        (json!("waiting"), Some("el_1".into()), None)
    );
    assert_eq!(
        f.requests(GET).last().unwrap(),
        &json!({"dedup_key":filing["dedup_key"]})
    );
    pending["elicitation_id"] = json!("another-card");
    f.answer(GET, Reply::Ok(pending));
    pass(&f, &transfer, &mut acked).await;
    assert_eq!(
        f.requests(GET).last().unwrap(),
        &json!({"elicitation_id":"el_1"})
    );
    assert_eq!(
        replay.state(),
        (json!("waiting"), Some("el_1".into()), None)
    );
    assert_eq!(f.requests(FILINGS), std::slice::from_ref(filing));
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_filing_conflict_refuses_without_refiling() {
    let f = Fixture::new().await;
    setup(&f);
    let recorded = phone_samples();
    let conflict = case(&recorded, "file-again-with-a-different-body");
    let params = &conflict["request"]["params"];
    let replay = Replay::new(filing_statement(params), &phone_roster(), None);
    let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());
    f.answer(FILINGS, Reply::Ok(conflict["reply"].clone()));
    pass(&f, &transfer, &mut Some(0)).await;
    assert_eq!(f.requests(FILINGS), std::slice::from_ref(params));
    assert!(f.requests(GET).is_empty());
    assert_eq!(
        replay.state(),
        (
            json!("failed"),
            None,
            Some(RefusalCode::TransferRequestConflict)
        )
    );
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_reconnect_reads_by_id_after_the_feed_advanced_and_accepts_once() {
    let f = Fixture::new().await;
    setup(&f);
    let recorded = phone_samples();
    let filing = case(&recorded, "file-on-the-vault-route");
    let params = &filing["request"]["params"];
    let replay = Replay::new(filing_statement(params), &phone_roster(), Some(desktop()));
    let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());
    f.answer(FILINGS, Reply::Ok(read_card(filing).clone()));
    let mut acked = Some(0);
    pass(&f, &transfer, &mut acked).await;
    assert_eq!(
        replay.state(),
        (json!("waiting"), Some("el_1".into()), None)
    );

    let before = sample!("vault-recovery-transfer-undo-1229", "before");
    let older = sample!("vault-recovery-transfer-undo-1229", "older");
    let again = sample!("vault-recovery-transfer-undo-1229", "again");
    let old = case(&older, "allowed-get");
    assert_eq!(old["request"], case(&before, "allowed-get")["request"]);
    assert_eq!(old["reply"]["error"]["code"], "elicitation_not_found");
    assert_eq!(
        case(&older, "allowed-await")["reply"]["error"]["code"],
        "elicitation_not_owner"
    );
    set_provider(&f, &[]);
    f.answer(GET, Reply::RouteRefusal("elicitation_not_found".into()));
    f.answer(
        ANSWERS,
        Reply::Ok(read_card(case(&older, "answers-from-the-start")).clone()),
    );
    pass(&f, &transfer, &mut acked).await;
    assert_eq!(acked, Some(2));
    assert_eq!(replay.claim(), None);

    set_provider(&f, CAPS);
    let new = case(&again, "allowed-get");
    assert_eq!(old["request"], new["request"]);
    f.answer(GET, Reply::Ok(read_card(new).clone()));
    f.answer(
        ANSWERS,
        Reply::Ok(read_card(case(&again, "answers-from-the-cursor-saved-meanwhile")).clone()),
    );
    replay.clock(BASE + 180_000);
    pass(&f, &transfer, &mut acked).await;
    assert_eq!(f.requests(ANSWERS).last(), Some(&json!({"since":2})));
    assert_eq!(
        f.requests(GET),
        [
            old["request"]["params"].clone(),
            new["request"]["params"].clone()
        ]
    );
    assert_eq!(f.requests(FILINGS), std::slice::from_ref(params));
    assert_eq!(
        replay.state(),
        (json!("waiting"), Some("el_1".into()), None)
    );
    assert_eq!(
        replay.claim(),
        Some(text(&phone_row(), "approval_key_fingerprint").into())
    );
    assert_eq!(replay.claim(), None);
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_desktop_only_requires_the_full_reply_and_live_proof_on_both_read_paths()
{
    let examples = sample!("vault-recovery-transfer-served-v1", "local-wins");
    let mut params = case(&examples, "file-with-matching-id-suffixes")["request"]["params"].clone();
    params["vault_recovery_transfer"]["eligible_devices"] = json!([]);
    let await_card = read_card(case(&examples, "vault-winner-await"));
    let mut answer = read_card(case(&examples, "vault-winner-get")).clone();
    assert_eq!(&answer, await_card);
    answer["vault_recovery_transfer"]["eligible_devices"] = json!([]);
    for (feed, proof, ahead, extra_route_member) in [
        (false, true, 120_000, false),
        (true, true, 120_000, false),
        (false, true, 120_001, false),
        (true, true, 120_001, false),
        (false, false, 120_000, false),
        (true, true, 120_000, true),
    ] {
        let f = Fixture::new().await;
        setup(&f);
        let replay = Replay::new(
            filing_statement(&params),
            &json!({"devices":[]}),
            Some(desktop()),
        );
        let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());
        f.answer(FILINGS, Reply::Ok(json!({"elicitation_id":"el_1"})));
        let mut acked = Some(0);
        pass(&f, &transfer, &mut acked).await;
        assert_eq!(f.requests(FILINGS), std::slice::from_ref(&params));
        assert_eq!(
            replay.answer_at(),
            json!({"phone":false,"local_desktop":true})
        );
        if proof {
            assert!(replay.desktop_proof(
                "el_1",
                text(&answer, "envelope_b64url"),
                &desktop().fingerprint
            ));
        }
        let mut answer = answer.clone();
        if extra_route_member {
            answer["answered_route"]["device"] = json!(phone_row()["fingerprint"]);
        }
        if feed {
            f.answer(ANSWERS, page(1, vec![answer]));
            f.answer(GET, Reply::RouteRefusal("elicitation_not_found".into()));
        } else {
            f.answer(GET, Reply::Ok(answer));
        }
        replay.clock(END - 1 - ahead);
        pass(&f, &transfer, &mut acked).await;
        if proof && ahead == 120_000 && !extra_route_member {
            assert_eq!(replay.claim(), Some(desktop().fingerprint));
            assert_eq!(replay.claim(), None);
        } else {
            assert_eq!(
                replay.state(),
                (
                    json!("failed"),
                    None,
                    Some(RefusalCode::TransferApprovalInvalid)
                ),
                "feed={feed}, proof={proof}, ahead={ahead}, extra route member={extra_route_member}"
            );
            assert_eq!(replay.claim(), None);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_withdrawal_survives_unknown_replies_and_restart() {
    use crate::operator_op_tests::SEED;

    let (_, store, path, _database_root) = crate::tests::tmp_surface_with_store(SEED);
    let f = Fixture::with_rig(Rig::from_store(
        store,
        path.clone(),
        support::temp_root("transfer-first-process"),
        vec![],
    ))
    .await;
    setup(&f);
    let recorded = phone_samples();
    let filing = &case(&recorded, "file-on-the-vault-route")["request"]["params"];
    let replay = Replay::new(filing_statement(filing), &phone_roster(), Some(desktop()));
    replay.prior_filing(&f.rig.store, filing);
    let obligation = replay.obligation();
    let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());
    let mut acked = Some(0);
    let pending = pending_record(read_card(case(&recorded, "vault-winner-get")));
    f.answer(GET, Reply::Ok(pending.clone()));
    pass(&f, &transfer, &mut acked).await;
    set_provider(&f, &CAPS[..2]);
    let late = Held::new();
    f.answer(GET, Reply::Hold(late.clone()));
    let run = transfer.clone();
    let waiting = tokio::spawn(async move { run.run(run.feed()).await });
    late.arrived().await;
    replay.cancel();
    late.release(Reply::Ok(
        read_card(case(&recorded, "vault-winner-get")).clone(),
    ));
    wait_for_signal(waiting).await.unwrap();
    assert_eq!(replay.claim(), None);
    assert_eq!(replay.state(), (json!("cancelled"), None, None));

    f.stand
        .set_catalog_modules(vec![provider("restarting", CAPS)]);
    let queries = f.requests(GET).len();
    assert!(pass(&f, &transfer, &mut acked).await);
    assert_eq!(f.requests(GET).len(), queries);
    assert!(f.requests(WITHDRAW).is_empty());
    assert_eq!(
        f.rig.store.recovery_transfer_withdrawals().unwrap(),
        std::slice::from_ref(&obligation)
    );

    set_provider(&f, CAPS);
    f.answer(GET, Reply::RouteRefusal("elicitation_not_owner".into()));
    assert!(pass(&f, &transfer, &mut acked).await);
    assert_eq!(
        f.rig.store.recovery_transfer_withdrawals().unwrap(),
        std::slice::from_ref(&obligation)
    );
    assert!(f.requests(WITHDRAW).is_empty());

    f.answer(GET, Reply::Ok(pending.clone()));
    f.answer(
        WITHDRAW,
        Reply::RouteRefusal("elicitation_not_found".into()),
    );
    assert!(pass(&f, &transfer, &mut acked).await);
    assert_eq!(
        f.rig.store.recovery_transfer_withdrawals().unwrap(),
        std::slice::from_ref(&obligation)
    );

    drop(transfer);
    let Fixture { rig, stand, _root } = f;
    drop(rig);
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };
    let reopened = Arc::new(
        EncryptedStore::open(
            cortexkit_store::open_sqlite(&descriptor).unwrap(),
            credentials_core::key::MasterKey::from_bytes(
                [SEED; credentials_core::key::MASTER_KEY_LEN],
            ),
        )
        .unwrap(),
    );
    let f = Fixture {
        rig: Arc::new(Rig::from_store(
            Arc::clone(&reopened),
            path,
            support::temp_root("transfer-restarted-process"),
            vec![],
        )),
        stand,
        _root,
    };
    let restarted = replay.restarted_pass(Arc::clone(&reopened), f.client());
    let mut unrelated = pending.clone();
    unrelated["kind"] = json!("other");
    f.answer(GET, Reply::Ok(unrelated));
    assert!(wait_for_signal(restarted.run(restarted.feed())).await);
    assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"el_1"})]);
    assert_eq!(
        reopened.recovery_transfer_withdrawals().unwrap(),
        std::slice::from_ref(&obligation)
    );

    let mut different_request = pending.clone();
    let original = BASE64_URL_SAFE_NO_PAD
        .decode(filing_statement(filing))
        .unwrap();
    let different = String::from_utf8(original)
        .unwrap()
        .replace(&obligation.request_sha256, &"42".repeat(32));
    different_request["vault_recovery_transfer"]["statement_b64url"] =
        json!(BASE64_URL_SAFE_NO_PAD.encode(different));
    f.answer(GET, Reply::Ok(different_request));
    assert!(wait_for_signal(restarted.run(restarted.feed())).await);
    assert_eq!(f.requests(WITHDRAW), [json!({"elicitation_id":"el_1"})]);

    f.answer(GET, Reply::Ok(pending));
    let withdrawn = sample!("vault-recovery-transfer-served-v1", "no-release");
    f.answer(
        WITHDRAW,
        Reply::Ok(read_card(case(&withdrawn, "withdraw")).clone()),
    );
    wait_for_signal(restarted.run(restarted.feed())).await;
    assert_eq!(
        f.requests(WITHDRAW),
        vec![json!({"elicitation_id":"el_1"}); 2]
    );
    assert!(reopened.recovery_transfer_withdrawals().unwrap().is_empty());
    assert!(f.requests(FILINGS).is_empty());
    assert!(f.requests("consent.detach").is_empty());
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_store_write_failure_prevents_any_filing() {
    let f = Fixture::new().await;
    setup(&f);
    let recorded = phone_samples();
    let filing = &case(&recorded, "file-on-the-vault-route")["request"]["params"];
    f.rig.db().execute_batch("CREATE TRIGGER refuse_withdrawal BEFORE INSERT ON settings WHEN NEW.name = 'recovery.transfer_withdrawals' BEGIN SELECT RAISE(FAIL, 'test only'); END;").unwrap();
    let replay = Replay::new(filing_statement(filing), &phone_roster(), Some(desktop()));
    let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());
    pass(&f, &transfer, &mut Some(0)).await;
    assert_eq!(
        replay.state(),
        (json!("failed"), None, Some(RefusalCode::StoreError))
    );
    assert!(f.requests(FILINGS).is_empty());
    assert!(f
        .rig
        .store
        .recovery_transfer_withdrawals()
        .unwrap()
        .is_empty());
}

#[tokio::test(start_paused = true)]
async fn recovery_transfer_does_not_add_a_signer_after_admission_or_keep_a_repaired_phone() {
    let f = Fixture::new().await;
    setup(&f);
    let recorded = phone_samples();
    let filing = &case(&recorded, "file-on-the-vault-route")["request"]["params"];
    let answer = read_card(case(&recorded, "vault-winner-get"));
    let replay = Replay::new(filing_statement(filing), &phone_roster(), None);
    let transfer = replay.pass(Arc::clone(&f.rig.store), f.client());
    let mut extra = phone_row();
    extra["fingerprint"] = json!("0b".repeat(16));
    replay.set_current(&json!({"devices":[phone_row(), extra]}), Some(desktop()));
    f.answer(FILINGS, Reply::Ok(json!({"elicitation_id":"el_1"})));
    let mut acked = Some(0);
    pass(&f, &transfer, &mut acked).await;
    let mut expected = filing.clone();
    expected["vault_recovery_transfer"]["local_desktop"] = json!(false);
    assert_eq!(f.requests(FILINGS), [expected]);
    assert_eq!(
        replay.answer_at(),
        json!({"phone":true,"local_desktop":false})
    );

    let mut repaired = phone_row();
    repaired["pairing_id"] = json!("another-pairing");
    replay.set_current(&json!({"devices":[repaired]}), Some(desktop()));
    let mut answer = answer.clone();
    answer["vault_recovery_transfer"]["local_desktop"] = json!(false);
    f.answer(GET, Reply::Ok(answer));
    pass(&f, &transfer, &mut acked).await;
    assert_eq!(
        replay.state(),
        (
            json!("failed"),
            None,
            Some(RefusalCode::TransferApprovalInvalid)
        )
    );
    assert_eq!(replay.claim(), None);
}
