//! Cards for a saved secret that wait for a day: the vault's own card with a late answer,
//! recorded for the apps, and the request whose card Code Tools files itself.

use super::*;

const SET: &str = "secret-card-day-v1";
const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// Holds the clock of the filing pass and the feed.
struct Clock;

impl Clock {
    fn set(t: &mut Answers, now: i64) -> Self {
        t.now = now;
        APPROVAL_TEST_CLOCK_MS.set(Some(now));
        Self
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        APPROVAL_TEST_CLOCK_MS.set(None);
    }
}

/// One use at `at`, with the vault's reply as the module gets it. The synthetic key is checked
/// and left out of the recording.
fn asked(t: &Answers, params: &Value, at: i64) -> Value {
    let mut reply = t.use_reply(params, at);
    if reply["status"] == "released" {
        let key = reply.as_object_mut().unwrap().remove("key_b64url").unwrap();
        assert_eq!(decoded(&key), b"fixture-key");
    }
    let mut call = exchange("secret.use", params, reply);
    call["at_ms"] = json!(at);
    call
}

/// A worker's use of an API key at [`NOW`], the card that the vault files for it, and a yes for
/// `duration` that the paired phone signs `after` milliseconds later.
async fn late_yes(case: &str, serial: u8, duration: &str, after: i64, lasts: i64) -> Value {
    let mut t = Answers::with_machine(SAMPLE_MACHINE).await;
    pin_secret_incarnation(&t.f.rig);
    let _clock = Clock::set(&mut t, NOW);
    let params = review_key_params(worker("W", 1), "scope");
    let mut first = asked(&t, &params, NOW);
    assert_eq!(first["reply"]["expires_at_ms"], NOW + DAY_MS);
    pin_request_id(&t.f.rig, "W", serial);
    t.pass().await;
    let card = t.f.requests(FILINGS).pop().unwrap();
    assert_eq!(card["kind"], "secret_use");
    let id = request_id(&card);
    first["reply"]["request_id"] = json!(id);
    let shown: Value = serde_json::from_slice(&statement(&card)).unwrap();
    assert_eq!(shown["request_expires_at_ms"], NOW + DAY_MS);

    // Shortly before the yes the card is still the same one.
    let yes = NOW + after;
    let repeat = asked(&t, &params, yes - 1);
    assert_eq!(repeat["reply"], first["reply"]);

    let _clock = Clock::set(&mut t, yes);
    let signed = settle_local(&mut t, &card, duration).await;
    let envelope: Value = serde_json::from_slice(&signed).unwrap();
    assert_eq!(envelope["grant_expires_at_ms"], yes + lasts);
    let after_yes = vault_after(&t.f.rig, &id);
    assert_eq!(after_yes["grant_count"], 1);
    assert_eq!(after_yes["grants"][0]["expires_at_ms"], yes + lasts);
    let released = asked(&t, &params, yes + lasts - 1);
    assert_eq!(released["reply"]["status"], "released");

    let mut filing = cingulate_call(FILINGS, &card);
    filing["caller"] = json!("reserved:claustrum");
    filing["at_ms"] = json!(NOW);
    json!({
        "case":case,
        "first_use":first,
        "filing":filing,
        "statement":shown,
        "repeat":repeat,
        "answer":{
            "at_ms":yes,
            "answered_choice_id":"allow",
            "envelope":envelope,
            "envelope_b64url":BASE64_URL_SAFE_NO_PAD.encode(&signed),
            "signature_b64url":BASE64_URL_SAFE_NO_PAD.encode({
                let signature: Signature = t.device.sign(&signed);
                signature.to_der().as_bytes().to_vec()
            }),
            "approval_public_key_b64url":BASE64_URL_SAFE_NO_PAD.encode(public_key(&t.device)),
        },
        "permission_expires_at_ms":yes + lasts,
        "last_use":released,
    })
}

#[tokio::test]
async fn secret_card_day_samples_are_pinned() {
    let cases = [
        late_yes("once_after_five_hours", 1, "once", 5 * HOUR_MS, 600_000).await,
        late_yes(
            "for_a_day_after_five_hours",
            2,
            "session",
            5 * HOUR_MS,
            DAY_MS,
        )
        .await,
        late_yes(
            "once_in_the_last_millisecond",
            3,
            "once",
            DAY_MS - 1,
            600_000,
        )
        .await,
    ];
    crate::phone_sample_pin::pin(SET, "CK_EMIT_SECRET_VECTORS", &json!({"cases":cases}));
}

/// The vault files the card here, so it takes the oldest one back when too many are open and
/// nobody waits for it.
#[tokio::test(start_paused = true)]
async fn the_vault_takes_back_the_card_that_gives_way() {
    let mut t = Answers::new().await;
    let second = std::time::Duration::from_secs(1);
    let ask = |t: &Answers, n: usize| {
        let params = sudo_params(worker("W", 1), &format!("printf {n}"));
        t.use_reply(&params, t.now + n as i64)
    };
    seed_sudo(&t.f);
    tokio::time::advance(120 * second).await;
    for n in 0..8 {
        waits_for_card(&t.f, &ask(&t, n));
        t.pass().await;
    }
    let oldest = card_id(&t.f.requests(FILINGS)[0]);
    for _ in 0..3 {
        assert_eq!(ask(&t, 8)["error"]["code"], "pending_limit");
        tokio::time::advance(10 * second).await;
        t.pass().await;
    }
    assert!(t.f.requests(WITHDRAW).is_empty());
    waits_for_card(&t.f, &ask(&t, 8));
    t.pass().await;
    assert_eq!(t.f.requests(WITHDRAW), [json!({"elicitation_id":oldest})]);
    assert_eq!(t.filings(), 9);
}

/// When the request of a reply was made: the time in the first ten characters of its id.
fn requested_at_ms(reply: &Value) -> i64 {
    let id = reply["request_id"].as_str().unwrap();
    id.bytes().take(10).fold(0, |time, c| {
        let digit = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
            .iter()
            .position(|known| *known == c)
            .unwrap();
        time << 5 | digit as i64
    })
}

/// Before the switch to fleet permissions the calling module files the card. Only one that
/// leaves its card open after its call gets a request for a day.
#[tokio::test]
async fn a_request_whose_card_the_module_files_waits_a_day_only_if_the_module_declares_it() {
    let provides = |module: &str, provides: &[&str]| json!({"module_id":module, "capabilities":{"provides":provides}});
    let day = "secret-card-day/v1";
    let ten_minutes = 600_000;
    for (catalog, wait) in [
        (vec![provides("aft", &["other/v1", day])], DAY_MS),
        (vec![provides("aft", &["other/v1"])], ten_minutes),
        // Another module's word says nothing about this one.
        (
            vec![
                provides("aft", &[]),
                provides("cerebellum", &[day]),
                provides("cingulate", &[day]),
            ],
            ten_minutes,
        ),
        (vec![], ten_minutes),
    ] {
        let fixture = Fixture::on_machine(MIGRATION_MACHINE).await;
        fleet_agent_card_seed(&fixture);
        fixture
            .rig
            .db()
            .execute("UPDATE secret_permission_state SET mode='forwarded'", [])
            .unwrap();
        let aft = Principal::Reserved {
            module_id: "aft".into(),
        };
        let params = review_key_params(fleet_agent_card_head("H", 1), "scope");
        let call = || async {
            let answer = crate::secret_call_route::serve_secret_call(
                &fixture.rig.surface,
                &fixture.rig.admin,
                Some(&aft),
                "secret.use",
                &params,
            )
            .await;
            let Ok(crate::secret_use::UseAnswer::Reply(reply)) = answer else {
                panic!("expected a secret.use reply");
            };
            reply
        };
        fixture.stand.set_catalog_modules(catalog.clone());
        let reply = call().await;
        assert!(reply["statement_b64url"].is_string(), "{reply}");
        let ends = reply["expires_at_ms"].as_i64().unwrap();
        assert_eq!(ends - requested_at_ms(&reply), wait, "{catalog:?}");
        // The request keeps its end, whatever the module can do by then.
        for later in [vec![provides("aft", &[day])], vec![]] {
            fixture.stand.set_catalog_modules(later);
            assert_eq!(call().await, reply);
        }
    }
}
