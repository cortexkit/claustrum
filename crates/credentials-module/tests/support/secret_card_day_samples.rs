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

/// A vault before the switch to fleet permissions, where the calling module files the card.
async fn forwarded_vault() -> Fixture {
    let fixture = Fixture::on_machine(MIGRATION_MACHINE).await;
    fleet_agent_card_seed(&fixture);
    fixture
        .rig
        .db()
        .execute("UPDATE secret_permission_state SET mode='forwarded'", [])
        .unwrap();
    fixture
}

/// A `secret.use` of Code Tools from conversation `scope`, on the vault's real route. Returns
/// the reply and how often the supervisor was asked for its modules meanwhile.
async fn code_tools_use(fixture: &Fixture, scope: &str) -> (Value, usize) {
    let aft = Principal::Reserved {
        module_id: "aft".into(),
    };
    let params = review_key_params(fleet_agent_card_head(scope, 1), "scope");
    let before = fixture.stand.catalog_reads();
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
    (reply, fixture.stand.catalog_reads() - before)
}

fn provides(module: &str, provides: &[&str]) -> Value {
    json!({"module_id":module, "capabilities":{"provides":provides}})
}

fn waits_ms(reply: &Value) -> i64 {
    assert!(reply["statement_b64url"].is_string(), "{reply}");
    reply["expires_at_ms"].as_i64().unwrap() - requested_at_ms(reply)
}

const DAY_CARD: &str = "secret-card-day/v1";
const TEN_MINUTES_MS: i64 = 600_000;

/// Only a module that leaves its card open after its call gets a request for a day. Each new
/// request asks for itself, so an earlier yes doesn't count for a later one.
#[tokio::test]
async fn a_request_whose_card_the_module_files_waits_a_day_only_if_the_module_declares_it() {
    let fixture = forwarded_vault().await;
    let day = provides("aft", &["other/v1", DAY_CARD]);
    for (scope, catalog, wait) in [
        ("H1", vec![day.clone()], DAY_MS),
        // The module was put back to an earlier version.
        ("H2", vec![provides("aft", &["other/v1"])], TEN_MINUTES_MS),
        ("H3", vec![day], DAY_MS),
        // Another module's word says nothing about this one.
        (
            "H4",
            vec![
                provides("cerebellum", &[DAY_CARD]),
                provides("cingulate", &[DAY_CARD]),
            ],
            TEN_MINUTES_MS,
        ),
        ("H5", vec![], TEN_MINUTES_MS),
    ] {
        fixture.stand.set_catalog_modules(catalog);
        let (reply, reads) = code_tools_use(&fixture, scope).await;
        assert_eq!(waits_ms(&reply), wait, "{scope}");
        assert_eq!(reads, 1, "{scope}");
    }
    // Nobody answers for the supervisor.
    let nobody = OutboundClient::for_daemon(fixture._root.join("absent"), "claustrum", None);
    for outbound in [None, Some(&nobody)] {
        assert_eq!(
            crate::secret_ports::own_card_lifetime(outbound, "aft").await,
            credentials_core::store::OwnCardLifetime::TenMinutes
        );
    }
}

/// Give conversation `H` a lasting permission for the key.
fn permit(fixture: &Fixture) {
    fixture
        .rig
        .db()
        .execute(
            "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
                 scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256)
             SELECT 'lasting', name, incarnation, 'reserved:prefrontal', 'head', 'H', 'scope',
                 'permanent', 0, 1, 'fixture' FROM agent_secrets WHERE name = 'review-key'",
            [],
        )
        .unwrap();
}

/// A repeat keeps its request, whatever the module can do by then, and a permission needs no
/// card at all. Neither asks the supervisor.
#[tokio::test]
async fn a_repeat_and_a_permitted_use_ask_nobody_about_the_modules_card() {
    let fixture = forwarded_vault().await;
    fixture
        .stand
        .set_catalog_modules(vec![provides("aft", &[DAY_CARD])]);
    let (asked, reads) = code_tools_use(&fixture, "H").await;
    assert_eq!((waits_ms(&asked), reads), (DAY_MS, 1));
    fixture.stand.set_catalog_modules(vec![]);
    for _ in 0..2 {
        assert_eq!(code_tools_use(&fixture, "H").await, (asked.clone(), 0));
    }
    permit(&fixture);
    // The first use of a permission is written down, and the later ones only read.
    for _ in 0..2 {
        let (reply, reads) = code_tools_use(&fixture, "H").await;
        assert_eq!((&reply["status"], reads), (&json!("released"), 0));
    }
}

/// While accepted removals haven't been applied yet, a permission doesn't count, and the person
/// is asked anew. That request needs the module's word like any other, and asks for it once.
#[tokio::test]
async fn a_new_card_while_removals_are_pending_waits_a_day_too() {
    use crate::grant_revoke_wait::Deadline;
    let fixture = forwarded_vault().await;
    fixture
        .stand
        .set_catalog_modules(vec![provides("aft", &[DAY_CARD])]);
    permit(&fixture);
    let barrier = fixture.rig.store.grant_revoke_barrier();
    barrier.arm();
    assert!(barrier.is_closed());
    let over = Deadline::from_arrival().no_later_than(Instant::now());
    let (asked, reads) = over.scope(code_tools_use(&fixture, "H")).await;
    assert_eq!((waits_ms(&asked), reads), (DAY_MS, 1));
    assert_eq!(
        over.scope(code_tools_use(&fixture, "H")).await,
        (asked, 0),
        "a repeat finds that request"
    );
}
