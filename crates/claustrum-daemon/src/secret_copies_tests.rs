use super::*;

const PHONE: &str = "11223344556677889900112233445566";
const OTHER: &str = "22223344556677889900112233445566";

fn new_check(checks: &Checks, caller: Caller, wall: i64, run: Instant) -> String {
    let reply = checks.save(caller, CopiesEvidence::default(), wall, run);
    assert_eq!(reply["expires_at_ms"], wall + 3_600_000);
    let id = reply["check_id"].as_str().unwrap();
    assert!(is_lower_hex_16_bytes(id));
    id.to_owned()
}

#[test]
fn copies_stops_at_one_hour_on_either_clock() {
    let checks = Checks::default();
    let since = Instant::now();
    let awake = new_check(&checks, Caller::Desktop, 5_000, since);
    // The wall clock may have been set back during the hour of running time.
    let before_hour = since + Duration::from_millis(3_599_999);
    assert!(checks
        .get(&Caller::Desktop, &awake, 4_000, before_hour)
        .is_some());
    assert!(checks
        .get(
            &Caller::Desktop,
            &awake,
            4_000,
            before_hour + Duration::from_millis(1)
        )
        .is_none());
    // A sleeping computer's running clock need not have advanced at all.
    let asleep = new_check(&checks, Caller::Desktop, 5_000, since);
    assert!(checks
        .get(&Caller::Desktop, &asleep, 3_604_999, since)
        .is_some());
    assert!(checks
        .get(&Caller::Desktop, &asleep, 3_605_000, since)
        .is_none());
    assert!(checks
        .get(&Caller::Desktop, &asleep, 4_000, since)
        .is_none());
}

#[test]
fn copies_keeps_eight_checks_and_evicts_the_oldest_on_nine() {
    let checks = Checks::default();
    let now = Instant::now();
    let ids = (0..8)
        .map(|_| new_check(&checks, Caller::Terminal, 0, now))
        .collect::<Vec<_>>();
    assert!(ids
        .iter()
        .all(|id| checks.get(&Caller::Terminal, id, 1, now).is_some()));
    let ninth = new_check(&checks, Caller::Desktop, 0, now);
    assert!(checks.get(&Caller::Terminal, &ids[0], 1, now).is_none());
    assert!(ids[1..]
        .iter()
        .all(|id| checks.get(&Caller::Terminal, id, 1, now).is_some()));
    assert!(checks.get(&Caller::Desktop, &ninth, 1, now).is_some());
}

#[test]
fn copies_same_phone_pairing_can_read_a_check_again_but_other_callers_cannot() {
    let checks = Checks::default();
    let now = Instant::now();
    let phone = |fingerprint: &str, pairing_id: &str| Caller::Phone {
        class: ApproverClass::Phone,
        fingerprint: fingerprint.to_owned(),
        pairing_id: pairing_id.to_owned(),
    };
    let owner = phone(PHONE, "first-pairing");
    let id = new_check(&checks, owner.clone(), 0, now);
    for foreign in [
        phone(OTHER, "first-pairing"),
        phone(PHONE, "new-pairing"),
        Caller::Desktop,
        Caller::Terminal,
    ] {
        assert!(checks.get(&foreign, &id, 1, now).is_none());
    }
    assert!(checks.get(&owner, &id, 1, now).is_some());
    assert!(checks.get(&owner, &id, 2, now).is_some());
}

#[tokio::test]
async fn copies_check_rejects_self_phones_duplicate_computers_and_unreadable_rosters() {
    let identity = json!({"static_public_key_hex":"22".repeat(32)});
    let roster = |devices: Value| json!({"self":identity, "devices":devices});
    let self_fp = federation::sharing::decode_snapshot(&roster(json!([])))
        .unwrap()
        .own_fingerprint;
    let self_device =
        json!({"fingerprint":self_fp,"class":"computer","pairing_id":"self-pair","shares":[]});
    let computer = json!({"fingerprint":OTHER,"class":"computer","pairing_id":"p1","shares":[]});
    let phone = json!({"fingerprint":PHONE,"class":"phone","pairing_id":"p2","shares":[]});
    let deadline = Instant::now() + PHONE_OP_DEADLINE;
    for (body, fingerprint, reason) in [
        (roster(json!([])), self_fp.as_str(), "not_paired"),
        (roster(json!([self_device])), self_fp.as_str(), "not_paired"),
        (roster(json!([phone])), PHONE, "not_paired"),
        (roster(json!([computer, computer])), OTHER, "not_paired"),
        (json!({"devices":"not an array"}), OTHER, "unknown"),
        (roster(json!([computer])), OTHER, "no_list"),
    ] {
        assert!(
            matches!(source(None, deadline, body, fingerprint.to_owned(), None).await,
            Source::Unavailable(actual) if actual == reason),
            "expected {reason} for {fingerprint}"
        );
    }
}

fn list_n(n: usize) -> Value {
    project(
        (0..n)
            .rev()
            .map(|i| CopiesItem::Secret {
                name: format!("key-{i:03}"),
                kind: "agent_api_key".into(),
                computer: None,
                here: false,
            })
            .collect(),
        false,
        &Default::default(),
        &Default::default(),
    )
}

#[test]
fn copies_for_the_terminal_keep_the_id_and_say_what_a_person_calls_it() {
    let rows = |terminal| {
        let item = |id: &str, kind, has_gateway| CopiesItem::Credential {
            id: id.to_owned(),
            kind,
            provider_ids: Vec::new(),
            provider: None,
            has_gateway,
        };
        let items = vec![
            item("apikey:anthropic-gw-test", "api_key", true),
            item("apikey:openai:build", "api_key", false),
            item("relay:github", "opaque", false),
            item("relay:github-apps", "opaque", false),
            item("opaque:own", "opaque", false),
        ];
        project(items, terminal, &Default::default(), &Default::default())["items"].clone()
    };
    let terminal = rows(true);
    let shown: Vec<_> = terminal
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["name"], row["id"]);
            (row["id"].as_str().unwrap(), row["label"].as_str())
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("apikey:anthropic-gw-test", Some("Anthropic gateway test")),
            ("apikey:openai:build", Some("OpenAI")),
            ("opaque:own", None),
            (
                "relay:github",
                Some("GitHub connection of your CortexKit account")
            ),
            (
                "relay:github-apps",
                Some("GitHub connection of your Fonsos' own bots")
            ),
        ]
    );
    let apps = rows(false);
    let apps = apps.as_array().unwrap();
    assert!(apps.iter().all(|row| row.get("label").is_none()));
}

#[test]
fn copies_limits_the_sorted_reply_to_two_hundred() {
    for (count, more) in [(200, false), (201, true)] {
        let reply = list_n(count);
        let rows = reply["items"].as_array().unwrap();
        assert_eq!(reply["more"], more);
        assert_eq!(rows.len(), 200);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["name"], format!("key-{i:03}"));
        }
    }
}

#[test]
fn copies_samples_pin_reply_bytes() {
    let names = crate::manage_phone::decode_computer_names(&json!({"computers":[
        {"fingerprint":OTHER,"name":"Studio"}
    ]}));
    let mixed = project(
        vec![
            CopiesItem::Secret {
                name: "sudo".into(),
                kind: "local_program".into(),
                computer: Some(format!("fed-computer:{OTHER}")),
                here: false,
            },
            CopiesItem::Secret {
                name: "build-key".into(),
                kind: "agent_api_key".into(),
                computer: None,
                here: false,
            },
            CopiesItem::Credential {
                id: "apikey:openai:build".into(),
                kind: "api_key",
                provider_ids: vec![],
                has_gateway: false,
                provider: Some("openai".into()),
            },
            CopiesItem::Credential {
                id: "oauth:anthropic".into(),
                kind: "account",
                provider_ids: vec![],
                has_gateway: false,
                provider: Some("anthropic".into()),
            },
        ],
        false,
        &names,
        &Default::default(),
    );
    let cases = [
        (
            "taken",
            taken("0123456789abcdef0123456789abcdef", 1_798_600_000_000),
        ),
        ("names", mixed),
        ("empty", list_n(0)),
        ("not_paired", unavailable("not_paired")),
        ("no_list", unavailable("no_list")),
        ("unknown", unavailable("unknown")),
        ("more", list_n(201)),
        ("check_unknown", check_unknown()),
    ];
    // One compact JSON case per line so clients can replay either reply shape directly.
    let emitted: String = cases
        .into_iter()
        .map(|(case, reply)| format!("{}\n", json!({"case":case, "reply":reply})))
        .collect();
    const FILE: &str = "/../credentials-module/tests/fixtures/secret-copies-v1/cases.jsonl";
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::write(format!("{}{FILE}", env!("CARGO_MANIFEST_DIR")), &emitted).unwrap();
    } else {
        assert_eq!(
            emitted,
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../credentials-module/tests/fixtures/secret-copies-v1/cases.jsonl"
            ))
        );
    }
}
