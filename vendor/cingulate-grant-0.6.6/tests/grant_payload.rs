use std::collections::BTreeSet;

use cingulate_grant::{
    permission_lines, render, short_id, valid_row_key, Action, Decision, Effect, GrantFacts,
    GrantInput, GrantPayload, Group, Holder, Name, Names, PayloadKind, RecordFacts, Resource,
    ResourceKind, RowFacts, RowInput, SecretDestination, SecretKind, Subject, SubjectKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const GRANT_ID: &str = "00112233445566778899aabbccddeeff";
const COMPUTER_A: &str = "123456789012345678901234567890aa";
const COMPUTER_B: &str = "123456789012345678901234567890ab";
const COMPUTER_C: &str = "abcd1234000000000000000000000000";

fn input() -> GrantInput {
    GrantInput {
        grant_id: GRANT_ID.into(),
        issuer: "example-guard".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Agent {
                agent_id: "agent|a%".into(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Connection,
                destination: None,
                id: "mail|a".into(),
            },
            resource: Some(Resource {
                kind: ResourceKind::MailDomain,
                key: "*".into(),
                label: "Example mail".into(),
            }),
            actions: vec![Action {
                id: "mail.read".into(),
                definition_digest: "de".repeat(32),
                label: "Read mail".into(),
                effect: Effect::Read,
            }],
            groups: vec![],
            methods: None,
        }],
        computers: vec![COMPUTER_C.into(), COMPUTER_B.into(), COMPUTER_A.into()],
        expires_at_ms: Some(2000),
        replaces: vec!["ff".repeat(16)],
    }
}

#[test]
fn keep_existing_uses_the_bot_title_only_for_all_bot_rows() {
    let mut body = input();
    body.decision = Decision::KeepExisting;
    let connection = body.rows[0].clone();
    body.rows[0].subject.kind = SubjectKind::Bot;
    body.rows[0].subject.id = "github_app:20418".into();
    body.rows[0].resource = None;
    let names = Names::default();
    assert_eq!(
        render(&GrantPayload::encode(body.clone(), 1000).unwrap(), &names).title,
        "Keep what your bots can do today?"
    );
    body.rows.push(connection);
    assert_eq!(
        render(&GrantPayload::encode(body, 1000).unwrap(), &names).title,
        "Keep these permissions?"
    );
}

fn decode(bytes: &[u8]) -> Result<GrantPayload, cingulate_grant::Refusal> {
    GrantPayload::decode(
        bytes,
        RecordFacts {
            id: GRANT_ID,
            computers: &[COMPUTER_A.into(), COMPUTER_B.into(), COMPUTER_C.into()],
            payload_digest: &format!("{:x}", Sha256::digest(bytes)),
            issued_at_ms: 1000,
        },
    )
}

fn secret_input() -> GrantInput {
    let mut body = input();
    let row = &mut body.rows[0];
    row.holder = Holder::Agent {
        agent_id: "agent+workers:|*%".into(),
        workers: Some(false),
    };
    row.subject = Subject {
        kind: SubjectKind::Secret,
        id: "sudo-password".into(),
        destination: Some(SecretDestination {
            kind: SecretKind::LocalProgram,
            r#use: json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
            machine_id: Some(COMPUTER_B.into()),
        }),
    };
    row.resource = None;
    row.actions = vec![Action {
        id: "use".into(),
        effect: Effect::Send,
        label: "Use this secret".into(),
        definition_digest: "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
            .into(),
    }];
    body
}

#[test]
fn secret_agent_coverage_round_trips_into_keys_facts_and_rendering() {
    let keys = [false, true].map(|workers| {
        let mut body = secret_input();
        body.expires_at_ms = None;
        let holder = Holder::Agent {
            agent_id: "agent+workers:|*%".into(),
            workers: Some(workers),
        };
        body.rows[0].holder = holder.clone();
        let payload = GrantPayload::encode(body, 1000).unwrap();
        let wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
        assert_eq!(
            wire["rows"][0]["holder"],
            json!({"kind":"agent","agent_id":"agent+workers:|*%","workers":workers})
        );
        let payload = decode(payload.canonical_bytes()).unwrap();
        assert_eq!(*payload.rows()[0].holder(), holder);
        assert_eq!(payload.to_grant_facts(1000).rows[0].workers, Some(workers));
        let key = payload.rows()[0].row_key();
        assert!(valid_row_key(key), "{key}");
        let card = serde_json::to_value(render(&payload, &Names::default())).unwrap();
        assert_eq!(
            card["rows"][0]["holder"],
            json!({"id":"agent+workers:|*%","name":"agent+workers:|*%","name_source":"unknown","workers":workers})
        );
        assert!(card["rows"][0]["subject"].get("workers").is_none());
        assert_eq!(card["rows"][0]["row_key"], key);
        key.to_owned()
    });
    assert_eq!(
        keys,
        [
            "agent:agent+workers:%7C%2A%25|secret:sudo-password|*",
            "agent+workers:agent+workers:%7C%2A%25|secret:sudo-password|*",
        ]
    );
    assert_ne!(keys[0], keys[1]);
    assert!(!valid_row_key("agent+workers:agent|bot:github_app:20418|*"));
}

#[test]
fn encode_and_decode_require_workers_only_on_secret_agent_rows() {
    let mut missing = secret_input();
    let mut extra = input();
    if let Holder::Agent { workers, .. } = &mut missing.rows[0].holder {
        *workers = None;
    }
    if let Holder::Agent { workers, .. } = &mut extra.rows[0].holder {
        *workers = Some(false);
    }
    for body in [missing, extra] {
        let refusal = GrantPayload::encode(body, 1000).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.field.as_str()),
            ("invalid_field", "rows[0].holder.workers")
        );
    }

    let wire = |body| -> Value {
        let payload = GrantPayload::encode(body, 1000).unwrap();
        serde_json::from_slice(payload.canonical_bytes()).unwrap()
    };
    let secret = wire(secret_input());
    let mut missing = secret.clone();
    missing["rows"][0]["holder"]
        .as_object_mut()
        .unwrap()
        .remove("workers");
    let mut non_boolean = secret;
    non_boolean["rows"][0]["holder"]["workers"] = json!("false");
    let mut non_secret_v1 = wire(input());
    non_secret_v1["rows"][0]["holder"]["workers"] = json!(false);
    let mut non_secret_v2 = non_secret_v1.clone();
    non_secret_v2["kind"] = json!("grant-payload/v2");
    let wrong_holders = [
        Holder::Package {
            name: "tool".into(),
        },
        Holder::Flow {
            machine_id: COMPUTER_A.into(),
            flow_id: "flow-A".into(),
            install_id: "install-A".into(),
            version: 1,
            code_hash: "ab".repeat(32),
        },
    ];
    let cases = [missing, non_boolean, non_secret_v1, non_secret_v2]
        .into_iter()
        .chain(wrong_holders.map(|holder| {
            let mut body = secret_input();
            body.rows[0].holder = holder;
            let mut payload = wire(body);
            payload["rows"][0]["holder"]["workers"] = json!(true);
            payload
        }));
    for body in cases {
        let refusal = decode(&serde_jcs::to_vec(&body).unwrap()).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.field.as_str()),
            ("invalid_field", "rows[0].holder.workers"),
            "{}",
            body["rows"][0]["holder"]
        );
    }
}

#[test]
fn secret_rows_refuse_overlapping_agent_coverage_at_the_later_row() {
    let mut body = secret_input();
    body.expires_at_ms = None;
    let payload = GrantPayload::encode(body.clone(), 1000).unwrap();
    let mut wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    let mut broader = wire["rows"][0].clone();
    broader["holder"]["workers"] = json!(true);
    wire["rows"].as_array_mut().unwrap().insert(0, broader);
    let refusal = decode(&serde_jcs::to_vec(&wire).unwrap()).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.field.as_str()),
        ("invalid_field", "rows[1].holder.workers")
    );

    let mut broader = body.rows[0].clone();
    if let Holder::Agent { workers, .. } = &mut broader.holder {
        *workers = Some(true);
    }
    body.rows.push(broader);
    assert_eq!(GrantPayload::encode(body, 1000).unwrap_err(), refusal);
}

#[test]
fn worker_coverage_requires_a_grant_without_expiry() {
    let mut body = secret_input();
    let expires_at_ms = body.expires_at_ms.unwrap();
    let head_only = GrantPayload::encode(body.clone(), 1000).unwrap();
    assert_eq!(
        decode(head_only.canonical_bytes()).unwrap().expires_at_ms(),
        Some(expires_at_ms)
    );

    if let Holder::Agent { workers, .. } = &mut body.rows[0].holder {
        *workers = Some(true);
    }
    let refusal = GrantPayload::encode(body.clone(), 1000).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.field.as_str()),
        ("invalid_field", "rows[0].holder.workers")
    );

    body.expires_at_ms = None;
    let lasting = GrantPayload::encode(body, 1000).unwrap();
    let mut wire: Value = serde_json::from_slice(lasting.canonical_bytes()).unwrap();
    wire["expires_at_ms"] = json!(expires_at_ms);
    assert_eq!(
        decode(&serde_jcs::to_vec(&wire).unwrap()).unwrap_err(),
        refusal
    );
}

#[test]
fn decode_rejects_invalid_local_program_targets_at_their_paths() {
    let payload = GrantPayload::encode(secret_input(), 1000).unwrap();
    let wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    let excessive = (0..17).map(|i| json!({"user":format!("user{i:02}")}));
    let cases = [
        ("empty list", json!([]), ""),
        ("17 targets", Value::Array(excessive.collect()), ""),
        ("duplicate", json!([{"user":"a"},{"user":"a"}]), "[1]"),
        (
            "out of byte order",
            json!([{"user":"A"},{"user":"a"},{"user":"B"}]),
            "[2]",
        ),
        ("empty user", json!([{"user":""}]), "[0].user"),
        ("65 bytes", json!([{"user":"a".repeat(65)}]), "[0].user"),
        ("leading hyphen", json!([{"user":"-root"}]), "[0].user"),
        ("non-ASCII", json!([{"user":"røot"}]), "[0].user"),
        (
            "extra member",
            json!([{"user":"root","extra":true}]),
            "[0].extra",
        ),
    ];
    for (case, targets, suffix) in cases {
        let mut wire = wire.clone();
        wire["rows"][0]["subject"]["destination"]["use"]["targets"] = targets;
        let refusal =
            decode(&serde_jcs::to_vec(&wire).unwrap()).expect_err(&format!("accepted {case}"));
        assert_eq!(refusal.code, "invalid_field", "{case}");
        assert_eq!(
            refusal.field,
            format!("rows[0].subject.destination.use.targets{suffix}"),
            "{case}"
        );
    }
}

#[test]
fn decode_accepts_local_program_target_boundaries_and_byte_order() {
    let payload = GrantPayload::encode(secret_input(), 1000).unwrap();
    let mut wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    let targets = [".".to_owned(), "Root".into(), "_".into(), "r-".repeat(32)]
        .into_iter()
        .chain((0..12).map(|i| format!("root{i:02}")))
        .map(|user| json!({"user":user}))
        .collect();
    wire["rows"][0]["subject"]["destination"]["use"]["targets"] = Value::Array(targets);
    decode(&serde_jcs::to_vec(&wire).unwrap()).unwrap();
}

#[test]
fn encode_and_decode_project_exact_grant_facts() {
    let payload = GrantPayload::encode(input(), 1000).unwrap();
    let payload = decode(payload.canonical_bytes()).unwrap();
    assert_eq!(payload.kind(), PayloadKind::V1);
    assert_eq!(
        payload.to_grant_facts(1000),
        GrantFacts {
            grant_id: GRANT_ID.into(),
            issued_at_ms: 1000,
            expires_at_ms: Some(2000),
            replaces: vec!["ff".repeat(16)],
            rows: vec![RowFacts {
                row_key: "agent:agent%7Ca%25|connection:mail%7Ca|mail_domain:%2A".into(),
                subject: "connection:mail|a".into(),
                workers: None,
                actions: BTreeSet::from(["mail.read".into()]),
                groups: BTreeSet::new(),
            }],
        }
    );
}

#[test]
fn encode_sorts_groups_and_projects_them_separately_from_actions() {
    let mut body = input();
    let row = &mut body.rows[0];
    row.actions.clear();
    row.groups = [
        ("mail.read", "Read", Effect::Read),
        ("mail.change", "Change", Effect::Change),
    ]
    .map(|(id, label, effect)| Group {
        id: id.into(),
        digest: "da".repeat(32),
        label: label.into(),
        effect,
    })
    .to_vec();
    let payload = GrantPayload::encode(body, 1000).unwrap();
    assert_eq!(payload.kind(), PayloadKind::V2);
    let wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    assert_eq!(wire["kind"], "grant-payload/v2");
    assert!(wire["rows"][0].get("actions").is_none());
    assert_eq!(wire["rows"][0]["groups"][0]["id"], "mail.change");
    assert_eq!(wire["rows"][0]["groups"][1]["id"], "mail.read");
    let facts = payload.to_grant_facts(1000);
    assert!(facts.rows[0].actions.is_empty());
    assert_eq!(
        facts.rows[0].groups,
        BTreeSet::from([
            ("mail.change".into(), "da".repeat(32)),
            ("mail.read".into(), "da".repeat(32)),
        ])
    );
}

#[test]
fn render_uses_distinct_prefixes_and_compares_final_names() {
    let payload = GrantPayload::encode(input(), 1000).unwrap();
    let mut names = Names::default();
    names.computers.insert(
        COMPUTER_C.into(),
        Name {
            name: format!("Unknown computer ‹{COMPUTER_A}›"),
            source: "paired".into(),
        },
    );
    let card = render(&payload, &names);
    assert_eq!(card.title, "Allow this access?");
    assert_eq!(card.rows[0].reads, ["Read mail"]);
    assert_eq!(card.rows[0].holder.name, "agent|a%");
    assert_eq!(card.rows[0].holder.name_source, "unknown");
    let holder = serde_json::to_value(&card.rows[0].holder).unwrap();
    assert!(holder.get("workers").is_none());
    assert_eq!(card.rows[0].resource.as_ref().unwrap().key, "*");
    assert_eq!(card.expert.rows[0].actions[0].id, "mail.read");
    assert_eq!(
        card.expert.rows[0].actions[0].definition_digest,
        "de".repeat(32)
    );
    assert_eq!(card.computers[0].short_id, COMPUTER_A);
    assert_eq!(card.computers[1].short_id, COMPUTER_B);
    assert_eq!(card.computers[2].short_id, "abcd1234");
    assert_eq!(
        card.computers[0].name,
        format!("Unknown computer ‹{COMPUTER_A}›")
    );
    assert_eq!(card.computers[0].name_source, "unknown");
    assert_eq!(card.computers[2].name_source, "paired");
    assert_eq!(
        card.computers.iter().map(|c| c.clash).collect::<Vec<_>>(),
        [true, false, true]
    );
}

#[test]
fn render_local_program_names_the_destination_only_computer() {
    let mut body = secret_input();
    body.computers = vec![COMPUTER_A.into()];
    let payload = GrantPayload::encode(body, 1000).unwrap();
    let mut names = Names::default();
    names.computers.insert(
        COMPUTER_B.into(),
        Name {
            name: "Study computer".into(),
            source: "paired".into(),
        },
    );

    for (names, expected_name, expected_source) in [
        (names, "Study computer".into(), "paired"),
        (
            Names::default(),
            format!("Unknown computer ‹{COMPUTER_B}›"),
            "unknown",
        ),
    ] {
        let card = render(&payload, &names);
        assert_eq!(card.computers.len(), 1);
        assert_eq!(card.computers[0].machine_id, COMPUTER_A);
        assert!(card.rows[0].holder.flow.is_none());
        let subject = serde_json::to_value(&card.rows[0].subject).unwrap();
        assert_eq!(
            subject["destination_computer"],
            json!({"name":expected_name,"name_source":expected_source})
        );
        assert_eq!(
            subject["destination_line"],
            format!("Used by sudo on {expected_name}")
        );
    }
}

#[test]
fn render_uses_one_short_id_set_for_the_whole_card() {
    let listed = format!("abcd1234{}", "0".repeat(24));
    let destination_only = format!("abcd1234{}", "f".repeat(24));
    let mut body = secret_input();
    body.computers = vec![listed.clone()];
    body.rows[0]
        .subject
        .destination
        .as_mut()
        .unwrap()
        .machine_id = Some(destination_only);
    let payload = GrantPayload::encode(body, 1000).unwrap();
    let card = render(&payload, &Names::default());

    assert_eq!(card.computers[0].machine_id, listed);
    assert_eq!(card.computers[0].short_id, "abcd12340");
    assert_eq!(card.computers[0].name, "Unknown computer ‹abcd12340›");
    let subject = serde_json::to_value(&card.rows[0].subject).unwrap();
    assert_eq!(
        subject["destination_computer"]["name"],
        "Unknown computer ‹abcd1234f›"
    );
}

#[test]
fn render_omits_destination_computer_without_a_destination_machine() {
    let mut site_login = secret_input();
    site_login.rows[0].subject.destination = Some(SecretDestination {
        kind: SecretKind::SiteLogin,
        r#use: json!({"origin":"https://accounts.example.com"}),
        machine_id: None,
    });
    for body in [input(), site_login] {
        let payload = GrantPayload::encode(body, 1000).unwrap();
        let card = render(&payload, &Names::default());
        let subject = serde_json::to_value(&card.rows[0].subject).unwrap();
        assert!(subject.get("destination_computer").is_none());
    }
}

/// A saved login with one site or several, and its row's one action.
fn login_input(origins: &[&str], sign_in: bool) -> GrantInput {
    let mut body = secret_input();
    let row = &mut body.rows[0];
    row.holder = Holder::Agent {
        agent_id: "agent-A".into(),
        workers: Some(false),
    };
    row.subject.id = "example-login".into();
    row.subject.destination = Some(SecretDestination {
        kind: SecretKind::SiteLogin,
        r#use: match origins {
            [origin] => json!({ "origin": origin }),
            origins => json!({ "origins": origins }),
        },
        machine_id: None,
    });
    if sign_in {
        row.actions = vec![sign_in_action()];
    }
    body
}

fn sign_in_action() -> Action {
    Action {
        id: "sign_in".into(),
        effect: Effect::Send,
        label: "Sign in with this login".into(),
        definition_digest: "18f85fd642e8000935c22e19afc493f765493d0dd3716156e5cb804914ec1630"
            .into(),
    }
}

#[test]
fn a_sentence_says_when_a_login_is_also_for_signing_in() {
    let long = vec!["a".repeat(60); 3].join(".");
    let many: Vec<_> = (1..=4)
        .map(|i| format!("https://{i}.{long}.test"))
        .collect();
    let many: Vec<_> = many.iter().map(String::as_str).collect();
    let two = ["https://a.example.com", "https://b.example.com"];
    for (origins, sign_in, sentence) in [
        (
            &two[..1],
            false,
            "agent-A may use the secret example-login, sent only to https://a.example.com.",
        ),
        (
            &two[..1],
            true,
            "agent-A may sign in to https://a.example.com with the secret example-login.",
        ),
        (
            &two[..],
            true,
            "agent-A may sign in to https://a.example.com and https://b.example.com with the secret example-login.",
        ),
        (
            &many[..],
            true,
            "agent-A may sign in to https://1.aaa",
        ),
    ] {
        let payload = GrantPayload::encode(login_input(origins, sign_in), 1000).unwrap();
        assert_eq!(payload.requires_sign_in_feature(), sign_in);
        // The two rows stand for the same thing, so one can replace the other.
        assert_eq!(
            payload.rows()[0].row_key(),
            "agent:agent-A|secret:example-login|*"
        );
        let line = permission_lines(&payload, &Names::default()).remove(0);
        if origins.len() > 2 {
            assert!(line.starts_with(sentence), "{line}");
            assert!(line.ends_with("aaa.test and 3 more with the secret example-login."), "{line}");
            assert!(line.chars().count() <= 400, "{line}");
        } else {
            assert_eq!(line, sentence);
        }
        let card = render(&payload, &Names::default());
        assert_eq!(
            card.rows[0].sends,
            [if sign_in { "Sign in with this login" } else { "Use this secret" }]
        );
    }
}

#[test]
fn only_an_agent_or_a_package_signs_in_and_only_with_a_login() {
    let login = || login_input(&["https://a.example.com"], true);
    let mut package = login();
    package.rows[0].holder = Holder::Package {
        name: "Notes".into(),
    };
    GrantPayload::encode(package, 1000).unwrap();

    let mut api_key = login();
    api_key.rows[0].subject.destination = api_key_destination(
        json!({"host":"api.example.com","path_prefix":"","location":"authorization_bearer"}),
    );
    let mut sudo = secret_input();
    sudo.rows[0].actions = vec![sign_in_action()];
    let mut flow = login();
    flow.rows[0].holder = credential_input(None).rows[0].holder.clone();
    let mut both = login();
    both.rows[0].actions.extend(
        login_input(&["https://a.example.com"], false).rows[0]
            .actions
            .clone(),
    );
    let mut other_label = login();
    other_label.rows[0].actions[0].label = "Use this secret".into();
    for (name, body) in [
        ("an API key", api_key),
        ("sudo", sudo),
        ("an automation", flow),
        ("both actions", both),
        ("another label", other_label),
    ] {
        assert_eq!(
            GrantPayload::encode(body, 1000).unwrap_err().to_string(),
            "invalid_field at rows[0].actions",
            "{name}"
        );
    }
}

const FLOW_MACHINE: &str = "10000000000000000000000000000000";

fn credential_input(destination: Option<SecretDestination>) -> GrantInput {
    GrantInput {
        grant_id: GRANT_ID.into(),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Flow {
                machine_id: FLOW_MACHINE.into(),
                flow_id: "daily-fetch".into(),
                install_id: "install-A".into(),
                version: 7,
                code_hash: "ab".repeat(32),
            },
            subject: Subject {
                kind: SubjectKind::Credential,
                id: "credential:tokenkey:appstoreconnect".into(),
                destination,
            },
            resource: None,
            actions: vec![Action {
                id: "use-token".into(),
                definition_digest: "ab".repeat(32),
                label: "Use App Store Connect key".into(),
                effect: Effect::Send,
            }],
            groups: vec![],
            methods: Some(vec!["GET".into()]),
        }],
        computers: vec![FLOW_MACHINE.into()],
        expires_at_ms: None,
        replaces: vec![],
    }
}

fn api_key_destination(r#use: Value) -> Option<SecretDestination> {
    Some(SecretDestination {
        kind: SecretKind::AgentApiKey,
        r#use,
        machine_id: None,
    })
}

fn app_store_destination() -> Option<SecretDestination> {
    api_key_destination(
        json!({"host":"api.appstoreconnect.apple.com","path_prefix":"/v1","location":"authorization_bearer"}),
    )
}

fn credential_refusal(body: GrantInput) -> String {
    let refusal = GrantPayload::encode(body, 1000).unwrap_err();
    assert_eq!(refusal.code, "invalid_field");
    refusal.field
}

#[test]
fn flow_credential_destination_is_signed_rendered_and_left_out_of_the_row_key() {
    let payload = GrantPayload::encode(credential_input(app_store_destination()), 1000).unwrap();
    let wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
    assert_eq!(
        wire["rows"][0]["subject"]["destination"],
        json!({"kind":"agent_api_key","use":{"host":"api.appstoreconnect.apple.com","location":"authorization_bearer","path_prefix":"/v1"}})
    );
    assert_eq!(wire["rows"][0]["methods"], json!(["GET"]));
    let decoded = GrantPayload::decode(
        payload.canonical_bytes(),
        RecordFacts {
            id: GRANT_ID,
            computers: &[FLOW_MACHINE.into()],
            payload_digest: &payload.payload_digest(),
            issued_at_ms: 1000,
        },
    )
    .unwrap();
    assert_eq!(decoded, payload);
    let key = payload.rows()[0].row_key();
    assert_eq!(
        key,
        format!(
            "flow:{FLOW_MACHINE}:daily-fetch:install-A:7:{}|credential:credential:tokenkey:appstoreconnect|*",
            "ab".repeat(32)
        )
    );
    assert!(valid_row_key(key));

    // Another destination signs different bytes but keeps the row key.
    let other = GrantPayload::encode(
        credential_input(api_key_destination(
            json!({"host":"api.example.com","path_prefix":"","location":"header:X-Api-Key"}),
        )),
        1000,
    )
    .unwrap();
    assert_ne!(other.canonical_bytes(), payload.canonical_bytes());
    assert_eq!(other.rows()[0].row_key(), key);

    let mut names = Names::default();
    names.subjects.insert(
        "credential:tokenkey:appstoreconnect".into(),
        Name {
            name: "App Store Connect key".into(),
            source: "vault".into(),
        },
    );
    let card = serde_json::to_value(render(&payload, &names)).unwrap();
    assert_eq!(
        card["rows"][0]["subject"],
        json!({
            "id":"credential:tokenkey:appstoreconnect",
            "name":"App Store Connect key",
            "name_source":"vault",
            "destination":{"kind":"agent_api_key","use":{"host":"api.appstoreconnect.apple.com","location":"authorization_bearer","path_prefix":"/v1"}},
            "destination_line":"Sent only to api.appstoreconnect.apple.com/v1",
        })
    );
    assert_eq!(card["rows"][0]["methods"], json!(["GET"]));
}

#[test]
fn flow_credential_destination_refusals_name_their_paths() {
    assert_eq!(
        credential_refusal(credential_input(None)),
        "rows[0].subject.destination"
    );
    assert_eq!(
        credential_refusal(credential_input(Some(SecretDestination {
            kind: SecretKind::SiteLogin,
            r#use: json!({"origin":"https://appstoreconnect.apple.com"}),
            machine_id: None,
        }))),
        "rows[0].subject.destination.kind"
    );
    assert_eq!(
        credential_refusal(credential_input(Some(SecretDestination {
            machine_id: Some(FLOW_MACHINE.into()),
            ..app_store_destination().unwrap()
        }))),
        "rows[0].subject.destination.machine_id"
    );
    assert_eq!(
        credential_refusal(credential_input(api_key_destination(
            json!({"rules":[{"host":"*.appstoreconnect.apple.com","path_prefix":"v1"}],"location":"authorization_bearer"}),
        ))),
        "rows[0].subject.destination.use.rules[0].path_prefix"
    );
    // The secret rules apply unchanged: one exact host uses the flat form.
    assert_eq!(
        credential_refusal(credential_input(api_key_destination(
            json!({"rules":[{"host":"api.appstoreconnect.apple.com","path_prefix":"/v1"}],"location":"authorization_bearer"}),
        ))),
        "rows[0].subject.destination.use.rules"
    );

    // A category stays refused at its ID, with or without a destination.
    for destination in [None, app_store_destination()] {
        let mut body = credential_input(destination);
        body.rows[0].subject.id = "category:api-keys".into();
        assert_eq!(credential_refusal(body), "rows[0].subject.id");
    }

    // A credential held by anything but an automation has no destination.
    let mut body = credential_input(app_store_destination());
    body.rows[0].holder = Holder::Computer;
    body.rows[0].methods = None;
    body.rows[0].groups = vec![Group {
        id: "token.read".into(),
        digest: "cd".repeat(32),
        label: "List apps".into(),
        effect: Effect::Read,
    }];
    assert_eq!(
        credential_refusal(body.clone()),
        "rows[0].subject.destination"
    );
    body.rows[0].subject.destination = None;
    let payload = GrantPayload::encode(body, 1000).unwrap();
    assert_eq!(payload.kind(), PayloadKind::V2);
}

#[test]
fn short_id_is_the_shortest_unique_prefix_of_at_least_eight_characters() {
    let ids = [
        format!("abcd1234{}", "0".repeat(24)),
        format!("abcd1234{}", "f".repeat(24)),
        format!("12345678{}", "0".repeat(24)),
    ];
    assert_eq!(short_id(&ids[0], &ids), "abcd12340");
    assert_eq!(short_id(&ids[1], &ids), "abcd1234f");
    assert_eq!(short_id(&ids[2], &ids), "12345678");
    assert_eq!(short_id("abc", &ids), "abc");
    // Without a unique prefix the full ID is shown.
    let twin = [COMPUTER_A.into(), COMPUTER_B.into()];
    assert_eq!(short_id(COMPUTER_A, &twin), COMPUTER_A);
    // Prefix lengths that split a character are skipped rather than panicking.
    assert_eq!(short_id("abcdefgéh", &[]), "abcdefgé");
}

#[test]
fn encode_rejects_lossy_expiries_and_duplicate_keys() {
    let mut body = input();
    body.expires_at_ms = Some((1 << 53) + 1);
    let refusal = GrantPayload::encode(body, 1000).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.field.as_str()),
        ("invalid_field", "expires_at_ms")
    );

    let mut body = input();
    body.rows.push(body.rows[0].clone());
    let refusal = GrantPayload::encode(body, 1000).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.field.as_str()),
        ("invalid_field", "rows[1]")
    );
}

#[test]
fn decode_checks_size_canonical_form_and_digest_before_field_grammar() {
    let wrong = RecordFacts {
        id: "wrong",
        computers: &[],
        payload_digest: "wrong",
        issued_at_ms: 1000,
    };
    let oversized = GrantPayload::decode(&vec![b' '; 65537], wrong).unwrap_err();
    assert_eq!(oversized.code, "payload_too_large");
    let largest = GrantPayload::decode(&vec![b' '; 65536], wrong).unwrap_err();
    assert_eq!(largest.code, "invalid_json");
    let noncanonical = GrantPayload::decode(b"{ }", wrong).unwrap_err();
    assert_eq!(noncanonical.code, "payload_not_canonical");
    let invalid = GrantPayload::decode(b"{}", wrong).unwrap_err();
    assert_eq!(invalid.code, "payload_digest_mismatch");
    let invalid = decode(&serde_jcs::to_vec(&json!({"grant_id": "wrong"})).unwrap()).unwrap_err();
    assert_eq!(invalid.code, "grant_id_mismatch");
}

fn repository_owner_payload(owner: &str) -> Vec<u8> {
    serde_jcs::to_vec(&json!({
        "kind": "grant-payload/v1",
        "grant_id": GRANT_ID,
        "issuer": "example-guard",
        "decision": "use",
        "rows": [{
            "holder": {"kind": "agent", "agent_id": "agent-example"},
            "subject": {"kind": "bot", "id": "github_app:20418"},
            "resource": {
                "kind": "repository",
                "key": format!("github:{owner}/tools"),
                "label": format!("{owner}/tools"),
            },
            "actions": [{
                "id": "github.issues.read",
                "definition_digest": "de".repeat(32),
                "label": "Read issues",
                "effect": "read",
            }],
        }],
        "computers": [COMPUTER_A, COMPUTER_B, COMPUTER_C],
        "expires_at_ms": null,
        "replaces": [],
    }))
    .unwrap()
}

#[test]
fn repository_owners_accept_one_company_code_suffix() {
    let valid = [
        "anna".to_owned(),
        "example-org".to_owned(),
        "anna_acme".to_owned(),
        "acme_admin".to_owned(),
        "a_123".to_owned(),
        "1_a1b".to_owned(),
        format!("{}_{}", "a".repeat(35), "b".repeat(3)),
        format!("{}_{}", "a".repeat(30), "b".repeat(8)),
        "a".repeat(39),
    ];
    for owner in valid {
        let bytes = repository_owner_payload(&owner);
        let payload = decode(&bytes).unwrap_or_else(|error| panic!("{owner} refused: {error}"));
        let key =
            format!("agent:agent-example|bot:github_app:20418|repository:github:{owner}/tools");
        assert_eq!(payload.rows()[0].row_key(), key);
        assert!(valid_row_key(&key), "{key}");

        let mut body = input();
        body.expires_at_ms = None;
        body.replaces = Vec::new();
        body.rows[0].holder = Holder::Agent {
            agent_id: "agent-example".into(),
            workers: None,
        };
        body.rows[0].subject = Subject {
            kind: SubjectKind::Bot,
            destination: None,
            id: "github_app:20418".into(),
        };
        body.rows[0].resource = Some(Resource {
            kind: ResourceKind::Repository,
            key: format!("github:{owner}/tools"),
            label: format!("{owner}/tools"),
        });
        body.rows[0].actions = vec![Action {
            id: "github.issues.read".into(),
            definition_digest: "de".repeat(32),
            label: "Read issues".into(),
            effect: Effect::Read,
        }];
        let encoded = GrantPayload::encode(body, 1000).unwrap();
        assert_eq!(encoded.canonical_bytes(), bytes.as_slice());
    }

    let invalid = [
        "anna_".to_owned(),
        "_acme".to_owned(),
        "anna_ac".to_owned(),
        "anna_acmeacmea".to_owned(),
        "anna_ac-me".to_owned(),
        "anna_acme_x".to_owned(),
        "anna__acme".to_owned(),
        "anna_Acme".to_owned(),
        "-anna_acme".to_owned(),
        "a".repeat(40),
        format!("{}_{}", "a".repeat(31), "b".repeat(8)),
        format!("{}_{}", "a".repeat(36), "b".repeat(3)),
    ];
    for owner in invalid {
        let bytes = repository_owner_payload(&owner);
        let error = decode(&bytes).expect_err(owner.as_str());
        assert_eq!(
            (error.code, error.field.as_str()),
            ("invalid_field", "rows[0].resource.key"),
            "{owner}"
        );
        let key =
            format!("agent:agent-example|bot:github_app:20418|repository:github:{owner}/tools");
        assert!(!valid_row_key(&key), "{key}");
    }
}

/// The names in a permission, as every program that keeps permissions checks them.
#[test]
fn row_keys_hold_only_well_formed_ids() {
    let hex = "ab".repeat(16);
    let hash = "cd".repeat(32);
    let flow = |machine: &str, flow: &str, install: &str, version: &str, hash: &str| {
        format!("flow:{machine}:{flow}:{install}:{version}:{hash}|ability:browser|*")
    };
    let subject = |id: &str| format!("computer|{id}|*");
    let long = |length: usize| "i".repeat(length);
    let accepted = [
        subject("bot:github_app:1"),
        subject(&format!("bot:github_app:{}", "9".repeat(20))),
        subject("credential:credential:c"),
        subject("credential:category:c"),
        subject("secret:0"),
        subject(&format!("secret:a._-{}", long(60))),
        subject(&format!("connection:{}", long(256))),
        subject("connection:Bücher 🛰"),
        flow(&hex, "daily%3Afetch", "install A~", "1", &hash),
        flow(&hex, &long(256), &long(256), "9007199254740991", &hash),
    ];
    for key in &accepted {
        assert!(valid_row_key(key), "refused {key}");
    }
    let refused = [
        subject("bot:github_app:"),
        subject("bot:github_app:0"),
        subject("bot:github_app:012"),
        subject("bot:github_app:12a"),
        subject(&format!("bot:github_app:{}", "9".repeat(21))),
        subject("bot:gitlab_app:12"),
        subject("credential:credential:"),
        subject("credential:c"),
        subject("secret:"),
        subject("secret:.hidden"),
        subject("secret:a b"),
        subject("secret:ä"),
        subject(&format!("secret:{}", long(65))),
        subject("connection:"),
        subject(&format!("connection:{}", long(257))),
        subject("connection:a%3Ab"),
        flow(&hex[1..], "f", "i", "1", &hash),
        flow(&hex.to_uppercase(), "f", "i", "1", &hash),
        flow(&hex, "", "i", "1", &hash),
        flow(&hex, &long(257), "i", "1", &hash),
        flow(&hex, "ä", "i", "1", &hash),
        flow(&hex, "f", "", "1", &hash),
        flow(&hex, "f", "a\u{7f}", "1", &hash),
        flow(&hex, "f", "i", "0", &hash),
        flow(&hex, "f", "i", "01", &hash),
        flow(&hex, "f", "i", "+1", &hash),
        flow(&hex, "f", "i", "9007199254740992", &hash),
        flow(&hex, "f", "i", "1", &hash[1..]),
    ];
    for key in &refused {
        assert!(!valid_row_key(key), "accepted {key}");
    }
}

/// Text that could look like something else, or that isn't one line, is refused in
/// every place that a person reads.
#[test]
fn hidden_and_overlong_text_is_refused_where_it_stands() {
    let label = |text: String| {
        let mut body = input();
        body.rows[0].actions[0].label = text;
        GrantPayload::encode(body, 1000)
    };
    for text in [
        "ä".repeat(120),
        "Read 👩\u{200d}🔬 mail".into(),
        "\u{2010}\u{2065}".into(),
    ] {
        label(text).unwrap();
    }
    let hidden = [
        '\0', '\n', '\t', '\u{7f}', '\u{85}', '\u{61c}', '\u{200e}', '\u{200f}', '\u{2028}',
        '\u{2029}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
    ];
    let hidden = hidden.map(|c| format!("Read{c}mail"));
    for text in hidden
        .iter()
        .cloned()
        .chain([String::new(), "a".repeat(121)])
    {
        let refusal = label(text.clone()).unwrap_err();
        assert_eq!(refusal.field, "rows[0].actions[0].label", "{text:?}");
    }
    for id in hidden {
        assert!(
            !valid_row_key(&format!("agent:{id}|ability:browser|*")),
            "{id:?}"
        );
    }
}

/// Which members a row has depends on who may use what.
#[test]
fn a_row_has_only_the_members_and_ids_that_it_needs() {
    let group = |id: &str| Group {
        id: id.into(),
        digest: "cd".repeat(32),
        label: "List apps".into(),
        effect: Effect::Read,
    };
    let field = |body: GrantInput| match GrantPayload::encode(body, 1000) {
        Ok(_) => String::new(),
        Err(refusal) => refusal.field,
    };
    type Change = Box<dyn Fn(&mut GrantInput)>;
    let methods = |methods: Option<&[&str]>| -> Change {
        let methods: Option<Vec<String>> =
            methods.map(|list| list.iter().map(|&method| method.into()).collect());
        Box::new(move |body| body.rows[0].methods.clone_from(&methods))
    };
    let groups =
        |id: String| -> Change { Box::new(move |body| body.rows[0].groups = vec![group(&id)]) };
    let issuer = |id: String| -> Change { Box::new(move |body| body.issuer = id.clone()) };

    // An automation that uses a saved key says how; nobody else does.
    let mut flow_secret = secret_input();
    flow_secret.rows[0].holder = credential_input(None).rows[0].holder.clone();
    let mut flow_key = flow_secret.clone();
    flow_key.rows[0].subject.destination = app_store_destination();
    let resource: Change =
        Box::new(|body| body.rows[0].resource = input().rows[0].resource.clone());
    let credential = credential_input(app_store_destination());
    for (name, body, change, refused) in [
        (
            "credential",
            &credential,
            methods(Some(&["GET", "PUT"])),
            "",
        ),
        ("credential", &credential, methods(None), "rows[0].methods"),
        (
            "credential",
            &credential,
            methods(Some(&["get"])),
            "rows[0].methods[0]",
        ),
        ("key", &flow_key, methods(Some(&["GET"])), ""),
        ("key", &flow_key, methods(None), "rows[0].methods"),
        ("program", &flow_secret, methods(None), ""),
        (
            "program",
            &flow_secret,
            methods(Some(&["GET"])),
            "rows[0].methods",
        ),
        (
            "agent",
            &input(),
            methods(Some(&["GET"])),
            "rows[0].methods",
        ),
        ("secret", &secret_input(), resource, "rows[0].resource"),
        (
            "secret",
            &secret_input(),
            groups("list".into()),
            "rows[0].groups",
        ),
        ("group", &input(), groups("g".repeat(128)), ""),
        (
            "group",
            &input(),
            groups("g".repeat(129)),
            "rows[0].groups[0].id",
        ),
        (
            "group",
            &input(),
            groups("a\nb".into()),
            "rows[0].groups[0].id",
        ),
        (
            "issuer",
            &input(),
            issuer(format!("a-{}", "1".repeat(62))),
            "",
        ),
        ("issuer", &input(), issuer("a".repeat(65)), "issuer"),
        ("issuer", &input(), issuer("1a".into()), "issuer"),
        ("issuer", &input(), issuer("a_b".into()), "issuer"),
    ] {
        let mut body = body.clone();
        change(&mut body);
        assert_eq!(field(body), refused, "{name}");
    }

    // A refusal quotes a member's name unless it has only letters, digits and `_`.
    let payload = GrantPayload::encode(input(), 1000).unwrap();
    for (member, path) in [
        ("note_2", "note_2"),
        ("_note", "_note"),
        ("2note", "[\"2note\"]"),
        ("a note", "[\"a note\"]"),
    ] {
        let mut wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
        wire[member] = json!(1);
        let refusal = decode(&serde_jcs::to_vec(&wire).unwrap()).unwrap_err();
        assert_eq!(refusal.field, path);
    }
}
