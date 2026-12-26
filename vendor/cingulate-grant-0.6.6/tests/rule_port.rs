//! Where a saved secret may be used: hosts, ports, origins, methods and the place
//! of the key in a request.

use cingulate_grant::{
    render, rule_text,
    secret_use::{flat_api_key, methods, origins, shape_error, StatementRule, UseRefusal},
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, Names, RecordFacts, Refusal,
    RowInput, SecretDestination, SecretKind, Subject, SubjectKind,
};
use serde_json::{json, Value};

const GRANT_ID: &str = "0123456789abcdef0123456789abcdef";
const COMPUTER: &str = "10000000000000000000000000000000";

fn encode(kind: SecretKind, r#use: Value) -> Result<GrantPayload, Refusal> {
    GrantPayload::encode(
        GrantInput {
            grant_id: GRANT_ID.into(),
            issuer: "claustrum".into(),
            decision: Decision::Use,
            rows: vec![RowInput {
                holder: Holder::Agent {
                    agent_id: "agent-A".into(),
                    workers: Some(false),
                },
                subject: Subject {
                    kind: SubjectKind::Secret,
                    id: "home-server-key".into(),
                    destination: Some(SecretDestination {
                        kind,
                        r#use,
                        machine_id: None,
                    }),
                },
                resource: None,
                actions: vec![Action {
                    id: "use".into(),
                    definition_digest:
                        "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe".into(),
                    label: "Use this secret".into(),
                    effect: Effect::Send,
                }],
                groups: vec![],
                methods: None,
            }],
            computers: vec![COMPUTER.into()],
            expires_at_ms: None,
            replaces: vec![],
        },
        1000,
    )
}

fn flat(mut rule: Value) -> Value {
    rule["location"] = json!("authorization_bearer");
    rule
}

fn list(rules: Value) -> Value {
    json!({"rules":rules,"location":"authorization_bearer"})
}

fn rule(host: &str, path_prefix: &str, port: Option<u16>) -> Value {
    let mut rule = json!({"host":host,"path_prefix":path_prefix});
    if let Some(port) = port {
        rule["port"] = json!(port);
    }
    rule
}

fn api_key(r#use: Value) -> GrantPayload {
    encode(SecretKind::AgentApiKey, r#use.clone())
        .unwrap_or_else(|refusal| panic!("{refusal}: {}", r#use))
}

/// The member that a refusal names, inside `use`.
fn refused(kind: SecretKind, r#use: Value) -> String {
    let refusal = encode(kind, r#use.clone())
        .err()
        .unwrap_or_else(|| panic!("accepted {}", r#use));
    assert_eq!(refusal.code, "invalid_field");
    refusal
        .field
        .strip_prefix("rows[0].subject.destination.use.")
        .unwrap_or_else(|| panic!("{refusal}"))
        .to_owned()
}

fn refused_key(r#use: Value) -> String {
    refused(SecretKind::AgentApiKey, r#use)
}

fn line(r#use: Value) -> String {
    render(&api_key(r#use), &Names::default()).rows[0]
        .subject
        .destination_line
        .clone()
        .unwrap()
}

#[test]
fn both_forms_accept_and_sign_a_port() {
    for port in [1, 80, 442, 444, 8443, 65_535] {
        for written in [
            flat(rule("nas.home.example", "", Some(port))),
            list(json!([
                rule("*.home.example", "/v1", Some(port)),
                rule("nas.home.example", "", Some(port)),
            ])),
            list(json!([rule("*.home.example", "", Some(port))])),
        ] {
            let one = written.pointer("/rules/0").unwrap_or(&written);
            let mut one = one.clone();
            one.as_object_mut().unwrap().remove("location");
            let read: StatementRule = serde_json::from_value(one).unwrap();
            assert_eq!(read.port, Some(port));
            let payload = api_key(written.clone());
            let wire: Value = serde_json::from_slice(payload.canonical_bytes()).unwrap();
            assert_eq!(wire["rows"][0]["subject"]["destination"]["use"], written);
        }
    }
}

#[test]
fn a_changed_port_no_longer_matches_the_records_digest() {
    let signed = api_key(flat(rule("nas.home.example", "", Some(8443))));
    let digest = signed.payload_digest();
    let decode = |payload: &GrantPayload| {
        GrantPayload::decode(
            payload.canonical_bytes(),
            RecordFacts {
                id: GRANT_ID,
                computers: &[COMPUTER.into()],
                payload_digest: &digest,
                issued_at_ms: 1000,
            },
        )
    };
    assert_eq!(decode(&signed).unwrap(), signed);
    for port in [Some(8444), None] {
        let other = api_key(flat(rule("nas.home.example", "", port)));
        assert_eq!(decode(&other).unwrap_err().code, "payload_digest_mismatch");
        // Like the rest of a destination, a port doesn't name another row.
        assert_eq!(other.rows()[0].row_key(), signed.rows()[0].row_key());
    }
}

#[test]
fn a_wrong_port_is_refused_at_the_port() {
    for port in [
        json!(443),
        json!(0),
        json!(65_536),
        json!(-1),
        json!("8443"),
        json!(8443.5),
        json!(true),
        Value::Null,
    ] {
        let mut wrong = rule("nas.home.example", "", None);
        wrong["port"] = port;
        // Whole numbers of the right size are checked later, all others when read.
        let read = serde_json::from_value::<StatementRule>(wrong.clone());
        let fits = wrong["port"].as_u64().is_some_and(|port| port <= 65_535);
        assert_eq!(read.is_ok(), fits, "{wrong}");
        assert_eq!(refused_key(flat(wrong.clone())), "port", "{wrong}");
        let rules = list(json!([rule("api.example.com", "/v1", None), wrong]));
        assert_eq!(refused_key(rules), "rules[1].port", "{wrong}");
        wrong["host"] = json!("*.home.example");
        assert_eq!(refused_key(list(json!([wrong]))), "rules[0].port");
    }
}

#[test]
fn a_wrong_host_or_prefix_is_named_before_the_port() {
    assert_eq!(refused_key(flat(rule("", "v1", Some(443)))), "host");
    assert_eq!(
        refused_key(flat(rule("nas.home.example", "v1", Some(443)))),
        "path_prefix"
    );
    let first = rule("api.example.com", "", None);
    assert_eq!(
        refused_key(list(json!([first, rule("", "v1", Some(443))]))),
        "rules[1].host"
    );
    assert_eq!(
        refused_key(list(json!([
            first,
            rule("nas.home.example", "v1", Some(443))
        ]))),
        "rules[1].path_prefix"
    );
}

#[test]
fn rules_ascend_by_host_then_prefix_then_port_where_no_port_is_443() {
    let nas = |prefix: &str, port| rule("nas.home.example", prefix, port);
    // Between two ports, a rule without one stands at 443. The numbers count, not
    // their digits: 8443 comes after 9.
    let ports = [Some(9), Some(80), None, Some(8443)].map(|port| nas("", port));
    api_key(list(json!(ports)));
    // The prefix counts before the port, and the host before both.
    let sorted = [
        rule("api.example.com", "/v2", Some(9000)),
        nas("", Some(9000)),
        nas("/v1", Some(80)),
    ];
    api_key(list(json!(sorted)));
    for rules in [&ports[..], &sorted[..]] {
        for first in 0..rules.len() {
            for second in first..rules.len() {
                let pair = json!([rules[second], rules[first]]);
                assert_eq!(refused_key(list(pair.clone())), "rules[1]", "{pair}");
            }
        }
    }
    // The first rule out of its place is the one that is named.
    let mut late = ports.clone();
    late.swap(2, 3);
    assert_eq!(refused_key(list(json!(late))), "rules[3]");
}

#[test]
fn the_same_host_and_prefix_may_have_two_ports_but_not_one_port_twice() {
    let nas = |port| rule("nas.home.example", "/v1", port);
    api_key(list(json!([nas(None), nas(Some(8443))])));
    api_key(list(json!([nas(Some(8443)), nas(Some(8444))])));
    for port in [None, Some(8443)] {
        assert_eq!(refused_key(list(json!([nas(port), nas(port)]))), "rules[1]");
    }
}

#[test]
fn an_address_has_one_spelling() {
    for host in ["192.0.2.10", "2001:db8::1"] {
        api_key(flat(rule(host, "", None)));
        api_key(flat(rule(host, "/v1", Some(8443))));
    }
    for host in [
        "[2001:db8::1]",
        "2001:DB8::1",
        "2001:db8:0:0:0:0:0:1",
        "192.0.2.010",
    ] {
        assert_eq!(refused_key(flat(rule(host, "", Some(8443)))), "host");
    }
}

#[test]
fn a_login_origin_gets_neither_a_port_nor_an_address() {
    let login = |written| refused(SecretKind::SiteLogin, written);
    let origin = "https://nas.home.example";
    let other = "https://other.home.example";
    assert_eq!(login(json!({"origin":origin,"port":8443})), "port");
    assert_eq!(
        login(json!({"origins":[origin, other],"port":8443})),
        "port"
    );
    for wrong in [
        "https://nas.home.example:8443",
        "https://192.0.2.10",
        "https://[2001:db8::1]",
    ] {
        assert_eq!(login(json!({"origin":wrong})), "origin", "{wrong}");
    }
}

#[test]
fn the_text_shows_every_port_and_puts_ipv6_in_brackets() {
    for (host, port, path_prefix, text) in [
        ("nas.home.example", None, "", "nas.home.example"),
        ("nas.home.example", None, "/api", "nas.home.example/api"),
        ("nas.home.example", Some(8443), "", "nas.home.example:8443"),
        (
            "nas.home.example",
            Some(8443),
            "/api",
            "nas.home.example:8443/api",
        ),
        ("192.0.2.10", None, "", "192.0.2.10"),
        ("192.0.2.10", None, "/v1", "192.0.2.10/v1"),
        ("192.0.2.10", Some(80), "", "192.0.2.10:80"),
        ("192.0.2.10", Some(80), "/v1", "192.0.2.10:80/v1"),
        ("2001:db8::1", None, "", "[2001:db8::1]"),
        ("2001:db8::1", None, "/v1", "[2001:db8::1]/v1"),
        ("2001:db8::1", Some(8443), "", "[2001:db8::1]:8443"),
        ("2001:db8::1", Some(8443), "/v1", "[2001:db8::1]:8443/v1"),
    ] {
        assert_eq!(rule_text(host, port, path_prefix), text);
        assert_eq!(
            line(flat(rule(host, path_prefix, port))),
            format!("Sent only to {text}")
        );
    }
    assert_eq!(
        line(list(json!([
            rule("*.home.example", "", Some(8443)),
            rule("192.0.2.10", "", None),
            rule("2001:db8::1", "/v1", Some(8443)),
        ]))),
        "Sent only to *.home.example:8443, 192.0.2.10, [2001:db8::1]:8443/v1"
    );
}

fn location(location: &str) -> Result<(), UseRefusal> {
    let rule = StatementRule {
        host: "api.example.com".into(),
        path_prefix: String::new(),
        port: None,
    };
    flat_api_key(&rule, location)
}

#[test]
fn a_key_goes_only_to_the_places_of_the_vaults_grammar() {
    for accepted in [
        "authorization_bearer",
        "header:X-Api-Key",
        "header:!#$%&'*+-.^_`|~",
        &format!("header:{}", "h".repeat(64)),
        "query:api.key_1-a",
        &format!("query:{}", "q".repeat(64)),
        "json_pointer:/",
        "json_pointer:/!auth/a~0b~1c/}",
        &format!("json_pointer:/{}", "p".repeat(255)),
        "authorization_basic:first.last_1@example+tag-x",
        &format!("authorization_basic:{}", "u".repeat(128)),
    ] {
        assert!(location(accepted).is_ok(), "{accepted}");
    }

    const HEADER: &str = "header name must be";
    const RESERVED: &str = "must not name a reserved header";
    const QUERY: &str = "query name must be";
    const LONG: &str = "JSON pointer must start with / and be at most 256 bytes";
    const BYTE: &str = "JSON pointer contains a disallowed byte";
    const TILDE: &str = "JSON pointer must escape ~";
    const USER: &str = "Basic user has an invalid length or character";
    const PLACE: &str = "use.location must be authorization_bearer";
    for (refused, message) in [
        ("header:", HEADER),
        (&format!("header:{}", "h".repeat(65)), HEADER),
        ("header:X Api", HEADER),
        ("header:X-Api:Key", HEADER),
        ("header:X-Äpi", HEADER),
        ("header:Host", RESERVED),
        ("header:cookie", RESERVED),
        ("header:CONTENT-LENGTH", RESERVED),
        ("header:Authorization", RESERVED),
        ("query:", QUERY),
        (&format!("query:{}", "q".repeat(65)), QUERY),
        ("query:api+key", QUERY),
        ("json_pointer:", LONG),
        ("json_pointer:auth", LONG),
        (&format!("json_pointer:/{}", "p".repeat(256)), LONG),
        ("json_pointer:/a b", BYTE),
        ("json_pointer:/a\u{7f}", BYTE),
        ("json_pointer:/ä", BYTE),
        ("json_pointer:/a~", TILDE),
        ("json_pointer:/a~2", TILDE),
        ("authorization_basic:", USER),
        (&format!("authorization_basic:{}", "u".repeat(129)), USER),
        ("authorization_basic:user:password", USER),
        ("bearer", PLACE),
        ("header", PLACE),
        ("cookie:session", PLACE),
    ] {
        let refusal = location(refused)
            .err()
            .unwrap_or_else(|| panic!("accepted {refused}"));
        assert_eq!(refusal.field, "location", "{refused}");
        assert!(
            refusal.message.contains(message),
            "{refused}: {}",
            refusal.message
        );
        // A signed payload is refused at the same member.
        let mut written = rule("api.example.com", "", None);
        written["location"] = json!(refused);
        assert_eq!(refused_key(written), "location");
    }
}

#[test]
fn a_login_names_two_to_four_different_origins_in_order() {
    const COUNT: &str = "must contain 2–4 origins";
    const FORM: &str = "must start with https://";
    const ORDER: &str = "must be strictly ascending";
    const SAME: &str = "must be distinct after removing a trailing :443";
    let [a, b, c, d, e] = ["a", "b", "c", "d", "e"].map(|name| format!("https://{name}.example"));
    let (a443, plain) = (format!("{a}:443"), "http://b.example".to_owned());
    for (written, expected) in [
        (vec![&a, &b], None),
        (vec![&a, &b, &c, &d], None),
        (vec![&a], Some(("origins", COUNT))),
        (vec![&a, &b, &c, &d, &e], Some(("origins", COUNT))),
        (vec![&a, &plain], Some(("origins[1]", FORM))),
        (vec![&b, &a], Some(("origins[1]", ORDER))),
        (vec![&a, &a], Some(("origins[1]", ORDER))),
        (vec![&a, &c, &b], Some(("origins[2]", ORDER))),
        (vec![&a, &a443], Some(("origins[1]", SAME))),
    ] {
        let list: Vec<String> = written.into_iter().cloned().collect();
        let written = json!({"origins": list});
        match (origins(&list), expected) {
            (Ok(()), None) => {
                encode(SecretKind::SiteLogin, written).unwrap();
            }
            (Err(refusal), Some((field, message))) => {
                assert_eq!(refusal.field, field, "{written}");
                assert!(refusal.message.contains(message), "{}", refusal.message);
                assert_eq!(refused(SecretKind::SiteLogin, written), field);
            }
            (result, _) => panic!("{written}: {:?}", result.err().map(|error| error.message)),
        }
    }
}

#[test]
fn methods_are_capital_words_in_order() {
    const FORM: &str = "each use.methods entry must be 1–16 uppercase ASCII letters";
    const ORDER: &str = "use.methods must be strictly ascending";
    let (longest, too_long) = ("M".repeat(16), "M".repeat(17));
    for (written, refused) in [
        (&["GET"][..], None),
        (&["GET", &longest, "POST"], None),
        (&[], Some("use.methods must contain at least one method")),
        (&["GET", ""], Some(FORM)),
        (&["GET", &too_long], Some(FORM)),
        (&["GET", "Post"], Some(FORM)),
        (&["GET", "M-SEARCH"], Some(FORM)),
        (&["POST", "GET"], Some(ORDER)),
        (&["GET", "GET"], Some(ORDER)),
    ] {
        let list: Vec<String> = written.iter().map(|&method| method.into()).collect();
        assert_eq!(methods(&list).err(), refused, "{written:?}");
    }
}

/// A statement that can't be read says what is wrong with its rules.
#[test]
fn an_unreadable_statement_names_the_malformed_rule_or_port() {
    const MEMBERS: &str = "each use.rules entry must contain host and path_prefix strings";
    const PORT: &str = "use.rules port must be a whole number";
    let good = rule("api.example.com", "", None);
    let with = |key: &str, value: Value| {
        let mut rule = good.clone();
        rule[key] = value;
        rule
    };
    let without = |key: &str| {
        let mut rule = good.clone();
        rule.as_object_mut().unwrap().remove(key);
        rule
    };
    for (written, expected) in [
        (json!({"rules": good}), Some("use.rules must be an array")),
        (json!({"rules": [good, with("port", json!(8443))]}), None),
        (json!({"rules": [good, "api.example.com"]}), Some(MEMBERS)),
        (json!({"rules": [good, without("host")]}), Some(MEMBERS)),
        (json!({"rules": [without("path_prefix")]}), Some(MEMBERS)),
        (json!({"rules": [with("host", json!(1))]}), Some(MEMBERS)),
        (
            json!({"rules": [with("path_prefix", Value::Null)]}),
            Some(MEMBERS),
        ),
        (
            json!({"rules": [with("scheme", json!("http"))]}),
            Some(MEMBERS),
        ),
        (
            json!({"rules": [good, with("port", json!(65_536))]}),
            Some(PORT),
        ),
        (json!({"rules": [with("port", Value::Null)]}), Some(PORT)),
        (good.clone(), None),
        (with("port", json!(8443)), None),
        (
            with("port", json!("8443")),
            Some("use.port must be a whole number"),
        ),
        // Without a host it isn't an API key's use, so the port isn't the problem.
        (json!({"origin": "https://a.example", "port": "8443"}), None),
    ] {
        let found = shape_error(&json!({"use": written}));
        assert_eq!(found.is_some(), expected.is_some(), "{written}: {found:?}");
        assert!(
            found
                .unwrap_or_default()
                .starts_with(expected.unwrap_or_default()),
            "{written}"
        );
    }
    assert_eq!(shape_error(&json!({})), None);
}
