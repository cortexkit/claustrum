//! Rules that name a port or an IP address.
use super::*;
use serde_json::{json, Value};

const BEARER: &str = "authorization_bearer";

fn api(fields: Value) -> Result<SecretScope, ValidationError> {
    SecretScope::from_input("agent_api_key", &fields, Some(BEARER))
}

fn target(host: &str, port: u16) -> UseTarget {
    UseTarget::ApiKey {
        scheme: "https".into(),
        host: host.into(),
        port,
        path: "/v1/x".into(),
        query: None,
    }
}

fn aad(scope: &SecretScope) -> Vec<u8> {
    deposit_aad(
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "fed-computer:22222222222222222222222222222222",
        "key",
        scope,
    )
    .unwrap()
}

fn body(scope: &SecretScope) -> Vec<u8> {
    let key = SecretMaterial::ApiKey(Secret::new(b"fixture-service-key".to_vec()));
    sealed_body(scope, &key).unwrap().expose().clone()
}

#[test]
fn a_single_rule_with_a_port_is_one_scope_in_both_input_forms_and_flat_when_shown() {
    let flat = api(json!({"host":"nas.home.example","path_prefix":"/v1","port":8443})).unwrap();
    let listed =
        api(json!({"rules":[{"host":"nas.home.example","path_prefix":"/v1","port":8443}]}))
            .unwrap();
    assert_eq!(flat, listed);
    assert!(flat.is_extended() && flat.is_flat() && flat.names_port_or_address());
    let shown =
        json!({"host":"nas.home.example","path_prefix":"/v1","port":8443,"location":BEARER});
    assert_eq!(flat.use_fields(), shown);
    assert_eq!(
        SecretScope::from_use("agent_api_key", &shown),
        Ok(flat.clone())
    );
    let stored = flat.scope_json().unwrap().unwrap();
    assert_eq!(
        stored,
        r#"[{"host":"nas.home.example","path_prefix":"/v1","port":8443}]"#
    );
    assert_eq!(
        SecretScope::from_columns(
            "agent_api_key",
            None,
            None,
            Some(BEARER),
            None,
            Some(&stored)
        ),
        Ok(flat)
    );
}

#[test]
fn a_port_is_1_to_65535_and_never_written_as_443() {
    for port in [1, 442, 444, 65535] {
        let scope = api(json!({"host":"x.test","port":port})).unwrap();
        assert_eq!(scope.use_fields()["port"], json!(port));
        assert!(api(json!({"rules":[{"host":"x.test","port":port}]})).is_ok());
    }
    for port in [
        json!(0),
        json!(443),
        json!(65536),
        json!("8443"),
        json!(null),
        json!(84.5),
    ] {
        for fields in [
            json!({"host":"x.test","port":port}),
            json!({"rules":[{"host":"x.test","port":port}]}),
            json!({"rules":[{"host":"x.test","port":port},{"host":"y.test"}]}),
            json!({"rules":[{"host":"*.x.test","port":port}]}),
        ] {
            assert_eq!(
                api(fields.clone()),
                Err(ValidationError::InvalidParams),
                "{fields}"
            );
        }
    }
    let spelled = SecretScope::ApiKeyRules {
        rules: vec![SecretRule {
            host: "x.test".into(),
            path_prefix: None,
            port: Some(443),
        }],
        location: BEARER.into(),
    };
    assert!(spelled.canonicalized().is_err() && validate_scope(&spelled).is_err());
    // Without a port a single exact rule keeps its flat form.
    assert!(api(json!({"rules":[{"host":"x.test"}]})).is_err());
}

#[test]
fn a_target_matches_only_the_rule_with_exactly_its_port() {
    let secure = api(json!({"host":"x.test","port":8443})).unwrap();
    let usual = api(json!({"host":"x.test"})).unwrap();
    let mixed = api(json!({"rules":[{"host":"*.x.test","port":8443},{"host":"y.test"}]})).unwrap();
    for (scope, host, port, matches) in [
        (&secure, "x.test", 8443, true),
        (&secure, "x.test", 443, false),
        (&secure, "x.test", 8444, false),
        (&usual, "x.test", 443, true),
        (&usual, "x.test", 8443, false),
        (&mixed, "a.x.test", 8443, true),
        (&mixed, "a.x.test", 443, false),
        (&mixed, "y.test", 8443, false),
        (&mixed, "y.test", 443, true),
    ] {
        assert_eq!(target(host, port).matches(scope), matches, "{host}:{port}");
    }
}

#[test]
fn an_address_has_one_spelling_and_a_login_takes_none() {
    let v4 = api(json!({"host":"192.0.2.10"})).unwrap();
    let v6 = api(json!({"host":"2001:db8::1","port":8443})).unwrap();
    assert!(!v4.is_extended() && v4.names_port_or_address());
    assert!(target("192.0.2.10", 443).matches(&v4));
    assert!(target("2001:db8::1", 8443).matches(&v6));
    assert!(target("2001:db8::1", 8443).validate().is_ok());
    for host in [
        "[2001:db8::1]",
        "2001:DB8::1",
        "192.0.2.010",
        "127.0.0.1",
        "169.254.169.254",
        "3221225994",
    ] {
        assert!(api(json!({"host":host})).is_err(), "{host}");
    }
    // A login names a host, and its target keeps refusing addresses as malformed.
    let login = UseTarget::SiteLogin {
        origin: "https://192.0.2.10".into(),
    };
    assert_eq!(login.validate(), Err(ValidationError::InvalidParams));
    assert!(
        SecretScope::from_input("site_login", &json!({"origin":"https://192.0.2.10"}), None)
            .is_err()
    );
}

#[test]
fn the_port_makes_every_framed_scope_different() {
    let framings: Vec<_> = [
        json!({"rules":[{"host":"x.test","port":8443}]}),
        json!({"host":"x.test"}),
        json!({"rules":[{"host":"x.test","port":8443},{"host":"y.test"}]}),
        json!({"rules":[{"host":"x.test"},{"host":"y.test","port":8443}]}),
        json!({"rules":[{"host":"x.test"},{"host":"y.test"}]}),
    ]
    .into_iter()
    .map(|fields| api(fields).unwrap())
    .collect();
    for (i, a) in framings.iter().enumerate() {
        for b in &framings[i + 1..] {
            assert_ne!(aad(a), aad(b));
            assert_ne!(body(a), body(b));
        }
    }
    // The port is one more field after its own rule's prefix.
    let mut expected = Vec::new();
    for field in [
        "ck-secret-deposit-aad/v2",
        "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "fed-computer:22222222222222222222222222222222",
        "key",
        "agent_api_key",
        "2",
        "x.test",
        "",
        "8443",
        "y.test",
        "",
        BEARER,
    ] {
        push_field(&mut expected, field.as_bytes());
    }
    assert_eq!(aad(&framings[2]), expected);
}

#[test]
fn rules_sort_by_host_then_prefix_then_port() {
    let sent = json!({"rules":[
        {"host":"x.test","port":8443},
        {"host":"x.test","path_prefix":"/a"},
        {"host":"x.test","port":80},
        {"host":"x.test"},
        {"host":"2001:db8::1","port":8443},
        {"host":"192.0.2.10"},
    ]});
    let scope = api(sent).unwrap();
    // The deposit is authenticated in the order it was sent.
    assert_ne!(aad(&scope), aad(&scope.canonicalized().unwrap()));
    assert_eq!(
        scope.canonicalized().unwrap().use_fields()["rules"],
        json!([
            {"host":"192.0.2.10","path_prefix":""},
            {"host":"2001:db8::1","path_prefix":"","port":8443},
            {"host":"x.test","path_prefix":"","port":80},
            {"host":"x.test","path_prefix":""},
            {"host":"x.test","path_prefix":"","port":8443},
            {"host":"x.test","path_prefix":"/a"},
        ])
    );
}

#[test]
fn people_see_the_port_only_when_it_is_not_443_and_brackets_around_ipv6() {
    for (host, port, prefix, shown) in [
        (
            "nas.home.example",
            Some(8443),
            None,
            "nas.home.example:8443",
        ),
        ("nas.home.example", None, Some("/v1"), "nas.home.example/v1"),
        ("192.0.2.10", None, None, "192.0.2.10"),
        (
            "2001:db8::1",
            Some(8443),
            Some("/v1"),
            "[2001:db8::1]:8443/v1",
        ),
        ("2001:db8::1", None, None, "[2001:db8::1]"),
    ] {
        assert_eq!(shown_address(host, port, prefix), shown);
    }
}

#[test]
fn an_automation_gets_only_port_443_and_the_address_it_asked_for() {
    let key = |fields: Value| api(fields).unwrap();
    let mixed = key(json!({"rules":[
        {"host":"192.0.2.10"},
        {"host":"2001:db8::1","path_prefix":"/v1","port":8443},
        {"host":"api.example","path_prefix":"/v1"},
        {"host":"api.example","port":8443},
    ]}));
    let named = key(json!({"host":"api.example","path_prefix":"/v1"}));
    assert_eq!(mixed.for_automation(None), Some(named.clone()));
    assert_eq!(
        mixed.for_automation(Some("2001:db8::1")),
        Some(named.clone())
    );
    let both = json!({"rules":[{"host":"192.0.2.10"},{"host":"api.example","path_prefix":"/v1"}]});
    assert_eq!(mixed.for_automation(Some("192.0.2.10")), Some(key(both)));
    assert_eq!(mixed.for_unrecorded_automation(), Some(named));

    let only_port = key(json!({"host":"api.example","port":8443}));
    assert_eq!(only_port.for_automation(None), None);
    // The key's only host on 443 was on every card, whatever other ports it has.
    let address = key(json!({"rules":[
        {"host":"192.0.2.10"},{"host":"192.0.2.10","path_prefix":"/a"},
        {"host":"api.example","port":8443},
    ]}));
    let shown = address.for_unrecorded_automation().unwrap();
    assert_eq!(shown.address(), Some("192.0.2.10"));
    assert_eq!(address.for_automation(None), None);

    // Without a port or an address nothing changes, in either form.
    for plain in [
        key(json!({"host":"x.test"})),
        key(json!({"rules":[{"host":"*.x.test"}]})),
        key(json!({"rules":[{"host":"x.test"},{"host":"y.test"}]})),
    ] {
        assert_eq!(plain.for_automation(None), Some(plain.clone()));
        assert_eq!(plain.for_unrecorded_automation(), Some(plain));
    }
}

#[test]
fn a_refused_address_is_told_apart_from_a_damaged_scope() {
    let refused = |host: Option<&str>, scope_json: Option<&str>| {
        SecretScope::address_refused("agent_api_key", host, None, Some(BEARER), None, scope_json)
    };
    assert!(refused(Some("127.1"), None));
    assert!(!refused(Some("x.test"), None));
    for address in [
        r#"[{"host":"127.1","path_prefix":""},{"host":"x.test","path_prefix":"/a"}]"#,
        r#"[{"host":"*.1.2","path_prefix":""}]"#,
        r#"[{"host":"127.0.0.1","path_prefix":"","port":8443}]"#,
    ] {
        assert!(refused(None, Some(address)), "{address}");
    }
    for other in [
        "[",
        "[]",
        r#"[{"host":"x.test","path_prefix":""}]"#,
        r#"[{"host":"x.test","path_prefix":"","port":8443}]"#,
        r#"[{"host":"x.test","path_prefix":""},{"host":"127.1","path_prefix":""}]"#,
        r#"[ {"host":"127.1","path_prefix":"","port":8443} ]"#,
        r#"[{"host":"127.1","path_prefix":""},{"host":"127.1","path_prefix":""}]"#,
        r#"[{"host":"x.test","path_prefix":"","tls":1},{"host":"y.test","path_prefix":""}]"#,
    ] {
        assert!(!refused(None, Some(other)), "{other}");
    }
    let signed = json!({"host":"127.1","path_prefix":"/a","port":8443,"location":BEARER});
    assert!(SecretScope::use_names_refused_address(
        "agent_api_key",
        &signed
    ));
}

#[test]
fn a_flat_rule_with_a_port_keeps_the_statement_tags_for_one_host() {
    let flow = FlowIdentity {
        flow_id: "daily-fetch".into(),
        version: 7,
        code_hash: "ab".repeat(32),
        install_id: "install-A".into(),
    };
    let asking = AskingScope {
        owner: "reserved:prefrontal".into(),
        kind: "head".into(),
        scope_ref: "H".into(),
        epoch: 1,
    };
    let methods = ["GET".to_owned()];
    let one = api(json!({"host":"2001:db8::1","port":8443})).unwrap();
    let several = api(json!({"rules":[{"host":"x.test","port":8443},{"host":"y.test"}]})).unwrap();
    for (scope, asker, use_tag, flow_tag) in [
        (
            &one,
            "",
            "ck-secret-use-statement/v1",
            "ck-secret-flow-statement/v1",
        ),
        (&one, "peer", USE_STATEMENT_V2, FLOW_STATEMENT_V2),
        (&several, "", USE_STATEMENT_V3, FLOW_STATEMENT_V3),
        (&several, "peer", USE_STATEMENT_V3, FLOW_STATEMENT_V3),
    ] {
        let subject = AgentApprovalSubject {
            name: "key",
            scope: &asking,
            coverage: "scope",
            agent_id: None,
        };
        let agent = approval_statement_for_asker("r", "m", "i", subject, scope, 1, asker);
        assert_eq!(
            (&agent["v"], &agent["use"]),
            (&json!(use_tag), &scope.use_fields())
        );
        let flow = flow_approval_statement_for_asker(
            "r",
            "m",
            "i",
            "key",
            &flow,
            scope,
            Some(&methods),
            1,
            asker,
        )
        .unwrap();
        assert_eq!(flow["v"], json!(flow_tag));
    }
    assert_eq!(
        one.use_fields(),
        json!({"host":"2001:db8::1","path_prefix":"","port":8443,"location":BEARER})
    );
}
