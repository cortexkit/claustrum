use super::*;

#[test]
fn plan_since_decodes_optional_non_negative_integer_and_rejects_present_wrong_type() {
    let reply = producer_vector_reply("list-scoped-v2.json", "catalog_and_lifecycle");
    assert!(decode_list_scoped_reply(reply.clone())
        .unwrap()
        .credentials
        .iter()
        .all(|row| row.plan_tier_since_ms.is_none()));
    for since in [0, 1, 1_700_000_000_000u64] {
        let mut dated = reply.clone();
        dated["result"]["credentials"][0]["plan_tier_since_ms"] = json!(since);
        assert_eq!(
            decode_list_scoped_reply(dated).unwrap().credentials[0].plan_tier_since_ms,
            Some(since)
        );
    }
    // An explicit null means absent, as for the other optional listing fields.
    let mut null_since = reply.clone();
    null_since["result"]["credentials"][0]["plan_tier_since_ms"] = Value::Null;
    let listing = decode_list_scoped_reply(null_since).unwrap();
    assert_eq!(listing.credentials.len(), 4);
    assert!(listing.undecodable_credentials.is_empty());
    assert_eq!(listing.credentials[0].plan_tier_since_ms, None);
    for malformed in [
        json!("1"),
        json!(true),
        json!([]),
        json!({}),
        json!(-1),
        json!(1.5),
    ] {
        let mut broken = reply.clone();
        broken["result"]["credentials"][0]["plan_tier_since_ms"] = malformed;
        let listing = decode_list_scoped_reply(broken).unwrap();
        assert_eq!(listing.credentials.len(), 3);
        assert_eq!(listing.undecodable_credentials.len(), 1);
        assert!(listing.undecodable_credentials[0].contains("plan_tier_since_ms"));
    }
}

#[test]
fn provider_catalog_client_decodes_real_new_rows_and_old_or_null_metadata() {
    let reply = producer_vector_reply("list-scoped-v2.json", "catalog_and_lifecycle");
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    assert!(listing.undecodable_credentials.is_empty());
    let kimi = listing
        .credentials
        .iter()
        .find(|row| row.id == "apikey:kimi-for-coding")
        .unwrap();
    assert_eq!(kimi.provider.as_deref(), Some("kimi-for-coding"));
    assert_eq!(
        kimi.incarnation.as_deref(),
        Some("00000000000000000000000000000002")
    );
    assert_eq!(kimi.plan_tier_observed_at_ms, Some(1_700_000_000_000));
    for null in [false, true] {
        let mut older = reply.clone();
        for row in older["result"]["credentials"].as_array_mut().unwrap() {
            for field in ["provider", "incarnation", "plan_tier_observed_at_ms"] {
                if null {
                    row[field] = Value::Null;
                } else {
                    row.as_object_mut().unwrap().remove(field);
                }
            }
        }
        let listing = decode_list_scoped_reply(older).unwrap();
        assert_eq!(listing.credentials.len(), 4);
        assert!(listing.credentials.iter().all(|row| row.provider.is_none()
            && row.incarnation.is_none()
            && row.plan_tier_observed_at_ms.is_none()));
    }
    for (field, malformed) in [
        ("provider", json!(1)),
        ("incarnation", json!([])),
        ("plan_tier_observed_at_ms", json!("yesterday")),
    ] {
        let mut broken = reply.clone();
        broken["result"]["credentials"][0][field] = malformed;
        let listing = decode_list_scoped_reply(broken).unwrap();
        assert_eq!(listing.credentials.len(), 3);
        assert_eq!(listing.undecodable_credentials.len(), 1);
        assert!(listing.undecodable_credentials[0].contains(field));
    }
}

fn producer_vector_reply(file: &str, case: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/vectors")
        .join(file);
    let vector: Value = serde_json::from_slice(
        &std::fs::read(path).expect("producer vector must be available in the checkout"),
    )
    .expect("producer vector is JSON");
    vector["cases"]
        .as_array()
        .expect("vector cases")
        .iter()
        .find(|entry| entry["case"] == case)
        .unwrap_or_else(|| panic!("producer vector {file} has no {case}"))["reply"]
        .clone()
}

fn chatgpt_producer_bytes(case_name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/chatgpt-person-identity-v1/samples.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let encoded = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["case"] == case_name)
        .unwrap_or_else(|| panic!("no ChatGPT person sample named {case_name}"))["reply_b64url"]
        .as_str()
        .unwrap();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .unwrap()
}

fn chatgpt_producer_reply(case_name: &str) -> Value {
    serde_json::from_slice(&chatgpt_producer_bytes(case_name)).unwrap()
}

fn gateway_producer_reply(file: &str) -> Value {
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../credentials-module/tests/vectors");
    let bytes = std::fs::read(directory.join(file)).expect("gateway producer sample exists");
    let checksums = std::fs::read_to_string(directory.join("SHA256SUMS"))
        .expect("producer sample checksums exist");
    let expected = checksums
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let digest = fields.next()?;
            (fields.next()? == file).then_some(digest)
        })
        .unwrap_or_else(|| panic!("{file} is missing from producer SHA256SUMS"));
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        expected,
        "producer sample checksum mismatch: {file}"
    );
    serde_json::from_slice(&bytes).expect("gateway producer sample is JSON")
}

#[test]
fn producer_gateway_list_scoped_decodes_gateway_method_and_ipv6_hosts() {
    let listing =
        decode_list_scoped_reply(gateway_producer_reply("gateway-list-scoped-v1.json")).unwrap();
    assert!(listing.undecodable_credentials.is_empty());
    assert!(listing.undecodable_grants.is_empty());
    assert_eq!(listing.credentials.len(), 2);
    assert_eq!(
        listing
            .credentials
            .iter()
            .map(|row| row.id.as_str())
            .collect::<Vec<_>>(),
        ["apikey:anthropic-gw-acme", "apikey:anthropic-gw-acme:empty"]
    );
    for row in listing.credentials {
        assert_eq!(row.auth_method.as_deref(), Some("gateway"));
        assert_eq!(row.hosts, Some(vec!["[::1]".into()]));
        assert_eq!(row.categories, ["llm-gateway"]);
        assert_eq!(row.provider_ids, ["anthropic-gw-acme"]);
        assert_eq!(row.serves, ["anthropic"]);
        assert_eq!(row.fusiform_provider_id, None);
    }
}

#[test]
fn producer_gateway_get_scoped_decodes_settings_and_ipv6_hosts() {
    for (file, expected_headers) in [
        (
            "gateway-get-scoped-v1.json",
            BTreeMap::from([
                ("x-a".into(), "a\"b\\c".into()),
                ("x-z".into(), "engineering".into()),
            ]),
        ),
        ("gateway-get-scoped-empty-headers-v1.json", BTreeMap::new()),
    ] {
        let decoded = decode_credential_reply(gateway_producer_reply(file)).unwrap();
        assert_eq!(decoded.expose(), b"vector-test-key");
        assert_eq!(decoded.base_url.as_deref(), Some("http://[::1]:4000/v1"));
        assert_eq!(decoded.headers, Some(expected_headers));
        assert_eq!(decoded.hosts, Some(vec!["[::1]".into()]));
        assert_eq!(
            decoded.auth,
            Some(AuthDescriptor {
                header: "authorization".into(),
                scheme: AuthScheme::Bearer,
            })
        );
        assert_eq!(decoded.invalid_key, None);
    }
}

#[test]
fn gateway_debug_shows_header_names_but_never_values_or_the_key() {
    let decoded =
        decode_credential_reply(gateway_producer_reply("gateway-get-scoped-v1.json")).unwrap();
    let rendered = format!("{decoded:?}");
    assert!(
        rendered.contains("x-a") && rendered.contains("x-z"),
        "{rendered}"
    );
    for value in ["engineering", "vector-test-key", "b\\\\c"] {
        assert!(!rendered.contains(value), "{value} leaked: {rendered}");
    }
}

#[test]
fn producer_gateway_get_scoped_refuses_malformed_settings() {
    let reply = gateway_producer_reply("gateway-get-scoped-v1.json");
    for (field, malformed) in [
        ("base_url", json!(1)),
        ("base_url", json!([])),
        ("base_url", json!({})),
        ("headers", json!([])),
        ("headers", json!("x-a=a")),
        ("headers", json!({"x-a": 1})),
        ("headers", json!({"x-a": null})),
        ("headers", json!({"x-a": []})),
        ("headers", json!({"x-a": {}})),
    ] {
        let mut malformed_reply = reply.clone();
        malformed_reply["result"][field] = malformed;
        let error = decode_credential_reply(malformed_reply).unwrap_err();
        assert_eq!(
            error.class,
            CredentialErrorClass::InvalidResponse,
            "{field}"
        );
        assert!(error.to_string().contains(field));
    }
}

fn producer_operation(op: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/fixtures/enrollment_wire_contract.json");
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(path).expect("producer fixture must be available in the checkout"),
    )
    .expect("producer fixture is JSON");
    fixture["operations"]
        .as_array()
        .expect("fixture operations")
        .iter()
        .find(|operation| operation["op"] == op)
        .unwrap_or_else(|| panic!("producer fixture has no {op}"))
        .clone()
}

fn producer_reply(reply: &Value) -> Value {
    serde_json::from_str(reply.as_str().expect("serialized producer reply"))
        .expect("producer reply is JSON")
}

#[test]
fn provider_catalog_decodes_producer_fusiform_ids_and_hosts() {
    let reply = producer_vector_reply("list-scoped-v2.json", "descriptor_presence");
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    assert!(listing.undecodable_credentials.is_empty());
    assert_eq!(listing.credentials.len(), 3);
    for (decoded, wire) in listing
        .credentials
        .iter()
        .zip(reply["result"]["credentials"].as_array().unwrap())
    {
        assert_eq!(decoded.id, wire["id"].as_str().unwrap());
        assert_eq!(serde_json::to_value(&decoded.hosts).unwrap(), wire["hosts"]);
        assert_eq!(
            decoded.fusiform_provider_id.as_deref(),
            wire.get("fusiform_provider_id").and_then(Value::as_str)
        );
    }
    let openai = listing
        .credentials
        .iter()
        .find(|row| row.id == "apikey:openai")
        .unwrap();
    assert_eq!(openai.hosts, Some(vec!["api.openai.com".into()]));
    assert_eq!(openai.fusiform_provider_id.as_deref(), Some("openai"));
    let oauth = listing
        .credentials
        .iter()
        .find(|row| row.id == "oauth:anthropic")
        .unwrap();
    assert_eq!(oauth.fusiform_provider_id.as_deref(), Some("anthropic"));
}

#[test]
fn list_scoped_decodes_login_hosts_without_static_auth() {
    let reply = producer_vector_reply("list-scoped-v2.json", "descriptor_presence");
    let id = "oauth:anthropic";
    let login = reply["result"]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap();
    for field in ["auth", "invalid_key"] {
        assert!(login.get(field).is_none());
    }
    let listing = decode_list_scoped_reply(reply).unwrap();
    assert!(listing.undecodable_credentials.is_empty());
    let login = listing.credentials.iter().find(|row| row.id == id).unwrap();
    assert_eq!(login.hosts, Some(vec!["api.anthropic.com".into()]));
}

#[test]
fn list_scoped_decodes_optional_workspace_scopes_and_refuses_malformed_arrays() {
    let mut reply = producer_vector_reply("list-scoped-v2.json", "descriptor_presence");
    let scopes = [
        "email",
        "https://www.googleapis.com/auth/gmail.send",
        "openid",
    ];
    reply["result"]["credentials"][0]["scopes"] = json!(scopes);
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    assert_eq!(
        listing.credentials[0].scopes,
        Some(scopes.map(str::to_owned).to_vec())
    );
    assert!(listing.credentials[1].scopes.is_none());
    reply["result"]["credentials"][0]["scopes"] = Value::Null;
    assert!(
        decode_list_scoped_reply(reply.clone()).unwrap().credentials[0]
            .scopes
            .is_none()
    );
    for bad in [json!("openid"), json!(["openid", 9]), json!({})] {
        reply["result"]["credentials"][0]["scopes"] = bad;
        let listing = decode_list_scoped_reply(reply.clone()).unwrap();
        assert_eq!(listing.credentials.len(), 2);
        assert_eq!(listing.undecodable_credentials.len(), 1);
    }
}

#[test]
fn provider_catalog_decodes_empty_hosts_missing_from_vectors() {
    let mut reply = producer_vector_reply("list-scoped-v2.json", "descriptor_presence");
    // The vectors omit explicitly empty host lists; exercise that presence separately.
    reply["result"]["credentials"][2]["hosts"] = json!([]);
    let listing = decode_list_scoped_reply(reply).unwrap();
    assert!(listing.undecodable_credentials.is_empty());
    assert_eq!(
        listing.credentials[1].fusiform_provider_id.as_deref(),
        Some("openai")
    );
    assert_eq!(listing.credentials[2].hosts, Some(vec![]));
}

#[test]
fn provider_catalog_decodes_omitted_and_null_fusiform_ids_and_hosts_as_absent() {
    for null in [false, true] {
        let mut reply = producer_vector_reply("list-scoped-v2.json", "descriptor_presence");
        for row in reply["result"]["credentials"].as_array_mut().unwrap() {
            for field in ["fusiform_provider_id", "hosts"] {
                if null {
                    row[field] = Value::Null;
                } else {
                    row.as_object_mut().unwrap().remove(field);
                }
            }
        }
        let listing = decode_list_scoped_reply(reply).unwrap();
        assert_eq!(listing.credentials.len(), 3);
        assert!(listing.undecodable_credentials.is_empty());
        assert!(listing
            .credentials
            .iter()
            .all(|row| row.fusiform_provider_id.is_none() && row.hosts.is_none()));
    }
}

#[test]
fn provider_catalog_refuses_malformed_fusiform_ids_and_hosts_row_locally() {
    for (field, malformed) in [
        ("fusiform_provider_id", json!(1)),
        ("fusiform_provider_id", json!([])),
        ("hosts", json!("api.openai.com")),
        ("hosts", json!([1])),
        ("hosts", json!([null])),
    ] {
        let mut reply = producer_vector_reply("list-scoped-v2.json", "descriptor_presence");
        reply["result"]["credentials"][0][field] = malformed;
        let listing = decode_list_scoped_reply(reply).unwrap();
        assert_eq!(listing.credentials.len(), 2);
        assert_eq!(listing.undecodable_credentials.len(), 1);
        assert!(listing.undecodable_credentials[0].contains(field));
    }
}

#[test]
fn scoped_inventory_decodes_the_recorded_mcp_resource_as_optional_metadata() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/vectors/list-scoped-mcp-v1.json");
    let mut reply: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    assert_eq!(
        listing.credentials[0].resource.as_deref(),
        Some("https://server.example.test/other/mcp")
    );
    let row = &mut reply["result"]["credentials"][0];
    row.as_object_mut().unwrap().remove("resource");
    assert!(
        decode_list_scoped_reply(reply.clone()).unwrap().credentials[0]
            .resource
            .is_none()
    );
    reply["result"]["credentials"][0]["resource"] = json!([]);
    assert!(decode_list_scoped_reply(reply)
        .unwrap()
        .undecodable_credentials[0]
        .contains("resource"));
}

#[test]
fn producer_get_scoped_decodes_real_auth_hosts_and_invalid_key() {
    for case in ["catalog_with_evidence", "catalog_without_evidence"] {
        let reply = producer_vector_reply("get-scoped-v1.json", case);
        let decoded = decode_credential_reply(reply.clone()).unwrap();
        assert_eq!(decoded.expose(), b"vector-test-key");
        assert_eq!(decoded.base_url, None);
        assert_eq!(decoded.headers, None);
        assert_eq!(
            decoded.auth,
            Some(AuthDescriptor {
                header: "authorization".into(),
                scheme: AuthScheme::Bearer
            })
        );
        assert_eq!(
            serde_json::to_value(&decoded.hosts).unwrap(),
            reply["result"]["hosts"]
        );
        let expected_evidence = if case == "catalog_with_evidence" {
            assert_eq!(decoded.hosts, Some(vec!["api.openai.com".into()]));
            Some(InvalidKeyEvidence {
                status: 401,
                error_code: Some("invalid_api_key".into()),
                error_code_field: Some("/error/code".into()),
            })
        } else {
            assert_eq!(reply["result"].get("invalid_key"), Some(&Value::Null));
            None
        };
        assert_eq!(decoded.invalid_key, expected_evidence);
    }
    let reply = producer_vector_reply("get-scoped-v1.json", "oauth_hosts_only");
    for field in ["auth", "invalid_key"] {
        assert!(reply["result"].get(field).is_none());
    }
    let decoded = decode_credential_reply(reply).unwrap();
    assert_eq!(decoded.expose(), b"vector-test-key");
    assert_eq!(decoded.auth, None);
    assert_eq!(decoded.hosts, Some(vec!["api.anthropic.com".into()]));
    assert_eq!(decoded.invalid_key, None);
}

#[test]
fn producer_get_scoped_decodes_descriptor_values_missing_from_vectors() {
    // Preserve the catalog descriptors and inject only wire values absent from the vectors.
    let mut reply = producer_vector_reply("get-scoped-v1.json", "oauth_hosts_only");
    reply["result"]["auth"] = json!({"header": "authorization", "scheme": "raw"});
    let decoded = decode_credential_reply(reply).unwrap();
    assert_eq!(
        decoded.auth,
        Some(AuthDescriptor {
            header: "authorization".into(),
            scheme: AuthScheme::Raw
        })
    );
    for status in [0, 65535] {
        let mut reply = producer_vector_reply("get-scoped-v1.json", "oauth_hosts_only");
        reply["result"]["hosts"] = json!([]);
        reply["result"]["invalid_key"] =
            json!({"status": status, "error_code": null, "error_code_field": null});
        let decoded = decode_credential_reply(reply).unwrap();
        assert_eq!(decoded.hosts, Some(vec![]));
        assert_eq!(
            decoded.invalid_key,
            Some(InvalidKeyEvidence {
                status,
                error_code: None,
                error_code_field: None
            })
        );
    }
}

#[test]
fn producer_get_scoped_decodes_omitted_and_null_descriptors_as_absent() {
    for null in [false, true] {
        let mut reply = producer_vector_reply("get-scoped-v1.json", "catalog_with_evidence");
        for field in ["auth", "hosts", "invalid_key", "base_url", "headers"] {
            if null {
                reply["result"][field] = Value::Null;
            } else {
                reply["result"].as_object_mut().unwrap().remove(field);
            }
        }
        let decoded = decode_credential_reply(reply).unwrap();
        assert_eq!(decoded.auth, None);
        assert_eq!(decoded.hosts, None);
        assert_eq!(decoded.invalid_key, None);
        assert_eq!(decoded.base_url, None);
        assert_eq!(decoded.headers, None);
    }
}

#[test]
fn provider_catalog_listing_keeps_rows_with_new_or_unknown_auth_schemes() {
    let mut reply = producer_vector_reply("list-scoped-v2.json", "descriptor_presence");
    let original = decode_list_scoped_reply(reply.clone()).unwrap();
    assert_eq!(original.credentials.len(), 3);
    assert!(original.undecodable_credentials.is_empty());
    for (index, scheme) in ["key", "future-auth"].into_iter().enumerate() {
        reply["result"]["credentials"][index]["auth"] =
            json!({"header": "authorization", "scheme": scheme});
    }
    assert_eq!(decode_list_scoped_reply(reply).unwrap(), original);
}

#[test]
fn producer_get_scoped_decodes_supported_and_preserves_unsupported_auth_schemes() {
    for (wire, scheme) in [
        ("key", AuthScheme::Key),
        ("token", AuthScheme::Token),
        ("basic", AuthScheme::Basic),
        ("future-auth", AuthScheme::Other("future-auth".into())),
    ] {
        let mut reply = producer_vector_reply("get-scoped-v1.json", "catalog_with_evidence");
        reply["result"]["auth"]["scheme"] = json!(wire);
        let decoded = decode_credential_reply(reply).unwrap();
        assert_eq!(decoded.expose(), b"vector-test-key");
        assert_eq!(
            decoded.auth,
            Some(AuthDescriptor {
                header: "authorization".into(),
                scheme,
            })
        );
    }
}

#[test]
fn producer_get_scoped_refuses_malformed_auth_hosts_and_invalid_key() {
    for (field, malformed) in [
        ("auth", json!([])),
        ("auth", json!("bearer")),
        ("auth", json!({})),
        ("auth", json!({"header": 1, "scheme": "raw"})),
        ("auth", json!({"header": "authorization"})),
        ("auth", json!({"header": "authorization", "scheme": 42})),
        ("auth", json!({"header": "authorization", "scheme": null})),
        ("hosts", json!("api.openai.com")),
        ("hosts", json!([1])),
        ("hosts", json!([null])),
        ("invalid_key", json!([])),
        ("invalid_key", json!("unauthorized")),
        ("invalid_key", json!({})),
        ("invalid_key", json!({"status": "401"})),
        ("invalid_key", json!({"status": 1.5})),
        ("invalid_key", json!({"status": -1})),
        ("invalid_key", json!({"status": 65536})),
        (
            "invalid_key",
            json!({"status": 401, "error_code": 1, "error_code_field": null}),
        ),
        (
            "invalid_key",
            json!({"status": 401, "error_code": null, "error_code_field": []}),
        ),
        (
            "invalid_key",
            json!({"status": 401, "error_code": "invalid_api_key", "error_code_field": null}),
        ),
        (
            "invalid_key",
            json!({"status": 401, "error_code": null, "error_code_field": "/error/code"}),
        ),
    ] {
        let mut reply = producer_vector_reply("get-scoped-v1.json", "catalog_with_evidence");
        reply["result"][field] = malformed;
        let error = decode_credential_reply(reply).unwrap_err();
        assert_eq!(
            error.class,
            CredentialErrorClass::InvalidResponse,
            "{field}"
        );
        assert!(error.to_string().contains(field));
    }
}

#[test]
fn malformed_grant_tuples_fail_closed_without_discarding_healthy_entries() {
    let valid =
        json!({"selector_kind": "category", "selector": "llm-provider", "operation": "read"});
    for field in ["selector_kind", "selector", "operation"] {
        for invalid in [None, Some(Value::Null), Some(json!(17)), Some(json!(""))] {
            let mut malformed = valid.clone();
            let tuple = malformed.as_object_mut().unwrap();
            if let Some(value) = invalid {
                tuple.insert(field.to_string(), value);
            } else {
                tuple.remove(field);
            }
            let listing = decode_list_scoped_reply(json!({"result": {
                "credentials": [{"id": "oauth:anthropic", "categories": [], "type": "oauth",
                    "serves": [], "state": "active", "record_version": 1, "operations": ["read"]}],
                "grant_tuples": [valid.clone(), malformed, valid.clone()], "view": "v"
            }}))
            .expect("a malformed tuple is local to that tuple");
            let expected = ListedGrant {
                selector_kind: "category".into(),
                selector: "llm-provider".into(),
                operation: "read".into(),
            };
            assert_eq!(
                listing.grant_tuples,
                [expected.clone(), expected],
                "{field}"
            );
            assert_eq!(
                listing.undecodable_grants,
                [format!("grant tuple 1: {field} is not a non-empty string")]
            );
            assert_eq!(listing.credentials.len(), 1);
            assert_eq!(listing.credentials[0].id, "oauth:anthropic");
            assert!(listing.undecodable_credentials.is_empty());
            assert_eq!(listing.view, "v");
        }
    }
}

#[test]
fn producer_list_scoped_reply_decodes_every_metadata_field_and_grant() {
    let operation = producer_operation("credential.list_scoped");
    let listing = decode_list_scoped_reply(producer_reply(&operation["reply"])).unwrap();
    assert_eq!(
        listing,
        ScopedCredentialListing {
            credentials: vec![
                ListedCredential {
                    provider: Some("antigravity".into()),
                    same_key: None,
                    incarnation: Some("0123456789abcdef0123456789abcdef".into()),
                    plan_tier_observed_at_ms: None,
                    plan_tier_since_ms: None,
                    token_ends_at_ms: None,
                    signed_in_at_ms: None,
                    shared_copy: None,
                    condition: None,
                    github_app: None,
                    fusiform_provider_id: Some("google".into()),
                    resource: None,
                    scopes: None,
                    hosts: Some(vec![
                        "cloudcode-pa.googleapis.com".into(),
                        "daily-cloudcode-pa.googleapis.com".into(),
                    ]),
                    id: "antigravity:google".into(),
                    categories: vec!["llm-provider".into()],
                    credential_type: "oauth".into(),
                    serves: vec!["google".into(), "anthropic".into(), "openai".into()],
                    provider_ids: vec!["google-antigravity".into()],
                    auth_method: Some("antigravity".into()),
                    refresh_adapter: Some("antigravity".into()),
                    state: "active".into(),
                    record_version: 5,
                    operations: vec!["read".into()],
                    account_id: None,
                    email: None,
                    org_name: None,
                    org_id: None,
                    person_id: None,
                    plan_tier: None,
                    plan_tier_source: None,
                    charge_basis: Default::default(),
                    charge_basis_source: Default::default(),
                    charge_allowance: None,
                },
                ListedCredential {
                    provider: Some("openrouter".into()),
                    same_key: None,
                    incarnation: Some("0123456789abcdef0123456789abcdef".into()),
                    plan_tier_observed_at_ms: None,
                    plan_tier_since_ms: None,
                    token_ends_at_ms: None,
                    signed_in_at_ms: None,
                    shared_copy: None,
                    condition: None,
                    github_app: None,
                    fusiform_provider_id: Some("openrouter".into()),
                    resource: None,
                    scopes: None,
                    hosts: Some(vec!["openrouter.ai".into()]),
                    id: "apikey:openrouter".into(),
                    categories: vec!["llm-provider".into()],
                    credential_type: "apikey".into(),
                    serves: [
                        "anthropic",
                        "openai",
                        "google",
                        "xai",
                        "deepseek",
                        "mistral",
                        "moonshot",
                        "zhipu",
                        "meta",
                        "qwen",
                        "perplexity",
                        "nvidia",
                        "minimax",
                        "xiaomi",
                        "stepfun",
                        "inception"
                    ]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                    provider_ids: vec!["openrouter".into()],
                    auth_method: Some("apikey".into()),
                    refresh_adapter: None,
                    state: "active".into(),
                    record_version: 3,
                    operations: vec!["read".into()],
                    account_id: None,
                    email: None,
                    org_name: None,
                    org_id: None,
                    person_id: None,
                    plan_tier: None,
                    plan_tier_source: None,
                    charge_basis: Default::default(),
                    charge_basis_source: Default::default(),
                    charge_allowance: None,
                },
                ListedCredential {
                    provider: Some("openai".into()),
                    same_key: None,
                    incarnation: Some("0123456789abcdef0123456789abcdef".into()),
                    plan_tier_observed_at_ms: None,
                    plan_tier_since_ms: None,
                    token_ends_at_ms: None,
                    signed_in_at_ms: None,
                    shared_copy: None,
                    condition: None,
                    github_app: None,
                    fusiform_provider_id: Some("openai".into()),
                    resource: None,
                    scopes: None,
                    hosts: Some(vec!["chatgpt.com".into()]),
                    id: "chatgpt:openai".into(),
                    categories: vec!["llm-provider".into()],
                    credential_type: "oauth".into(),
                    serves: vec!["openai".into()],
                    provider_ids: vec![],
                    auth_method: Some("chatgpt".into()),
                    refresh_adapter: Some("openai".into()),
                    state: "active".into(),
                    record_version: 11,
                    operations: vec!["read".into()],
                    account_id: None,
                    email: None,
                    org_name: None,
                    org_id: None,
                    person_id: None,
                    plan_tier: Some("pro_200".into()),
                    plan_tier_source: Some("detected".into()),
                    charge_basis: Default::default(),
                    charge_basis_source: Default::default(),
                    charge_allowance: None,
                },
                ListedCredential {
                    provider: None,
                    same_key: None,
                    incarnation: Some("0123456789abcdef0123456789abcdef".into()),
                    plan_tier_observed_at_ms: None,
                    plan_tier_since_ms: None,
                    token_ends_at_ms: None,
                    signed_in_at_ms: None,
                    shared_copy: None,
                    condition: None,
                    github_app: Some(ListedGitHubApp {
                        app_id: "4617236".into(),
                        slug: "plex-alfonso".into(),
                        created_by: None,
                        created_at_ms: None,
                        agent: None,
                    }),
                    fusiform_provider_id: None,
                    resource: None,
                    scopes: None,
                    hosts: None,
                    id: "github_app:plex-alfonso".into(),
                    categories: vec!["github-app-native".into()],
                    credential_type: "github_app".into(),
                    serves: vec![],
                    provider_ids: vec![],
                    auth_method: None,
                    refresh_adapter: Some("github_app".into()),
                    state: "active".into(),
                    record_version: 2,
                    operations: vec!["read".into()],
                    account_id: None,
                    email: None,
                    org_name: None,
                    org_id: None,
                    person_id: None,
                    plan_tier: None,
                    plan_tier_source: None,
                    charge_basis: Default::default(),
                    charge_basis_source: Default::default(),
                    charge_allowance: None,
                },
                ListedCredential {
                    provider: Some("anthropic".into()),
                    same_key: None,
                    incarnation: Some("0123456789abcdef0123456789abcdef".into()),
                    plan_tier_observed_at_ms: None,
                    plan_tier_since_ms: None,
                    token_ends_at_ms: None,
                    signed_in_at_ms: None,
                    shared_copy: None,
                    condition: None,
                    github_app: None,
                    fusiform_provider_id: Some("anthropic".into()),
                    resource: None,
                    scopes: None,
                    hosts: Some(vec!["api.anthropic.com".into()]),
                    id: "oauth:anthropic".into(),
                    categories: vec!["anthropic-native".into(), "llm-provider".into()],
                    credential_type: "oauth".into(),
                    serves: vec!["anthropic".into()],
                    provider_ids: vec!["anthropic".into(), "claude-code".into()],
                    auth_method: Some("oauth".into()),
                    refresh_adapter: Some("anthropic".into()),
                    state: "active".into(),
                    record_version: 232,
                    operations: vec!["read".into()],
                    account_id: Some("00000000-0000-4000-8000-000000000000".into()),
                    email: Some("consumer@example.invalid".into()),
                    org_name: Some("Example Org".into()),
                    org_id: None,
                    person_id: None,
                    plan_tier: Some("max_20x".into()),
                    plan_tier_source: Some("operator".into()),
                    charge_basis: Default::default(),
                    charge_basis_source: Default::default(),
                    charge_allowance: None,
                },
            ],
            grant_tuples: vec![
                ListedGrant {
                    selector_kind: "category".into(),
                    selector: "llm-provider".into(),
                    operation: "read".into()
                },
                ListedGrant {
                    selector_kind: "category".into(),
                    selector: "github-app-native".into(),
                    operation: "read".into()
                },
            ],
            view: "C4OA9nOwMurbIx0zCDLWRnSDbtrvdxM8ngd5b5CiM4k=".into(),
            undecodable_credentials: vec![],
            undecodable_grants: vec![],
        }
    );
}

#[test]
fn org_id_listing_decodes_producer_sample_and_quarantines_malformed_rows() {
    let mut reply = producer_vector_reply("list-scoped-v2.json", "learned_org");
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    let learned = &listing.credentials[0];
    assert_eq!(learned.id, "apikey:anthropic:work");
    assert_eq!(
        learned.org_id.as_deref(),
        Some("c57dea1d-dfac-4ad7-9dee-123456789abc")
    );
    assert_eq!(learned.account_id, None);
    assert!(listing.undecodable_credentials.is_empty());

    let legacy = producer_vector_reply("list-scoped-v2.json", "catalog_and_lifecycle");
    let healthy = decode_list_scoped_reply(legacy.clone())
        .unwrap()
        .credentials;
    assert!(!healthy.is_empty());
    assert!(healthy.iter().all(|row| row.org_id.is_none()));
    reply["result"]["credentials"]
        .as_array_mut()
        .unwrap()
        .extend(
            legacy["result"]["credentials"]
                .as_array()
                .unwrap()
                .iter()
                .cloned(),
        );

    for valid in ["Aaz09-_.:".to_string(), "a".repeat(128)] {
        let mut valid_reply = reply.clone();
        valid_reply["result"]["credentials"][0]["org_id"] = json!(valid);
        let listing = decode_list_scoped_reply(valid_reply).unwrap();
        assert_eq!(
            listing.credentials[0].org_id.as_deref(),
            Some(valid.as_str())
        );
        assert!(listing.undecodable_credentials.is_empty());
    }
    // An explicit null means absent, as for the other optional listing fields.
    let mut null_org = reply.clone();
    null_org["result"]["credentials"][0]["org_id"] = Value::Null;
    let listing = decode_list_scoped_reply(null_org).unwrap();
    assert!(listing.undecodable_credentials.is_empty());
    assert_eq!(listing.credentials[0].org_id, None);
    for malformed in [
        json!(7),
        json!(""),
        json!("a".repeat(129)),
        json!("a/b"),
        json!("id\n"),
        json!("id\u{200b}"),
    ] {
        let mut broken = reply.clone();
        broken["result"]["credentials"][0]["org_id"] = malformed;
        let listing = decode_list_scoped_reply(broken).unwrap();
        assert_eq!(listing.credentials, healthy);
        assert_eq!(listing.undecodable_credentials.len(), 1);
        assert!(listing.undecodable_credentials[0].starts_with("apikey:anthropic:work: org_id "));
    }
}

#[test]
fn chatgpt_person_id_replays_present_absent_and_two_seat_producer_samples() {
    let before = decode_list_scoped_reply(chatgpt_producer_reply("before_list_scoped")).unwrap();
    assert!(before.undecodable_credentials.is_empty());
    assert_eq!(before.credentials.len(), 1);
    assert_eq!(
        before.credentials[0].account_id.as_deref(),
        Some("workspace-synthetic-shared")
    );
    assert_eq!(before.credentials[0].person_id, None);
    let before_get = decode_credential_reply(chatgpt_producer_reply("before_get_scoped")).unwrap();
    assert_eq!(before_get.person_id, None);

    let established =
        decode_list_scoped_reply(chatgpt_producer_reply("established_list_scoped")).unwrap();
    assert_eq!(
        established.credentials[0].person_id.as_deref(),
        Some("person-synthetic-first")
    );
    let established_get =
        decode_credential_reply(chatgpt_producer_reply("established_get_scoped")).unwrap();
    assert_eq!(
        established_get.person_id.as_deref(),
        Some("person-synthetic-first")
    );

    let seats =
        decode_list_scoped_reply(chatgpt_producer_reply("workspace_seats_list_scoped")).unwrap();
    assert!(seats.undecodable_credentials.is_empty());
    assert_eq!(seats.credentials.len(), 2);
    assert!(seats
        .credentials
        .iter()
        .all(|row| row.account_id.as_deref() == Some("workspace-synthetic-shared")));
    assert_eq!(
        seats
            .credentials
            .iter()
            .map(|row| row.person_id.as_deref())
            .collect::<Vec<_>>(),
        [
            Some("person-synthetic-first"),
            Some("person-synthetic-second")
        ]
    );

    let replaced = decode_credential_reply(chatgpt_producer_reply("relogin_get_scoped")).unwrap();
    assert_eq!(
        replaced.person_id.as_deref(),
        Some("person-synthetic-relogin")
    );
    assert_eq!(replaced.record_version, "3");
    let before_watch = WatchNotice::decode(&chatgpt_producer_bytes("before_watch_scoped")).unwrap();
    let established_watch =
        WatchNotice::decode(&chatgpt_producer_bytes("established_watch_scoped")).unwrap();
    assert_ne!(before_watch.view, established_watch.view);
}

#[test]
fn chatgpt_person_id_replays_shared_copy_producer_samples() {
    let copies =
        decode_list_scoped_reply(chatgpt_producer_reply("shared_copies_list_scoped")).unwrap();
    assert!(copies.undecodable_credentials.is_empty());
    assert_eq!(
        copies
            .credentials
            .iter()
            .map(|row| (
                row.id.as_str(),
                row.account_id.as_deref(),
                row.person_id.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            (
                "chatgpt:openai:shared-copy",
                Some("workspace-synthetic-shared"),
                Some("person-synthetic-shared-copy")
            ),
            (
                "chatgpt:openai:shared-copy-unknown",
                Some("workspace-synthetic-shared"),
                None
            ),
        ]
    );
    WatchNotice::decode(&chatgpt_producer_bytes("shared_copies_watch_scoped")).unwrap();
}

#[test]
fn chatgpt_person_id_uses_org_id_validation_in_listings_and_served_credentials() {
    let listing = chatgpt_producer_reply("established_list_scoped");
    let served = chatgpt_producer_reply("established_get_scoped");
    for valid in ["Aaz09-_.:".to_string(), "a".repeat(128)] {
        let mut valid_listing = listing.clone();
        valid_listing["result"]["credentials"][0]["person_id"] = json!(valid);
        let decoded = decode_list_scoped_reply(valid_listing).unwrap();
        assert_eq!(
            decoded.credentials[0].person_id.as_deref(),
            Some(valid.as_str())
        );
        let mut valid_served = served.clone();
        valid_served["result"]["person_id"] = json!(valid);
        assert_eq!(
            decode_credential_reply(valid_served)
                .unwrap()
                .person_id
                .as_deref(),
            Some(valid.as_str())
        );
    }
    let mut null_person = listing.clone();
    null_person["result"]["credentials"][0]["person_id"] = Value::Null;
    let decoded = decode_list_scoped_reply(null_person).unwrap();
    assert_eq!(decoded.credentials[0].person_id, None);
    assert!(decoded.undecodable_credentials.is_empty());

    for malformed in [
        json!(7),
        json!(""),
        json!("a".repeat(129)),
        json!("a/b"),
        json!("id\n"),
        json!("id\u{200b}"),
    ] {
        let mut broken_listing = listing.clone();
        broken_listing["result"]["credentials"][0]["person_id"] = malformed.clone();
        let decoded = decode_list_scoped_reply(broken_listing).unwrap();
        assert!(decoded.credentials.is_empty());
        assert_eq!(decoded.undecodable_credentials.len(), 1);
        assert!(decoded.undecodable_credentials[0].starts_with("chatgpt:openai: person_id "));

        let mut broken_served = served.clone();
        broken_served["result"]["person_id"] = malformed;
        assert_eq!(
            decode_credential_reply(broken_served).unwrap_err().class,
            CredentialErrorClass::InvalidResponse
        );
    }
}

#[test]
fn github_app_listing_preserves_string_id_and_quarantines_malformed_rows() {
    let mut reply = producer_vector_reply("list-scoped-v2.json", "github_app_identity");
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    assert_eq!(listing.credentials.len(), 1);
    assert_eq!(
        listing.credentials[0].github_app,
        Some(ListedGitHubApp {
            app_id: "9007199254740993".into(),
            slug: "listing-vector".into(),
            created_by: None,
            created_at_ms: None,
            agent: None,
        })
    );

    let rows = reply["result"]["credentials"].as_array_mut().unwrap();
    let mut legacy = rows[0].clone();
    legacy.as_object_mut().unwrap().remove("github_app");
    rows.push(legacy);
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    assert_eq!(listing.credentials.len(), 2);
    assert_eq!(listing.credentials[1].github_app, None);

    for (malformed, field) in [
        (
            json!({ "app_id": 9007199254740993u64, "slug": "listing-vector" }),
            "github_app.app_id",
        ),
        (json!({ "app_id": "9007199254740993" }), "github_app.slug"),
    ] {
        let mut broken = reply.clone();
        broken["result"]["credentials"][0]["github_app"] = malformed;
        let listing = decode_list_scoped_reply(broken).unwrap();
        assert_eq!(listing.credentials.len(), 1);
        assert_eq!(listing.credentials[0].github_app, None);
        assert_eq!(listing.undecodable_credentials.len(), 1);
        assert!(listing.undecodable_credentials[0]
            .starts_with(&format!("github_app:listing-vector: {field} ")));
    }
    // An explicit null means absent, as for the other optional listing fields.
    let mut null_app = reply.clone();
    null_app["result"]["credentials"][0]["github_app"] = Value::Null;
    let listing = decode_list_scoped_reply(null_app).unwrap();
    assert_eq!(listing.credentials.len(), 2);
    assert!(listing.undecodable_credentials.is_empty());
    assert_eq!(listing.credentials[0].github_app, None);
}

#[test]
fn github_app_listing_requires_a_complete_well_typed_attestation() {
    let reply = producer_vector_reply("list-scoped-v2.json", "github_app_attestation");
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    assert_eq!(listing.credentials.len(), 1);
    assert_eq!(
        listing.credentials[0].github_app,
        Some(ListedGitHubApp {
            app_id: "9007199254740993".into(),
            slug: "attested-vector".into(),
            created_by: Some("vault".into()),
            created_at_ms: Some(1_700_000_000_000),
            agent: Some("agent_0123456789abcdef".into()),
        }),
    );
    for (field, wrong_type) in [
        ("created_by", json!(false)),
        ("created_at_ms", json!("1700000000000")),
        ("agent", json!(null)),
    ] {
        for value in [None, Some(wrong_type)] {
            let mut broken = reply.clone();
            let app = broken["result"]["credentials"][0]["github_app"]
                .as_object_mut()
                .unwrap();
            match value {
                None => {
                    app.remove(field);
                }
                Some(value) => {
                    app.insert(field.into(), value);
                }
            }
            let listing = decode_list_scoped_reply(broken).unwrap();
            assert!(listing.credentials.is_empty());
            assert_eq!(listing.undecodable_credentials.len(), 1);
            assert!(listing.undecodable_credentials[0].contains("github_app"));
        }
    }
}

#[test]
fn producer_list_only_reply_preserves_list_operation_and_identity() {
    let operation = producer_operation("credential.list_scoped");
    let listing = decode_list_scoped_reply(producer_reply(&operation["list_only_reply"])).unwrap();
    assert_eq!(
        listing,
        ScopedCredentialListing {
            credentials: vec![ListedCredential {
                provider: Some("anthropic".into()),
                same_key: None,
                incarnation: Some("0123456789abcdef0123456789abcdef".into()),
                plan_tier_observed_at_ms: None,
                plan_tier_since_ms: None,
                token_ends_at_ms: None,
                signed_in_at_ms: None,
                shared_copy: None,
                condition: None,
                github_app: None,
                fusiform_provider_id: Some("anthropic".into()),
                resource: None,
                scopes: None,
                hosts: Some(vec!["api.anthropic.com".into()]),
                id: "oauth:anthropic".into(),
                categories: vec!["llm-provider".into()],
                credential_type: "oauth".into(),
                serves: vec!["anthropic".into()],
                provider_ids: vec!["anthropic".into()],
                auth_method: Some("oauth".into()),
                refresh_adapter: Some("anthropic".into()),
                state: "active".into(),
                record_version: 232,
                operations: vec!["list".into()],
                account_id: Some("00000000-0000-4000-8000-000000000000".into()),
                email: Some("consumer@example.invalid".into()),
                org_name: Some("Example Org".into()),
                org_id: None,
                person_id: None,
                plan_tier: Some("max_5x".into()),
                plan_tier_source: Some("detected".into()),
                charge_basis: Default::default(),
                charge_basis_source: Default::default(),
                charge_allowance: None,
            }],
            grant_tuples: vec![ListedGrant {
                selector_kind: "category".into(),
                selector: "llm-provider".into(),
                operation: "list".into()
            }],
            view: "4ON4PR+EUbkxsWleNyIwmiW8oU4ZuzB0ZKdb1ropG4E=".into(),
            undecodable_credentials: vec![],
            undecodable_grants: vec![],
        }
    );
}

#[test]
fn producer_list_scoped_decodes_optional_token_end_dates() {
    let response = serde_json::from_slice(include_bytes!(
        "../../credentials-module/tests/vectors/claude-token-v1/list-scoped.json"
    ))
    .unwrap();
    let listing = decode_list_scoped_reply(response).unwrap();
    assert!(listing.undecodable_credentials.is_empty());
    assert_eq!(
        listing
            .credentials
            .iter()
            .map(|row| (row.id.as_str(), row.token_ends_at_ms))
            .collect::<Vec<_>>(),
        [
            ("oauth:anthropic:dated", Some(1_735_689_600_000)),
            ("oauth:anthropic:refreshing", None),
        ]
    );
}

#[test]
fn producer_list_scoped_decodes_mcp_grants_and_sign_in_times() {
    let samples: Value = serde_json::from_slice(include_bytes!(
        "../../credentials-module/tests/fixtures/mcp-more-access-v1/cases.json"
    ))
    .unwrap();
    let rows = |case: &str, when: &str| {
        let response =
            json!({"result": samples["cases"][case][when]["credential.list_scoped"].clone()});
        let listing = decode_list_scoped_reply(response).unwrap();
        assert!(listing.undecodable_credentials.is_empty());
        listing
            .credentials
            .into_iter()
            .map(|row| (row.scopes, row.signed_in_at_ms))
            .collect::<Vec<_>>()
    };
    let granted = |names: &[&str]| Some(names.iter().map(|name| (*name).to_owned()).collect());
    assert_eq!(
        rows("more_access_added", "listings_before"),
        [(
            granted(&["account:read", "user:read"]),
            Some(1_755_000_000_000)
        )]
    );
    assert_eq!(
        rows("more_access_added", "listings_after"),
        [(
            granted(&["account:read", "user:read", "workers:write"]),
            Some(1_755_000_060_000)
        )]
    );
    assert_eq!(rows("old_record", "listings_after"), [(None, None)]);

    let mut odd =
        samples["cases"]["more_access_added"]["listings_after"]["credential.list_scoped"].clone();
    odd["credentials"][0]["signed_in_at_ms"] = json!("yesterday");
    let listing = decode_list_scoped_reply(json!({"result": odd})).unwrap();
    assert!(listing.credentials.is_empty());
    assert_eq!(listing.undecodable_credentials.len(), 1);
}

/// A copy of a login, and a login of this computer for the same account.
#[test]
fn producer_list_scoped_says_which_row_is_a_copy() {
    let vectors: Value = serde_json::from_slice(include_bytes!(
        "../../credentials-module/tests/vectors/list-scoped-v2.json"
    ))
    .unwrap();
    let mut reply = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == "shared_copy")
        .unwrap()["reply"]
        .clone();
    let listing = decode_list_scoped_reply(reply.clone()).unwrap();
    assert!(listing.undecodable_credentials.is_empty());
    assert_eq!(
        listing
            .credentials
            .iter()
            .map(|row| (row.id.as_str(), row.shared_copy))
            .collect::<Vec<_>>(),
        [
            ("oauth:anthropic", Some(true)),
            ("oauth:anthropic:laptop", None)
        ]
    );
    // A malformed value costs its own row and no other.
    for malformed in [json!("yes"), json!(1), Value::Null] {
        reply["result"]["credentials"][0]["shared_copy"] = malformed;
        let listing = decode_list_scoped_reply(reply.clone()).unwrap();
        assert_eq!(listing.credentials.len(), 1);
        assert_eq!(listing.credentials[0].id, "oauth:anthropic:laptop");
        assert_eq!(listing.undecodable_credentials.len(), 1);
    }
}

#[test]
fn producer_get_replies_decode_without_a_resolver() {
    let operation = producer_operation("credential.get");
    for (reply, (version, expires_at_ms)) in operation["success"]
        .as_array()
        .unwrap()
        .iter()
        .zip([("42", Some(1_900_000_000_000)), ("7", None)])
    {
        let decoded = decode_credential_reply(producer_reply(reply)).unwrap();
        assert_eq!(decoded.expose(), b"fixture-not-a-secret");
        assert_eq!(decoded.record_version, version);
        assert_eq!(decoded.expires_at_ms, expires_at_ms);
        if version == "42" {
            assert_eq!(
                decoded.account_id.as_deref(),
                Some("00000000-0000-4000-8000-000000000000")
            );
            assert_eq!(decoded.email.as_deref(), Some("consumer@example.invalid"));
            assert_eq!(decoded.org_name.as_deref(), Some("Example Org"));
        } else {
            assert_eq!(decoded.account_id, None);
            assert_eq!(decoded.email, None);
            assert_eq!(decoded.org_name, None);
        }
        assert!(!format!("{decoded:?}").contains("fixture-not-a-secret"));
    }
}

#[test]
fn producer_get_scoped_reply_decodes_without_a_resolver() {
    let operation = producer_operation("credential.get_scoped");
    let decoded = decode_credential_reply(producer_reply(&operation["success"][0])).unwrap();
    assert_eq!(decoded.expose(), b"fixture-not-a-secret");
    assert_eq!(decoded.record_version, "1");
    assert_eq!(decoded.expires_at_ms, Some(4_102_444_800_000));
    assert_eq!(decoded.account_id, None);
    assert_eq!(decoded.email, None);
    assert_eq!(decoded.org_name, None);
}

#[cfg(feature = "transport")]
struct ProducerGetTarget(Value);

#[cfg(feature = "transport")]
impl CredentialGetTarget for ProducerGetTarget {
    fn credential_get<'a>(
        &'a self,
        _raw_handle: &'a str,
        _min_ttl_ms: Option<u64>,
        _force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Ok(self.0.clone()) })
    }

    fn credential_get_scoped<'a>(
        &'a self,
        _credential_id: &'a str,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Ok(self.0.clone()) })
    }
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn producer_get_result_bytes_decode_through_handle_and_scoped_reads() {
    // read_surface.rs serializes both get and get_scoped as GetOutcome::Ok(GetResult).
    // The shared producer type makes these present/absent optional-field cases valid
    // for both client decoder paths. A dedicated real get_scoped reply is pinned below.
    let operation = producer_operation("credential.get");
    let replies = operation["success"].as_array().unwrap();
    assert_eq!(replies.len(), 2);
    for (reply, (version, expires_at_ms)) in replies
        .iter()
        .zip([("42", Some(1_900_000_000_000)), ("7", None)])
    {
        let resolver = ClaustrumCredentialResolver::with_target(
            Arc::new(ProducerGetTarget(producer_reply(reply))),
            0,
        );
        for decoded in [
            resolver.resolve("ckh_fixture", None, false).await.unwrap(),
            resolver.get_scoped("oauth:example").await.unwrap(),
        ] {
            assert_eq!(decoded.expose(), b"fixture-not-a-secret");
            assert_eq!(decoded.record_version, version);
            assert_eq!(decoded.expires_at_ms, expires_at_ms);
            if version == "42" {
                assert_eq!(
                    decoded.account_id.as_deref(),
                    Some("00000000-0000-4000-8000-000000000000")
                );
                assert_eq!(
                    decoded.project_id.as_deref(),
                    Some("example-project-000000")
                );
                assert_eq!(decoded.email.as_deref(), Some("consumer@example.invalid"));
                assert_eq!(decoded.org_name.as_deref(), Some("Example Org"));
                let debug = format!("{decoded:?}");
                assert!(debug.contains("account_id"));
                assert!(!debug.contains("fixture-not-a-secret"));
            } else {
                assert_eq!(decoded.account_id, None);
                assert_eq!(decoded.project_id, None);
                assert_eq!(decoded.email, None);
                assert_eq!(decoded.org_name, None);
            }
        }
    }
}

#[test]
fn producer_get_project_id_null_and_invalid_metadata() {
    let operation = producer_operation("credential.get");
    let mut reply = producer_reply(&operation["success"][0]);
    reply["result"]["project_id"] = Value::Null;
    assert_eq!(
        decode_credential_reply(reply.clone()).unwrap().project_id,
        None
    );
    reply["result"]["project_id"] = json!(42);
    assert_eq!(
        decode_credential_reply(reply).unwrap_err().class,
        CredentialErrorClass::InvalidResponse
    );
}

#[test]
fn producer_status_replies_decode_resolved_and_unresolved_handles() {
    let operation = producer_operation("credential.status");
    let replies = operation["success"].as_array().unwrap();
    assert_eq!(replies.len(), 2);
    assert_eq!(
        decode_credential_status_reply(producer_reply(&replies[0])).unwrap(),
        CredentialStatus {
            ready: true,
            record_version: Some("1".into()),
            stale_pending: false,
            last_error_code: None,
        }
    );
    assert_eq!(
        decode_credential_status_reply(producer_reply(&replies[1])).unwrap(),
        CredentialStatus {
            ready: false,
            record_version: None,
            stale_pending: false,
            last_error_code: Some("not_found".into()),
        }
    );
}

fn fixture_hex_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("fixture hex"))
        .collect()
}

#[test]
fn producer_read_surface_sign_reply_decodes_and_verifies_ed25519() {
    let sign = producer_operation("credential.sign");
    let decoded = decode_signature_reply(producer_reply(&sign["success"][0])).unwrap();
    assert_eq!(decoded.key_id, "56475aa75463474c");
    assert_eq!(
        decoded.signature_hex,
        "8ff89352b18d737f7e06040db6e5d2b4f40782bbb3b31babed28aafdf9441b381\
         f8c221b23456cd32d53a636f27022977d8d302e6d8c97fd87764f53b0f3f302"
    );

    // Use the producer's public bytes directly here so a public-key decoder defect
    // fails its own test, independently of this signature decoder and crypto check.
    let public = producer_operation("credential.public_key");
    let reply = producer_reply(&public["success"][0]);
    let public_bytes = fixture_hex_bytes(reply["result"]["public_key_hex"].as_str().unwrap());
    let request = producer_reply(&sign["request"]);
    let message = base64::engine::general_purpose::STANDARD
        .decode(request["payload_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(message, b"fixture-ed25519-message");
    let signature = fixture_hex_bytes(&decoded.signature_hex);
    let verifier = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_bytes);
    verifier
        .verify(&message, &signature)
        .expect("valid Ed25519 signature over exact input bytes");
    assert!(verifier.verify(b"different-message", &signature).is_err());
}

#[test]
fn producer_read_surface_public_key_reply_decodes_exact_metadata() {
    let operation = producer_operation("credential.public_key");
    assert_eq!(
        decode_public_key_reply(producer_reply(&operation["success"][0])).unwrap(),
        CredentialPublicKey {
            key_id: "56475aa75463474c".into(),
            algorithm: PublicKeyAlgorithm::Ed25519,
            public_key_hex: "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
                .into(),
        }
    );
}

/// The vault serves a KEM key's public half through the same operation, and a sealed
/// message's recipient needs it to open the message. This sample comes from the same
/// synthetic vault KEM key that produced the seal sample.
#[test]
fn producer_read_surface_x25519_public_key_reply_decodes_as_x25519() {
    let operation = producer_operation("credential.public_key");
    assert_eq!(
        producer_reply(&operation["x25519_request"]),
        json!({"credential_id": "kem:wire-fixture"})
    );
    let decoded = decode_public_key_reply(producer_reply(&operation["success"][1])).unwrap();
    assert_eq!(
        decoded,
        CredentialPublicKey {
            key_id: "a0289810032eb417".into(),
            algorithm: PublicKeyAlgorithm::X25519,
            public_key_hex: "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
                .into(),
        }
    );
    // The seal reply names its sending key by this same id, which is how a recipient
    // matches a sealed message to the public key it fetched.
    let seal = producer_reply(&producer_operation("credential.seal")["success"][0]);
    assert_eq!(seal["result"]["key_id"], decoded.key_id.as_str());
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn producer_read_surface_get_scoped_reply_decodes_served_material() {
    let operation = producer_operation("credential.get_scoped");
    let resolver = ClaustrumCredentialResolver::with_target(
        Arc::new(ProducerGetTarget(producer_reply(&operation["success"][0]))),
        0,
    );
    let decoded = resolver.get_scoped("oauth:anthropic").await.unwrap();
    assert_eq!(decoded.expose(), b"fixture-not-a-secret");
    assert_eq!(decoded.record_version, "1");
    assert_eq!(decoded.expires_at_ms, Some(4_102_444_800_000));
    assert_eq!(decoded.account_id, None);
    assert_eq!(decoded.email, None);
    assert_eq!(decoded.org_name, None);
}

#[test]
fn producer_report_auth_failure_reply_decodes_the_accepted_answer() {
    let operation = producer_operation("credential.report_auth_failure");
    let replies = operation["success"].as_array().unwrap();
    assert_eq!(replies.len(), 1);
    assert!(decode_report_auth_failure_reply(producer_reply(&replies[0])).unwrap());
}

/// The producer's pinned seal request, decoded back into the bytes a caller passes.
fn producer_seal_inputs() -> (String, [u8; 32], Vec<u8>, Vec<u8>, Vec<u8>) {
    let request = producer_reply(&producer_operation("credential.seal")["request"]);
    let field = |name: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(request[name].as_str().unwrap())
            .unwrap()
    };
    (
        request["credential_id"].as_str().unwrap().to_owned(),
        field("recipient_public_key_b64").try_into().unwrap(),
        field("info_b64"),
        field("aad_b64"),
        field("plaintext_b64"),
    )
}

#[test]
fn producer_seal_request_is_what_the_client_sends() {
    let (credential_id, recipient, info, aad, plaintext) = producer_seal_inputs();
    let sent = credential_seal_request(SealRequest {
        credential_id: &credential_id,
        recipient_public_key: &recipient,
        info: &info,
        aad: &aad,
        plaintext: &plaintext,
        phone: None,
    });
    assert_eq!(sent["method"], "credential.seal");
    assert_eq!(
        sent["params"],
        producer_reply(&producer_operation("credential.seal")["request"]),
        "the client must send exactly the parameters the producer accepted"
    );
}

#[test]
fn producer_seal_reply_decodes_exact_bytes() {
    let operation = producer_operation("credential.seal");
    let reply = producer_reply(&operation["success"][0]);
    let decoded = decode_seal_reply(reply.clone()).unwrap();
    let raw = |field: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(reply["result"][field].as_str().unwrap())
            .unwrap()
    };
    assert_eq!(decoded.enc, raw("enc_b64"));
    assert_eq!(decoded.enc.len(), 32);
    assert_eq!(decoded.ciphertext, raw("ciphertext_b64"));
    let (_, _, _, _, plaintext) = producer_seal_inputs();
    assert_eq!(
        decoded.ciphertext.len(),
        plaintext.len() + 16,
        "ChaCha20-Poly1305 adds exactly one 16-byte tag"
    );
    assert_eq!(decoded.key_id, "a0289810032eb417");

    // Malformed replies are refused, never decoded into a usable seal.
    for broken in [
        json!({"result": {"enc_b64": "AAAA", "ciphertext_b64": reply["result"]["ciphertext_b64"], "key_id": "a0289810032eb417"}}),
        json!({"result": {"enc_b64": reply["result"]["enc_b64"], "ciphertext_b64": "AAAA", "key_id": "a0289810032eb417"}}),
        json!({"result": {"enc_b64": reply["result"]["enc_b64"], "ciphertext_b64": reply["result"]["ciphertext_b64"], "key_id": "A0289810032EB417"}}),
        json!({"result": {"ciphertext_b64": reply["result"]["ciphertext_b64"], "key_id": "a0289810032eb417"}}),
    ] {
        assert_eq!(
            decode_seal_reply(broken).unwrap_err().class,
            CredentialErrorClass::InvalidResponse
        );
    }
    // A vault refusal is classified like every other operation's, not as a bad reply.
    let refusal = json!({"result": {"error": {"code": "not_found", "class": "permanent"}}});
    let refused = decode_seal_reply(refusal.clone()).unwrap_err();
    assert_ne!(refused.class, CredentialErrorClass::InvalidResponse);
    assert_eq!(
        refused.class,
        decode_signature_reply(refusal).unwrap_err().class
    );
}

#[cfg(feature = "transport")]
struct ProducerSealTarget(Value);

#[cfg(feature = "transport")]
impl CredentialGetTarget for ProducerSealTarget {
    fn credential_get<'a>(
        &'a self,
        _raw_handle: &'a str,
        _min_ttl_ms: Option<u64>,
        _force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn credential_seal<'a>(
        &'a self,
        _request: SealRequest<'a>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Ok(self.0.clone()) })
    }
}

/// Answers seal with a retryable error the first time and the producer's success reply
/// after that, counting every call.
#[cfg(feature = "transport")]
struct FlakySealTarget {
    success: Value,
    calls: std::sync::atomic::AtomicUsize,
}

#[cfg(feature = "transport")]
impl CredentialGetTarget for FlakySealTarget {
    fn credential_get<'a>(
        &'a self,
        _raw_handle: &'a str,
        _min_ttl_ms: Option<u64>,
        _force_refresh: bool,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        Box::pin(async { Err(CredentialResolverError::unavailable()) })
    }

    fn credential_seal<'a>(
        &'a self,
        _request: SealRequest<'a>,
    ) -> CredentialResolverFuture<'a, Result<Value, CredentialResolverError>> {
        let first = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        let success = self.success.clone();
        Box::pin(async move {
            if first {
                Err(CredentialResolverError::new(
                    CredentialErrorClass::Transient,
                    "credential service is temporarily unavailable",
                ))
            } else {
                Ok(success)
            }
        })
    }
}

/// Every seal is a fresh ciphertext with its own audit row, so the caller owns retries.
/// A resolver configured to retry other operations must still try a seal exactly once
/// and hand the retryable error back, even though a second attempt would succeed.
#[cfg(feature = "transport")]
#[tokio::test]
async fn seal_makes_exactly_one_attempt_even_when_retries_are_allowed() {
    let operation = producer_operation("credential.seal");
    let target = Arc::new(FlakySealTarget {
        success: producer_reply(&operation["success"][0]),
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let resolver = ClaustrumCredentialResolver::with_target(target.clone(), 2);
    let (credential_id, recipient, info, aad, plaintext) = producer_seal_inputs();
    let error = resolver
        .seal(SealRequest {
            credential_id: &credential_id,
            recipient_public_key: &recipient,
            info: &info,
            aad: &aad,
            plaintext: &plaintext,
            phone: None,
        })
        .await
        .unwrap_err();
    assert!(
        error.retryable(),
        "the caller must see that a retry is allowed"
    );
    assert_eq!(target.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn producer_seal_reply_decodes_through_the_resolver() {
    let operation = producer_operation("credential.seal");
    let resolver = ClaustrumCredentialResolver::with_target(
        Arc::new(ProducerSealTarget(producer_reply(&operation["success"][0]))),
        0,
    );
    let (credential_id, recipient, info, aad, plaintext) = producer_seal_inputs();
    let sealed = resolver
        .seal(SealRequest {
            credential_id: &credential_id,
            recipient_public_key: &recipient,
            info: &info,
            aad: &aad,
            plaintext: &plaintext,
            phone: None,
        })
        .await
        .unwrap();
    assert_eq!(sealed.key_id, "a0289810032eb417");
    assert_eq!(sealed.enc.len(), 32);
}

#[test]
fn installation_token_decodes_the_vaults_recorded_success_and_every_refusal() {
    let samples = gateway_producer_reply("installation-token-v1.json");
    assert_eq!(samples["v"], "ck-installation-token/v1");
    let cases = samples["cases"].as_array().unwrap();
    let success = cases.iter().find(|case| case["case"] == "mint").unwrap();
    let token =
        decode_installation_token_reply(&serde_json::to_vec(&success["reply"]).unwrap()).unwrap();
    assert_eq!(token.token.expose(), "fake-github-repository-token");
    assert_eq!(token.expires_at_ms, 1_917_684_000_000);
    assert_eq!(token.repositories, ["fixture-org/example"]);
    assert_eq!(
        token.permissions,
        BTreeMap::from([
            ("contents".into(), "read".into()),
            ("metadata".into(), "read".into()),
        ])
    );
    assert!(!format!("{token:?}").contains("fake-github-repository-token"));

    for (code, class) in [
        ("not_found", CredentialErrorClass::Permanent),
        ("installation_not_bound", CredentialErrorClass::Permanent),
        (
            "repository_not_in_installation",
            CredentialErrorClass::Permanent,
        ),
        ("permission_not_accepted", CredentialErrorClass::Permanent),
        ("installation_suspended", CredentialErrorClass::Permanent),
        ("account_inactive", CredentialErrorClass::Permanent),
        ("scope_mismatch", CredentialErrorClass::Permanent),
        ("invalid_request", CredentialErrorClass::Permanent),
        (
            "account_sign_in_required",
            CredentialErrorClass::AuthRequired,
        ),
        ("step_up_required", CredentialErrorClass::AuthRequired),
        ("rate_limited", CredentialErrorClass::Transient),
        ("github_unavailable", CredentialErrorClass::Transient),
        ("store_error", CredentialErrorClass::Transient),
    ] {
        let sample = cases
            .iter()
            .find(|case| case["reply"]["result"]["error"]["code"] == code)
            .unwrap_or_else(|| panic!("producer sample is missing {code}"));
        let error = decode_installation_token_reply(&serde_json::to_vec(&sample["reply"]).unwrap())
            .unwrap_err();
        assert_eq!(error.code(), code);
        assert_eq!(error.class, class, "{code}");
    }
}

#[test]
fn installation_token_decoder_rejects_malformed_replies() {
    for reply in [
        json!({"result":null}),
        json!({"result":{"error":{"code":"not_found","class":"unknown"}}}),
        json!({"result":{"token":"","expires_at_ms":1,"repositories":[],"permissions":{}}}),
        json!({"result":{"token":"token","expires_at_ms":-1,"repositories":[],"permissions":{}}}),
    ] {
        let error =
            decode_installation_token_reply(&serde_json::to_vec(&reply).unwrap()).unwrap_err();
        assert_eq!(error.class, CredentialErrorClass::InvalidResponse);
    }
}

#[test]
fn installation_token_refusal_carries_retry_after_ms_when_present() {
    let samples = gateway_producer_reply("installation-token-v1.json");
    let cases = samples["cases"].as_array().unwrap();

    // The recorded rate-limited reply carries the vault's backoff hint.
    let limited = cases
        .iter()
        .find(|case| case["case"] == "rate-limited")
        .unwrap();
    let error = decode_installation_token_reply(&serde_json::to_vec(&limited["reply"]).unwrap())
        .unwrap_err();
    assert_eq!(error.code(), "rate_limited");
    assert_eq!(error.class, CredentialErrorClass::Transient);
    assert_eq!(error.retry_after_ms(), Some(60000));

    // A refusal without the member leaves the hint absent.
    let unavailable = cases
        .iter()
        .find(|case| case["case"] == "github-unavailable")
        .unwrap();
    let error =
        decode_installation_token_reply(&serde_json::to_vec(&unavailable["reply"]).unwrap())
            .unwrap_err();
    assert_eq!(error.code(), "github_unavailable");
    assert_eq!(error.retry_after_ms(), None);

    // A negative or non-integer hint is ignored, not a decode failure.
    for malformed in [
        json!(-1),
        json!("60000"),
        json!(1.5),
        json!(true),
        json!(None::<u64>),
        json!({"ms": 60000}),
        json!([60000]),
    ] {
        let reply = json!({"result": {"error": {"code": "rate_limited", "class": "transient", "retry_after_ms": malformed}}});
        let error =
            decode_installation_token_reply(&serde_json::to_vec(&reply).unwrap()).unwrap_err();
        assert_eq!(error.code(), "rate_limited");
        assert_eq!(error.class, CredentialErrorClass::Transient);
        assert_eq!(error.retry_after_ms(), None, "malformed hint {malformed}");
    }
}

const LIST_SCOPED_MEMBERS: &str =
    include_str!("../../credentials-module/tests/fixtures/list_scoped_members.json");

/// The paths of every member under `value`, as the shared member list names them.
fn member_paths(value: &Value, path: &str, paths: &mut Vec<String>) {
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                let path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                member_paths(member, &path, paths);
            }
        }
        Value::Array(entries) if entries.first().is_some_and(Value::is_object) => {
            member_paths(&entries[0], &format!("{path}[]"), paths);
        }
        _ => paths.push(path.to_owned()),
    }
}

/// The member that `path` names. `[]` stands for the first entry of a list.
fn member_mut<'a>(result: &'a mut Value, path: &str) -> &'a mut Value {
    path.split('.')
        .fold(result, |parent, step| match step.strip_suffix("[]") {
            Some(list) => &mut parent[list][0],
            None => &mut parent[step],
        })
}

fn without_member(result: &Value, path: &str) -> Value {
    let mut copy = result.clone();
    let (parent, name) = match path.rsplit_once('.') {
        Some((parents, name)) => (member_mut(&mut copy, parents), name),
        None => (&mut copy, path),
    };
    let removed = parent.as_object_mut().unwrap().remove(name);
    assert!(removed.is_some(), "{path} is not in the sample");
    copy
}

/// Another value that the vault could send, or `None` where it knows only one.
fn other_value(path: &str, value: &Value) -> Option<Value> {
    Some(match (path, value) {
        ("credentials[].github_app.created_by" | "credentials[].shared_copy", _) => return None,
        ("credentials[].charge_basis", _) => json!("subscription_included"),
        ("credentials[].charge_basis_source", _) => json!("plan"),
        ("credentials[].charge_allowance.amount", _) => json!("2500.00"),
        ("credentials[].same_key", _) => json!("fedcba9876543210fedcba9876543210"),
        (_, Value::Number(number)) => json!(number.as_u64().unwrap() + 1),
        (_, Value::Array(_)) => json!(["another-value"]),
        _ => json!("another-value"),
    })
}

/// What the public listing says for the member that `path` names on the wire.
fn public_value(listing: &ScopedCredentialListing, path: &str) -> Value {
    let row = &listing.credentials[0];
    let grant = &listing.grant_tuples[0];
    let app = row.github_app.as_ref().unwrap();
    let condition = row.condition.as_ref().unwrap();
    let allowance = row.charge_allowance.as_ref().unwrap();
    match path {
        "view" => json!(listing.view),
        "grant_tuples[].operation" => json!(grant.operation),
        "grant_tuples[].selector" => json!(grant.selector),
        "grant_tuples[].selector_kind" => json!(grant.selector_kind),
        "credentials[].account_id" => json!(row.account_id),
        "credentials[].auth_method" => json!(row.auth_method),
        "credentials[].categories" => json!(row.categories),
        "credentials[].charge_allowance.amount" => json!(allowance.amount),
        "credentials[].charge_allowance.unit" => json!(allowance.unit),
        "credentials[].charge_basis" => json!(match row.charge_basis {
            ChargeBasis::MeteredApi => "metered_api",
            ChargeBasis::SubscriptionIncluded => "subscription_included",
            ChargeBasis::Unknown => "unknown",
        }),
        "credentials[].charge_basis_source" => json!(match row.charge_basis_source {
            ChargeBasisSource::Override => "override",
            ChargeBasisSource::Plan => "plan",
            ChargeBasisSource::Method => "method",
            ChargeBasisSource::Unknown => "unknown",
        }),
        "credentials[].condition.reason" => json!(condition.reason),
        "credentials[].condition.since_ms" => json!(condition.since_ms),
        "credentials[].email" => json!(row.email),
        "credentials[].fusiform_provider_id" => json!(row.fusiform_provider_id),
        "credentials[].github_app.agent" => json!(app.agent),
        "credentials[].github_app.app_id" => json!(app.app_id),
        "credentials[].github_app.created_at_ms" => json!(app.created_at_ms),
        "credentials[].github_app.created_by" => json!(app.created_by),
        "credentials[].github_app.slug" => json!(app.slug),
        "credentials[].hosts" => json!(row.hosts),
        "credentials[].id" => json!(row.id),
        "credentials[].incarnation" => json!(row.incarnation),
        "credentials[].operations" => json!(row.operations),
        "credentials[].org_id" => json!(row.org_id),
        "credentials[].org_name" => json!(row.org_name),
        "credentials[].person_id" => json!(row.person_id),
        "credentials[].plan_tier" => json!(row.plan_tier),
        "credentials[].plan_tier_observed_at_ms" => json!(row.plan_tier_observed_at_ms),
        "credentials[].plan_tier_since_ms" => json!(row.plan_tier_since_ms),
        "credentials[].plan_tier_source" => json!(row.plan_tier_source),
        "credentials[].provider" => json!(row.provider),
        "credentials[].provider_ids" => json!(row.provider_ids),
        "credentials[].record_version" => json!(row.record_version),
        "credentials[].refresh_adapter" => json!(row.refresh_adapter),
        "credentials[].resource" => json!(row.resource),
        "credentials[].same_key" => json!(row.same_key),
        "credentials[].scopes" => json!(row.scopes),
        "credentials[].serves" => json!(row.serves),
        "credentials[].shared_copy" => json!(row.shared_copy),
        "credentials[].signed_in_at_ms" => json!(row.signed_in_at_ms),
        "credentials[].state" => json!(row.state),
        "credentials[].token_ends_at_ms" => json!(row.token_ends_at_ms),
        "credentials[].type" => json!(row.credential_type),
        _ => panic!("{path} is listed as shown, but no public field is named for it"),
    }
}

/// A watch wakes its reader when one of these members changes. A member that this client
/// drops must say so, or the reader finds nothing changed and cannot learn why.
#[test]
fn every_list_scoped_member_is_shown_with_its_value_or_left_out_with_a_reason() {
    let members: Value = serde_json::from_str(LIST_SCOPED_MEMBERS).unwrap();
    let decode = |result: &Value| {
        let listing = decode_list_scoped_reply(json!({ "result": result })).unwrap();
        assert_eq!(listing.credentials.len(), 1);
        assert!(listing.undecodable_credentials.is_empty());
        assert!(listing.undecodable_grants.is_empty());
        listing
    };
    let whole = decode(&members["result"]);
    let shown: Vec<_> = members["rust"]["shown"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path.as_str().unwrap())
        .collect();
    let left_out = members["rust"]["left_out_because"].as_object().unwrap();

    let mut paths = Vec::new();
    member_paths(&members["result"], "", &mut paths);
    for path in &paths {
        let is_shown = shown.contains(&path.as_str());
        let reason = left_out.get(path).and_then(Value::as_str);
        assert!(
            is_shown != reason.is_some_and(|reason| !reason.is_empty()),
            "{path} must be in exactly one list for this client in list_scoped_members.json: \
             `shown`, or `left_out_because` with a reason"
        );
        // Without a shown member the listing must differ, or this client made its value up.
        let missing = without_member(&members["result"], path);
        let missing = decode_list_scoped_reply(json!({ "result": missing }));
        assert_eq!(missing.ok().as_ref() != Some(&whole), is_shown, "{path}");
        // The lists must tell the truth: another valid value of a shown member appears in
        // its public field and changes no other. One of a member that is left out changes
        // nothing.
        let mut result = members["result"].clone();
        let value = member_mut(&mut result, path);
        if is_shown {
            assert_eq!(public_value(&whole, path), *value, "{path}");
        }
        let Some(other) = other_value(path, value) else {
            continue;
        };
        *value = other.clone();
        let changed = decode(&result);
        if !is_shown {
            assert_eq!(changed, whole, "{path}");
            continue;
        }
        for shown in &shown {
            let expected = if shown == path {
                other.clone()
            } else {
                public_value(&whole, shown)
            };
            assert_eq!(public_value(&changed, shown), expected, "{path} in {shown}");
        }
    }
    assert_eq!(
        shown.len() + left_out.len(),
        paths.len(),
        "a list names a member that the vault does not send"
    );
}

#[test]
fn list_scoped_same_key_is_optional_and_accepts_only_lower_hex() {
    let members: Value = serde_json::from_str(LIST_SCOPED_MEMBERS).unwrap();
    let result = &members["result"];
    let old = without_member(result, "credentials[].same_key");
    let decode = |result| decode_list_scoped_reply(json!({ "result": result })).unwrap();
    assert_eq!(
        decode(result.clone()).credentials[0].same_key.as_deref(),
        Some("89abcdef0123456789abcdef01234567")
    );
    assert_eq!(decode(old.clone()).credentials[0].same_key, None);

    for bad in [
        Value::Null,
        json!(123),
        json!("89ABCDEF0123456789ABCDEF01234567"),
        json!("89abcdef0123456789abcdef0123456g"),
        json!("89abcdef0123456789abcdef0123456"),
        json!("89abcdef0123456789abcdef01234567\n"),
    ] {
        let mut mixed = old.clone();
        let mut malformed = old["credentials"][0].clone();
        malformed["id"] = json!("oauth:unreadable");
        malformed["same_key"] = bad;
        mixed["credentials"].as_array_mut().unwrap().push(malformed);
        let listing = decode(mixed);
        assert_eq!(listing.credentials, decode(old.clone()).credentials);
        assert_eq!(listing.undecodable_credentials.len(), 1);
        assert!(listing.undecodable_credentials[0].contains("same_key"));
    }
}

#[test]
fn a_github_app_with_an_incomplete_attestation_costs_only_its_own_row() {
    let members: Value = serde_json::from_str(LIST_SCOPED_MEMBERS).unwrap();
    for name in ["created_by", "created_at_ms", "agent"] {
        let path = format!("credentials[].github_app.{name}");
        let mut result = without_member(&members["result"], &path);
        let rows = result["credentials"].as_array_mut().unwrap();
        rows.push(members["result"]["credentials"][0].clone());
        let listing = decode_list_scoped_reply(json!({ "result": result })).unwrap();
        assert_eq!(listing.credentials.len(), 1, "{name}");
        assert_eq!(
            listing.undecodable_credentials,
            ["oauth:example:work: github_app attestation is incomplete"],
            "{name}"
        );
    }
}

#[test]
fn a_recorded_monthly_allowance_decodes_and_its_absence_means_none() {
    let samples: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/charge-allowance-v1/scoped.json"
    ))
    .unwrap();
    let listing = |row: &Value| {
        let view = &samples["watch_changed"]["view"];
        decode_list_scoped_reply(json!({ "result": { "credentials": [row], "view": view } }))
            .unwrap()
    };
    let row = samples["list_scoped_row"].clone();
    let with = listing(&row);
    assert_eq!(
        with.credentials[0].charge_allowance,
        Some(ChargeAllowance {
            amount: "1000".into(),
            unit: "request".into(),
        })
    );

    let mut older = row.clone();
    older.as_object_mut().unwrap().remove("charge_allowance");
    let mut expected = with.credentials[0].clone();
    expected.charge_allowance = None;
    assert_eq!(listing(&older).credentials, [expected]);

    for malformed in [
        json!("1000"),
        json!({"amount": 1000, "unit": "request"}),
        json!({"amount": "1000"}),
    ] {
        let mut row = row.clone();
        row["charge_allowance"] = malformed;
        let listing = listing(&row);
        assert!(listing.credentials.is_empty());
        assert_eq!(listing.undecodable_credentials.len(), 1);
        assert!(listing.undecodable_credentials[0].contains("charge_allowance."));
    }
}
