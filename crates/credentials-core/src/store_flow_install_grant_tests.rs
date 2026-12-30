//! `secret.request_flow_approval` on a `"fleet"` vault: the signed-row reply for name and
//! saved-key items, the `client_features` gate, and connection items, which keep today's
//! statement.

use super::*;
use crate::agent_secret::SecretScope;

const MACHINE: &str = "deadbeef100000000000000000000000";
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DAY_MS: i64 = 86_400_000;

fn fleet_setup(label: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = setup(label);
    store
        .fenced_write(|tx| {
            tx.execute("UPDATE secret_permission_state SET mode='fleet'", [])?;
            tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)
                 ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                [FLEET],
            )
        })
        .unwrap();
    (root, store)
}

fn count(store: &EncryptedStore, sql: &str) -> i64 {
    store
        .store
        .with_conn(|conn| conn.query_row(sql, [], |r| r.get(0)))
        .unwrap()
}

/// Nothing is filed for a refused or prepared name or saved-key item.
fn assert_nothing_filed(store: &EncryptedStore) {
    for table in [
        "secret_pending_requests",
        "flow_entry_requests",
        "secret_filed_requests",
    ] {
        assert_eq!(
            count(store, &format!("SELECT COUNT(*) FROM {table}")),
            0,
            "{table}"
        );
    }
}

fn put_scope(store: &EncryptedStore, name: &str, scope: &SecretScope) {
    let (host, prefix, location, origin) = phone::columns(scope);
    let incarnation = format!(
        "{:032x}",
        count(store, "SELECT COUNT(*) FROM agent_secrets") + 1
    );
    store
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,
                     scope_json,record_version,key_id,envelope,created_at_ms)
                 VALUES (?1,?2,?3,'active',?4,?5,?6,?7,?8,1,'test',x'00',?9)",
                params![name, scope.kind(), incarnation, host, prefix, location, origin,
                    scope.scope_json().unwrap(), NOW],
            )?;
            crate::store::secret_coverage::seed_rules(tx, &incarnation, scope)
        })
        .unwrap();
}

fn ask_name(
    store: &EncryptedStore,
    machine: Option<&str>,
    call: &SecretFlowApproval,
    declared: bool,
    now: i64,
) -> Result<Value, Value> {
    match store.request_fleet_flow_secret(machine, call, declared, || now) {
        Ok(FleetFlowApproval::Reply(reply)) => Ok(reply),
        Ok(FleetFlowApproval::Forwarded) => panic!("a fleet vault answered as forwarded"),
        Err(error) => Err(error.body()),
    }
}

fn ask_entry(
    store: &EncryptedStore,
    call: &SecretFlowApproval,
    selector: &EntryApprovalSelector,
    declared: bool,
    now: i64,
) -> Result<Value, Value> {
    store
        .request_entry_flow_approval_on_machine(
            Some(MACHINE),
            call,
            selector,
            declared,
            PROVIDER_CATALOG,
            || now,
        )
        .map_err(EntryFlowError::body)
}

fn feature_required() -> Value {
    json!({"error":{"code":"client_feature_required","class":"permanent",
        "detail":{"feature":"flow-install-grants"}}})
}

fn decoded(reply: &Value, member: &str) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(reply["grant"][member].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}

/// A reader's check of the reply: exactly its four members, and a binding that is the
/// payload's single row (holder, subject, destination and `methods`) with the record's
/// deadline.
fn reader_accepts(reply: &Value) -> bool {
    let keys = |value: &Value| -> Vec<String> {
        value
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default()
    };
    let record = decoded(reply, "record_b64url");
    let payload = decoded(reply, "payload_b64url");
    let binding = &reply["binding"];
    let [row] = payload["rows"].as_array().unwrap().as_slice() else {
        return false;
    };
    let subject = &row["subject"];
    let subject_ok = match subject["kind"].as_str() {
        Some("secret") => {
            binding.get("credential").is_none()
                && subject["id"] == binding["name"]
                && subject["destination"] == binding["destination"]
        }
        Some("credential") => {
            subject["id"]
                == format!(
                    "credential:{}",
                    binding["credential"].as_str().unwrap_or("")
                )
                && subject["destination"] == binding["destination"]
        }
        _ => false,
    };
    keys(reply) == ["binding", "deliver_until_ms", "grant", "request_id"]
        && keys(&reply["grant"]) == ["payload_b64url", "record_b64url"]
        && record["deliver_until_ms"] == reply["deliver_until_ms"]
        && record["id"] == payload["grant_id"]
        && binding["holder"] == row["holder"]
        && binding.get("methods") == row.get("methods").filter(|methods| !methods.is_null())
        && subject_ok
}

#[test]
fn client_features_are_bounded_in_count_size_and_uniqueness() {
    let features = |count: usize| -> Vec<String> { (0..count).map(|n| format!("f{n}")).collect() };
    assert_eq!(
        flow_install_grants_declared(&features(MAX_CLIENT_FEATURES)),
        Ok(false)
    );
    assert_eq!(
        flow_install_grants_declared(&features(MAX_CLIENT_FEATURES + 1)),
        Err(SecretError::InvalidParams)
    );
    let mut sized = vec!["x".repeat(MAX_CLIENT_FEATURE_BYTES)];
    assert_eq!(flow_install_grants_declared(&sized), Ok(false));
    sized[0].push('x');
    assert_eq!(
        flow_install_grants_declared(&sized),
        Err(SecretError::InvalidParams)
    );
    let feature = FLOW_INSTALL_GRANTS_FEATURE.to_owned();
    assert_eq!(
        flow_install_grants_declared(std::slice::from_ref(&feature)),
        Ok(true)
    );
    assert_eq!(
        flow_install_grants_declared(&[feature.clone(), feature]),
        Err(SecretError::InvalidParams)
    );
}

#[test]
fn a_name_item_needs_the_feature_and_a_repeat_returns_the_same_preparation() {
    let (_root, store) = fleet_setup("fleet-flow-name-item");
    let call = call("openai", "/v1");
    put_agent_secret(&store, &call);

    assert_eq!(
        ask_name(&store, Some(MACHINE), &call, false, NOW),
        Err(feature_required())
    );
    assert_eq!(
        ask_name(&store, None, &call, true, NOW),
        Err(SecretError::NotFound.body())
    );
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_prepared_records"),
        0
    );

    let first = ask_name(&store, Some(MACHINE), &call, true, NOW).unwrap();
    assert!(reader_accepts(&first), "{first}");
    let binding = &first["binding"];
    assert_eq!(binding["name"], "review-key");
    assert_eq!(binding["methods"], json!(["GET"]));
    assert_eq!(
        binding["holder"],
        json!({"kind":"flow","machine_id":MACHINE,"flow_id":"release watcher",
            "install_id":"install-one","version":3,"code_hash":"0a".repeat(32)})
    );
    assert_eq!(binding["destination"]["kind"], "agent_api_key");
    assert_eq!(first["deliver_until_ms"], NOW + DAY_MS);
    assert_nothing_filed(&store);

    // The repeat reads the stored preparation; there is no pending row to clean up.
    let repeat = ask_name(&store, Some(MACHINE), &call, true, NOW + 1_000).unwrap();
    assert_eq!(repeat, first);

    // After its deadline a fresh record and request are prepared.
    let late = ask_name(&store, Some(MACHINE), &call, true, NOW + DAY_MS + 1).unwrap();
    assert_ne!(late["request_id"], first["request_id"]);
    assert_ne!(late["grant"], first["grant"]);
    assert!(reader_accepts(&late));

    // So is one after the install's preparations are cancelled.
    store.revoke_flow_grants("install-one", None).unwrap();
    let cancelled = ask_name(&store, Some(MACHINE), &call, true, NOW + DAY_MS + 2).unwrap();
    assert_ne!(cancelled["request_id"], late["request_id"]);
    assert_nothing_filed(&store);
}

#[test]
fn a_named_key_install_refuses_a_wildcard_destination() {
    let (_root, store) = fleet_setup("fleet-flow-wildcard-destination");
    let mut call = call("openai", "/v1");
    let scope = SecretScope::from_input(
        "agent_api_key",
        &json!({"rules": [{"host": "*.x.test"}]}),
        Some("header:X-Api-Key"),
    )
    .unwrap();
    put_scope(&store, &call.name, &scope);
    let UseTarget::ApiKey { host, .. } = &mut call.target else {
        unreachable!()
    };
    *host = "*.x.test".into();
    // Older clients must also be told the destination is invalid, not asked to
    // declare a feature that cannot make a wildcard review valid.
    for declared in [true, false] {
        assert_eq!(
            ask_name(&store, Some(MACHINE), &call, declared, NOW),
            Err(SecretError::InvalidParams.body())
        );
    }
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_prepared_records"),
        0
    );

    let UseTarget::ApiKey { host, .. } = &mut call.target else {
        unreachable!()
    };
    *host = "a.x.test".into();
    assert!(ask_name(&store, Some(MACHINE), &call, true, NOW).is_ok());
}

#[test]
fn a_named_key_install_refuses_a_query_destination() {
    let (_root, store) = fleet_setup("fleet-flow-query-destination");
    let mut call = call("openai", "/v1");
    put_agent_secret(&store, &call);
    let UseTarget::ApiKey { query, .. } = &mut call.target else {
        unreachable!()
    };
    *query = Some("view=latest".to_owned().into());
    assert_eq!(
        ask_name(&store, Some(MACHINE), &call, true, NOW),
        Err(SecretError::InvalidParams.body())
    );
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_prepared_records"),
        0
    );
}

#[test]
fn a_bad_install_destination_is_refused_before_checking_client_features() {
    let (_root, store) = fleet_setup("fleet-flow-invalid-before-feature-check");
    let mut call = call("openai", "/v1");
    put_agent_secret(&store, &call);
    assert_eq!(
        ask_name(&store, Some(MACHINE), &call, false, NOW),
        Err(feature_required())
    );

    let UseTarget::ApiKey { path, .. } = &mut call.target else {
        unreachable!()
    };
    // A concrete URL can end in a slash, but an install review needs a path prefix.
    path.push('/');
    assert_eq!(
        ask_name(&store, Some(MACHINE), &call, false, NOW),
        Err(SecretError::InvalidParams.body())
    );
}

#[test]
fn a_forwarded_vault_answers_a_name_item_with_todays_path() {
    let (_root, store) = setup("forwarded-flow-name-item");
    let call = call("openai", "/v1");
    put_agent_secret(&store, &call);
    assert!(matches!(
        store.request_fleet_flow_secret(Some(MACHINE), &call, true, || NOW),
        Ok(FleetFlowApproval::Forwarded)
    ));
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_prepared_records"),
        0
    );
}

#[test]
fn bindings_show_only_the_requested_rule_and_a_login_has_no_methods() {
    let (_root, store) = fleet_setup("fleet-flow-binding-scopes");
    let rules = SecretScope::from_input(
        "agent_api_key",
        &json!({"rules":[{"host":"first.test"},{"host":"*.x.test"}]}),
        Some("header:X-Api-Key"),
    )
    .unwrap();
    put_scope(&store, "two-rules", &rules);
    let mut api = call("openai", "/v1");
    api.name = "two-rules".into();
    api.target = UseTarget::ApiKey {
        scheme: "https".into(),
        query: None,
        port: 443,
        host: "first.test".into(),
        path: "/v1".into(),
    };
    let reply = ask_name(&store, Some(MACHINE), &api, true, NOW).unwrap();
    assert!(reader_accepts(&reply), "{reply}");
    assert_eq!(
        reply["binding"]["destination"]["use"],
        json!({"host":"first.test","path_prefix":"/v1","location":"header:X-Api-Key"})
    );
    assert_eq!(reply["binding"]["methods"], json!(["GET"]));
    let payload = decoded(&reply, "payload_b64url");
    crate::test_support::secret_page::record_secret_edit_sample(
        "flow-signed-row.json",
        json!({
            "method":"secret.request_flow_approval",
            "params":{"name":api.name,"flow":api.flow,"target":{"scheme":"https","host":"first.test","path":"/v1"},
                "methods":["GET"], "client_features":["flow-install-grants"]},
            "row":payload["rows"][0], "binding":reply["binding"],
        }),
    );
    let target = |path: &str| UseTarget::ApiKey {
        scheme: "https".into(),
        query: None,
        port: 443,
        host: "first.test".into(),
        path: path.into(),
    };
    api.target = target("/v1/");
    assert_eq!(
        ask_name(&store, Some(MACHINE), &api, true, NOW),
        Err(SecretError::InvalidParams.body())
    );
    api.target = target("/");
    let replacement = ask_name(&store, Some(MACHINE), &api, true, NOW).unwrap();
    assert_ne!(replacement["request_id"], reply["request_id"]);
    assert_eq!(
        replacement["binding"]["destination"]["use"]["path_prefix"],
        ""
    );
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM secret_prepared_records WHERE active=1"
        ),
        1
    );

    let login = SecretScope::SiteLogin {
        origin: "https://login.test".into(),
    };
    put_scope(&store, "site", &login);
    let mut site = call("openai", "/v1");
    site.name = "site".into();
    site.methods = None;
    site.target = UseTarget::SiteLogin {
        origin: "https://login.test".into(),
    };
    let reply = ask_name(&store, Some(MACHINE), &site, true, NOW).unwrap();
    assert!(reader_accepts(&reply), "{reply}");
    assert_eq!(
        reply["binding"]["destination"],
        json!({"kind":"site_login","use":{"origin":"https://login.test"}})
    );
    assert!(reply["binding"].get("methods").is_none());

    site.target = UseTarget::SiteLogin {
        origin: "https://other.test".into(),
    };
    assert_eq!(
        ask_name(&store, Some(MACHINE), &site, true, NOW),
        Err(SecretError::NotFound.body())
    );
}

#[test]
fn a_name_matching_a_saved_key_still_selects_the_agent_secret() {
    let (_root, store) = fleet_setup("fleet-flow-name-collision");
    // The agent secret takes the provider's own name while a saved key for that provider
    // serves the same host.
    let mut call = call("openai", "/v1");
    call.name = "openai".into();
    put_agent_secret(&store, &call);
    store
        .create(
            row("openai").default_id,
            &record(CredentialKind::ApiKey, b"fixture"),
        )
        .unwrap();
    let reply = ask_name(&store, Some(MACHINE), &call, true, NOW).unwrap();
    assert!(reader_accepts(&reply), "{reply}");
    let payload = decoded(&reply, "payload_b64url");
    assert_eq!(payload["rows"][0]["subject"]["kind"], "secret");
    assert!(reply["binding"].get("credential").is_none());
}

#[test]
fn a_saved_key_item_needs_the_feature_and_signs_its_destination() {
    let (_root, store) = fleet_setup("fleet-flow-saved-key");
    let key = row("openai").default_id;
    store
        .create(key, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let call = call("openai", "/v1");
    let named = EntryApprovalSelector::Credential(key.into());
    let by_provider = provider("openai", None);

    for selector in [&named, &by_provider] {
        assert_eq!(
            ask_entry(&store, &call, selector, false, NOW),
            Err(feature_required())
        );
    }
    assert_eq!(
        store
            .request_entry_flow_approval(&call, &named, PROVIDER_CATALOG, || NOW)
            .map_err(EntryFlowError::body),
        Err(feature_required())
    );
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_prepared_records"),
        0
    );

    let reply = ask_entry(&store, &call, &named, true, NOW).unwrap();
    assert!(reader_accepts(&reply), "{reply}");
    let binding = &reply["binding"];
    assert_eq!(
        (&binding["credential"], &binding["provider"]),
        (&json!(key), &json!("openai"))
    );
    assert_eq!(
        binding["destination"],
        json!({"kind":"agent_api_key","use":{"host":row("openai").hosts[0],
            "location":row("openai").location().unwrap(),"path_prefix":"/v1"}})
    );
    assert_eq!(binding["methods"], json!(["GET"]));
    // The provider form resolves to the same key and binding, so it repeats the preparation.
    assert_eq!(
        ask_entry(&store, &call, &by_provider, true, NOW + 5).unwrap(),
        reply
    );
    assert_nothing_filed(&store);
}

#[test]
fn a_saved_key_row_signs_the_destination_bytes_of_the_published_vector() {
    use crate::fleet_record_guard::{
        CredentialPermissionDestination, FleetRecordGuard, SecretPermissionInput,
    };
    let vectors: Value = serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/grant-secrets-v1.3/valid.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == "flow-saved-token-key")
        .unwrap();
    let published_bytes = case["payload_utf8"].as_str().unwrap();
    let published: Value = serde_json::from_str(published_bytes).unwrap();
    let subject = published["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["subject"]["kind"] == "credential")
        .unwrap()["subject"]
        .clone();
    let target = &subject["destination"]["use"];
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let built = FleetRecordGuard::new(MACHINE.into())
        .build_secret_permission(
            FLEET,
            NOW,
            vec![],
            SecretPermissionInput::FlowCredential {
                credential_id: text(&subject["id"]).strip_prefix("credential:").unwrap(),
                flow: &call("openai", "/v1").flow,
                methods: &["GET".to_owned()],
                destination: CredentialPermissionDestination {
                    host: &text(&target["host"]),
                    path_prefix: &text(&target["path_prefix"]),
                    location: &text(&target["location"]),
                },
            },
        )
        .unwrap();
    let payload: Value = serde_json::from_slice(&built.payload_bytes).unwrap();
    assert_eq!(payload["rows"][0]["subject"], subject);
    // Both payloads are canonical JSON, so the signed destination is the same bytes.
    let destination = serde_json::to_string(&subject["destination"]).unwrap();
    assert!(published_bytes.contains(&destination));
    assert!(std::str::from_utf8(&built.payload_bytes)
        .unwrap()
        .contains(&destination));
    // The destination kept with the preparation is the one the row signs.
    assert_eq!(built.destination.r#use, *target);
}

#[tokio::test]
async fn a_connection_item_marks_only_fleet_mode_and_needs_connect_when_unbound() {
    let call = call("anthropic", "/v1");
    let selector = provider("anthropic", Some("new-key"));
    let statement = |reply: &Value| -> Value {
        let mut statement: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(reply["statement_b64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        statement["request_id"] = Value::Null;
        statement
    };
    let (_forwarded_root, forwarded) = setup("forwarded-flow-connection");
    let reply = ask_entry(&forwarded, &call, &selector, true, NOW).unwrap();
    let mut expected = statement(&reply);
    assert_eq!(expected["v"], "ck-secret-flow-connect-statement/v1");
    assert!(expected.get("mode").is_none());
    expected["v"] = json!("ck-secret-flow-connect-statement/v2");
    expected["mode"] = json!("fleet");

    let (_root, store) = fleet_setup("fleet-flow-connection");
    for declared in [true, false] {
        let reply = ask_entry(&store, &call, &selector, declared, NOW).unwrap();
        assert_eq!(reply["status"], "approval_required");
        assert_eq!(statement(&reply), expected);
    }
    let reply = ask_entry(&store, &call, &selector, true, NOW).unwrap();
    approve(&store, &reply);
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM flow_entry_grants WHERE connect_ref='new-key'"
        ),
        1
    );
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_prepared_records"),
        0
    );
    assert!(matches!(
        store
            .use_flow_entry_on_machine(
                &release_call(&call, "anthropic", "/v1"),
                PROVIDER_CATALOG,
                Some(MACHINE),
                || NOW,
            )
            .await,
        Err(EntryFlowError::NeedsConnect(_))
    ));
}

#[test]
fn a_saved_key_statement_filed_before_the_switch_is_refused_as_invalid_params() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    let (_root, store) = setup("fleet-flow-old-credential-statement");
    let key = row("openai").default_id;
    store
        .create(key, &record(CredentialKind::ApiKey, b"fixture"))
        .unwrap();
    let call = call("openai", "/v1");
    let filed = request(
        &store,
        &call,
        &EntryApprovalSelector::Credential(key.into()),
    );
    assert_eq!(filed["status"], "approval_required");

    let consent = SigningKey::from_slice(&[0x5b; 32]).unwrap();
    let public = consent
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let fingerprint = cortexkit_fleet_records::fingerprint(&public);
    store
        .fenced_write(|tx| {
            tx.execute("UPDATE secret_permission_state SET mode='fleet'", [])?;
            tx.execute(
                "INSERT INTO fleet_counted_device_keys (fingerprint,public_key,fleet_since_ms,is_local,state, answer_since_ms) \
                 VALUES (?1,?2,100,0,'counting', 100)",
                params![fingerprint, public],
            )
        })
        .unwrap();
    let mut batch = envelope(vec![entry_item(&filed)]);
    batch.device_fingerprint = fingerprint;
    let bytes = batch.canonical_bytes().unwrap();
    let signature: Signature = consent.sign(&bytes);
    assert_eq!(
        store.secret_phone_operation(
            FP,
            Some("pair-A"),
            NOW,
            &PhoneOperation::Approve {
                envelope: bytes,
                signature: signature.to_der().as_bytes().to_vec(),
                digests: None,
                card_ref: None,
            },
            || true,
            || NOW,
        ),
        Err(SecretError::InvalidParams)
    );
    assert_eq!(count(&store, "SELECT COUNT(*) FROM flow_entry_grants"), 0);
}

#[test]
fn a_fleet_row_signs_no_port_and_no_address_the_automation_did_not_ask_for() {
    let (_root, store) = fleet_setup("flow-install-ports");
    let scope = |fields: Value| {
        SecretScope::from_input("agent_api_key", &fields, Some("authorization_bearer")).unwrap()
    };
    put_scope(&store, "port", &scope(json!({"host":"x.test","port":8443})));
    let mixed = json!({"rules":[
        {"host":"x.test"},{"host":"x.test","port":8443},{"host":"192.0.2.10"},
    ]});
    put_scope(&store, "mixed", &scope(mixed));
    let ask = |name: &str, host: &str, port: u16| {
        let mut call = call("openai", "/v1");
        call.name = name.into();
        call.target = UseTarget::ApiKey {
            scheme: "https".into(),
            host: host.into(),
            port,
            path: "/".into(),
            query: None,
        };
        ask_name(&store, Some(MACHINE), &call, true, NOW)
    };
    let uncovered = ask("mixed", "other.example", 443).unwrap_err();
    assert_eq!(uncovered["error"]["code"], "not_found");
    assert_eq!(ask("port", "x.test", 443).unwrap_err(), uncovered);
    for name in ["port", "mixed"] {
        assert_eq!(
            ask(name, "x.test", 8443).unwrap_err(),
            SecretError::InvalidParams.body(),
            "{name}"
        );
    }
    let reply = ask("mixed", "x.test", 443).unwrap();
    assert!(reader_accepts(&reply));
    assert_eq!(
        decoded(&reply, "payload_b64url")["rows"][0]["subject"]["destination"]["use"],
        json!({"host":"x.test","path_prefix":"","location":"authorization_bearer"})
    );
    // Asking for the address would show it, which this Approvals can't do.
    assert_eq!(
        ask("mixed", "192.0.2.10", 443).unwrap_err()["error"]["code"],
        "secret_port_unsupported"
    );
}

/// The signed row is what the person approves, so the vault never prepares one that sends a
/// provider's key anywhere but to that provider over https. The request is checked first when
/// the automation asks and again when the row is prepared; both must refuse by themselves,
/// because the preparation is also open to callers that resolved the key on their own.
#[test]
fn a_fleet_row_never_sends_a_providers_key_to_another_address() {
    use crate::fleet_record_guard::{FleetRecordGuard, SecretPreparation};

    let (_root, store) = fleet_setup("fleet-flow-other-address");
    let provider = row("openai");
    store
        .create(
            provider.default_id,
            &record(CredentialKind::ApiKey, b"fixture"),
        )
        .unwrap();
    let to = |scheme: &str, host: &str, port: u16| {
        let mut call = call("openai", "/v1");
        call.target = UseTarget::ApiKey {
            scheme: scheme.into(),
            query: None,
            port,
            host: host.into(),
            path: "/v1".into(),
        };
        call
    };
    let ask = |call: &SecretFlowApproval| {
        store
            .request_entry_flow_approval_on_machine(
                Some(MACHINE),
                call,
                &EntryApprovalSelector::Credential(provider.default_id.into()),
                true,
                PROVIDER_CATALOG,
                || NOW,
            )
            .map(drop)
    };
    let prepare = |call: &SecretFlowApproval| {
        FleetRecordGuard::new(MACHINE.into())
            .prepare_flow_install_grant(
                &store,
                NOW,
                SecretPreparation::FlowCredential {
                    call,
                    credential_id: provider.default_id,
                    provider: provider.key,
                },
            )
            .map(drop)
    };
    let host = provider.hosts[0];
    for (scheme, other, port) in [
        ("https", "evil.test", 443),
        ("http", host, 443),
        ("https", host, 8443),
    ] {
        let call = to(scheme, other, port);
        for (door, answer) in [("request", ask(&call)), ("preparation", prepare(&call))] {
            assert_eq!(
                answer,
                Err(EntryFlowError::HostNotAllowed),
                "{door}: {scheme}://{other}:{port}"
            );
        }
    }
    assert_eq!(
        count(&store, "SELECT COUNT(*) FROM secret_prepared_records"),
        0
    );
    assert_eq!(prepare(&to("https", host, 443)), Ok(()));
}
