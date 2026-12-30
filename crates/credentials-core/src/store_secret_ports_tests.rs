use super::*;
use crate::{
    agent_secret::{
        deposit_aad, deposit_plaintext, AskingScope, SecretMaterial, SecretPut, SecretUse,
        UseTarget, DEPOSIT_INFO,
    },
    secret::Secret,
    store::{
        taxonomy_tests::{self, rig},
        PhoneDeposit, PhoneOperation,
    },
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};

const FP: &str = "11111111111111111111111111111111";
const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const BEARER: &str = "authorization_bearer";

fn material() -> SecretMaterial {
    SecretMaterial::ApiKey(Secret::new(b"fixture-service-key".to_vec()))
}

fn put(name: &str, fields: &Value) -> SecretPut {
    SecretPut {
        kind: "agent_api_key".into(),
        name: name.into(),
        host: fields["host"].as_str().map(str::to_owned),
        path_prefix: fields["path_prefix"].as_str().map(str::to_owned),
        port: fields["port"].as_u64().map(|port| port as u16),
        location: Some(BEARER.into()),
        origin: None,
        rules: fields.get("rules").cloned(),
        origins: None,
        program: None,
        r#use: None,
        targets: None,
        material_b64url: URL_SAFE_NO_PAD.encode(deposit_plaintext(&material()).expose()),
    }
}

fn save(store: &EncryptedStore, name: &str, fields: Value) -> Result<Value, StoreOpError> {
    store.secret_put_audited(&put(name, &fields), "fixture")
}

fn list(store: &EncryptedStore) -> Vec<Value> {
    let reply = store.secret_desktop_list(|| 1_000).unwrap();
    reply["secrets"].as_array().unwrap().clone()
}

fn call(name: &str, host: &str, port: u16) -> SecretUse {
    SecretUse {
        name: name.into(),
        sender: SecretSender::Aft,
        scope: AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: "H".into(),
            epoch: 1,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: Some("agent-A".into()),
        target: target(host, port),
    }
}

fn ask(store: &EncryptedStore, name: &str, host: &str, port: u16) -> Value {
    let call = call(name, host, port);
    store.secret_use(&call, || 1_000).map_or_else(
        |refusal| json!({"reason": refusal.reason.map(|reason| reason.as_str())}),
        |outcome| outcome.reply,
    )
}

fn setup(tag: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = rig(tag, 61);
    configure(&store);
    (root, store)
}

fn configure(store: &EncryptedStore) {
    store.ensure_secret_deposit_key().unwrap();
    store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    several_hosts(store, true);
}

fn several_hosts(store: &EncryptedStore, enabled: bool) {
    store
        .set_secret_multi_host_audited(enabled, AuditCtx::admin(AuditOp::SecretMultiHostSet))
        .unwrap();
}

fn reopen(root: &crate::test_support::TestTempDir) -> EncryptedStore {
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    EncryptedStore::open(sqlite, MasterKey::from_bytes([61; 32])).unwrap()
}

#[test]
fn a_port_or_address_is_saved_only_while_approvals_can_show_it() {
    let (_root, store) = setup("ports-put-gate");
    for fields in [
        json!({"host":"nas.home.example","port":8443}),
        json!({"host":"192.0.2.10"}),
        json!({"rules":[{"host":"*.home.example","port":8443}]}),
    ] {
        let refused = save(&store, "nas", fields.clone()).unwrap_err();
        assert_eq!(
            refused.wire_code(),
            Some("secret_port_unsupported"),
            "{fields}"
        );
        assert_eq!(refused.wire_class(), Some("permanent"));
        assert_eq!(list(&store), Vec::<Value>::new());
        store.set_port_rules_ready(true);
        assert_eq!(save(&store, "nas", fields).unwrap()["status"], "stored");
        store
            .secret_operator_delete_audited("nas", "fixture")
            .unwrap();
        store.set_port_rules_ready(false);
    }
    // A name on port 443 never needed Approvals to say anything.
    save(&store, "plain", json!({"host":"x.test"})).unwrap();
}

#[test]
fn one_rule_with_a_port_needs_no_setting_for_several_hosts() {
    let (_root, store) = setup("ports-multi-host-off");
    store.set_port_rules_ready(true);
    several_hosts(&store, false);
    save(
        &store,
        "nas",
        json!({"host":"nas.home.example","path_prefix":"/v1","port":8443}),
    )
    .unwrap();
    let refused = save(
        &store,
        "two",
        json!({"rules":[{"host":"x.test","port":8443},{"host":"y.test"}]}),
    );
    assert_eq!(
        refused.unwrap_err().wire_code(),
        Some("secret_multi_host_disabled")
    );
    let row = &list(&store)[0];
    assert_eq!(
        (
            &row["host"],
            &row["path_prefix"],
            &row["port"],
            &row["state"]
        ),
        (
            &json!("nas.home.example"),
            &json!("/v1"),
            &json!(8443),
            &json!("active")
        )
    );
    assert!(row.get("rules").is_none());
}

#[test]
fn a_phone_deposit_with_a_port_opens_only_over_the_framed_port() {
    let (_root, store) = setup("ports-deposit");
    several_hosts(&store, false);
    let sender = crate::kem::generate_key().unwrap();
    let phone = |op: &PhoneOperation| {
        store.secret_phone_operation(FP, Some("pair-A"), 1_000, op, || true, || 1_000)
    };
    let approval_pub = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into())
        .unwrap()
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    phone(&PhoneOperation::Register {
        deposit_pub: crate::kem::public_half(&sender).unwrap().0,
        approval_pub,
    })
    .unwrap();
    let scope = |port: u16| {
        let fields = json!({"rules":[{"host":"nas.home.example","port":port}]});
        SecretScope::from_input("agent_api_key", &fields, Some(BEARER)).unwrap()
    };
    let deposit = |sealed: SecretScope, sent: SecretScope| {
        let aad = deposit_aad(ID, MEMBER, "nas", &sealed).unwrap();
        let public = store.secret_deposit_public_key().unwrap().public_key;
        let plaintext = deposit_plaintext(&material());
        let (enc, ciphertext) =
            crate::kem::seal_auth(&sender, &public, plaintext.expose(), DEPOSIT_INFO, &aad)
                .unwrap();
        PhoneOperation::Deposit(PhoneDeposit {
            deposit_id: ID.into(),
            member_id: MEMBER.into(),
            name: "nas".into(),
            scope: sent,
            enc,
            ciphertext,
        })
    };
    // The list says beforehand what becomes of such a deposit, on both routes.
    let offered = || {
        let desktop = store.secret_desktop_list(|| 1_000).unwrap();
        let listed = phone(&PhoneOperation::List).unwrap();
        assert_eq!(desktop.get("rule_ports"), listed.get("rule_ports"));
        listed.get("rule_ports").cloned()
    };
    let good = deposit(scope(8443), scope(8443));
    assert_eq!(offered(), None);
    assert_eq!(phone(&good), Err(SecretError::SecretPortUnsupported));
    store.set_port_rules_ready(true);
    assert_eq!(offered(), Some(json!(true)));
    // The port is authenticated: one sealed for another port doesn't open.
    assert_eq!(
        phone(&deposit(scope(8443), scope(9443))),
        Err(SecretError::NotFound)
    );
    assert_eq!(phone(&good).unwrap()["status"], "stored");
    // A replay is answered from its receipt, whatever Approvals can show by then.
    store.set_port_rules_ready(false);
    assert_eq!(phone(&good).unwrap()["status"], "already_stored");
}

#[test]
fn a_vault_that_takes_no_deposit_offers_no_ports_in_its_list() {
    let (_root, store) = rig("ports-no-deposit-key", 61);
    store.set_port_rules_ready(true);
    let list = || store.secret_desktop_list(|| 1_000).unwrap();
    assert_eq!(list(), json!({"secrets":[]}));
    store.ensure_secret_deposit_key().unwrap();
    assert_eq!(
        list(),
        json!({"secrets":[]}),
        "this vault still has no member id"
    );
    store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    assert_eq!(list(), json!({"secrets":[],"rule_ports":true}));
}

#[test]
fn with_fleet_permissions_ports_are_taken_only_if_the_record_can_sign_them() {
    use crate::fleet_record_guard::{
        AgentPermissionDuration, FleetRecordGuard, SecretPermissionInput,
    };
    let (_root, store) = setup("ports-fleet-records");
    store.set_port_rules_ready(true);
    let offered = || {
        let list = store.secret_desktop_list(|| 1_000).unwrap();
        list.get("rule_ports").cloned()
    };
    assert_eq!(offered(), Some(json!(true)));
    store
        .with_raw_conn(|conn| conn.execute("UPDATE secret_permission_state SET mode='fleet'", []))
        .unwrap();
    for fields in [
        json!({"host":"nas.home.example","port":8443}),
        json!({"host":"192.0.2.10"}),
        json!({"rules":[{"host":"2001:db8::1","port":8443},{"host":"x.test"}]}),
    ] {
        // The record a use of this key would need, built the way the vault builds it.
        let scope = SecretScope::from_input("agent_api_key", &fields, Some(BEARER)).unwrap();
        let input = SecretPermissionInput::Agent {
            name: "nas",
            agent_id: "agent-A",
            duration: AgentPermissionDuration::Hour,
            destination: &scope,
            sign_in: false,
        };
        let signed = FleetRecordGuard::new(FP.into())
            .build_secret_permission(&"a".repeat(32), 1_700_000_000_000, vec![], input)
            .is_ok();
        assert_eq!(offered(), signed.then_some(json!(true)), "{fields}");
        match save(&store, "nas", fields.clone()) {
            Ok(_) => {
                assert!(signed, "{fields} was saved but can't be used");
                store
                    .secret_operator_delete_audited("nas", "fixture")
                    .unwrap();
            }
            Err(refused) => {
                assert!(!signed, "{fields} could be used but was refused");
                assert_eq!(refused.wire_code(), Some("secret_port_unsupported"));
                assert_eq!(list(&store), Vec::<Value>::new());
            }
        }
    }
    // Names on port 443 go on as before.
    save(&store, "plain", json!({"host":"x.test"})).unwrap();
}

#[test]
fn secret_use_takes_only_the_exact_port() {
    let (_root, store) = setup("ports-use");
    store.set_port_rules_ready(true);
    save(
        &store,
        "nas",
        json!({"host":"nas.home.example","port":8443}),
    )
    .unwrap();
    save(&store, "v6", json!({"host":"2001:db8::1","port":8443})).unwrap();
    save(&store, "plain", json!({"host":"nas.home.example"})).unwrap();
    for (name, host, port, matches) in [
        ("nas", "nas.home.example", 8443, true),
        ("nas", "nas.home.example", 443, false),
        ("plain", "nas.home.example", 443, true),
        ("plain", "nas.home.example", 8443, false),
        ("v6", "2001:db8::1", 8443, true),
        ("v6", "2001:db8::2", 8443, false),
    ] {
        let reply = ask(&store, name, host, port);
        if matches {
            assert_eq!(reply["status"], "approval_required", "{name} {host}:{port}");
            let statement = URL_SAFE_NO_PAD
                .decode(reply["statement_b64url"].as_str().unwrap())
                .unwrap();
            let statement: Value = serde_json::from_slice(&statement).unwrap();
            assert_eq!(statement["v"], "ck-secret-use-statement/v1");
            assert_eq!(
                statement["use"].get("port"),
                (port != 443).then(|| json!(port)).as_ref()
            );
        } else {
            assert_eq!(reply["reason"], "other_destination", "{name} {host}:{port}");
        }
    }
}

/// Store a row as a vault from before the present rules could have.
fn age(store: &EncryptedStore, name: &str, sql: &str) {
    store
        .with_raw_conn(|conn| {
            conn.execute(
                &format!("UPDATE agent_secrets SET {sql} WHERE name='{name}'"),
                [],
            )
        })
        .unwrap();
}

#[test]
fn a_stored_address_that_is_refused_now_stays_listed_and_can_be_deleted() {
    let (root, store) = setup("ports-refused-rows");
    store.set_port_rules_ready(true);
    save(&store, "flat", json!({"host":"x.test","path_prefix":"/v1"})).unwrap();
    save(
        &store,
        "rules",
        json!({"rules":[{"host":"x.test"},{"host":"y.test"}]}),
    )
    .unwrap();
    save(
        &store,
        "works",
        json!({"host":"nas.home.example","port":8443}),
    )
    .unwrap();
    age(&store, "flat", "host='127.1'");
    age(
        &store,
        "rules",
        r#"scope_json='[{"host":"127.1","path_prefix":""},{"host":"y.test","path_prefix":""}]'"#,
    );
    let rows = list(&store);
    let row = |name: &str| rows.iter().find(|row| row["name"] == name).unwrap();
    for name in ["flat", "rules"] {
        assert_eq!(row(name)["state"], "corrupt", "{name}");
        assert_eq!(row(name)["unusable_reason"], "address_refused", "{name}");
        assert_eq!(row(name)["incarnation"].as_str().unwrap().len(), 32);
    }
    assert_eq!(
        (&row("flat")["host"], &row("flat")["path_prefix"]),
        (&json!("127.1"), &json!("/v1"))
    );
    assert_eq!(row("works")["state"], "active");
    assert!(row("works").get("unusable_reason").is_none());

    // The vault opens again with such rows, and every other list still answers.
    drop(store);
    let store = reopen(&root);
    assert_eq!(list(&store).len(), 3);
    store.secret_permissions_list(None, 1_000).unwrap();
    // Like every row that can't be read, it isn't told apart from an unknown name.
    assert_eq!(ask(&store, "flat", "x.test", 443)["reason"], "unknown_name");
    for name in ["flat", "rules"] {
        let request = store.secret_desktop_delete_request(name, || 1_000).unwrap();
        assert_eq!(request["status"], "approval_required", "{name}");
        store
            .secret_operator_delete_audited(name, "fixture")
            .unwrap();
    }
    assert_eq!(list(&store).len(), 1);
}

/// A forwarded-mode approval request of the automation `daily-fetch`, or its run.
fn flow() -> agent_secret::FlowIdentity {
    agent_secret::FlowIdentity {
        flow_id: "daily-fetch".into(),
        version: 7,
        code_hash: "0".repeat(64),
        install_id: "install-A".into(),
    }
}

fn target(host: &str, port: u16) -> UseTarget {
    UseTarget::ApiKey {
        scheme: "https".into(),
        host: host.into(),
        port,
        path: "/".into(),
        query: None,
    }
}

fn install(
    store: &EncryptedStore,
    name: &str,
    host: &str,
    port: u16,
) -> Result<Value, SecretError> {
    let call = agent_secret::SecretFlowApproval {
        name: name.into(),
        flow: flow(),
        target: target(host, port),
        methods: Some(vec!["GET".into()]),
    };
    let reply = store.secret_request_flow_approval(&call, || 1_000)?.reply;
    let statement = URL_SAFE_NO_PAD
        .decode(reply["statement_b64url"].as_str().unwrap())
        .unwrap();
    Ok(serde_json::from_slice(&statement).unwrap())
}

#[test]
fn an_automation_never_gets_a_rule_with_a_port() {
    let (_root, store) = setup("ports-automation");
    store.set_port_rules_ready(true);
    let host = "nas.home.example";
    save(&store, "port", json!({"host":host,"port":8443})).unwrap();
    save(
        &store,
        "both",
        json!({"rules":[{"host":host},{"host":host,"port":8443}]}),
    )
    .unwrap();
    // The refusal is the one for a destination that the secret doesn't cover.
    let uncovered = install(&store, "both", "other.example", 443);
    assert_eq!(uncovered, Err(SecretError::NotFound));
    assert_eq!(install(&store, "port", host, 443), uncovered);
    assert_eq!(
        install(&store, "port", host, 8443),
        Err(SecretError::InvalidParams)
    );
    assert_eq!(
        install(&store, "both", host, 8443),
        Err(SecretError::InvalidParams)
    );

    // An older Approvals is enough, because the card shows no port.
    store.set_port_rules_ready(false);
    let statement = install(&store, "both", host, 443).unwrap();
    assert_eq!(statement["v"], "ck-secret-flow-statement/v1");
    assert_eq!(
        statement["use"],
        json!({"host":host,"path_prefix":"","location":BEARER,"methods":["GET"]})
    );
}

#[test]
fn an_automation_on_an_unrecorded_grant_gets_an_address_only_as_the_only_host() {
    let (root, sqlite) = taxonomy_tests::sqlite("ports-automation-address", 61);
    crate::store::migrate_through_for_test(&sqlite, crate::store::SECRET_EDIT_SCHEMA_VERSION - 1)
        .unwrap();
    let legacy = EncryptedStore::open(sqlite, crate::key::MasterKey::from_bytes([61; 32])).unwrap();
    configure(&legacy);
    legacy.set_port_rules_ready(true);
    save(
        &legacy,
        "address",
        json!({"rules":[{"host":"192.0.2.10"},{"host":"x.test","port":8443}]}),
    )
    .unwrap();
    save(
        &legacy,
        "mixed",
        json!({"rules":[{"host":"192.0.2.10"},{"host":"x.test"}]}),
    )
    .unwrap();
    // Schema 102 grants record the flow and incarnation, but not the reviewed websites.
    legacy
        .with_raw_conn(|conn| {
            conn.execute(
                "INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,flow_code_hash,flow_install_id,methods,granted_at_ms,envelope_sha256,asking_member_id,provenance)
                 SELECT name,name,incarnation,'daily-fetch',7,?1,'install-A','[\"GET\"]',1000,?1,'','card' FROM agent_secrets WHERE name IN ('address','mixed')",
                ["0".repeat(64)],
            )
        })
        .unwrap();
    let run = |store: &EncryptedStore, name: &str, host: &str, port| {
        let call = agent_secret::SecretFlowUse {
            name: name.into(),
            flow: flow(),
            target: target(host, port),
            method: Some("GET".into()),
        };
        store
            .secret_flow_use(&call, || 1_000)
            .map(|outcome| outcome.reply["status"].clone())
    };
    let check_grants = |store: &EncryptedStore| {
        assert_eq!(run(store, "mixed", "x.test", 443), Ok(json!("released")));
        assert_eq!(
            run(store, "mixed", "192.0.2.10", 443),
            Err(SecretError::NotFound)
        );
        assert_eq!(
            run(store, "address", "192.0.2.10", 443),
            Ok(json!("released"))
        );
        assert_eq!(
            run(store, "address", "x.test", 8443),
            Err(SecretError::NotFound)
        );
    };
    check_grants(&legacy);
    EncryptedStore::migrate(&legacy.store).unwrap();
    drop(legacy);
    let store = taxonomy_tests::reopen(&root, 61);
    store.set_port_rules_ready(true);
    check_grants(&store);

    assert_eq!(
        install(&store, "address", "192.0.2.10", 443).unwrap()["use"]["host"],
        "192.0.2.10"
    );
    let address = install(&store, "mixed", "192.0.2.10", 443).unwrap();
    assert_eq!(
        address["use"],
        json!({"host":"192.0.2.10","path_prefix":"","location":BEARER,"methods":["GET"]})
    );
    check_grants(&store);
    let named = install(&store, "mixed", "x.test", 443).unwrap();
    assert_eq!(named["use"]["host"], "x.test");
    assert!(named["use"].get("rules").is_none());

    store.set_port_rules_ready(false);
    assert_eq!(
        install(&store, "address", "192.0.2.10", 443),
        Err(SecretError::SecretPortUnsupported)
    );

    // Missing coverage on the new schema is not an unrecorded legacy approval.
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE secret_flow_grants SET covered=NULL WHERE grant_id='mixed'",
                [],
            )
        })
        .unwrap();
    assert_eq!(
        run(&store, "mixed", "x.test", 443),
        Err(SecretError::NotFound)
    );
}

#[test]
fn a_card_with_a_port_or_address_is_refused_while_approvals_cannot_show_it() {
    let (_root, store) = setup("ports-card-gate");
    store.set_port_rules_ready(true);
    save(
        &store,
        "nas",
        json!({"host":"nas.home.example","port":8443}),
    )
    .unwrap();
    save(&store, "address", json!({"host":"192.0.2.10"})).unwrap();
    save(&store, "plain", json!({"host":"x.test"})).unwrap();
    store.set_port_rules_ready(false);
    let waiting = || -> i64 {
        store
            .with_raw_conn(|conn| {
                conn.query_row("SELECT count(*) FROM secret_pending_requests", [], |row| {
                    row.get(0)
                })
            })
            .unwrap()
    };
    for (name, host, port) in [
        ("nas", "nas.home.example", 8443),
        ("address", "192.0.2.10", 443),
    ] {
        assert_eq!(
            store
                .secret_use(&call(name, host, port), || 1_000)
                .map(|_| ())
                .unwrap_err()
                .error,
            SecretError::SecretPortUnsupported,
            "{name}"
        );
    }
    assert_eq!(waiting(), 0, "nothing is stored for a card nobody can see");
    assert_eq!(
        ask(&store, "plain", "x.test", 443)["status"],
        "approval_required"
    );
    store.set_port_rules_ready(true);
    assert_eq!(
        ask(&store, "nas", "nas.home.example", 8443)["status"],
        "approval_required"
    );
}

#[test]
fn port_targets_name_only_what_secret_use_would_accept_before_a_permission() {
    let (_root, store) = setup("ports-targets");
    store.set_port_rules_ready(true);
    save(
        &store,
        "nas",
        json!({"host":"nas.home.example","port":8443}),
    )
    .unwrap();
    save(
        &store,
        "mixed",
        json!({"rules":[
            {"host":"nas.home.example","port":8443},
            {"host":"nas.home.example","path_prefix":"/b","port":8443},
            {"host":"2001:db8::1","port":9443},
            {"host":"x.test"},
            {"host":"192.0.2.10"},
        ]}),
    )
    .unwrap();
    save(&store, "plain", json!({"host":"x.test"})).unwrap();
    save(&store, "address", json!({"host":"192.0.2.10"})).unwrap();
    save(
        &store,
        "damaged",
        json!({"host":"other.example","port":8443}),
    )
    .unwrap();
    age(&store, "damaged", "envelope=x'00'");
    let login = SecretPut {
        kind: "site_login".into(),
        host: None,
        location: None,
        origin: Some("https://x.test".into()),
        material_b64url: URL_SAFE_NO_PAD.encode(
            deposit_plaintext(&SecretMaterial::SiteLogin {
                username: Secret::new("u".into()),
                password: Secret::new("p".into()),
                otpauth: None,
            })
            .expose(),
        ),
        ..put("login", &json!({}))
    };
    store.secret_put_audited(&login, "fixture").unwrap();
    let targets = |names: &[&str]| {
        let names: Vec<_> = names.iter().map(|name| (*name).to_owned()).collect();
        store.secret_port_targets(&names).unwrap()
    };
    let audited = || -> i64 {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT (SELECT count(*) FROM audit_log) + (SELECT count(*) FROM auth_events)
                          + (SELECT count(*) FROM secret_pending_requests)",
                    [],
                    |row| row.get(0),
                )
            })
            .unwrap()
    };
    let before = audited();
    // No permission exists yet, and the key is listed: that is how its first card can come.
    assert_eq!(targets(&["nas"]), [("nas.home.example".to_owned(), 8443)]);
    assert_eq!(
        targets(&["mixed", "nas", "nas"]),
        [
            ("2001:db8::1".to_owned(), 9443),
            ("nas.home.example".to_owned(), 8443)
        ]
    );
    for nothing in ["unknown", "login", "plain", "address", "damaged"] {
        assert_eq!(targets(&[nothing]), [], "{nothing}");
    }
    assert_eq!(audited(), before);
}

/// Every distinct destination in the payloads of Approvals' recorded permission cards.
fn signed_destinations(card: &Value, found: &mut Vec<Value>) {
    match card {
        Value::Object(members) => {
            if let Some(payload) = members.get("payload_b64url").and_then(Value::as_str) {
                let payload = URL_SAFE_NO_PAD.decode(payload).unwrap();
                let payload: Value = serde_json::from_slice(&payload).unwrap();
                let destination = payload["rows"][0]["subject"]["destination"].clone();
                if !found.contains(&destination) {
                    found.push(destination);
                }
            }
            members
                .values()
                .for_each(|value| signed_destinations(value, found));
        }
        Value::Array(items) => items
            .iter()
            .for_each(|value| signed_destinations(value, found)),
        _ => {}
    }
}

#[test]
fn approvals_reads_the_same_rules_in_the_same_order_and_refuses_the_same() {
    const CARD: &str = include_str!(
        "../../credentials-module/tests/fixtures/cingulate/secret-rule-port-v1/permission-card.json"
    );
    const REFUSALS: &str = include_str!(
        "../../credentials-module/tests/fixtures/cingulate/secret-rule-port-v1/refusals.json"
    );
    let mut signed = Vec::new();
    signed_destinations(&serde_json::from_str(CARD).unwrap(), &mut signed);
    let sent = json!({"rules":[
        {"host":"nas.home.example","port":8443},
        {"host":"api.example.com","path_prefix":"/v1"},
        {"host":"2001:db8::1","path_prefix":"/v1","port":8443},
        {"host":"192.0.2.10"},
    ]});
    let scope = SecretScope::from_input("agent_api_key", &sent, Some("header:x-api-key")).unwrap();
    let ours = crate::fleet_record_guard::secret_permission::secret_destination(&scope).unwrap();
    assert_eq!(signed, [json!({"kind":"agent_api_key","use":ours.r#use})]);

    let refusals: Value = serde_json::from_str(REFUSALS).unwrap();
    for (case, refusal) in refusals.as_object().unwrap() {
        let mut refused = Vec::new();
        signed_destinations(&refusal["permission_card"]["params"], &mut refused);
        assert_eq!(refused.len(), 1, "{case}");
        let kind = refused[0]["kind"].as_str().unwrap();
        assert!(
            SecretScope::from_use(kind, &refused[0]["use"]).is_err(),
            "{case}"
        );
    }
}
