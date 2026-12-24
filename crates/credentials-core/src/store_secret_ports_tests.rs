use super::*;
use crate::{
    agent_secret::{
        deposit_aad, deposit_plaintext, AskingScope, SecretMaterial, SecretPut, SecretUse,
        UseTarget, DEPOSIT_INFO,
    },
    secret::Secret,
    store::{taxonomy_tests::rig, PhoneDeposit, PhoneOperation},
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

fn ask(store: &EncryptedStore, name: &str, host: &str, port: u16) -> Value {
    let call = SecretUse {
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
        target: UseTarget::ApiKey {
            scheme: "https".into(),
            host: host.into(),
            port,
            path: "/".into(),
            query: None,
        },
    };
    store.secret_use(&call, || 1_000).map_or_else(
        |refusal| json!({"reason": refusal.reason.map(|reason| reason.as_str())}),
        |outcome| outcome.reply,
    )
}

fn setup(tag: &str) -> (crate::test_support::TestTempDir, EncryptedStore) {
    let (root, store) = rig(tag, 61);
    store.ensure_secret_deposit_key().unwrap();
    store
        .set_federation_self_member_audited(MEMBER, AuditCtx::admin(AuditOp::FederationSelfSet))
        .unwrap();
    several_hosts(&store, true);
    (root, store)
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
        store.set_approvals_show_ports(true);
        assert_eq!(save(&store, "nas", fields).unwrap()["status"], "stored");
        store
            .secret_operator_delete_audited("nas", "fixture")
            .unwrap();
        store.set_approvals_show_ports(false);
    }
    // A name on port 443 never needed Approvals to say anything.
    save(&store, "plain", json!({"host":"x.test"})).unwrap();
}

#[test]
fn one_rule_with_a_port_needs_no_setting_for_several_hosts() {
    let (_root, store) = setup("ports-multi-host-off");
    store.set_approvals_show_ports(true);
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
    let good = deposit(scope(8443), scope(8443));
    assert_eq!(phone(&good), Err(SecretError::SecretPortUnsupported));
    store.set_approvals_show_ports(true);
    // The port is authenticated: one sealed for another port doesn't open.
    assert_eq!(
        phone(&deposit(scope(8443), scope(9443))),
        Err(SecretError::NotFound)
    );
    assert_eq!(phone(&good).unwrap()["status"], "stored");
    // A replay is answered from its receipt, whatever Approvals can show by then.
    store.set_approvals_show_ports(false);
    assert_eq!(phone(&good).unwrap()["status"], "already_stored");
}

#[test]
fn secret_use_takes_only_the_exact_port() {
    let (_root, store) = setup("ports-use");
    store.set_approvals_show_ports(true);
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
    store.set_approvals_show_ports(true);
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
    assert_eq!(ask(&store, "flat", "127.1", 443)["reason"], Value::Null);
    for name in ["flat", "rules"] {
        let request = store.secret_desktop_delete_request(name, || 1_000).unwrap();
        assert_eq!(request["status"], "approval_required", "{name}");
        store
            .secret_operator_delete_audited(name, "fixture")
            .unwrap();
    }
    assert_eq!(list(&store).len(), 1);
}

#[test]
fn port_targets_name_only_what_secret_use_would_accept_before_a_permission() {
    let (_root, store) = setup("ports-targets");
    store.set_approvals_show_ports(true);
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
