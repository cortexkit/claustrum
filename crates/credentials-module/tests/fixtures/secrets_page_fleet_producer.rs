//! Recorded samples of the Secrets page after the switch to fleet permissions, from the
//! daemon's real handlers: `secret.list` on the phone route and on the trusted Desktop
//! route, `secret.revoke_grant` removing another computer's grant, and the member-route
//! `federation.secret_grant_states` request and reply. Readers (the Desktop and phone
//! Secrets pages) pin `cases.json` before any vault emits the fleet members.

use std::path::Path;
use std::sync::Arc;

use credentials_core::admin_auth::AdminMacKey;
use credentials_core::agent_secret::{FlowIdentity, SecretScope};
use credentials_core::engine::RefreshEngine;
use credentials_core::key::MasterKey;
use credentials_core::store::fleet_records::{
    CopyKey, GrantStateReport, RecordKey, ReportedGrantState,
};
use credentials_core::store::{EncryptedStore, PhoneOperation};
use credentials_core::test_support::{secret_page as seed, TestTempDir};
use serde_json::{json, Map, Value};

use crate::admin_surface::AdminSurface;
use crate::federation::{ingress::OP_SECRET_GRANT_STATES, HomeAnswer, HomeVault};
use crate::secret_phone::{self, PhoneAnswer, BROKER_ACTION_TEST_CLOCK_MS};

const NOW: i64 = 1_766_000_000_000;
const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// This computer.
const MACHINE: &str = "1111aaaa1111aaaa1111aaaa1111aaaa";
/// Two other computers in the same fleet.
const LAPTOP: &str = "2222bbbb2222bbbb2222bbbb2222bbbb";
const STUDIO: &str = "3333cccc3333cccc3333cccc3333cccc";
const PHONE: &str = "44444444444444444444444444444444";
const INCARNATION: &str = "0123456789abcdef0123456789abcdef";
const SECRET: &str = "deploy-key";

fn scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "api.example.test".into(),
        path_prefix: Some("/v1".into()),
        location: "authorization_bearer".into(),
    }
}

fn record_id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

fn flow() -> FlowIdentity {
    FlowIdentity {
        flow_id: "nightly-deploy".into(),
        install_id: "install-1".into(),
        version: 3,
        code_hash: "0123456789abcdef".repeat(4),
    }
}

struct Vault {
    _root: TestTempDir,
    store: Arc<EncryptedStore>,
    admin: AdminSurface,
}

fn vault(tag: &str) -> Vault {
    let root = TestTempDir::new(format!("secrets-page-fleet-{tag}-{}", std::process::id()));
    let descriptor = cortexkit_store::StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: cortexkit_store::StorageBackend::Sqlite {
            path: root.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = cortexkit_store::open_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate(&sqlite).unwrap();
    let key = MasterKey::from_bytes([47; 32]);
    let mac = AdminMacKey::derive(&key);
    let key_id = key.key_id();
    let store = Arc::new(EncryptedStore::open(sqlite, key).unwrap());
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&store),
        Vec::new(),
        Arc::new(crate::test_support::NoHttp),
    ));
    let vault_id = credentials_core::vault_id_for(&root).unwrap();
    let admin = AdminSurface::new(engine, mac, vault_id, key_id)
        .with_fleet_revokes(Some(MACHINE), &Arc::new(tokio::sync::Notify::new()));
    // Register the phone so its `secret.list` is served.
    let (deposit_pub, _) =
        credentials_core::kem::public_half(&credentials_core::kem::pem_from_scalar(&[9; 32]))
            .unwrap();
    let approval = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    let registered = store
        .secret_phone_operation(
            PHONE,
            Some("pair-A"),
            NOW,
            &PhoneOperation::Register {
                deposit_pub,
                approval_pub: approval
                    .verifying_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec(),
            },
            || true,
            || NOW,
        )
        .unwrap();
    assert_eq!(registered["status"], "stored", "{registered}");
    seed::agent_secret(&store, SECRET, INCARNATION, &scope());
    Vault {
        _root: root,
        store,
        admin,
    }
}

fn fleet_vault(tag: &str, caught_up: bool) -> Vault {
    let vault = vault(tag);
    seed::switched(&vault.store, FLEET, caught_up);
    vault
}

fn reply(answer: PhoneAnswer) -> Value {
    match answer {
        PhoneAnswer::Reply(body) => crate::wrap_result(body),
        _ => panic!("a Secrets page op answers with a reply body"),
    }
}

async fn phone(vault: &Vault, method: &str, params: Value) -> Value {
    let page: secret_phone::SecretPageSource<'_> = Box::new(|| Box::pin(vault.admin.secret_page()));
    reply(
        secret_phone::serve_with_lookup_and_page(
            Arc::clone(&vault.store),
            PHONE,
            Some("production"),
            method,
            &params,
            tokio::time::Instant::now() + std::time::Duration::from_secs(60),
            async { Some(json!({"devices":[{"class":"phone","fingerprint":PHONE,"pairing_id":"pair-A"}]})) },
            Some(page),
        )
        .await,
    )
}

async fn desktop(vault: &Vault, method: &str) -> Value {
    reply(
        vault
            .admin
            .serve_trusted_desktop_secrets(method, &json!({}))
            .await,
    )
}

/// Record `secret.list` on both routes. Both list the same grants; the Desktop reply also
/// carries each secret's `sync` member when the name is synced.
async fn record_list(cases: &mut Map<String, Value>, name: &str, vault: &Vault) -> Value {
    let request = json!({"method": "secret.list", "params": {}});
    let phone_reply = phone(vault, "secret.list", json!({})).await;
    let desktop_reply = desktop(vault, "secret.list").await;
    cases.insert(
        name.into(),
        json!({
            "phone": {"request": request, "reply": phone_reply},
            "desktop": {"request": request, "reply": desktop_reply},
        }),
    );
    phone_reply
}

fn report(
    vault: &Vault,
    computer: &str,
    key: &RecordKey,
    state: ReportedGrantState,
    sync: Option<Value>,
    local: bool,
) {
    vault.admin.grant_states().insert_for_test(
        CopyKey {
            computer: computer.into(),
            key: key.clone(),
        },
        GrantStateReport {
            state,
            sync,
            local,
            received_at_ms: NOW - 60_000,
        },
    );
}

fn copy(vault: &Vault, n: u8, computer: &str, name: &str, issued: u64) -> RecordKey {
    let input = seed::agent_grant_input(
        &record_id(n),
        computer,
        name,
        &scope(),
        "agent_build",
        false,
        None,
    );
    seed::keep_inert_copy(&vault.store, FLEET, input, issued)
}

async fn record(cases: &mut Map<String, Value>) {
    // Forwarded mode: the reply equals the store's plain listing, even though the daemon
    // passes in fleet-page inputs.
    let forwarded = vault("forwarded");
    seed::local_secret_grant(
        &forwarded.store,
        "01JFWD0000000000000000GRNT",
        SECRET,
        INCARNATION,
        "permanent",
        Some("agent_build"),
        None,
        0,
        None,
    );
    let listed = record_list(cases, "forwarded", &forwarded).await;
    let plain = forwarded
        .store
        .secret_phone_operation(
            PHONE,
            Some("pair-A"),
            NOW,
            &PhoneOperation::List,
            || true,
            || NOW,
        )
        .unwrap();
    assert_eq!(listed, crate::wrap_result(plain));
    assert!(listed["result"].get("mode").is_none(), "{listed}");

    // This computer's own grants of every kind.
    let own = fleet_vault("own", true);
    let store = &own.store;
    let accept =
        |input| seed::accept_secret_grant(store, FLEET, input, 1_765_000_000_000, INCARNATION);
    let head = accept(seed::agent_grant_input(
        &record_id(1),
        MACHINE,
        SECRET,
        &scope(),
        "agent_head",
        false,
        None,
    ));
    accept(seed::agent_grant_input(
        &record_id(2),
        MACHINE,
        SECRET,
        &scope(),
        "agent_lead",
        true,
        None,
    ));
    accept(seed::agent_grant_input(
        &record_id(3),
        MACHINE,
        SECRET,
        &scope(),
        "agent_quick",
        false,
        Some(NOW + 1_800_000),
    ));
    let flow_grant = accept(seed::flow_grant_input(
        &record_id(4),
        MACHINE,
        SECRET,
        &scope(),
        &flow(),
        Some(vec!["GET".into(), "POST".into()]),
    ));
    seed::mark_used(store, &flow_grant.id, NOW - 120_000);
    seed::local_secret_grant(
        store,
        "01JFWD0000000000000000ONCE",
        SECRET,
        INCARNATION,
        "once",
        Some("agent_head"),
        Some(r#"{"program":"curl","use":"header","target":"https://api.example.test"}"#),
        NOW + 300_000,
        None,
    );
    seed::local_secret_grant(
        store,
        "01JFWD0000000000000000SESS",
        SECRET,
        INCARNATION,
        "session",
        Some("agent_head"),
        None,
        NOW + 3_600_000,
        Some(NOW - 30_000),
    );
    seed::local_secret_grant(
        store,
        "01JFWD00000000000000000SSH",
        "signing:deploy-ssh",
        "fedcba9876543210fedcba9876543210",
        "once",
        Some("agent_head"),
        Some(
            r#"{"program":"ssh","use":"sign","target":"git@git.example.test","key":{"credential_id":"signing:deploy-ssh","fingerprint":"SHA256:sample-fingerprint"}}"#,
        ),
        NOW + 300_000,
        None,
    );
    let listed = record_list(cases, "fleet_own_grants", &own).await;
    assert_eq!(
        listed["result"]["secrets"][0]["fleet_grants"]
            .as_array()
            .unwrap()
            .len(),
        6,
        "{listed}"
    );
    assert!(listed["result"]["ssh_keys"][0]["fleet_grants"][0]["local_use"].is_object());

    // The other computer reported within five minutes that it serves the copy.
    let live = fleet_vault("copy-live", true);
    let key = copy(&live, 10, LAPTOP, SECRET, 1_765_000_000_000);
    report(
        &live,
        LAPTOP,
        &key,
        ReportedGrantState::Live,
        Some(json!({"items": []})),
        false,
    );
    let listed = record_list(cases, "copy_live", &live).await;
    assert_eq!(
        listed["result"]["other_computers"][0]["secrets"][0]["fleet_grants"][0]["state"],
        "live"
    );

    // No report: never `live`. No outbound client is attached, so nothing can be asked.
    let unconfirmed = fleet_vault("copy-unconfirmed", true);
    copy(&unconfirmed, 11, LAPTOP, SECRET, 1_765_000_000_000);
    let listed = record_list(cases, "copy_unconfirmed", &unconfirmed).await;
    assert_eq!(
        listed["result"]["other_computers"][0]["secrets"][0]["fleet_grants"][0]["state"],
        "unconfirmed"
    );

    // Removed from this computer: `removed` as soon as `secret.revoke_grant` returns, before
    // the signed revoke reaches the laptop.
    let removed = fleet_vault("copy-removed", true);
    let key = copy(&removed, 12, LAPTOP, SECRET, 1_765_000_000_000);
    report(
        &removed,
        LAPTOP,
        &key,
        ReportedGrantState::Live,
        None,
        false,
    );
    let params = json!({"grant_id": key.id});
    let revoked = phone(&removed, "secret.revoke_grant", params.clone()).await;
    cases.insert(
        "copy_removed_revoke".into(),
        json!({"phone": {"request": {"method": "secret.revoke_grant", "params": params}, "reply": revoked}}),
    );
    let listed = record_list(cases, "copy_removed", &removed).await;
    assert_eq!(
        listed["result"]["other_computers"][0]["secrets"][0]["fleet_grants"][0]["state"],
        "removed"
    );

    // One grant id in two signed versions: two entries, told apart by `record_digest`.
    let digests = fleet_vault("two-digests", true);
    let first = copy(&digests, 13, LAPTOP, SECRET, 1_765_000_000_000);
    copy(&digests, 13, LAPTOP, SECRET, 1_765_000_000_001);
    report(
        &digests,
        LAPTOP,
        &first,
        ReportedGrantState::Held,
        None,
        true,
    );
    let listed = record_list(cases, "two_digests", &digests).await;
    assert_eq!(
        listed["result"]["other_computers"][0]["secrets"][0]["fleet_grants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // A grant on the studio computer for a secret this computer doesn't have.
    let missing = fleet_vault("copy-missing-here", true);
    copy(&missing, 14, STUDIO, "studio-only-key", 1_765_000_000_000);
    copy(&missing, 15, LAPTOP, SECRET, 1_765_000_000_000);
    let listed = record_list(cases, "copy_secret_missing_here", &missing).await;
    assert_eq!(
        listed["result"]["other_computers"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Before the catch-up completes, nothing is listed as a fleet grant or a copy.
    let pending = fleet_vault("catch-up-incomplete", false);
    copy(&pending, 16, LAPTOP, SECRET, 1_765_000_000_000);
    seed::local_secret_grant(
        &pending.store,
        "01JFWD0000000000000000PEND",
        SECRET,
        INCARNATION,
        "session",
        Some("agent_head"),
        None,
        NOW + 3_600_000,
        None,
    );
    let listed = record_list(cases, "catch_up_incomplete", &pending).await;
    assert_eq!(listed["result"]["catch_up"], json!({"complete": false}));
    assert!(listed["result"].get("other_computers").is_none());

    // The laptop asks this computer about its records through the member route.
    let home = HomeVault::new(Arc::new(RefreshEngine::new(
        Arc::clone(&own.store),
        Vec::new(),
        Arc::new(crate::test_support::NoHttp),
    )))
    .with_secret_clock(Arc::new(|| NOW))
    .with_callosum_stub(Arc::new(|method: &str| {
        (method == "callosum.paired_devices_read").then(
            || json!({"devices":[{"class":"computer","fingerprint":LAPTOP,"pairing_id":"pair-L"}]}),
        )
    }));
    home.set_fleet_machine(MACHINE);
    let params = json!({"records": [
        {"grant_id": head.id, "record_digest": head.digest},
        {"grant_id": record_id(4), "record_digest": flow_grant.digest},
        {"grant_id": record_id(99), "record_digest": "ab".repeat(32)},
    ]});
    let HomeAnswer::Reply(answer) = home
        .serve(
            &format!("fed-computer:{LAPTOP}"),
            OP_SECRET_GRANT_STATES,
            &params,
        )
        .await
    else {
        panic!("the grant-state request is well formed");
    };
    assert_eq!(answer["states"][0]["state"], "live", "{answer}");
    cases.insert(
        "grant_states".into(),
        json!({"member": {
            "caller": format!("fed-computer:{LAPTOP}"),
            "request": {"method": OP_SECRET_GRANT_STATES, "params": params},
            "reply": crate::wrap_result(answer),
        }}),
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn pin(cases: &Map<String, Value>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/secrets-page-fleet-v1");
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    let sums = format!("{}  cases.json\n", sha256_hex(bytes.as_bytes()));
    for (name, expected) in [("cases.json", bytes), ("SHA256SUMS", sums)] {
        let path = dir.join(name);
        if std::env::var("CK_EMIT_SECRETS_PAGE_FLEET_VECTORS").as_deref() == Ok("1") {
            std::fs::write(path, expected).unwrap();
        } else {
            let actual = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            assert!(
                actual == expected.as_bytes(),
                "{} differs from the Secrets page fleet sample producer output",
                path.display()
            );
        }
    }
}

#[test]
fn secrets_page_fleet_samples_are_pinned() {
    crate::test_support::run_recording(|| async {
        BROKER_ACTION_TEST_CLOCK_MS.set(Some(NOW));
        let mut cases = Map::new();
        record(&mut cases).await;
        // No secret value, key payload or digest of either appears in any sample.
        let text = serde_json::to_string(&cases).unwrap();
        for forbidden in ["payload", "\"material", "\"envelope"] {
            assert!(!text.contains(forbidden), "samples carry {forbidden}");
        }
        pin(&cases);
    });
}
