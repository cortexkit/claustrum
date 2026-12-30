//! Recorded samples of the Secrets page after the switch to fleet permissions, from the
//! daemon's real handlers: `secret.list` on the phone route and on the trusted Desktop
//! route, `secret.revoke_grant` removing another computer's grant, and the member-route
//! `federation.secret_grant_states` request and reply. Readers (the Desktop and phone
//! Secrets pages) pin `cases.json` before any vault emits the fleet members.

use std::path::Path;
use std::sync::Arc;

use credentials_core::admin_auth::{AdminMacKey, TranscriptParts, ADMIN_NONCE_LEN};
use credentials_core::agent_secret::{
    FlowIdentity, LocalProgram, LocalProgramTarget, LocalProgramUse, LocalUse, SecretScope,
};
use credentials_core::engine::RefreshEngine;
use credentials_core::key::MasterKey;
use credentials_core::record::AgentSshTarget;
use credentials_core::store::fleet_records::{
    CopyKey, GrantStateReport, RecordKey, ReportedGrantState,
};
use credentials_core::store::{EncryptedStore, PhoneOperation};
use credentials_core::test_support::secret_page::{self as seed, LocalUseRequest};
use credentials_core::test_support::TestTempDir;
use serde_json::{json, Map, Value};

use crate::admin_surface::{AdminOutcome, AdminSurface};
use crate::federation::{ingress::OP_SECRET_GRANT_STATES, HomeAnswer, HomeVault};
use crate::secret_phone::{self, PhoneAnswer, APPROVAL_TEST_CLOCK_MS};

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
/// A `sudo` password, the local program secret.
const SUDO_SECRET: &str = "root-sudo";
const SUDO_INCARNATION: &str = "00112233445566778899aabbccddeeff";
/// An enrolled SSH signing key.
const SSH_KEY: &str = "signing:deploy-ssh";
const SSH_INCARNATION: &str = "fedcba9876543210fedcba9876543210";

fn scope() -> SecretScope {
    SecretScope::ApiKey {
        host: "api.example.test".into(),
        path_prefix: Some("/v1".into()),
        location: "authorization_bearer".into(),
    }
}

fn sudo_scope() -> SecretScope {
    SecretScope::LocalProgram {
        program: LocalProgram::Sudo,
        r#use: LocalProgramUse::SudoPassword,
        targets: vec![LocalProgramTarget::Sudo {
            user: "root".into(),
        }],
    }
}

/// The members of a `sudo` request, as the local-use sample pack
/// (`credentials-core/tests/vectors/secret-local-use-vectors-v1.2`) records them.
fn sudo_request() -> Value {
    json!({"program": "sudo", "use": "sudo_password", "target": {"user": "root"},
        "command": "apt upgrade", "workdir": "/home/alice", "purpose": "update packages",
        "expects": "password prompt", "undoable": "no"})
}

/// The members of an SSH signing request, as the local-use sample pack records them.
fn ssh_request() -> Value {
    json!({"program": "ssh", "use": "ssh_sign",
        "target": {"user": "alice", "host": "127.0.0.1", "port": 22},
        "command": "ssh alice@127.0.0.1", "workdir": "/home/alice"})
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
    let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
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
    let admin = AdminSurface::new(engine, mac, vault_id, key_id).with_fleet_machine(Some(MACHINE));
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

async fn operator(vault: &Vault) -> Value {
    let admin = &vault.admin;
    admin.record_bind(77, subc_protocol::Principal::Direct);
    let AdminOutcome::Challenge { nonce_hex, .. } = admin.challenge(77) else {
        panic!("the operator challenge failed");
    };
    let nonce: [u8; ADMIN_NONCE_LEN] =
        std::array::from_fn(|i| u8::from_str_radix(&nonce_hex[2 * i..2 * i + 2], 16).unwrap());
    let key = MasterKey::from_bytes([47; 32]);
    let op_body = br#"{"op":"secret.list","v":1}"#;
    let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
        vault_id: &credentials_core::vault_id_for(&vault._root).unwrap(),
        key_id: key.key_id(),
        nonce: &nonce,
        op_body,
    });
    let tag: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    let AdminOutcome::Ok(body) = admin.execute(77, op_body, &tag).await else {
        panic!("the authenticated Secrets page was refused");
    };
    crate::wrap_result(body)
}

/// Record `secret.list` on both routes. Both list the same grants; the Desktop reply also
/// carries each secret's `sync` member when the name is synced.
async fn record_list(cases: &mut Map<String, Value>, name: &str, vault: &Vault) -> Value {
    let request = json!({"method": "secret.list", "params": {}});
    let phone_reply = phone(vault, "secret.list", json!({})).await;
    let mut desktop_reply = desktop(vault, "secret.list").await;
    assert_eq!(
        operator(vault).await,
        desktop_reply,
        "operator page: {name}"
    );
    let mut recorded_phone_reply = phone_reply.clone();
    for reply in [&mut recorded_phone_reply, &mut desktop_reply] {
        crate::test_support::project_legacy_secret_list(&mut reply["result"]);
    }
    cases.insert(
        name.into(),
        json!({
            "phone": {"request": request, "reply": recorded_phone_reply},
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
    // An API key's local grant records no local use.
    seed::local_secret_grant(
        store,
        "01JFWD00000000000000001NCE",
        SECRET,
        INCARNATION,
        "once",
        Some("agent_head"),
        None,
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
    // A `sudo` once grant on the local program secret.
    seed::agent_secret(store, SUDO_SECRET, SUDO_INCARNATION, &sudo_scope());
    let sudo = sudo_request();
    seed::local_secret_grant(
        store,
        "01JFWD0000000000000000R00T",
        SUDO_SECRET,
        SUDO_INCARNATION,
        "once",
        Some("agent_head"),
        Some(LocalUseRequest::Program(&sudo)),
        NOW + 300_000,
        None,
    );
    // An SSH session grant on an enrolled key. The key is the local-use sample pack's
    // (seed 11), so its fingerprint is the one that pack records.
    let ssh = ssh_request();
    let fingerprint = seed::enrolled_ssh_key(
        store,
        SSH_KEY,
        SSH_INCARNATION,
        &seed::ed25519_pem([11; 32]),
        vec![AgentSshTarget {
            user: Some("alice".into()),
            host: "127.0.0.1".into(),
            port: Some(22),
        }],
    );
    seed::local_secret_grant(
        store,
        "01JFWD00000000000000000SSH",
        SSH_KEY,
        SSH_INCARNATION,
        "session",
        Some("agent_head"),
        Some(LocalUseRequest::Ssh {
            request: &ssh,
            fingerprint: &fingerprint,
        }),
        NOW + 86_400_000,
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
    assert_eq!(
        listed["result"]["secrets"][1]["fleet_grants"][0]["local_use"],
        json!({"program": "sudo", "use": "sudo_password", "target": {"user": "root"}}),
        "{listed}"
    );
    assert_eq!(
        listed["result"]["ssh_keys"][0]["fleet_grants"][0]["local_use"],
        json!({"program": "ssh", "use": "ssh_sign",
            "target": {"user": "alice", "host": "127.0.0.1", "port": 22}}),
        "{listed}"
    );
    assert_eq!(listed["result"]["ssh_keys"][0]["fingerprint"], fingerprint);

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

    // Removed from this computer: still `live` while the laptop reports that it serves the
    // grant, and `removed` once the laptop reports the grant gone.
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
    let listed = record_list(cases, "copy_removal_pending", &removed).await;
    assert_eq!(
        listed["result"]["other_computers"][0]["secrets"][0]["fleet_grants"][0]["state"],
        "live"
    );
    report(
        &removed,
        LAPTOP,
        &key,
        ReportedGrantState::Absent,
        None,
        false,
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
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/secrets-page-fleet-v1");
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
        APPROVAL_TEST_CLOCK_MS.set(Some(NOW));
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

/// Every `local_use` in the recorded samples is one today's vault writes: the
/// `{program, use, target}` listing of a request the vault's own `LocalUse` parser
/// accepts. A listing leaves out the request's other members (command, working directory
/// and, for `sudo`, purpose, expectation and undoability), so the check adds placeholders
/// for those, parses, and requires the parsed use to list back exactly as recorded.
#[test]
fn secrets_page_fleet_samples_list_only_local_uses_the_vault_parses() {
    fn walk(value: &Value, found: &mut Vec<Value>) {
        match value {
            Value::Object(members) => {
                for (name, member) in members {
                    if name == "local_use" {
                        found.push(member.clone());
                    } else {
                        walk(member, found);
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| walk(item, found)),
            _ => {}
        }
    }
    let path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/secrets-page-fleet-v1/cases.json");
    let cases: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut found = Vec::new();
    walk(&cases, &mut found);
    let mut programs = std::collections::BTreeSet::new();
    for listed in &found {
        let members = listed.as_object().unwrap_or_else(|| panic!("{listed}"));
        assert_eq!(
            members.len(),
            3,
            "a listed local use is exactly program, use and target: {listed}"
        );
        let mut request = listed.clone();
        request["command"] = json!("placeholder");
        request["workdir"] = json!("/");
        if listed["program"] == "sudo" {
            request["purpose"] = json!("placeholder");
            request["expects"] = json!("placeholder");
            request["undoable"] = json!("no");
        }
        let local = LocalUse::from_value(&request)
            .unwrap_or_else(|error| panic!("{listed} does not parse: {error:?}"));
        assert_eq!(local.triple(), *listed);
        programs.insert(listed["program"].as_str().unwrap().to_owned());
    }
    // Both local programs appear, in both the phone and the Desktop reply.
    assert_eq!(
        programs.into_iter().collect::<Vec<_>>(),
        ["ssh", "sudo"],
        "{found:?}"
    );
    assert_eq!(found.len(), 4, "{found:?}");
    // Each listed SSH key carries a fingerprint in the vault's format: `SHA256:` and the
    // unpadded standard base64 of a 32-byte digest.
    let own = &cases["fleet_own_grants"];
    for route in ["phone", "desktop"] {
        let keys = own[route]["reply"]["result"]["ssh_keys"]
            .as_array()
            .unwrap();
        assert!(!keys.is_empty());
        for key in keys {
            use base64::Engine;
            let digest = key["fingerprint"]
                .as_str()
                .and_then(|fingerprint| fingerprint.strip_prefix("SHA256:"))
                .and_then(|digest| {
                    base64::engine::general_purpose::STANDARD_NO_PAD
                        .decode(digest)
                        .ok()
                });
            assert_eq!(digest.map(|digest| digest.len()), Some(32), "{key}");
        }
    }
}
