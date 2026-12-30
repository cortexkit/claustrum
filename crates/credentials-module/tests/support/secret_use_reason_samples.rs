// Replies of the real route dispatcher to refused `secret.use` calls, recorded for the
// modules that read `reason`.

use super::*;
use credentials_core::{
    agent_secret::{deposit_plaintext, SecretMaterial, SecretPut},
    secret::Secret,
};
use serde_json::Value;
use subc_protocol::Principal;

const SAMPLES: &str = "tests/fixtures/secret-use-reason-v1";
const OPERATION: &str = "secret.use";

struct SenderRoute {
    channel: u16,
    caller: &'static str,
    saved: &'static str,
    covered: Value,
    elsewhere: Value,
}

fn sender_routes() -> [SenderRoute; 2] {
    let api = |path: &str| json!({"scheme":"https","host":"x.test","port":443,"path":path});
    [
        SenderRoute {
            channel: 92,
            caller: "aft",
            saved: "key",
            covered: api("/repos/a/issues/1"),
            elsewhere: api("/repos/b/issues/1"),
        },
        SenderRoute {
            channel: 93,
            caller: "cerebellum",
            saved: "login",
            covered: json!({"origin":"https://x.test"}),
            elsewhere: json!({"origin":"https://elsewhere.test"}),
        },
    ]
}

fn agent_stamp() -> Value {
    json!({
        "owner":{"kind":"reserved","module_id":"prefrontal"}, "ref":"H", "scope_epoch":7,
        "kind":"head", "attributes":{"agent_id":"agent-A"}, "owner_authorized":true
    })
}

fn use_params(name: &str, stamp: &Value, target: &Value) -> Value {
    json!({"name":name,"stamp":stamp,"target":target})
}

fn save_both_secrets(store: &EncryptedStore) {
    store
        .set_federation_self_member_audited(
            "fed-computer:22222222222222222222222222222222",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let put = |name: &str, kind: &str, material: SecretMaterial| SecretPut { port: None,
        name: name.into(),
        kind: kind.into(),
        host: None,
        path_prefix: None,
        location: None,
        origin: None,
        rules: None,
        origins: None,
        program: None,
        r#use: None,
        targets: None,
        material_b64url: sc_b64(deposit_plaintext(&material).expose()),
    };
    let key = SecretPut { port: None,
        host: Some("x.test".into()),
        path_prefix: Some("/repos/a".into()),
        location: Some("header:X-Api-Key".into()),
        ..put(
            "key",
            "agent_api_key",
            SecretMaterial::ApiKey(Secret::new(b"sample-service-key".to_vec())),
        )
    };
    let login = SecretPut {
        origin: Some("https://x.test".into()),
        ..put(
            "login",
            "site_login",
            SecretMaterial::SiteLogin {
                username: Secret::new("alice".into()),
                password: Secret::new("sample-password".into()),
                otpauth: None,
            },
        )
    };
    for secret in [key, login] {
        store.secret_put_audited(&secret, "operator").unwrap();
    }
}

type Surfaces = (
    Arc<ReadSurface>,
    Arc<admin_surface::AdminSurface>,
    Arc<EncryptedStore>,
);

fn rig(seed: u8) -> Surfaces {
    let rig = scoped_rig(seed);
    save_both_secrets(&rig.2);
    rig
}

fn bind(admin: &admin_surface::AdminSurface, channel: u16, caller: &str) {
    let principal = Principal::Reserved {
        module_id: caller.into(),
    };
    admin.record_bind_at(channel, 1, principal, "harness:sample");
}

async fn ask(rig: &Surfaces, channel: u16, params: &Value) -> Value {
    let (frame, body) = routed_reply(&rig.0, &rig.1, channel, OPERATION, params.clone()).await;
    assert_eq!(frame, FrameType::Response);
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn secret_use_reason_samples_name_each_reason_for_both_agent_senders() {
    let rig = rig(171);
    let stamp = agent_stamp();
    let mut flow_read = stamp.clone();
    flow_read["attributes"]["flow_id"] = json!("daily-fetch");
    let mut samples = Vec::new();
    let mut record = |caller: &str, case: &str, params: &Value, reply: &Value| {
        samples.push(json!({
            "case": case, "caller": format!("reserved:{caller}"),
            "request": {"method":OPERATION,"params":params}, "response": reply,
        }));
    };
    for route in sender_routes() {
        bind(&rig.1, route.channel, route.caller);
        // Without this, a rig that refuses everything would record the same samples.
        let usable = use_params(route.saved, &stamp, &route.covered);
        assert_eq!(
            ask(&rig, route.channel, &usable).await["result"]["status"],
            "approval_required"
        );
        for (case, params) in [
            (
                "unknown_name",
                use_params("absent", &stamp, &route.covered),
            ),
            (
                "other_destination",
                use_params(route.saved, &stamp, &route.elsewhere),
            ),
            (
                "no_fonso",
                use_params(route.saved, &flow_read, &route.covered),
            ),
        ] {
            let reply = ask(&rig, route.channel, &params).await;
            assert_eq!(
                reply,
                json!({"result":{"error":{
                    "code":"not_found","class":"permanent","reason":case
                }}}),
                "{} {case}",
                route.caller
            );
            record(route.caller, case, &params, &reply);
        }
    }
    let [aft, _] = sender_routes();
    bind(&rig.1, 94, "cingulate");
    let params = use_params(aft.saved, &stamp, &aft.elsewhere);
    let reply = ask(&rig, 94, &params).await;
    assert_eq!(reply, json!({"result":uniform()}));
    record("cingulate", "another_caller", &params, &reply);

    let removed = shared_permission_rig(173);
    for route in sender_routes() {
        bind(&removed.1, route.channel, route.caller);
        let params = use_params(route.saved, &stamp, &route.covered);
        // With a permission the same call is served, so only the removal refuses it.
        assert_eq!(
            ask(&removed, route.channel, &params).await["result"]["status"],
            "released",
            "{}",
            route.caller
        );
    }
    removed.2.record_removal_from_account(true).unwrap();
    for route in sender_routes() {
        let params = use_params(route.saved, &stamp, &route.covered);
        let reply = ask(&removed, route.channel, &params).await;
        assert_eq!(
            reply,
            json!({"result":{"error":{
                "code":"not_found","class":"permanent","reason":"computer_removed"
            }}}),
            "{}",
            route.caller
        );
        record(route.caller, "computer_removed", &params, &reply);
    }
    removed.2.record_removal_from_account(false).unwrap();
    for route in sender_routes() {
        let params = use_params(route.saved, &stamp, &route.covered);
        assert_ne!(
            ask(&removed, route.channel, &params).await["result"]["status"],
            "released",
            "removals from the time away may still be on their way",
        );
    }
    assert!(removed.2.test_answer_fleet_catch_up(FLEET, 22).unwrap());
    for route in sender_routes() {
        let params = use_params(route.saved, &stamp, &route.covered);
        assert_eq!(
            ask(&removed, route.channel, &params).await["result"]["status"],
            "released"
        );
    }
    pin(&samples);
}

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A vault on fleet permissions, where `agent-A` may use both secrets by signed records.
fn shared_permission_rig(seed: u8) -> Surfaces {
    use credentials_core::{agent_secret::SecretScope, test_support::secret_page};

    const MACHINE: &str = "22222222222222222222222222222222";
    let (surface, admin, store, db, root) = scoped_rig_with_db(seed);
    store.retain_fixture_root(root);
    let surface = Arc::new(
        Arc::try_unwrap(surface)
            .ok()
            .unwrap()
            .with_fleet_record_machine(Some(MACHINE)),
    );
    let admin = Arc::new(
        Arc::try_unwrap(admin)
            .ok()
            .unwrap()
            .with_fleet_machine(Some(MACHINE)),
    );
    save_both_secrets(&store);
    secret_page::switched(&store, FLEET, true);
    let scopes = [
        (
            "key",
            SecretScope::ApiKey {
                host: "x.test".into(),
                path_prefix: Some("/repos/a".into()),
                location: "header:X-Api-Key".into(),
            },
        ),
        (
            "login",
            SecretScope::SiteLogin {
                origin: "https://x.test".into(),
            },
        ),
    ];
    for (n, (name, scope)) in scopes.into_iter().enumerate() {
        let incarnation: String = rusqlite::Connection::open(&db)
            .unwrap()
            .query_row(
                "SELECT incarnation FROM agent_secrets WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        let input = secret_page::agent_grant_input(
            &format!("{:032x}", 0x100 + n),
            MACHINE,
            name,
            &scope,
            "agent-A",
            false,
            None,
        );
        secret_page::accept_secret_grant(&store, FLEET, input, 1, &incarnation);
    }
    (surface, admin, store)
}

fn uniform() -> Value {
    json!({"error":{"code":"not_found","class":"permanent"}})
}

#[tokio::test]
async fn secret_use_reason_is_never_sent_to_a_third_caller() {
    let rig = rig(172);
    let expected = serde_json::to_vec(&json!({"result":uniform()})).unwrap();
    let stamp = agent_stamp();
    let mut flow_run = stamp.clone();
    flow_run["attributes"] = json!({
        "agent_id":"agent-A","flow_id":"daily-fetch","flow_version":7,
        "flow_install_id":"install-A","flow_code_hash":"0".repeat(64)
    });
    let [aft, cerebellum] = sender_routes();
    let mut calls = vec![json!({})];
    for route in [&aft, &cerebellum] {
        calls.extend([
            use_params("absent", &stamp, &route.covered),
            use_params(route.saved, &stamp, &route.elsewhere),
            use_params(route.saved, &json!({}), &route.covered),
        ]);
    }
    for caller in ["cingulate", "prefrontal", "plexus", "callosum"] {
        bind(&rig.1, 94, caller);
        for params in &calls {
            let reply = routed_reply(&rig.0, &rig.1, 94, OPERATION, params.clone()).await;
            assert_eq!(
                reply,
                (FrameType::Response, expected.clone()),
                "{caller} {params}"
            );
        }
    }
    rig.1.record_bind_at(95, 1, Principal::Direct, "reserved:aft");
    for params in &calls {
        let reply = routed_reply(&rig.0, &rig.1, 95, OPERATION, params.clone()).await;
        assert_eq!(reply, (FrameType::Response, expected.clone()), "{params}");
    }

    // A flow run may use both kinds, so each refusal below passes Basal's admission.
    bind(&rig.1, 96, "basal");
    let mut runs = Vec::new();
    for (route, method) in [(&aft, Some("GET")), (&cerebellum, None)] {
        for (name, run_stamp, target) in [
            ("absent", &flow_run, &route.covered),
            (route.saved, &flow_run, &route.elsewhere),
            (route.saved, &stamp, &route.covered),
        ] {
            let mut params = use_params(name, run_stamp, target);
            if let Some(method) = method {
                params["method"] = json!(method);
            }
            runs.push(params);
        }
    }
    for params in &runs {
        let reply = routed_reply(&rig.0, &rig.1, 96, OPERATION, params.clone()).await;
        assert_eq!(reply, (FrameType::Response, expected.clone()), "{params}");
    }
}

fn pin(samples: &[Value]) {
    let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join(SAMPLES);
    let bytes = format!("{}\n", serde_json::to_string_pretty(samples).unwrap());
    let readme = std::fs::read(dir.join("README.md")).unwrap();
    let sums = format!(
        "{}  README.md\n{}  samples.json\n",
        sc_sha256_hex(&readme),
        sc_sha256_hex(bytes.as_bytes())
    );
    if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
        std::fs::write(dir.join("samples.json"), &bytes).unwrap();
        std::fs::write(dir.join("SHA256SUMS"), &sums).unwrap();
    }
    for (file, expected) in [("samples.json", bytes), ("SHA256SUMS", sums)] {
        assert_eq!(std::fs::read_to_string(dir.join(file)).unwrap(), expected);
    }
}
