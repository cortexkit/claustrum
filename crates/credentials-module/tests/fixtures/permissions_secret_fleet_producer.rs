//! Producer samples for fleet secret rows in `permissions.list` and `permissions.revoke`,
//! recorded through the vault's real route dispatcher on a vault that has switched to fleet
//! permissions, next to this computer's local-program permissions for `sudo` and SSH
//! signing. A second test pins that a vault still forwarding secret requests replies
//! exactly as before, including byte for byte the replies the vendored `permissions-v1`
//! vectors fix. `tests/fixtures/permissions-secret-fleet-v1/README.md` describes the cases.

use std::{collections::BTreeMap, sync::atomic::AtomicU64};

use super::*;
use credentials_core::{
    agent_secret::{
        deposit_plaintext, ApprovalEnvelope, ApprovalItem, AskingScope, FlowIdentity,
        SecretFlowApproval, SecretMaterial, SecretPut, UseTarget,
    },
    fleet_record_guard::{
        with_fixed_ids, AgentPermissionDuration, FleetRecordGuard, SecretPreparation,
        VerifiedAgentStamp,
    },
    record::AgentSshTarget,
    test_support::secret_page::{ed25519_pem, enrolled_ssh_key},
};

const CINGULATE: u16 = 84;
const CALLOSUM: u16 = 85;
const PREPARED_AT: i64 = 1_700_000_000_000;
const DELIVERED_AT: u64 = 1_700_000_001_000;
const AGENT: &str = "agent_example_a";
const SECRET: &str = "search-key";
/// The test-only API key stored under `SECRET`. No sample may carry it.
const MATERIAL: &[u8] = b"fixture-search-key";
/// The local program secret holding a test-only sudo password. No sample may carry it.
const SUDO: &str = "sudo";
const SUDO_PASSWORD: &str = "fixture-sudo-password";
/// The enrolled SSH key, made from the test-only Ed25519 seed 11 the local-use samples use,
/// and its fingerprint as the vault computes it.
const SSH_KEY: &str = "signing:local-use-vector";
const SSH_FINGERPRINT: &str = "SHA256:ACp7het+5at0PuMIyNhhqe8OXAJ9oehORSHEyzwQYcg";
/// When the local uses ask and the phone answers. `permissions.list` reads the wall clock
/// and lists a `once` permission only until it expires ten minutes after the answer, so
/// the samples' local permissions live at a fixed time far in the future (2100-01-01).
const LOCAL_AT: i64 = 4_102_444_800_000;
/// When the carrier's settle pass verifies the answers and the grants begin.
const LOCAL_GRANTED_AT: i64 = LOCAL_AT + 1_000;
/// A phone `once` answer allows one use within ten minutes of its issue time.
const ONCE_MS: i64 = 600_000;

type Cases = BTreeMap<&'static str, Value>;

struct Vault {
    surface: Arc<ReadSurface>,
    admin: Arc<crate::admin_surface::AdminSurface>,
    store: Arc<EncryptedStore>,
    db: std::path::PathBuf,
    _root: credentials_core::test_support::TestTempDir,
}

impl Vault {
    /// A vault in the current fleet holding `SECRET`, with Approvals and Connected Devices
    /// bound to their channels and Connected Devices answering with one paired phone.
    fn new(seed: u8, phone: &SigningKey) -> Self {
        let (surface, admin, store, db, root) = scoped_rig_with_db(seed);
        for (channel, module) in [(CINGULATE, "cingulate"), (CALLOSUM, "callosum")] {
            admin.record_bind_at(
                channel,
                1,
                Principal::Reserved {
                    module_id: module.into(),
                },
                "",
            );
        }
        let surface = ready_surface(surface);
        store.fleet_name_current(FLEET).unwrap();
        store
            .set_federation_self_member_audited(
                "fed-computer:0000000000000000000000000000000a",
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .secret_put_audited(
                &SecretPut {
                    port: None,
                    name: SECRET.into(),
                    kind: "agent_api_key".into(),
                    host: Some("api.search.test".into()),
                    path_prefix: Some("/v1".into()),
                    location: Some("header:X-Api-Key".into()),
                    origin: None,
                    rules: None,
                    origins: None,
                    program: None,
                    r#use: None,
                    targets: None,
                    material_b64url: URL_SAFE_NO_PAD.encode(
                        deposit_plaintext(&SecretMaterial::ApiKey(
                            credentials_core::secret::Secret::new(MATERIAL.to_vec()),
                        ))
                        .expose(),
                    ),
                },
                "fixture",
            )
            .unwrap();
        let devices = json!({"devices":[phone_row(&db, 1, phone)]});
        let snapshot = keybook::decode_devices(&devices).unwrap();
        store.reconcile_fleet_devices(Some(&snapshot), 1).unwrap();
        surface.fleet_carrier.set_test_book(
            &surface,
            &fixture_watch_book(&surface, &devices, &json!({"peers":[]})),
        );
        assert!(surface
            .fleet_carrier
            .stub
            .set(Arc::new(move |call| {
                let reply = match call.request["method"].as_str().unwrap() {
                    keybook::DEVICES => devices.clone(),
                    keybook::PEERS => json!({"peers":[]}),
                    REPORT => json!({"queued":true}),
                    _ => panic!("unexpected Callosum request"),
                };
                Box::pin(std::future::ready(Ok(reply)))
            }))
            .is_ok());
        Self {
            surface,
            admin,
            store,
            db,
            _root: root,
        }
    }

    fn set_mode(&self, mode: &str) {
        rusqlite::Connection::open(&self.db)
            .unwrap()
            .execute("UPDATE secret_permission_state SET mode = ?1", [mode])
            .unwrap();
    }

    /// Switch to fleet permissions with catch-up complete, so the guard settles secret
    /// grants, as a committed switch run leaves the vault.
    fn switch(&self) {
        rusqlite::Connection::open(&self.db)
            .unwrap()
            .execute(
                "INSERT INTO secret_switch_runs
                 (run_id, role, inventory_baseline, committed_at_ms, caught_up_receipt_id)
                 VALUES ('fixture-run', 'single', x'00', 1, 1)",
                [],
            )
            .unwrap();
        self.set_mode("fleet");
        if let Some(request) = self.store.test_fleet_catch_up_question(FLEET) {
            self.store
                .record_fleet_caught_up(Some(FLEET), 1, Some(&request))
                .unwrap();
        }
    }

    async fn dispatch(&self, channel: u16, method: &str, params: Value) -> (FrameType, Value) {
        let (frame, bytes) =
            routed_reply(&self.surface, &self.admin, channel, method, params).await;
        (frame, serde_json::from_slice(&bytes).unwrap())
    }

    async fn capture(
        &self,
        cases: &mut Cases,
        name: &'static str,
        method: &str,
        params: Value,
    ) -> Value {
        let (frame, reply) = self.dispatch(CINGULATE, method, params.clone()).await;
        assert_eq!(frame, FrameType::Response, "{name}: {reply}");
        assert!(cases
            .insert(
                name,
                json!({"request": {"method":method,"params":params}, "reply": reply}),
            )
            .is_none());
        reply
    }

    async fn deliver(&self, container: &[u8]) {
        let (frame, reply) = TEST_NOW_MS
            .scope(
                Arc::new(AtomicU64::new(DELIVERED_AT)),
                self.dispatch(CALLOSUM, DELIVER, params(container)),
            )
            .await;
        assert_eq!(frame, FrameType::Response);
        assert_eq!(reply, wrap_result(json!({})));
    }

    /// Accept a head-only and a with-workers permission for `AGENT` and a flow
    /// permission, each prepared with fixed record ids and signed by `phone`.
    async fn apply_fleet_grants(&self, phone: &SigningKey) {
        let guard = FleetRecordGuard::new(MACHINE.into());
        let scope = AskingScope {
            owner: "reserved:prefrontal".into(),
            kind: "head".into(),
            scope_ref: "head-scope".into(),
            epoch: 1,
        };
        for (first_id, request_id, workers) in
            [(0x10, "head-card", false), (0x20, "workers-card", true)]
        {
            let built = with_fixed_ids(first_id, || {
                guard.prepare_secret_permission(
                    &self.store,
                    PREPARED_AT,
                    SecretPreparation::Agent {
                        name: SECRET,
                        stamp: VerifiedAgentStamp::Head {
                            scope: &scope,
                            agent_id: Some(AGENT),
                        },
                        duration: AgentPermissionDuration::Permanent { workers },
                        request_id,
                        generation: first_id as u64,
                    },
                )
            })
            .unwrap();
            let container =
                fixtures::sign_filed_grant(&built.record_bytes, &built.payload_bytes, phone);
            // The card's record-backed answer, as the Approvals feed pass stores it.
            rusqlite::Connection::open(&self.db)
                .unwrap()
                .execute(
                    "INSERT INTO secret_pending_answers
                     (card_id, request_id, answered_choice_id, expires_at_ms, container, container_hash)
                     VALUES (?1, ?1, 'allow', ?2, ?3, ?4)",
                    rusqlite::params![
                        request_id,
                        PREPARED_AT + 600_000,
                        container,
                        sha256_hex(&container)
                    ],
                )
                .unwrap();
            self.deliver(&container).await;
        }
        let call = SecretFlowApproval {
            name: SECRET.into(),
            flow: FlowIdentity {
                flow_id: "flow_web_index".into(),
                install_id: "flowinst_9c41d2".into(),
                version: 3,
                code_hash: "c".repeat(64),
            },
            target: UseTarget::ApiKey {
                scheme: "https".into(),
                port: 443,
                query: None,
                host: "api.search.test".into(),
                path: "/v1".into(),
            },
            methods: Some(vec!["GET".into()]),
        };
        let built = with_fixed_ids(0x30, || {
            guard.prepare_secret_permission(
                &self.store,
                PREPARED_AT,
                SecretPreparation::FlowSecret(&call),
            )
        })
        .unwrap();
        self.deliver(&fixtures::sign_filed_grant(
            &built.record_bytes,
            &built.payload_bytes,
            phone,
        ))
        .await;
    }

    /// Give `AGENT` a `once` permission for `sudo` as root and one for signing SSH logins
    /// to alice@127.0.0.1 with `SSH_KEY`, both on this computer, the way a fleet vault
    /// grants a local program: each use files a local-only card, Approvals files it, the
    /// phone answers `allow` with a signed `once` envelope through the answers feed, and the
    /// carrier's settle pass verifies that answer against the key book. Returns the sudo and
    /// SSH grant ids.
    async fn apply_local_grants(&self, phone: &SigningKey) -> (String, String) {
        self.store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        self.store
            .secret_put_audited(
                &SecretPut {
                    port: None,
                    name: SUDO.into(),
                    kind: "local_program".into(),
                    host: None,
                    path_prefix: None,
                    location: None,
                    origin: None,
                    rules: None,
                    origins: None,
                    program: Some("sudo".into()),
                    r#use: Some("sudo_password".into()),
                    targets: Some(json!([{"user":"root"}])),
                    material_b64url: URL_SAFE_NO_PAD.encode(
                        deposit_plaintext(&SecretMaterial::LocalProgram(
                            credentials_core::secret::Secret::new(SUDO_PASSWORD.into()),
                        ))
                        .expose(),
                    ),
                },
                "fixture",
            )
            .unwrap();
        let pem = ed25519_pem([11; 32]);
        let fingerprint = enrolled_ssh_key(
            &self.store,
            SSH_KEY,
            "000000000000000000000000000000cd",
            &pem,
            vec![AgentSshTarget {
                user: Some("alice".into()),
                host: "127.0.0.1".into(),
                port: Some(22),
            }],
        );
        assert_eq!(fingerprint, SSH_FINGERPRINT);

        // The agent's head scope, the one the fleet grants above were prepared for.
        let stamp = subc_protocol::scope::ScopeStamp::new(
            Principal::Reserved {
                module_id: "prefrontal".into(),
            },
            "head-scope",
            1,
            subc_protocol::scope::ScopeKind::Head,
        )
        .with_attributes(
            subc_protocol::scope::ScopeAttributes::new().with_agent_id(Some(AGENT.into())),
        );
        let aft = Principal::Reserved {
            module_id: "aft".into(),
        };
        let sudo = json!({"name":SUDO, "stamp":stamp,
            "target":{"program":"sudo","use":"sudo_password","target":{"user":"root"},
                "command":"apt upgrade","workdir":"/home/alice","purpose":"update packages",
                "expects":"password prompt","undoable":"no"}});
        let ssh = json!({"key":SSH_KEY, "stamp":stamp,
            "target":{"user":"alice","host":"127.0.0.1","port":22},
            "command":"ssh alice@127.0.0.1", "workdir":"/home/alice",
            "data":URL_SAFE_NO_PAD.encode(userauth(&pem))});
        for answer in [
            crate::secret_use::serve_on_machine(
                &self.store,
                Some(MACHINE),
                Some(&aft),
                &sudo,
                || LOCAL_AT,
            ),
            crate::secret_use::serve_ssh_sign_on_machine(
                &self.store,
                Some(MACHINE),
                Some(&aft),
                &ssh,
                || LOCAL_AT,
            ),
        ] {
            let crate::secret_use::UseAnswer::Reply(reply) = answer else {
                panic!("expected a local use reply");
            };
            assert_eq!(reply["status"], "approval_required");
            assert!(reply["request_id"].is_string());
        }

        // File each card with Approvals as the filing pass does, then answer it from the
        // phone with a signed `once` envelope.
        let device = fingerprint_of(phone);
        let mut answers = Vec::new();
        let cards = self.store.agent_card_filing_candidates(LOCAL_AT).unwrap();
        assert_eq!(cards.len(), 2);
        for request_id in cards {
            let body = self
                .store
                .claim_agent_card_filing(&request_id, LOCAL_AT, false, false)
                .unwrap()
                .unwrap()
                .body;
            assert_eq!(body["kind"], "secret_use");
            let statement = URL_SAFE_NO_PAD
                .decode(
                    body["secret_use"]["items"][0]["statement_b64url"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
            let fields: Value = serde_json::from_slice(&statement).unwrap();
            assert_eq!(fields["request_id"], request_id.as_str());
            assert_eq!(fields["durations"], json!(["once"]));
            let card = format!("{}-card", fields["program"].as_str().unwrap());
            self.store
                .record_agent_card_filing(&request_id, Some(&card), false, false)
                .unwrap();
            let envelope = ApprovalEnvelope {
                v: "ck-secret-use-envelope/v1".into(),
                items: vec![ApprovalItem {
                    request_id,
                    statement_sha256: sha256_hex(&statement),
                }],
                decision: "allow".into(),
                duration: "once".into(),
                grant_expires_at_ms: (LOCAL_AT + ONCE_MS) as u64,
                device_fingerprint: device.clone(),
                issued_at_ms: LOCAL_AT as u64,
            }
            .canonical_bytes()
            .unwrap();
            let signature: Signature = phone.sign(&envelope);
            answers.push(json!({"state":"answered", "kind":"secret_use", "elicitation_id":card,
                "answered_choice_id":"allow",
                "secret_use_envelope_b64url":URL_SAFE_NO_PAD.encode(&envelope),
                "secret_use_signature_b64url":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())}));
        }
        let since = self.store.access_answers_cursor().unwrap();
        self.store
            .apply_consent_answers_page_with_agent_cards(
                since,
                since + 1,
                true,
                (&[], &[]),
                &answers,
                || LOCAL_AT,
            )
            .unwrap();
        let carrier = &self.surface.fleet_carrier;
        TEST_NOW_MS
            .scope(Arc::new(AtomicU64::new(LOCAL_GRANTED_AT as u64)), async {
                let _serial = carrier.serial.lock().await;
                assert!(!carrier.settle_card_answers(&self.surface, None).await);
            })
            .await;

        // A grant id is a ULID whose low 80 bits are random. Keep its time prefix, which the
        // fixed settle time decides, and fix the rest so every recording has the same bytes.
        let conn = rusqlite::Connection::open(&self.db).unwrap();
        let mut ids = Vec::new();
        for (name, suffix) in [(SUDO, "0000000000000001"), (SSH_KEY, "0000000000000002")] {
            let id: String = conn
                .query_row(
                    "UPDATE secret_grants SET grant_id = substr(grant_id, 1, 10) || ?2
                      WHERE secret_name = ?1 AND duration = 'once' AND local_use IS NOT NULL
                      RETURNING grant_id",
                    [name, suffix],
                    |row| row.get(0),
                )
                .unwrap();
            ids.push(id);
        }
        let [sudo, ssh] = <[String; 2]>::try_from(ids).unwrap();
        (sudo, ssh)
    }

    fn revoke_intents(&self) -> Vec<(String, Option<String>)> {
        let conn = rusqlite::Connection::open(&self.db).unwrap();
        let mut query = conn
            .prepare("SELECT grant_id, row_key FROM fleet_local_revoke_intents ORDER BY rowid")
            .unwrap();
        let rows = query
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The phone approval key's fingerprint, as the key book names the device.
fn fingerprint_of(key: &SigningKey) -> String {
    sha256_hex(key.verifying_key().to_encoded_point(false).as_bytes())
}

/// SSH userauth data asking to log in as alice with the Ed25519 key in `pem`.
fn userauth(pem: &str) -> Vec<u8> {
    fn string(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }
    let public = credentials_core::signing::public_key_ed25519(pem).unwrap();
    let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    for pair in public.public_key_hex.as_bytes().as_chunks::<2>().0 {
        blob.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    let mut data = vec![];
    string(&mut data, &[0x42; 32]);
    data.push(50);
    for field in [b"alice".as_slice(), b"ssh-connection", b"publickey"] {
        string(&mut data, field);
    }
    data.push(1);
    string(&mut data, b"ssh-ed25519");
    string(&mut data, &blob);
    data
}

fn phone() -> SigningKey {
    SigningKey::from_bytes((&[5; 32]).into()).unwrap()
}

fn grants(reply: &Value) -> &Vec<Value> {
    reply["result"]["grants"].as_array().unwrap()
}

fn ids(reply: &Value) -> Vec<&str> {
    grants(reply)
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn permissions_secret_fleet_samples_are_pinned() {
    let phone = phone();
    let vault = Vault::new(238, &phone);
    vault.switch();
    vault.apply_fleet_grants(&phone).await;
    let (sudo, ssh) = vault.apply_local_grants(&phone).await;
    let mut cases = Cases::new();

    let head = format!("fleet:agent:{AGENT}|secret:{SECRET}|*");
    let workers = format!("fleet:agent+workers:{AGENT}|secret:{SECRET}|*");
    let flow = format!(
        "fleet:flow:{MACHINE}:flow_web_index:flowinst_9c41d2:3:{}|secret:{SECRET}|*",
        "c".repeat(64)
    );
    let listed = vault
        .capture(&mut cases, "list", "permissions.list", json!({}))
        .await;
    // Local rows come before the `fleet:` rows, sorted by grant id among themselves.
    assert_eq!(ids(&listed), [&sudo, &ssh, &workers, &head, &flow]);
    let (local, rows) = grants(&listed).split_at(2);
    for (row, scope, label, card) in [
        (
            &local[0],
            "local_sudo",
            "run sudo as root on this computer, once".to_owned(),
            "sudo-card",
        ),
        (
            &local[1],
            "local_ssh_sign",
            format!(
                "sign SSH logins to alice@127.0.0.1, port 22, with key {SSH_FINGERPRINT}, once"
            ),
            "ssh-card",
        ),
    ] {
        assert_eq!(
            row["holder"],
            json!({"kind":"agent","scope_ref":"head-scope","agent_id":AGENT})
        );
        assert_eq!(row["agent_id"], AGENT);
        assert_eq!(row["scope"], scope);
        assert_eq!(row["scope_label"], label);
        assert_eq!(row["granted_at_ms"], LOCAL_GRANTED_AT);
        assert_eq!(row["expires_at_ms"], LOCAL_AT + ONCE_MS);
        assert_eq!(row["card_ref"], card);
        assert!(row.get("fleet").is_none());
    }
    assert_eq!(local[0]["subject_label"], SUDO);
    assert_eq!(local[1]["subject_label"], SSH_KEY);
    assert_eq!(
        rows[0]["holder"],
        json!({"kind":"agent","agent_id":AGENT,"workers":true})
    );
    assert_eq!(
        rows[1]["holder"],
        json!({"kind":"agent","agent_id":AGENT,"workers":false})
    );
    assert_eq!(
        rows[2]["holder"],
        json!({"kind":"flow","flow_id":"flow_web_index","flow_version":3,"flow_install_id":"flowinst_9c41d2"})
    );
    assert_eq!(rows[2]["methods"], json!(["GET"]));
    assert!(rows[2].get("agent_id").is_none());
    for row in rows {
        assert_eq!(row["scope"], "api_key");
        assert_eq!(row["scope_label"], "use search-key on api.search.test/v1");
        assert_eq!(row["granted_at_ms"], DELIVERED_AT);
        assert_eq!(row["fleet"]["computers"], json!([MACHINE]));
    }

    let filtered = vault
        .capture(
            &mut cases,
            "list_agent",
            "permissions.list",
            json!({"agent_id":AGENT}),
        )
        .await;
    assert_eq!(ids(&filtered), [&sudo, &ssh, &workers, &head]);

    let head_grant = rows[1]["fleet"]["grant_id"].as_str().unwrap().to_owned();
    for (name, outcome) in [("revoke", "revoked"), ("revoke_repeated", "not_found")] {
        let reply = vault
            .capture(&mut cases, name, "permissions.revoke", json!({"id":head}))
            .await;
        assert_eq!(reply, wrap_result(json!({"outcome":outcome})));
    }
    // A local permission is removed here, with no fleet record.
    let reply = vault
        .capture(
            &mut cases,
            "revoke_local",
            "permissions.revoke",
            json!({"id":sudo}),
        )
        .await;
    assert_eq!(reply, wrap_result(json!({"outcome":"revoked"})));
    // One whole-grant revoke for the head-only grant alone, waiting for the box id.
    assert_eq!(vault.revoke_intents(), [(head_grant, None)]);
    let after = vault
        .capture(
            &mut cases,
            "list_after_revoke",
            "permissions.list",
            json!({}),
        )
        .await;
    assert_eq!(ids(&after), [&ssh, &workers, &flow]);
    pin_cases(&cases);
}

fn pin_cases(cases: &Cases) {
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/permissions-secret-fleet-v1");
    let bytes = format!("{}\n", serde_json::to_string_pretty(cases).unwrap());
    assert!(
        !bytes.contains(std::str::from_utf8(MATERIAL).unwrap()) && !bytes.contains(SUDO_PASSWORD),
        "a sample carries the secret value"
    );
    let sums = format!("{}  cases.json\n", sha256_hex(bytes.as_bytes()));
    for (name, expected) in [("cases.json", bytes), ("SHA256SUMS", sums)] {
        let path = dir.join(name);
        if std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1") {
            std::fs::write(path, expected).unwrap();
        } else {
            let actual = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            assert!(
                actual == expected.as_bytes(),
                "{} differs from the permissions secret fleet producer output",
                path.display()
            );
        }
    }
}

fn vendored(name: &str) -> Value {
    let path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/vectors/permissions-v1")
    .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The exact bytes of `permissions.list` unfiltered, for the legacy grant's agent, and for
/// the fleet grants' agent.
async fn list_replies(vault: &Vault) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    for request in [
        json!({}),
        json!({"agent_id":"agent-alf"}),
        json!({"agent_id":AGENT}),
    ] {
        let (frame, reply) = vault.dispatch(CINGULATE, "permissions.list", request).await;
        assert_eq!(frame, FrameType::Response);
        replies.push(serde_json::to_vec(&reply).unwrap());
    }
    replies
}

/// A vault still forwarding secret requests ignores accepted fleet secret grants: its
/// `permissions.list` replies are the same bytes with or without them, and its
/// `permissions.revoke` replies are byte for byte those the vendored vectors pin.
#[tokio::test]
async fn forwarded_permissions_replies_stay_as_the_vendored_vectors_pin_them() {
    let phone = phone();
    let vault = Vault::new(239, &phone);
    // A permanent head grant the vault keeps while forwarding, under the id the vendored
    // revoke vector names.
    rusqlite::Connection::open(&vault.db)
        .unwrap()
        .execute(
            "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,
                 scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,agent_id)
             SELECT 'grt_03',name,incarnation,'reserved:prefrontal','head','scope-ref','scope',
                    'permanent',0,1000000,?1,'agent-alf'
             FROM agent_secrets WHERE name=?2",
            rusqlite::params!["00".repeat(32), SECRET],
        )
        .unwrap();
    let before = list_replies(&vault).await;

    // Accept fleet secret grants as a switched vault would, then read them back on a
    // vault that forwards.
    vault.switch();
    vault.apply_fleet_grants(&phone).await;
    vault.set_mode("forwarded");
    assert_eq!(list_replies(&vault).await, before);

    let not_found = vendored("provider-revoke-not-found.json");
    let revoked = vendored("provider-revoke-revoked.json");
    let mut calls = vec![(not_found["request"].clone(), &not_found)];
    for row in [
        format!("fleet:agent:{AGENT}|secret:{SECRET}|*"),
        format!("fleet:agent+workers:{AGENT}|secret:{SECRET}|*"),
    ] {
        calls.push((json!({"id":row}), &not_found));
    }
    calls.push((revoked["request"].clone(), &revoked));
    for (request, vector) in calls {
        let (frame, reply) = vault
            .dispatch(CINGULATE, "permissions.revoke", request.clone())
            .await;
        assert_eq!(frame, FrameType::Response);
        assert_eq!(
            serde_json::to_vec(&reply).unwrap(),
            serde_json::to_vec(&wrap_result(&vector["reply"])).unwrap(),
            "{request}"
        );
    }
    assert!(vault.revoke_intents().is_empty());
}
