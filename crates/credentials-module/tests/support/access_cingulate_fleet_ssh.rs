//! Fleet `secret.ssh_sign` with no grant files a local-only card through the same filing
//! pass, and the same Approvals capability gate, as sudo.

use super::*;
use credentials_core::record::{AgentSsh, AgentSshTarget, CredentialKind, VaultRecord};

const SSH_KEY: &str = "signing:local-use-vector";
/// `SHA256:` and the unpadded base64 digest of the key below's SSH public key blob.
const SSH_FINGERPRINT: &str = "SHA256:ACp7het+5at0PuMIyNhhqe8OXAJ9oehORSHEyzwQYcg";

fn signing_pem() -> String {
    // RFC 8410 PKCS#8 v1 with a fixed test-only Ed25519 seed.
    let mut der = vec![
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ];
    der.extend_from_slice(&[11; 32]);
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    )
}

fn userauth() -> Vec<u8> {
    fn string(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }
    let public = credentials_core::signing::public_key_ed25519(&signing_pem()).unwrap();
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

pub(super) fn seed_ssh_key(f: &Fixture) {
    let store = &f.rig.store;
    store
        .set_secret_local_programs_audited(true, AuditCtx::admin(AuditOp::SecretLocalProgramsSet))
        .unwrap();
    store
        .create(
            SSH_KEY,
            &VaultRecord::new_static(
                CredentialKind::SigningKey,
                "test",
                signing_pem().into_bytes(),
                None,
            ),
        )
        .unwrap();
    store
        .set_agent_ssh_audited(
            SSH_KEY,
            Some(AgentSsh {
                targets: vec![AgentSshTarget {
                    user: Some("alice".into()),
                    host: "127.0.0.1".into(),
                    port: Some(22),
                }],
            }),
            "admin",
        )
        .unwrap();
}

pub(super) fn ssh_sign_params(stamp: impl serde::Serialize) -> Value {
    json!({"key":SSH_KEY, "stamp":stamp,
        "target":{"user":"alice","host":"127.0.0.1","port":22},
        "command":"ssh alice@127.0.0.1", "workdir":"/home/alice",
        "data":BASE64_URL_SAFE_NO_PAD.encode(userauth())})
}

pub(super) fn ssh_sign(f: &Fixture, params: &Value, now: i64) -> Value {
    let answer = crate::secret_use::serve_ssh_sign_on_machine(
        &f.rig.store,
        Some(MIGRATION_MACHINE),
        Some(&subc_protocol::Principal::Reserved {
            module_id: "aft".into(),
        }),
        params,
        || now,
    );
    let crate::secret_use::UseAnswer::Reply(reply) = answer else {
        panic!("expected a secret.ssh_sign reply");
    };
    reply
}

#[tokio::test]
async fn fleet_secret_ssh_sign_refuses_agentless_stamps_without_filing() {
    use credentials_core::agent_secret::SecretError;

    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    seed_ssh_key(&f);
    let now = wall_now_ms();
    let mut ack = Some(0);
    f.answer(FILINGS, card_reply("ssh-card"));

    let params = ssh_sign_params(fleet_agent_card_head("H", 1));
    let mut agentless = params.clone();
    agentless["stamp"]["attributes"] = json!({});
    let db = f.rig.db();
    let audits = || {
        db.query_row("SELECT count(*) FROM audit_log", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    let before = audits();
    let filings = f.requests(FILINGS).len();
    assert_eq!(ssh_sign(&f, &agentless, now), SecretError::NotFound.body());
    agentless["key"] = json!("signing:absent");
    assert_eq!(ssh_sign(&f, &agentless, now), SecretError::NotFound.body());
    assert_eq!(audits(), before);
    assert_no_fleet_use_rows(&db);
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(f.requests(FILINGS).len(), filings);

    assert_eq!(
        ssh_sign(&f, &params, now),
        json!({"status":"approval_required"})
    );
    fleet_agent_card_pass(&f, &mut ack).await;
    assert_eq!(f.requests(FILINGS).len(), filings + 1);
}

#[tokio::test]
async fn fleet_secret_use_does_not_accept_an_ssh_target() {
    use crate::secret_use::{serve_on_machine, UseAnswer};
    use subc_protocol::Principal;

    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    seed_ssh_key(&f);
    let sign = ssh_sign_params(fleet_agent_card_head("H", 1));
    let params = json!({"name":"ssh", "stamp":sign["stamp"], "target":{
        "program":"ssh", "use":"ssh_sign", "target":sign["target"],
        "command":sign["command"], "workdir":sign["workdir"]
    }});
    let answer = serve_on_machine(
        &f.rig.store,
        Some(MIGRATION_MACHINE),
        Some(&Principal::Reserved {
            module_id: "aft".into(),
        }),
        &params,
        wall_now_ms,
    );
    assert!(matches!(answer, UseAnswer::InvalidParams));
}

#[tokio::test]
async fn fleet_ssh_sign_files_a_local_once_card_only_when_approvals_has_every_capability() {
    let f = Fixture::new().await;
    fleet_agent_card_seed(&f);
    seed_ssh_key(&f);
    let now = wall_now_ms();
    let mut ack = Some(0);
    f.answer(FILINGS, card_reply("ssh-card"));
    let params = ssh_sign_params(fleet_agent_card_head("H", 1));
    assert_eq!(
        ssh_sign(&f, &params, now),
        json!({"status":"approval_required"})
    );
    for missing in FLEET_AGENT_CARD_CAPABILITIES {
        let provides: Vec<_> = FLEET_AGENT_CARD_CAPABILITIES
            .iter()
            .copied()
            .filter(|cap| cap != missing)
            .collect();
        f.stand.set_catalog_modules(fleet_agent_catalog(&provides));
        fleet_agent_card_pass(&f, &mut ack).await;
        assert!(f.requests(FILINGS).is_empty(), "filed without {missing}");
    }
    f.stand
        .set_catalog_modules(fleet_agent_catalog(FLEET_AGENT_CARD_CAPABILITIES));
    fleet_agent_card_pass(&f, &mut ack).await;

    let cards = f.requests(FILINGS);
    assert_eq!(cards.len(), 1);
    let body = &cards[0];
    assert_eq!(body["kind"], "secret_use");
    assert!(body.get("grant").is_none());
    let items = body["secret_use"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(body["dedup_key"], items[0]["request_id"]);
    let mut statement = decoded_card_field(&items[0]["statement_b64url"]);
    assert_eq!(statement["request_id"], items[0]["request_id"]);
    let fields = statement.as_object_mut().unwrap();
    let expires = fields.remove("request_expires_at_ms").unwrap();
    assert!(expires.as_i64().unwrap() > now);
    fields.remove("request_id").unwrap();
    let incarnation = fields["key"].as_object_mut().unwrap().remove("incarnation");
    assert_eq!(incarnation.unwrap().as_str().unwrap().len(), 32);
    assert_eq!(
        statement,
        json!({"v":"ck-secret-local-use-statement/v2", "mode":"fleet",
            "member_id":format!("fed-computer:{MIGRATION_MACHINE}"),
            "agent_id":"review-agent", "coverage":"scope", "durations":["once"],
            "scope":{"owner":"reserved:prefrontal","kind":"head","ref":"H","epoch":1},
            "program":"ssh", "use":"ssh_sign",
            "target":{"user":"alice","host":"127.0.0.1","port":22},
            "command":"ssh alice@127.0.0.1", "workdir":"/home/alice",
            "key":{"credential_id":SSH_KEY,"fingerprint":SSH_FINGERPRINT}})
    );
}
