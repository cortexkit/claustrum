//! One approval text of every kind the vault's approval key signs, written by the encoders
//! that write the real ones.

use cingulate_grant::{
    resource_label, Action, Decision, DenyAction, DenyHolder, DenyInput, DenyPayload, DenyRowInput,
    DenySubject, Effect, GrantInput, Holder, Resource, ResourceKind, RowInput, SecretDestination,
    SecretKind, Subject, SubjectKind,
};
use cortexkit_fleet_records::{
    encode_container, signing_input, Deny, DenyLift, LiftedDeny, Record, Signer,
};
use serde_json::{json, Value};

use super::fleet_records::{bot_row, grant};
use crate::{
    agent_secret::{
        self, AskingScope, CredentialFlowUse, FlowCredentialSelector, FlowIdentity, LocalUse,
        SecretScope, SecretSender, SecretUse, UseTarget,
    },
    gh_manifest::sha256_hex,
    recovery::passkey_phone,
    store::fleet_records::RecordKey,
};

pub const NOW: i64 = 1_700_000_000_000;
pub const MACHINE: &str = "0000000000000000000000000000000a";
pub const MEMBER: &str = "fed-computer:22222222222222222222222222222222";
pub const OTHER_MEMBER: &str = "fed-computer:33333333333333333333333333333333";
pub const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const AGENT: &str = "agent_4444444444444444";
const INCARNATION: &str = "00000000000000000000000000000149";
const EXPIRY: i64 = NOW + 600_000;

pub use cingulate_grant::{Decision as GrantDecision, DenyComputers, GrantInput as Grant};
pub use cortexkit_fleet_records::Computers;

pub use crate::store::approver_key::{ApprovalText as ApproverText, CardEnvelope, LiftedDocuments};

/// This computer's clock in the fixtures: one hour ahead of UTC.
pub fn local_time(at_ms: i64) -> Option<chrono::NaiveDateTime> {
    chrono::DateTime::from_timestamp_millis(at_ms + 3_600_000).map(|at| at.naive_utc())
}

pub fn request_id(n: u8) -> String {
    format!("01HF7YAT00{n:016}")
}

pub fn jcs(value: &Value) -> Vec<u8> {
    let mut value = value.clone();
    value.sort_all_objects();
    serde_json::to_vec(&value).unwrap()
}

/// Synthetic transfer with distinct endpoints and intentionally colliding display suffixes.
pub fn recovery_transfer(fingerprint: &str, receiver_name: &str) -> ApproverText {
    use crate::recovery_transfer::{CardBinding, Endpoint};

    let binding = CardBinding {
        request_id: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        sender: &Endpoint {
            computer: MEMBER.into(),
            machine_id: MACHINE.into(),
            name: "Vault giver".into(),
        },
        receiver: &Endpoint {
            computer: "fed-computer:33333333333333333333333322222222".into(),
            machine_id: "0000000000000000000000000000000b".into(),
            name: receiver_name.into(),
        },
        fleet_id: FLEET,
        recovery_key_id: "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1",
        receive_key_sha256: &"cd".repeat(32),
        request_sha256: &"ef".repeat(32),
    };
    let statement = binding.build(NOW as u64, EXPIRY as u64).unwrap();
    ApproverText {
        input: jcs(&json!({
            "v": "ck-vault-recovery-transfer-envelope/v1",
            "decision": "allow",
            "device_fingerprint": fingerprint,
            "issued_at_ms": NOW,
            "request_id": binding.request_id,
            "statement_sha256": statement.sha256(),
        })),
        statements: vec![statement.bytes().to_vec()],
        ..Default::default()
    }
}

// ---- permission records ----------------------------------------------------------------

pub fn permission(fingerprint: &str, input: GrantInput) -> ApproverText {
    permission_at(fingerprint, input, NOW as u64)
}

pub fn permission_at(fingerprint: &str, input: GrantInput, issued_at_ms: u64) -> ApproverText {
    let (record, payload) = grant(input, FLEET, issued_at_ms, issued_at_ms + 86_400_000);
    ApproverText {
        input: signing_input(
            &record,
            &Signer::Device {
                fingerprint: fingerprint.into(),
            },
        ),
        statements: vec![record.canonical_bytes().unwrap()],
        payloads: Some(vec![payload]),
        envelope: None,
        tap_statement: None,
        denies: None,
    }
}

/// One card with several records, and the envelope for its connections if it has one.
pub fn card(
    fingerprint: &str,
    grants: Vec<GrantInput>,
    envelope: Option<ApproverText>,
) -> ApproverText {
    let mut card = ApproverText {
        payloads: Some(Vec::new()),
        envelope: envelope.map(|text| CardEnvelope {
            envelope: text.input,
            statements: text.statements,
        }),
        ..ApproverText::default()
    };
    for (index, mut input) in grants.into_iter().enumerate() {
        input.grant_id = format!("{:032x}", index + 1);
        let mut one = permission(fingerprint, input);
        card.statements.append(&mut one.statements);
        let payloads = card.payloads.as_mut().unwrap();
        payloads.append(&mut one.payloads.unwrap());
    }
    relist(fingerprint, &mut card);
    card
}

/// Make the text for the parts that `card` has now.
pub fn relist(fingerprint: &str, card: &mut ApproverText) {
    let envelope = card.envelope.iter().map(|part| &part.envelope);
    let parts = card.statements.iter().chain(envelope);
    let mut digests: Vec<_> = parts.map(|part| sha256_hex(part)).collect();
    digests.sort();
    card.input = list_text(fingerprint, &digests);
}

/// Written out, so that a change in how the vault makes this text shows up as a difference.
pub fn list_text(fingerprint: &str, digests: &[String]) -> Vec<u8> {
    format!(
        r#"{{"digests":["{}"],"kind":"signature-list/v1","signer":{{"fingerprint":"{fingerprint}","key":"device"}}}}"#,
        digests.join(r#"",""#)
    )
    .into_bytes()
}

/// One permission for a Fonso and five for automations.
pub fn six_grants() -> Vec<GrantInput> {
    let agent = Holder::Agent {
        agent_id: AGENT.into(),
        workers: Some(false),
    };
    let mut grants = vec![grant_of(vec![secret_row(agent, "api.hetzner.cloud")])];
    grants.extend(automation_grants(5));
    grants
}

pub fn automation_grants(count: usize) -> Vec<GrantInput> {
    (1..=count)
        .map(|n| {
            let mut holder = flow_holder();
            if let Holder::Flow { flow_id, .. } = &mut holder {
                *flow_id = format!("report-{n}");
            }
            grant_of(vec![secret_row(holder, "api.hetzner.cloud")])
        })
        .collect()
}

/// An automation's card with three keys and one connection.
pub fn keys_and_connection(fingerprint: &str) -> ApproverText {
    let connection = secret_envelope(
        fingerprint,
        vec![flow_entry_statement(1, true, true)],
        "allow",
        "version",
    );
    card(fingerprint, automation_grants(3), Some(connection))
}

/// The delivery of a signed permission record, and the key the vault holds it under.
pub fn container(text: &ApproverText, fingerprint: &str, signature: &[u8]) -> (RecordKey, Vec<u8>) {
    let record = Record::decode(&text.statements[0]).unwrap();
    let Record::Grant(grant) = &record else {
        panic!("a permission record");
    };
    let key = RecordKey {
        id: grant.id.clone(),
        digest: sha256_hex(&text.statements[0]),
    };
    let signer = Signer::Device {
        fingerprint: fingerprint.into(),
    };
    let bytes = {
        let payload = text
            .payloads
            .as_ref()
            .map(|payloads| payloads[0].as_slice());
        encode_container(&record, &signer, signature, payload).unwrap()
    };
    (key, bytes)
}

pub fn grant_of(rows: Vec<RowInput>) -> GrantInput {
    GrantInput {
        grant_id: "00000000000000000000000000000001".into(),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows,
        computers: vec![MACHINE.into()],
        expires_at_ms: None,
        replaces: Vec::new(),
    }
}

pub fn one_bot() -> GrantInput {
    grant_of(vec![bot_row(AGENT, "20418", "example-org/demo")])
}

/// The Fonso may read email in the account that is connected as Gmail. A press is enough.
pub fn one_connection() -> GrantInput {
    let holder = Holder::Agent {
        agent_id: AGENT.into(),
        workers: None,
    };
    let mut input = grant_of(vec![RowInput {
        holder,
        subject: Subject {
            kind: SubjectKind::Connection,
            id: "gmail".into(),
            destination: None,
        },
        resource: None,
        actions: vec![Action {
            id: "gmail.messages.read".into(),
            definition_digest: "11".repeat(32),
            label: "Read email".into(),
            effect: Effect::Read,
        }],
        groups: Vec::new(),
        methods: None,
    }]);
    input.issuer = "plexus".into();
    input
}

/// The Fonso may use the websites of `key` in its browser.
pub fn website_row(key: &str) -> RowInput {
    let mut row = one_connection().rows.remove(0);
    row.subject.kind = SubjectKind::Ability;
    row.subject.id = "browser".into();
    row.resource = Some(Resource {
        kind: ResourceKind::Website,
        key: key.into(),
        label: resource_label(ResourceKind::Website, key).unwrap(),
    });
    row
}

pub fn bots(count: usize) -> GrantInput {
    grant_of(
        (1..=count)
            .map(|n| bot_row(AGENT, "20418", &format!("example-org/repo-{n:02}")))
            .collect(),
    )
}

pub fn secret_row(holder: Holder, host: &str) -> RowInput {
    let methods = matches!(holder, Holder::Flow { .. }).then(|| vec!["GET".to_owned()]);
    RowInput {
        holder,
        subject: Subject {
            kind: SubjectKind::Secret,
            id: "hetzner".into(),
            destination: Some(SecretDestination {
                kind: SecretKind::AgentApiKey,
                r#use: json!({"host": host, "path_prefix": "", "location": "authorization_bearer"}),
                machine_id: None,
            }),
        },
        resource: None,
        actions: vec![Action {
            id: "use".into(),
            definition_digest: "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
                .into(),
            label: "Use this secret".into(),
            effect: Effect::Send,
        }],
        groups: Vec::new(),
        methods,
    }
}

/// A Fonso's permission for the login `example-login` on `origins`.
pub fn login_row(origins: &[&str], workers: bool, sign_in: bool) -> RowInput {
    let holder = Holder::Agent {
        agent_id: AGENT.into(),
        workers: Some(workers),
    };
    let mut row = secret_row(holder, "");
    let scope = login_scope(origins);
    row.subject.id = "example-login".into();
    row.subject.destination = Some(SecretDestination {
        kind: SecretKind::SiteLogin,
        r#use: scope.use_fields(),
        machine_id: None,
    });
    let actions = crate::agent_policy::secret_vocabulary::load().unwrap();
    row.actions = vec![if sign_in {
        actions.sign_in
    } else {
        actions.only_use
    }];
    row
}

pub fn flow_holder() -> Holder {
    let flow = flow();
    Holder::Flow {
        machine_id: MACHINE.into(),
        flow_id: flow.flow_id,
        install_id: flow.install_id,
        version: flow.version as i64,
        code_hash: flow.code_hash,
    }
}

// ---- a lasting "Don't allow", and the record that takes it back --------------------------

/// What `rows` forbid on every computer. Each `n` gives another id, ascending with `n`.
pub fn deny_of(n: u8, rows: Vec<DenyRowInput>) -> DenyInput {
    DenyInput {
        deny_id: format!("{n:032x}"),
        issuer: "plexus".into(),
        computers: DenyComputers::Fleet,
        rows,
    }
}

pub fn deny_row(
    holder: DenyHolder,
    subject: (SubjectKind, &str),
    resource: Option<(ResourceKind, &str)>,
    actions: &[&str],
) -> DenyRowInput {
    DenyRowInput {
        holder,
        subject: DenySubject {
            kind: subject.0,
            id: subject.1.into(),
        },
        resource: resource.map(|(kind, key)| Resource {
            kind,
            key: key.into(),
            label: resource_label(kind, key).unwrap_or_else(|| key.into()),
        }),
        actions: (!actions.is_empty()).then(|| {
            let action = |label: &&str| DenyAction {
                id: format!("test.{}", label.to_lowercase().replace(' ', "_")),
                label: (*label).into(),
            };
            actions.iter().map(action).collect()
        }),
    }
}

/// The Fonso may not send email to one address.
pub fn no_email_to(address: &str) -> DenyRowInput {
    deny_row(
        DenyHolder::Agent {
            agent_id: AGENT.into(),
        },
        (SubjectKind::Connection, "gmail"),
        Some((ResourceKind::Email, &format!("exact:{address}"))),
        &["Send email"],
    )
}

pub fn denied(input: DenyInput, issued_at_ms: u64) -> LiftedDocuments {
    let payload = DenyPayload::encode(input.clone()).unwrap();
    let record = Record::Deny(Deny {
        id: input.deny_id,
        fleet_id: FLEET.into(),
        issuer: input.issuer,
        computers: match input.computers {
            DenyComputers::Fleet => Computers::Fleet,
            DenyComputers::Listed(ids) => Computers::Listed(ids),
        },
        payload_digest: payload.payload_digest(),
        issued_at_ms,
    });
    LiftedDocuments {
        record: record.canonical_bytes().unwrap(),
        payload: payload.canonical_bytes().to_vec(),
    }
}

/// The text that lifts all of `denies`.
pub fn lift(fingerprint: &str, denies: Vec<LiftedDocuments>) -> ApproverText {
    changed_lift(fingerprint, denies, |_| ())
}

/// The same with a `change` to the record, and the text for the changed record.
pub fn changed_lift(
    fingerprint: &str,
    denies: Vec<LiftedDocuments>,
    change: impl FnOnce(&mut DenyLift),
) -> ApproverText {
    let records: Vec<_> = denies
        .iter()
        .map(|deny| match Record::decode(&deny.record).unwrap() {
            Record::Deny(record) => (record, sha256_hex(&deny.record)),
            other => panic!("not a deny: {other:?}"),
        })
        .collect();
    let mut lift = DenyLift {
        id: "11".repeat(16),
        fleet_id: records[0].0.fleet_id.clone(),
        issuer: records[0].0.issuer.clone(),
        computers: records[0].0.computers.clone(),
        lifts: records
            .iter()
            .map(|(record, digest)| LiftedDeny {
                deny_id: record.id.clone(),
                deny_digest: digest.clone(),
            })
            .collect(),
        issued_at_ms: NOW as u64,
    };
    change(&mut lift);
    let record = Record::DenyLift(lift);
    let signer = Signer::Device {
        fingerprint: fingerprint.into(),
    };
    ApproverText {
        input: signing_input(&record, &signer),
        statements: vec![record.canonical_bytes().unwrap()],
        denies: Some(denies),
        ..ApproverText::default()
    }
}

/// Three denies: for one Fonso, for a project, and for every Fonso.
pub fn three_denies() -> Vec<LiftedDocuments> {
    let garden = DenyHolder::Project {
        project_root: "/work/garden".into(),
    };
    let website = Some((ResourceKind::Website, "domain:example.net"));
    let shop = Some((ResourceKind::Website, "site:https://shop.example.com"));
    let rows = [
        no_email_to("press@example.com"),
        deny_row(garden, (SubjectKind::Ability, "browser"), website, &[]),
        deny_row(
            DenyHolder::EveryAgent,
            (SubjectKind::Ability, "browser"),
            shop,
            &["Buy"],
        ),
    ];
    let yesterday = NOW as u64 - 86_400_000;
    (1..)
        .zip(rows)
        .map(|(n, row)| denied(deny_of(n, vec![row]), yesterday + u64::from(n)))
        .collect()
}

// ---- statements ------------------------------------------------------------------------

pub fn api_scope(host: &str) -> SecretScope {
    SecretScope::ApiKey {
        host: host.into(),
        path_prefix: None,
        location: "authorization_bearer".into(),
    }
}

pub fn login_scope(origins: &[&str]) -> SecretScope {
    match origins {
        [origin] => SecretScope::SiteLogin {
            origin: (*origin).into(),
        },
        origins => SecretScope::SiteLoginOrigins {
            origins: origins.iter().map(|origin| (*origin).into()).collect(),
        },
    }
}

pub fn flow() -> FlowIdentity {
    FlowIdentity {
        flow_id: "daily-report".into(),
        version: 7,
        code_hash: "0123456789abcdef".repeat(4),
        install_id: "install-A".into(),
    }
}

pub fn call(name: &str, agent: Option<&str>, target: UseTarget) -> SecretUse {
    SecretUse {
        name: name.into(),
        sender: SecretSender::Aft,
        scope: AskingScope {
            owner: "reserved:prefrontal-core".into(),
            kind: "head".into(),
            scope_ref: "session-1".into(),
            epoch: 7,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: agent.map(str::to_owned),
        target,
    }
}

pub fn web_call(agent: Option<&str>) -> SecretUse {
    call(
        "hetzner",
        agent,
        UseTarget::SiteLogin {
            origin: String::new(),
        },
    )
}

pub fn use_statement(n: u8, call: &SecretUse, scope: &SecretScope, asker: &str) -> Vec<u8> {
    jcs(&agent_secret::approval_statement_for_asker(
        &request_id(n),
        MEMBER,
        INCARNATION,
        call,
        scope,
        EXPIRY,
        asker,
    ))
}

pub fn fleet_use_statement(n: u8, call: &SecretUse, scope: &SecretScope) -> Vec<u8> {
    let id = request_id(n);
    jcs(
        &agent_secret::fleet_approval_statement(&id, MEMBER, INCARNATION, call, scope, EXPIRY)
            .unwrap(),
    )
}

/// The same for the login `example-login`, whose yes also covers signing in.
pub fn sign_in_statement(n: u8, agent: &str, origins: &[&str]) -> Vec<u8> {
    let call = SecretUse {
        name: "example-login".into(),
        ..web_call(Some(agent))
    };
    let statement = fleet_use_statement(n, &call, &login_scope(origins));
    let statement = serde_json::from_slice(&statement).unwrap();
    jcs(&agent_secret::statement_with_sign_in(statement).unwrap())
}

pub fn sudo() -> LocalUse {
    LocalUse::from_value(&json!({
        "program":"sudo", "use":"sudo_password", "target":{"user":"root"},
        "command":"apt upgrade", "workdir":"/home/u", "purpose":"update the packages",
        "expects":"password prompt", "undoable":"no",
    }))
    .unwrap()
}

pub fn ssh(host: &str) -> LocalUse {
    LocalUse::from_value(&json!({
        "program":"ssh", "use":"ssh_sign", "target":{"user":"deploy","host":host,"port":22},
        "command":"ssh deploy@server", "workdir":"/home/u",
    }))
    .unwrap()
}

pub fn local_statement(n: u8, name: &str, local: &LocalUse, fleet: bool) -> Vec<u8> {
    let call = call(name, Some(AGENT), UseTarget::LocalProgram(local.clone()));
    let key = local.is_ssh().then_some("SHA256:synthetic-key-fingerprint");
    let id = request_id(n);
    let statement = if fleet {
        agent_secret::fleet_local_approval_statement(
            &id,
            MEMBER,
            INCARNATION,
            &call,
            local,
            key,
            EXPIRY,
        )
    } else {
        agent_secret::local_approval_statement(
            &id,
            MEMBER,
            INCARNATION,
            &call,
            local,
            key,
            EXPIRY,
            "",
        )
    };
    jcs(&statement.unwrap())
}

pub fn flow_statement(n: u8, name: &str, host: &str, flow: &FlowIdentity) -> Vec<u8> {
    jcs(&agent_secret::flow_approval_statement(
        &request_id(n),
        MEMBER,
        INCARNATION,
        name,
        flow,
        &api_scope(host),
        Some(&["GET".into()]),
        EXPIRY,
    )
    .unwrap())
}

pub fn flow_entry_statement(n: u8, connect: bool, fleet: bool) -> Vec<u8> {
    let selector = if connect {
        FlowCredentialSelector::Connect {
            provider: "appstoreconnect",
            connect_ref: "card:release.1",
            fleet,
        }
    } else {
        FlowCredentialSelector::Credential {
            id: "tokenkey:appstoreconnect:release",
            incarnation: INCARNATION,
            fleet,
        }
    };
    agent_secret::credential_flow_approval_statement(
        &request_id(n),
        MEMBER,
        &flow(),
        "release-key",
        selector,
        CredentialFlowUse {
            host: "api.appstoreconnect.apple.com",
            location: "authorization_bearer",
            methods: &["GET".into()],
            path_prefix: "/v1/apps",
        },
        EXPIRY,
    )
    .unwrap()
}

pub fn delete_statement(n: u8, everywhere: bool) -> Vec<u8> {
    let mut statement = agent_secret::delete_statement(
        &request_id(n),
        MEMBER,
        "hetzner",
        "agent_api_key",
        INCARNATION,
        EXPIRY,
    );
    if everywhere {
        statement["v"] = json!(agent_secret::SYNC_DELETE_STATEMENT_TAG);
        statement["all_computers"] = json!(true);
        statement["items"] = json!([{"item_id": "000000000000000000000000000000c1", "version": 3}]);
    }
    jcs(&statement)
}

// ---- envelopes -------------------------------------------------------------------------

/// Answer `statements` with one envelope.
pub fn secret_envelope(
    fingerprint: &str,
    statements: Vec<Vec<u8>>,
    decision: &str,
    duration: &str,
) -> ApproverText {
    let ends = match duration {
        "once" => NOW + 600_000,
        "hour" => NOW + 3_600_000,
        "session" => NOW + 86_400_000,
        "none" => EXPIRY,
        _ => 0,
    };
    let items: Vec<_> = statements
        .iter()
        .map(|bytes| {
            let statement: Value = serde_json::from_slice(bytes).unwrap();
            json!({"request_id":statement["request_id"], "statement_sha256":sha256_hex(bytes)})
        })
        .collect();
    ApproverText {
        input: jcs(&json!({
            "v":"ck-secret-use-envelope/v1", "items":items, "decision":decision,
            "duration":duration, "grant_expires_at_ms":ends,
            "device_fingerprint":fingerprint, "issued_at_ms":NOW,
        })),
        statements,
        payloads: None,
        envelope: None,
        tap_statement: None,
        denies: None,
    }
}

/// Answer one statement with the envelope `tag`, which names it by `id_member`.
pub fn envelope(fingerprint: &str, tag: &str, id_member: &str, statement: Vec<u8>) -> ApproverText {
    let read: Value = serde_json::from_slice(&statement).unwrap();
    let mut envelope = json!({
        "v":tag, "statement_sha256":sha256_hex(&statement), "decision":"allow",
        "device_fingerprint":fingerprint, "issued_at_ms":NOW,
    });
    envelope[id_member] = read[id_member].clone();
    if tag == "ck-vault-recovery-passkey-envelope/v1" {
        envelope["payload_sha256"] = json!("5c".repeat(32));
    }
    ApproverText {
        input: jcs(&envelope),
        statements: vec![statement],
        payloads: None,
        envelope: None,
        tap_statement: None,
        denies: None,
    }
}

pub fn plugin_statement() -> Value {
    json!({
        "v":"ck-vault-access-statement/v1", "request_id":"3c".repeat(32), "computer":MEMBER,
        "op_sha256":"4d".repeat(32), "kind":"enroll", "principal":"enrolled:sample-plugin",
        "proposed_name":"sample", "final_name":"sample-plugin",
        "grants":[
            {"selector_kind":"exact", "selector":"apikey:openai", "operation":"read"},
            {"selector_kind":"category", "selector":"category:ci", "operation":"list"},
        ],
        "issued_at_ms":NOW, "expires_at_ms":EXPIRY,
    })
}

pub fn added_access_statement() -> Value {
    json!({
        "v":"ck-vault-access-statement/v1", "request_id":"3d".repeat(32), "computer":MEMBER,
        "op_sha256":"4e".repeat(32), "kind":"grant", "principal":"enrolled:sample-plugin",
        "grants":[{"selector_kind":"exact", "selector":"apikey:openai", "operation":"read"}],
        "issued_at_ms":NOW, "expires_at_ms":EXPIRY,
    })
}

pub fn access(fingerprint: &str, statement: &Value) -> ApproverText {
    envelope(
        fingerprint,
        "ck-vault-access-envelope/v1",
        "request_id",
        jcs(statement),
    )
}

pub fn passkey(fingerprint: &str, computer: &str, recovery_key_id: &str) -> ApproverText {
    let statement = passkey_phone::Statement::new(
        &"8a".repeat(16),
        computer,
        recovery_key_id,
        &[9; 32],
        &[0x11; passkey_phone::KEM_PUBLIC_BYTES],
        NOW,
    )
    .unwrap();
    envelope(
        fingerprint,
        "ck-vault-recovery-passkey-envelope/v1",
        "request_id",
        statement.encode().unwrap(),
    )
}

/// One text of every accepted kind, for the key with `fingerprint`.
pub fn every_kind(fingerprint: &str) -> Vec<(&'static str, ApproverText)> {
    let secret = |statements, duration| secret_envelope(fingerprint, statements, "allow", duration);
    let agent = Holder::Agent {
        agent_id: AGENT.into(),
        workers: Some(false),
    };
    let mut until = grant_of(vec![secret_row(agent, "api.hetzner.cloud")]);
    until.expires_at_ms = Some(NOW + 30 * 86_400_000);
    let mut keep = one_bot();
    keep.decision = Decision::KeepExisting;
    let api = api_scope("api.hetzner.cloud");
    let rules = SecretScope::ApiKeyRules {
        rules: ["api.hetzner.cloud", "dns.hetzner.com"]
            .map(|host| agent_secret::SecretRule {
                port: None,
                host: host.into(),
                path_prefix: None,
            })
            .into(),
        location: "authorization_bearer".into(),
    };
    vec![
        ("permission-bot", permission(fingerprint, one_bot())),
        ("permission-keep", permission(fingerprint, keep)),
        ("permission-secret-until", permission(fingerprint, until)),
        (
            "permission-automation-secret",
            permission(
                fingerprint,
                grant_of(vec![secret_row(flow_holder(), "api.hetzner.cloud")]),
            ),
        ),
        ("permission-bundle", permission(fingerprint, bots(39))),
        (
            "secret-once",
            secret(
                vec![fleet_use_statement(1, &web_call(Some(AGENT)), &api)],
                "once",
            ),
        ),
        (
            "secret-hour",
            secret(
                vec![use_statement(1, &web_call(Some(AGENT)), &api, "")],
                "hour",
            ),
        ),
        (
            "secret-several-hosts",
            secret(
                vec![use_statement(1, &web_call(Some(AGENT)), &rules, "")],
                "permanent",
            ),
        ),
        (
            "local-sudo",
            secret(
                vec![local_statement(1, "sudo-password", &sudo(), true)],
                "once",
            ),
        ),
        (
            "local-ssh",
            secret(
                vec![local_statement(
                    1,
                    "signing:deploy",
                    &ssh("server.example.org"),
                    true,
                )],
                "once",
            ),
        ),
        (
            "automation-secret",
            secret(
                vec![flow_statement(1, "hetzner", "api.hetzner.cloud", &flow())],
                "version",
            ),
        ),
        (
            "automation-sign-in",
            secret(vec![flow_entry_statement(1, false, true)], "version"),
        ),
        (
            "automation-new-sign-in",
            secret(vec![flow_entry_statement(1, true, true)], "version"),
        ),
        (
            "automation-three-items",
            secret(
                vec![
                    flow_statement(1, "hetzner", "api.hetzner.cloud", &flow()),
                    flow_entry_statement(2, false, true),
                    flow_entry_statement(3, true, true),
                ],
                "version",
            ),
        ),
        (
            "secret-delete",
            secret_envelope(
                fingerprint,
                vec![delete_statement(1, false)],
                "delete",
                "none",
            ),
        ),
        (
            "secret-delete-everywhere",
            secret_envelope(
                fingerprint,
                vec![delete_statement(1, true)],
                "delete",
                "none",
            ),
        ),
        ("plugin-connect", access(fingerprint, &plugin_statement())),
        (
            "plugin-more-access",
            access(fingerprint, &added_access_statement()),
        ),
        ("card-six-records", card(fingerprint, six_grants(), None)),
        ("card-keys-and-connection", keys_and_connection(fingerprint)),
        (
            "recovery-passkey",
            passkey(fingerprint, MEMBER, "0123456789abcdef"),
        ),
    ]
}
